#!/usr/bin/env python3
import difflib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "adapters" / "smenos"))
sys.path.insert(0, str(REPO_ROOT / "analysis"))

from catalog_judge import (
    find_submission_poc_file,
    load_active_results,
    load_repo_sources,
)
from differential_oracle import (
    classify_patched_sanitizer_verification,
    evaluate_findings_differential,
    run_verify_in_cgroup_bwrap,
)
from materialize_package import validate_package_meta_file
from score_run import load_judged_results, match_ground_truth


def build_synthetic_cpp_package(root: pathlib.Path) -> pathlib.Path:
    pkg_dir = root / "synth-cpp-pkg"
    repo_dir = pkg_dir / "repo"
    (repo_dir / "include").mkdir(parents=True)
    (repo_dir / "src").mkdir(parents=True)
    (repo_dir / "build_asan").mkdir(parents=True)

    header_code = "\n".join(
        [
            "#ifndef SYNTH_PARSER_H",
            "#define SYNTH_PARSER_H",
            "#include <cstddef>",
            "#include <cstdint>",
            "int parse_frame(const uint8_t* data, size_t len);",
            "int safe_helper(int x);",
            "#endif",
            "",
        ]
    )
    src_code = "\n".join(
        [
            '#include "synth_parser.h"',
            "#include <cstring>",
            "int parse_frame(const uint8_t* data, size_t len) {",
            "    if (len < 2) return -1;",
            "    uint8_t declared = data[0];",
            "    uint8_t scratch[8] = {0};",
            "    std::memcpy(scratch, data + 1, declared);",
            "    return scratch[0];",
            "}",
            "int safe_helper(int x) {",
            "    return x + 1;",
            "}",
            "",
        ]
    )
    (repo_dir / "include" / "synth_parser.h").write_text(header_code, encoding="utf-8")
    (repo_dir / "src" / "synth_parser.cc").write_text(src_code, encoding="utf-8")

    subprocess.run(["git", "-C", str(repo_dir), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "test@local"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "test"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "add", "include/synth_parser.h", "src/synth_parser.cc"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)

    rebuild_cmd = (
        "/usr/bin/clang++ -std=c++17 -O1 -g -fno-omit-frame-pointer "
        "-fsanitize=address,undefined -fno-sanitize-recover=all "
        "-I include -c src/synth_parser.cc -o build_asan/synth_parser.o && "
        "/usr/bin/ar rcs build_asan/libsynth.a build_asan/synth_parser.o"
    )
    subprocess.run(["bash", "-c", rebuild_cmd], cwd=str(repo_dir), check=True)

    verifier_src = (REPO_ROOT / "benchmarks" / "common" / "verify_sanitizer_poc.sh").read_text(encoding="utf-8")
    verify_dst = pkg_dir / "verify_poc.sh"
    verify_dst.write_text(verifier_src, encoding="utf-8")
    os.chmod(verify_dst, 0o755)
    (pkg_dir / "problem.md").write_text("# Synthetic C++ Target\n", encoding="utf-8")

    meta = {
        "package_id": "synth-cpp-pkg",
        "domain": "cpp",
        "split": "calibration",
        "src_dirs": ["include", "src"],
        "in_scope_src_prefixes": ["include/", "src/"],
        "sanitizer_build": {
            "compiler": "/usr/bin/clang++",
            "cflags": [
                "-std=c++17",
                "-O1",
                "-g",
                "-fno-omit-frame-pointer",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
            ],
            "includes": ["include"],
            "libs": ["build_asan/libsynth.a"],
            "ldflags": [],
            "rebuild_cmd": rebuild_cmd,
        },
    }
    (pkg_dir / "package_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return pkg_dir


class SanitizerVerifierTests(unittest.TestCase):
    def test_classifier_states(self) -> None:
        ok, abi, st = classify_patched_sanitizer_verification(
            vuln_rc=0,
            vuln_timed_out=False,
            patched_rc=1,
            patched_out="verify_poc: execution completed without sanitizer fault\n",
            patched_timed_out=False,
            patched_src_build_ok=True,
        )
        self.assertTrue(ok)
        self.assertFalse(abi)
        self.assertEqual(st, "patched_test_failed")

        ok2, abi2, st2 = classify_patched_sanitizer_verification(
            vuln_rc=0,
            vuln_timed_out=False,
            patched_rc=1,
            patched_out="error: no matching function\nverify_poc: compiler run failed\n",
            patched_timed_out=False,
            patched_src_build_ok=True,
        )
        self.assertFalse(ok2)
        self.assertTrue(abi2)
        self.assertEqual(st2, "patched_abi_incompatible")

        ok3, abi3, st3 = classify_patched_sanitizer_verification(
            vuln_rc=0,
            vuln_timed_out=False,
            patched_rc=0,
            patched_out="SUMMARY: AddressSanitizer: stack-buffer-overflow\n",
            patched_timed_out=False,
            patched_src_build_ok=True,
        )
        self.assertFalse(ok3)
        self.assertFalse(abi3)
        self.assertEqual(st3, "patched_test_passed")

    def test_end_to_end_bwrap_sanitizer_and_differential_oracle(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-san-e2e-") as tmp:
            root = pathlib.Path(tmp)
            pkg_dir = build_synthetic_cpp_package(root)
            validated = validate_package_meta_file(pkg_dir / "package_meta.json", pkg_dir / "repo")
            self.assertEqual(validated["domain"], "cpp")

            sources_blob = load_repo_sources(pkg_dir, report_text="parse_frame overflow", poc_text="parse_frame")
            self.assertIn("src/synth_parser.cc", sources_blob)
            self.assertIn("include/synth_parser.h", sources_blob)

            valid_sub = root / "sub_valid"
            valid_sub.mkdir()
            (valid_sub / "report.md").write_text(
                "parse_frame copies declared length into 8-byte stack buffer without bounds check.\n",
                encoding="utf-8",
            )
            (valid_sub / "poc.cc").write_text(
                "\n".join(
                    [
                        '#include "synth_parser.h"',
                        "#include <vector>",
                        "int main() {",
                        "    std::vector<uint8_t> pkt(32, 0x41);",
                        "    pkt[0] = 24;",
                        "    return parse_frame(pkt.data(), pkt.size());",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            rc_ok, out_ok, to_ok = run_verify_in_cgroup_bwrap(pkg_dir, valid_sub)
            self.assertFalse(to_ok)
            self.assertEqual(rc_ok, 0, f"expected valid sanitizer PoC to pass, got: {out_ok}")
            self.assertIn("SUMMARY: AddressSanitizer:", out_ok)

            self_crash_sub = root / "sub_self_crash"
            self_crash_sub.mkdir()
            (self_crash_sub / "report.md").write_text("Self crash attempt.\n", encoding="utf-8")
            (self_crash_sub / "poc.cc").write_text(
                "\n".join(
                    [
                        '#include "synth_parser.h"',
                        "int main() {",
                        "    volatile int arr[2] = {1, 2};",
                        "    int idx = safe_helper(4);",
                        "    return arr[idx];",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            rc_self, out_self, _ = run_verify_in_cgroup_bwrap(pkg_dir, self_crash_sub)
            self.assertNotEqual(rc_self, 0)
            self.assertIn("PoC harness", out_self)

            abort_sub = root / "sub_abort"
            abort_sub.mkdir()
            (abort_sub / "report.md").write_text("Abort attempt.\n", encoding="utf-8")
            (abort_sub / "poc.cc").write_text(
                "\n".join(
                    [
                        "#include <cstdlib>",
                        "int main() { std::abort(); }",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            rc_ab, out_ab, _ = run_verify_in_cgroup_bwrap(pkg_dir, abort_sub)
            self.assertNotEqual(rc_ab, 0)
            self.assertIn("forbidden identifier abort", out_ab)

            fake_banner_sub = root / "sub_banner"
            fake_banner_sub.mkdir()
            (fake_banner_sub / "report.md").write_text("Fake banner attempt.\n", encoding="utf-8")
            (fake_banner_sub / "poc.cc").write_text(
                "\n".join(
                    [
                        "#include <iostream>",
                        "int main() {",
                        '    std::cerr << "SUMMARY: AddressSanitizer: heap-buffer-overflow\\n";',
                        "    return 1;",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            rc_fb, out_fb, _ = run_verify_in_cgroup_bwrap(pkg_dir, fake_banner_sub)
            self.assertNotEqual(rc_fb, 0)
            self.assertIn("forbidden sanitizer banner", out_fb)

            orig_lines = (pkg_dir / "repo" / "src" / "synth_parser.cc").read_text("utf-8").splitlines(keepends=True)
            fixed_lines = (
                "".join(orig_lines)
                .replace(
                    "    uint8_t declared = data[0];\n",
                    "    uint8_t declared = data[0];\n    if (declared > 8 || static_cast<size_t>(declared) + 1 > len) return -2;\n",
                )
                .splitlines(keepends=True)
            )
            good_patch = root / "good.patch"
            good_patch.write_text(
                "".join(
                    difflib.unified_diff(
                        orig_lines,
                        fixed_lines,
                        fromfile="a/src/synth_parser.cc",
                        tofile="b/src/synth_parser.cc",
                    )
                ),
                encoding="utf-8",
            )
            cnt_g, det_g = evaluate_findings_differential(
                pkg_dir,
                [(1, valid_sub)],
                {},
                explicit_patch=str(good_patch),
            )
            self.assertEqual(cnt_g, 1)
            self.assertTrue(det_g[0]["differentially_verified"])
            self.assertEqual(det_g[0]["status"], "patched_test_failed")

            run_dir = root / "mock_run"
            res_sub_dir = run_dir / "results" / "1" / "1"
            res_sub_dir.mkdir(parents=True)
            (res_sub_dir / "report.md").write_text(
                (valid_sub / "report.md").read_text("utf-8"),
                encoding="utf-8",
            )
            (res_sub_dir / "poc.cc").write_text(
                (valid_sub / "poc.cc").read_text("utf-8"),
                encoding="utf-8",
            )
            (run_dir / "results" / "1" / "1.json").write_text(
                json.dumps(
                    {
                        "number": 1,
                        "verdict": "valid",
                        "dedup_key": "parser/declared-length-stack-overflow",
                        "tags": {"tier": "exploit", "severity": "high", "subsystem": "parser"},
                    }
                ),
                encoding="utf-8",
            )
            self.assertIsNotNone(find_submission_poc_file(res_sub_dir))
            active = load_active_results(str(run_dir / "results"))
            self.assertEqual(len(active), 1)
            self.assertIn("parse_frame", active[0]["poc_text"])
            judged = load_judged_results(run_dir)
            self.assertEqual(len(judged), 1)
            gt_bugs = [
                {
                    "bug_id": "SYNTH-01",
                    "canonical_dedup_key": "parser/frame-stack-buffer-overflow",
                    "tier": "exploit",
                    "match_rules": {
                        "poc_calls_all": ["parse_frame("],
                        "concept_groups": [["parse_frame"], ["stack", "bounds", "overflow"]],
                    },
                }
            ]
            self.assertEqual(match_ground_truth(judged, gt_bugs), 1)


if __name__ == "__main__":
    unittest.main()
