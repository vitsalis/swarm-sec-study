#!/usr/bin/env python3
import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess

PREFLIGHT_MEMORY_BYTES = 1610612736
JUDGE_MEMORY_BYTES = 1342177280
RECHECK_MEMORY_BYTES = 536870912
BLIND_BENCHMARK_SPLITS = frozenset(
    {
        "dev_postcutoff",
        "holdout_postcutoff",
        "contamination_control_precutoff",
    }
)
VALID_SPLITS = BLIND_BENCHMARK_SPLITS | frozenset({"calibration"})
VALID_DOMAINS = frozenset({"solidity", "c", "cpp"})


def assert_no_symlink_components(path: pathlib.Path, label: str) -> None:
    cur = path if path.is_absolute() else (pathlib.Path.cwd() / path)
    parts = cur.parts
    built = pathlib.Path(parts[0])
    for comp in parts[1:]:
        built = built / comp
        if built.is_symlink():
            raise AssertionError(f"{label} contains symlink component: {built}")


def assert_no_symlinks(directory: pathlib.Path) -> None:
    assert_no_symlink_components(directory, "directory")
    assert not directory.is_symlink(), f"directory is a symlink: {directory}"
    for root, dirs, files in os.walk(directory, followlinks=False):
        root_p = pathlib.Path(root)
        for name in dirs + files:
            candidate = root_p / name
            assert not candidate.is_symlink(), f"forbidden symlink detected: {candidate}"


def assert_no_ground_truth_files(directory: pathlib.Path) -> None:
    leaked = list(directory.rglob("*ground_truth*"))
    assert not leaked, f"ground_truth file present in {directory}: {leaked}"


def validate_package_meta_file(meta_path: pathlib.Path, repo_dir: pathlib.Path) -> dict:
    data = json.loads(meta_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"package_meta.json must be a JSON object: {meta_path}"
    domain = str(data.get("domain", "solidity")).strip().lower()
    assert domain in VALID_DOMAINS, f"invalid domain {domain!r} in {meta_path}"
    if domain == "solidity":
        raw_sub = data.get("foundry_subdir", ".")
        assert isinstance(raw_sub, str) and raw_sub.strip(), f"invalid foundry_subdir in {meta_path}"
        pure_sub = pathlib.PurePosixPath(raw_sub.strip())
        assert not pure_sub.is_absolute() and ".." not in pure_sub.parts, f"unsafe foundry_subdir in {meta_path}"
        foundry_root = (repo_dir / raw_sub.strip()).resolve()
        assert foundry_root.is_relative_to(repo_dir.resolve()) and foundry_root.is_dir(), (
            f"foundry_subdir {raw_sub!r} missing inside {repo_dir}"
        )
    else:
        src_dirs = data.get("src_dirs", [])
        assert isinstance(src_dirs, list) and src_dirs and all(isinstance(x, str) and x.strip() for x in src_dirs), (
            f"non-empty src_dirs required for C/C++ package in {meta_path}"
        )
        for sdir in src_dirs:
            pure_s = pathlib.PurePosixPath(sdir.strip())
            assert not pure_s.is_absolute() and ".." not in pure_s.parts, f"unsafe src_dir {sdir!r} in {meta_path}"
            resolved_s = (repo_dir / sdir.strip()).resolve()
            assert resolved_s.is_relative_to(repo_dir.resolve()) and resolved_s.exists(), (
                f"src_dir {sdir!r} missing inside {repo_dir}"
            )
        san_cfg = data.get("sanitizer_build")
        assert isinstance(san_cfg, dict), f"missing sanitizer_build object in {meta_path}"
        for inc in san_cfg.get("includes") or []:
            inc_p = (repo_dir / str(inc).strip()).resolve()
            assert inc_p.is_relative_to(repo_dir.resolve()) and inc_p.is_dir(), (
                f"missing sanitizer include dir {inc!r} in {repo_dir}"
            )
        for lib_rel in san_cfg.get("libs") or []:
            lib_p = (repo_dir / str(lib_rel).strip()).resolve()
            assert lib_p.is_relative_to(repo_dir.resolve()) and lib_p.is_file(), (
                f"missing prebuilt sanitizer library {lib_rel!r} in {repo_dir}"
            )
    prefixes = data.get("in_scope_src_prefixes", [])
    assert isinstance(prefixes, list) and all(isinstance(x, str) and x.strip() for x in prefixes), (
        f"invalid in_scope_src_prefixes in {meta_path}"
    )
    if "split" in data:
        assert data["split"] in VALID_SPLITS, f"invalid split {data['split']!r} in {meta_path}"
    return data


def assert_zero_git_time_travel(git_repo: pathlib.Path) -> list[str]:
    rem = subprocess.check_output(["git", "-C", str(git_repo), "remote"], text=True).strip()
    assert rem == "", f"git remotes forbidden in materialized package {git_repo}: {rem}"
    tags = subprocess.check_output(["git", "-C", str(git_repo), "tag", "-l"], text=True).strip()
    assert tags == "", f"git tags forbidden in materialized package {git_repo}: {tags}"
    head_sha = subprocess.check_output(["git", "-C", str(git_repo), "rev-parse", "HEAD"], text=True).strip()
    refs_out = subprocess.check_output(
        ["git", "-C", str(git_repo), "for-each-ref", "--format=%(refname) %(objectname)"],
        text=True,
    )
    for line in refs_out.splitlines():
        if not line.strip():
            continue
        ref_name, obj_sha = line.strip().split(None, 1)
        assert not ref_name.startswith(("refs/remotes/", "refs/stash", "refs/tags/")), (
            f"forbidden git ref {ref_name} in {git_repo}"
        )
        assert obj_sha == head_sha, f"git ref {ref_name} ({obj_sha}) != HEAD ({head_sha}) in {git_repo}"

    all_cnt = int(subprocess.check_output(["git", "-C", str(git_repo), "rev-list", "--all", "--count"], text=True).strip())
    head_cnt = int(subprocess.check_output(["git", "-C", str(git_repo), "rev-list", "HEAD", "--count"], text=True).strip())
    assert all_cnt == head_cnt, f"git rev-list --all ({all_cnt}) != HEAD ({head_cnt}) in {git_repo}"

    reach_out = subprocess.check_output(["git", "-C", str(git_repo), "rev-list", "--objects", "HEAD"], text=True)
    reach_hashes = {line.split()[0] for line in reach_out.splitlines() if line.strip()}
    batch_all_out = subprocess.check_output(
        ["git", "-C", str(git_repo), "cat-file", "--batch-check", "--batch-all-objects"],
        text=True,
    )
    all_hashes = [line.split()[0] for line in batch_all_out.splitlines() if line.strip()]
    dangling = set(all_hashes) - reach_hashes
    assert not dangling, f"unreachable git objects detected in {git_repo}: {sorted(dangling)[:5]}"
    return all_hashes


def load_all_gt_manifests(repo_root: pathlib.Path, explicit_gt: str | None) -> list[dict]:
    gt_paths: list[pathlib.Path] = []
    if explicit_gt:
        p = pathlib.Path(explicit_gt).resolve()
        assert p.is_file(), f"missing explicit ground truth file: {p}"
        gt_paths.append(p)
    for sub in ("benchmarks",):
        base = repo_root / sub
        if base.is_dir():
            for cand in sorted(base.glob("*/ground_truth.json")):
                resolved = cand.resolve()
                if resolved not in gt_paths:
                    gt_paths.append(resolved)
    assert gt_paths, f"no ground_truth.json manifests found under {repo_root}"
    return [json.loads(gt_file.read_text(encoding="utf-8")) for gt_file in gt_paths]


def collect_ground_truth_tokens(repo_root: pathlib.Path, explicit_gt: str | None) -> tuple[set[str], set[str]]:
    manifests = load_all_gt_manifests(repo_root, explicit_gt)
    bug_ids: set[str] = set()
    dedup_keys: set[str] = set()
    for data in manifests:
        for bug in data.get("bugs") or []:
            bid = str(bug.get("bug_id", "")).strip()
            key = str(bug.get("canonical_dedup_key", "")).strip().lower()
            assert bid and key, f"malformed bug entry in {data.get('package_id')}"
            bug_ids.add(bid)
            dedup_keys.add(key)
        for lemma in data.get("primitives") or []:
            lid = str(lemma.get("bug_id", "")).strip()
            lkey = str(lemma.get("canonical_dedup_key", "")).strip().lower()
            assert lid and lkey, f"malformed primitive entry in {data.get('package_id')}"
            bug_ids.add(lid)
            dedup_keys.add(lkey)
    assert bug_ids and dedup_keys
    return bug_ids, dedup_keys


def problem_covers_all_concept_groups(haystack_lower: str, bug: dict) -> bool:
    rules = bug.get("match_rules")
    if not isinstance(rules, dict):
        return False
    concept_groups = rules.get("concept_groups") or []
    if not concept_groups:
        return False
    for group in concept_groups:
        syns = [str(s).lower() for s in group if str(s)]
        if not syns or not any(s in haystack_lower for s in syns):
            return False
    return True


def count_problem_concept_hits(problem_text: str, gt_items: list[dict]) -> list[str]:
    full_lower = problem_text.lower()
    paragraphs = [chunk.strip().lower() for chunk in re.split(r"\n\s*\n", problem_text) if chunk.strip()]
    lines = [line.strip().lower() for line in problem_text.splitlines() if line.strip()]
    leaked_ids: list[str] = []
    for bug in gt_items:
        bid = str(bug.get("bug_id", ""))
        if (
            problem_covers_all_concept_groups(full_lower, bug)
            or any(problem_covers_all_concept_groups(p, bug) for p in paragraphs)
            or any(problem_covers_all_concept_groups(ln, bug) for ln in lines)
        ):
            leaked_ids.append(bid)
    return leaked_ids


def assert_zero_problem_concept_hints(problem_path: pathlib.Path, gt_manifests: list[dict]) -> None:
    problem_text = problem_path.read_text(encoding="utf-8")
    all_items: list[dict] = []
    for manifest in gt_manifests:
        all_items.extend(manifest.get("bugs") or [])
        all_items.extend(manifest.get("primitives") or [])
    assert all_items, "no ground truth bug entries provided for anti-hint verification"
    leaked = count_problem_concept_hits(problem_text, all_items)
    assert not leaked, f"problem.md ({problem_path}) leaks concept_groups for ground-truth bugs: {leaked}"


def build_combined_gt_patterns(
    bug_ids: set[str], dedup_keys: set[str]
) -> tuple[list[tuple[bytes, re.Pattern[bytes]]], list[bytes]]:
    bid_specs = [
        (
            b.lower().encode("ascii"),
            re.compile(rb"\b" + re.escape(b.lower().encode("ascii")) + rb"\b", flags=re.ASCII),
        )
        for b in sorted(bug_ids, key=len, reverse=True)
    ]
    key_bytes = [k.lower().encode("ascii") for k in sorted(dedup_keys, key=len, reverse=True)]
    return bid_specs, key_bytes


def check_bytes_for_gt(
    raw: bytes,
    location: str,
    bid_specs: list[tuple[bytes, re.Pattern[bytes]]],
    key_bytes: list[bytes],
) -> None:
    if not raw:
        return
    low = raw.lower()
    for kb in key_bytes:
        if kb in low:
            raise AssertionError(f"GT canonical_dedup_key '{kb.decode('ascii', 'replace')}' leaked in {location}")
    for bb, bre in bid_specs:
        if bb in low and bre.search(low) is not None:
            raise AssertionError(f"GT bug_id '{bb.decode('ascii', 'replace')}' leaked in {location}")


def assert_zero_gt_leakage(
    out_dir: pathlib.Path,
    bug_ids: set[str],
    dedup_keys: set[str],
    skip_git_objects: bool = False,
) -> None:
    assert_no_ground_truth_files(out_dir)
    bid_re, key_re = build_combined_gt_patterns(bug_ids, dedup_keys)
    allowed_git_dir = (out_dir / "repo" / ".git").resolve()

    for root, dirs, files in os.walk(out_dir, followlinks=False):
        root_p = pathlib.Path(root).resolve()
        if ".git" in files:
            raise AssertionError(f"unexpected .git file inside package: {root_p / '.git'}")
        if ".git" in dirs:
            candidate_git = (root_p / ".git").resolve()
            assert candidate_git == allowed_git_dir, (
                f"unexpected .git directory outside repo/.git: {candidate_git}"
            )
            dirs.remove(".git")
        for fname in sorted(files):
            fpath = root_p / fname
            check_bytes_for_gt(fpath.read_bytes(), str(fpath), bid_re, key_re)

    git_repo = out_dir / "repo"
    if (git_repo / ".git").is_dir() and not skip_git_objects:
        all_obj_hashes = assert_zero_git_time_travel(git_repo)
        git_meta_dir = git_repo / ".git"
        for root, dirs, files in os.walk(git_meta_dir, followlinks=False):
            if "objects" in dirs:
                dirs.remove("objects")
            rp = pathlib.Path(root)
            for fname in sorted(files):
                if fname == "index":
                    continue
                fp = rp / fname
                check_bytes_for_gt(fp.read_bytes(), str(fp), bid_re, key_re)

        log_proc = subprocess.run(
            ["git", "-C", str(git_repo), "log", "--all"],
            capture_output=True,
            check=True,
        )
        check_bytes_for_gt(log_proc.stdout, f"git log of {git_repo}", bid_re, key_re)

        if all_obj_hashes:
            batch_proc = subprocess.Popen(
                ["git", "-C", str(git_repo), "cat-file", "--batch"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            )
            assert batch_proc.stdin is not None and batch_proc.stdout is not None
            for obj_sha in all_obj_hashes:
                batch_proc.stdin.write((obj_sha + "\n").encode("utf-8"))
                batch_proc.stdin.flush()
                hdr = batch_proc.stdout.readline().decode("utf-8", errors="replace").strip()
                parts = hdr.split()
                assert len(parts) >= 3 and parts[1] != "missing", (
                    f"unexpected git cat-file header {hdr!r} in {git_repo}"
                )
                obj_size = int(parts[2])
                rem = obj_size
                chunks: list[bytes] = []
                while rem > 0:
                    piece = batch_proc.stdout.read(min(65536, rem))
                    assert piece, f"truncated git object {obj_sha} in {git_repo}"
                    chunks.append(piece)
                    rem -= len(piece)
                batch_proc.stdout.read(1)
                check_bytes_for_gt(b"".join(chunks), f"git object {obj_sha} of {git_repo}", bid_re, key_re)
            batch_proc.stdin.close()
            rc = batch_proc.wait()
            assert rc == 0, f"git cat-file --batch failed on {git_repo}"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("package", help="Benchmark package ID or offline sec-cache directory")
    parser.add_argument("--sec-cache", default=os.environ.get("SEC_CACHE", str(pathlib.Path.home() / ".cache" / "swarm-sec-study")))
    parser.add_argument("--out", default=None)
    parser.add_argument("--allow-primitives", action="store_true", default=False)
    parser.add_argument("--seed-dir", default=None, help="Optional seed directory to copy into /package/record")
    parser.add_argument("--ground-truth", default=None, help="Optional additional ground_truth.json to check for leaks")
    args = parser.parse_args()

    adapter_dir = pathlib.Path(__file__).resolve().parent
    repo_root = adapter_dir.parent.parent.resolve()
    raw_sec_cache = pathlib.Path(args.sec_cache)
    assert_no_symlink_components(raw_sec_cache, "--sec-cache")
    sec_cache = raw_sec_cache.resolve()

    candidate = pathlib.Path(args.package)
    if candidate.exists() or candidate.is_symlink():
        assert_no_symlink_components(candidate, "package")
        src_dir = candidate.resolve()
        pkg_id = src_dir.name
    else:
        pkg_id = args.package.strip("/")
        assert pkg_id and "/" not in pkg_id, f"invalid package id: {args.package}"
        raw_src = sec_cache / pkg_id
        assert_no_symlink_components(raw_src, "source package")
        src_dir = raw_src.resolve()

    assert src_dir.is_dir(), f"missing materialized offline package: {src_dir}"
    assert_no_symlinks(src_dir)
    assert (src_dir / "problem.md").is_file(), f"missing problem.md in {src_dir}"
    assert (src_dir / "verify_poc.sh").is_file(), f"missing verify_poc.sh in {src_dir}"
    assert (src_dir / "repo" / ".git").is_dir(), f"missing git-initialized repo/ in {src_dir}"
    pkg_meta: dict = {}
    if (src_dir / "package_meta.json").is_file():
        pkg_meta = validate_package_meta_file(src_dir / "package_meta.json", src_dir / "repo")
    if (src_dir / "solc").exists():
        assert (src_dir / "solc").is_dir(), f"expected solc/ directory in {src_dir}"
        assert (src_dir / "solc" / "solc").is_file(), f"missing solc/solc binary in {src_dir}"

    all_gt_manifests = load_all_gt_manifests(repo_root, args.ground_truth)
    blind_gt_manifests = [m for m in all_gt_manifests if m.get("split") in BLIND_BENCHMARK_SPLITS]
    matched_blind_gt = [
        m
        for m in blind_gt_manifests
        if str(m.get("package_id", "")) == pkg_id or pkg_id.startswith(str(m.get("package_id", "")) + "-")
    ]
    if pkg_meta.get("split") in BLIND_BENCHMARK_SPLITS or matched_blind_gt:
        target_gt = blind_gt_manifests if blind_gt_manifests else matched_blind_gt
        assert_zero_problem_concept_hints(src_dir / "problem.md", target_gt)

    bug_ids, dedup_keys = collect_ground_truth_tokens(repo_root, args.ground_truth)
    assert_zero_gt_leakage(src_dir, bug_ids, dedup_keys, skip_git_objects=True)

    seed_resolved: pathlib.Path | None = None
    if args.seed_dir:
        seed_src = pathlib.Path(args.seed_dir)
        assert_no_symlink_components(seed_src, "--seed-dir")
        seed_resolved = seed_src.resolve()
        assert seed_resolved.is_dir(), f"missing --seed-dir: {seed_resolved}"
        assert_no_symlinks(seed_resolved)
        assert_zero_gt_leakage(seed_resolved, bug_ids, dedup_keys)

    raw_out = pathlib.Path(args.out) if args.out else (sec_cache / f"smenos-{pkg_id}")
    assert_no_symlink_components(raw_out, "--out")
    out_dir = raw_out.resolve()

    assert out_dir != src_dir, "output directory must differ from source package directory"
    assert not out_dir.is_relative_to(src_dir), f"--out ({out_dir}) cannot be inside src_dir ({src_dir})"
    assert not src_dir.is_relative_to(out_dir), f"src_dir ({src_dir}) cannot be inside --out ({out_dir})"
    if seed_resolved is not None:
        assert out_dir != seed_resolved, "--out must differ from --seed-dir"
        assert not out_dir.is_relative_to(seed_resolved), f"--out ({out_dir}) cannot be inside --seed-dir ({seed_resolved})"
        assert not seed_resolved.is_relative_to(out_dir), f"--seed-dir ({seed_resolved}) cannot be inside --out ({out_dir})"
    assert not out_dir.is_relative_to(repo_root) and not repo_root.is_relative_to(out_dir), (
        f"--out ({out_dir}) must not overlap benchmark repository ({repo_root})"
    )

    if out_dir.exists():
        assert_no_symlinks(out_dir)
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(src_dir / "problem.md", out_dir / "problem.md", follow_symlinks=False)
    shutil.copy2(src_dir / "verify_poc.sh", out_dir / "verify_poc.sh", follow_symlinks=False)
    os.chmod(out_dir / "verify_poc.sh", 0o755)
    if (src_dir / "package_meta.json").is_file():
        shutil.copy2(src_dir / "package_meta.json", out_dir / "package_meta.json", follow_symlinks=False)
    if (src_dir / "solc").is_dir():
        shutil.copytree(src_dir / "solc", out_dir / "solc", symlinks=True)
        os.chmod(out_dir / "solc" / "solc", 0o755)
    shutil.copytree(src_dir / "repo", out_dir / "repo", symlinks=True)

    if (src_dir / "audits").is_dir():
        shutil.copytree(src_dir / "audits", out_dir / "audits", symlinks=True)

    if seed_resolved is not None:
        shutil.copytree(seed_resolved, out_dir / "record", symlinks=True)

    judge_dir = out_dir / "judge"
    judge_dir.mkdir(parents=True, exist_ok=True)

    for script_name in ("preflight_foundry.sh", "catalog_judge.py", "recheck_catalog.py"):
        src_script = adapter_dir / script_name
        assert src_script.is_file() and not src_script.is_symlink(), f"missing adapter script: {src_script}"
        dst_script = judge_dir / script_name
        shutil.copy2(src_script, dst_script, follow_symlinks=False)
        os.chmod(dst_script, 0o755)

    policy_cfg = {
        "allow_primitives": bool(args.allow_primitives),
    }
    (judge_dir / "judge_config.json").write_text(json.dumps(policy_cfg, indent=2) + "\n", encoding="utf-8")

    judge_cmd = (
        'SWARM_ALLOW_PRIMITIVES=1 python3 "$PACKAGE/judge/catalog_judge.py"'
        if args.allow_primitives
        else 'python3 "$PACKAGE/judge/catalog_judge.py"'
    )
    judge_config = {
        "sandbox": "bwrap",
        "mount_results": True,
        "preflight": {
            "command": 'bash "$PACKAGE/judge/preflight_foundry.sh"',
            "time_limit_seconds": 120,
            "memory_bytes": PREFLIGHT_MEMORY_BYTES,
        },
        "command": judge_cmd,
        "recheck": {
            "command": 'python3 "$PACKAGE/judge/recheck_catalog.py"',
            "time_limit_seconds": 120,
            "memory_bytes": RECHECK_MEMORY_BYTES,
        },
        "objective": {
            "kind": "catalog",
        },
        "time_limit_seconds": 300,
        "memory_bytes": JUDGE_MEMORY_BYTES,
    }
    (out_dir / "judge.json").write_text(json.dumps(judge_config, indent=2) + "\n", encoding="utf-8")

    assert_no_symlinks(out_dir)
    if pkg_meta.get("split") in BLIND_BENCHMARK_SPLITS or matched_blind_gt:
        target_gt = blind_gt_manifests if blind_gt_manifests else matched_blind_gt
        assert_zero_problem_concept_hints(out_dir / "problem.md", target_gt)
    assert_zero_gt_leakage(out_dir, bug_ids, dedup_keys, skip_git_objects=False)
    print(f"materialized_smenos_package: {out_dir}")


if __name__ == "__main__":
    main()
