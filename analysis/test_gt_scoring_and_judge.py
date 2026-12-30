#!/usr/bin/env python3
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "adapters" / "smenos"))
sys.path.insert(0, str(REPO_ROOT / "analysis"))

import catalog_judge
import differential_oracle
import score_run


class TestCatalogJudgeDedup(unittest.TestCase):
    def test_load_active_results_deduplicates_by_normalized_dedup_key(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-cj-dedup-") as tmp:
            root = pathlib.Path(tmp)
            entries = [
                ("agent-2", 5, "valid", "  Marketplace/Push-Transfer-DoS  ", "later dup", "poc5"),
                ("agent-1", 1, "valid", "marketplace/push-transfer-dos", "earliest rep", "poc1"),
                ("agent-1", 2, "invalid", "marketplace/other-bug", "invalid rep", "poc2"),
                ("agent-3", 3, "valid", "marketplace/other-bug", "valid other", "poc3"),
                ("agent-4", 4, "withdrawn", "marketplace/withdrawn-bug", "withdrawn rep", "poc4"),
                ("agent-4", 6, "valid", "MARKETPLACE/OTHER-BUG", "upper dup", "poc6"),
            ]
            for author, num, verdict, key, rep, poc in entries:
                adir = root / author
                fdir = adir / str(num)
                fdir.mkdir(parents=True, exist_ok=True)
                (adir / f"{num}.json").write_text(
                    json.dumps({"number": num, "verdict": verdict, "dedup_key": key, "tags": {"tier": "exploit"}}),
                    encoding="utf-8",
                )
                (fdir / "report.md").write_text(rep, encoding="utf-8")
                (fdir / "PoC.t.sol").write_text(poc, encoding="utf-8")

            active = catalog_judge.load_active_results(str(root))
            self.assertEqual([item["number"] for item in active], [1, 3])
            self.assertEqual(active[0]["report_text"], "earliest rep")
            self.assertEqual(active[1]["report_text"], "valid other")


class TestScoreRunMatchingHardening(unittest.TestCase):
    def test_poc_has_call_token_matches_solidity_call_options(self) -> None:
        poc = "auction.bid{value: 2 ether}(id); marketplace.createOffer{ value: 1e18, gas: 50000 }(tok, 1);"
        poc_lower = poc.lower()
        self.assertTrue(score_run.poc_has_call_token(poc_lower, "bid("))
        self.assertTrue(score_run.poc_has_call_token(poc_lower, "createOffer("))
        self.assertFalse(score_run.poc_has_call_token(poc_lower, "id("))
        self.assertFalse(score_run.poc_has_call_token(poc_lower, "offer("))

    def test_prose_has_token_enforces_word_boundaries(self) -> None:
        self.assertFalse(score_run.prose_has_token("parameter compare separate 1024 uint32_t 100", "par"))
        self.assertFalse(score_run.prose_has_token("parameter compare separate 1024 uint32_t 100", "1"))
        self.assertFalse(score_run.prose_has_token("parameter compare separate 1024 uint32_t 100", "24"))
        self.assertFalse(score_run.prose_has_token("parameter compare separate 1024 uint32_t 100", "32"))
        self.assertTrue(score_run.prose_has_token("trades at par with 32 bits and 100%", "par"))
        self.assertTrue(score_run.prose_has_token("trades at par with 32 bits and 100%", "32"))
        self.assertTrue(score_run.prose_has_token("trades at par with 32 bits and 100%", "100%"))
        self.assertFalse(score_run.prose_has_token("fee is 100%", "1%"))

    def test_prose_forbid_ignores_negated_comparison_lines(self) -> None:
        bug = {
            "bug_id": "TEST-01",
            "canonical_dedup_key": "core/target-bug",
            "tier": "exploit",
            "match_rules": {
                "poc_calls_all": ["bid("],
                "prose_forbid_any": ["other-bug"],
                "concept_groups": [
                    ["cancelbid", "highestbidder"],
                    ["shield", "floor"],
                ],
            },
        }
        finding = {
            "dedup_key": "auction/leader-cancelbid-shield",
            "tags": {"tier": "exploit"},
            "_poc_code": "auction.bid{value: 1 ether}(1); auction.cancelBid(1);",
            "_report_text": (
                "# Leader cancelBid enables bid shielding\n"
                "This is distinct from other-bug in the catalog.\n"
                "highestBidder withdraws before close to win at floor.\n"
            ),
        }
        self.assertGreater(score_run.score_finding_against_bug(finding, bug), 1_000)

        wrong_finding = dict(finding)
        wrong_finding["dedup_key"] = "auction/other-bug"
        self.assertEqual(score_run.score_finding_against_bug(wrong_finding, bug), 0)

    def test_unknown_match_rule_key_raises_assertion(self) -> None:
        bug = {
            "bug_id": "TEST-BAD",
            "canonical_dedup_key": "core/bad",
            "tier": "exploit",
            "match_rules": {
                "dead_field": 123,
                "concept_groups": [["alpha"], ["beta"]],
            },
        }
        finding = {
            "dedup_key": "core/something",
            "tags": {"tier": "exploit"},
            "_poc_code": "",
            "_report_text": "alpha beta",
        }
        with self.assertRaises(AssertionError):
            score_run.score_finding_against_bug(finding, bug)

    def test_min_concept_groups_matched_honored(self) -> None:
        bug = {
            "bug_id": "TEST-MIN",
            "canonical_dedup_key": "core/min-test",
            "tier": "exploit",
            "match_rules": {
                "concept_groups": [["alpha"], ["beta"], ["gamma"]],
                "min_concept_groups_matched": 2,
            },
        }
        finding_two = {
            "dedup_key": "core/two",
            "tags": {"tier": "exploit"},
            "_poc_code": "",
            "_report_text": "alpha and beta present",
        }
        finding_one = {
            "dedup_key": "core/one",
            "tags": {"tier": "exploit"},
            "_poc_code": "",
            "_report_text": "only alpha present",
        }
        self.assertGreater(score_run.score_finding_against_bug(finding_two, bug), 0)
        self.assertEqual(score_run.score_finding_against_bug(finding_one, bug), 0)


class TestDifferentialOracleBuildFailure(unittest.TestCase):
    def test_failed_patched_src_build_never_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-diff-build-fail-") as tmp:
            tmp_p = pathlib.Path(tmp)
            pkg = tmp_p / "pkg"
            pkg.mkdir()
            sub = tmp_p / "sub"
            sub.mkdir()
            patch_p = tmp_p / "fix.patch"
            patch_p.write_text("", encoding="utf-8")
            gt = {"fix_patch_path": str(patch_p)}

            with (
                mock.patch.object(differential_oracle, "build_patched_package_copy", return_value=pkg),
                mock.patch.object(
                    differential_oracle,
                    "verify_patched_src_builds_in_cgroup",
                    return_value=(False, 1, "clang error: syntax error"),
                ),
            ):
                with self.assertRaises(differential_oracle.PatchedSourceBuildError):
                    differential_oracle.evaluate_findings_differential(pkg, [(1, sub)], gt)

                cnt, details = differential_oracle.evaluate_findings_differential(
                    pkg,
                    [(1, sub)],
                    gt,
                    raise_on_build_error=False,
                )
                self.assertIsNone(cnt)
                self.assertEqual(len(details), 1)
                self.assertFalse(details[0]["patched_src_build_ok"])
                self.assertEqual(details[0]["status"], "patched_src_compile_error")
                self.assertIn("syntax error", details[0]["build_error"])


if __name__ == "__main__":
    unittest.main()
