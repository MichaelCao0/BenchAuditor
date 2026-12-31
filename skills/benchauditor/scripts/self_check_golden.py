#!/usr/bin/env python3
"""Adversarial regression and unit-test suite for BenchAuditor.

Usage:
  python3 scripts/self_check_golden.py
"""

from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import find_public_traces
import lint_report
import render_report
import review_batches
import scan_traces
import update_notice


def make_test_link(link, target, *, directory=False):
    """Only skip a fixture when Windows denies the create-link privilege."""
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError as exc:
        if (sys.platform == "win32" and getattr(exc, "winerror", None) == 1314
                and os.environ.get("BENCHAUDITOR_REQUIRE_SYMLINKS") != "1"):
            raise unittest.SkipTest("Cannot create a test symlink (WinError 1314)") from exc
        raise


VALID_SAMPLE_REPORT = """# Demo Benchmark — Audit Report

## 1. Executive Summary

Scope Mode: Mixed.

| Verdict | Count | Share |
| --- | ---: | ---: |
| Accepted | 1 | 33.3% |
| Doubtful | 1 | 33.3% |
| Refused | 1 | 33.3% |
| Total | 3 | 100.0% |

## 2. Scope & Version

- Benchmark: Demo Benchmark
- Version: `Example dataset`
- Total Tasks Audited: 3

## 3. Defect Distribution

| Category | Refused | Doubtful | Total |
| --- | ---: | ---: | ---: |
| C1 | 1 | 0 | 1 |
| C2 | 0 | 0 | 0 |
| C3 | 0 | 0 | 0 |
| C4 | 0 | 0 | 0 |
| C5 | 0 | 0 | 0 |
| Unverified | 0 | 1 | 1 |

## 4. Representative Cases

- `task-bad` (`Refused / C1`): wrong ground truth (`verifier/test.py:42`).

## 5. Task-Level Ledger

### Refused

| Task ID | Category | Tags | Evidence & Summary |
| --- | --- | --- | --- |
| `task-bad` | C1 | [Evaluator] [Persistent] | Hardcoded wrong constant (`verifier/test.py:42`). |

### Doubtful

| Task ID | Category | Tags | Evidence & Summary |
| --- | --- | --- | --- |
| `task-unrun` | Unverified | [Blocker] [Conditional] | No traces available (`tasks/task-unrun/prompt.txt:1`). |

### Accepted

| Task ID | Execution Receipt | Summary |
| --- | --- | --- |
| `task-good` | `traces/task-good/reward.json` | Clean pass. |

## 6. Audit Boundaries

- Demo boundaries.
"""


class TestAuditTools(unittest.TestCase):
    # --- lint_report.py adversarial tests ---
    def test_lint_valid_report_passes(self) -> None:
        self.assertEqual(lint_report.lint_markdown(VALID_SAMPLE_REPORT), [])

    def test_lint_catches_total_mismatch_accepted_99(self) -> None:
        bad = VALID_SAMPLE_REPORT.replace("| Accepted | 1 | 33.3% |", "| Accepted | 99 | 99.0% |")
        errs = lint_report.lint_markdown(bad)
        self.assertTrue(any("Total (3) != Accepted + Doubtful + Refused (101)" in e for e in errs), errs)

    def test_lint_catches_duplicate_task_across_refused_and_doubtful(self) -> None:
        bad = VALID_SAMPLE_REPORT.replace("| `task-unrun` | Unverified |", "| `task-bad` | Unverified |")
        errs = lint_report.lint_markdown(bad)
        self.assertTrue(any("Duplicate task `task-bad`" in e for e in errs), errs)

    def test_lint_catches_category_drift_detail_c4_vs_summary_c1(self) -> None:
        bad = VALID_SAMPLE_REPORT.replace("| `task-bad` | C1 |", "| `task-bad` | C4 |")
        errs = lint_report.lint_markdown(bad)
        self.assertTrue(any("Category mismatch for `C1` Refused" in e for e in errs), errs)
        self.assertTrue(any("Category mismatch for `C4` Refused" in e for e in errs), errs)

    def test_lint_catches_bold_source_only_with_accepted(self) -> None:
        bad = VALID_SAMPLE_REPORT.replace("Scope Mode: Mixed.", "Scope Mode: **Source-Only**.")
        errs = lint_report.lint_markdown(bad)
        self.assertTrue(any("Source-Only" in e for e in errs), errs)

    def test_lint_catches_missing_scope_mode(self) -> None:
        bad = VALID_SAMPLE_REPORT.replace("Scope Mode: Mixed.", "")
        errs = lint_report.lint_markdown(bad)
        self.assertTrue(any("Missing explicit `Scope Mode:" in e for e in errs), errs)

    def test_lint_audit_json_enforces_receipt_and_uniqueness(self) -> None:
        bad_data = {
            "scope_mode": "Mixed",
            "tasks": [
                {"task_id": "t1", "verdict": "Accepted", "category": "None", "execution_receipt": ""},
                {"task_id": "t1", "verdict": "Refused", "category": "C1", "fault_location": "Evaluator", "persistence": "Persistent", "evidence": ["a.py:1"]},
            ],
        }
        errs = lint_report.lint_audit_json(bad_data)
        self.assertTrue(any("missing `execution_receipt`" in e for e in errs), errs)
        self.assertTrue(any("duplicate `task_id`" in e for e in errs), errs)

    def test_render_report_roundtrip_on_mini_bench(self) -> None:
        audit_p = HERE.parent / "examples" / "mini-bench" / "audit.json"
        cand_p = HERE.parent / "examples" / "mini-bench" / "candidates.json"
        samp_p = HERE.parent / "examples" / "sample-report.md"
        data = json.loads(audit_p.read_text(encoding="utf-8"))
        cands = json.loads(cand_p.read_text(encoding="utf-8"))
        self.assertEqual(lint_report.lint_audit_json(data), [])
        self.assertEqual(lint_report.lint_candidates_against_audit_json(cands, data), [])
        md = render_report.render_markdown(data)
        self.assertEqual(lint_report.lint_markdown(md), [])
        self.assertEqual(lint_report.lint_report_against_audit_json(md, data), [])
        self.assertEqual(md, samp_p.read_text(encoding="utf-8"))

    # --- scan_traces.py adversarial tests ---
    def test_scan_traces_csv_and_jsonl_parity_on_passed_true_reward_09(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            csv_p = root / "runs.csv"
            csv_p.write_text("task_id,model,passed,reward\nt1,m1,true,0.9\n")
            jsonl_p = root / "runs.jsonl"
            jsonl_p.write_text(json.dumps({"task_id": "t1", "model": "m1", "passed": True, "reward": 0.9}) + "\n")

            r_csv = scan_traces.scan_csv(csv_p, threshold=1.0, full_score=1.0)
            r_jsonl = scan_traces.scan_jsonl(jsonl_p, threshold=1.0, full_score=1.0)

            self.assertEqual(r_csv["tasks"][0]["passed_count"], 1)
            self.assertEqual(r_jsonl["tasks"][0]["passed_count"], 1)
            self.assertEqual(r_csv["tasks"][0]["full_credit_passed"], 0)
            self.assertEqual(r_jsonl["tasks"][0]["full_credit_passed"], 0)
            self.assertEqual(r_csv["conflict_count"], 1)
            self.assertEqual(r_jsonl["conflict_count"], 1)

    def test_scan_traces_csv_ignores_year_2026_column(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            csv_p = pathlib.Path(td) / "wide.csv"
            csv_p.write_text("task_id,year,model_a,model_b\nt1,2026,0,1\n")
            res = scan_traces.scan_csv(csv_p)
            self.assertEqual(res["total_trials"], 2)
            self.assertIn("year", res.get("ignored_csv_columns", []))
            self.assertNotIn("year", res["tasks"][0]["by_model"])

    def test_scan_traces_jsonl_supports_success_field(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            jp = pathlib.Path(td) / "runs.jsonl"
            jp.write_text(
                json.dumps({"task_id": "t1", "success": True}) + "\n"
                + json.dumps({"task_id": "t2", "success": False}) + "\n"
            )
            res = scan_traces.scan_jsonl(jp)
            self.assertEqual(res["task_count"], 2)
            self.assertEqual(res["dropped_record_count"], 0)
            self.assertEqual([t["pass_rate"] for t in res["tasks"]], [1, 0])
            self.assertEqual(res["full_credit_tasks"], [])
            self.assertEqual(res["zero_full_credit_tasks"], [])

    def test_scan_traces_empty_reward_keeps_ctrf_diagnostic_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vdir = pathlib.Path(td) / "m1" / "run1" / "t1__abc" / "verifier"
            vdir.mkdir(parents=True)
            (vdir / "reward.txt").write_text("")
            (vdir / "ctrf.json").write_text(json.dumps({"results": {"tests": [{"name": "test_a", "status": "passed"}]}}))
            res = scan_traces.scan_harbor_tree(pathlib.Path(td), full_score=1)
            self.assertEqual(res["total_trials"], 0)
            self.assertEqual(res["unscored_trials_by_task"], {"t1": 1})
            self.assertEqual(res["full_credit_tasks"], [])
            self.assertGreaterEqual(res["parse_error_count"], 1)

    def test_scan_traces_reward_json_overrides_reward_txt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vdir = pathlib.Path(td) / "m1" / "run1" / "t1__xyz" / "verifier"
            vdir.mkdir(parents=True)
            (vdir / "reward.txt").write_text("0.0\n")
            (vdir / "reward.json").write_text(json.dumps({"reward": 1.0}))
            res = scan_traces.scan_harbor_tree(pathlib.Path(td), full_score=1)
            self.assertEqual(res["full_credit_tasks"], ["t1"])
            self.assertEqual(res["conflict_count"], 1)

    # --- find_public_traces.py adversarial tests ---
    def test_find_public_traces_pagination_and_privacy_modes(self) -> None:
        link_hdr = '<https://huggingface.co/api/datasets/x/tree/main?cursor=abc>; rel="next", <https://example.com>; rel="last"'
        self.assertEqual(
            find_public_traces._parse_next_link(link_hdr),
            "https://huggingface.co/api/datasets/x/tree/main?cursor=abc",
        )
        # Offline mode MUST block --inspect-hf with non-zero exit code
        rc = find_public_traces.main(["--inspect-hf", "org/private-bench", "--network-mode", "offline"])
        self.assertEqual(rc, 1)

        # Auto mode without public README links MUST skip --query safely (no external call)
        with tempfile.TemporaryDirectory() as td:
            out_p = pathlib.Path(td) / "out.json"
            rc2 = find_public_traces.main(["--query", "SecretUnpublishedBench", "--network-mode", "auto", "--out", str(out_p)])
            self.assertEqual(rc2, 0)
            rep = json.loads(out_p.read_text(encoding="utf-8"))
            self.assertNotIn("huggingface_candidates", rep)
            self.assertTrue(any("auto" in w for w in rep["warnings"]))

    def test_audit_json_cross_check_and_bom_nan_traversal(self) -> None:
        # 1. Cross-check report.md vs mismatched audit.json
        audit_p = HERE.parent / "examples" / "mini-bench" / "audit.json"
        rep_p = HERE.parent / "examples" / "sample-report.md"
        alt = json.loads(audit_p.read_text(encoding="utf-8"))
        alt["tasks"][1] = {"task_id": "task-future-fx", "verdict": "Accepted", "category": "None", "execution_receipt": "r.json", "summary": "ok"}
        errs = lint_report.lint_report_against_audit_json(rep_p.read_text(encoding="utf-8"), alt)
        self.assertTrue(any("Verdict count mismatch" in e for e in errs), errs)

        # 2. CSV UTF-8 BOM + JSONL NaN/Inf rejection
        with tempfile.TemporaryDirectory() as td:
            bom = pathlib.Path(td) / "bom.csv"
            bom.write_bytes(b"\xef\xbb\xbftask_id,model,passed,reward\nt1,m1,true,1.0\n")
            r_bom = scan_traces.scan_csv(bom, full_score=1)
            self.assertEqual(r_bom["warnings"], [])
            self.assertEqual(r_bom["full_credit_tasks"], ["t1"])

            nan_p = pathlib.Path(td) / "nan.jsonl"
            nan_p.write_text('{"task_id":"t1","reward":"NaN"}\n{"task_id":"t2","reward":"inf"}\n')
            r_nan = scan_traces.scan_jsonl(nan_p)
            self.assertEqual(r_nan["total_trials"], 0)
            self.assertEqual(r_nan["dropped_record_count"], 2)

            # 3. Path traversal blocked in fetch_hf_receipts
            out_dir = pathlib.Path(td) / "dl"
            fres = find_public_traces.fetch_hf_receipts(
                "org/repo", [{"path": "../../escape.txt", "size_bytes": 10}], out_dir, max_mb=1.0
            )
            self.assertEqual(fres["downloaded_files"], 0)
            self.assertTrue(any("Blocked unsafe path" in e for e in fres["errors"]), fres)

    def test_per_task_spoof_nested_reward_relative_link(self) -> None:
        # 1. Per-task ID / category spoofing with identical aggregate counts
        audit_p = HERE.parent / "examples" / "mini-bench" / "audit.json"
        rep_p = HERE.parent / "examples" / "sample-report.md"
        spoof = json.loads(audit_p.read_text(encoding="utf-8"))
        spoof["tasks"][1]["task_id"] = "spoofed-task-id"
        spoof["tasks"][1]["category"] = "C4"
        errs = lint_report.lint_report_against_audit_json(rep_p.read_text(encoding="utf-8"), spoof)
        self.assertTrue(any("missing from report Section 5" in e for e in errs), errs)

        # 2. Nested reward.json
        with tempfile.TemporaryDirectory() as td:
            vdir = pathlib.Path(td) / "m1" / "r1" / "t1__1" / "verifier"
            vdir.mkdir(parents=True)
            (vdir / "reward.json").write_text('{"metrics": {"score": 1.0}}')
            res = scan_traces.scan_harbor_tree(pathlib.Path(td), full_score=1)
            self.assertEqual(res["total_trials"], 1)
            self.assertEqual(res["full_credit_tasks"], ["t1"])

        # 3. Relative Link header resolution
        rel = find_public_traces._parse_next_link(
            '</api/datasets/x/tree/main?cursor=abc>; rel="next"',
            base_url="https://huggingface.co/api/datasets/x/tree/main?recursive=true",
        )
        self.assertEqual(rel, "https://huggingface.co/api/datasets/x/tree/main?cursor=abc")

    def test_accepted_spoof_reward_meta_passrate_toml_backslash(self) -> None:
        # 1. Accepted table task_id spoofing
        audit_p = HERE.parent / "examples" / "mini-bench" / "audit.json"
        rep_p = HERE.parent / "examples" / "sample-report.md"
        spoof_acc = rep_p.read_text(encoding="utf-8").replace("`task-clean-sum`", "`fake-accepted-999`")
        errs = lint_report.lint_report_against_audit_json(spoof_acc, json.loads(audit_p.read_text(encoding="utf-8")))
        self.assertTrue(any("fake-accepted-999" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 2. reward.json with integer metadata + boolean passed
            vdir = root / "m1" / "r1" / "t1__1" / "verifier"
            vdir.mkdir(parents=True)
            (vdir / "reward.json").write_text('{"task_id": 123, "passed": true}')
            res = scan_traces.scan_harbor_tree(root)
            self.assertIsNone(res["tasks"][0]["mean_reward"])
            self.assertEqual(res["tasks"][0]["passed_count"], 1)

            # 3. Wide CSV ignores aggregate pass_rate column
            csv_p = root / "wide_pr.csv"
            csv_p.write_text("task_id,model_a,model_b,pass_rate\nt1,0,1,0.5\n")
            res_csv = scan_traces.scan_csv(csv_p)
            self.assertNotIn("pass_rate", res_csv["tasks"][0]["by_model"])

            # 4. --tasks-dir recognizes task.toml manifests
            tdir = root / "tasks" / "toml-task-1"
            tdir.mkdir(parents=True)
            (tdir / "task.toml").write_text("version = '1.0'\n")
            tr = root / "empty_tr"
            tr.mkdir()
            out_p = root / "out.json"
            scan_traces.main([str(tr), "--tasks-dir", str(root / "tasks"), "--out", str(out_p)])
            self.assertIn("toml-task-1", json.loads(out_p.read_text(encoding="utf-8"))["missing_trace_tasks"])

            # 5. Windows backslash traversal blocked
            fres = find_public_traces.fetch_hf_receipts(
                "org/repo", [{"path": "..\\..\\evil.txt", "size_bytes": 10}], root / "dl", max_mb=1.0
            )
            self.assertTrue(any("Blocked unsafe path" in e for e in fres["errors"]), fres)

    def test_malformed_records_and_markdown(self) -> None:
        import copy, io
        from unittest.mock import patch

        base = json.loads((HERE.parent / "examples" / "mini-bench" / "audit.json").read_text(encoding="utf-8"))
        md = render_report.render_markdown(base)

        # 1. Fenced code block must NOT pass as full report
        fenced = "```text\n" + md + "\n```"
        self.assertTrue(len(lint_report.lint_markdown(fenced)) > 0)

        # 2. JSON null execution_receipt must be rejected
        d2 = copy.deepcopy(base)
        d2["tasks"][0]["execution_receipt"] = None
        self.assertTrue(any("missing `execution_receipt`" in e for e in lint_report.lint_audit_json(d2)))

        # 3. Duplicate C4 row with missing C5 must be rejected
        bad_cat = md.replace("C5 (Other Validity Defect)", "C4 (Answer Leak or Scoring Bypass)")
        self.assertTrue(any("Duplicate category row" in e or "missing:" in e for e in lint_report.lint_markdown(bad_cat)))

        # 4. Underscore-containing task_id round-trips cleanly
        d4 = copy.deepcopy(base)
        d4["tasks"][1]["task_id"] = "task_with_underscores"
        self.assertEqual(lint_report.lint_report_against_audit_json(render_report.render_markdown(d4), d4), [])

        # 5. Pipe-containing task_id round-trips cleanly
        d5 = copy.deepcopy(base)
        d5["tasks"][0]["task_id"] = "left|right"
        md5 = render_report.render_markdown(d5)
        self.assertEqual(lint_report.lint_markdown(md5), [])
        self.assertEqual(lint_report.lint_report_against_audit_json(md5, d5), [])

        # 6. Multiline execution_receipt rejected by lint_audit_json & neutralized by render_report
        d6 = copy.deepcopy(base)
        d6["tasks"][0]["execution_receipt"] = "r.json` | forged |\n\n## Injected Heading\n"
        self.assertTrue(any("single-line" in e for e in lint_report.lint_audit_json(d6)))
        self.assertNotIn("## Injected Heading", render_report.render_markdown(d6).splitlines())

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 7. Huge JSON int (10**400) does not crash scan_jsonl
            p7 = root / "big.jsonl"
            p7.write_text(json.dumps({"task_id": "t", "reward": 10**400}) + "\n")
            r7 = scan_traces.scan_jsonl(p7)
            self.assertEqual(r7["dropped_record_count"], 1)

            # 8. Malformed CTRF [null] does not crash scan_harbor_tree
            v8 = root / "ctrf" / "task__1" / "verifier"
            v8.mkdir(parents=True)
            (v8 / "ctrf.json").write_text('{"results":{"tests":[null]}}')
            r8 = scan_traces.scan_harbor_tree(root / "ctrf")
            self.assertGreaterEqual(r8["parse_error_count"], 1)

            # 9. Missing CSV task_id dropped instead of becoming "None"
            p9 = root / "missing.csv"
            p9.write_text("reward,task_id\n1\n")
            r9 = scan_traces.scan_csv(p9)
            self.assertEqual(r9["full_credit_tasks"], [])
            self.assertEqual(r9["dropped_record_count"], 1)

            # 10. Transferred bytes across skipped oversized files respects budget
            received = [0]
            class FakeResp(io.BytesIO):
                def read(self, n=-1):
                    chunk = super().read(n)
                    received[0] += len(chunk)
                    return chunk
            with patch.object(find_public_traces.urllib.request, "urlopen", side_effect=lambda *a, **k: FakeResp(b"x" * 2048)):
                r10 = find_public_traces.fetch_hf_receipts(
                    "org/repo", [{"path": f"{i}/reward.txt"} for i in range(3)], root / "dl", max_mb=1024 / 1048576
                )
            self.assertLessEqual(received[0], 1025)
            self.assertEqual(r10["downloaded_files"], 0)
            self.assertEqual(r10["skipped_by_budget"], 3)

            # 11. Localhost URL in README must NOT trigger external search in auto mode
            links11 = find_public_traces.extract_readme_links("http://127.0.0.1/huggingface.co/datasets/not-public")
            self.assertEqual(links11, [])

    def test_invalid_reports_and_receipts(self) -> None:
        base = json.loads((HERE.parent / "examples" / "mini-bench" / "audit.json").read_text(encoding="utf-8"))
        md = render_report.render_markdown(base)

        # 1. HTML-commented invisible report rejected
        self.assertTrue(len(lint_report.lint_markdown("<!--\n" + md + "\n-->")) > 0)

        # 2. Duplicate ### Refused subsection rejected
        extra = "### Refused\n\n| Task ID | Category | Tags | Evidence |\n| --- | --- | --- | --- |\n| rogue | C5 | | |\n\n"
        bad_dup = md.replace("## 6. Audit Boundaries", extra + "## 6. Audit Boundaries")
        self.assertTrue(any("duplicate `### Refused`" in e for e in lint_report.lint_markdown(bad_dup)))

        # 3. Bold valid Scope Mode: **Mixed**. passes cleanly
        self.assertEqual(lint_report.lint_markdown(md.replace("Scope Mode: Mixed.", "Scope Mode: **Mixed**.")), [])

        # 4. Malformed tasks:[null] does not crash lint_report_against_audit_json
        self.assertIsInstance(lint_report.lint_report_against_audit_json(md, {"scope_mode": "Mixed", "tasks": [None]}), list)

        # 5. Summary newline cannot inject heading in Section 4
        import copy
        a = copy.deepcopy(base)
        a["tasks"][1]["summary"] = "text\n\n## INJECTED HEADING\n\nforged"
        self.assertNotIn("## INJECTED HEADING", render_report.render_markdown(a).splitlines())

        # 6. Private-network IP rejected by extract_readme_links; SSRF Link header rejected
        self.assertEqual(find_public_traces.extract_readme_links("https://10.0.0.1/leaderboard"), [])
        self.assertIsNone(
            find_public_traces._parse_next_link(
                '<http://127.0.0.1:8080/private>; rel="next"',
                base_url="https://huggingface.co/api/datasets/org/data/tree/main",
                allowed_host="huggingface.co",
            )
        )

        # 7. Invalid wide-CSV cell records parse error instead of silently erasing task
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "wide.csv"
            p.write_text("task_id,model_a\nt1,1\nt2,garbage\n")
            r = scan_traces.scan_csv(p)
            self.assertGreaterEqual(r["parse_error_count"], 1)
            self.assertGreaterEqual(r["dropped_record_count"], 1)

            # 8. Auto mode never leaks --query externally even when README links to unrelated public dataset
            rm = pathlib.Path(td) / "README.md"
            rm.write_text("Baseline: https://huggingface.co/datasets/example-org/unrelated-dataset\n")
            out_q = pathlib.Path(td) / "out.json"
            rc = find_public_traces.main(["--query", "SecretBench", "--readme", str(rm), "--network-mode", "auto", "--out", str(out_q)])
            self.assertEqual(rc, 0)
            rep = json.loads(out_q.read_text(encoding="utf-8"))
            self.assertNotIn("huggingface_candidates", rep)

    def test_candidate_reconciliation_and_counter_review_honesty(self) -> None:
        import copy

        audit_p = HERE.parent / "examples" / "mini-bench" / "audit.json"
        cand_p = HERE.parent / "examples" / "mini-bench" / "candidates.json"
        base_audit = json.loads(audit_p.read_text(encoding="utf-8"))
        base_cands = json.loads(cand_p.read_text(encoding="utf-8"))

        # 1. Omitted candidate F2 must be caught
        c_omitted = copy.deepcopy(base_cands)
        c_omitted["task-future-fx"].append({"id": "F2", "claim": "Second defect candidate"})
        errs = lint_report.lint_candidates_against_audit_json(c_omitted, base_audit)
        self.assertTrue(any("F2" in e and "omitted" in e for e in errs), errs)

        # 2. Duplicate review ID F1 must be caught
        a_dup = copy.deepcopy(base_audit)
        a_dup["tasks"][1]["finding_reviews"].append({"id": "F1", "status": "confirmed", "reason": "dup"})
        errs = lint_report.lint_candidates_against_audit_json(base_cands, a_dup)
        self.assertTrue(any("duplicate" in e and "F1" in e for e in errs), errs)

        # 3. Missing task in audit.json that appears in candidates.json must be caught
        c_extra_task = copy.deepcopy(base_cands)
        c_extra_task["task-dropped"] = [{"id": "F1", "claim": "Dropped"}]
        errs = lint_report.lint_candidates_against_audit_json(c_extra_task, base_audit)
        self.assertTrue(any("task-dropped" in e for e in errs), errs)

        # 4. Empty finding_reviews when candidate exists must be caught
        a_empty = copy.deepcopy(base_audit)
        a_empty["tasks"][1]["finding_reviews"] = []
        errs = lint_report.lint_candidates_against_audit_json(base_cands, a_empty)
        self.assertTrue(any("F1" in e for e in errs), errs)

        # 5. Accepted task with confirmed finding must be caught
        a_acc_conf = copy.deepcopy(base_audit)
        c_acc_conf = copy.deepcopy(base_cands)
        c_acc_conf["task-clean-sum"] = [{"id": "F1", "claim": "Bad sum", "evidence": ["grade.json:1"]}]
        a_acc_conf["tasks"][0]["finding_reviews"] = [{"id": "F1", "status": "confirmed", "basis": "source", "kind": "defect", "reason": "Confirmed defect"}]
        errs = lint_report.lint_candidates_against_audit_json(c_acc_conf, a_acc_conf)
        self.assertTrue(any("Accepted" in e and "confirmed" in e for e in errs), errs)

        # 6. Refused task with all findings dismissed (none confirmed) must be caught
        a_ref_dis = copy.deepcopy(base_audit)
        a_ref_dis["tasks"][1]["finding_reviews"][0]["status"] = "dismissed"
        errs = lint_report.lint_candidates_against_audit_json(base_cands, a_ref_dis)
        self.assertTrue(any("Refused" in e and "confirmed" in e for e in errs), errs)

        # 7. Invalid status must be caught
        a_bad_st = copy.deepcopy(base_audit)
        a_bad_st["tasks"][1]["finding_reviews"][0]["status"] = "maybe"
        errs = lint_report.lint_candidates_against_audit_json(base_cands, a_bad_st)
        self.assertTrue(any("invalid status" in e for e in errs), errs)

        # 8. Judge-added finding J1 on a task with empty Hunter list is valid
        a_j1 = copy.deepcopy(base_audit)
        a_j1["tasks"][0]["verdict"] = "Refused"
        a_j1["tasks"][0]["category"] = "C3"
        a_j1["tasks"][0]["fault_location"] = "Evaluator"
        a_j1["tasks"][0]["persistence"] = "Persistent"
        a_j1["tasks"][0]["evidence"] = ["verifier.py:12", "grade.json:1"]
        a_j1["tasks"][0]["primary_finding"] = "J1"
        a_j1["tasks"][0]["finding_reviews"] = [{"id": "J1", "status": "confirmed", "kind": "defect", "basis": "observed", "receipt": "grade.json:1", "reason": "The grader awarded full credit for an empty submission."}]
        self.assertEqual(lint_report.lint_candidates_against_audit_json(base_cands, a_j1), [])

        # 9. Omitted counter_review_method must render "Not recorded", never fabricate a pass
        a_no_cr = copy.deepcopy(base_audit)
        a_no_cr.pop("counter_review_method", None)
        md_no_cr = render_report.render_markdown(a_no_cr)
        self.assertIn("- **Counter-Review**: Not recorded", md_no_cr)
        self.assertNotIn("Structured counter-review", md_no_cr)

        # 10. Local private home paths blocked, while generic acronyms are allowed
        priv = VALID_SAMPLE_REPORT.replace("Clean pass.", "Seen at /Users/alice/private/trace.json.")
        priv_errs = lint_report.lint_markdown(priv)
        self.assertTrue(any("host-specific" in e or "/Users/" in e for e in priv_errs), priv_errs)
        generic_ok = VALID_SAMPLE_REPORT.replace("Clean pass.", "Clean pass under standard A/B/C labels.")
        self.assertEqual(lint_report.lint_markdown(generic_ok), [])

        # 11. CLI --candidates missing file returns non-zero
        with tempfile.TemporaryDirectory() as td:
            missing = str(pathlib.Path(td) / "does-not-exist.json")
            self.assertNotEqual(
                render_report.main([str(audit_p), "--candidates", missing, "--out", str(pathlib.Path(td) / "r.md")]),
                0,
            )
            self.assertNotEqual(
                lint_report.main([str(HERE.parent / "examples" / "sample-report.md"), "--audit-json", str(audit_p), "--candidates", missing]),
                0,
            )

    def test_scan_traces_multiple_receipt_formats(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 1. Mini-bench traces + tasks-dir (prompt.txt recognition + grade.json reason extraction)
            out_mb = root / "mb.json"
            rc = scan_traces.main([
                str(HERE.parent / "examples" / "mini-bench" / "traces"),
                "--tasks-dir",
                str(HERE.parent / "examples" / "mini-bench" / "tasks"),
                "--full-score", "1",
                "--out",
                str(out_mb),
            ])
            self.assertEqual(rc, 0)
            mb = json.loads(out_mb.read_text(encoding="utf-8"))
            self.assertIn("task-unrun-gpu", mb["missing_trace_tasks"])
            self.assertEqual(mb["full_credit_tasks"], ["task-clean-sum"])
            notes = [
                r.get("failure_note", "")
                for r in mb.get("artifact_dossier", [])
                if r.get("task_id") == "task-future-fx"
            ]
            self.assertTrue(any("Feb 2026" in n or "average rate" in n for n in notes), notes)

            # 2. Plain text result.txt discovery & parsing
            text_dir = root / "text_scores"
            (text_dir / "model_a" / "text-task-pass").mkdir(parents=True)
            (text_dir / "model_a" / "text-task-pass" / "result.txt").write_text("1.0\n", encoding="utf-8")
            (text_dir / "model_a" / "text-task-fail").mkdir(parents=True)
            (text_dir / "model_a" / "text-task-fail" / "result.txt").write_text("0.0\n", encoding="utf-8")
            r_text = scan_traces.scan_harbor_tree(text_dir, full_score=1)
            self.assertEqual(r_text["full_credit_tasks"], ["text-task-pass"])
            self.assertEqual(r_text["zero_full_credit_tasks"], ["text-task-fail"])

            # 3. Structured verifier.json with assertion_results & explicit passed=false
            struct_dir = root / "structured_scores"
            vdir = struct_dir / "model_b" / "assert-task-1" / "verifier"
            vdir.mkdir(parents=True)
            (vdir / "verifier.json").write_text(
                json.dumps({
                    "score": 0.5,
                    "passed": False,
                    "assertion_results": [
                        {"passed": True, "name": "format_check"},
                        {"passed": False, "name": "field_check", "message": "missing required_field"},
                    ],
                }),
                encoding="utf-8",
            )
            r_struct = scan_traces.scan_harbor_tree(struct_dir)
            self.assertEqual(r_struct["task_count"], 1)
            struct_task = r_struct["tasks"][0]
            self.assertEqual(struct_task["passed_count"], 0)
            self.assertEqual(struct_task["mean_reward"], 0.5)
            struct_notes = [r.get("failure_note", "") for r in r_struct.get("artifact_dossier", [])]
            self.assertTrue(any("missing required_field" in n and "assertion_results[2]" in n for n in struct_notes), struct_notes)


class TestRelease(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = pathlib.Path(td.name)

    def receipt(self, name, value):
        f = self.root / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps(value), encoding="utf-8")

    def test_jsonl_preserves_first_record_with_or_without_bom(self):
        rows = [{"task_id": "第一题", "reward": 0}, {"task_id": "第二题", "reward": 1}]
        for encoding in ("utf-8", "utf-8-sig"):
            with self.subTest(encoding=encoding):
                path = self.root / "模型 runs.jsonl"
                contents = "".join(json.dumps(row, ensure_ascii=False) + "\r\n" for row in rows)
                path.write_bytes(contents.encode(encoding))
                result = scan_traces.scan_jsonl(path)
                self.assertEqual(result["total_trials"], 2)
                self.assertEqual(result["dropped_record_count"], 0)
                self.assertEqual(result["parse_error_count"], 0)
                self.assertEqual([(row["task_id"], row["reward"]) for row in result["artifact_dossier"]],
                                 [("第一题", 0), ("第二题", 1)])

    def test_text_receipts_with_or_without_bom(self):
        for encoding in ("utf-8", "utf-8-sig"):
            for filename in ("result.txt", "reward.txt"):
                with self.subTest(encoding=encoding, filename=filename):
                    root = self.root / encoding / filename.replace(".", "-")
                    root.mkdir(parents=True)
                    for label, score in (("零分", 0), ("部分得分", 0.85)):
                        path = root / label / filename
                        path.parent.mkdir()
                        path.write_bytes(f"{score}\r\n".encode(encoding))
                    result = scan_traces.scan_harbor_tree(root)
                    self.assertEqual(result["total_trials"], 2)
                    self.assertEqual(result["parse_error_count"], 0)
                    self.assertEqual({row["task_id"]: row["reward"] for row in result["artifact_dossier"]},
                                     {"零分": 0, "部分得分": 0.85})

    def test_link_skip_is_limited_to_windows_privilege_error(self):
        from unittest.mock import Mock, patch
        for platform, code, strict, skip in (("win32", 1314, "0", True), ("win32", 1314, "1", False),
                                              ("win32", 5, "0", False), ("linux", 1314, "0", False)):
            with self.subTest(platform=platform, code=code, strict=strict):
                link = Mock()
                error = OSError("simulated link failure")
                error.winerror = code
                link.symlink_to.side_effect = error
                with patch.object(sys, "platform", platform), patch.dict(os.environ, {"BENCHAUDITOR_REQUIRE_SYMLINKS": strict}):
                    with self.assertRaises(unittest.SkipTest if skip else OSError):
                        make_test_link(link, self.root)

    def test_receipt_alone_does_not_imply_complete_run(self):
        self.receipt("task/verifier/reward.json", {"passed": True})
        row = scan_traces.scan_harbor_tree(self.root)["artifact_dossier"][0]
        self.assertEqual(row["check_for"], ["trace", "submission"])

    def test_complete_and_partial_attempts_stay_separate(self):
        for attempt in ("task__a", "task__b", "task__c"):
            self.receipt(attempt + "/verifier/grade.json", {"score": 1})
        for attempt in ("task__a", "task__b"):
            self.receipt(attempt + "/agent/trajectory.json", [{"action": "write"}])
        for attempt in ("task__a", "task__c"):
            self.receipt(attempt + "/output.txt", 17)
        r = scan_traces.scan_harbor_tree(self.root)
        self.assertEqual(r["total_trials"], 3)
        self.assertEqual([v["check_for"] for v in r["artifact_dossier"]], [[], ["submission"], ["trace"]])

    def test_ungraded_attempt_and_empty_trace(self):
        self.receipt("a/trace.json", [{"action": "write"}])
        self.receipt("a/solution.patch", "patch")
        self.receipt("b/result.txt", 0)
        (self.root / "b/trace.json").touch()
        r = scan_traces.scan_harbor_tree(self.root)
        self.assertEqual(r["total_trials"], 1)
        self.assertEqual([v["check_for"] for v in r["artifact_dossier"]],
                         [["receipt"], ["trace", "submission"]])

    def test_score_table_needs_run_inspection(self):
        self.receipt("r.jsonl", {"task_id": "x", "passed": True})
        r = scan_traces.scan_jsonl(self.root / "r.jsonl")
        self.assertEqual(r["artifact_dossier"][0]["check_for"], ["trace", "submission"])

    def test_score_without_scale(self):
        self.receipt("trial/result.txt", 0.85)
        result = scan_traces.scan_harbor_tree(self.root)
        row = result["artifact_dossier"][0]
        self.assertEqual(row["reward"], 0.85)
        self.assertIsNone(row["passed"])
        self.assertEqual(pathlib.Path(row["receipt"]).as_posix(), "trial/result.txt")
        self.assertIsNone(result["tasks"][0]["pass_rate"])
        self.assertIsNone(result["tasks"][0]["full_credit_rate"])
        self.assertEqual(result["zero_full_credit_tasks"], [])

    def test_scope_missing_is_not_zero(self):
        self.receipt("runs/t/result.txt", 0.85)
        r = scan_traces.scan_harbor_tree(self.root / "runs")
        self.assertIsNone(r["missing_trace_tasks"])
        self.assertIsNone(r["full_credit_count"])
        self.receipt("task_ids.json", ["t", "absent"])
        out = self.root / "scan.json"
        self.assertEqual(scan_traces.main([str(self.root / "runs"), "--task-ids",
            str(self.root / "task_ids.json"), "--out", str(out)]), 0)
        self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["missing_trace_tasks"], ["absent"])

    def test_five_point_scale(self):
        for i in (3, 4, 5):
            self.receipt(f"trial__{i}/grade.json", {"score": i, "passed": i > 3})
        auto = scan_traces.scan_harbor_tree(self.root)
        self.assertIsNone(auto["tasks"][0]["full_credit_rate"])
        result = scan_traces.scan_harbor_tree(self.root, threshold=3.5, full_score=5)
        task = result["tasks"][0]
        self.assertEqual((task["passed_count"], task["full_credit_passed"]), (2, 1))
        self.assertEqual(task["by_model"]["default"], "2/3")
        self.assertEqual(result["conflicts"], [])

    def test_flags_and_exclusions(self):
        self.receipt("x/verifier.json", {"score": 0.81, "passed": True, "beats_reference": False,
            "assertion_results": [{"passed": False, "excluded": True, "message": "ignored"}]})
        r = scan_traces.scan_harbor_tree(self.root)
        row = r["artifact_dossier"][0]
        self.assertIs(row["passed"], True)
        self.assertIs(row["beats_reference"], False)
        self.assertEqual(row["excluded"], ["assertion_results[1]"])
        self.assertNotIn("failure_note", row)
        self.assertEqual(r["conflicts"], [])

    def test_unknown_and_explicit_status(self):
        self.receipt("t__1/grade.json", {"score": 4})
        self.receipt("t__2/grade.json", {"score": 4, "passed": False})
        t = scan_traces.scan_harbor_tree(self.root)["tasks"][0]
        self.assertEqual((t["unknown_pass_count"], t["pass_rate"]), (1, 0))
        r = scan_traces.scan_harbor_tree(self.root, threshold=3.5)
        self.assertEqual(r["tasks"][0]["passed_count"], 1)
        self.assertEqual(r["conflict_count"], 1)
        self.assertIsNone(r["artifact_dossier"][0]["explicit_passed"])

    def test_row_locations(self):
        self.receipt("r.jsonl", {"task_id": "one", "score": 0.3, "reason": "format"})
        f = self.root / "r.csv"
        f.write_text("task_id,score,reason\none,0.3,format\n", encoding="utf-8")
        for result, source in [(scan_traces.scan_csv(f), "r.csv:2"),
                               (scan_traces.scan_jsonl(self.root / "r.jsonl"), "r.jsonl:1")]:
            row = result["artifact_dossier"][0]
            self.assertEqual((row["receipt"], row["failure_note"]), (source, "format"))
            self.assertIsNone(row["passed"])

    def test_accepted_ledger_cannot_disappear(self):
        demo = HERE.parent / "examples" / "mini-bench"
        data = json.loads((demo / "audit.json").read_text(encoding="utf-8"))
        md = render_report.render_markdown(data)
        edited = md[:md.index("### Accepted")] + md[md.index("## 6."):]
        self.assertTrue(lint_report.lint_report_against_audit_json(edited, data))

    def test_scoreless_run_and_zero_differ(self):
        self.receipt("x__1/result.json", {"reward": None, "error": "timeout"})
        self.receipt("x__2/result.txt", 0)
        r = scan_traces.scan_harbor_tree(self.root)
        self.assertEqual(r["total_trials"], 1)
        self.assertEqual(r["unscored_trials_by_task"], {"x": 1})
        self.assertEqual([row["reward"] for row in r["artifact_dossier"]], [None, 0])
        self.assertIn("timeout", r["artifact_dossier"][0]["failure_note"])

    def test_symlink_warning(self):
        self.receipt("real/reward.txt", 1)
        link = self.root / "traces" / "t"
        link.parent.mkdir()
        make_test_link(link, self.root / "real", directory=True)
        result = scan_traces.scan_harbor_tree(link.parent)
        self.assertIn("symlinks", str(result["warnings"]))

    def test_coverage_and_source_only(self):
        demo = HERE.parent / "examples" / "mini-bench"
        data = json.loads((demo / "audit.json").read_text(encoding="utf-8"))
        task = data["tasks"][-1]
        data.update(scope_mode="Source-Only", trace_sources=[], tasks=[task])
        self.receipt("candidates.json", {"task-unrun-gpu": []})
        audit = self.root / "audit.json"
        self.assertTrue(lint_report.lint_inputs(audit, data))
        self.receipt("task_ids.json", ["task-unrun-gpu", "missing"])
        self.assertIn("Missing scoped task: missing", lint_report.lint_inputs(audit, data))
        self.receipt("task_ids.json", ["task-unrun-gpu", "task-unrun-gpu"])
        self.assertTrue(lint_report.lint_inputs(audit, data))
        self.receipt("task_ids.json", ["task-unrun-gpu"])
        self.assertEqual(lint_report.lint_inputs(audit, data), [])
        self.assertEqual(lint_report.lint_audit_json(data), [])
        task.update(verdict="Accepted", category="None", execution_receipt="run.json")
        self.assertIn("Source-Only", str(lint_report.lint_audit_json(data)))

    def test_unresolved_requires_category(self):
        task = {"task_id": "t", "verdict": "Doubtful", "category": "C2", "finding_reviews": []}
        def errors():
            return lint_report.lint_candidates_against_audit_json({"t": []}, {"tasks": [task]})
        self.assertTrue(errors())
        task["finding_reviews"].append({"id": "J1", "status": "unresolved", "kind": "defect", "reason": "Missing final grade"})
        self.assertEqual(errors(), [])
        task["category"] = "Unverified"
        self.assertTrue(errors())
        gap = task["finding_reviews"][0]
        gap.update(kind="coverage", reason="Passing receipt uses an older evaluator revision")
        self.assertEqual(errors(), [])
        gap.update(status="confirmed")
        self.assertTrue(errors())


class TestEvidenceAndCompletion(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.demo = HERE.parent / "examples" / "mini-bench"
        self.audit = json.loads((self.demo / "audit.json").read_text(encoding="utf-8"))
        import shutil
        shutil.copytree(self.demo, self.root / "examples" / "mini-bench")
        self.receipt = self.root / "result.json"
        self.audit["tasks"][0]["execution_receipt"] = "result.json"
        self.report = self.root / "report.md"

    def render(self, *extra):
        a = self.root / "audit.json"
        a.write_text(json.dumps(self.audit))
        return render_report.main([str(a), "--out", str(self.report),
            "--candidates", str(self.demo / "candidates.json"),
            "--task-ids", str(self.demo / "task_ids.json"),
            "--evidence-root", str(self.root), *extra])

    def test_receipt_errors_do_not_replace_existing_report(self):
        self.report.write_text("previous")
        self.assertNotEqual(self.render(), 0)
        for raw in (" ", "{", "{}", "false", '{"passed":false}', '{"all_pass":false}',
                    '{"passed":false,"passed":true}', '{"task_id":"other","passed":true}'):
            self.receipt.write_text(raw)
            self.assertNotEqual(self.render(), 0, raw)
            self.assertEqual(self.report.read_text(encoding="utf-8"), "previous")
        self.receipt.write_text('{"passed":true,"score":0.85,"beats_reference":false}')
        self.assertEqual(self.render(), 0)
        self.assertNotEqual(self.report.read_text(encoding="utf-8"), "previous")

    def test_receipt_ledger_must_match(self):
        md = render_report.render_markdown(self.audit).replace("result.json", "another.json")
        self.assertIn("receipt differs", str(lint_report.lint_report_against_audit_json(md, self.audit)))

    def test_paired_citations(self):
        self.audit["tasks"][0]["execution_receipt"] = "run/eval.log:1-2 and run/result.txt:1"
        d = self.root / "run"
        d.mkdir()
        (d / "eval.log").write_text("first\nsecond\n")
        self.assertNotEqual(self.render(), 0)
        (d / "result.txt").write_text("1")
        self.assertEqual(self.render(), 0)

    def test_external_link_requires_explicit_trust(self):
        with tempfile.TemporaryDirectory() as archive:
            target = pathlib.Path(archive) / "result.json"
            target.write_text('{"passed":true}')
            make_test_link(self.receipt, target)
            self.assertNotEqual(self.render(), 0)
            self.assertEqual(self.render("--allow-link-root", archive), 0)

    def test_no_remote_fetch(self):
        self.audit["tasks"][0]["execution_receipt"] = "https://example.invalid/result.json"
        self.assertEqual(self.render(), 0)

    def test_incomplete_model_outputs(self):
        for bad in ("", "null", "{}", "[]", '{"a":1', '{"a":{"x":0,"x":1}}',
                    '{"a":NaN}', '{"a":1e999}'):
            with self.assertRaises(ValueError):
                lint_report.parse_stage_json(bad)
        self.receipt.write_text('{"passed":true}')
        for bad in ("tool_calls", "function_call", "length", "max_tokens", "content_filter", "unknown"):
            self.assertNotEqual(self.render("--finish-reason", bad), 0)
            self.assertNotEqual(self.render("--hunter-finish-reason", bad), 0)
        self.assertEqual(self.render("--finish-reason", "stop", "--hunter-finish-reason", "completed"), 0)

    def test_duplicate_keys_both_cli_paths(self):
        a = self.root / "audit.json"
        raw = (self.demo / "audit.json").read_text(encoding="utf-8")
        a.write_text(raw.replace('"verdict": "Accepted"', '"verdict":"Refused","verdict":"Accepted"'))
        self.assertNotEqual(render_report.main([str(a), "--out", str(self.report)]), 0)
        self.assertEqual(lint_report.main([str(self.demo.parent / "sample-report.md"), "--audit-json", str(a)]), 1)
        c = self.root / "candidates.json"
        c.write_text('{"x":[],"x":[]}')
        self.assertIn("Duplicate JSON key", str(lint_report.lint_inputs(a, self.audit, c, self.demo / "task_ids.json")))

    def test_trusted_directory_aliases_and_cycles(self):
        root = self.root / "runs"
        root.mkdir()
        trial = self.root / "archive" / "trial"
        trial.mkdir(parents=True)
        (trial / "reward.json").write_text('{"score":0.85,"passed":true}')
        for name in ("one", "two"):
            make_test_link(root / name, trial, directory=True)
        make_test_link(trial / "loop", root, directory=True)
        self.assertEqual(scan_traces.scan_harbor_tree(root)["total_trials"], 0)
        data = scan_traces.scan_harbor_tree(root, link_roots=[trial.parent])
        self.assertEqual(data["total_trials"], 1)
        self.assertEqual(data["artifact_dossier"][0]["reward"], 0.85)
        self.assertIsNone(data["full_credit_count"])

    def test_file_link_cannot_bypass_scope_via_sibling(self):
        root = self.root / "runs"
        root.mkdir()
        (root / "test-stdout.txt").write_text("diagnostic")
        self.receipt.write_text('{"passed":true}')
        make_test_link(root / "reward.json", self.receipt)
        self.assertEqual(scan_traces.scan_harbor_tree(root)["total_trials"], 0)
        self.assertEqual(scan_traces.scan_harbor_tree(root, link_roots=[self.root])["total_trials"], 1)

    def test_duplicate_file_aliases(self):
        self.receipt.write_text('{"score":0.5}')
        root = self.root / "runs"
        for folder in ("a", "b"):
            (root / folder).mkdir(parents=True)
            make_test_link(root / folder / "grade.json", self.receipt)
        result = scan_traces.scan_harbor_tree(root, link_roots=[self.root])
        self.assertEqual(result["total_trials"], 1)
        self.assertIn("duplicate receipt", str(result["warnings"]))

    def test_missing_directory_and_disjoint_ids(self):
        args = [str(self.demo / "traces"), "--tasks-dir", str(self.root / "tasks"),
                "--out", str(self.root / "scan.json")]
        with self.assertRaises(SystemExit) as failure:
            scan_traces.main(args)
        self.assertEqual(failure.exception.code, 2)
        task = self.root / "tasks" / "other"
        task.mkdir(parents=True)
        self.assertEqual(scan_traces.main(args), 0)
        self.assertIn("no direct task", str(json.loads((self.root / "scan.json").read_text(encoding="utf-8"))["warnings"]))
        (task / "prompt.txt").write_text("example")
        self.assertEqual(scan_traces.main(args), 0)
        self.assertIn("No matching task IDs", str(json.loads((self.root / "scan.json").read_text(encoding="utf-8"))["warnings"]))


class TestPublicExample(unittest.TestCase):
    def test_audio_video_examples(self):
        path = HERE.parent / "examples" / "audio-video.jsonl"
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(scan_traces.scan_jsonl(path)["total_trials"], 6)
        for row in rows:
            self.assertEqual(row["passed"], row["submission"] == row["reference"])
            self.assertEqual(row["score"], int(row["passed"]))

        # The same two source clips must remain distinguishable in the control.
        folded, stereo = rows[:2], rows[2:4]
        for lost, kept in zip(folded, stereo):
            self.assertEqual(lost["clip_id"], kept["clip_id"])
            self.assertEqual(lost["source"], kept["source"])
            left, right = kept["source"]
            first = "left" if left.index(2) < right.index(2) else "right"
            self.assertEqual(kept["reference"], first)
            self.assertEqual(lost["reference"], first)
            mono = [(l + r) / 2 for l, r in zip(left, right)]
            self.assertEqual(lost["delivered"], [mono, mono])
            self.assertEqual(kept["delivered"], kept["source"])
        self.assertEqual(folded[0]["delivered"], folded[1]["delivered"])
        self.assertEqual(folded[0]["submission"], folded[1]["submission"])
        self.assertNotEqual(folded[0]["score"], folded[1]["score"])
        self.assertNotEqual(stereo[0]["delivered"], stereo[1]["delivered"])
        self.assertTrue(all(r["passed"] for r in stereo))

        mixed, aligned = rows[4:]
        for key in ("click_sample", "sample_rate_hz", "audio_start_ms", "flash_pts_ms", "submission"):
            self.assertEqual(mixed[key], aligned[key])
        local_ms = 1000 * aligned["click_sample"] / aligned["sample_rate_hz"]
        delay = aligned["audio_start_ms"] + local_ms - aligned["flash_pts_ms"]
        self.assertEqual(delay, 60)
        self.assertEqual(mixed["reference"], local_ms - mixed["flash_pts_ms"])
        self.assertEqual(aligned["submission"], delay)
        self.assertEqual(aligned["reference"], delay)
        self.assertFalse(mixed["passed"])
        self.assertTrue(aligned["passed"])

    def test_currency_example(self):
        from decimal import Decimal
        demo = HERE.parent / "examples" / "mini-bench"
        task = demo / "tasks" / "task-future-fx"
        prompt = (task / "prompt.txt").read_text(encoding="utf-8")
        self.assertIn("3,100", prompt)
        self.assertIn("31 local units per US dollar", prompt)
        rubric = json.loads((task / "rubric.json").read_text(encoding="utf-8"), parse_float=Decimal)
        receipt = json.loads((demo / "traces/task-future-fx/verifier/grade.json").read_text(encoding="utf-8"), parse_float=Decimal)
        self.assertEqual(receipt["submission_usd"], Decimal(3100) / 31)
        self.assertEqual(rubric["expected_usd"], round(Decimal(3100) / rubric["expected_fx_rate"], 2))
        self.assertNotEqual(receipt["submission_usd"], rubric["expected_usd"])
        self.assertFalse(receipt["passed"])
        self.assertEqual(receipt["reward"], 0)

    def test_sum_example(self):
        demo = HERE.parent / "examples" / "mini-bench"
        nums = (demo / "tasks/task-clean-sum/input.txt").read_text(encoding="utf-8").split()
        answer = (demo / "traces/task-clean-sum/output.txt").read_text(encoding="utf-8")
        self.assertEqual(sum(map(int, nums)), int(answer))

    def test_release_metadata(self):
        root = HERE.parent
        skill = (root / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("name: benchauditor", skill)
        version = skill.split('version: "', 1)[1].split('"', 1)[0]
        release, summary = update_notice.installed_release(root)
        self.assertEqual(version, release)
        self.assertTrue(summary)
        self.assertIn("## " + version, (root / "CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertIn(f"benchauditor/{version} ", find_public_traces.USER_AGENT)


class TestUpdateNotice(unittest.TestCase):
    def test_first_use_upgrade_repeat_and_rollback(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            state = root / "state"
            with patch.dict("os.environ", {"BENCHAUDITOR_STATE_DIR": str(state)}):
                def use(version):
                    (root / "SKILL.md").write_text(f'---\nmetadata:\n  version: "{version}"\n---\n')
                    (root / "CHANGELOG.md").write_text(f"## {version}\n\nImproved checks.\n")
                    return update_notice.notice(root)

                self.assertEqual(use("0.0.9"), "")
                self.assertEqual(use("0.0.9"), "")
                self.assertEqual(use("0.0.10"), "BenchAuditor updated to v0.0.10. Improved checks.")
                self.assertEqual(use("0.0.10"), "")
                self.assertEqual(use("0.0.8"), "")
                self.assertEqual(use("0.0.10"), "")
                self.assertIn("v1.0.0", use("1.0.0"))
                self.assertEqual(sorted(p.name for p in state.iterdir()), ["0.0.10", "0.0.9", "1.0.0"])
                self.assertTrue(all(p.stat().st_size == 0 for p in state.iterdir()))

    def test_concurrent_use_notifies_once(self):
        from concurrent.futures import ThreadPoolExecutor
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            self.assertFalse(update_notice.first_use(d, "0.0.1"))
            with ThreadPoolExecutor(8) as pool:
                results = list(pool.map(lambda _: update_notice.first_use(d, "0.1.0"), range(16)))
            self.assertEqual(sum(results), 1)

    def test_unavailable_storage_and_missing_metadata(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bad_path = root / "file"
            bad_path.touch()
            with patch.dict("os.environ", {"BENCHAUDITOR_STATE_DIR": str(bad_path)}):
                self.assertEqual(update_notice.notice(), "")
                self.assertEqual(update_notice.notice(root), "")


class TestJudgeMateriality(unittest.TestCase):
    def setUp(self):
        self.task = {"task_id": "t", "verdict": "Accepted", "category": "None"}
        self.note = dict(id="J1", status="confirmed", kind="advisory",
                         basis="source", reason="Minor mismatch outside the scored work.")
        self.task["finding_reviews"] = [self.note]

    def errors(self):
        return lint_report.lint_candidates_against_audit_json({"t": []}, {"tasks": [self.task]})

    def test_advice_does_not_block_acceptance(self):
        self.assertEqual(self.errors(), [])
        self.note.update(status="unresolved")
        self.assertEqual(self.errors(), [])

    def test_advice_alone_cannot_escalate(self):
        self.task["finding_reviews"] += [dict(self.note, id=f"J{i}") for i in range(2, 15)]
        self.task.update(verdict="Refused", category="C3", primary_finding="J1")
        self.assertTrue(self.errors())
        self.task.pop("primary_finding")
        for category in ("C3", "Unverified"):
            self.task.update(verdict="Doubtful", category=category)
            self.assertTrue(self.errors())

    def test_primary_finding_must_be_independently_confirmed(self):
        material = dict(self.note, id="J2", kind="defect", basis="observed", receipt="grade.json:1",
                        reason="The grade awards full credit despite the missing output.")
        self.task["evidence"] = ["grade.json:1"]
        self.task["finding_reviews"].append(material)
        self.task.update(verdict="Refused", category="C3")
        for primary in (None, "J1", "J9", ["J2"]):
            self.task["primary_finding"] = primary
            self.assertTrue(self.errors())
        self.task["primary_finding"] = "J2"
        self.assertEqual(self.errors(), [])
        material["status"] = "unresolved"
        self.assertTrue(self.errors())

    def test_unchecked_paths_cannot_refuse(self):
        self.note.update(kind="defect", reason="The grader never calls this branch.")
        self.task.update(verdict="Refused", primary_finding="J1")
        # Without source_proof / reference_error, all categories fail.
        for category in ("C1", "C2", "C3", "C4", "C5"):
            self.task["category"] = category
            self.assertTrue(self.errors(), category)
        # With source_proof / reference_error, C1/C3/C4 pass, C2/C5 remain blocked.
        self.note["reference_error"] = "3 + 5 is 8. The answer key says 9."
        for category in ("C2", "C5"):
            self.task["category"] = category
            self.assertTrue(self.errors(), category)
        for category in ("C1", "C3", "C4"):
            self.task["category"] = category
            self.assertEqual(self.errors(), [], category)
        self.note.pop("reference_error")
        self.note["source_proof"] = "Prompt requires two outputs; grader.py:49 checks only the first and omits the second across all gates."
        self.task["category"] = "C3"
        self.assertEqual(self.errors(), [])
        self.note["source_proof"] = "   "
        self.assertTrue(self.errors())

    def test_review_every_defect_even_if_one_is_proven(self):
        self.note.update(kind="defect", reference_error="The required sum is 8. The key lists 9.")
        self.task.update(verdict="Refused", category="C1", primary_finding="J1")
        other = dict(id="J2", kind="defect", status="confirmed", basis="source", reason="Untested path.")
        self.task["finding_reviews"].append(other)
        self.assertTrue(self.errors())
        other["status"] = "unresolved"
        self.assertEqual(self.errors(), [])

    def test_observed_defect_requires_a_matching_receipt(self):
        self.note.update(kind="defect", basis="observed")
        self.task.update(verdict="Refused", category="C2", primary_finding="J1")
        self.assertTrue(self.errors())
        self.note["receipt"] = "grade.json:1"
        self.assertTrue(self.errors())
        self.task["evidence"] = ["grade.json:1"]
        audit = {"scope_mode": "Source-Only", "tasks": [self.task]}
        check = lint_report.lint_candidates_against_audit_json
        self.assertTrue(check({"t": []}, audit))
        audit["scope_mode"] = "Mixed"
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td).resolve()
            grade = root / "grade.json"
            self.assertTrue(check({"t": []}, audit, [root]))
            grade.write_text('{"task_id":"other","passed":false}', encoding="utf-8")
            self.assertTrue(check({"t": []}, audit, [root]))
            grade.write_text('{"task_id":"t","passed":false}', encoding="utf-8")
            self.assertEqual(check({"t": []}, audit, [root]), [])
            self.note["receipt"] = "grade.json:9"
            self.task["evidence"] = [self.note["receipt"]]
            self.assertTrue(check({"t": []}, audit, [root]))

    def test_only_material_unknowns_or_gaps_block_acceptance(self):
        self.note.update(status="unresolved", kind="defect")
        self.assertTrue(self.errors())
        self.task.update(verdict="Doubtful", category="C2")
        self.assertEqual(self.errors(), [])
        self.note["kind"] = "coverage"
        self.assertTrue(self.errors())
        self.task["category"] = "Unverified"
        self.assertEqual(self.errors(), [])
        self.task.update(verdict="Accepted", category="None")
        self.assertTrue(self.errors())

    def test_unknown_impact_cannot_silently_become_advice(self):
        self.note.pop("kind")
        self.assertTrue(self.errors())
        self.note.update(kind="unknown")
        self.assertTrue(self.errors())
        self.note.update(status="dismissed")
        self.note.pop("kind")
        self.assertEqual(self.errors(), [])

    def test_accepted_advice_still_requires_a_receipt(self):
        self.task["summary"] = "No material issues."
        self.task["evidence_basis"] = "pass-verified"
        audit = {"tasks": [self.task], "scope_mode": "Trace-Backed"}
        self.assertIn("execution_receipt", str(lint_report.lint_audit_json(audit)))
        self.task["execution_receipt"] = "runs/t/grade.json"
        self.assertEqual(lint_report.lint_audit_json(audit), [])


class TestSmallBatches(unittest.TestCase):
    def setUp(self):
        from types import SimpleNamespace

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.args = SimpleNamespace(evidence_root=HERE.parent, allow_link_root=[],
                                    hunter_finish_reason=None, finish_reason=None)
        demo = HERE.parent / "examples" / "mini-bench"
        self.audit = review_batches.read(demo / "audit.json")
        self.candidates = review_batches.read(demo / "candidates.json")
        self.ids = review_batches.scope(demo)
        review_batches.save(self.root / "task_ids.json", self.ids)
        review_batches.split(self.root, 2)
        self.parts = sorted((self.root / "batches").iterdir())
        for part in self.parts:
            keys = review_batches.scope(part)
            rows = [t for t in self.audit["tasks"] if t["task_id"] in keys]
            review_batches.save(part / "audit.json", dict(self.audit, tasks=rows[::-1]))
            review_batches.save(part / "candidates.json", {i: self.candidates[i] for i in keys})
            review_batches.save(part / "score_notes.json", {t["task_id"]: t["summary"] for t in rows})

    def test_merge_keeps_all_three_verdicts_in_frozen_order(self):
        review_batches.merge(self.root, self.args)
        merged = review_batches.read(self.root / "audit.json")
        self.assertEqual(merged["tasks"], self.audit["tasks"])
        self.assertEqual(review_batches.read(self.root / "candidates.json"), self.candidates)
        self.assertEqual(set(review_batches.read(self.root / "score_notes.json")), set(self.ids))

    def test_split_fifty_once(self):
        out = self.root / "nested"
        out.mkdir()
        ids = [f"t{i}" for i in range(50)]
        review_batches.save(out / "task_ids.json", ids)
        review_batches.split(out, 5)
        chunks = [review_batches.scope(p) for p in sorted((out / "batches").iterdir())]
        self.assertEqual(list(map(len, chunks)), [5] * 10)
        self.assertEqual(sum(chunks, []), ids)
        with self.assertRaises(FileExistsError):
            review_batches.split(out, 5)

    def test_reject_omission_or_repeated_assignment(self):
        for replacement in ([self.ids[1]], [self.ids[0], self.ids[1], self.ids[2]]):
            review_batches.save(self.parts[0] / "task_ids.json", replacement)
            with self.assertRaisesRegex(ValueError, "exactly once"):
                review_batches.merge(self.root, self.args)
        self.assertFalse((self.root / "audit.json").exists())

    def test_no_placeholder_notes_and_optional_notes(self):
        # Invalid or placeholder score_notes.json is rejected when present.
        for notes in ({}, {self.ids[2]: "  "}):
            review_batches.save(self.parts[-1] / "score_notes.json", notes)
            with self.assertRaisesRegex(ValueError, "score_notes"):
                review_batches.merge(self.root, self.args)
        # Single-pass fresh Judge without score_notes.json merges cleanly.
        for part in self.parts:
            (part / "score_notes.json").unlink()
        review_batches.merge(self.root, self.args)
        self.assertFalse((self.root / "score_notes.json").exists())
        merged = review_batches.read(self.root / "audit.json")
        self.assertEqual(merged["tasks"], self.audit["tasks"])

    def test_no_version_mixing(self):
        path = self.parts[-1] / "audit.json"
        review_batches.save(path, dict(review_batches.read(path), version="another revision"))
        with self.assertRaisesRegex(ValueError, "version"):
            review_batches.merge(self.root, self.args)

    def test_candidates_need_content_and_locatable_evidence(self):
        path = self.parts[0] / "candidates.json"
        candidates = review_batches.read(path)
        original = candidates["task-future-fx"][0]
        for changed in ({"id": "F1"}, dict(original, claim=" "), dict(original, evidence=[]),
                        dict(original, evidence=["missing.py:1"]),
                        dict(original, evidence=["SKILL.md:100000"]),
                        dict(original, evidence=["SKILL.md:3-1"]),
                        dict(original, evidence=["../outside.md:1"])):
            candidates["task-future-fx"] = [changed]
            review_batches.save(path, candidates)
            with self.assertRaises(ValueError):
                review_batches.merge(self.root, self.args)

    def test_confirmed_defect_needs_basis(self):
        path = self.parts[0] / "audit.json"
        audit = review_batches.read(path)
        audit["tasks"][0]["finding_reviews"][0].pop("basis")
        review_batches.save(path, audit)
        with self.assertRaisesRegex(ValueError, "basis"):
            review_batches.merge(self.root, self.args)

    def test_each_hunter_candidate_needs_a_trace_check_when_runs_are_reviewed(self):
        candidate = {"id": "F1", "claim": "Check rounding.", "evidence": ["grader.py:2"]}
        review = {"id": "F1", "status": "dismissed", "reason": "The grader rounds as required."}
        task = {"task_id": "t", "verdict": "Accepted", "finding_reviews": [review]}
        audit = {"tasks": [task]}
        check = lint_report.lint_candidates_against_audit_json
        for mode in ("Trace-Backed", "Mixed"):
            audit["scope_mode"] = mode
            for bad in (None, "", "  ", []):
                candidate["trace_check"] = bad
                self.assertTrue(any("trace_check" in e for e in check({"t": [candidate]}, audit)))
            candidate["trace_check"] = "Run 1 accepted the rounded result."
            self.assertEqual(check({"t": [candidate]}, audit), [])
        audit["scope_mode"] = "Source-Only"
        candidate.pop("trace_check")
        self.assertEqual(check({"t": [candidate]}, audit), [])

    def test_check_final_citations_separately(self):
        path = self.parts[0] / "audit.json"
        audit = review_batches.read(path)
        audit["tasks"][0]["evidence"].extend(["SKILL.md:2", "SKILL.md:999999"])
        review_batches.save(path, audit)
        with self.assertRaisesRegex(ValueError, "outside file"):
            review_batches.merge(self.root, self.args)

    def test_merge_combines_batch_run_facts(self):
        review_batches.save(
            self.parts[0] / "run_facts.json",
            {
                "task-future-fx": {
                    "run": "examples/mini-bench/traces/task-future-fx",
                    "deductions": [
                        {
                            "gate": "examples/mini-bench/tasks/task-future-fx/rubric.json:3-4",
                            "submitted_excerpt": "Submitted 100 USD per examples/mini-bench/traces/task-future-fx/verifier/grade.json:1",
                            "expected_or_error": "Expected 99.39 USD",
                        }
                    ],
                }
            },
        )
        review_batches.merge(self.root, self.args)
        merged_rf = review_batches.read(self.root / "run_facts.json")
        self.assertEqual(set(merged_rf), {"task-future-fx"})


class TestRunFactsValidation(unittest.TestCase):
    def setUp(self):
        self.skill_dir = pathlib.Path(__file__).resolve().parents[1]
        self.roots = lint_report.trusted_dirs((self.skill_dir,))
        self.scoped = {"task-future-fx", "task-clean-sum"}
        self.valid_ded = {
            "gate": "examples/mini-bench/tasks/task-future-fx/rubric.json:3-4",
            "submitted_excerpt": "Submitted 100 USD, examples/mini-bench/traces/task-future-fx/verifier/grade.json:1",
            "expected_or_error": "Expected 99.39 USD",
        }

    def test_accepts_flexible_natural_containers(self):
        layouts = [
            # 1. Flat deduction list per task
            {"task-future-fx": [self.valid_ded]},
            # 2. Single run object with deductions + sibling receipt
            {
                "task-future-fx": {
                    "receipt": "examples/mini-bench/traces/task-future-fx/verifier/grade.json:1",
                    "deductions": [
                        {
                            "gate": "rubric rate check",
                            "submitted_excerpt": "100 USD",
                            "expected_or_error": "Expected 99.39 USD",
                        }
                    ],
                }
            },
            # 3. List of run objects with facts key
            {"task-future-fx": [{"run": "r1", "facts": [self.valid_ded]}]},
        ]
        for payload in layouts:
            self.assertEqual(
                lint_report.lint_run_facts(payload, self.scoped, {"task-future-fx"}, roots=self.roots),
                [],
            )

    def test_rejects_missing_fields_vague_prose_and_unknown_tasks(self):
        # Missing required slot
        bad_missing = {"task-future-fx": [{"gate": "examples/mini-bench/tasks/task-future-fx/rubric.json:3", "submitted_excerpt": "100 USD", "expected_or_error": "  "}]}
        self.assertTrue(any("expected_or_error" in e for e in lint_report.lint_run_facts(bad_missing, self.scoped, set(), roots=self.roots)))
        # Vague prose with zero resolvable workspace path or URL
        bad_prose = {"task-future-fx": [{"gate": "main check", "submitted_excerpt": "consistent with ordinary field errors", "expected_or_error": "failed"}]}
        self.assertTrue(any("resolvable workspace file path" in e for e in lint_report.lint_run_facts(bad_prose, self.scoped, set(), roots=self.roots)))
        # Unknown task outside scope
        bad_scope = {"other-task": [self.valid_ded]}
        self.assertTrue(any("unknown task_id" in e for e in lint_report.lint_run_facts(bad_scope, self.scoped, set(), roots=self.roots)))
        # Missing required failing task
        self.assertTrue(any("missing required task" in e for e in lint_report.lint_run_facts({}, self.scoped, {"task-future-fx"}, roots=self.roots)))

    def test_trace_summary_triggers_requirement_only_for_failing_trace_backed_tasks(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            for name in ("task_ids.json", "candidates.json", "audit.json"):
                (tdir / name).write_bytes((self.skill_dir / "examples/mini-bench" / name).read_bytes())
            audit = lint_report.strict_json((tdir / "audit.json").read_text(encoding="utf-8"))
            # Add trace_summary.json showing task-future-fx earned zero full credit
            (tdir / "trace_summary.json").write_text(
                json.dumps({"zero_full_credit_tasks": ["task-future-fx"], "tasks": [{"task_id": "task-future-fx", "trials": 1, "passed_count": 0, "unknown_pass_count": 0}]}),
                encoding="utf-8",
            )
            errs = lint_report.lint_inputs(tdir / "audit.json", audit, roots=self.roots)
            self.assertTrue(any("Missing run_facts.json" in e for e in errs))
            # Source-Only does NOT require run_facts.json even if trace_summary exists
            so_audit = dict(audit, scope_mode="Source-Only")
            so_errs = lint_report.lint_inputs(tdir / "audit.json", so_audit, roots=self.roots)
            self.assertFalse(any("run_facts.json" in e for e in so_errs))
            # Providing valid run_facts.json clears the error
            (tdir / "run_facts.json").write_text(json.dumps({"task-future-fx": [self.valid_ded]}), encoding="utf-8")
            ok_errs = lint_report.lint_inputs(tdir / "audit.json", audit, roots=self.roots)
            self.assertEqual(ok_errs, [])


class TestEvidenceBasis(unittest.TestCase):
    def _make_base(self, root: pathlib.Path, *, basis: str, receipt_obj: dict, scope_mode: str = "Trace-Backed", add_run_facts: bool = False):
        (root / "tasks" / "t1").mkdir(parents=True)
        (root / "tasks" / "t1" / "grader.py").write_text("assert True\n", encoding="utf-8")
        (root / "runs" / "t1").mkdir(parents=True)
        (root / "runs" / "t1" / "grade.json").write_text(json.dumps(receipt_obj), encoding="utf-8")
        (root / "task_ids.json").write_text(json.dumps(["t1"]), encoding="utf-8")
        (root / "candidates.json").write_text(json.dumps({"t1": []}), encoding="utf-8")
        if add_run_facts:
            (root / "run_facts.json").write_text(json.dumps({
                "t1": [{
                    "gate": "tasks/t1/grader.py:1",
                    "submitted_excerpt": "runs/t1/grade.json:1",
                    "expected_or_error": "threshold missed",
                }]
            }), encoding="utf-8")
        audit = {
            "benchmark": "EB-Test",
            "version": "v1",
            "scope_mode": scope_mode,
            "trace_sources": ["runs/t1/grade.json"],
            "counter_review_method": "Fresh subagent Judge.",
            "boundaries": ["Synthetic unit test."],
            "tasks": [{
                "task_id": "t1",
                "verdict": "Accepted",
                "category": "None",
                "evidence_basis": basis,
                "execution_receipt": "runs/t1/grade.json",
                "finding_reviews": [],
                "summary": "Verified grader execution on matching attempt.",
            }],
        }
        ap = root / "audit.json"
        ap.write_text(json.dumps(audit), encoding="utf-8")
        return ap

    def test_rejects_invalid_evidence_basis(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ap = self._make_base(root, basis="guessed", receipt_obj={"task_id": "t1", "passed": True})
            errs = lint_report.lint_audit_json(json.loads(ap.read_text(encoding="utf-8")))
            self.assertTrue(any("evidence_basis" in e for e in errs), errs)

    def test_pass_verified_rejects_failed_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ap = self._make_base(root, basis="pass-verified", receipt_obj={"task_id": "t1", "passed": False, "score": 0.0})
            rc = render_report.main([str(ap), "--out", str(root / "r.md"), "--evidence-root", str(root)])
            self.assertEqual(rc, 1)

    def test_continuous_scored_accepts_non_binary_receipt_and_renders_basis(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ap = self._make_base(root, basis="continuous-scored", receipt_obj={"task_id": "t1", "score": 0.68})
            rp = root / "r.md"
            rc = render_report.main([str(ap), "--out", str(rp), "--evidence-root", str(root)])
            self.assertEqual(rc, 0)
            md = rp.read_text(encoding="utf-8")
            self.assertIn("| `t1` | `continuous-scored` | `runs/t1/grade.json` |", md)
            self.assertEqual(lint_report.main([str(rp), "--audit-json", str(ap), "--evidence-root", str(root)]), 0)
            # Tampering basis in report must fail lint
            tampered = rp.with_name("bad.md")
            tampered.write_text(md.replace("`continuous-scored`", "`pass-verified`"), encoding="utf-8")
            self.assertEqual(lint_report.main([str(tampered), "--audit-json", str(ap), "--evidence-root", str(root)]), 1)

    def test_fail_only_verified_requires_run_facts_and_accepts_graded_fail_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ap = self._make_base(root, basis="fail-only-verified", receipt_obj={"task_id": "t1", "passed": False, "score": 0.0}, add_run_facts=False)
            # Missing run_facts must fail
            rc_missing = render_report.main([str(ap), "--out", str(root / "r1.md"), "--evidence-root", str(root)])
            self.assertEqual(rc_missing, 1)
            # Adding valid run_facts clears the check
            (root / "run_facts.json").write_text(json.dumps({
                "t1": [{
                    "gate": "tasks/t1/grader.py:1",
                    "submitted_excerpt": "runs/t1/grade.json:1",
                    "expected_or_error": "threshold missed",
                }]
            }), encoding="utf-8")
            rc_ok = render_report.main([str(ap), "--out", str(root / "r2.md"), "--evidence-root", str(root)])
            self.assertEqual(rc_ok, 0)

    def test_source_only_still_blocks_all_evidence_bases(self):
        for basis in lint_report.VALID_EVIDENCE_BASES:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                ap = self._make_base(root, basis=basis, receipt_obj={"task_id": "t1", "score": 0.5}, scope_mode="Source-Only", add_run_facts=True)
                errs = lint_report.lint_audit_json(json.loads(ap.read_text(encoding="utf-8")))
                self.assertTrue(any("Source-Only" in e for e in errs), (basis, errs))


class TestReleaseIntegrityFixes(unittest.TestCase):
    """Regression tests for multi-summary run_facts, receipt parity, structured task IDs, and linked-receipt dedup."""

    def test_numbered_trace_summaries_and_batch_parent_enforce_run_facts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "tasks" / "t1").mkdir(parents=True)
            (root / "tasks" / "t1" / "grader.py").write_text("assert True\n", encoding="utf-8")
            (root / "runs" / "t1").mkdir(parents=True)
            (root / "runs" / "t1" / "r.json").write_text(json.dumps({"task_id": "t1", "passed": True}), encoding="utf-8")
            # Numbered summaries beside root (no default trace_summary.json!)
            (root / "trace_summary_1.json").write_text(
                json.dumps({"tasks": [{"task_id": "t1", "trials": 1, "passed_count": 1, "unknown_pass_count": 0}]}),
                encoding="utf-8",
            )
            (root / "trace_summary_2.json").write_text(
                json.dumps({"tasks": [{"task_id": "t1", "trials": 1, "passed_count": 0, "unknown_pass_count": 0}]}),
                encoding="utf-8",
            )
            # Split batch subdir batches/0001/ must inherit parent trace_summary*.json
            bdir = root / "batches" / "0001"
            bdir.mkdir(parents=True)
            (bdir / "task_ids.json").write_text(json.dumps(["t1"]), encoding="utf-8")
            (bdir / "candidates.json").write_text(json.dumps({"t1": []}), encoding="utf-8")
            audit = {
                "benchmark": "MultiSum",
                "version": "v1",
                "scope_mode": "Trace-Backed",
                "trace_sources": ["runs/t1/r.json"],
                "counter_review_method": "Fresh subagent Judge.",
                "boundaries": ["Unit test."],
                "tasks": [{
                    "task_id": "t1",
                    "verdict": "Accepted",
                    "category": "None",
                    "evidence_basis": "pass-verified",
                    "execution_receipt": "runs/t1/r.json",
                    "finding_reviews": [],
                    "summary": "Passed run 1.",
                }],
            }
            ap = bdir / "audit.json"
            ap.write_text(json.dumps(audit), encoding="utf-8")
            # Omitting run_facts.json must FAIL even with numbered summaries in parent dir!
            errs = lint_report.lint_inputs(ap, audit, roots=lint_report.trusted_dirs([root]))
            self.assertTrue(any("Missing run_facts.json" in e and "t1" in e for e in errs), errs)
            # Explicit missing --trace-summary must error
            miss_errs = lint_report.lint_inputs(
                ap, audit, roots=lint_report.trusted_dirs([root]),
                trace_summaries=[root / "nonexistent_summary.json"],
            )
            self.assertTrue(any("Missing trace summary" in e for e in miss_errs), miss_errs)
            # Supplying run_facts.json clears the error
            (bdir / "run_facts.json").write_text(
                json.dumps({"t1": [{"gate": "tasks/t1/grader.py:1", "submitted_excerpt": "runs/t1/r.json:1", "expected_or_error": "failed"}]}),
                encoding="utf-8",
            )
            self.assertEqual(lint_report.lint_inputs(ap, audit, roots=lint_report.trusted_dirs([root])), [])

    def test_partial_credit_with_full_score_and_mixed_pass_triggers_run_facts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Case A: [0.542, 0.646, 1.0, 1.0] at full_score=1 (no explicit pass flag!)
            jp = root / "runs.jsonl"
            jp.write_text(
                "\n".join(json.dumps({"task_id": "lab-unit", "model": f"m{i}", "reward": r}) for i, r in enumerate([0.542, 0.646, 1.0, 1.0]))
                + "\n"
                + "\n".join(json.dumps({"task_id": "five-pt", "model": f"m{i}", "reward": r}) for i, r in enumerate([5.0, 4.0]))
                + "\n",
                encoding="utf-8",
            )
            sum1 = scan_traces.scan_jsonl(jp, full_score=1.0)
            sum5 = scan_traces.scan_jsonl(jp, threshold=3.5, full_score=5.0)
            (root / "trace_summary_1.json").write_text(json.dumps(sum1), encoding="utf-8")
            (root / "trace_summary_2.json").write_text(json.dumps(sum5), encoding="utf-8")
            audit = {"scope_mode": "Trace-Backed", "tasks": []}
            req, errs = lint_report._tasks_requiring_run_facts(root / "audit.json", audit, {"lab-unit", "five-pt"})
            self.assertEqual(errs, [])
            self.assertIn("lab-unit", req)
            self.assertIn("five-pt", req)

    def test_harbor_structured_dict_task_id_and_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            roots = lint_report.trusted_dirs([root])
            (root / "result_ok.json").write_text(
                json.dumps({"task_id": {"path": "/workspace/tasks/my-task"}, "passed": True}),
                encoding="utf-8",
            )
            (root / "result_bad_dict.json").write_text(
                json.dumps({"task_id": {"opaque": 123}, "passed": True}),
                encoding="utf-8",
            )
            self.assertEqual(lint_report.check_receipt("result_ok.json", "my-task", roots, require_pass=True), "local")
            with self.assertRaises(ValueError):
                lint_report.check_receipt("result_ok.json", "other-task", roots, require_pass=True)
            with self.assertRaises(ValueError):
                lint_report.check_receipt("result_bad_dict.json", "my-task", roots, require_pass=True)

    def test_is_passed_false_jsonl_and_csv_fail_receipts_blocked_on_pass_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            roots = lint_report.trusted_dirs([root])
            (root / "is_passed.json").write_text(json.dumps({"task_id": "t1", "is_passed": False, "score": 0}), encoding="utf-8")
            (root / "nested.json").write_text(json.dumps({"task_id": "t1", "verifier": {"passed": False, "reward": 0.0}}), encoding="utf-8")
            (root / "runs.jsonl").write_text(
                json.dumps({"task_id": "t1", "passed": True, "score": 1}) + "\n"
                + json.dumps({"task_id": "t1", "passed": False, "score": 0}) + "\n"
                + json.dumps({"task_id": "other", "passed": True, "score": 1}) + "\n",
                encoding="utf-8",
            )
            (root / "runs.csv").write_text(
                "task_id,model,score,is_passed\nt1,m1,1,true\nt1,m2,0,false\nother,m1,1,true\n",
                encoding="utf-8",
            )
            # Passing refs succeed under pass-verified
            self.assertEqual(lint_report.check_receipt("runs.jsonl:1", "t1", roots, require_pass=True), "local")
            self.assertEqual(lint_report.check_receipt("runs.csv:2", "t1", roots, require_pass=True), "local")
            # Failing refs MUST fail under pass-verified (require_pass=True)
            for bad_ref in ("is_passed.json", "nested.json", "runs.jsonl:2", "runs.csv:3"):
                with self.assertRaises(ValueError, msg=bad_ref):
                    lint_report.check_receipt(bad_ref, "t1", roots, require_pass=True)
                # Same failing refs are allowed under fail-only-verified (require_pass=False)
                self.assertEqual(lint_report.check_receipt(bad_ref, "t1", roots, require_pass=False), "local")
            # Wrong task_id on cited JSONL/CSV line MUST fail even with require_pass=False
            for wrong_tid_ref in ("runs.jsonl:3", "runs.csv:4"):
                with self.assertRaises(ValueError, msg=wrong_tid_ref):
                    lint_report.check_receipt(wrong_tid_ref, "t1", roots, require_pass=False)

    def test_missing_evidence_basis_rejected_without_silent_default(self):
        audit = {
            "benchmark": "EB-Missing",
            "version": "v1",
            "scope_mode": "Trace-Backed",
            "tasks": [{
                "task_id": "t1",
                "verdict": "Accepted",
                "category": "None",
                "execution_receipt": "runs/t1/grade.json",
                "finding_reviews": [],
                "summary": "Missing evidence_basis.",
            }],
        }
        errs = lint_report.lint_audit_json(audit)
        self.assertTrue(any("evidence_basis" in e for e in errs), errs)

    def test_scan_reads_scores_json_and_nested_verifier_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "h1").mkdir()
            (root / "h1" / "scores.json").write_text(json.dumps({"task_id": "h1", "score": 0.75, "passed": False}), encoding="utf-8")
            (root / "h2").mkdir()
            (root / "h2" / "results.json").write_text(json.dumps({"task_id": "h2", "score": 1.0, "passed": True}), encoding="utf-8")
            res_tree = scan_traces.scan_harbor_tree(root)
            self.assertEqual(res_tree["task_count"], 2)
            self.assertEqual(res_tree["total_trials"], 2)

            jp = root / "nested.jsonl"
            jp.write_text(
                json.dumps({"task_id": "r1", "meta": {"model": "m1"}, "verifier": {"reward": 1.0, "passed": True}}) + "\n"
                + json.dumps({"task_id": "r2", "meta": {"model": "m1"}, "verifier": {"reward": 0.0, "passed": False}}) + "\n",
                encoding="utf-8",
            )
            res_jl = scan_traces.scan_jsonl(jp, full_score=1.0)
            self.assertEqual(res_jl["task_count"], 2)
            self.assertEqual(res_jl["total_trials"], 2)
            self.assertEqual(res_jl["zero_full_credit_tasks"], ["r2"])

    def test_scan_resolves_truncated_dir_via_scope_and_double_underscore_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            full_id = "arktype-json-schema-refs-dependencies"
            # Harbor-truncated trial subdir under full parent dir (receipt lacks task_id)
            t1 = root / full_id / "arktype-json-schema-refs-depende__run1" / "verifier"
            t1.mkdir(parents=True)
            (t1 / "reward.txt").write_text("0\n", encoding="utf-8")
            # Task ID that itself contains `__`
            t2 = root / "pkg__subtask__trial9" / "verifier"
            t2.mkdir(parents=True)
            (t2 / "reward.txt").write_text("1\n", encoding="utf-8")

            res = scan_traces.scan_harbor_tree(root, expected_ids={full_id, "pkg__subtask"}, full_score=1.0)
            tids = {r["task_id"] for r in res["tasks"]}
            self.assertEqual(tids, {full_id, "pkg__subtask"})
            self.assertEqual(res["zero_full_credit_tasks"], [full_id])

    def test_scan_dedups_explicit_ref_pointer_while_preserving_retries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Paired wrapper + child receipt (single execution!)
            w1 = root / "my-task" / "attempt-1"
            c1 = w1 / "task"
            c1.mkdir(parents=True)
            (c1 / "result.json").write_text(
                json.dumps({"task_id": {"path": "/tasks/my-task"}, "reward": 1.0, "passed": True}),
                encoding="utf-8",
            )
            (w1 / "verifier-result.json").write_text(
                json.dumps({"task_id": "my-task", "reward": 1.0, "passed": True, "harbor_result_ref": "task/result.json"}),
                encoding="utf-8",
            )
            # Independent retry (attempt-2) with same score must remain a separate trial!
            w2 = root / "my-task" / "attempt-2"
            w2.mkdir(parents=True)
            (w2 / "result.json").write_text(
                json.dumps({"task_id": "my-task", "reward": 1.0, "passed": True}),
                encoding="utf-8",
            )
            res = scan_traces.scan_harbor_tree(root, expected_ids={"my-task"})
            self.assertEqual(res["task_count"], 1)
            self.assertEqual(res["total_trials"], 2)
            # Wrapper dossier retains linked child receipt path
            wrapper_row = next(r for r in res["artifact_dossier"] if r["receipt"].endswith("verifier-result.json"))
            self.assertTrue(
                any(a.replace("\\", "/").endswith("task/result.json") for a in wrapper_row["artifacts"]),
                wrapper_row,
            )

    def test_ungraded_and_harness_failure_receipts_rejected_for_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "tasks" / "t1").mkdir(parents=True)
            (root / "tasks" / "t1" / "grader.py").write_text("assert True\n", encoding="utf-8")
            rdir = root / "runs" / "t1"
            rdir.mkdir(parents=True)
            (rdir / "verifier-result.json").write_text(
                json.dumps({"task_id": "t1", "status": "harness_failure", "reward": None, "passed": None}),
                encoding="utf-8",
            )
            (rdir / "runs.jsonl").write_text(
                json.dumps({"task_id": "t1", "status": "harness_failure", "score": None, "passed": None}) + "\n",
                encoding="utf-8",
            )
            (rdir / "runs.csv").write_text(
                "task_id,status,reward,passed\nt1,harness_failure,,\n",
                encoding="utf-8",
            )
            roots = lint_report.trusted_dirs((root,))
            # Direct check_receipt(..., require_pass=True) rejects all 3 ungraded formats
            for ref in ("runs/t1/verifier-result.json", "runs/t1/runs.jsonl:1", "runs/t1/runs.csv:2"):
                with self.assertRaises(ValueError, msg=ref):
                    lint_report.check_receipt(ref, "t1", roots, require_pass=True)
                # Ungraded failure files remain citable as observed defect evidence when require_pass=False
                self.assertEqual(lint_report.check_receipt(ref, "t1", roots, require_pass=False), "local")

            # Scanner excludes ungraded trial (0 graded trials)
            scan = scan_traces.scan_harbor_tree(root / "runs", threshold=1.0, full_score=1.0)
            self.assertEqual(scan["total_trials"], 0)
            (root / "trace_summary.json").write_text(json.dumps(scan), encoding="utf-8")
            (root / "task_ids.json").write_text(json.dumps(["t1"]), encoding="utf-8")
            (root / "candidates.json").write_text(json.dumps({"t1": []}), encoding="utf-8")
            (root / "run_facts.json").write_text(json.dumps({
                "t1": [{"gate": "tasks/t1/grader.py:1", "submitted_excerpt": "runs/t1/verifier-result.json:1", "expected_or_error": "harness crashed"}]
            }), encoding="utf-8")

            # End-to-end render_report rejects ungraded receipts across all Accepted evidence_basis modes
            for basis in lint_report.VALID_EVIDENCE_BASES:
                for ref in ("runs/t1/verifier-result.json", "runs/t1/runs.jsonl:1", "runs/t1/runs.csv:2"):
                    ap = root / "audit.json"
                    ap.write_text(json.dumps({
                        "benchmark": "Demo",
                        "version": "v1",
                        "scope_mode": "Trace-Backed",
                        "tasks": [{
                            "task_id": "t1",
                            "verdict": "Accepted",
                            "category": "None",
                            "evidence_basis": basis,
                            "execution_receipt": ref,
                            "finding_reviews": [],
                            "summary": "Should fail.",
                        }],
                    }), encoding="utf-8")
                    rc = render_report.main([str(ap), "--out", str(root / "out.md"), "--evidence-root", str(root)])
                    self.assertEqual(rc, 1, (basis, ref))

    def test_retry_zero_score_blocked_by_trace_summary_and_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "tasks" / "t1").mkdir(parents=True)
            (root / "tasks" / "t1" / "grader.py").write_text("assert True\n", encoding="utf-8")
            (root / "task_ids.json").write_text(json.dumps(["t1"]), encoding="utf-8")
            (root / "candidates.json").write_text(json.dumps({"t1": []}), encoding="utf-8")
            (root / "run_facts.json").write_text(json.dumps({
                "t1": [{"gate": "tasks/t1/grader.py:1", "submitted_excerpt": "tasks/t1/grader.py:1", "expected_or_error": "first attempt scored 0"}]
            }), encoding="utf-8")

            # 1. Harbor tree score-only JSON retries (0 and 1, no passed flag)
            t0 = root / "tree" / "m1" / "t1__a0" / "verifier"
            t1 = root / "tree" / "m1" / "t1__a1" / "verifier"
            t0.mkdir(parents=True)
            t1.mkdir(parents=True)
            (t0 / "reward.json").write_text(json.dumps({"task_id": "t1", "reward": 0.0}), encoding="utf-8")
            (t1 / "reward.json").write_text(json.dumps({"task_id": "t1", "reward": 1.0}), encoding="utf-8")
            tree_scan = scan_traces.scan_harbor_tree(root / "tree", threshold=1.0, full_score=1.0)
            (root / "trace_summary.json").write_text(json.dumps(tree_scan), encoding="utf-8")

            def _run(receipt_ref: str) -> int:
                ap = root / "audit.json"
                ap.write_text(json.dumps({
                    "benchmark": "Demo",
                    "version": "v1",
                    "scope_mode": "Trace-Backed",
                    "tasks": [{
                        "task_id": "t1",
                        "verdict": "Accepted",
                        "category": "None",
                        "evidence_basis": "pass-verified",
                        "execution_receipt": receipt_ref,
                        "finding_reviews": [],
                        "summary": "Verified run.",
                    }],
                }), encoding="utf-8")
                return render_report.main([str(ap), "--out", str(root / "r.md"), "--evidence-root", str(root)])

            self.assertEqual(_run("tree/m1/t1__a0/verifier/reward.json"), 1)
            self.assertEqual(_run("tree/m1/t1__a1/verifier/reward.json"), 0)

            # 2. Score-only JSONL retries
            jp = root / "scores.jsonl"
            jp.write_text(
                json.dumps({"task_id": "t1", "reward": 0.0}) + "\n"
                + json.dumps({"task_id": "t1", "reward": 1.0}) + "\n",
                encoding="utf-8",
            )
            (root / "trace_summary.json").write_text(
                json.dumps(scan_traces.scan_jsonl(jp, threshold=1.0, full_score=1.0)),
                encoding="utf-8",
            )
            self.assertEqual(_run("scores.jsonl:1"), 1)
            self.assertEqual(_run("scores.jsonl:2"), 0)

            # 3. Score-only CSV retries
            cp = root / "scores.csv"
            cp.write_text("task_id,reward\nt1,0\nt1,1\n", encoding="utf-8")
            (root / "trace_summary.json").write_text(
                json.dumps(scan_traces.scan_csv(cp, threshold=1.0, full_score=1.0)),
                encoding="utf-8",
            )
            self.assertEqual(_run("scores.csv:2"), 1)
            self.assertEqual(_run("scores.csv:3"), 0)

    def test_scan_model_attribution_from_sibling_receipts_and_meta(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Case A: Harbor reward.txt chosen first, model sits in sibling result.json under job/timestamp dirs
            sb_trial = root / "job-a" / "2026-04-22__01-27-25" / "calc-task__abc123"
            (sb_trial / "verifier").mkdir(parents=True)
            (sb_trial / "verifier" / "reward.txt").write_text("1.0\n", encoding="utf-8")
            (sb_trial / "result.json").write_text(
                json.dumps({"task_name": "calc-task", "model": "model-alpha", "rewards": {"reward": 1.0}}),
                encoding="utf-8",
            )
            # Case B: Deep task-grouped dir (<task_id>/<trial>/reward.json) with sibling index-row.json
            ds_trial1 = root / "tree2" / "my-bug" / "my-bug__run1"
            ds_trial2 = root / "tree2" / "my-bug" / "my-bug__run2"
            ds_trial1.mkdir(parents=True)
            ds_trial2.mkdir(parents=True)
            (ds_trial1 / "reward.json").write_text(json.dumps({"reward": 1.0}), encoding="utf-8")
            (ds_trial1 / "index-row.json").write_text(json.dumps({"task_name": "my-bug", "model": "model-one"}), encoding="utf-8")
            (ds_trial2 / "reward.json").write_text(json.dumps({"reward": 0.0}), encoding="utf-8")
            (ds_trial2 / "index-row.json").write_text(json.dumps({"task_name": "my-bug", "model": "model-two"}), encoding="utf-8")
            # Case C: Nested Harbor agent_info.model_info.name
            h_trial = root / "tree3" / "t3" / "t3__r1"
            (h_trial / "verifier").mkdir(parents=True)
            (h_trial / "verifier" / "reward.txt").write_text("1\n", encoding="utf-8")
            (h_trial / "result.json").write_text(
                json.dumps({"task_id": {"name": "t3"}, "agent_info": {"model_info": {"name": "model-nested"}}}),
                encoding="utf-8",
            )
            # Case D: No model metadata and top dir equals task_id -> fallback "unknown" (never task_id)
            u_trial = root / "tree4" / "only-task" / "only-task__r1" / "verifier"
            u_trial.mkdir(parents=True)
            (u_trial / "reward.txt").write_text("1\n", encoding="utf-8")

            r_parent = scan_traces.scan_harbor_tree(root / "job-a", threshold=1.0, full_score=1.0)
            self.assertEqual([r["model"] for r in r_parent["artifact_dossier"]], ["model-alpha"])

            r_ds = scan_traces.scan_harbor_tree(root / "tree2", threshold=1.0, full_score=1.0)
            self.assertEqual(sorted(r["model"] for r in r_ds["artifact_dossier"]), ["model-one", "model-two"])
            self.assertNotIn("my-bug", r_ds["tasks"][0]["by_model"])

            r_h = scan_traces.scan_harbor_tree(root / "tree3", threshold=1.0, full_score=1.0)
            self.assertEqual([r["model"] for r in r_h["artifact_dossier"]], ["model-nested"])

            r_u = scan_traces.scan_harbor_tree(root / "tree4", threshold=1.0, full_score=1.0)
            self.assertEqual([r["model"] for r in r_u["artifact_dossier"]], ["unknown"])

    def test_csv_handles_fields_larger_than_default_128kb_limit(self):
        import csv

        orig_limit = csv.field_size_limit()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                big_text = "x" * 160_000
                cp = root / "long_submissions.csv"
                with cp.open("w", encoding="utf-8", newline="") as fh:
                    w = csv.writer(fh)
                    w.writerow(["task_id", "model", "reward", "passed", "submission"])
                    w.writerow(["t1", "m1", "1.0", "true", big_text])
                    w.writerow(["t2", "m1", "0.0", "false", "short"])
                csv.field_size_limit(131_072)
                res = scan_traces.scan_csv(cp, threshold=1.0, full_score=1.0)
                self.assertEqual(res["task_count"], 2)
                self.assertEqual(res["total_trials"], 2)
                self.assertEqual(res["parse_errors"], [])
                roots = lint_report.trusted_dirs((root,))
                csv.field_size_limit(131_072)
                self.assertEqual(lint_report.check_receipt("long_submissions.csv:2", "t1", roots, require_pass=True), "local")
                with self.assertRaises(ValueError):
                    lint_report.check_receipt("long_submissions.csv:3", "t2", roots, require_pass=True)
        finally:
            csv.field_size_limit(orig_limit)

    def test_scan_skips_bundled_benchauditor_examples_on_project_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Installed BenchAuditor skill with bundled example run
            ba_dir = root / ".agents" / "skills" / "benchauditor"
            demo_trace = ba_dir / "examples" / "mini-bench" / "traces" / "demo-task" / "verifier"
            demo_trace.mkdir(parents=True)
            (ba_dir / "SKILL.md").write_text("---\nname: benchauditor\n---\n", encoding="utf-8")
            (demo_trace / "reward.txt").write_text("1.0\n", encoding="utf-8")
            # Unrelated skill examples dir must NOT be skipped
            other_dir = root / "other-pkg"
            other_trace = other_dir / "examples" / "other-task" / "verifier"
            other_trace.mkdir(parents=True)
            (other_dir / "SKILL.md").write_text("---\nname: other-skill\n---\n", encoding="utf-8")
            (other_trace / "reward.txt").write_text("1.0\n", encoding="utf-8")
            # Real project run
            proj_trace = root / "runs" / "proj-task" / "verifier"
            proj_trace.mkdir(parents=True)
            (proj_trace / "reward.txt").write_text("1.0\n", encoding="utf-8")

            res_root = scan_traces.scan_harbor_tree(root, threshold=1.0, full_score=1.0)
            self.assertEqual(sorted(r["task_id"] for r in res_root["tasks"]), ["other-task", "proj-task"])
            # Explicitly targeting the bundled examples dir still scans the demo run
            res_demo = scan_traces.scan_harbor_tree(ba_dir / "examples" / "mini-bench" / "traces", threshold=1.0, full_score=1.0)
            self.assertEqual([r["task_id"] for r in res_demo["tasks"]], ["demo-task"])

    def test_scan_explicit_task_col_for_tree_jsonl_csv_and_pipeline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # 1. Run directory: custom field ("case_key") with colliding task_id, sibling receipt, nested metadata,
            #    trial meta file (index-row.json), linked child receipt, unscored trial, and ancestor-override guard.
            t_a = root / "tree" / "model-a" / "run_alpha"
            t_a.mkdir(parents=True)
            (t_a / "result.json").write_text(
                json.dumps({"case_key": "case-a", "task_id": "run_alpha", "score": 35.0}),
                encoding="utf-8",
            )

            # Primary reward.txt with custom field inside nested metadata of sibling result.json
            t_b = root / "tree" / "model-b" / "run_beta"
            (t_b / "verifier").mkdir(parents=True)
            (t_b / "verifier" / "reward.txt").write_text("10.0\n", encoding="utf-8")
            (t_b / "result.json").write_text(
                json.dumps({"metadata": {"case_key": "case-b"}, "score": 10.0}),
                encoding="utf-8",
            )

            # Trial meta file (index-row.json) providing explicit key when primary reward.json lacks it
            t_meta = root / "tree" / "model-b" / "run_gamma"
            t_meta.mkdir(parents=True)
            (t_meta / "reward.json").write_text(json.dumps({"reward": 1.0, "passed": True}), encoding="utf-8")
            (t_meta / "index-row.json").write_text(
                json.dumps({"config": {"case_key": {"name": "case-meta"}}}),
                encoding="utf-8",
            )

            # Linked wrapper + child receipt: explicit key lives on child receipt; must not double-count or warn
            t_wrap = root / "tree" / "model-a" / "run_wrapped"
            t_child = t_wrap / "inner"
            t_child.mkdir(parents=True)
            (t_child / "result.json").write_text(
                json.dumps({"case_key": "case-linked", "score": 50.0, "passed": True}),
                encoding="utf-8",
            )
            (t_wrap / "verifier-result.json").write_text(
                json.dumps({"score": 50.0, "passed": True, "child_ref": "inner/result.json"}),
                encoding="utf-8",
            )

            # Unscored trial with explicit field still groups under explicit task ID
            t_u = root / "tree" / "model-a" / "run_crash"
            t_u.mkdir(parents=True)
            (t_u / "result.json").write_text(
                json.dumps({"case_key": "case-b", "score": None, "error": "timeout"}),
                encoding="utf-8",
            )

            # Explicit value outside expected_ids must NOT be overwritten by an ancestor folder matching expected_ids
            t_out = root / "tree" / "case-a" / "run_unexpected"
            t_out.mkdir(parents=True)
            (t_out / "result.json").write_text(json.dumps({"case_key": "case-z", "score": 1.0}), encoding="utf-8")

            # Without --task-col, legacy behavior is unchanged and task_col is omitted from summary
            res_default = scan_traces.scan_harbor_tree(root / "tree", expected_ids={"case-a", "case-b"}, full_score=100.0)
            self.assertNotIn("task_col", res_default)
            default_tids = {r["task_id"] for r in res_default["tasks"]}
            self.assertEqual(default_tids, {"run_alpha", "run_beta", "run_gamma", "run_wrapped", "case-a"})

            # With --task-col case_key, all 5 scored tasks + unscored trial resolve cleanly with 0 --task-col warnings
            res_key = scan_traces.scan_harbor_tree(
                root / "tree",
                expected_ids={"case-a", "case-b", "case-meta", "case-linked"},
                full_score=100.0,
                explicit_task_col="case_key",
            )
            self.assertEqual(res_key.get("task_col"), "case_key")
            self.assertEqual(res_key["total_trials"], 5)
            self.assertEqual(
                {r["task_id"] for r in res_key["tasks"]},
                {"case-a", "case-b", "case-meta", "case-linked", "case-z"},
            )
            self.assertEqual(res_key["unscored_trials_by_task"], {"case-b": 1})
            self.assertFalse(any("--task-col" in w for w in res_key["warnings"]), res_key["warnings"])

            # Non-matching --task-col warns clearly and falls back safely
            res_typo = scan_traces.scan_harbor_tree(root / "tree", explicit_task_col="missing_key")
            self.assertTrue(any("not found in any scanned receipt" in w for w in res_typo["warnings"]), res_typo["warnings"])

            # Invalid scalar/empty values under explicit --task-col are rejected safely (int 0 allowed; bool/float/blank rejected)
            for name, val in (
                ("bad_true", True),
                ("bad_false", False),
                ("bad_float", 3.14),
                ("bad_empty", ""),
                ("bad_spaces", "   "),
                ("int_zero", 0),
            ):
                d = root / "edge_tree" / name
                d.mkdir(parents=True)
                (d / "result.json").write_text(json.dumps({"case_key": val, "score": 2.0}), encoding="utf-8")
            res_edge = scan_traces.scan_harbor_tree(root / "edge_tree", explicit_task_col="case_key")
            self.assertEqual(
                {r["task_id"] for r in res_edge["tasks"]},
                {"0", "bad_true", "bad_false", "bad_float", "bad_empty", "bad_spaces"},
            )
            self.assertTrue(any("missing in 5 trial(s)" in w for w in res_edge["warnings"]), res_edge["warnings"])

            # 2. JSONL with --task-col (overrides task_id, supports int 0, metadata, structured dict; rejects invalid without fallback)
            jp = root / "runs.jsonl"
            jp.write_text(
                "\n".join([
                    json.dumps({"task_id": "ignored", "case_key": "case-a", "model": "m1", "score": 40.0, "passed": True}),
                    json.dumps({"metadata": {"case_key": 0}, "model": "m2", "score": 5.0}),
                    json.dumps({"meta": {"case_key": {"name": "case-dict"}}, "model": "m2", "score": 9.0}),
                    json.dumps({"task_id": "drop_true", "case_key": True, "model": "m1", "score": 1.0}),
                    json.dumps({"task_id": "drop_float", "case_key": 3.14, "model": "m1", "score": 1.0}),
                    json.dumps({"task_id": "drop_missing", "model": "m1", "score": 1.0}),
                ]) + "\n",
                encoding="utf-8",
            )
            res_jl = scan_traces.scan_jsonl(jp, explicit_task_col="case_key")
            self.assertEqual(res_jl.get("task_col"), "case_key")
            self.assertEqual({r["task_id"] for r in res_jl["tasks"]}, {"0", "case-a", "case-dict"})
            self.assertEqual(res_jl["dropped_record_count"], 3)
            self.assertEqual(res_jl["parse_error_count"], 3)
            self.assertTrue(all("missing or invalid task key `case_key`" in e for e in res_jl["parse_errors"]), res_jl["parse_errors"])

            res_jl_none = scan_traces.scan_jsonl(jp, explicit_task_col="no_such_key")
            self.assertEqual(res_jl_none["total_trials"], 0)
            self.assertTrue(any("Expected task key `no_such_key`" in w for w in res_jl_none["warnings"]), res_jl_none["warnings"])

            # 3. CSV with --task-col (valid, blank row error naming column, and missing header CLI exit 2)
            cp = root / "runs.csv"
            cp.write_text(
                "id,case_key,model,score,passed\nrun_001,case-a,m1,40.0,true\nrun_002,,m1,10.0,false\n",
                encoding="utf-8",
            )
            res_csv = scan_traces.scan_csv(cp, explicit_task_col="case_key")
            self.assertEqual(res_csv.get("task_col"), "case_key")
            self.assertEqual([t["task_id"] for t in res_csv["tasks"]], ["case-a"])
            self.assertTrue(any("missing `case_key` value" in e for e in res_csv["parse_errors"]), res_csv["parse_errors"])

            with self.assertRaises(SystemExit) as cm_csv:
                scan_traces.main([str(cp), "--task-col", "nonexistent_col"])
            self.assertEqual(cm_csv.exception.code, 2)
            with self.assertRaises(SystemExit) as cm_blank:
                scan_traces.main([str(root / "tree"), "--task-col", "   "])
            self.assertEqual(cm_blank.exception.code, 2)

            # 4. End-to-end scan_traces -> render_report -> lint_report -> check_receipt with --task-col
            (root / "grader.py").write_text("assert True\n", encoding="utf-8")
            (root / "zero_id.json").write_text(json.dumps({"task_id": 0, "score": 5.0, "passed": True}), encoding="utf-8")
            roots = lint_report.trusted_dirs((root,))
            # Integer task_id=0 accepted only under explicit_task_col="task_id"
            self.assertEqual(
                lint_report.check_receipt("zero_id.json", "0", roots, require_pass=True, explicit_task_col="task_id"),
                "local",
            )
            with self.assertRaises(ValueError):
                lint_report.check_receipt("zero_id.json", "0", roots, require_pass=True)
            # Cross-task spoofing blocked under explicit_task_col across JSON, JSONL, and CSV
            with self.assertRaises(ValueError):
                lint_report.check_receipt("tree/case-a/run_unexpected/result.json", "case-a", roots, require_pass=False, explicit_task_col="case_key")
            with self.assertRaises(ValueError):
                lint_report.check_receipt("runs.jsonl:1", "case-b", roots, require_pass=True, explicit_task_col="case_key")
            with self.assertRaises(ValueError):
                lint_report.check_receipt("runs.csv:2", "case-b", roots, require_pass=True, explicit_task_col="case_key")
            # Colliding task_id/id succeeds under explicit_task_col across JSON, JSONL, and CSV
            self.assertEqual(
                lint_report.check_receipt("tree/model-a/run_alpha/result.json", "case-a", roots, require_pass=False, explicit_task_col="case_key"),
                "local",
            )
            self.assertEqual(
                lint_report.check_receipt("runs.jsonl:1", "case-a", roots, require_pass=True, explicit_task_col="case_key"),
                "local",
            )
            self.assertEqual(
                lint_report.check_receipt("runs.csv:2", "case-a", roots, require_pass=True, explicit_task_col="case_key"),
                "local",
            )

            # Full pipeline with auto-discovered trace_summary.json carrying task_col="case_key"
            out_dir = root / "audit_out"
            out_dir.mkdir()
            ids_path = out_dir / "task_ids.json"
            ids_path.write_text(json.dumps(["case-a", "case-b"]), encoding="utf-8")
            sum_path = out_dir / "trace_summary.json"
            rc_scan = scan_traces.main([
                str(root / "tree"),
                "--task-ids", str(ids_path),
                "--task-col", "case_key",
                "--full-score", "100",
                "--out", str(sum_path),
            ])
            self.assertEqual(rc_scan, 0)
            (out_dir / "candidates.json").write_text(
                json.dumps({
                    "case-a": [],
                    "case-b": [{
                        "id": "F1",
                        "claim": "Unstated rule deducted points.",
                        "trace_check": "Run beta scored 10/100.",
                        "evidence": ["grader.py:1", "tree/model-b/run_beta/result.json:1"],
                    }],
                }),
                encoding="utf-8",
            )
            (out_dir / "run_facts.json").write_text(
                json.dumps({
                    "case-a": [{"gate": "grader.py:1", "submitted_excerpt": "tree/model-a/run_alpha/result.json:1", "expected_or_error": "35/100"}],
                    "case-b": [{"gate": "grader.py:1", "submitted_excerpt": "tree/model-b/run_beta/result.json:1", "expected_or_error": "10/100"}],
                }),
                encoding="utf-8",
            )
            ap = out_dir / "audit.json"
            ap.write_text(
                json.dumps({
                    "benchmark": "CustomKeyBench",
                    "version": "v1",
                    "scope_mode": "Trace-Backed",
                    "trace_sources": ["tree"],
                    "counter_review_method": "Independent Judge.",
                    "boundaries": ["Unit test."],
                    "tasks": [
                        {
                            "task_id": "case-a",
                            "verdict": "Accepted",
                            "category": "None",
                            "evidence_basis": "continuous-scored",
                            "execution_receipt": "tree/model-a/run_alpha/result.json",
                            "finding_reviews": [],
                            "summary": "Verified continuous score.",
                        },
                        {
                            "task_id": "case-b",
                            "verdict": "Refused",
                            "category": "C2",
                            "primary_finding": "F1",
                            "fault_location": "Evaluator",
                            "persistence": "Persistent",
                            "evidence": ["grader.py:1", "tree/model-b/run_beta/result.json:1"],
                            "finding_reviews": [{
                                "id": "F1",
                                "status": "confirmed",
                                "kind": "defect",
                                "basis": "observed",
                                "receipt": "tree/model-b/run_beta/result.json:1",
                                "reason": "Observed deduction on compliant output.",
                            }],
                            "summary": "Confirmed C2 deduction.",
                        },
                    ],
                }),
                encoding="utf-8",
            )
            rp = out_dir / "report.md"
            self.assertEqual(render_report.main([str(ap), "--out", str(rp), "--evidence-root", str(root)]), 0)
            self.assertEqual(lint_report.main([str(rp), "--audit-json", str(ap), "--evidence-root", str(root)]), 0)

            # Spoofed cross-task receipt in audit.json MUST fail render_report via auto-discovered task_col
            bad_ap = out_dir / "audit_spoof.json"
            bad_data = json.loads(ap.read_text(encoding="utf-8"))
            bad_data["tasks"][0]["execution_receipt"] = "tree/case-a/run_unexpected/result.json"
            bad_ap.write_text(json.dumps(bad_data), encoding="utf-8")
            self.assertEqual(render_report.main([str(bad_ap), "--out", str(out_dir / "bad.md"), "--evidence-root", str(root)]), 1)

            # Standalone lint without trace_summary.json works via CLI --task-col and rejects blank --task-col
            sum_path.unlink()
            self.assertEqual(
                lint_report.main([str(rp), "--audit-json", str(ap), "--evidence-root", str(root), "--task-col", "case_key"]),
                0,
            )
            self.assertEqual(
                lint_report.main([str(rp), "--audit-json", str(ap), "--evidence-root", str(root), "--task-col", "   "]),
                1,
            )
            # Empty --task-col without --audit-json must also fail (requires --audit-json)
            self.assertEqual(lint_report.main([str(rp), "--task-col", ""]), 1)

            # 5. Adversarial regressions: empty/null explicit key bypass, opaque task dict + instance_id,
            #    multi-summary task_col isolation, and relative audit.json inside batches/0001/
            empty_jl = root / "empty_key.jsonl"
            empty_jl.write_text(
                "\n".join([
                    json.dumps({"case_key": "case-a", "score": 0.0, "passed": False}),
                    json.dumps({"case_key": "", "score": 1.0, "passed": True}),
                    json.dumps({"case_key": None, "score": 1.0, "passed": True}),
                    json.dumps({"id": "case-a", "case_key": "", "score": 1.0, "passed": True}),
                ]) + "\n",
                encoding="utf-8",
            )
            (root / "empty_single.json").write_text(
                json.dumps({"case_key": "", "task_id": "case-a", "score": 1.0, "passed": True}),
                encoding="utf-8",
            )
            for bad_ref in ("empty_key.jsonl:2", "empty_key.jsonl:3", "empty_key.jsonl:4", "empty_key.jsonl", "empty_single.json"):
                with self.assertRaises(ValueError, msg=bad_ref):
                    lint_report.check_receipt(bad_ref, "case-a", roots, require_pass=True, explicit_task_col="case_key")
            with self.assertRaises(ValueError):
                lint_report.check_receipt("empty_key.jsonl", "nonexistent-task", roots, require_pass=True, explicit_task_col="case_key")

            # Opaque `task` dict must NOT mask `instance_id` when --task-col is omitted
            swe_jl = root / "swe.jsonl"
            swe_jl.write_text(
                json.dumps({"task": {"repo": "org/a"}, "instance_id": "inst-1", "passed": False}) + "\n"
                + json.dumps({"task": {"repo": "org/b"}, "instance_id": "inst-2", "passed": True}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                lint_report.check_receipt("swe.jsonl", "inst-1", roots, require_pass=True)
            with self.assertRaises(ValueError):
                lint_report.check_receipt("swe.jsonl", "missing-inst", roots, require_pass=True)
            with self.assertRaises(ValueError):
                lint_report.check_receipt("swe.jsonl:2", "inst-1", roots, require_pass=True)
            self.assertEqual(lint_report.check_receipt("swe.jsonl", "inst-2", roots, require_pass=True), "local")

            # Multi-summary isolation: Summary 1 has task_col="case_key", Summary 2 has no task_col
            ms_dir = root / "multi_sum"
            ms_dir.mkdir()
            (ms_dir / "trace_summary_1.json").write_text(
                json.dumps({
                    "task_col": "case_key",
                    "tasks": [{"task_id": "t1"}],
                    "artifact_dossier": [{"task_id": "t1", "receipt": "a/t1/result.json", "artifacts": [], "reward": 1.0, "passed": True}],
                }),
                encoding="utf-8",
            )
            (ms_dir / "trace_summary_2.json").write_text(
                json.dumps({
                    "tasks": [{"task_id": "t2"}],
                    "artifact_dossier": [{"task_id": "t2", "receipt": "b/t2/verifier/reward.txt", "artifacts": ["b/t2/result.json"], "reward": 1.0, "passed": True}],
                }),
                encoding="utf-8",
            )
            ms_idx = lint_report._load_trace_summary_index(ms_dir / "audit.json", None)
            self.assertEqual(lint_report._resolve_receipt_task_col(None, "t1", "a/t1/result.json", ms_idx, roots=roots), "case_key")
            self.assertIsNone(lint_report._resolve_receipt_task_col(None, "t2", "b/t2/result.json", ms_idx, roots=roots))
            self.assertIsNone(lint_report._resolve_receipt_task_col(None, "t_other", "c/result.json", ms_idx, roots=roots))

            # Relative audit.json inside batches/0001/ still discovers ../../trace_summary.json and its task_col
            b_root = root / "batched_out"
            b_part = b_root / "batches" / "0001"
            b_part.mkdir(parents=True)
            (b_root / "trace_summary.json").write_text(
                json.dumps({"task_col": "case_key", "tasks": [{"task_id": "case-a"}], "artifact_dossier": []}),
                encoding="utf-8",
            )
            (b_part / "task_ids.json").write_text(json.dumps(["case-a"]), encoding="utf-8")
            (b_part / "candidates.json").write_text(json.dumps({"case-a": []}), encoding="utf-8")
            (b_part / "audit.json").write_text(
                json.dumps({
                    "benchmark": "BatchedCustomKey",
                    "version": "v1",
                    "scope_mode": "Trace-Backed",
                    "trace_sources": ["tree"],
                    "counter_review_method": "Independent Judge.",
                    "boundaries": ["Unit test."],
                    "tasks": [{
                        "task_id": "case-a",
                        "verdict": "Accepted",
                        "category": "None",
                        "evidence_basis": "continuous-scored",
                        "execution_receipt": "tree/model-a/run_alpha/result.json",
                        "finding_reviews": [],
                        "summary": "Verified.",
                    }],
                }),
                encoding="utf-8",
            )
            old_cwd = pathlib.Path.cwd()
            try:
                import os
                os.chdir(b_part)
                self.assertEqual(
                    render_report.main(["audit.json", "--out", "report.md", "--evidence-root", str(root)]),
                    0,
                )
            finally:
                os.chdir(old_cwd)


if __name__ == "__main__":
    unittest.main(verbosity=2, buffer=True)
