"""Regression checks for the libc scheduler, selection, and result policy."""

import json
import runpy
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
runner = runpy.run_path(str(ROOT / "scripts/libc-suite.py"))
deps = sys.modules["suite.dependencies"]
engine = sys.modules["suite.engine"]


class SuiteTests(unittest.TestCase):
    def test_filters(self):
        select = runner["requested"]
        chosen = select(["string"], ["sqrt"])
        self.assertTrue({"wmemcmp", "strstr", "sqrt"} <= chosen)
        self.assertNotIn("cos", chosen)
        with self.assertRaises(ValueError):
            select([], ["not_a_registered_api"])
        self.assertEqual(select([], ["pthread_mutex_lock"]), {"pthread_mutex_lock"})
        with self.assertRaises(ValueError):
            select([], ["sqrtf128"])

    def test_transitive_and_aliased_references(self):
        exports = {"a": {"f", "alias"}, "b": {"g"}, "c": {"h"}, "d": {"unrelated"}}
        refs = {"a": {"h"}, "b": {"alias"}, "c": {"g"}}
        self.assertEqual(deps.closure(exports, refs, {"a"}), {"f", "alias", "g", "h"})

    def test_fallback(self):
        names = {"wmemcmp", "abs"}
        for change in ["include/a.h", "src/math/sqrt.s", "src/string/wmemcmp.c"]:
            with (
                patch.object(deps.subprocess, "check_output", return_value=change),
                patch.object(deps, "analyze", side_effect=ValueError("unavailable")),
            ):
                selected, report = deps.select([None, None], ["a", "b"], names)
                self.assertEqual(selected, names)
                self.assertIn("fallback", report)

    def test_result_policy(self):
        def classify(old, new, ref, exact=False):
            states = {
                name: {"status": 0, "raw": value}
                for name, value in zip(
                    ["before", "after", "glibc"], [old, new, ref], strict=True
                )
            }
            return engine.classify("wmemcmp", states, exact)

        self.assertEqual(classify("-32", "-1", "-1"), "match")
        self.assertEqual(classify("-32", "-1", "-1", True), "resolved")
        self.assertEqual(classify("1", "-1", "-1"), "resolved")
        self.assertEqual(classify("-1", "1", "-1"), "introduced")
        self.assertEqual(classify("1", "1", "-1"), "existing")
        self.assertEqual(classify("1", "0", "-1"), "diverged")
        self.assertEqual(classify("", "", ""), "execution_error")
        for failure in [-9, "timeout", 2]:
            observations = {
                side: {"status": failure, "raw": ""} for side in ("after", "glibc")
            }
            self.assertEqual(engine.classify("abs", observations), "execution_error")

    def test_audit_catches_missing_and_disagreeing_rows(self):
        row = {"index": 0, "classification": "resolved", "exact": "resolved"}
        results = {"wmemcmp": {"rows": [row]}}
        self.assertTrue(engine.audit({}, results))
        self.assertTrue(engine.audit({"wmemcmp": {"rows": []}}, results))
        self.assertFalse(engine.audit(results, results))

    def test_function_budgets(self):
        workers = {"after": "a", "glibc": "b"}
        with patch.object(
            engine, "observe", return_value={"status": 0, "raw": "42"}
        ) as call:
            _, record = engine.run_function(("strlen", workers, [0, 1], None, None))
            self.assertEqual(len(record["rows"]), 2)
            self.assertEqual(call.call_count, 4)
            self.assertEqual([c.args[2] for c in call.call_args_list], [0, 0, 1, 1])
            _, record = engine.run_function(("strlen", workers, [0, 1], 1e-12, None))
            self.assertEqual(len(record["rows"]), 1)

    def test_fixed_branch_report(self):
        output = subprocess.check_output(
            [
                sys.executable,
                "scripts/libc-suite.py",
                "--function",
                "strtol",
                "--branches",
            ],
            cwd=ROOT,
            text=True,
        )
        summary = json.loads(
            (Path(output.splitlines()[0]) / "summary.json").read_text()
        )
        for lib in ("musl", "glibc"):
            counts = summary["strtol_branches"][lib]
            self.assertGreater(counts["taken"], 0)
            self.assertLessEqual(counts["taken"], counts["total"])

    def test_history_and_reuse(self):
        args = [
            sys.executable,
            "scripts/libc-suite.py",
            "--module",
            "string",
            "--history",
            "b928c723^",
            "b928c723",
        ]

        def run(*extra):
            path = subprocess.check_output(
                args + list(extra), cwd=ROOT, text=True
            ).splitlines()[0]
            return path, json.loads((Path(path) / "summary.json").read_text())

        path, result = run("--refresh-analysis")
        self.assertEqual(result["selected"], ["wcsstr", "wcswcs", "wmemcmp"])
        self.assertEqual(result["changed"], ["wmemcmp"])
        self.assertEqual(result["missed"], [])
        self.assertEqual(result["incremental"]["classification"]["resolved"], 1)
        self.assertEqual(result["incremental"]["exact"]["resolved"], 2)
        _, reused = run("--baseline", path, "--mode", "incremental")
        self.assertTrue(reused["baseline_reused"])
        self.assertNotIn("missed", reused)
        self.assertEqual(reused["changed"], result["changed"])
        bad = subprocess.run(
            args + ["--baseline", path, "--function", "abs"],
            cwd=ROOT,
            check=False,
            capture_output=True,
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn(b"Cannot reuse baseline", bad.stderr)


if __name__ == "__main__":
    unittest.main()
