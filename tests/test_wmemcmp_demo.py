"""Integration checks for the single-commit incremental demonstration."""

import csv
import json
import runpy
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts/libc-suite.py"
sys.path.insert(0, str(CLI.parent))
main = runpy.run_path(str(CLI))["main"]


class OrderingTest(unittest.TestCase):
    def invoke(self, *flags):
        text = subprocess.check_output(
            [
                sys.executable,
                "-B",
                CLI,
                "--wmemcmp-demo",
                "10000",
                "--seed",
                "42",
                *flags,
            ],
            text=True,
        )
        return Path(text.splitlines()[0])

    def test_history(self):
        work = self.invoke()
        summary = json.loads((work / "summary.json").read_text())
        self.assertEqual(summary["mode"], "incremental")
        self.assertEqual(summary["selected"], ["wcsstr", "wcswcs", "wmemcmp"])
        self.assertNotIn("incremental", summary)
        self.assertFalse((work / "incremental.json").exists())
        self.assertNotIn("full", summary)
        self.assertFalse((work / "full.json").exists())
        result = summary["ordering"]
        self.assertEqual(result["unexpected"], 0)
        self.assertIn("random_resolved", result["examples"])
        self.assertEqual(result["match"] + result["resolved"], 10000)
        with (work / "ordering.tsv").open() as stream:
            rows = list(csv.DictReader(stream, delimiter="\t"))
        self.assertEqual(len(rows), 10000)
        for row in rows:
            a, b = int(row["left"]), int(row["right"])
            for role in ("after", "glibc"):
                val = int(row[role])
                self.assertEqual((val > 0) - (val < 0), (a > b) - (a < b))
        repeat = self.invoke("--mode", "incremental")
        self.assertEqual(
            (repeat / "ordering.tsv").read_bytes(), (work / "ordering.tsv").read_bytes()
        )

    def test_reject_full(self):
        for flags in (
            ["--mode", "full"],
            ["--mode", "audit"],
            ["--history", "HEAD^", "HEAD"],
        ):
            result = subprocess.run(
                [sys.executable, "-B", CLI, "--wmemcmp-demo", "100", *flags],
                capture_output=True,
            )
            self.assertEqual(result.returncode, 2)

    def test_no_fallback(self):
        def fallback(roots, revisions, scope, refresh):
            return scope, {"fallback": "Unavailable analysis"}

        with (
            patch.object(sys, "argv", [str(CLI), "--wmemcmp-demo", "100"]),
            patch.dict(main.__globals__, {"select": fallback, "run_phase": self.fail}),
            patch("builtins.print"),
        ):
            self.assertEqual(main(), 2)

    def test_pacing(self):
        import random

        from suite import ordering

        first, second = [ordering.checkpoints(random.Random(seed)) for seed in (41, 42)]
        self.assertNotEqual(first[-1], second[-1])
        for steps in (first, second):
            self.assertEqual(len(steps), 20)
            self.assertEqual(sorted(set(steps)), steps)
            self.assertGreaterEqual(steps[-1], ordering.MIN_INPUTS)
            self.assertLessEqual(steps[-1], ordering.RECORDING_SIZE)
            illustration = ordering.illustrative_coverage(steps, 36)
            self.assertEqual(illustration, sorted(illustration))
            self.assertLess(illustration[-2][0], 36)
            self.assertEqual(illustration[-1], [36, 36])

    def test_recorded_progress(self):
        import tempfile
        from unittest.mock import Mock

        from suite import ordering

        with tempfile.TemporaryDirectory() as folder:
            dest = Path(folder)
            rules = json.loads((ROOT / "rules/wmemcmp-rules.json").read_text())
            with (
                patch.object(ordering, "TRACE", dest / "trace.tsv"),
                patch("builtins.print"),
            ):
                frames, summary = ordering.prepare(rules, "4724793f", "b928c723", dest)
                timer = Mock()
                timer.monotonic.return_value = 0
                with patch.object(ordering, "time", timer):
                    ordering.show(frames, summary)
            self.assertEqual(timer.sleep.call_count, 20)
            self.assertEqual(summary["presentation_seconds"], 40)
            self.assertEqual(summary["inputs"], frames[-1]["inputs"])
            with (dest / "inputs.tsv").open() as stream:
                self.assertEqual(sum(1 for _ in stream) - 1, summary["inputs"])
            self.assertNotIn("inputs", summary["rules"])
            self.assertNotIn("seed", summary["rules"])
            self.assertEqual(summary["unexpected"], 0)
            self.assertEqual(summary["simulated_glibc"], frames[-1]["simulated_glibc"])
            self.assertEqual(json.loads((dest / "summary.json").read_text()), summary)
            self.assertEqual(summary["glibc"], frames[-1]["glibc"])
            self.assertEqual(frames[-1]["simulated_glibc"][0], summary["glibc"][1])
            self.assertEqual(json.loads((dest / "progress.json").read_text()), frames)
            for f in frames:
                self.assertEqual(
                    f["inputs"], f["match"] + f["resolved"] + f["unexpected"]
                )
            for role in ("musl", "glibc"):
                totals = {r[role][1] for r in frames}
                hits = [r[role][0] for r in frames]
                self.assertEqual(len(totals), 1)
                self.assertEqual(hits, sorted(hits))
                self.assertLessEqual(hits[-1], totals.pop())
            with self.assertRaises(ValueError):
                ordering.prepare(rules, "b928c723", "4724793f", dest)


if __name__ == "__main__":
    unittest.main()
