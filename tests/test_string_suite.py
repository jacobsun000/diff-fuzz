"""Checks for the finite string scheduler, including a real two-library run."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from suite.string_cases import CALLS, batches, choose  # noqa: E402


class StringTests(unittest.TestCase):
    def test_pool(self):
        self.assertEqual(len(CALLS), 12)
        for api, args in CALLS.items():
            table = batches(api)
            self.assertEqual(len(table), 12)
            calls = set()
            for group in table.values():
                for row in group:
                    self.assertLess(max(len(row["a"]), len(row["b"]), row["n"]), 96)
                    key = tuple(row[k] for k in args.split(","))
                    self.assertNotIn(key, calls)
                    calls.add(key)

    def test_each_side_changes_order(self):
        remaining = [("words", 1), ("short", 1)]
        for gain in [(2, 0), (0, 2)]:
            self.assertEqual(
                choose(remaining, {"short": [gain], "words": [(0, 0)]}), remaining[1]
            )
        self.assertEqual(
            choose(remaining, {"short": [(0, 0)], "words": [(0, 0)]}), remaining[0]
        )

    def test_coverage_stop(self):
        cmd = [sys.executable, "-B", ROOT / "scripts/string-suite.py", "--mode", "full"]
        for api in ("strlen", "strspn", "strcspn"):
            cmd.extend(["--function", api])

        def run(*flags):
            path = subprocess.check_output([*cmd, *flags], text=True).splitlines()[0]
            return json.loads((Path(path) / "full.json").read_text())

        complete = run()
        short = run("--stop-when-covered")
        for api, row in short.items():
            baseline = complete[api]
            self.assertEqual(len(baseline["trace"]), 12)
            self.assertEqual(row["differences"], {})
            self.assertEqual(row["branches"], baseline["branches"])
            self.assertEqual(row["trace"], baseline["trace"][: len(row["trace"])])
            self.assertLess(row["cases"], baseline["cases"])
            for taken, total in row["branches"].values():
                self.assertEqual(taken, total)
            self.assertTrue(any(row["trace"][-1]["new_branches"].values()))

    def test_limited_audit(self):
        output = subprocess.check_output(
            [
                sys.executable,
                "-B",
                ROOT / "scripts/string-suite.py",
                "--function",
                "strstr",
                "--function",
                "memcmp",
                "--batches",
                "5",
                "--jobs",
                "2",
            ],
            text=True,
        )
        work = Path(output.splitlines()[0])
        summary = json.loads((work / "summary.json").read_text())
        self.assertEqual(summary["incremental"]["targets"], ["strstr"])
        self.assertEqual(summary["inconsistent"], [])
        self.assertEqual(summary["missed"], [])
        full = json.loads((work / "full.json").read_text())
        for row in full.values():
            self.assertEqual(len(row["trace"]), 5)
            prior = row["trace"][:4]
            best = max(prior, key=lambda t: sum(map(len, t["new_branches"].values())))
            self.assertEqual(row["trace"][4]["group"][0], best["group"][0])
            for side, (taken, total) in row["branches"].items():
                ids = [i for t in row["trace"] for i in t["new_branches"][side]]
                self.assertEqual(len(set(ids)), taken)
                self.assertEqual(len(ids), taken)
                self.assertGreater(taken, 0)
                self.assertLess(max(ids), total)


if __name__ == "__main__":
    unittest.main()
