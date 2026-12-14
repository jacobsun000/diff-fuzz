from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from evaluate import APIS, CASES, HERE, build, cached, graph, replay, select, evaluate, parse_args


class EvaluationTests(unittest.TestCase):
    def run_experiment(self, *args):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = Path(tmp.name)
        for name in ("history", "cache"):
            (out / name).mkdir()
        with redirect_stdout(io.StringIO()):
            evaluate(parse_args(args), out, out / "history", out / "cache")
        rows = json.loads((out / "results.json").read_text())
        self.assertEqual(len(rows), 6)
        for row in rows:
            for summary in row["functions"]:
                stream = out / row["case"] / row["mode"] / summary["api"] / "inputs.bin"
                self.assertEqual(len(stream.read_bytes()), summary["executions"])
                self.assertEqual(hashlib.sha256(stream.read_bytes()).hexdigest(),
                                 summary["input_sha256"])
                self.assertEqual(set(summary["branches"]), {"candidate", "reference"})
        return rows

    def test_count_and_parallel_reproducibility(self):
        parallel = self.run_experiment("--cases", "10000", "--jobs", "3")
        serial = self.run_experiment("--cases", "10000")
        for row, repeat in zip(parallel, serial, strict=True):
            self.assertEqual(row["executions"], 10000 * len(row["targets"]))
            self.assertEqual(set(row["detected"]), CASES[row["case"]][2])
            self.assertEqual(row["false_alarms"], [])
            for a, b in zip(row["functions"], repeat["functions"], strict=True):
                for key in ("mismatches", "branches", "input_sha256", "corpus_size"):
                    self.assertEqual(a[key], b[key])

    def test_deadline_and_filter(self):
        rows = self.run_experiment("--seconds", "0.01", "--function", "parity")
        self.assertEqual(rows[3]["targets"], [])
        for row in rows:
            for fn in row["functions"]:
                self.assertEqual(fn["api"], "parity")
                self.assertGreaterEqual(fn["seconds"], 0.01)

    def test_small_budget(self):
        rows = self.run_experiment("--cases", "1", "--function", "score")
        for row in rows:
            self.assertEqual(row["executions"], len(row["targets"]))

    def test_invalid_flags(self):
        for flags in (["--seconds", "nan"], ["--cases", "0"], ["--jobs", "-1"],
                      ["--seconds", "1", "--cases", "1"]):
            completed = subprocess.run([sys.executable, "-B", HERE / "evaluate.py", *flags],
                                       capture_output=True)
            self.assertEqual(completed.returncode, 2)

    def test_dependency_selection(self):
        before = (HERE / "before.c").read_text()
        old = graph(before)
        self.assertEqual(select(old, old), set())
        for case, (src, dst, affected) in CASES.items():
            new = graph(before.replace(src, dst))
            self.assertEqual(select(old, new), affected or {"parity"}, case)

    def test_unknown_dependencies(self):
        self.assertIsNone(graph("int call(int (*f)(int)) { return f(1); }"))
        self.assertEqual(select(None, {}), set(APIS))

    def test_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(cached(root, ["a"], lambda: 5), (5, False))
            self.assertEqual(cached(root, ["a"], lambda: 7), (5, True))
            self.assertEqual(cached(root, ["b"], lambda: 7), (7, False))

    def test_ground_truth_for_every_byte(self):
        before = (HERE / "before.c").read_text()
        for case, (src, dst, truth) in CASES.items():
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                binary = build(root, before.replace(src, dst))
                rows, hit = replay(binary, 7, set(range(256)), root, case)
                self.assertFalse(hit)
                self.assertEqual({row["api"] for row in rows}, truth)
                self.assertEqual(replay(binary, 7, set(range(256)), root, case), (rows, True))


if __name__ == "__main__":
    unittest.main()
