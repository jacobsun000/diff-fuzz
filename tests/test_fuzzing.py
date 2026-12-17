"""Regression tests for adapter campaigns, rules and the history evaluator."""

import hashlib
import json
import os
import runpy
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from suite import dependencies, fuzzing, rules  # noqa: E402

history = runpy.run_path(str(ROOT / "scripts/evaluate-history.py"))
SAME = {api: "same implementation units as the linked library" for api in fuzzing.REQUIRED}
METAS = {role: {"native": SAME} for role in fuzzing.ROLES}
PAIR = ["4724793f96b163e95cb15e1b7374ff2b0434ed15", "b928c7234f62c35a9b4927586ff4c3cbf6e513b5"]


def side(native, status="ok", observed=None):
    return {"status": status, "native": native, "observed": native if observed is None else observed}


def record(api, before, after, glibc, **extra):
    sides = {"before": before, "after": after, "glibc": glibc}
    sides = {r: s if isinstance(s, dict) else side(s) for r, s in sides.items()}
    return dict(index=0, sides=sides, **extra)


FAKE = """#!{python}
import os, sys, time
BEHAVIOR = {behavior!r}
if sys.argv[1:] == ["--protocol"]:
    print("difffuzz-v1"); sys.exit(0)
if sys.argv[1:] == ["--adapters"]:
    print("strlen"); sys.exit(0)
data = sys.stdin.buffer.read()
at = 0
out = []
while at < len(data):
    n = int.from_bytes(data[at:at + 4], "little"); rec = data[at + 4:at + 4 + n]; at += 4 + n
    text = rec[4:]
    action = BEHAVIOR.get(text.decode("latin1"))
    if action == "sleep":
        time.sleep(5)
    elif action == "crash":
        sys.stdout.write("".join(out)); sys.stdout.flush(); os.kill(os.getpid(), 9)
    elif action == "garbage":
        out.append("garbage\\n"); continue
    elif action == "nocoverage":
        out.append("R\\t%d\\t%d\\t0\\t\\n" % (len(text), len(text))); continue
    elif action == "wrong":
        out.append("R\\t%d\\t%d\\t1\\t1:2\\n" % (len(text) + 1, len(text) + 1)); continue
    length = len(text) {offset}
    out.append("R\\t%d\\t%d\\t1\\t1:%x\\n" % (length, length, 2 + len(text) % {modulus}))
sys.stdout.write("".join(out))
"""


class FakeWorkers:
    """Protocol-speaking stand-ins for the three library workers."""

    def __init__(self, directory, behaviors=None, offset=None, modulus=7):
        self.paths = {}
        for role in fuzzing.ROLES:
            path = Path(directory) / role
            path.write_text(
                FAKE.format(
                    python=sys.executable,
                    behavior=(behaviors or {}).get(role, {}),
                    offset=(offset or {}).get(role, ""),
                    modulus=modulus,
                )
            )
            path.chmod(0o755)
            self.paths[role] = path


class RuleTests(unittest.TestCase):
    def write(self, folder, data):
        path = Path(folder) / "rules.json"
        path.write_text(json.dumps(data))
        return path

    def test_catalog_matches_comparator(self):
        catalog = rules.load_catalog()
        self.assertEqual(len(catalog), 739)
        self.assertEqual(catalog["wmemcmp"]["compare"], "sign")
        self.assertEqual(catalog["wcswcs"]["compare"], "full")
        self.assertEqual(rules.load_replay()["function"], "wmemcmp")

    def test_invalid_catalogs_are_rejected_with_actionable_errors(self):
        good = json.loads(rules.CATALOG.read_text())
        with tempfile.TemporaryDirectory() as folder:
            cases = {
                "single replay rule": (good[0], "rules/wmemcmp-rules.json"),
                "wrong compare": (
                    [dict(r, compare="full", expected="exact") if r["function"] == "wmemcmp" else r for r in good],
                    "comparator applies compare='sign'",
                ),
                "missing function": (good[1:], "no rule for 1 registered"),
                "duplicate": (good + good[:1], "duplicate rule"),
                "unknown": (good + [dict(good[0], function="not_registered")], "no registered input table"),
                "extra key": ([dict(good[0], note=1)] + good[1:], "exactly the keys"),
            }
            for name, (data, message) in cases.items():
                with self.subTest(name), self.assertRaises(rules.RuleError) as ctx:
                    rules.load_catalog(self.write(folder, data))
                self.assertIn(message, str(ctx.exception))
            bad = Path(folder) / "bad.json"
            bad.write_text("{")
            with self.assertRaisesRegex(rules.RuleError, "invalid JSON"):
                rules.load_catalog(bad)

    def test_invalid_replay_rules(self):
        base = json.loads(rules.REPLAY.read_text())
        with tempfile.TemporaryDirectory() as folder:
            for data, message in [
                ([base], "found an array"),
                (dict(base, compare="tolerance"), "compare must be"),
                (dict(base, function="strcmp"), "supports only"),
            ]:
                with self.assertRaisesRegex(rules.RuleError, message):
                    rules.load_replay(self.write(folder, data))
            path = self.write(folder, dict(base, compare="exact"))
            self.assertEqual(rules.load_replay(path)["compare"], "exact")
            # The demo entry point refuses the catalog before building anything.
            result = subprocess.run(
                [sys.executable, "-B", ROOT / "scripts/suite.py", ROOT / "rules/libc.json", "a", "b"],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("found an array", result.stderr)
            result = subprocess.run(
                [sys.executable, "-B", ROOT / "scripts/libc-suite.py", "--rules", path, "--list"],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("expected a JSON array", result.stderr)


class ClassificationTests(unittest.TestCase):
    def verdict(self, api, *outputs, metas=METAS):
        return fuzzing.interpret(api, record(api, *outputs), metas)

    def test_three_way_classes(self):
        cases = [
            (("1", "-1", "-1"), "resolved", "resolved", "changed", "wmemcmp|resolved"),
            (("-1", "1", "-1"), "introduced", "introduced", "changed", "wmemcmp|introduced"),
            (("1", "1", "-1"), "existing", "existing", "same", None),
            (("1", "0", "-1"), "diverged", "diverged", "changed", "wmemcmp|diverged"),
            (("-32", "-1", "-1"), "match", "resolved", "magnitude", "wmemcmp|magnitude-only"),
            (("-1", "-1", "-1"), "match", "match", "same", None),
        ]
        for outputs, semantic, exact, before_after, key in cases:
            with self.subTest(outputs):
                v = self.verdict("wmemcmp", *outputs)
                self.assertEqual((v["semantic"], v["exact"], v["before_after"]), (semantic, exact, before_after))
                self.assertEqual(fuzzing.finding_key("wmemcmp", v), key)
        self.assertEqual(fuzzing.CLASS_NAMES["existing"], "persistent")
        self.assertEqual(fuzzing.CLASS_NAMES["diverged"], "changed")

    def test_strtol_rule_keeps_value_consumed_and_range(self):
        v = self.verdict("strtol", "0,1,none", "0,0,EINVAL", "0,unset,EINVAL")
        self.assertEqual((v["semantic"], v["before_after"]), ("resolved", "changed"))
        v = self.verdict("strtol", "0,0,EINVAL", "0,0,EINVAL", "0,0,none")
        self.assertEqual((v["semantic"], v["exact"]), ("match", "existing"))
        v = self.verdict("strtol", "5,1,none", "5,1,none", "5,1,ERANGE")
        self.assertEqual(v["semantic"], "existing")
        v = self.verdict("strtol", "7,1,none", "7,2,none", "7,1,none")
        self.assertEqual(v["semantic"], "introduced")

    def test_unexpected_outputs_are_execution_errors(self):
        for failure in ["timeout", "crash:11", "malformed", "coverage", "invalid", "exit:3"]:
            with self.subTest(failure):
                v = self.verdict("strlen", side("", failure), "3", "3")
                self.assertEqual(v["semantic"], "execution_error")
                self.assertEqual(v["failures"], [f"before:{failure}"])
                self.assertTrue(fuzzing.finding_key("strlen", v).startswith("strlen|execution_error"))
        v = self.verdict("strlen", side("3", observed="4"), "3", "3")
        self.assertEqual(v["failures"], ["before:instrumentation_mismatch"])
        optimized = dict(METAS, glibc={"native": {"strcmp": "optimized glibc implementation"}})
        v = fuzzing.interpret("strcmp", record("strcmp", "1", "1", side("1", observed="7")), optimized)
        self.assertEqual(v["semantic"], "match")


class SelectionTests(unittest.TestCase):
    def test_caller_removed_in_child_is_still_selected(self):
        sides = [
            {"affected": ["wmemcmp", "wcsstr"], "paths": {"wcsstr": ["wcsstr", "changed:obj/src/string/wmemcmp.lo"]}},
            {"affected": ["wmemcmp"], "paths": {}},
        ]
        with (
            patch.object(dependencies.subprocess, "check_output", return_value="src/string/wmemcmp.c\n"),
            patch.object(dependencies, "analyze", side_effect=sides),
        ):
            selected, report = dependencies.select([None, None], ["a", "b"], {"wmemcmp", "wcsstr", "strlen"})
        self.assertEqual(selected, {"wmemcmp", "wcsstr"})
        self.assertEqual(report["reasons"]["wcsstr"], [{"side": 0, "path": sides[0]["paths"]["wcsstr"]}])
        self.assertNotIn("fallback", report)

    def test_fallbacks(self):
        names = {"wmemcmp", "strlen"}
        cases = [
            ("include/string.h\n", None, "Unclassified changes"),
            ("", None, "Unclassified changes"),
            ("src/string/memmove.c\n", ValueError("Missing compiled translation unit"), "Missing compiled"),
            ("src/math/sqrt.c\n", [{"affected": ["sqrt"]}, {"affected": ["sqrt"]}], "No registered API"),
        ]
        for diff, analysis, reason in cases:
            with self.subTest(diff):
                with (
                    patch.object(dependencies.subprocess, "check_output", return_value=diff),
                    patch.object(dependencies, "analyze", side_effect=analysis),
                ):
                    selected, report = dependencies.select([None, None], ["a", "b"], names)
                self.assertEqual(selected, names)
                self.assertIn(reason, report["fallback"])

    def test_paths_explain_closure(self):
        defined = {"a": {"f", "alias"}, "b": {"g"}, "c": {"h"}, "d": {"x"}}
        refs = {"a": {"h"}, "b": {"alias"}, "c": {"g"}}
        paths = dependencies.explain(defined, refs, {"a"})
        self.assertEqual(set(paths), dependencies.closure(defined, refs, {"a"}))
        self.assertEqual(paths["h"], ["h", "g", "alias", "changed:a"])


class CampaignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fuzzing.campaign_binary()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        for path in self.dir.rglob("*"):
            if path.is_dir():
                path.chmod(0o755)
        self.tmp.cleanup()

    def run_campaign(self, workers, name, **options):
        options.setdefault("cases", 300)
        options.setdefault("batch", 64)
        return fuzzing.campaign("strlen", workers.paths, self.dir / name, options.pop("seed", 1), **options)

    def test_deterministic_streams(self):
        workers = FakeWorkers(self.dir)
        a = self.run_campaign(workers, "a")
        b = self.run_campaign(workers, "b")
        c = self.run_campaign(workers, "c", seed=2)
        self.assertEqual(a["executed"], 300)
        for key in ("input_chain", "outcome_chain", "stream_seed"):
            self.assertEqual(a[key], b[key])
        self.assertNotEqual(a["input_chain"], c["input_chain"])
        self.assertGreater(a["origins"]["mutation"], 0)
        self.assertEqual(sum(a["origins"].values()), 300)
        # The stream seed depends only on the base seed and the API name. The
        # stream also depends on the recorded batch size, never on job order.
        self.assertEqual(a["stream_seed"], self.run_campaign(workers, "d", batch=7)["stream_seed"])
        one, _ = fuzzing.run_policy(["strlen"], workers.paths, METAS, self.dir / "j1", 1, 1, cases=300, batch=64)
        many, _ = fuzzing.run_policy(["strlen"], workers.paths, METAS, self.dir / "j4", 1, 4, cases=300, batch=64)
        self.assertEqual(one["strlen"]["input_chain"], a["input_chain"])
        self.assertEqual(many["strlen"]["outcome_chain"], a["outcome_chain"])

    def test_timeouts_crashes_and_malformed_responses_are_attributed(self):
        workers = FakeWorkers(
            self.dir,
            behaviors={
                "before": {"hello world": "sleep", "abc": "crash"},
                "after": {"a": "garbage", "": "nocoverage"},
                "glibc": {"\xff\x80": "wrong"},
            },
        )
        summary = fuzzing.campaign("strlen", workers.paths, self.dir / "run", 1, cases=12, batch=12, timeout_ms=500)
        rows = {bytes.fromhex(r["input"])[4:]: r for r in fuzzing.records(self.dir / "run/records.jsonl")}
        self.assertEqual(rows[b"hello world"]["sides"]["before"]["status"], "timeout")
        self.assertEqual(rows[b"abc"]["sides"]["before"]["status"], "crash:9")
        self.assertEqual(rows[b"a"]["sides"]["after"]["status"], "malformed")
        self.assertEqual(rows[b""]["sides"]["after"]["status"], "coverage")
        self.assertEqual(rows[b"\xff\x80"]["sides"]["glibc"]["status"], "malformed")
        self.assertEqual(rows[b"hello world"]["sides"]["after"]["status"], "ok")
        self.assertEqual(summary["statuses"]["before:timeout"], 1)
        self.assertEqual(summary["executed"], 12)

    def test_frozen_corpus_is_read_only_and_policy_writes_are_isolated(self):
        store = self.dir / "store"
        target = store / "strlen" / fuzzing.schema_of("strlen")
        target.mkdir(parents=True)
        seed = (5).to_bytes(4, "little") + b"zzzzz"
        name = hashlib.sha256(seed).hexdigest() + ".input"
        (target / name).write_bytes(seed)
        (target / "bad.input").write_bytes(b"\x01")
        info = fuzzing.freeze(store, ["strlen"], self.dir / "frozen")
        self.assertEqual(info["files"], 2)
        frozen = self.dir / "frozen" / "strlen" / fuzzing.schema_of("strlen")
        before = {p.name: (p.read_bytes(), p.stat().st_mode) for p in frozen.iterdir()}
        self.assertTrue(all(not mode & stat.S_IWUSR for _, mode in before.values()))
        workers = FakeWorkers(self.dir)
        runs = []
        for policy in ("full", "incremental"):
            summary = self.run_campaign(workers, f"{policy}/strlen", corpus=self.dir / "frozen" / "strlen" / fuzzing.schema_of("strlen"))
            self.assertEqual(summary["frozen"]["files"], 1)
            self.assertEqual(summary["frozen"]["skipped_incompatible"], 1)
            self.assertEqual(summary["origins"]["corpus"], 1)
            runs.append(summary)
        self.assertEqual(runs[0]["input_chain"], runs[1]["input_chain"])
        after = {p.name: (p.read_bytes(), p.stat().st_mode) for p in frozen.iterdir()}
        self.assertEqual(before, after)
        self.assertEqual(sorted(p.name for p in target.iterdir()), sorted(["bad.input", name]))
        self.assertTrue((self.dir / "full/strlen/corpus" / name).exists())
        added = fuzzing.merge(store, [self.dir / "full", self.dir / "incremental"])
        self.assertGreater(added, 0)
        self.assertEqual(fuzzing.merge(store, [self.dir / "full", self.dir / "incremental"]), 0)

    def test_audit_rejects_an_omitted_change(self):
        workers = FakeWorkers(self.dir, offset={"after": "- (len(text) == 3)"})
        full, _ = fuzzing.run_policy(["strlen"], workers.paths, METAS, self.dir / "full", 1, 1, cases=200)
        self.assertIn("strlen|introduced", full["strlen"]["findings"])
        problems = fuzzing.audit({}, full)
        self.assertEqual(problems, [["strlen", "omitted change", ["strlen|introduced"]]])
        same, _ = fuzzing.run_policy(["strlen"], workers.paths, METAS, self.dir / "inc", 1, 1, cases=200)
        self.assertEqual(fuzzing.audit(same, full), [])
        other, _ = fuzzing.run_policy(["strlen"], workers.paths, METAS, self.dir / "seed2", 2, 1, cases=200)
        self.assertEqual(fuzzing.audit(other, full)[0][1], "stream or outcome disagreement")
        # Replay confirms the finding and minimization keeps its class.
        first = bytes.fromhex(full["strlen"]["findings"]["strlen|introduced"]["first"]["input"])
        verdicts = fuzzing.replay("strlen", workers.paths, METAS, [first], self.dir / "replay")
        self.assertEqual(fuzzing.finding_key("strlen", next(iter(verdicts.values()))), "strlen|introduced")
        result = fuzzing.minimize("strlen", workers.paths, METAS, first, self.dir / "min", 100)
        self.assertTrue(result["preserved"])
        self.assertLessEqual(len(result["minimized"]), len(result["original"]))


class CacheTests(unittest.TestCase):
    def test_keys_cover_every_dependency(self):
        base = dict(layout=fuzzing.LAYOUT, args=["gcc", "-O2", "-c", "x.c"], cwd="/t", identity="src", gcc="16")
        key = fuzzing.digest(*base.values())
        for field, value in [
            ("layout", "fuzzing-v0"),
            ("args", ["gcc", "-O3", "-c", "x.c"]),
            ("cwd", "/u"),
            ("identity", "src2"),
            ("gcc", "17"),
        ]:
            changed = dict(base, **{field: value})
            self.assertNotEqual(fuzzing.digest(*changed.values()), key, field)
        self.assertNotEqual(fuzzing.digest([b"a"]), fuzzing.digest([b"b"]))

    def test_object_cache_invalidates_on_source_or_flag_change(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            src = folder / "unit.c"
            src.write_text("int unit(int x) { return x ? 1 : 2; }\n")
            args = ["gcc", "-c", "-O1", str(src), "-o", "OUT"]
            first = fuzzing.compile_unit(args, folder, folder / "cache", fuzzing.digest(src.read_bytes()), "t")
            again = fuzzing.compile_unit(args, folder, folder / "cache", fuzzing.digest(src.read_bytes()), "t")
            self.assertEqual(first, again)
            src.write_text("int unit(int x) { return x ? 3 : 4; }\n")
            edited = fuzzing.compile_unit(args, folder, folder / "cache", fuzzing.digest(src.read_bytes()), "t")
            self.assertNotEqual(first, edited)
            flags = fuzzing.compile_unit([*args[:2], "-O2", *args[3:]], folder, folder / "cache", fuzzing.digest(src.read_bytes()), "t")
            self.assertNotEqual(edited, flags)
            self.assertIn("__sanitizer_cov_trace_pc", subprocess.check_output(["nm", "-u", flags], text=True))
            # Snapshots drop entries from an excluded tree and copy the rest.
            copied = fuzzing.snapshot(folder / "cache", folder / "snap", exclude=["t"])
            self.assertEqual(copied, {})
            copied = fuzzing.snapshot(folder / "cache", folder / "snap2")
            self.assertEqual(copied["objects"], 3)


class RealWorkerTests(unittest.TestCase):
    """Built workers for the known wmemcmp fix (requires the pinned libraries)."""

    @classmethod
    def setUpClass(cls):
        roots = fuzzing.prepare_roots({"before": PAIR[0], "after": PAIR[1]}, 4)
        cls.roots = roots
        cls.workers, cls.metas, cls.available, cls.unavailable, _ = fuzzing.prepare(roots, fuzzing.REQUIRED)

    def raw(self, api, data):
        frame = len(data).to_bytes(4, "little") + data
        return subprocess.check_output([self.workers["after"], api], input=frame, env={"LC_ALL": "C"}).decode()

    def test_every_required_adapter_is_instrumented(self):
        self.assertEqual(self.available, set(fuzzing.REQUIRED))
        self.assertEqual(self.unavailable, {})
        for role, meta in self.metas.items():
            for api in fuzzing.REQUIRED:
                self.assertTrue(meta["instrumented_files"][api], (role, api))
        self.assertIn("optimized", self.metas["glibc"]["native"]["wmemcmp"])
        self.assertIn("same", self.metas["glibc"]["native"]["strtol"])

    def test_adapter_boundaries_in_the_worker(self):
        def fields(*parts):
            return b"".join(len(p).to_bytes(4, "little") + p for p in parts)

        n = lambda v: v.to_bytes(8, "little")  # noqa: E731
        w = lambda *xs: b"".join(x.to_bytes(4, "little", signed=True) for x in xs)  # noqa: E731
        for api, data, reason in [
            ("memcmp", fields(b"ab", b"abc", n(3)), "size exceeds a buffer"),
            ("memchr", fields(b"ab", (0).to_bytes(4, "little"), n(3)), "size exceeds the buffer"),
            ("strlen", fields(b"a\0"), "embedded NUL"),
            ("strlen", fields(b"a") + b"x", "bad framing"),
            ("wcsstr", fields(w(1, 0), w(1)), "embedded wide NUL"),
            ("wmemcmp", fields(b"abc", w(1), n(0)), "misaligned wide array"),
            ("strchr", fields(b"a", b"\0\0"), "int field must be 4 bytes"),
            ("strtol", b"37\n1", "base above 36"),
            ("strtol", b"10\n1\x002", "embedded NUL"),
            ("strtol", b"x\n1", "non-digit base"),
            ("strtol", b"1234\n1", "missing base line"),
        ]:
            with self.subTest(api=api, reason=reason):
                self.assertEqual(self.raw(api, data), f"I\t{reason}\n")
        out = self.raw("memcmp", fields(b"ab", b"abd", n(2))).split("\t")
        self.assertEqual(out[:3], ["R", "0", "0"])
        self.assertGreater(int(out[3]), 0)

    def test_selection_and_wchar_extremes(self):
        selected, analysis = dependencies.select(self.roots, PAIR, set(fuzzing.REQUIRED))
        self.assertEqual(selected, {"wmemcmp", "wcsstr", "wcswcs"})
        self.assertEqual(analysis["files"], ["src/string/wmemcmp.c"])
        self.assertTrue(all(analysis["reasons"][api] for api in selected))
        lo, hi = -(2**31), 2**31 - 1
        cases = {
            (lo, hi): ("resolved", "1", "-1"),
            (hi, lo): ("resolved", "-1", "1"),
            (-1, 1): ("match", "-2", "-1"),
        }
        inputs = []
        for a, b in cases:
            data = b"".join(len(p).to_bytes(4, "little") + p for p in (
                a.to_bytes(4, "little", signed=True), b.to_bytes(4, "little", signed=True), (1).to_bytes(8, "little")))
            inputs.append(data)
        with tempfile.TemporaryDirectory() as folder:
            verdicts = fuzzing.replay("wmemcmp", self.workers, self.metas, inputs, Path(folder))
            rows = {r["sha256"]: r for r in fuzzing.records(Path(folder) / "replay/records.jsonl")}
        for data, (pair, (semantic, before, after)) in zip(inputs, cases.items(), strict=True):
            sha = hashlib.sha256(data).hexdigest()
            self.assertEqual(verdicts[sha]["semantic"], semantic, pair)
            self.assertEqual(rows[sha]["sides"]["before"]["native"], before)
            self.assertEqual(rows[sha]["sides"]["after"]["native"], after)
            self.assertEqual(int(rows[sha]["sides"]["glibc"]["native"]) < 0, int(after) < 0)


class EvaluatorTests(unittest.TestCase):
    def manifest(self, folder, **changes):
        data = json.loads((ROOT / "experiments/history.json").read_text())
        data.update(changes)
        path = Path(folder) / "m.json"
        path.write_text(json.dumps(data))
        return path

    def test_manifest_validation(self):
        load = history["load_manifest"]
        error = history["ManifestError"]
        manifest = load(ROOT / "experiments/history.json")
        self.assertGreaterEqual(len(manifest["pairs"]), 5)
        self.assertEqual(history["contract"](manifest, manifest["pairs"]), [])
        with tempfile.TemporaryDirectory() as folder:
            pairs = manifest["pairs"]
            for bad in [
                [dict(pairs[0], before=pairs[0]["before"][:8])],
                [dict(pairs[0], label="bugfix")],
                [pairs[0], dict(pairs[0], id="copy")],
                [dict(pairs[0], expect=None)],
                [pairs[0], dict(pairs[1], id=pairs[0]["id"])],
            ]:
                with self.assertRaises(error):
                    load(self.manifest(folder, pairs=bad))
            gaps = history["contract"](dict(manifest, config=dict(manifest["config"], repeats=1)), pairs[:2])
            self.assertIn("1 repeats < 5", gaps)
            self.assertTrue(any("pairs" in g for g in gaps))

    def test_timing_summary_and_attribution(self):
        samples = [
            {"full": {"measured": 2.0, "end_to_end": 9}, "incremental": {"measured": 1.0, "end_to_end": 10}},
            {"full": {"measured": 3.0, "end_to_end": 9}, "incremental": {"measured": 1.0, "end_to_end": 8}},
        ]
        stats = history["summarize_timing"](samples)
        self.assertEqual(stats["measured"]["verdict"], "incremental faster")
        self.assertEqual(stats["measured"]["speedup"]["median"], 2.5)
        self.assertEqual(stats["end_to_end"]["verdict"], "inconclusive")
        full = {"findings": {"wmemcmp|resolved": 3, "strlen|introduced": 1, "strcmp|diverged": 2}}
        inc = {"findings": {"wmemcmp|resolved": 3, "wcsstr|introduced": 1}}
        verdicts = {"strlen|introduced": {"confirmed": True}, "strcmp|diverged": {"confirmed": False},
                    "wcsstr|introduced": {"confirmed": True}}
        causes = {a["key"]: a["cause"] for a in history["attribute"](full, inc, verdicts, ["wmemcmp", "wcsstr", "strcmp"])}
        self.assertEqual(causes, {"strlen|introduced": "skipped function", "strcmp|diverged": "unstable result",
                                  "wcsstr|introduced": "differing input exploration"})


if __name__ == "__main__":
    unittest.main()
