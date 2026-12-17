#!/usr/bin/env python3
"""Run the full-versus-incremental history matrix from a reviewed manifest.

For every musl parent/child pair in the manifest this script runs the fixture
audit over the whole catalog, fixed-count and fixed-time coverage-guided
campaigns under both policies, repeated timings under three cache conditions,
and an out-of-window replay and minimization of every distinct finding. The
report goes to build/history/<run-id>/ and a compact copy of the evidence to
experiments/evidence/. Exit status 0 means every required run is complete,
every discrepancy has a replay or an explicit unresolved status and every
labeled expectation held. No speedup or detection rate is required.
"""

import argparse
import datetime
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from suite import fuzzing  # noqa: E402
from suite.catalog import CASES  # noqa: E402
from suite.rules import RuleError, load_catalog, load_replay  # noqa: E402

LIBC = ROOT / "scripts/libc-suite.py"
OUT = ROOT / "build/history"
EVIDENCE = ROOT / "experiments/evidence"
LABELS = {"known-fix", "control", "caller-impact", "fallback", "unlabeled"}
CONDITIONS = {"cold", "reuse", "warm"}
CONTRACT = dict(seeds=3, cases=10000, seconds=1.0, repeats=5, pairs=5)
REQUIRED_PAIRS = {
    ("4724793f96b163e95cb15e1b7374ff2b0434ed15", "b928c7234f62c35a9b4927586ff4c3cbf6e513b5"),
    ("04e18b61dfde85e34ddea15e4a7d49f24c47bb73", "122d67f846cb0be2c9e1c3880db9eb9545bbe38c"),
}


class ManifestError(ValueError):
    pass


def git(*args, repo=ROOT / "references/musl"):
    return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()


def load_manifest(path):
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as error:
        raise ManifestError(f"{path}: {error}") from error
    if data.get("schema") != "history-manifest-v1":
        raise ManifestError("schema must be history-manifest-v1")
    config = data.get("config", {})
    for key in ("seeds", "cases", "seconds", "repeats", "cache_conditions", "timing_seed"):
        if key not in config:
            raise ManifestError(f"config.{key} is required")
    if set(config["cache_conditions"]) - CONDITIONS or not config["cache_conditions"]:
        raise ManifestError(f"cache_conditions must be a subset of {sorted(CONDITIONS)}")
    pairs = data.get("pairs", [])
    ids, seen = set(), set()
    for pair in pairs:
        for key in ("id", "before", "after", "label", "rationale"):
            if not pair.get(key):
                raise ManifestError(f"pair {pair.get('id')}: {key} is required")
        if pair["id"] in ids:
            raise ManifestError(f"duplicate pair id {pair['id']}")
        ids.add(pair["id"])
        if pair["label"] not in LABELS:
            raise ManifestError(f"pair {pair['id']}: label must be one of {sorted(LABELS)}")
        if len(pair["before"]) != 40 or len(pair["after"]) != 40:
            raise ManifestError(f"pair {pair['id']}: use full 40-character hashes")
        if (pair["label"] == "unlabeled") != (pair.get("expect") is None):
            raise ManifestError(f"pair {pair['id']}: only unlabeled pairs omit expectations")
        key = (pair["before"], pair["after"])
        if key in seen:
            raise ManifestError(f"pair {pair['id']} repeats a revision pair")
        seen.add(key)
    return data


def contract(manifest, pairs):
    """Differences between this run and the plan's minimum measurement contract."""
    config = manifest["config"]
    gaps = []
    if len(config["seeds"]) < CONTRACT["seeds"]:
        gaps.append(f"{len(config['seeds'])} seeds < {CONTRACT['seeds']}")
    if config["cases"] < CONTRACT["cases"]:
        gaps.append(f"{config['cases']} cases < {CONTRACT['cases']}")
    if config["seconds"] < CONTRACT["seconds"]:
        gaps.append(f"{config['seconds']} s < {CONTRACT['seconds']} s")
    if config["repeats"] < CONTRACT["repeats"]:
        gaps.append(f"{config['repeats']} repeats < {CONTRACT['repeats']}")
    if set(config["cache_conditions"]) != CONDITIONS:
        gaps.append("not every cache condition")
    if len(pairs) < CONTRACT["pairs"]:
        gaps.append(f"{len(pairs)} pairs < {CONTRACT['pairs']}")
    if not REQUIRED_PAIRS <= {(p["before"], p["after"]) for p in pairs}:
        gaps.append("a required revision pair is missing")
    labels = {p["label"] for p in pairs}
    for needed in ("known-fix", "control", "fallback"):
        if needed not in labels:
            gaps.append(f"no {needed} pair")
    if not any("Caller-impact" in p.get("role", "") or p["label"] == "caller-impact" for p in pairs):
        gaps.append("no caller-impact pair")
    return gaps


def hardware():
    info = dict(
        machine=platform.machine(),
        kernel=platform.release(),
        python=platform.python_version(),
        cpus=os.cpu_count(),
        affinity=len(os.sched_getaffinity(0)),
    )
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                info["cpu"] = line.split(":", 1)[1].strip()
                break
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal"):
                info["memory_kib"] = int(line.split()[1])
    except OSError:
        pass
    return info


def preflight(manifest, pairs, jobs, cache):
    """Validate revisions, tools, workers and configuration before measuring."""
    problems = []
    tools = fuzzing.toolchain()
    for name in ("gcc", "objcopy", "nm", "addr2line", "clangd", "cargo"):
        if not tools.get(name):
            problems.append(f"missing tool: {name}")
    for name in ("gcov", "git", "make", "readelf"):
        if not shutil.which(name):
            problems.append(f"missing tool: {name}")
    if not (fuzzing.GLIBC_PREFIX / "lib/libc.a").exists():
        problems.append("missing build/install/glibc; run scripts/build-libs.sh glibc")
    glibc = git("rev-parse", "HEAD", repo=fuzzing.GLIBC_SRC)
    if glibc != manifest["reference"]["revision"]:
        problems.append(f"glibc is at {glibc}, manifest pins {manifest['reference']['revision']}")
    try:
        load_catalog()
        load_replay()
    except RuleError as error:
        problems.append(str(error))
    roots, workers = {}, {}
    for pair in pairs:
        try:
            before = git("rev-parse", "--verify", pair["before"] + "^{commit}")
            after = git("rev-parse", "--verify", pair["after"] + "^{commit}")
            parent = git("rev-parse", after + "^")
        except subprocess.CalledProcessError:
            problems.append(f"{pair['id']}: unknown revision")
            continue
        if (before, after) != (pair["before"], pair["after"]) or parent != before:
            problems.append(f"{pair['id']}: before must be the parent of after")
            continue
        roots[pair["id"]] = [
            Path(
                subprocess.check_output(
                    ["bash", ROOT / "scripts/suite/history.sh", rev, str(jobs)], text=True
                ).strip()
            )
            for rev in (before, after)
        ]
        _, metas, available, unavailable, _ = fuzzing.prepare(
            roots[pair["id"]], fuzzing.REQUIRED, cache
        )
        workers[pair["id"]] = dict(
            available=sorted(available),
            unavailable=unavailable,
            native={api: metas["glibc"]["native"].get(api) for api in sorted(available)},
            instrumented_files={r: m.get("instrumented_files") for r, m in metas.items()},
        )
        missing = sorted(set(fuzzing.REQUIRED) - available)
        if missing:
            problems.append(f"{pair['id']}: required adapters unavailable: {missing}")
    return dict(problems=problems, tools=tools, glibc=glibc, roots=roots, workers=workers)


def suite(args, log):
    """Run libc-suite.py once. Returns its summary, run directory and timing."""
    start = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-B", LIBC, *map(str, args)], cwd=ROOT, capture_output=True, text=True
    )
    wall = time.monotonic() - start
    with log.open("a") as f:
        f.write(f"$ libc-suite.py {' '.join(map(str, args))}\n{proc.stdout}{proc.stderr}exit={proc.returncode} wall={wall:.3f}\n\n")
    lines = proc.stdout.splitlines()
    run = Path(lines[0]) if lines and lines[0].startswith("/") else None
    summary = None
    if run and (run / "summary.json").exists():
        summary = json.loads((run / "summary.json").read_text())
    return dict(run=str(run) if run else None, summary=summary, code=proc.returncode,
                wall=wall, stderr=proc.stderr.strip()[-2000:])


def changed_functions(run, policy):
    path = Path(run) / (policy + ".json")
    if not path.exists():
        return None
    rows = json.loads(path.read_text())
    return sorted(
        name
        for name, result in rows.items()
        if any(r["classification"] in ("introduced", "diverged", "resolved") for r in result["rows"])
    )


def fixture_audit(pair, jobs, log):
    result = suite(
        ["--history", pair["before"], pair["after"], "--mode", "audit", "--skip-unavailable",
         "--refresh-analysis", "--jobs", jobs],
        log,
    )
    s = result["summary"] or {}
    complete = bool(s.get("full")) and bool(s.get("incremental"))
    errors = [
        r for r in s.get("skipped_errors", [])
    ]
    return dict(
        run=result["run"],
        exit=result["code"],
        complete=complete,
        scope=len(s.get("scope", [])),
        inputs={p: s.get(p, {}).get("comparisons") for p in ("full", "incremental")},
        unavailable=s.get("unavailable", {}),
        selected=s.get("selected", []),
        fallback=(s.get("analysis") or {}).get("fallback"),
        files=(s.get("analysis") or {}).get("files"),
        reasons=(s.get("analysis") or {}).get("reasons"),
        analysis_seconds=s.get("analysis_seconds"),
        seconds={p: s.get(p, {}).get("seconds") for p in ("full", "incremental")},
        classification={p: s.get(p, {}).get("classification") for p in ("full", "incremental")},
        changed={p: changed_functions(result["run"], p) if result["run"] else None for p in ("full", "incremental")},
        missed=s.get("missed"),
        unresolved_errors=errors,
        execution_errors=sum(
            (s.get(p, {}).get("classification") or {}).get("execution_error", 0)
            for p in ("full",)
        ),
        stderr=result["stderr"] if result["code"] == 2 else "",
    )


def fuzz(pair, policy, seed, budget, corpus, cache, jobs, batch, log, refresh=False):
    args = ["--history", pair["before"], pair["after"], "--workload", "fuzz", "--mode", policy,
            "--seed", seed, "--corpus", corpus, "--fuzz-cache", cache, "--jobs", jobs,
            "--fuzz-batch", batch]
    args += ["--fuzz-cases", budget["cases"]] if "cases" in budget else ["--fuzz-seconds", budget["seconds"]]
    if refresh:
        args.append("--refresh-analysis")
    result = suite(args, log)
    s = result["summary"] or {}
    rows = {}
    if result["run"] and (Path(result["run"]) / (policy + ".json")).exists():
        rows = json.loads((Path(result["run"]) / (policy + ".json")).read_text())
    stats = s.get(policy, {})
    analysis = s.get("analysis") or {}
    return dict(
        run=result["run"],
        exit=result["code"],
        wall=result["wall"],
        # Exit 2 also reports crashes or timeouts as findings; those are evidence.
        complete=bool(stats),
        stderr=result["stderr"] if result["code"] == 2 else "",
        selected=s.get("selected"),
        fallback=s.get("fallback"),
        analysis_seconds=s.get("analysis_seconds", 0.0),
        analysis_cached=[side.get("cached") for side in analysis.get("sides", [])],
        prepare_seconds=s.get("prepare_seconds"),
        total_seconds=s.get("total_seconds"),
        execution_seconds=stats.get("execution_seconds"),
        measured_seconds=stats.get("measured_seconds"),
        cache_hits=s.get("worker_cache_hits"),
        inputs=stats.get("inputs"),
        classification=stats.get("classification"),
        findings=stats.get("findings", {}),
        per_api={api: {k: v for k, v in r.items() if k != "findings"} for api, r in stats.get("per_api", {}).items()},
        rows=rows,
        analysis=analysis,
        unavailable=s.get("unavailable"),
    )


def change_keys(findings):
    return sorted(k for k in findings if not k.endswith("|magnitude-only"))


def representatives(run):
    """First triggering input for every finding key of one campaign run."""
    reps = {}
    for api, result in run["rows"].items():
        for key, finding in result["findings"].items():
            reps.setdefault(key, (api, bytes.fromhex(finding["first"]["input"])))
    return reps


def compare_policies(full, inc, fixed_count):
    problems = fuzzing.audit(inc["rows"], full["rows"], fixed_count)
    shared = sorted(set(inc["rows"]) & set(full["rows"]))
    streams = {
        api: inc["rows"][api]["input_chain"] == full["rows"][api]["input_chain"]
        and inc["rows"][api]["outcome_chain"] == full["rows"][api]["outcome_chain"]
        for api in shared
    }
    return dict(problems=problems, shared=shared, identical_streams=streams)


def attribute(full, inc, verdicts, selected):
    """Explain findings that only one policy observed."""
    out = []
    keys_full, keys_inc = set(change_keys(full["findings"])), set(change_keys(inc["findings"]))
    for key, only in [(k, "full") for k in keys_full - keys_inc] + [(k, "incremental") for k in keys_inc - keys_full]:
        api = key.split("|")[0]
        confirmed = verdicts.get(key, {}).get("confirmed")
        if only == "full" and api not in selected:
            cause = "skipped function"
        elif not confirmed:
            cause = "unstable result"
        else:
            cause = "differing input exploration"
        out.append(dict(key=key, only=only, cause=cause, replay_confirmed=confirmed))
    return out


def summarize_timing(samples):
    """Median, spread and paired speedups for one pair and cache condition."""
    out = {}
    for metric in ("measured", "end_to_end"):
        full = [s["full"][metric] for s in samples]
        inc = [s["incremental"][metric] for s in samples]
        ratios = [f / i for f, i in zip(full, inc, strict=True) if i]
        out[metric] = dict(
            full=dict(median=statistics.median(full), min=min(full), max=max(full), raw=full),
            incremental=dict(median=statistics.median(inc), min=min(inc), max=max(inc), raw=inc),
            speedup=dict(
                median=statistics.median(ratios) if ratios else None,
                min=min(ratios) if ratios else None,
                max=max(ratios) if ratios else None,
                raw=ratios,
            ),
            verdict=(
                "incremental faster" if ratios and min(ratios) > 1
                else "incremental slower" if ratios and max(ratios) < 1
                else "inconclusive"
            ),
        )
    return out


def check_expectations(pair, fixture, fixed, selected, fallback):
    expect = pair.get("expect")
    if expect is None:
        return dict(labeled=False, checks=[], false_alarms=[], misses=[])
    checks, misses, false_alarms = [], [], []

    def check(name, ok, detail):
        checks.append(dict(check=name, ok=bool(ok), detail=detail))

    check("fallback", bool(fallback) == expect["fallback"], f"fallback={fallback!r}")
    missing = sorted(set(expect["selection_includes"]) - set(selected or []))
    check("selection", not missing, f"missing from selection: {missing}")
    for policy in ("full", "incremental"):
        got = fixture["changed"].get(policy)
        check(f"fixture {policy}", got == sorted(expect["fixture_changes"]),
              f"changed={got} expected={sorted(expect['fixture_changes'])}")
    wanted = set(expect["fuzz_changes"])
    for seed, runs in fixed.items():
        for policy, run in runs.items():
            got = set(change_keys(run["findings"]))
            for key in sorted(wanted - got):
                misses.append(dict(seed=seed, policy=policy, key=key))
            for key in sorted(got - wanted):
                false_alarms.append(dict(seed=seed, policy=policy, key=key))
    check("fuzz detections", not misses, f"misses={misses}")
    check("fuzz false alarms", not false_alarms, f"false alarms={false_alarms}")
    return dict(labeled=True, checks=checks, false_alarms=false_alarms, misses=misses)


def byte_experiment(log):
    """The controlled arithmetic experiment with three known injected changes."""
    start = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-B", ROOT / "experiments/byte_ops/evaluate.py", "--cases", "10000",
         "--seed", "42", "--jobs", "3", "--fresh"],
        cwd=ROOT, capture_output=True, text=True,
    )
    with log.open("a") as f:
        f.write(f"$ byte_ops/evaluate.py\n{proc.stdout[-4000:]}{proc.stderr}exit={proc.returncode}\n\n")
    if proc.returncode or not proc.stdout:
        return dict(complete=False, error=proc.stderr[-1000:])
    run = Path(proc.stdout.splitlines()[0])
    rows = json.loads((run / "results.json").read_text())
    return dict(
        complete=True,
        run=str(run),
        wall=time.monotonic() - start,
        rows=[
            {k: r[k] for k in ("case", "mode", "targets", "detected", "missed", "false_alarms", "executions")}
            for r in rows
        ],
    )


def run_pair(pair, index, manifest, out, jobs, cache, store, log):
    config = manifest["config"]
    pid = pair["id"]
    base = out / "pairs" / pid
    base.mkdir(parents=True)
    batch = config.get("batch", 256)
    time_batch = config.get("time_batch", 32)
    print(f"[{pid}] freeze corpus", flush=True)
    frozen = base / "frozen"
    frozen_info = fuzzing.freeze(store, fuzzing.REQUIRED, frozen)
    print(f"[{pid}] fixture audit", flush=True)
    fixture = fixture_audit(pair, jobs, log)
    fixed, timed = {}, {}
    print(f"[{pid}] fixed-count fuzzing", flush=True)
    for seed in config["seeds"]:
        order = ["full", "incremental"] if (index + seed) % 2 == 0 else ["incremental", "full"]
        fixed[seed] = {
            policy: fuzz(pair, policy, seed, {"cases": config["cases"]}, frozen, cache, jobs, batch, log)
            for policy in order
        }
    print(f"[{pid}] fixed-time fuzzing", flush=True)
    seed = config["timing_seed"]
    order = ["incremental", "full"] if index % 2 == 0 else ["full", "incremental"]
    timed = {
        policy: fuzz(pair, policy, seed, {"seconds": config["seconds"]}, frozen, cache, jobs, time_batch, log)
        for policy in order
    }
    inc0 = fixed[config["seeds"][0]]["incremental"]
    selected, fallback = inc0["selected"] or [], inc0["fallback"]
    # Replay the union of distinct findings outside every timed window.
    print(f"[{pid}] replay and minimize findings", flush=True)
    roots = fuzzing.prepare_roots(pair, jobs)
    workers, metas, available, _, _ = fuzzing.prepare(roots, fuzzing.REQUIRED, cache)
    union = {}
    for run in [r for runs in fixed.values() for r in runs.values()] + list(timed.values()):
        for key, (api, data) in representatives(run).items():
            union.setdefault(key, {})[hashlib.sha256(data).hexdigest()] = (api, data)
    verdicts = {}
    for key, inputs in sorted(union.items()):
        api = key.split("|")[0]
        results = fuzzing.replay(api, workers, metas, [d for _, d in inputs.values()], base / "replay" / key.replace("|", "_"))
        replayed = {sha: fuzzing.finding_key(api, v) for sha, v in results.items()}
        verdicts[key] = dict(
            inputs=len(inputs),
            confirmed=all(k == key for k in replayed.values()) and len(replayed) == len(inputs),
            replayed=replayed,
        )
        if verdicts[key]["confirmed"] and not key.endswith("magnitude-only"):
            first = next(iter(inputs.values()))[1]
            try:
                verdicts[key]["minimized"] = fuzzing.minimize(
                    api, workers, metas, first, base / "minimize" / key.replace("|", "_"),
                    config.get("shrink_attempts", 200),
                )
            except (OSError, RuntimeError, subprocess.SubprocessError, KeyError) as error:
                verdicts[key]["minimized"] = dict(error=str(error), preserved=False)
    comparisons = {
        "fixed_count": {
            seed: dict(
                compare_policies(runs["full"], runs["incremental"], True),
                attribution=attribute(runs["full"], runs["incremental"], verdicts, selected),
            )
            for seed, runs in fixed.items()
        },
        "fixed_time": dict(
            compare_policies(timed["full"], timed["incremental"], False),
            attribution=attribute(timed["full"], timed["incremental"], verdicts, selected),
        ),
    }
    # Timings: independent policies, alternating order, isolated cache copies.
    print(f"[{pid}] timing", flush=True)
    samples = {c: [] for c in config["cache_conditions"]}
    for rep in range(config["repeats"]):
        for condition in config["cache_conditions"]:
            sample = {}
            order = ["full", "incremental"] if (rep + index) % 2 == 0 else ["incremental", "full"]
            for policy in order:
                snap = base / "cache" / f"{condition}-{rep}-{policy}"
                if condition == "cold":
                    snap.mkdir(parents=True)
                    copied = {}
                elif condition == "reuse":
                    copied = fuzzing.snapshot(cache, snap, exclude=[roots[1]])
                else:
                    copied = fuzzing.snapshot(cache, snap)
                run = fuzz(pair, policy, config["timing_seed"], {"cases": config["cases"]}, frozen,
                           snap, jobs, batch, log, refresh=condition != "warm")
                shutil.rmtree(snap)
                sample[policy] = dict(
                    measured=run["measured_seconds"],
                    end_to_end=run["wall"],
                    execution=run["execution_seconds"],
                    analysis=run["analysis_seconds"],
                    analysis_cached=run["analysis_cached"],
                    prepare=run["prepare_seconds"],
                    cache_hits=run["cache_hits"],
                    copied=copied,
                    inputs=run["inputs"],
                    complete=run["complete"],
                    run=run["run"],
                    order=order.index(policy),
                )
            samples[condition].append(sample)
    timing = {
        c: dict(samples=s, stats=summarize_timing(s) if all(
            x[p]["complete"] for x in s for p in ("full", "incremental")) else None)
        for c, s in samples.items()
    }
    added = fuzzing.merge(store, [Path(r["run"]) / "fuzz" / p for runs in fixed.values()
                                  for p, r in runs.items() if r["run"]]
                          + [Path(r["run"]) / "fuzz" / p for p, r in timed.items() if r["run"]])
    expectations = check_expectations(pair, fixture, fixed, selected, fallback)

    def slim(run):
        return {k: v for k, v in run.items() if k not in ("rows", "analysis")}

    return dict(
        id=pid,
        label=pair["label"],
        role=pair.get("role"),
        before=pair["before"],
        after=pair["after"],
        rationale=pair["rationale"],
        expect=pair.get("expect"),
        frozen_corpus=frozen_info,
        corpus_added=added,
        selection=dict(
            selected=selected,
            fallback=fallback,
            files=inc0["analysis"].get("files"),
            symbols=[side.get("symbols") for side in inc0["analysis"].get("sides", [])],
            reasons=inc0["analysis"].get("reasons"),
        ),
        fixture=fixture,
        fixed_count={seed: {p: slim(r) for p, r in runs.items()} for seed, runs in fixed.items()},
        fixed_time={p: slim(r) for p, r in timed.items()},
        comparisons=comparisons,
        findings=verdicts,
        expectations=expectations,
        timing=timing,
    )


def verdict(report):
    """Failures that make this run unacceptable as evidence."""
    failures = []
    for pair in report["pairs"]:
        pid = pair["id"]
        fx = pair["fixture"]
        if not fx["complete"]:
            failures.append(f"{pid}: incomplete fixture audit (exit {fx['exit']})")
        if fx["missed"]:
            failures.append(f"{pid}: fixture audit omitted changes {fx['missed'][:3]}")
        runs = [r for runs in pair["fixed_count"].values() for r in runs.values()] + list(pair["fixed_time"].values())
        for run in runs:
            if not run["complete"]:
                failures.append(f"{pid}: incomplete campaign {run['run']} (exit {run['exit']})")
        for seed, cmp in pair["comparisons"]["fixed_count"].items():
            for problem in cmp["problems"]:
                failures.append(f"{pid} seed {seed}: {problem}")
        for item in pair["comparisons"]["fixed_time"]["attribution"]:
            if item["cause"] in ("skipped function", "unstable result"):
                failures.append(f"{pid} fixed-time: {item['key']} {item['cause']}")
        for key, v in pair["findings"].items():
            if not v["confirmed"]:
                failures.append(f"{pid}: finding {key} did not reproduce on replay")
            elif "minimized" in v and not v["minimized"].get("preserved"):
                failures.append(f"{pid}: minimizing {key} changed its classification")
        for check in pair["expectations"]["checks"]:
            if not check["ok"]:
                failures.append(f"{pid}: expectation {check['check']} failed: {check['detail']}")
        for condition, t in pair["timing"].items():
            if t["stats"] is None:
                failures.append(f"{pid}: incomplete timing for {condition}")
    for problem in report["preflight"]["problems"]:
        failures.append("preflight: " + problem)
    byte = report.get("byte_experiment")
    if byte is not None and not byte.get("complete"):
        failures.append("byte experiment failed")
    return failures


def fmt(x, digits=3):
    return "—" if x is None else f"{x:.{digits}f}"


def markdown(report):
    lines = [
        f"# History evaluation {report['run_id']}",
        "",
        f"Status: **{'accepted' if report['accepted'] else 'not accepted'}**. "
        f"Contract gaps: {', '.join(report['contract_gaps']) or 'none'}.",
        "",
        f"Hardware: {report['hardware'].get('cpu')} · {report['hardware'].get('affinity')} usable CPUs · "
        f"{report['hardware'].get('memory_kib', 0) // 1024} MiB · jobs {report['jobs']}.",
        f"Reference glibc {report['preflight']['glibc'][:8]}. Toolchain: {report['preflight']['tools'].get('gcc')}.",
        "",
        "## Denominators",
        "",
        f"- Fixture audit: {report['denominators']['catalog_apis']} registered APIs with "
        f"{report['denominators']['catalog_examples']} examples (old revisions exclude unexported functions, listed per pair).",
        f"- Mutation campaigns: {len(report['denominators']['fuzzed'])} APIs with validated adapters: "
        f"{', '.join(report['denominators']['fuzzed'])}. Fixture-only APIs are never counted as fuzzed.",
        "",
        "## Selection and detection",
        "",
        "| Pair | Label | Selected (fuzz scope) | Fallback | Fixture changes full / incr. | Fuzz changes (seeds 42–44, full / incr.) | Replay | Expectations |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for p in report["pairs"]:
        fx = p["fixture"]
        fuzz_keys = sorted({k for runs in p["fixed_count"].values() for r in runs.values() for k in change_keys(r["findings"])})
        per_policy = {
            pol: sorted({k for runs in p["fixed_count"].values() for k in change_keys(runs[pol]["findings"])})
            for pol in ("full", "incremental")
        }
        confirmed = sum(v["confirmed"] for v in p["findings"].values())
        exp = p["expectations"]
        status = "unlabeled" if not exp["labeled"] else ("ok" if all(c["ok"] for c in exp["checks"]) else "FAILED")
        lines.append(
            f"| {p['id']} | {p['label']} | {', '.join(p['selection']['selected']) if not p['selection']['fallback'] else 'all 16'} | "
            f"{p['selection']['fallback'] or 'no'} | {fx['changed']['full']} / {fx['changed']['incremental']} | "
            f"{per_policy['full']} / {per_policy['incremental']} | {confirmed}/{len(p['findings'])} confirmed | {status} |"
        )
        del fuzz_keys
    lines += ["", f"## Fixed-count campaigns ({report['config']['cases']:,} inputs per API)", "",
              "| Pair | Seed | Full APIs / inputs | Incr. APIs / inputs | Identical shared streams | Audit problems | Distinct changes / triggering inputs (full) |",
              "|---|---:|---|---|---|---|---|"]
    for p in report["pairs"]:
        for seed, runs in p["fixed_count"].items():
            cmp = p["comparisons"]["fixed_count"][seed]
            full = runs["full"]
            ident = sum(cmp["identical_streams"].values())
            changes = change_keys(full["findings"])
            lines.append(
                f"| {p['id']} | {seed} | {len(full['per_api'])} / {full['inputs']} | "
                f"{len(runs['incremental']['per_api'])} / {runs['incremental']['inputs']} | {ident}/{len(cmp['shared'])} | "
                f"{len(cmp['problems'])} | {len(changes)} / {sum(full['findings'][k] for k in changes)} |"
            )
    lines += ["", f"## Fixed-time campaigns ({report['config']['seconds']} s per API)", "",
              "| Pair | Policy | APIs | Inputs | Max overshoot (s) | Changes | Attribution |", "|---|---|---:|---:|---:|---|---|"]
    for p in report["pairs"]:
        attribution = "; ".join(f"{a['key']}: {a['cause']}" for a in p["comparisons"]["fixed_time"]["attribution"]) or "none"
        for pol, run in p["fixed_time"].items():
            over = max((a["overshoot_seconds"] for a in run["per_api"].values()), default=0)
            lines.append(f"| {p['id']} | {pol} | {len(run['per_api'])} | {run['inputs']} | {fmt(over)} | {change_keys(run['findings'])} | {attribution} |")
    lines += ["", "## Timing (seconds, median of repeats; speedup = full / incremental per repeat)", "",
              "| Pair | Cache | Full measured | Incr. measured (analysis + execution) | Speedup median [min, max] | Verdict | Full end-to-end | Incr. end-to-end | E2E verdict |",
              "|---|---|---:|---:|---|---|---:|---:|---|"]
    for p in report["pairs"]:
        for condition, t in p["timing"].items():
            s = t["stats"]
            if not s:
                lines.append(f"| {p['id']} | {condition} | incomplete | | | | | | |")
                continue
            m, e = s["measured"], s["end_to_end"]
            lines.append(
                f"| {p['id']} | {condition} | {fmt(m['full']['median'])} | {fmt(m['incremental']['median'])} | "
                f"{fmt(m['speedup']['median'], 2)} [{fmt(m['speedup']['min'], 2)}, {fmt(m['speedup']['max'], 2)}] | {m['verdict']} | "
                f"{fmt(e['full']['median'])} | {fmt(e['incremental']['median'])} | {e['verdict']} |"
            )
    lines += ["", "## Totals", ""]
    for k, v in report["totals"].items():
        lines.append(f"- {k.replace('_', ' ')}: {v}")
    if report.get("byte_experiment", {}).get("complete"):
        lines += ["", "## Controlled byte arithmetic check", "", "| Change | Policy | Targets | Detected | Missed | False alarms |", "|---|---|---|---|---|---|"]
        for r in report["byte_experiment"]["rows"]:
            lines.append(f"| {r['case']} | {r['mode']} | {', '.join(r['targets'])} | {r['detected']} | {r['missed']} | {r['false_alarms']} |")
    lines += ["", "## Failures", ""]
    lines += [f"- {f}" for f in report["failures"]] or ["- none"]
    lines += ["", "## Limits", "",
              "- Selection follows object-level references and can over-select or miss dynamic dependencies; fallbacks run the full scope.",
              "- Each campaign explores a finite input stream. Zero observed misses does not establish general recall.",
              "- glibc feedback for optimized string functions comes from generic C copies; differential results always use the linked implementation.",
              f"- {len(report['pairs'])} revision pairs are a small sample. Timings apply to this machine, job count and cache state.",
              ""]
    return "\n".join(lines)


def totals(pairs):
    t = dict(
        pairs=len(pairs),
        fallbacks=sum(bool(p["selection"]["fallback"]) for p in pairs),
        distinct_changes=len({(p["id"], k) for p in pairs for k in p["findings"] if not k.endswith("magnitude-only")}),
        triggering_inputs_full=sum(
            r["full"]["findings"].get(k, 0)
            for p in pairs for r in p["fixed_count"].values() for k in change_keys(r["full"]["findings"])
        ),
        confirmed_misses=sum(
            1 for p in pairs for c in p["comparisons"]["fixed_count"].values()
            for a in c["attribution"] if a["only"] == "full" and a["replay_confirmed"]
        ) + sum(
            1 for p in pairs for a in p["comparisons"]["fixed_time"]["attribution"]
            if a["only"] == "full" and a["cause"] == "skipped function"
        ),
        skipped_changes=sum(len(p["fixture"]["missed"] or []) for p in pairs),
        false_alarms_on_labeled=sum(len(p["expectations"]["false_alarms"]) for p in pairs),
        labeled_misses=sum(len(p["expectations"]["misses"]) for p in pairs),
        unresolved_fixture_errors=sum(len(p["fixture"]["unresolved_errors"]) for p in pairs),
    )
    return t


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--jobs", type=int, help="Override config.jobs")
    parser.add_argument("--pair", action="append", help="Run only these pair ids (marks the run incomplete)")
    parser.add_argument("--cases", type=int, help="Override config.cases (marks the run incomplete)")
    parser.add_argument("--repeats", type=int, help="Override config.repeats (marks the run incomplete)")
    parser.add_argument("--seeds", type=int, nargs="+", help="Override config.seeds (marks the run incomplete)")
    parser.add_argument("--skip-byte", action="store_true", help="Skip the byte arithmetic check")
    parser.add_argument("--corpus-store", type=Path, default=OUT / "corpus")
    parser.add_argument("--no-evidence", action="store_true", help="Do not write experiments/evidence")
    args = parser.parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
    except ManifestError as error:
        parser.error(str(error))
    config = manifest["config"]
    for key in ("cases", "repeats", "seeds"):
        if getattr(args, key) is not None:
            config[key] = getattr(args, key)
    jobs = args.jobs or config.get("jobs") or len(os.sched_getaffinity(0))
    pairs = [p for p in manifest["pairs"] if not args.pair or p["id"] in args.pair]
    if args.pair and len(pairs) != len(set(args.pair)):
        parser.error("Unknown pair id")
    run_id = "hist-" + datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    out = OUT / run_id
    out.mkdir(parents=True)
    log = out / "commands.log"
    cache = out / "fuzz-cache"
    print(out, flush=True)
    started = time.monotonic()
    fuzzing.campaign_binary()
    print("preflight", flush=True)
    pre = preflight(manifest, pairs, jobs, cache)
    report = dict(
        run_id=run_id,
        manifest=str(args.manifest),
        manifest_sha256=hashlib.sha256(args.manifest.read_bytes()).hexdigest(),
        config=config,
        jobs=jobs,
        hardware=hardware(),
        project=dict(
            revision=git("rev-parse", "HEAD", repo=ROOT),
            status=git("status", "--porcelain", repo=ROOT).splitlines(),
        ),
        preflight={k: (v if k != "roots" else {i: [str(r) for r in rs] for i, rs in v.items()}) for k, v in pre.items()},
        denominators=dict(
            catalog_apis=len(CASES),
            catalog_examples=sum(len(v[1]) for v in CASES.values()),
            fuzzed=list(fuzzing.REQUIRED),
        ),
        contract_gaps=contract(manifest, pairs),
        pairs=[],
    )
    if pre["problems"]:
        report["failures"] = verdict(report)
        report["accepted"] = False
        (out / "report.json").write_text(json.dumps(report, indent=2, default=str))
        print("Preflight failed:", *pre["problems"], sep="\n  ", file=sys.stderr)
        return 1
    for index, pair in enumerate(pairs):
        report["pairs"].append(run_pair(pair, index, manifest, out, jobs, cache, args.corpus_store, log))
        (out / "report.json").write_text(json.dumps(report, indent=2, default=str))
    if not args.skip_byte:
        print("byte arithmetic check", flush=True)
        report["byte_experiment"] = byte_experiment(log)
    report["totals"] = totals(report["pairs"])
    report["failures"] = verdict(report)
    report["accepted"] = not report["failures"] and not report["contract_gaps"]
    report["wall_seconds"] = time.monotonic() - started
    (out / "report.json").write_text(json.dumps(report, indent=2, default=str))
    (out / "report.md").write_text(markdown(report))
    if not args.no_evidence:
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        (EVIDENCE / f"{run_id}.md").write_text(markdown(report))
        (EVIDENCE / f"{run_id}.json").write_text(json.dumps(evidence(report), indent=2, default=str) + "\n")
    print((out / "report.md").read_text())
    return 0 if report["accepted"] else 1


def evidence(report):
    """A compact, reviewable summary: no raw rows, corpora or traces."""
    pairs = []
    for p in report["pairs"]:
        pairs.append(dict(
            id=p["id"], label=p["label"], before=p["before"], after=p["after"],
            selection={k: p["selection"][k] for k in ("selected", "fallback", "files", "reasons")},
            fixture={k: p["fixture"][k] for k in ("scope", "inputs", "selected", "changed", "missed", "unavailable", "unresolved_errors", "seconds", "analysis_seconds")},
            fixed_count={
                seed: {pol: dict(inputs=r["inputs"], findings=r["findings"], measured_seconds=r["measured_seconds"], run=r["run"],
                                 transitions={a: v["transitions"] for a, v in r["per_api"].items()})
                       for pol, r in runs.items()}
                for seed, runs in p["fixed_count"].items()
            },
            fixed_time={pol: dict(inputs=r["inputs"], findings=r["findings"], run=r["run"],
                                  executed={a: v["executed"] for a, v in r["per_api"].items()},
                                  overshoot={a: v["overshoot_seconds"] for a, v in r["per_api"].items()})
                        for pol, r in p["fixed_time"].items()},
            comparisons=p["comparisons"],
            findings={k: {kk: vv for kk, vv in v.items() if kk != "replayed"} for k, v in p["findings"].items()},
            expectations=p["expectations"],
            timing={c: t["stats"] for c, t in p["timing"].items()},
            timing_runs={c: [{pol: {k: s[pol][k] for k in ("measured", "end_to_end", "analysis", "cache_hits", "analysis_cached", "order", "run")} for pol in s} for s in t["samples"]] for c, t in p["timing"].items()},
        ))
    return dict(
        run_id=report["run_id"], accepted=report["accepted"], contract_gaps=report["contract_gaps"],
        failures=report["failures"], config=report["config"], jobs=report["jobs"], hardware=report["hardware"],
        project=report["project"], toolchain=report["preflight"]["tools"], glibc=report["preflight"]["glibc"],
        workers=report["preflight"]["workers"], denominators=report["denominators"], totals=report["totals"],
        byte_experiment=report.get("byte_experiment"), pairs=pairs,
        reproduce=f"python3 -B scripts/evaluate-history.py --manifest {Path(report['manifest']).relative_to(ROOT) if Path(report['manifest']).is_absolute() else report['manifest']}",
    )


if __name__ == "__main__":
    sys.exit(main())
