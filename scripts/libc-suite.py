#!/usr/bin/env python3
"""Run parallel libc interface checks and audit incremental musl selection."""

import argparse
import hashlib
import json
import math
import multiprocessing
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

from suite import fuzzing, wmemcmp_demo
from suite.branches import report
from suite.catalog import CASES, generate
from suite.dependencies import select
from suite.engine import audit, run_phase
from suite.rules import CATALOG, RuleError, load_catalog

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/suite"
TOOLS = ROOT / "scripts/suite"
INSTALL = ROOT / "build/install"


def symbols(prefix):
    archives = [
        p
        for p in sorted((prefix / "lib").glob("*.a"))
        if p.stem in {"libc", "libcrypt", "libresolv", "libm", "libpthread", "librt"}
        or p.name.startswith("libm-")
    ]

    def is_archive(path):
        with path.open("rb") as f:
            return f.read(8) == b"!<arch>\n"

    archives = [p for p in archives if is_archive(p)]
    digest = hashlib.sha256(b"public-symbols-v1")
    for archive in archives:
        digest.update(archive.name.encode())
        digest.update(archive.read_bytes())
    cache = BUILD / ("exports-" + digest.hexdigest() + ".json")
    if cache.exists():
        return set(json.loads(cache.read_text()))
    text = subprocess.check_output(
        ["nm", "-g", "--defined-only", *archives], stderr=subprocess.DEVNULL, text=True
    )
    exports = {
        s[2]
        for line in text.splitlines()
        if len(s := line.split()) == 3 and s[1] in ("T", "W", "i") and s[2][0].islower()
    }

    with tempfile.NamedTemporaryFile(dir=BUILD, mode="w", delete=False) as tmp:
        json.dump(sorted(exports), tmp)
    Path(tmp.name).replace(cache)
    return exports


def build(source, prefix, out):
    digest = hashlib.sha256(source.read_bytes())
    digest.update((TOOLS / "link.sh").read_bytes())
    digest.update(subprocess.check_output(["gcc", "-v"], stderr=subprocess.STDOUT))
    digest.update(str(prefix).encode())
    # Include installed headers, startup objects, compiler wrapper and static archives.
    for directory in ("include", "lib", "bin"):
        for path in sorted((prefix / directory).rglob("*")):
            if path.is_file() and (
                directory != "lib" or path.suffix in {".o", ".a", ".specs"}
            ):
                digest.update(str(path.relative_to(prefix)).encode())
                digest.update(path.read_bytes())
    cache = BUILD / "workers"
    cache.mkdir(exist_ok=True)
    artifact = cache / digest.hexdigest()
    if artifact.exists():
        shutil.copy(artifact, out)
        return True
    with out.with_suffix(".log").open("w") as log:
        subprocess.run(
            ["bash", TOOLS / "link.sh", source, out, prefix], stderr=log, check=True
        )
    with tempfile.NamedTemporaryFile(dir=cache, delete=False) as f:
        shutil.copy(out, f.name)
    Path(f.name).replace(artifact)
    return False


def requested(modules, functions):
    if not modules and not functions:
        return set(CASES)
    unknown = set(functions) - CASES.keys()
    missing = set(modules) - {v[0] for v in CASES.values()}
    if unknown or missing:
        raise ValueError(f"Unknown selectors: {sorted(unknown | missing)}")
    return set(functions) | {name for name, v in CASES.items() if v[0] in modules}


def options():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=len(os.sched_getaffinity(0)))
    parser.add_argument("--module", action="append", default=[])
    parser.add_argument("--function", "--interface", action="append", default=[])
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--history", nargs=2, metavar=("BEFORE", "AFTER"))
    parser.add_argument(
        "--mode",
        choices=["full", "incremental", "audit"],
        help="Default to full on two libraries and audit with --history",
    )
    parser.add_argument("--refresh-analysis", action="store_true")
    parser.add_argument(
        "--baseline",
        type=Path,
        help="Reuse before and glibc observations from a full history run",
    )
    budget = parser.add_mutually_exclusive_group()
    budget.add_argument(
        "--cases", type=int, help="Maximum distinct vectors per function"
    )
    budget.add_argument(
        "--seconds",
        type=float,
        help="Wall time cap per function, checked between vectors",
    )
    budget.add_argument("--index", type=int, help="Replay one input with --function")
    parser.add_argument(
        "--branches",
        action="store_true",
        help="Measure gcov branches for the pinned strtol units",
    )
    parser.add_argument(
        "--wmemcmp-demo",
        type=int,
        metavar="COUNT",
        help="Record only signed ordering comparisons for the b928c723 demo",
    )
    parser.add_argument(
        "--seed", type=int, help="Ordering demo or fuzzing base seed (default 42)"
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=CATALOG,
        help="Comparison rule catalog validated before any run (default rules/libc.json)",
    )
    parser.add_argument(
        "--skip-unavailable",
        action="store_true",
        help="Exclude functions a library does not export and record the reasons",
    )
    fuzz = parser.add_argument_group("coverage-guided workload (opt-in, requires --history)")
    fuzz.add_argument(
        "--workload",
        choices=["fixtures", "fuzz"],
        default="fixtures",
        help="fixtures replays registered examples (default); fuzz runs adapter campaigns",
    )
    fuzz_budget = fuzz.add_mutually_exclusive_group()
    fuzz_budget.add_argument(
        "--fuzz-cases", type=int, help="Inputs per API including seeds (default 10000)"
    )
    fuzz_budget.add_argument(
        "--fuzz-seconds", type=float, help="Wall seconds per API, checked between batches"
    )
    fuzz.add_argument("--fuzz-batch", type=int, help="Inputs per worker batch")
    fuzz.add_argument(
        "--corpus", type=Path, help="Frozen starting corpus root (read only)"
    )
    fuzz.add_argument(
        "--fuzz-cache",
        type=Path,
        default=fuzzing.CACHE,
        help="Instrumented object and worker cache",
    )
    args = parser.parse_args()
    if args.seed is not None and args.wmemcmp_demo is None and args.workload != "fuzz":
        parser.error("--seed requires --wmemcmp-demo or --workload fuzz")
    try:
        load_catalog(args.rules)
    except RuleError as error:
        parser.error(str(error))
    if args.workload == "fuzz":
        if not args.history:
            parser.error("--workload fuzz requires --history BEFORE AFTER")
        if any(
            (
                args.baseline,
                args.branches,
                args.list,
                args.wmemcmp_demo is not None,
                args.index is not None,
                args.cases is not None,
                args.seconds is not None,
            )
        ):
            parser.error(
                "--workload fuzz uses --fuzz-cases or --fuzz-seconds and no fixture options"
            )
        if (args.fuzz_cases is not None and args.fuzz_cases < 1) or (
            args.fuzz_seconds is not None
            and not (0 < args.fuzz_seconds < math.inf)
        ) or (args.fuzz_batch is not None and args.fuzz_batch < 1):
            parser.error("Fuzzing budgets and batch size must be positive and finite")
        if args.fuzz_seconds is None and args.fuzz_cases is None:
            args.fuzz_cases = 10000
        if args.seed is None:
            args.seed = 42
    elif any(
        (
            args.fuzz_cases is not None,
            args.fuzz_seconds is not None,
            args.fuzz_batch is not None,
            args.corpus,
        )
    ):
        parser.error("Fuzzing options require --workload fuzz")
    if args.wmemcmp_demo is not None:
        if not 6 <= args.wmemcmp_demo <= 100000:
            parser.error("Choose 6 to 100000 comparisons including five boundary cases")
        if args.mode not in (None, "incremental") or any(
            (
                args.list,
                args.baseline,
                args.module,
                args.function,
                args.branches,
                args.index is not None,
                args.cases is not None,
                args.seconds is not None,
            )
        ):
            parser.error(
                "The ordering demo requires unrestricted incremental selection"
            )
        if args.history and args.history not in (
            wmemcmp_demo.REVISIONS,
            ["b928c723^", "b928c723"],
        ):
            parser.error("The ordering demo is limited to b928c723 and its parent")
        args.history = wmemcmp_demo.REVISIONS
        args.mode = "incremental"
        if args.seed is None:
            args.seed = 42
    args.mode = args.mode or ("audit" if args.history else "full")
    if not args.history and (
        args.mode != "full" or args.refresh_analysis or args.baseline
    ):
        parser.error("Incremental selection and baseline reuse require --history")
    if (
        args.jobs < 1
        or (args.cases is not None and args.cases < 1)
        or (
            args.seconds is not None
            and (args.seconds <= 0 or not math.isfinite(args.seconds))
        )
    ):
        parser.error("Budgets and job count must be positive and finite")
    try:
        scope = requested(args.module, args.function)
    except ValueError as exc:
        parser.error(str(exc))
    if args.index is not None and (
        len(scope) != 1 or not 0 <= args.index < len(CASES[next(iter(scope))][1])
    ):
        parser.error("Select one function and a valid zero-based vector index")
    if args.branches and (args.history or "strtol" not in scope):
        parser.error("--branches requires the pinned two-library run including strtol")
    return args, scope


def compile_failures(source, logs):
    """Map compiler errors to the check_ function whose vectors caused them."""
    lines = source.read_text().splitlines()
    owner = {}
    current = None
    for number, line in enumerate(lines, 1):
        if line.startswith("static int check_"):
            current = line[len("static int check_") :].split("(")[0]
        owner[number] = current
    broken = {}
    for lib, log in logs.items():
        for text in log.splitlines():
            prefix = f"{source}:"
            if not text.startswith(prefix) or ": error:" not in text:
                continue
            number = int(text[len(prefix) :].split(":")[0])
            name = owner.get(number)
            if name:
                reason = text.split(": error:", 1)[1].strip()
                broken.setdefault(name, f"{lib} build: {reason}")
    return broken


def workers(args, scope, out, meta):
    prefixes = {"after": INSTALL / "musl", "glibc": INSTALL / "glibc"}
    roots = []
    if args.history:
        roots = [
            Path(
                subprocess.check_output(
                    ["bash", TOOLS / "history.sh", ref, str(args.jobs)], text=True
                ).strip()
            )
            for ref in args.history
        ]
        meta["revisions"] = [root.parent.name for root in roots]
        prefixes = {
            "before": roots[0] / "install",
            "after": roots[1] / "install",
            "glibc": INSTALL / "glibc",
        }
    source = out / "suite.c"
    scope = set(scope)
    generate(scope, source)
    binaries = {lib: out / lib for lib in prefixes}
    with ThreadPoolExecutor(args.jobs) as pool:
        inventories = dict(
            zip(prefixes, pool.map(symbols, prefixes.values()), strict=True)
        )
        common = set.intersection(*inventories.values())
        (out / "inventory.json").write_text(
            json.dumps(
                {
                    "exports": {k: sorted(v) for k, v in inventories.items()},
                    "shared": sorted(common),
                    "outside_scope": sorted(common - scope),
                },
                indent=2,
            )
        )
        if scope - common:
            if not args.skip_unavailable:
                raise ValueError(f"Missing shared symbols: {sorted(scope - common)}")
            meta["unavailable"] = {
                name: "not exported by "
                + ", ".join(lib for lib, names in inventories.items() if name not in names)
                for name in sorted(scope - common)
            }
            scope -= set(meta["unavailable"])
            meta["scope"] = sorted(scope)
            generate(scope, source)
        for _ in range(8 if args.skip_unavailable else 1):
            jobs = {
                lib: pool.submit(build, source, prefix, binaries[lib])
                for lib, prefix in prefixes.items()
            }
            failed = {}
            for lib, job in jobs.items():
                try:
                    job.result()
                except subprocess.CalledProcessError:
                    failed[lib] = binaries[lib].with_suffix(".log").read_text()
            if not failed:
                break
            broken = compile_failures(source, failed) if args.skip_unavailable else {}
            if not broken:
                raise ValueError(f"Worker build failed for {sorted(failed)}; see {out}")
            meta.setdefault("unavailable", {}).update(broken)
            scope -= set(broken)
            meta["scope"] = sorted(scope)
            generate(scope, source)
        else:
            raise ValueError(f"Worker build still failing after exclusions; see {out}")
        meta["worker_cache_hits"] = {lib: job.result() for lib, job in jobs.items()}
    meta["sha256"] = {
        lib: hashlib.sha256(path.read_bytes()).hexdigest()
        for lib, path in binaries.items()
    }
    return roots, binaries, scope


def load_baseline(directory, meta, plan):
    saved = json.loads((directory / "summary.json").read_text())
    sides = ("before", "glibc")
    if (
        saved.get("mode") not in ("full", "audit")
        or not saved.get("revisions")
        or saved["revisions"][0] != meta["revisions"][0]
        or any(saved["sha256"].get(lib) != meta["sha256"][lib] for lib in sides)
    ):
        raise ValueError("Incompatible parent, inputs or reference binary")
    data = (directory / "full.json").read_bytes()
    if hashlib.sha256(data).hexdigest() != saved["full_digest"]:
        raise ValueError("Corrupt baseline")
    records = json.loads(data)
    cached = {}
    for name, indices in plan.items():
        cached[name] = {}
        for row in records[name]["rows"]:
            i = row["index"]
            if row["input"] != CASES[name][1][i][0]:
                raise ValueError("Changed input identity")
            cached[name][i] = {side: row["outputs"][side] for side in sides}
            if any(r["status"] for r in cached[name][i].values()):
                raise ValueError("Failed baseline worker")
        if not set(indices) <= cached[name].keys():
            raise ValueError("Incomplete baseline")
    return cached


def record(out, label, records, elapsed, meta):
    rows = [row for result in records.values() for row in result["rows"]]
    raw = json.dumps(records, indent=2).encode()
    (out / (label + ".json")).write_bytes(raw)
    meta[label + "_digest"] = hashlib.sha256(raw).hexdigest()
    stats = {
        "functions": len(records),
        "comparisons": len(rows),
        "seconds": elapsed,
        "classification": dict(Counter(row["classification"] for row in rows)),
        "exact": dict(Counter(row["exact"] for row in rows)),
    }
    meta[label] = stats
    print(label, stats, flush=True)
    return stats


def compact(results):
    """Per-policy totals and per-API evidence without the raw records."""
    total = Counter()
    exact = Counter()
    findings = Counter()
    per_api = {}
    for api, r in sorted(results.items()):
        total.update(r["classification"])
        exact.update(r["exact"])
        for key, finding in r["findings"].items():
            findings[key] += finding["inputs"]
        per_api[api] = {
            k: r[k]
            for k in (
                "executed",
                "elapsed_seconds",
                "overshoot_seconds",
                "retained",
                "candidates",
                "input_chain",
                "outcome_chain",
                "origins",
                "statuses",
                "frozen",
                "classification",
                "exact",
                "before_after",
            )
        }
        per_api[api]["transitions"] = {
            role: w["transitions"] for role, w in r["workers"].items()
        }
        per_api[api]["findings"] = {
            key: {"inputs": f["inputs"], "first": f["first"]}
            for key, f in r["findings"].items()
        }
    return {
        "apis": sorted(results),
        "inputs": sum(r["executed"] for r in results.values()),
        "classification": dict(total),
        "exact": dict(exact),
        "findings": dict(findings),
        "per_api": per_api,
    }


def fuzz_workload(args, scope, out, meta, started):
    """Opt-in coverage-guided campaigns over the APIs with input adapters."""
    apis = scope & set(fuzzing.REQUIRED)
    meta.update(
        workload="fuzz",
        seed=args.seed,
        fuzz_budget={"cases": args.fuzz_cases, "seconds": args.fuzz_seconds},
        fuzz_batch=args.fuzz_batch,
        corpus=str(args.corpus) if args.corpus else None,
        denominators={
            "declared": len(scope),
            "fuzzed": sorted(apis),
            "fixture_only": len(scope - apis),
        },
        toolchain=fuzzing.toolchain(),
    )
    try:
        roots = [
            Path(
                subprocess.check_output(
                    ["bash", TOOLS / "history.sh", ref, str(args.jobs)], text=True
                ).strip()
            )
            for ref in args.history
        ]
        meta["revisions"] = [root.parent.name for root in roots]
        workers, metas, available, unavailable, hits = fuzzing.prepare(
            roots, apis, args.fuzz_cache
        )
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"Preparation failed: {exc}. See {out}", file=sys.stderr)
        (out / "summary.json").write_text(json.dumps(meta, indent=2))
        return 2
    meta["worker_cache_hits"] = hits
    meta["workers"] = {
        role: {
            k: m.get(k)
            for k in ("sha256", "key", "native", "instrumented_files", "unavailable")
        }
        for role, m in metas.items()
    }
    meta["unavailable"] = unavailable
    meta["prepare_seconds"] = time.monotonic() - started
    missing = sorted(api for api in apis if api not in available)
    if missing:
        print(
            f"Required adapters unavailable: {missing}. See {out}/summary.json",
            file=sys.stderr,
        )
        (out / "summary.json").write_text(json.dumps(meta, indent=2))
        return 2
    selected = apis
    analysis_seconds = 0.0
    if args.mode != "full":
        start = time.monotonic()
        selected, meta["analysis"] = select(
            roots, meta["revisions"], apis, args.refresh_analysis
        )
        analysis_seconds = time.monotonic() - start
        meta["analysis_seconds"] = analysis_seconds
        meta["fallback"] = meta["analysis"].get("fallback")
    meta["selected"] = sorted(selected)
    budget = dict(
        cases=args.fuzz_cases,
        seconds=args.fuzz_seconds,
        corpus=args.corpus,
        batch=args.fuzz_batch,
    )
    results = {}
    policies = {"incremental": selected, "full": apis}
    if args.mode != "audit":
        policies = {args.mode: policies[args.mode]}
    for policy, targets in policies.items():
        try:
            rows, seconds = fuzzing.run_policy(
                targets, workers, metas, out / "fuzz" / policy, args.seed, args.jobs,
                **budget,
            )
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            print(f"Campaign failed: {exc}", file=sys.stderr)
            meta["campaign_error"] = str(exc)
            (out / "summary.json").write_text(json.dumps(meta, indent=2))
            return 2
        results[policy] = rows
        (out / (policy + ".json")).write_text(json.dumps(rows, indent=2))
        stats = compact(rows)
        stats["execution_seconds"] = seconds
        # Incremental testing pays for selection; full testing does not.
        stats["measured_seconds"] = seconds + (
            analysis_seconds if policy == "incremental" else 0.0
        )
        meta[policy] = stats
        print(policy, {k: stats[k] for k in ("inputs", "classification", "findings")},
              f"{stats['measured_seconds']:.3f}s", flush=True)
    if args.mode == "audit":
        meta["missed"] = fuzzing.audit(
            results["incremental"], results["full"], args.fuzz_cases is not None
        )
    rows = [r for group in results.values() for r in group.values()]
    meta["changed"] = sorted(
        {k.split("|")[0] for r in rows for k in r["findings"] if not k.endswith("magnitude-only") and "execution_error" not in k}
    )
    meta["total_seconds"] = time.monotonic() - started
    (out / "summary.json").write_text(json.dumps(meta, indent=2))
    if meta.get("missed") or any(r["classification"].get("execution_error") for r in rows):
        return 2
    return int(
        any(r["exact"].get(k) for r in rows for k in ("introduced", "diverged"))
    )


def main():
    started = time.monotonic()
    os.chdir(ROOT)
    args, scope = options()
    if args.list:
        for name in sorted(scope):
            print(CASES[name][0], name, len(CASES[name][1]), sep="\t")
        return 0
    BUILD.mkdir(exist_ok=True, parents=True)
    out = Path(tempfile.mkdtemp(dir=BUILD, prefix="run-"))
    print(out, flush=True)
    meta = {
        "jobs": args.jobs,
        "scope": sorted(scope),
        "mode": args.mode,
        "cases": args.cases,
        "seconds": args.seconds,
        "index": args.index,
        "baseline": str(args.baseline) if args.baseline else None,
    }
    if args.workload == "fuzz":
        return fuzz_workload(args, scope, out, meta, started)
    try:
        roots, binaries, scope = workers(args, scope, out, meta)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Preparation failed: {exc}. See {out}", file=sys.stderr)
        return 2
    meta["prepare_seconds"] = time.monotonic() - started
    plan = {
        name: (
            [args.index]
            if args.index is not None
            else list(range(len(CASES[name][1])))[: args.cases]
        )
        for name in scope
    }
    try:
        baseline = load_baseline(args.baseline, meta, plan) if args.baseline else None
    except (KeyError, ValueError, OSError, TypeError, IndexError) as exc:
        print(f"Cannot reuse baseline: {exc}", file=sys.stderr)
        return 2
    meta["baseline_reused"] = baseline is not None
    if baseline:
        binaries = {"after": binaries["after"]}
    selected = scope
    if args.mode != "full":
        start = time.monotonic()
        selected, meta["analysis"] = select(
            roots, meta["revisions"], scope, args.refresh_analysis
        )
        meta["analysis_seconds"] = time.monotonic() - start
    meta["selected"] = sorted(selected)
    if args.wmemcmp_demo is not None:
        if (
            selected != wmemcmp_demo.TARGETS
            or meta["revisions"] != wmemcmp_demo.REVISIONS
            or "fallback" in meta["analysis"]
        ):
            print(
                "Unexpected selection, stopping before execution:",
                meta["selected"],
                meta["analysis"].get("fallback", ""),
                file=sys.stderr,
            )
            return 2
        print("Incremental only | 4724793f -> b928c723 | reference=glibc")
        print("Selected |", ", ".join(meta["selected"]))
        try:
            meta["ordering"] = wmemcmp_demo.run(
                out, roots, INSTALL / "glibc", args.wmemcmp_demo, args.seed
            )
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            print(f"Ordering demo failed: {exc}", file=sys.stderr)
            return 2
        meta["total_seconds"] = time.monotonic() - started
        (out / "summary.json").write_text(json.dumps(meta, indent=2))
        return int(meta["ordering"]["unexpected"] > 0)
    with ProcessPoolExecutor(
        min(args.jobs, len(scope if args.mode == "audit" else selected)),
        mp_context=multiprocessing.get_context("fork"),
    ) as pool:
        if args.mode != "full":
            delta, elapsed = run_phase(
                pool, binaries, {n: plan[n] for n in selected}, args.seconds, baseline
            )
            record(out, "incremental", delta, elapsed, meta)
            records = delta
        if args.mode != "incremental":
            full, elapsed = run_phase(pool, binaries, plan, args.seconds, baseline)
            record(out, "full", full, elapsed, meta)
            records = full
        if args.mode == "audit":
            # Time limits may produce unequal prefixes. Replay any unpaired
            # rows outside both measured phases so the audit compares like inputs.
            for name in selected:
                for src, dst in [(delta, full), (full, delta)]:
                    extra = [
                        r["index"] for r in src[name]["rows"][len(dst[name]["rows"]) :]
                    ]
                    if extra:
                        replay, _ = run_phase(
                            pool, binaries, {name: extra}, None, baseline
                        )
                        dst[name]["rows"].extend(replay[name]["rows"])
                        meta.setdefault("audit_replay", []).append(replay)
            meta["skipped_errors"] = []
            meta["missed"] = audit(delta, full, meta["skipped_errors"])
    candidates = []
    for name, result in records.items():
        for row in result["rows"]:
            if row["classification"] != "match" or row["exact"] != "match":
                candidates.append({"function": name, **row})
    (out / "differences.json").write_text(json.dumps(candidates, indent=2))
    meta["exact_changed"] = sorted(
        {
            row["function"]
            for row in candidates
            if row["exact"] in ("introduced", "diverged", "resolved")
        }
    )
    meta["changed"] = sorted(
        {
            row["function"]
            for row in candidates
            if row["classification"] in ("introduced", "diverged", "resolved")
        }
    )
    if args.branches:
        try:
            meta["strtol_branches"] = report(out, records)
            print("strtol branches", meta["strtol_branches"])
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            meta["coverage_error"] = str(exc)
            print("Branch measurement failed", exc, file=sys.stderr)
    meta["total_seconds"] = time.monotonic() - started
    (out / "summary.json").write_text(json.dumps(meta, indent=2))
    if (
        meta.get("coverage_error")
        or meta.get("missed")
        or any(r["classification"] == "execution_error" for r in candidates)
    ):
        return 2
    return int(
        any(r["exact"] in ("difference", "introduced", "diverged") for r in candidates)
    )


if __name__ == "__main__":
    sys.exit(main())
