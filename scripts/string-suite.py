#!/usr/bin/env python3
"""Prioritize finite string conformance batches using separate live gcov reports."""

import argparse
import json
import os
import tempfile
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from suite.dependencies import select
from suite.string_cases import CALLS, batches, choose
from suite.string_profile import ROOT, TOOLS, build, glibc_flags, observe, output

SIDES = ("musl", "glibc")


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def prepare(work, roots, api, flags):
    table = batches(api)
    save(work / (api + ".json"), list(table.items()))
    objects = {
        side: build(work / api / side, root, api, flags, table)
        for side, root in zip(SIDES, [roots[1], ROOT / "references/glibc"], strict=True)
    }
    output(
        "bash",
        TOOLS / "link.sh",
        work / api / "musl/cases.c",
        work / api / "before",
        roots[0] / "install",
    )
    return objects


def execute(work, api, objects, budget, stop_when_covered=False):
    table = batches(api)
    remaining = list(table)
    gains = defaultdict(list)
    covered = {side: set() for side in SIDES}
    totals = {}
    trace = []
    differences = {}
    while remaining and len(trace) < budget:
        key = choose(remaining, gains)
        remaining.remove(key)
        index = list(table).index(key)
        count = len(table[key])
        values = {
            "before": list(
                map(int, output(work / api / "before", str(index)).splitlines())
            )
        }
        fresh = {}
        for side in SIDES:
            values[side], taken, total = observe(
                work / api / side, objects[side], index, count
            )
            if not total or totals.setdefault(side, total) != total:
                raise ValueError(f"Inconsistent branch count for {side} {api}")
            fresh[side] = sorted(taken - covered[side])
            covered[side].update(taken)
        gains[key[0]].append(tuple(len(fresh[s]) for s in SIDES))
        for i, (old, new, ref) in enumerate(
            zip(values["before"], values["musl"], values["glibc"], strict=True)
        ):
            if old != ref or new != ref:
                kind = (
                    "resolved"
                    if new == ref
                    else "new"
                    if old == ref
                    else "persistent"
                    if old == new
                    else "changed"
                )
                differences[f"{index}/{i}"] = dict(
                    kind=kind, before=old, musl=new, glibc=ref
                )
        trace.append(dict(batch=index, group=key, outputs=values, new_branches=fresh))
        if stop_when_covered and all(len(covered[s]) == totals[s] for s in SIDES):
            break
    return dict(
        api=api,
        cases=sum(len(t["outputs"]["musl"]) for t in trace),
        branches={s: [len(covered[s]), totals[s]] for s in SIDES},
        differences=differences,
        trace=trace,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history", nargs=2, default=["122d67f8^", "122d67f8"])
    parser.add_argument("--function", choices=CALLS, action="append")
    parser.add_argument("--jobs", type=int, default=len(os.sched_getaffinity(0)))
    parser.add_argument("--batches", type=int, default=12, choices=range(1, 13))
    parser.add_argument(
        "--mode", choices=["full", "incremental", "audit"], default="audit"
    )
    parser.add_argument(
        "--stop-when-covered",
        action="store_true",
        help="End each function after both sides cover every measured branch",
    )
    parser.add_argument("--refresh-analysis", action="store_true")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("Expected positive jobs")
    os.chdir(ROOT)
    parent = ROOT / "build/string-suite"
    parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="run-", dir=parent))
    print(work, flush=True)
    roots = [
        Path(
            output(
                "bash", TOOLS / "history.sh", rev, str(args.jobs), timeout=900
            ).strip()
        )
        for rev in args.history
    ]
    revisions = [r.parent.name for r in roots]
    names = set(args.function or CALLS)
    meta = dict(
        args=vars(args),
        musl=revisions,
        glibc=output("git", "-C", "references/glibc", "rev-parse", "HEAD").strip(),
        gcc=output("gcc", "-dumpfullversion").strip(),
    )
    if args.mode != "full":
        start = time.perf_counter()
        selected, meta["analysis"] = select(
            roots, revisions, names, args.refresh_analysis
        )
        meta["analysis_seconds"] = time.perf_counter() - start
    else:
        selected = names
    modes = {"full": names, "incremental": selected}
    if args.mode != "audit":
        modes = {args.mode: modes[args.mode]}
    start = time.perf_counter()
    flags = glibc_flags()
    scope = sorted(set.union(*modes.values()))
    results = {}
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        objects = dict(
            zip(
                scope,
                pool.map(lambda api: prepare(work, roots, api, flags), scope),
                strict=True,
            )
        )
        meta["build_seconds"] = time.perf_counter() - start
        for mode, targets in modes.items():
            start = time.perf_counter()
            rows = {
                r["api"]: r
                for r in pool.map(
                    lambda api: execute(
                        work, api, objects[api], args.batches, args.stop_when_covered
                    ),
                    sorted(targets),
                )
            }
            elapsed = time.perf_counter() - start
            results[mode] = rows
            save(work / (mode + ".json"), rows)
            meta[mode] = dict(
                targets=sorted(targets),
                seconds=elapsed,
                cases=sum(r["cases"] for r in rows.values()),
                branches={
                    s: [
                        sum(r["branches"][s][i] for r in rows.values())
                        for i in range(2)
                    ]
                    for s in SIDES
                },
                differences=sum(len(r["differences"]) for r in rows.values()),
            )
            print(mode, meta[mode], flush=True)
    if args.mode == "audit":
        meta["inconsistent"] = [
            a for a in selected if results["full"][a] != results["incremental"][a]
        ]
        meta["missed"] = [
            a
            for a in names - selected
            if any(
                d["kind"] != "persistent"
                for d in results["full"][a]["differences"].values()
            )
        ]
    save(work / "summary.json", meta)
    if meta.get("missed") or meta.get("inconsistent"):
        return 2
    return int(
        any(
            d["kind"] in ("new", "changed")
            for group in results.values()
            for r in group.values()
            for d in r["differences"].values()
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
