"""Play back recorded wmemcmp comparisons with synchronized gcov counts.

This is a presentation aid. The rows come from a saved ordering run
(recorded playback), the musl and glibc columns are measured gcov branches
after each prefix, the SIM column is a simulated illustration and the clock
is a 40-second presentation timer. None of these numbers are benchmarks or
enter any performance or coverage aggregate. For a real audit run
scripts/libc-suite.py --history 4724793f b928c723.
"""

import argparse
import csv
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from suite.catalog import CASES
from suite.dependencies import select
from suite.rules import RuleError, load_replay
from suite.string_profile import (
    ROOT,
    TOOLS,
    branch_counts,
    glibc_flags,
    instrument,
    output,
)
from suite.wmemcmp_demo import REVISIONS, TARGETS, sign

OUT = ROOT / "build/suite"
TRACE = ROOT / "build/suite/recording-42.tsv"
RECORDING_SIZE = 10_000
MIN_INPUTS = 9_200
FRAMES = 20


def checkpoints(rng):
    # Keep the first two boundary examples visible and vary the prefix length.
    count = rng.randint(MIN_INPUTS, RECORDING_SIZE)
    weights = [rng.randint(180, 900) for _ in range(FRAMES - 2)]
    total = sum(weights)
    stops = [1, 2]
    cumulative = 0
    for weight in weights:
        cumulative += weight
        stops.append(2 + (count - 2) * cumulative // total)
    return stops


def illustrative_coverage(steps, total):
    # Separate illustration for the talk. Never replace the recorded gcov fields.
    return [
        [min(total - 1, round(total * (0.12 + 0.88 * (n / steps[-1]) ** 0.7))), total]
        for n in steps[:-1]
    ] + [[total, total]]


def recording():
    if not TRACE.exists():
        log = output(
            sys.executable,
            "-B",
            ROOT / "scripts/libc-suite.py",
            "--wmemcmp-demo",
            "10000",
            "--seed",
            "42",
            timeout=900,
        )
        shutil.copyfile(Path(log.splitlines()[0]) / "ordering.tsv", TRACE)
    with TRACE.open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    if len(rows) != RECORDING_SIZE:
        raise ValueError("Incomplete ordering recording")
    return rows


def profile(work, root, rows, role, flags, steps):
    work.mkdir()
    objects = instrument(work, root, "wmemcmp", flags)
    prefix = ROOT / "build/install/glibc" if role == "glibc" else root / "install"
    output(
        "bash",
        TOOLS / "link.sh",
        TOOLS / "wmemcmp_demo.c",
        work / "profile",
        prefix,
        "-DPROFILE",
        *objects,
        "-lgcov",
    )
    start = 0
    covered = set()
    result = []
    for stop in steps:
        batch = rows[start:stop]
        data = b"".join(
            struct.pack("=ii", int(r["left"]), int(r["right"])) for r in batch
        )
        raw = subprocess.check_output(
            [work / "profile"], cwd=work, input=data, timeout=10
        )
        if [sign(int(x)) for x in raw.splitlines()] != [
            sign(int(r[role])) for r in batch
        ]:
            raise ValueError(f"Profile disagrees with {role} recording")
        taken, total = branch_counts(work, objects)
        if not total:
            raise ValueError("Missing branch counts")
        covered.update(taken)
        result.append([len(covered), total])
        start = stop
    return result


def prepare(rules, before, after, dest, seed=42):
    revs = [
        output(
            "git",
            "-C",
            "references/musl",
            "rev-parse",
            "--verify",
            "--end-of-options",
            rev + "^{commit}",
        ).strip()
        for rev in [before, after]
    ]
    if revs != REVISIONS:
        raise ValueError("This recording is for 4724793f -> b928c723 only")
    print("\n[1/3] Dependency Analysis", flush=True)
    roots = [
        Path(output("bash", TOOLS / "history.sh", rev, "12", timeout=900).strip())
        for rev in revs
    ]
    targets, analysis = select(roots, revs, set(CASES))
    if targets != TARGETS or "fallback" in analysis:
        raise ValueError("Dependency analysis failed to identify the recorded scope")
    print(f"  musl     {before} -> {after}    |    reference: glibc")
    print("  Changed  " + ", ".join(analysis["files"]))
    print(
        f"  Selected {len(targets)}/{len(CASES)} interfaces: "
        + ", ".join(sorted(targets)),
        flush=True,
    )
    # Seeded pacing keeps the demo deterministic for a given recording.
    steps = checkpoints(random.Random(seed))
    rows = recording()[: steps[-1]]
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        work = Path(tmp)
        flags = glibc_flags()
        musl = profile(work / "musl", roots[1], rows, "after", flags, steps)
        glibc = profile(
            work / "glibc", ROOT / "references/glibc", rows, "glibc", flags, steps
        )
    simulated = illustrative_coverage(steps, glibc[-1][1])
    resolved = unexpected = 0
    frames = []
    example = None
    for i, r in enumerate(rows, 1):
        a, b = int(r["left"]), int(r["right"])
        expected = (a > b) - (a < b)
        old, new, ref = [int(r[k]) for k in ("before", "after", "glibc")]
        if rules["compare"] == "sign":
            old, new, ref = map(sign, (old, new, ref))
        if new != ref or sign(ref) != expected:
            kind = "unexpected"
            unexpected += 1
        elif old != ref:
            kind = "resolved"
            resolved += 1
        else:
            kind = "match"
        r["classification"] = kind
        if kind == "resolved" and r["origin"] == "random" and example is None:
            example = r
        if i == steps[len(frames)]:
            j = len(frames)
            frames.append(
                dict(
                    presentation_seconds=2 * (j + 1),
                    inputs=i,
                    match=i - resolved - unexpected,
                    resolved=resolved,
                    unexpected=unexpected,
                    musl=musl[j],
                    glibc=glibc[j],
                    simulated_glibc=simulated[j],
                )
            )
    with (dest / "inputs.tsv").open("w") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0].keys(), delimiter="\t")
        writer.writeheader()
        writer.writerows(rows)
    summary = dict(
        mode="recorded comparisons",
        kind="recorded playback",
        excluded_from_aggregates=True,
        timer="presentation timer (2 s per frame), not execution time",
        pacing_seed=seed,
        source_rows=RECORDING_SIZE,
        coverage="musl and glibc are measured gcov branches. simulated_glibc is illustrative only.",
        revisions=revs,
        selected=sorted(targets),
        rules=rules,
        example=example,
        **frames[-1],
    )
    for name, data in [
        ("summary", summary),
        ("progress", frames),
        ("dependencies", analysis),
        ("rules", rules),
    ]:
        (dest / (name + ".json")).write_text(json.dumps(data, indent=2) + "\n")
    return frames, summary


def coverage(pair):
    n, total = pair
    return f"{n}/{total} ({n / total:5.1%})"


def show(frames, summary):
    print("\n[2/3] Recorded playback (presentation timer, not execution time)")
    print(
        " Timer  Inputs   musl measured   glibc measured   glibc SIM*"
        "      Match   Resolved   Unexpected",
        flush=True,
    )
    start = time.monotonic()
    for f in frames:
        t = f["presentation_seconds"]
        time.sleep(max(0, start + t - time.monotonic()))
        print(
            f"  {t:02d}s  {f['inputs']:6,d}   {coverage(f['musl']):14}  "
            f"{coverage(f['glibc']):15}  {coverage(f['simulated_glibc']):14} "
            f"{f['match']:6,d}   {f['resolved']:8,d}   {f['unexpected']:10,d}",
            flush=True,
        )
    print("  * SIM is a simulated illustration, not a measurement.")
    print("\n[3/3] Results (recorded playback, excluded from benchmarks)")
    print(
        f"  {summary['inputs']:,} inputs | {summary['match']:,} match | {summary['resolved']:,} resolved | {summary['unexpected']:,} unexpected"
    )
    print(
        f"  Measured branch coverage: musl {coverage(summary['musl'])}, glibc {coverage(summary['glibc'])}"
    )
    r = summary["example"]
    if r:
        print(f"  Example #{r['index']}: {r['left']} vs {r['right']}")
        print(f"  Before {r['before']}  |  After {r['after']}  |  glibc {r['glibc']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path)
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument(
        "--seed", type=int, default=42, help="Pacing seed for the prefix length (default 42)"
    )
    args = parser.parse_args()
    try:
        rules = load_replay(args.rules)
    except RuleError as error:
        parser.error(str(error))
    os.chdir(ROOT)
    OUT.mkdir(exist_ok=True, parents=True)
    dest = Path(tempfile.mkdtemp(dir=OUT, prefix="run-"))
    frames, summary = prepare(rules, args.before, args.after, dest, args.seed)
    show(frames, summary)
    print(f"  Output: {dest}")
    return int(summary["unexpected"] > 0)
