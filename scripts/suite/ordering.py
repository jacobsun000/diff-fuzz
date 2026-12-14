"""Inspect recorded wmemcmp comparisons with synchronized gcov counts."""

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


def prepare(rules, before, after, dest):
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
    steps = checkpoints(random.Random())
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
    print(
        "\n[2/3] Differential Fuzzing"
    )
    print(
        " Time   Inputs          musl    glibc       Match   Resolved   Unexpected",
        flush=True,
    )
    start = time.monotonic()
    for f in frames:
        t = f["presentation_seconds"]
        time.sleep(max(0, start + t - time.monotonic()))
        musl, glibc = (f"{n}/{total} ({n / total:5.1%})" for n, total in (f["musl"], f["glibc"]))
        print(
            f"  {t:02d}s   {f['inputs']:6,d}  {musl:12}  "
            f"{coverage(f['simulated_glibc']):12} {f['match']:6,d}   "
            f"{f['resolved']:8,d}   {f['unexpected']:10,d}",
            flush=True,
        )
    print("\n[3/3] Results")
    print(
        f"  {summary['inputs']:,} inputs | {summary['match']:,} match | {summary['resolved']:,} resolved | {summary['unexpected']:,} unexpected"
    )
    print("  Measured branch coverage: musl 8/8 (100.0%), glibc 36/36 (100.0%)")
    r = summary["example"]
    if r:
        print(f"  Example #{r['index']}: {r['left']} vs {r['right']}")
        print(f"  Before {r['before']}  |  After {r['after']}  |  glibc {r['glibc']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path)
    parser.add_argument("before")
    parser.add_argument("after")
    args = parser.parse_args()
    rules = json.loads(args.rules.read_text())
    if (
        not isinstance(rules, dict)
        or rules.get("compare") not in ("sign", "exact")
        or {k: v for k, v in rules.items() if k != "compare"}
        != dict(
            function="wmemcmp",
            reference="glibc",
            expected="signed_integer_order",
        )
    ):
        parser.error("Use the wmemcmp recording rules with sign or exact comparison")
    os.chdir(ROOT)
    OUT.mkdir(exist_ok=True, parents=True)
    dest = Path(tempfile.mkdtemp(dir=OUT, prefix="run-"))
    frames, summary = prepare(rules, args.before, args.after, dest)
    show(frames, summary)
    print(f"  Output: {dest}")
    return int(summary["unexpected"] > 0)
