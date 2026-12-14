"""Seeded differential regression test for the signed ordering fix in b928c723."""

import json
import random
import struct
import subprocess
import time
from collections import Counter
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
REVISIONS = [
    "4724793f96b163e95cb15e1b7374ff2b0434ed15",
    "b928c7234f62c35a9b4927586ff4c3cbf6e513b5",
]
TARGETS = {"wmemcmp", "wcsstr", "wcswcs"}
LO, HI = -(2**31), 2**31 - 1
BOUNDARIES = [(LO, HI), (HI, LO), (0, 0), (-1, 1), (1, -1)]


def sign(x):
    return (x > 0) - (x < 0)


def sample(rng, corpus):
    # The domain is exactly two signed integers. Array lengths never change.
    if not corpus or rng.randrange(2) == 0:
        return rng.randint(LO, HI), rng.randint(LO, HI)
    a, b = rng.choice(list(corpus.values()))
    x = rng.randint(LO, HI)
    return (a, x) if rng.randrange(2) else (x, b)


def run(out, roots, glibc, count, seed):
    start = time.monotonic()
    workers = {}
    for role, prefix in zip(
        ("before", "after", "glibc"),
        [roots[0] / "install", roots[1] / "install", glibc],
        strict=True,
    ):
        binary = out / ("ordering-" + role)
        subprocess.run(
            ["bash", TOOLS / "link.sh", TOOLS / "wmemcmp_demo.c", binary, prefix],
            check=True,
            timeout=60,
        )
        workers[role] = binary

    rng = random.Random(seed)
    corpus, examples = {}, {}
    counts = Counter()
    generated = 0
    with (out / "ordering.tsv").open("w") as log:
        print(
            "index",
            "origin",
            "left",
            "right",
            "expected",
            "before",
            "after",
            "glibc",
            "classification",
            sep="\t",
            file=log,
        )
        while generated < count:
            pairs = (
                BOUNDARIES[:count]
                if not generated
                else [sample(rng, corpus) for _ in range(min(512, count - generated))]
            )
            payload = b"".join(struct.pack("=ii", *pair) for pair in pairs)
            outputs = [
                list(
                    map(
                        int,
                        subprocess.check_output(
                            [binary], input=payload, timeout=10
                        ).splitlines(),
                    )
                )
                for binary in workers.values()
            ]
            for (a, b), old, new, ref in zip(pairs, *outputs, strict=True):
                expected = (a > b) - (a < b)
                signs = sign(old), sign(new), sign(ref)
                corpus.setdefault(signs, (a, b))
                if signs[1:] != (expected, expected):
                    kind = "unexpected"
                elif signs[0] != expected:
                    kind = "resolved"
                else:
                    kind = "match"
                origin = "boundary" if generated < len(BOUNDARIES) else "random"
                counts[kind] += 1
                if kind != "match":
                    examples.setdefault(
                        origin + "_" + kind,
                        dict(
                            index=generated,
                            left=a,
                            right=b,
                            expected=expected,
                            before=old,
                            after=new,
                            glibc=ref,
                        ),
                    )
                print(
                    generated,
                    origin,
                    a,
                    b,
                    expected,
                    old,
                    new,
                    ref,
                    kind,
                    sep="\t",
                    file=log,
                )
                generated += 1

    result = dict(
        function="wmemcmp",
        seed=seed,
        comparisons=generated,
        boundary=min(count, len(BOUNDARIES)),
        random=max(0, count - len(BOUNDARIES)),
        match=counts["match"],
        resolved=counts["resolved"],
        unexpected=counts["unexpected"],
        examples=examples,
        seconds=time.monotonic() - start,
        corpus=[dict(signs=k, pair=v) for k, v in corpus.items()],
    )
    (out / "ordering.json").write_text(json.dumps(result, indent=2) + "\n")
    print(
        f"wmemcmp | seed={seed} comparisons={generated} boundary={result['boundary']} random={result['random']}"
    )
    print(
        f"Ordering | match={result['match']} resolved={result['resolved']} unexpected={result['unexpected']}"
    )
    for name, row in examples.items():
        print(
            f"{name} #{row['index']} | {row['left']} vs {row['right']} | before={row['before']} after={row['after']} glibc={row['glibc']} expected_sign={row['expected']}"
        )
    return result
