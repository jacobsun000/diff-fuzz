"""Compare two scheduling policies on the bundled byte arithmetic examples."""
import argparse
from concurrent.futures import ProcessPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import random
import struct
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / "build/byte-ops"
APIS = ("score", "bucket", "parity")
ENV = dict(os.environ, LC_ALL="C", TZ="UTC")

FLAGS = ["-O0", "-fsanitize=undefined", "-fno-sanitize-recover=all"]
CASES = {
    "equivalent": ("x % 2", "x & 1", set()),
    "shared": ("x > 100) ? 100", "x > 99) ? 99", {"score", "bucket"}),
    "local": ("x % 2", "(x == 10) | (x % 2)", {"parity"}),
}


def run(*args, data=b"", timeout=30):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, env=ENV,
                          timeout=timeout, check=True).stdout


def cached(directory, parts, compute):
    key = hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()
    path = directory / key
    if path.exists():
        return json.loads(path.read_text()), True
    value = compute()
    with tempfile.NamedTemporaryFile(dir=directory, delete=False, mode="w") as f:
        json.dump(value, f)
    os.replace(f.name, path)
    return value, False


def walk(node):
    yield node
    for child in node.get("inner", []):
        yield from walk(child)


def graph(source):
    # Restrict analysis to direct calls and self-contained function definitions.
    if "#" in source:
        return None
    raw = source.encode()
    tree = json.loads(run("clang", "-x", "c", "-Xclang", "-ast-dump=json",
                          "-Dbyte_test(x)=(x)", "-fsyntax-only", "-", data=raw))
    result = {}
    for fn in tree["inner"]:
        if fn.get("isImplicit"):
            continue
        if fn["kind"] != "FunctionDecl" or not any(
                n["kind"] == "CompoundStmt" for n in fn.get("inner", [])):
            return None
        calls = []
        for node in walk(fn):
            if node["kind"] == "CallExpr":
                callee = node["inner"][0]
                while callee["kind"] in ("ImplicitCastExpr", "ParenExpr"):
                    callee = callee["inner"][0]
                decl = callee.get("referencedDecl", {})
                if decl.get("kind") != "FunctionDecl":
                    return None
                calls.append(decl["name"])
        span = fn["range"]
        end = span["end"]
        body = raw[span["begin"]["offset"]:end["offset"] + end["tokLen"]]
        result[fn["name"]] = [body.decode(), calls]
    return result


def select(old, new):
    if not old or not new or not set(APIS) <= old.keys() & new.keys():
        return set(APIS)
    changed = {f for f in old.keys() | new.keys() if old.get(f) != new.get(f)}
    for index in (old, new):
        if any(c not in index for _, calls in index.values() for c in calls):
            return set(APIS)
    while True:
        callers = {f for index in (old, new) for f, (_, calls) in index.items()
                   if changed.intersection(calls)}
        if callers <= changed:
            return changed.intersection(APIS)
        changed.update(callers)


def build(directory, source):
    (directory / "after.c").write_text(source)
    objects = []
    for name, prefix in [("before", "old_"), ("after", ""), ("reference", "ref_")]:
        path = (directory if name == "after" else HERE) / (name + ".c")
        obj = directory / (name + ".o")
        defines = [f"-D{api}={prefix}{api}" for api in APIS] if prefix else []
        run("clang", *FLAGS, "-include", HERE / "decision.h", *defines, "-c", path, "-o", obj)
        objects.append(obj)
    binary = directory / "compare"
    run("clang", *FLAGS, HERE / "driver.c", *objects, "-o", binary)
    return binary


def replay(binary, mask, values, cache, identity):
    payload = bytes(sorted(values))
    names = [api for i, api in enumerate(APIS) if mask & (1 << i)]
    expected, hit = cached(cache, [identity, mask, payload.hex()],
                           lambda: run(binary, str(mask), "1", data=payload).decode().splitlines())
    actual = run(binary, str(mask), "2", data=payload).decode().splitlines()
    rows = [(x, api) for x in payload for api in names]
    failures = []
    for (x, api), ref, pair in zip(rows, expected, actual, strict=True):
        old, new = pair.split()
        if old != ref:
            raise ValueError(f"Invalid baseline {api}({x})")
        if new != ref:
            failures.append(dict(api=api, input=x, before=int(old), after=int(new),
                                 reference=int(ref)))
    return failures, hit


MISMATCH = 1 << 4
MODES = ("full", "incremental")


def mutate(rng, corpus):
    x = rng.choice(corpus)
    op = rng.randrange(3)
    if op == 0:
        return x ^ (1 << rng.randrange(8))
    if op == 1:
        return (x + rng.randint(-16, 16)) % 256
    return rng.randrange(256)


def campaign(task):
    directory, api, mode, seeds, seed, cases, seconds, cache, identity = task
    mask = 1 << APIS.index(api)
    binary = directory / "compare"
    rng = random.Random(seed)
    corpus = seeds.copy()
    covered = executions = mismatches = 0
    seen, failing = set(), set()
    digest = hashlib.sha256()
    folder = directory / mode / api
    folder.mkdir()
    with ExitStack() as stack:
        stream = stack.enter_context((folder / "inputs.bin").open("wb"))
        worker = stack.enter_context(subprocess.Popen(
            [binary, str(mask), "3"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=ENV))

        start = time.perf_counter()
        while True:
            if cases is not None:
                if executions == cases:
                    break
                count = min(1024, cases - executions)
            else:
                if executions and time.perf_counter() - start >= seconds:
                    break
                count = 1024
            # Apply seed feedback before mutation, then grow the batch size.
            count = min(count, len(seeds) if not executions else max(16, executions))
            payload = bytes(seeds[executions:executions + count])
            payload += bytes(mutate(rng, corpus) for _ in range(count - len(payload)))
            digest.update(payload)
            stream.write(payload)
            worker.stdin.write(struct.pack("=H", count) + payload)
            worker.stdin.flush()
            output = worker.stdout.read(count)
            if len(output) != count:
                raise RuntimeError(f"{api}: incomplete worker feedback")
            for x, flags in zip(payload, output, strict=True):
                seen.add(x)
                if flags & MISMATCH:
                    mismatches += 1
                    failing.add(x)
                edges = flags & ~MISMATCH
                if edges & ~covered:
                    covered |= edges
                    if x not in corpus:
                        corpus.append(x)
            executions += count
        elapsed = time.perf_counter() - start
        worker.stdin.close()
        if worker.wait(timeout=5):
            raise RuntimeError(f"{api}: worker failed")

    failures, hit = replay(binary, mask, seen, cache, identity)
    if {row["input"] for row in failures} != failing:
        raise RuntimeError(f"{api}: differential replay mismatch")
    (folder / "failures.json").write_text(json.dumps(failures, indent=2))
    (folder / "corpus.bin").write_bytes(bytes(corpus))
    branches = {
        side: {"false": bool(covered & (1 << shift)), "true": bool(covered & (2 << shift))}
        for side, shift in (("candidate", 0), ("reference", 2))
    }
    row = dict(api=api, seed=seed, executions=executions, distinct_inputs=len(seen),
               mismatches=mismatches, distinct_failures=len(failing),
               branches=branches, corpus_size=len(corpus),
               input_sha256=digest.hexdigest(), seconds=elapsed, reference_hit=hit)
    (folder / "summary.json").write_text(json.dumps(row, indent=2))
    return row, failures


def evaluate(args, out, history, cache):
    before = (HERE / "before.c").read_text()
    version = run("clang", "--version").decode()
    schema = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    requested = set(args.function or APIS)
    results = []
    (out / "metadata.json").write_text(json.dumps(dict(
        clang=version, flags=FLAGS, observation="byte_test", schema=schema, **vars(args)), indent=2))
    context = multiprocessing.get_context("spawn")
    for case, (original, replacement, truth) in CASES.items():
        if before.count(original) != 1:
            raise ValueError(original)
        after = before.replace(original, replacement)
        directory = out / case
        directory.mkdir()
        for mode in MODES:
            (directory / mode).mkdir()
        build(directory, after)
        identity = [schema, version, FLAGS, (HERE / "driver.c").read_text(),
                    hashlib.sha256((directory / "reference.o").read_bytes()).hexdigest()]
        analysis_start = time.perf_counter()
        graphs, hits = [], []
        for source in (before, after):
            index, hit = cached(cache, [schema, version, source], lambda: graph(source))
            graphs.append(index)
            hits.append(hit)
        selected = select(*graphs) & requested
        analysis_seconds = time.perf_counter() - analysis_start
        initial = {}
        for index, api in enumerate(APIS):
            if api not in requested:
                continue
            prior = {p.read_bytes()[0] for p in history.glob(f"{case}-{api}-*.byte")}
            seeds = sorted(prior) + sorted({0, 1, 255} - prior)
            (directory / f"{api}.seeds").write_bytes(bytes(seeds))
            initial[api] = seeds
        for mode in MODES:
            policy_cache = cache / mode
            policy_cache.mkdir(exist_ok=True)
            tasks = [(directory, api, mode, seeds, args.seed + APIS.index(api),
                      args.cases, args.seconds, policy_cache, identity)
                     for api, seeds in initial.items() if mode == "full" or api in selected]
            start = time.perf_counter()
            with ProcessPoolExecutor(max_workers=args.jobs, mp_context=context) as pool:
                runs = list(pool.map(campaign, tasks))
            elapsed = time.perf_counter() - start
            summaries = [summary for summary, _ in runs]
            failures = [row for _, rows in runs for row in rows]
            expected = truth & requested
            detected = {row["api"] for row in failures}
            row = dict(case=case, mode=mode, targets=[r["api"] for r in summaries],
                       detected=sorted(expected & detected), missed=sorted(expected - detected),
                       false_alarms=sorted(detected - expected),
                       executions=sum(r["executions"] for r in summaries),
                       wall_seconds=elapsed, analysis_seconds=analysis_seconds if mode == "incremental" else 0, functions=summaries,
                       analysis_hits=hits if mode == "incremental" else [])
            folder = directory / mode
            (folder / "failures.json").write_text(json.dumps(failures, indent=2))
            (folder / "summary.json").write_text(json.dumps(row, indent=2))
            results.append(row)
            print(json.dumps(row), flush=True)
            for failure in failures:
                x = failure["input"]
                (history / f"{case}-{failure['api']}-{x}.byte").write_bytes(bytes([x]))
    (out / "results.json").write_text(json.dumps(results, indent=2))


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    budget = parser.add_mutually_exclusive_group()
    budget.add_argument("--seconds", type=float, help="Wall seconds per function (default 1)")
    budget.add_argument("--cases", type=int, help="Exact inputs per function, including seeds")
    parser.add_argument("--jobs", type=int, default=1, help="Concurrent function campaigns")
    parser.add_argument("--function", choices=APIS, action="append", help="Repeat to select APIs")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--fresh", action="store_true", help="Use private empty history and cache")
    args = parser.parse_args(argv)
    if args.cases is None and args.seconds is None:
        args.seconds = 1
    if (args.jobs < 1 or (args.cases is not None and args.cases < 1)
            or (args.seconds is not None and not 0 < args.seconds < float("inf"))):
        parser.error("Expected positive finite budgets and job count")
    return args


if __name__ == "__main__":
    args = parse_args()
    ROOT.mkdir(parents=True, exist_ok=True)
    output = Path(tempfile.mkdtemp(dir=ROOT, prefix="run-"))
    print(output, flush=True)
    state = output if args.fresh else ROOT
    for sub in ("cache", "history"):
        (state / sub).mkdir(exist_ok=True)
    evaluate(args, output, state / "history", state / "cache")
