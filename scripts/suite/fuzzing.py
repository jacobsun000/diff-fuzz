"""Coverage-guided three-way differential campaigns for APIs with input adapters.

Python builds the workers, schedules one Rust campaign per API and applies the
semantic comparison rules from engine.py. Rust owns generation, mutation,
feedback, replay and shrinking (src/adapters.rs, src/campaign.rs).
"""

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import time
from collections import Counter
from functools import lru_cache
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .engine import classify, equivalent
from .string_profile import glibc_flags

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parents[1]
GLIBC_SRC = ROOT / "references/glibc"
GLIBC_PREFIX = ROOT / "build/install/glibc"
PROTOCOL = "difffuzz-v1"
ROLES = ("before", "after", "glibc")
CAMPAIGN = ROOT / "target/release/fuzz-campaign"
CACHE = ROOT / "build/suite/fuzz-cache"
# Version of the scheduling, classification and cache layout in this file.
LAYOUT = "fuzzing-v1"

# Implementation units per API. Each group is compiled from the revision's own
# sources with its own build flags plus trace-pc, then renamed to fz_API__name
# so the observed copy and the native call coexist in one static worker.
MUSL_UNITS = {
    "strtol": ["stdlib/strtol", "internal/intscan", "internal/shgetc"],
    "strlen": ["string/strlen"],
    "strnlen": ["string/strnlen", "string/memchr"],
    "strcmp": ["string/strcmp"],
    "strncmp": ["string/strncmp"],
    "memcmp": ["string/memcmp"],
    "strchr": ["string/strchr", "string/strchrnul"],
    "strrchr": ["string/strrchr", "string/memrchr"],
    "memchr": ["string/memchr"],
    "strstr": ["string/strstr", "string/strchr", "string/strchrnul", "string/memchr"],
    "strspn": ["string/strspn"],
    "strcspn": ["string/strcspn", "string/strchrnul"],
    "strpbrk": ["string/strpbrk", "string/strcspn", "string/strchrnul"],
    "wmemcmp": ["string/wmemcmp"],
    "wcsstr": ["string/wcsstr", "string/wmemcmp", "string/wcschr", "string/wmemchr"],
    "wcswcs": [
        "string/wcswcs",
        "string/wcsstr",
        "string/wmemcmp",
        "string/wcschr",
        "string/wmemchr",
    ],
}
# glibc generic C units. strtol uses the exact objects of the static library.
GLIBC_UNITS = {
    "strtol": ["sysdeps/wordsize-64/strtol", "sysdeps/wordsize-64/strtol_l"],
    "strlen": ["string/strlen"],
    "strnlen": ["string/strnlen"],
    "strcmp": ["string/strcmp"],
    "strncmp": ["string/strncmp"],
    "memcmp": ["string/memcmp"],
    "strchr": ["string/strchr", "string/strchrnul"],
    "strrchr": ["string/strrchr", "string/memrchr"],
    "memchr": ["string/memchr"],
    "strstr": ["string/strstr"],
    "strspn": ["string/strspn"],
    "strcspn": ["string/strcspn"],
    "strpbrk": ["string/strpbrk", "string/strcspn"],
    "wmemcmp": ["wcsmbs/wmemcmp"],
    "wcsstr": ["wcsmbs/wcsstr"],
    "wcswcs": ["wcsmbs/wcsstr"],
}
REQUIRED = tuple(MUSL_UNITS)
CLASS_NAMES = {
    "introduced": "introduced",
    "resolved": "resolved",
    "existing": "persistent",
    "diverged": "changed",
}
CHANGES = ("introduced", "resolved", "diverged")


def run(*args, cwd=None, timeout=300):
    return subprocess.check_output(
        [str(a) for a in args], cwd=cwd, text=True, timeout=timeout,
        stderr=subprocess.PIPE,
    )


def digest(*parts):
    h = hashlib.sha256()
    for part in parts:
        data = (
            part
            if isinstance(part, bytes)
            else json.dumps(
                part, sort_keys=True, default=lambda b: hashlib.sha256(b).hexdigest()
            ).encode()
        )
        h.update(len(data).to_bytes(8, "little"))
        h.update(data)
    return h.hexdigest()


@lru_cache(maxsize=1)
def toolchain():
    """Versions that enter every cache key and the run metadata."""
    versions = {}
    for name, args in [
        ("gcc", ["gcc", "-v"]),
        ("objcopy", ["objcopy", "--version"]),
        ("nm", ["nm", "--version"]),
        ("addr2line", ["addr2line", "--version"]),
        ("clangd", ["clangd", "--version"]),
        ("cargo", ["cargo", "--version"]),
        ("rustc", ["rustc", "--version"]),
    ]:
        try:
            proc = subprocess.run(args, capture_output=True, text=True, timeout=30)
            text = (proc.stdout + proc.stderr).strip().splitlines()
            versions[name] = text[-1] if name == "gcc" else text[0]
        except (OSError, IndexError, subprocess.SubprocessError):
            versions[name] = None
    return versions


def campaign_binary():
    subprocess.run(
        ["cargo", "build", "--offline", "--quiet", "--release", "--bin", "fuzz-campaign"],
        cwd=ROOT,
        check=True,
        timeout=900,
    )
    return CAMPAIGN


@lru_cache(maxsize=1)
def glibc_identity():
    head = run("git", "-C", GLIBC_SRC, "rev-parse", "HEAD").strip()
    status = run("git", "-C", GLIBC_SRC, "status", "--porcelain")
    return digest(head, status)


def musl_command(tree, unit, cache=None):
    """The revision's own compile command for one unit (make dry run).

    Revision trees are immutable, so the command is memoized in the cache.
    """
    target = f"obj/src/{unit}.lo"
    memo = None
    if cache is not None:
        memo = Path(cache) / "commands" / (digest(str(tree), unit) + ".json")
        if memo.exists():
            return json.loads(memo.read_text()), tree
    plan = run("make", "-C", tree, "-Bn", target, timeout=120)
    for line in plan.splitlines():
        args = shlex.split(line)
        if args and args[0] == "gcc" and "-o" in args and args[args.index("-o") + 1] == target:
            if memo is not None:
                memo.parent.mkdir(parents=True, exist_ok=True)
                memo.write_text(json.dumps(args))
                memo.with_suffix(".origin").write_text(str(tree))
            return args, tree
    raise ValueError(f"No compile command for {target} in {tree}")


_GLIBC_STRTOL = None


def glibc_command(unit):
    global _GLIBC_STRTOL
    if unit.startswith("sysdeps/wordsize-64/strtol"):
        if _GLIBC_STRTOL is None:
            plan = run(
                "make", "-C", ROOT / "build/glibc", "-n", "-W",
                GLIBC_SRC / "stdlib/strtol_l.c", "stdlib/subdir_lib", timeout=300,
            )
            found = {}
            for line in plan.splitlines():
                args = shlex.split(line)
                if args and args[0] == "gcc" and "-o" in args:
                    name = Path(args[args.index("-o") + 1]).name
                    if name in ("strtol.o", "strtol_l.o") and name not in found:
                        found[name] = args
            if len(found) != 2:
                raise ValueError("Missing glibc strtol compile commands")
            _GLIBC_STRTOL = found
        args = list(_GLIBC_STRTOL[Path(unit).name + ".o"])
        for flag in ("-MD", "-MP"):
            while flag in args:
                args.remove(flag)
        for flag in ("-MF", "-MT"):
            while flag in args:
                i = args.index(flag)
                del args[i : i + 2]
        return args, GLIBC_SRC / "stdlib"
    # Generic C string units borrow the static libc string flags, as gcov does.
    cwd = GLIBC_SRC / unit.split("/")[0]
    src = GLIBC_SRC / (unit + ".c")
    return ["gcc", str(src), *string_flags(), "-fno-builtin", "-o", "OUT"], cwd


@lru_cache(maxsize=1)
def string_flags():
    """Static glibc string flags, memoized per process and per checkout."""
    memo = CACHE / "commands" / (digest("glibc-string-flags", glibc_identity()) + ".json")
    if memo.exists():
        return json.loads(memo.read_text())
    flags = glibc_flags()
    memo.parent.mkdir(parents=True, exist_ok=True)
    memo.write_text(json.dumps(flags))
    return flags


def compile_unit(args, cwd, cache, identity, origin):
    """Compile one unit with trace-pc. Cached by command, source and toolchain."""
    args = list(args)
    i = args.index("-o")
    key = digest(LAYOUT, args[:i] + args[i + 2 :], str(cwd), identity, toolchain()["gcc"])
    obj = cache / "objects" / (key + ".o")
    if not obj.exists():
        obj.parent.mkdir(parents=True, exist_ok=True)
        args[i + 1] = str(obj) + ".tmp"
        args += ["-g", "-fsanitize-coverage=trace-pc"]
        try:
            run(*args, cwd=cwd, timeout=300)
        except subprocess.CalledProcessError as error:
            raise ValueError(f"compile failed: {error.stderr.strip()[-400:]}") from error
        if "__sanitizer_cov_trace_pc" not in run("nm", "-u", str(obj) + ".tmp"):
            raise ValueError(f"no trace-pc instrumentation in {args[1]}")
        obj.with_suffix(".json").write_text(json.dumps({"origin": origin}))
        os.replace(str(obj) + ".tmp", obj)
    return obj


def group(api, library, tree, cache):
    """Instrumented, renamed objects for one API. Returns paths and identity."""
    if library == "musl":
        identity = digest(str(tree), (tree / "config.mak").read_bytes())
        commands = [musl_command(tree, unit, cache) for unit in MUSL_UNITS[api]]
        sources = [tree / "src" / (u + ".c") for u in MUSL_UNITS[api]]
    else:
        identity = glibc_identity()
        commands = [glibc_command(unit) for unit in GLIBC_UNITS[api]]
        sources = [GLIBC_SRC / (u + ".c") for u in GLIBC_UNITS[api]]
    for source in sources:
        if not source.is_file():
            raise ValueError(f"missing source {source}")
    identity = digest(identity, [s.read_bytes() for s in sources])
    origin = str(tree) if library == "musl" else "glibc"
    objects = [compile_unit(args, cwd, cache, identity, origin) for args, cwd in commands]
    key = digest(LAYOUT, api, [o.name for o in objects])
    out = cache / "groups" / key
    if not (out / "ready").exists():
        tmp = Path(tempfile.mkdtemp(dir=_mk(cache / "groups")))
        names = set()
        for obj in objects:
            names |= {
                line.split()[-1]
                for line in run("nm", "-g", "--defined-only", obj).splitlines()
                if line.strip()
            }
        if api not in names:
            raise ValueError(f"{api} is not defined by {[s.name for s in sources]}")
        renamed = []
        for n, obj in enumerate(objects):
            target = tmp / f"{n}-{obj.name}"
            shutil.copy(obj, target)
            run("objcopy", *[f"--redefine-sym={s}=fz_{api}__{s}" for s in sorted(names)], target)
            renamed.append(target.name)
        (tmp / "origin.json").write_text(json.dumps({"origin": origin}))
        (tmp / "ready").write_text(json.dumps(renamed))
        if out.exists():
            shutil.rmtree(tmp)
        else:
            os.replace(tmp, out)
    names = json.loads((out / "ready").read_text())
    return [out / n for n in names], [str(s) for s in sources]


def _mk(path):
    path.mkdir(parents=True, exist_ok=True)
    return path


def optimized_glibc(api, archive_symbols):
    """True when the static glibc dispatches this API to non-generic code."""
    return any(
        s.startswith(f"__{api}_") and any(t in s for t in ("sse", "avx", "evex"))
        for s in archive_symbols
    )


def archive_digest(prefix):
    h = hashlib.sha256()
    for path in sorted((prefix / "lib").glob("*.a")) + sorted((prefix / "lib").glob("*.o")):
        h.update(path.name.encode())
        h.update(path.read_bytes())
    return h.hexdigest()


def link(role, library, tree, prefix, apis, cache):
    """Build or reuse one worker. Unavailable adapters are reported, not fatal."""
    cache = _mk(Path(cache))
    unavailable, objects, sources = {}, {}, {}
    for api in apis:
        try:
            objects[api], sources[api] = group(api, library, tree, cache)
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            unavailable[api] = str(error)
    available = sorted(objects)
    worker_src = TOOLS / "fuzz_worker.c"
    key = digest(
        LAYOUT,
        PROTOCOL,
        worker_src.read_bytes(),
        (TOOLS / "link.sh").read_bytes(),
        toolchain()["gcc"],
        archive_digest(prefix),
        str(prefix),
        {api: [o.read_bytes() for o in objects[api]] for api in available},
    )
    entry = cache / "workers" / key
    if not (entry / "meta.json").exists():
        tmp = Path(tempfile.mkdtemp(dir=_mk(cache / "workers")))
        flags = [f"-DFZ_{api}" for api in available]
        objs = [o for api in available for o in objects[api]]
        try:
            run("bash", TOOLS / "link.sh", worker_src, tmp / "worker", prefix, *flags, *objs, timeout=300)
        except subprocess.CalledProcessError as error:
            shutil.rmtree(tmp)
            raise ValueError(f"{role} worker link failed: {error.stderr[-600:]}") from error
        archive = run("nm", "-g", "--defined-only", prefix / "lib/libc.a")
        symbols = {line.split()[-1] for line in archive.splitlines() if line.strip()}
        native = {
            api: (
                "optimized glibc implementation; feedback from the generic C copy"
                if library == "glibc" and optimized_glibc(api, symbols)
                else "same implementation units as the linked library"
            )
            for api in available
        }
        meta = dict(
            role=role,
            library=library,
            tree=str(tree),
            prefix=str(prefix),
            apis=available,
            sources=sources,
            native=native,
            key=key,
        )
        verify(tmp / "worker", meta, unavailable)
        meta["sha256"] = hashlib.sha256((tmp / "worker").read_bytes()).hexdigest()
        (tmp / "meta.json").write_text(json.dumps(meta, indent=2))
        if entry.exists():
            shutil.rmtree(tmp)
        else:
            os.replace(tmp, entry)
    meta = json.loads((entry / "meta.json").read_text())
    meta["unavailable"] = {**unavailable, **meta.get("unavailable", {})}
    meta["cached"] = True
    return entry / "worker", meta


def frame(inputs):
    return b"".join(len(b).to_bytes(4, "little") + b for b in inputs)


def verify(worker, meta, unavailable):
    """Real instrumentation check on the built-in seeds.

    Every observed PC must map to one of the API's implementation sources (or a
    header they include) inside the expected tree, and the native and observed
    results must agree. Failing adapters are removed from the worker metadata.
    """
    protocol = run(worker, "--protocol").strip()
    if protocol != PROTOCOL:
        raise ValueError(f"worker speaks {protocol!r}")
    listed = run(worker, "--adapters").split()
    root = Path(meta["tree"]) if meta["library"] == "musl" else GLIBC_SRC
    files = {}
    for api in list(meta["apis"]):
        reason = None
        if api not in listed:
            reason = "adapter missing from worker"
        else:
            with tempfile.TemporaryDirectory() as tmp:
                run(CAMPAIGN, "--api", api, "--emit-seeds", tmp)
                seeds = [p.read_bytes() for p in sorted(Path(tmp).glob("*.input"))]
            proc = subprocess.run(
                [worker, api], input=frame(seeds), capture_output=True, timeout=60,
                env={"LC_ALL": "C", "TZ": "UTC"},
            )
            lines = proc.stdout.decode("utf-8", "replace").splitlines()
            pcs = set()
            if proc.returncode or len(lines) != len(seeds):
                reason = f"seed run failed (status {proc.returncode})"
            for line in lines if not reason else []:
                parts = line.split("\t")
                if parts[0] != "R" or len(parts) != 5:
                    reason = f"seed rejected: {line[:80]}"
                    break
                same = (
                    equivalent(api, parts[1], parts[2])
                    if "optimized" in meta["native"][api]
                    else parts[1] == parts[2]
                )
                if not same:
                    reason = f"native {parts[1]} differs from observed {parts[2]}"
                    break
                if int(parts[3]) == 0:
                    reason = "missing instrumentation: no transitions"
                    break
                for edge in parts[4].split():
                    pcs.update(int(x, 16) for x in edge.split(":") if int(x, 16))
            if not reason:
                located = run(
                    "addr2line", "-e", worker, *[hex(pc - 1) for pc in sorted(pcs)], timeout=120
                ).splitlines()
                names = {Path(s).name for s in meta["sources"][api]}
                seen = set()
                for where in located:
                    path = Path(where.split(":")[0])
                    if not path.is_absolute():
                        reason = f"unresolved PC {where}"
                        break
                    inside = path.resolve().is_relative_to(root.resolve())
                    if not inside or (path.name not in names and path.suffix != ".h"):
                        reason = f"PC outside the intended units: {where}"
                        break
                    seen.add(path.name)
                if not reason and not names & seen:
                    reason = "no PC in the intended implementation units"
                files[api] = sorted(seen)
        if reason:
            unavailable[api] = "instrumentation check failed: " + reason
            meta["apis"].remove(api)
    meta["instrumented_files"] = files
    meta["unavailable"] = dict(unavailable)


def prepare(roots, apis, cache=CACHE):
    """Workers for musl before, musl after and the pinned glibc."""
    campaign_binary()
    specs = {
        "before": ("musl", roots[0], roots[0] / "install"),
        "after": ("musl", roots[1], roots[1] / "install"),
        "glibc": ("glibc", GLIBC_SRC, GLIBC_PREFIX),
    }
    workers, metas = {}, {}
    hits = {}
    for role, (library, tree, prefix) in specs.items():
        existed = _existing(cache)
        workers[role], metas[role] = link(role, library, tree, prefix, sorted(apis), cache)
        hits[role] = metas[role]["key"] in existed
    available = set.intersection(*(set(m["apis"]) for m in metas.values()))
    unavailable = {}
    for role, meta in metas.items():
        for api, reason in meta["unavailable"].items():
            unavailable.setdefault(api, {})[role] = reason
    return workers, metas, available, unavailable, hits


def _existing(cache):
    path = Path(cache) / "workers"
    return {p.name for p in path.iterdir()} if path.exists() else set()


def schema_of(api):
    return dict(line.split("\t") for line in run(CAMPAIGN, "--list").splitlines())[api]


def campaign(api, workers, out, seed, cases=None, seconds=None, corpus=None, batch=None,
             timeout_ms=5000, max_len=256, replay=(), shrink=0):
    args = [CAMPAIGN, "--api", api, "--output", out, "--seed", str(seed),
            "--timeout-ms", str(timeout_ms), "--max-len", str(max_len)]
    for role in ROLES:
        args += ["--worker", f"{role}={workers[role]}"]
    if seconds is not None:
        args += ["--seconds", str(seconds), "--batch", str(batch or 32)]
    else:
        args += ["--cases", str(cases or 10000), "--batch", str(batch or 256)]
    if corpus:
        args += ["--corpus", corpus]
    for path in replay:
        args += ["--replay", path]
    if shrink:
        args += ["--shrink", str(shrink)]
    proc = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=3600)
    if proc.returncode:
        raise RuntimeError(f"{api}: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def records(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def strtol_view(raw):
    """The fixture and comparator rule: value, bytes consumed and ERANGE.

    errno values other than ERANGE (EINVAL for an empty subject or base 1) are
    optional under POSIX. "unset" means *endptr was not stored; a caller that
    initialized it to the input sees zero consumed bytes.
    """
    value, consumed, errno = raw.split(",")
    return f"value={value} consumed={0 if consumed == 'unset' else consumed} ERANGE={int(errno == 'ERANGE')}"


SEMANTIC_VIEW = {"strtol": strtol_view}


def interpret(api, record, metas):
    """Apply the semantic and exact rules and check the instrumented copy."""
    sides = record["sides"]
    view = SEMANTIC_VIEW.get(api, lambda raw: raw)
    obs = {
        role: {
            "status": 0 if s["status"] == "ok" else s["status"],
            "raw": s["native"],
        }
        for role, s in sides.items()
    }
    failures = sorted(f"{r}:{s['status']}" for r, s in sides.items() if s["status"] != "ok")
    for role, s in sides.items():
        if s["status"] != "ok":
            continue
        optimized = "optimized" in metas[role]["native"].get(api, "")
        same = (
            equivalent(api, s["native"], s["observed"])
            if optimized
            else s["native"] == s["observed"]
        )
        if not same:
            failures.append(f"{role}:instrumentation_mismatch")
    if failures:
        semantic = exact = "execution_error"
    else:
        viewed = {r: dict(o, raw=view(o["raw"])) for r, o in obs.items()}
        semantic = classify(api, viewed)
        exact = classify(api, obs, True)
    before_after = "same"
    if not failures:
        old, new = sides["before"]["native"], sides["after"]["native"]
        if old != new:
            same = equivalent(api, view(old), view(new))
            before_after = "magnitude" if same else "changed"
    return dict(semantic=semantic, exact=exact, before_after=before_after, failures=failures)


def finding_key(api, verdict):
    """A distinct behavioral change: one API with one three-way change class.

    Several triggering inputs usually reproduce the same change. Magnitude-only
    before/after differences are kept apart from ordering or value changes.
    """
    if verdict["failures"]:
        return f"{api}|execution_error|{','.join(sorted(set(f.split(':')[1] for f in verdict['failures'])))}"
    if verdict["semantic"] in CHANGES:
        return f"{api}|{verdict['semantic']}"
    if verdict["exact"] in CHANGES or verdict["before_after"] == "magnitude":
        return f"{api}|magnitude-only"
    return None


def summarize(api, out, summary, metas):
    classes, exact, before_after, findings = Counter(), Counter(), Counter(), {}
    rows = records(out / "records.jsonl")
    for row in rows:
        verdict = interpret(api, row, metas)
        classes[verdict["semantic"]] += 1
        exact[verdict["exact"]] += 1
        before_after[verdict["before_after"]] += 1
        key = finding_key(api, verdict)
        if key:
            entry = findings.setdefault(key, dict(inputs=0, first=None, verdict=verdict))
            entry["inputs"] += 1
            if entry["first"] is None:
                entry["first"] = dict(
                    index=row["index"], sha256=row["sha256"], input=row["input"],
                    render=row["render"],
                    outputs={r: s["native"] for r, s in row["sides"].items()},
                )
    # Inputs without a record matched exactly on every side.
    matched = summary["executed"] - len(rows)
    classes["match"] += matched
    exact["match"] += matched
    return dict(
        summary,
        classification=dict(classes),
        exact=dict(exact),
        before_after=dict(before_after),
        findings=findings,
    )


def run_policy(apis, workers, metas, out, seed, jobs, cases=None, seconds=None,
               corpus=None, batch=None):
    """Run every API campaign of one policy. Returns results and wall time."""
    out.mkdir(parents=True, exist_ok=True)

    def one(api):
        frozen = None
        if corpus:
            frozen = Path(corpus) / api / schema_of(api)
        dest = out / api
        summary = campaign(api, workers, dest, seed, cases, seconds, frozen, batch)
        return api, summarize(api, dest, summary, metas)

    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=max(1, min(jobs, len(apis) or 1))) as pool:
        results = dict(pool.map(one, sorted(apis)))
    return results, time.monotonic() - start


def audit(selected, full, fixed_count=True):
    """Compare a selected policy with the full policy on the same revisions."""
    problems = []
    for api, result in full.items():
        mine = selected.get(api)
        if mine is None:
            changes = [k for k in result["findings"] if not k.endswith("|magnitude-only")]
            if changes:
                problems.append([api, "omitted change", changes])
            continue
        if fixed_count and (
            mine["input_chain"] != result["input_chain"]
            or mine["outcome_chain"] != result["outcome_chain"]
        ):
            problems.append([api, "stream or outcome disagreement", None])
        elif sorted(mine["findings"]) != sorted(result["findings"]):
            problems.append([api, "finding disagreement", None])
    return problems


def freeze(store, apis, dest):
    """Copy the persistent corpus for these APIs into a read-only snapshot."""
    store = Path(store)
    dest.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    count = 0
    for api in sorted(apis):
        src = store / api / schema_of(api)
        target = dest / api / schema_of(api)
        target.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            for path in sorted(src.glob("*.input")):
                shutil.copy(path, target / path.name)
                h.update(path.name.encode())
                count += 1
    for path in dest.rglob("*"):
        if path.is_file():
            path.chmod(0o444)
    return dict(files=count, digest=h.hexdigest())


def merge(store, policy_dirs):
    """After both policies finish, add retained and failing inputs to the store."""
    store = Path(store)
    added = 0
    for directory in policy_dirs:
        for corpus in sorted(Path(directory).glob("*/corpus")):
            api = corpus.parent.name
            target = store / api / schema_of(api)
            target.mkdir(parents=True, exist_ok=True)
            for path in corpus.glob("*.input"):
                if not (target / path.name).exists():
                    shutil.copy(path, target / path.name)
                    added += 1
        for rec in sorted(Path(directory).glob("*/records.jsonl")):
            api = rec.parent.name
            target = store / api / schema_of(api)
            target.mkdir(parents=True, exist_ok=True)
            for row in records(rec):
                name = row["sha256"] + ".input"
                if not (target / name).exists():
                    (target / name).write_bytes(bytes.fromhex(row["input"]))
                    added += 1
    return added


def replay(api, workers, metas, inputs, out):
    """Replay raw inputs on all three workers and classify each again."""
    out.mkdir(parents=True, exist_ok=True)
    paths = []
    for data in inputs:
        path = out / (hashlib.sha256(data).hexdigest() + ".input")
        path.write_bytes(data)
        paths.append(path)
    campaign(api, workers, out / "replay", 0, replay=paths)
    rows = records(out / "replay/records.jsonl")
    return {row["sha256"]: interpret(api, row, metas) for row in rows}


def minimize(api, workers, metas, data, out, attempts=200):
    """Shrink one failure, then replay the result to confirm its classification."""
    out.mkdir(parents=True, exist_ok=True)
    original = out / "original.input"
    original.write_bytes(data)
    info = campaign(api, workers, out / "shrink", 0, replay=[original], shrink=attempts)
    small = (out / "shrink/minimized.input").read_bytes()
    before = replay(api, workers, metas, [data], out / "check-original")
    after = replay(api, workers, metas, [small], out / "check-minimized")
    a = before[hashlib.sha256(data).hexdigest()]
    b = after[hashlib.sha256(small).hexdigest()]
    return dict(
        info,
        original=data.hex(),
        minimized=small.hex(),
        original_verdict=a,
        minimized_verdict=b,
        preserved=finding_key(api, a) == finding_key(api, b),
    )


def origin_of(path):
    """The source tree that produced a cache entry ("glibc" for the reference)."""
    for meta in (path.with_suffix(".json"), path / "origin.json", path / "meta.json"):
        if meta.is_file():
            data = json.loads(meta.read_text())
            return data.get("origin") or (
                "glibc" if data.get("library") == "glibc" else data.get("tree")
            )
    return None


def snapshot(cache, dest, exclude=()):
    """Copy a cache for one measured run, dropping entries built from `exclude`.

    Each run gets its own copy so one policy cannot warm the cache of the other.
    """
    cache, dest = Path(cache), Path(dest)
    dest.mkdir(parents=True)
    excluded = {str(e) for e in exclude}
    copied = Counter()
    commands = cache / "commands"
    if commands.is_dir():
        (dest / "commands").mkdir()
        for entry in sorted(commands.glob("*.json")):
            origin = entry.with_suffix(".origin")
            if origin.exists() and origin.read_text() in excluded:
                continue
            shutil.copy(entry, dest / "commands" / entry.name)
            if origin.exists():
                shutil.copy(origin, dest / "commands" / origin.name)
            copied["commands"] += 1
    for kind in ("objects", "groups", "workers"):
        src = cache / kind
        if not src.is_dir():
            continue
        (dest / kind).mkdir()
        for entry in sorted(src.iterdir()):
            if entry.suffix in (".json", ".tmp") or entry.name.startswith("tmp"):
                continue
            if origin_of(entry) in excluded:
                continue
            if entry.is_dir():
                shutil.copytree(entry, dest / kind / entry.name)
            else:
                shutil.copy(entry, dest / kind / entry.name)
                sidecar = entry.with_suffix(".json")
                if sidecar.exists():
                    shutil.copy(sidecar, dest / kind / sidecar.name)
            copied[kind] += 1
    return dict(copied)


def prepare_roots(pair, jobs):
    """Built musl trees for a {"before", "after"} revision pair."""
    return [
        Path(run("bash", TOOLS / "history.sh", pair[k], str(jobs), timeout=1800).strip())
        for k in ("before", "after")
    ]
