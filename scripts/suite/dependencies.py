"""Conservative musl selection using clangd definitions and object references."""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def definitions(root, files):
    """Query the LSP document symbol tree in an isolated clangd process."""
    flags = ["-std=gnu11", "-nostdinc", "-ffreestanding", "-D_XOPEN_SOURCE=700"]
    flags += [
        "-I" + str(root / d)
        for d in (
            "arch/x86_64",
            "arch/generic",
            "obj/src/internal",
            "src/include",
            "src/internal",
            "obj/include",
            "include",
        )
    ]
    with tempfile.TemporaryDirectory() as work:
        database = [
            {
                "directory": str(root),
                "file": str(root / f),
                "arguments": ["clang", *flags, "-c", str(root / f)],
            }
            for f in files
        ]
        Path(work, "compile_commands.json").write_text(json.dumps(database))
        with subprocess.Popen(
            [
                "clangd",
                "--log=error",
                "--background-index=false",
                "--clang-tidy=false",
                "--enable-config=false",
                "--compile-commands-dir=" + work,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as proc:

            def send(method, params, request=None):
                msg = {"jsonrpc": "2.0", "method": method, "params": params}
                if request is not None:
                    msg["id"] = request
                data = json.dumps(msg).encode()
                proc.stdin.write(f"Content-Length: {len(data)}\r\n\r\n".encode() + data)
                proc.stdin.flush()
                if request is None:
                    return
                while True:
                    headers = {}
                    while line := proc.stdout.readline().strip():
                        key, val = line.split(b":", 1)
                        headers[key.lower()] = (
                            int(val) if key.lower() == b"content-length" else val
                        )
                    response = json.loads(proc.stdout.read(headers[b"content-length"]))
                    if response.get("id") == request:
                        return response["result"]

            try:
                send(
                    "initialize",
                    {
                        "processId": None,
                        "rootUri": root.as_uri(),
                        "capabilities": {
                            "textDocument": {
                                "documentSymbol": {
                                    "hierarchicalDocumentSymbolSupport": True
                                }
                            }
                        },
                    },
                    1,
                )
                send("initialized", {})
                result = {}
                for number, f in enumerate(files, 2):
                    path = root / f
                    doc = {"uri": path.as_uri()}
                    send(
                        "textDocument/didOpen",
                        {
                            "textDocument": dict(
                                **doc, languageId="c", version=1, text=path.read_text()
                            )
                        },
                    )
                    items = send(
                        "textDocument/documentSymbol", {"textDocument": doc}, number
                    )
                    result[f] = [item["name"] for item in items if item["kind"] == 12]
                send("shutdown", None, len(files) + 2)
                send("exit", None)
                return result
            finally:
                proc.stdin.close()


def closure(defined, references, changed):
    affected = set().union(*(defined[obj] for obj in changed))
    while True:
        callers = set().union(
            *(
                defined.get(obj, set())
                for obj, uses in references.items()
                if affected & uses
            )
        )
        if callers <= affected:
            return affected
        affected.update(callers)


def explain(defined, references, changed):
    """Caller paths for every affected symbol, as a breadth-first witness.

    An object is reached when it references a name defined by a reached
    object, which yields the same set as closure(). Each path lists symbols
    from the affected symbol down to a definition in a changed object.
    """
    users = {}
    for obj, uses in references.items():
        for name in uses:
            users.setdefault(name, []).append(obj)
    origin = {obj: None for obj in changed if obj in defined}
    queue = sorted(origin)
    while queue:
        obj = queue.pop(0)
        for name in sorted(defined.get(obj, ())):
            for user in sorted(users.get(name, ())):
                if user not in origin:
                    origin[user] = (obj, name)
                    queue.append(user)
    paths = {}
    for obj in origin:
        chain, cursor = [], obj
        while origin[cursor] is not None:
            cursor, name = origin[cursor]
            chain.append(name)
        for name in defined.get(obj, ()):
            paths[name] = [name, *chain, "changed:" + cursor]
    return paths


def analyze(root, files, refresh):
    changed = {str(Path("obj", f).with_suffix(".lo")) for f in files}
    # Historical trees are immutable. The installed archive fingerprints
    # the actual linked object set without opening thousands of files per run.
    key = hashlib.sha256(Path(__file__).read_bytes())
    key.update(json.dumps(files).encode())
    for tool in ("nm", "clangd"):
        executable = shutil.which(tool)
        if not executable:
            raise FileNotFoundError(tool)
        stat = Path(executable).stat()
        key.update(str((executable, stat.st_size, stat.st_mtime_ns)).encode())
    for f in ["config.mak", "install/lib/libc.a", *files]:
        key.update((root / f).read_bytes())
    cache = root / ("selection-" + key.hexdigest() + ".json")
    if not refresh and cache.exists():
        return dict(json.loads(cache.read_text()), cached=True)
    objects = sorted(str(o.relative_to(root)) for o in (root / "obj/src").rglob("*.lo"))
    if not changed <= set(objects):
        raise ValueError("Missing compiled translation unit")
    symbols = json.loads(
        subprocess.check_output(
            [sys.executable, "-B", __file__, root, *files], timeout=20
        )
    )
    defined, refs = {}, {}
    lines = subprocess.check_output(
        ["nm", "-A", "-g", *objects],
        cwd=root,
        text=True,
        timeout=30,
        stderr=subprocess.DEVNULL,
    )
    for line in lines.splitlines():
        obj, rest = line.split(":", 1)
        kind, name = rest.split()[-2:]
        table = refs if kind in ("U", "w", "v") else defined
        table.setdefault(obj, set()).add(name)
    for f, names in symbols.items():
        obj = str(Path("obj", f).with_suffix(".lo"))
        if not defined.get(obj, set()).intersection(names):
            raise ValueError("No confirmed clangd definition for " + f)
    affected = closure(defined, refs, changed)
    paths = explain(defined, refs, changed)
    if set(paths) != affected:
        raise ValueError("Inconsistent caller paths")
    result = {"symbols": symbols, "affected": sorted(affected), "paths": paths}
    with tempfile.NamedTemporaryFile(dir=root, delete=False, mode="w") as tmp:
        json.dump(result, tmp)
    Path(tmp.name).replace(cache)
    return dict(result, cached=False)


def select(roots, revisions, names, refresh=False):
    """Selected API names and an analysis record.

    The record lists changed files, clangd symbols per side and, for each
    selected API, the side and caller path that selected it. Unsupported
    changes, failed analysis and empty selections fall back to every name
    with a "fallback" reason.
    """
    files = subprocess.check_output(
        [
            "git",
            "-C",
            "references/musl",
            "diff",
            "--no-renames",
            "--name-only",
            *revisions,
        ],
        text=True,
    ).splitlines()
    if not files or any(not (f.startswith("src/") and f.endswith(".c")) for f in files):
        return names, {"fallback": "Unclassified changes", "files": files}
    try:
        sides = [analyze(root, files, refresh) for root in roots]
        affected = set().union(*(side["affected"] for side in sides))
        selected = names & affected
        if not selected:
            raise ValueError("No registered API in closure")
        reasons = {
            name: [
                {"side": i, "path": side.get("paths", {}).get(name)}
                for i, side in enumerate(sides)
                if name in side["affected"]
            ]
            for name in sorted(selected)
        }
        return selected, {"files": files, "sides": sides, "reasons": reasons}
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        return names, {"fallback": str(error), "files": files}


if __name__ == "__main__":
    print(json.dumps(definitions(Path(sys.argv[1]).resolve(), sys.argv[2:])))
