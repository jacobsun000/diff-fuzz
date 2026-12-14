"""Compile and observe only the bundled string conformance tables."""

import gzip
import json
import shlex
import subprocess
from pathlib import Path

from .string_cases import CALLS

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parents[1]


def output(*args, cwd=None, timeout=60):
    return subprocess.check_output(args, cwd=cwd, text=True, timeout=timeout)


def glibc_flags():
    plan = output(
        "make",
        "-C",
        ROOT / "build/glibc",
        "-n",
        "-W",
        ROOT / "references/glibc/string/strpbrk.c",
        "string/subdir_lib",
    )
    for line in plan.splitlines():
        if line.startswith("gcc ") and " -o " in line:
            args = shlex.split(line)
            if args[args.index("-o") + 1].endswith(".o"):
                return args[2 : args.index("-o")]
    raise ValueError("Missing static glibc string compilation flags")


def instrument(work, root, api, flags):
    glibc = root == ROOT / "references/glibc"
    cwd = root / ("wcsmbs" if api == "wmemcmp" else "string") if glibc else root
    objects = []
    for unit in [api, "memrchr"] if api == "strrchr" else [api]:
        src = (cwd if glibc else root / "src/string") / (unit + ".c")
        obj = work / (unit + ".o")
        args = (
            flags
            if glibc
            else [
                "-c",
                "-std=c99",
                "-Os",
                "-nostdinc",
                "-ffreestanding",
                "-D_XOPEN_SOURCE=700",
                *[
                    "-I" + d
                    for d in (
                        "arch/x86_64",
                        "arch/generic",
                        "obj/src/internal",
                        "src/include",
                        "src/internal",
                        "obj/include",
                        "include",
                    )
                ],
            ]
        )
        output(
            "gcc",
            src,
            *args,
            "-fno-builtin",
            "-fno-if-conversion",
            "-fno-if-conversion2",
            "--coverage",
            "-fprofile-info-section=gcov_info",
            "-o",
            obj,
            cwd=cwd,
        )
        objects.append(obj)
    # Private names keep libc startup and profile serialization out of the counts.
    names = {
        line.split()[-1]
        for obj in objects
        for line in output("nm", "-g", "--defined-only", obj).splitlines()
        if line.strip()
    }
    if api not in names:
        raise ValueError(f"Missing {api} definition in {work}")
    for obj in objects:
        output(
            "objcopy",
            *["--redefine-sym=" + s + "=observed_" + s for s in sorted(names)],
            obj,
        )
    return objects


def source(api, table):
    expr = "CALL(" + CALLS[api] + ")"
    if api in ("strcmp", "strncmp", "memcmp"):
        result = f'int v={expr}; printf("%d\\n", (v>0)-(v<0));'
    elif api in ("strchr", "strrchr", "memchr", "strstr", "strpbrk"):
        result = f'const char *v={expr}; printf("%td\\n", v ? v-a : (ptrdiff_t)-1);'
    else:
        result = f'printf("%zu\\n", {expr});'
    rows = [
        f"{{{i},{json.dumps(x['a'])},{json.dumps(x['b'])},{x['n']},{x['c']}}}"
        for i, group in enumerate(table.values())
        for x in group
    ]
    entries = ",\n".join(rows)
    return f'''#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef PROFILE
#include "{TOOLS / "profile.c"}"
extern __typeof__({api}) observed_{api};
#define CALL observed_{api}
#else
#define CALL {api}
#endif
static const struct example {{int batch; char a[96], b[96]; size_t n; int c;}} cases[] = {{
{entries}
}};
int main(int argc, char **argv) {{
    if (argc != 2) return 2;
    int batch = atoi(argv[1]);
    for (size_t i=0; i<sizeof cases/sizeof *cases; i++) {{
        if (cases[i].batch != batch) continue;
        const char *a=cases[i].a, *b=cases[i].b;
        size_t n=cases[i].n;
        int c=cases[i].c;
        {result}
    }}
#ifdef PROFILE
    save_profile();
#endif
    return 0;
}}
'''


def build(work, root, api, flags, table):
    work.mkdir(parents=True)
    prefix = (
        ROOT / "build/install/glibc"
        if root == ROOT / "references/glibc"
        else root / "install"
    )
    src = work / "cases.c"
    src.write_text(source(api, table))
    objects = instrument(work, root, api, flags)
    output(
        "bash",
        TOOLS / "link.sh",
        src,
        work / "profile",
        prefix,
        "-DPROFILE",
        *objects,
        "-lgcov",
    )
    output("bash", TOOLS / "link.sh", src, work / "native", prefix)
    return objects


def observe(work, objects, index, count):
    raw = output(work / "native", str(index), cwd=work)
    measured = output(work / "profile", str(index), cwd=work)
    if raw != measured or len(raw.splitlines()) != count:
        raise ValueError(f"Native/profile disagreement in {work} batch {index}")
    taken, total = branch_counts(work, objects)
    return list(map(int, raw.splitlines())), taken, total


def branch_counts(work, objects):
    taken, total = set(), 0
    for obj in objects:
        output("gcov", "-b", "-c", "-j", obj, cwd=work)
        with gzip.open(work / (obj.stem + ".gcov.json.gz")) as stream:
            data = json.load(stream)
        for file in data["files"]:
            for line in file["lines"]:
                for branch in line["branches"]:
                    if branch["count"] > 0:
                        taken.add(total)
                    total += 1
    return taken, total
