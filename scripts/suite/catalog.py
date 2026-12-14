"""Compile identical finite conformance vectors into each library worker."""

import re
from pathlib import Path

from .math_vectors import VECTORS as MATH
from .system_vectors import VECTORS as SYSTEM
from .text_vectors import VECTORS as TEXT
from .thread_vectors import VECTORS as THREAD


def catalog(*tables):
    cases = {}
    for table in tables:
        for name, (module, vectors) in table.items():
            if name in cases or not re.fullmatch("[a-z][a-z0-9_]*", name):
                raise ValueError(f"Invalid or duplicate target {name}")
            labels = [label for label, _ in vectors]
            if not labels or len(set(labels)) != len(labels):
                raise ValueError(f"Missing or repeated input label for {name}")
            cases[name] = module, vectors
    return cases


CASES = catalog(MATH, SYSTEM, TEXT, THREAD)


def generate(names, path):
    parts = [Path(__file__).with_name("headers.h").read_text()]
    dispatch = []
    for name in sorted(names):
        parts.append(f"static int check_{name}(long input) {{\n    switch (input) {{")
        for i, (_, body) in enumerate(CASES[name][1]):
            parts.append(f"    case {i}: {{\n{body}\n        return 0;\n    }}")
        parts.append("    default: return 2;\n    }\n}")
        dispatch.append(
            f'    if (!strcmp(argv[1], "{name}")) return check_{name}(input);'
        )
    parts.append("""
int main(int argc, char **argv) {
    if (argc != 3 || !*argv[2]) return 2;
    char *end;
    long input = strtol(argv[2], &end, 10);
    if (*end) return 2;
    loc = newlocale(LC_ALL_MASK, "C", 0);
    if (!loc) return 3;
    errno = 0;
""")
    path.write_text("\n".join(parts + dispatch + ["    return 2;", "}", ""]))
