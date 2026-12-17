"""Run a paired or three-way comparison as a single scheduling unit."""

import subprocess
import tempfile
import time
from decimal import Decimal, InvalidOperation

from .catalog import CASES


SIGN = {
    "strcmp",
    "strncmp",
    "strcasecmp",
    "strncasecmp",
    "strcoll",
    "wcscmp",
    "wcsncmp",
    "wcscasecmp",
    "wcsncasecmp",
    "wcscoll",
    "memcmp",
    "wmemcmp",
    "strverscmp",
    "strcoll_l",
    "wcscoll_l",
    "strcasecmp_l",
    "strncasecmp_l",
    "wcscasecmp_l",
    "wcsncasecmp_l",
}


def tolerance(name):
    return (
        "2e-6"
        if (name.endswith("f") and name != "erf" and name != "modf")
        or name == "lgammaf_r"
        else "2e-13"
    )


def rule(name):
    """The (compare, expected) pair that equivalent() applies to a function.

    rules/libc.json records the same pairs; suite.rules checks them against
    this function so the catalog cannot drift from the comparator.
    """
    if name in SIGN:
        return "sign", "signed_integer_order"
    if (CASES[name][0] == "ctype" and name.startswith("is")) or name == "mbsinit":
        return "boolean", "zero_or_nonzero"
    if name == "bcmp":
        return "zero_nonzero", "equal_or_different"
    if name in ("fputs", "fputs_unlocked"):
        return "status_and_output", "same_success_and_exact_output"
    if CASES[name][0] in ("math", "complex"):
        return "tolerance", "componentwise_abs_rel_" + tolerance(name)
    return "full", "exact"


def equivalent(name, left, right):
    if left == right:
        return True
    compare, _ = rule(name)
    if compare == "sign":

        def sign(value):
            x = int(value)
            return (x > 0) - (x < 0)

        return sign(left) == sign(right)
    if compare == "boolean":
        return bool(int(left)) == bool(int(right))
    if compare == "zero_nonzero":
        return (left == "different=0") == (right == "different=0")
    if compare == "status_and_output":
        a, text = left.split(",", 1)
        b, other = right.split(",", 1)
        return (int(a) < 0) == (int(b) < 0) and text == other
    if compare != "tolerance":
        return False
    # Preserve the long-double values in the evidence. Only numeric components
    # of a floating-point result get an absolute/relative allowance.
    tol = Decimal(tolerance(name))
    try:
        pairs = zip(left.split(","), right.split(","), strict=True)
        for a, b in pairs:
            if a == b:
                continue
            x, y = Decimal(a), Decimal(b)
            if not x.is_finite() or not y.is_finite():
                return False
            if x == y == 0 and x.is_signed() != y.is_signed():
                return False
            if abs(x - y) > tol * max(1, abs(x), abs(y)):
                return False
    except (ValueError, InvalidOperation):
        return False
    return True


def classify(name, observations, exact=False):
    if any(
        record["status"] != 0 or not record["raw"] for record in observations.values()
    ):
        return "execution_error"
    values = {side: record["raw"] for side, record in observations.items()}
    new = values["after"]
    ref = values["glibc"]
    compare = (lambda _, a, b: a == b) if exact else equivalent
    match = compare(name, new, ref)
    if "before" not in values:
        return "match" if match else "difference"
    old = values["before"]
    prior = compare(name, old, ref)
    if match and prior:
        return "match" if compare(name, old, new) else "within_tolerance"
    if match:
        return "resolved"
    if prior:
        return "introduced"
    return "existing" if compare(name, old, new) else "diverged"


def observe(binary, name, index):
    # Each version starts with a clean directory and identical process settings.
    with tempfile.TemporaryDirectory(dir=binary.parent) as cwd:
        try:
            proc = subprocess.run(
                [binary, name, str(index)],
                env={"LC_ALL": "C", "TZ": "UTC", "TMPDIR": "."},
                cwd=cwd,
                capture_output=True,
                check=False,
                timeout=10,
            )
        except subprocess.TimeoutExpired:
            return {"status": "timeout", "raw": "", "error": "worker timed out"}
        except OSError as error:
            return {"status": "spawn", "raw": "", "error": str(error)}
    return {
        "status": proc.returncode,
        "raw": proc.stdout.decode("utf-8", "surrogateescape"),
        "error": proc.stderr.decode("utf-8", "surrogateescape"),
    }


def run_function(job):
    name, binaries, indices, seconds, baseline = job
    start = time.monotonic()
    rows = []
    for index in indices:
        if seconds is not None and rows and time.monotonic() - start >= seconds:
            break
        outputs = {} if baseline is None else dict(baseline[index])
        for side, binary in binaries.items():
            outputs[side] = observe(binary, name, index)
        rows.append(
            {
                "index": index,
                "input": CASES[name][1][index][0],
                "outputs": outputs,
                "classification": classify(name, outputs),
                "exact": classify(name, outputs, True),
            }
        )
    return name, {"seconds": time.monotonic() - start, "rows": rows}


def run_phase(pool, binaries, plan, seconds=None, baseline=None):
    start = time.monotonic()
    tasks = [
        (name, binaries, plan[name], seconds, baseline[name] if baseline else None)
        for name in sorted(plan)
    ]
    records = dict(pool.map(run_function, tasks))
    elapsed = time.monotonic() - start
    return records, elapsed


def same_failure(row):
    """Both musl revisions failed identically: not a change, but unresolved."""
    outputs = row.get("outputs", {})
    old, new = outputs.get("before"), outputs.get("after")
    return (
        row["classification"] == "execution_error"
        and old is not None
        and new is not None
        and (old["status"], old["raw"]) == (new["status"], new["raw"])
    )


def audit(selected, full, errors=None):
    # Compare individual inputs. A second change in an already selected function
    # must not mask an omitted result or a different output on the same input.
    # Identical execution errors in both revisions of a skipped function are
    # collected in `errors` when given, and otherwise reported as omissions.
    problems = []
    for name, result in full.items():
        actual = {r["index"]: r for r in selected.get(name, {}).get("rows", [])}
        for expected in result["rows"]:
            idx = expected["index"]
            if name not in selected:
                if errors is not None and same_failure(expected):
                    errors.append([name, idx, "identical execution error in both revisions"])
                elif expected["exact"] not in ("match", "existing") or expected[
                    "classification"
                ] not in ("match", "existing", "within_tolerance"):
                    problems.append([name, idx, "omitted change"])
            elif actual.get(idx) != expected:
                problems.append([name, idx, "replay disagreement"])
    return problems
