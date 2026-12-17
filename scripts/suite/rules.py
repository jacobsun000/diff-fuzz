"""Comparison rule files.

rules/libc.json is the catalog: one entry per registered function, including
callers such as wcsstr and wcswcs, with the rule that engine.equivalent
applies. rules/wmemcmp-rules.json is the single-object configuration for the
recorded wmemcmp replay in ordering.py. Both are validated before use.
"""

import json
from pathlib import Path

from .catalog import CASES
from .engine import rule

ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / "rules/libc.json"
REPLAY = ROOT / "rules/wmemcmp-rules.json"
KEYS = {"function", "reference", "compare", "expected"}
REPLAY_FIXED = dict(function="wmemcmp", reference="glibc", expected="signed_integer_order")


class RuleError(ValueError):
    """An invalid rule file. The message says how to fix it."""


def _read(path):
    try:
        return json.loads(Path(path).read_text())
    except FileNotFoundError as error:
        raise RuleError(f"{path}: file not found. Restore it from Git.") from error
    except json.JSONDecodeError as error:
        raise RuleError(f"{path}: invalid JSON at line {error.lineno}: {error.msg}") from error


def load_catalog(path=CATALOG, functions=None):
    """Validate the catalog against the registered cases and the comparator."""
    data = _read(path)
    if not isinstance(data, list):
        hint = " It looks like a single replay rule; use rules/wmemcmp-rules.json for that." if isinstance(data, dict) else ""
        raise RuleError(f"{path}: expected a JSON array of rule objects.{hint}")
    functions = set(CASES if functions is None else functions)
    rules = {}
    for i, entry in enumerate(data):
        where = f"{path}: entry {i}"
        if not isinstance(entry, dict) or set(entry) != KEYS:
            raise RuleError(f"{where}: use exactly the keys {sorted(KEYS)}")
        name = entry["function"]
        if name in rules:
            raise RuleError(f"{where}: duplicate rule for {name}")
        if name not in CASES:
            raise RuleError(f"{where}: {name} has no registered input table; remove the rule or add vectors")
        if entry["reference"] != "glibc":
            raise RuleError(f"{where}: reference must be \"glibc\", got {entry['reference']!r}")
        expected = rule(name)
        if (entry["compare"], entry["expected"]) != expected:
            raise RuleError(
                f"{where}: {name} uses compare={entry['compare']!r} expected={entry['expected']!r}, "
                f"but the comparator applies compare={expected[0]!r} expected={expected[1]!r}. "
                "Update the rule or engine.rule together."
            )
        rules[name] = entry
    missing = sorted(functions - rules.keys())
    if missing:
        raise RuleError(f"{path}: no rule for {len(missing)} registered functions, e.g. {missing[:5]}. Add one entry per function.")
    return rules


def load_replay(path=REPLAY, catalog=None):
    """Validate the single-object wmemcmp replay rule.

    compare may be "sign" (the catalog rule) or "exact" (raw values, which
    also reports magnitude-only differences as changes).
    """
    data = _read(path)
    if isinstance(data, list):
        raise RuleError(
            f"{path}: expected one rule object, found an array. The catalog belongs in rules/libc.json; "
            "this file holds only the wmemcmp replay rule."
        )
    if not isinstance(data, dict) or set(data) != KEYS:
        raise RuleError(f"{path}: use exactly the keys {sorted(KEYS)}")
    fixed = {k: v for k, v in data.items() if k != "compare"}
    if fixed != REPLAY_FIXED:
        raise RuleError(f"{path}: the recorded replay supports only {REPLAY_FIXED}; got {fixed}")
    if data["compare"] not in ("sign", "exact"):
        raise RuleError(f"{path}: compare must be \"sign\" or \"exact\", got {data['compare']!r}")
    catalog = load_catalog() if catalog is None else catalog
    if catalog["wmemcmp"]["compare"] != "sign":
        raise RuleError("rules/libc.json: wmemcmp must use the sign rule for the replay")
    return data
