"""A closed set of ordinary, valid string examples. No runtime input synthesis."""

CALLS = {
    "strlen": "a",
    "strnlen": "a,n",
    "strcmp": "a,b",
    "strncmp": "a,b,n",
    "memcmp": "a,b,n",
    "strchr": "a,c",
    "strrchr": "a,c",
    "memchr": "a,c,n",
    "strstr": "a,b",
    "strspn": "a,b",
    "strcspn": "a,b",
    "strpbrk": "a,b",
}
# Each family has three batches of four named-by-index examples. All strings
# are padded with zeros to the same buffer size, including for memory calls.
FAMILIES = {
    "short": [
        ("", ""),
        ("a", "a"),
        ("ab", "b"),
        ("abc", ""),
        ("b", ""),
        ("aa", "a"),
        ("cab", "ab"),
        ("abc", "abc"),
        ("ba", "ab"),
        ("bbb", "b"),
        ("ac", "c"),
        ("baab", "aa"),
    ],
    "words": [
        ("apple", "app"),
        ("banana", "ana"),
        ("carrot", "rot"),
        ("lemon", "lime"),
        ("blueberry", "berry"),
        ("apricot", "pear"),
        ("tomato", "to"),
        ("coffee", "ee"),
        ("grapefruit", "fruit"),
        ("watermelon", "melon"),
        ("plum", "plum"),
        ("orange", "range"),
    ],
    "repeated": [
        ("a" * 8, "a" * 8),
        ("ab" * 8, "ab" * 3),
        ("c" * 17, "b"),
        ("abc" * 7, "cab"),
        ("ab" * 12 + "c", "ab" * 4 + "c"),
        ("a" * 31, "a" * 32),
        ("a" * 32, "a" * 31),
        ("ab" * 16, "ba" * 4),
        ("abc" * 16, "abc" * 16),
        ("a" * 63 + "b", "a" * 63 + "c"),
        ("ab" * 32, "ba" * 32),
        ("b" * 65, "b" * 8),
    ],
    "phrases": [
        ("a quick brown fox", "quick"),
        ("two words", " "),
        ("one more line", "line"),
        ("hello world", "xyz"),
        ("a sentence with spaces", "with spaces"),
        ("notebook", "note"),
        ("longer text here", "longer text here"),
        ("three red roses", "red"),
        ("the same prefix one", "the same prefix two"),
        ("the last word", "word"),
        ("left and right", "and"),
        ("upper CASE", "case"),
    ],
}


def batches(api):
    # Project away unused parameters and avoid double-counting duplicate calls.
    seen = set()
    result = {}
    for name, pairs in FAMILIES.items():
        for i, (a, b) in enumerate(pairs):
            c = (0, ord("a"), ord("b"), ord("z"))[i % 4]
            n = (0, len(a), len(a) + 1, max(0, len(a) - 1))[i % 4]
            if api == "memcmp":
                n = max(len(a), len(b)) if i % 4 else min(len(a), len(b))
            assert max(len(a), len(b), n) < 96
            values = dict(a=a, b=b, n=n, c=c)
            key = tuple(values[k] for k in CALLS[api].split(","))
            if key not in seen:
                result.setdefault((name, i // 4), []).append(values)
                seen.add(key)
    return result


def choose(remaining, gains):
    # Sample each family once, then prefer the most recent new branch count.
    # Stable ties favor less sampled families and finally declaration order.
    def priority(key):
        history = gains[key[0]]
        return (not history, sum(history[-1]) if history else 0, -len(history))

    return max(remaining, key=priority)
