"""Fixed C-locale examples for text, memory, and numeric APIs."""

VECTORS = {}


def add(module, name, label, body):
    VECTORS.setdefault(name, (module, []))[1].append((label, body))


def conversion(name, label, body):
    add("conversion", name, label, body)


def string(name, label, body):
    add("string", name, label, body)


def character(name, label, expression):
    # Parenthesized function names bypass function-like ctype macros.
    add("ctype", name, label, f'printf("%d", (int)({expression}));')


for suffix, locale in [("", ""), ("_l", ", loc")]:
    for wide in ["", "w"]:
        for kind in [
            "alnum",
            "alpha",
            "blank",
            "cntrl",
            "digit",
            "graph",
            "lower",
            "print",
            "punct",
            "space",
            "upper",
            "xdigit",
        ]:
            name = f"is{wide}{kind}{suffix}"
            for char in ["A", "g", "3", "!", " ", r"\n"]:
                character(name, f"'{char}'", f"({name})('{char}'{locale})")
        for kind in ["lower", "upper"]:
            name = f"to{wide}{kind}{suffix}"
            for char in ["A", "z", "5"]:
                character(name, char, f"({name})('{char}'{locale})")

    for descriptor, operation, kinds in [
        ("wctype", "iswctype", ["alpha", "digit"]),
        ("wctrans", "towctrans", ["tolower", "toupper"]),
    ]:
        for kind in kinds:
            lookup = f'({descriptor}{suffix})("{kind}"{locale})'
            character(descriptor + suffix, kind, f"{lookup} != 0")
            for char in ["A", "z", "5"]:
                name = operation + suffix
                character(
                    name,
                    f"{kind} {char}",
                    f"({name})('{char}', {lookup}{locale})",
                )

for value in [65, 127, 193]:
    character("isascii", str(value), f"(isascii)({value})")
    character("toascii", str(value), f"(toascii)({value})")


def order(name, args):
    string(name, args, f'int r = ({name})({args}); printf("%d", r);')


# Keep the historical signed-order example first (musl b928c723).
order("wmemcmp", "(wchar_t[]){WCHAR_MIN}, (wchar_t[]){WCHAR_MAX}, 1")


def offsets(name, source, arguments, wide=False):
    unit, prefix = ("wchar_t", "L") if wide else ("char", "")
    for args in arguments:
        string(
            name,
            f'"{source}", {args}',
            f'{unit} s[] = {prefix}"{source}"; {unit} *p = ({name})(s, {args}); '
            'printf("offset=%td", p ? p - s : -1);',
        )


for s, mem, pc, unit, prefix, fmt in [
    ("str", "mem", "stp", "char", "", "%s"),
    ("wcs", "wmem", "wcp", "wchar_t", "L", "%ls"),
]:
    for text, limit in [("", 4), ("abc", 2), ("apple", 8)]:
        src = f'{prefix}"{text}"'
        for op, args in [("len", src), ("nlen", f"{src}, {limit}")]:
            string(s + op, args, f'printf("%zu", ({s}{op})({args}));')
        for op in ["xfrm", "xfrm_l"]:
            extra = ", loc" if op.endswith("_l") else ""
            string(
                s + op,
                src,
                f"{unit} b[32] = {{0}}; size_t n = ({s}{op})(b, {src}, 31{extra}); "
                f'printf("length=%zu key=[{fmt}]", n, b);',
            )
        string(
            s + "dup",
            src,
            f'{unit} *p = ({s}dup)({src}); printf("[{fmt}]", p ? p : {prefix}"NULL"); free(p);',
        )

    for left, right, n in [
        ("abc", "abd", 3),
        ("ABC", "abc", 2),
        ("xyz", "xyz", 3),
        ("cat", "car", 2),
    ]:
        pair = f'{prefix}"{left}", {prefix}"{right}"'
        order(mem + "cmp", f"{pair}, {n}")
        for op in [
            "cmp",
            "coll",
            "casecmp",
            "ncmp",
            "ncasecmp",
            "coll_l",
            "casecmp_l",
            "ncasecmp_l",
        ]:
            count = f", {n}" if op.startswith("n") else ""
            extra = ", loc" if op.endswith("_l") else ""
            order(s + op, pair + count + extra)

    for op in ["chr", "rchr"]:
        offsets(s + op, "banana", ["'a'", "'x'", "0"], bool(prefix))
    offsets(mem + "chr", "banana", ["'a', 6", "'n', 2"], bool(prefix))
    for op in ["str", "pbrk", "spn", "cspn"]:
        args = [f'{prefix}"{needle}"' for needle in ["an", "ba", "xy"]]
        if op in ["str", "pbrk"]:
            offsets(s + op, "banana", args, bool(prefix))
        else:
            for arg in args:
                call = f'({s}{op})({prefix}"banana", {arg})'
                string(s + op, f"banana, {arg}", f'printf("%zu", {call});')

    for n in [2, 5]:
        # The initialized suffix also exposes padding after a short copy.
        for op in [s + "ncpy", pc + "ncpy", s + "ncat"]:
            init = "A" if op.endswith("cat") else "-----"
            string(
                op,
                f'{init}, "abc", {n}',
                f'{unit} b[12] = {prefix}"{init}"; '
                f'{unit} *p = ({op})(b, {prefix}"abc", {n}); '
                'printf("offset=%td units=%d,%d,%d,%d,%d", p-b, b[0], b[1], b[2], b[3], b[4]);',
            )
    for text in ["", "abc"]:
        for op in [s + "cpy", pc + "cpy", s + "cat"]:
            string(
                op,
                f'"A", "{text}"',
                f'{unit} b[12] = {prefix}"A"; {unit} *p = ({op})(b, {prefix}"{text}"); '
                f'printf("offset=%td text=[{fmt}]", p-b, b);',
            )
    for n in [1, 4]:
        for op, args in [
            ("cpy", f'b, {prefix}"abcd", {n}'),
            ("set", f"b, 'x', {n}"),
            ("move", f"b + 1, b, {n}"),
            ("move", f"b, b + 1, {n}"),
        ]:
            string(
                mem + op,
                "12345, " + args,
                f'{unit} b[] = {prefix}"12345"; {unit} *p = ({mem}{op})({args}); '
                f'printf("offset=%td text={fmt}", p-b, b);',
            )

    for kind in ["l", "ll", "ul", "ull", "imax", "umax"]:
        unsigned = kind.startswith("u")
        spec, cast = ("ju", "uintmax_t") if unsigned else ("jd", "intmax_t")
        for text, base in [
            ("  +42!", 10),
            ("0xff", 0),
            ("101", 2),
            ("xyz", 10),
            ("18446744073709551616", 10),
            ("-17", 10),
        ]:
            name = s + "to" + kind
            conversion(
                name,
                f'"{text}", base={base}',
                f'{unit} a[] = {prefix}"{text}", *end; errno = 0; '
                f"{cast} v = ({name})(a, &end, {base}); "
                f'printf("value=%{spec} consumed=%td ERANGE=%d", v, end-a, errno == ERANGE);',
            )

    for kind in ["d", "f", "ld"]:
        for extra in [""] if prefix else ["", "_l"]:
            name = s + "to" + kind + extra
            arg = ", loc" if extra else ""
            for text in [" -2.5!", "0x1.8p2", "1e2", "xyz", "1e5000"]:
                conversion(
                    name,
                    f'"{text}"',
                    f'{unit} a[] = {prefix}"{text}", *end; errno = 0; '
                    f"long double v = ({name})(a, &end{arg}); "
                    'printf("value=%.21Lg consumed=%td ERANGE=%d", v, end-a, errno == ERANGE);',
                )


for name in ["strchrnul", "index", "rindex"]:
    offsets(name, "banana", ["'a'", "'x'"])
offsets("strcasestr", "banana", ['"AN"', '"XY"'])
offsets("wcswcs", "banana", ['L"an"', 'L"xy"'], True)
offsets("memmem", "banana", ['6, "an", 2', '6, "xy", 2'])
offsets("memrchr", "banana", ["'a', 6", "'x', 6"])
for args in ['"a9", "a10"', '"v2", "v1"', '"x", "x"']:
    order("strverscmp", args)

for n in [2, 6]:
    string(
        "strndup",
        f"abc, {n}",
        f'char *p = (strndup)("abc", {n}); printf("[%s]", p ? p : "NULL"); free(p);',
    )
    for name in ["strlcpy", "strlcat"]:
        string(
            name,
            f"A, abc, {n}",
            f'char b[8] = "A"; size_t n = ({name})(b, "abc", {n}); '
            'printf("length=%zu text=%s", n, b);',
        )
    string(
        "bcmp",
        f"abcd12, abcd34, {n}",
        f'printf("different=%d", (bcmp)("abcd12", "abcd34", {n}));',
    )
    for name in ["bzero", "explicit_bzero"]:
        string(
            name,
            f"abcdef, {n}",
            f'char b[] = "abcdef"; ({name})(b, {n}); '
            'printf("%d,%d,%d,%d,%d,%d", b[0], b[1], b[2], b[3], b[4], b[5]);',
        )
    for name in ["bcopy", "swab", "mempcpy", "memccpy"]:
        args = f'"abcdef", b, {n}'
        if name == "mempcpy":
            args = f'b, "abcdef", {n}'
        elif name == "memccpy":
            args = f'b, "abcdef", 99, {n}'
        result = "char *p = " if name.startswith("mem") else ""
        output = (
            'printf("offset=%td text=%s", p ? p-b : -1, b);'
            if result
            else 'printf("%s", b);'
        )
        string(name, args, f'char b[] = "------"; {result}({name})({args}); {output}')

for text in ["a,b", ",a,,b", "solo"]:
    for name, setup, args in [
        ("strtok", "", 'b, ","'),
        ("strtok_r", "char *p = NULL;", 'b, ",", &p'),
        ("wcstok", "wchar_t *p = NULL;", 'b, L",", &p'),
        ("strsep", "char *p = b;", '&p, ","'),
    ]:
        unit, pre, fmt = (
            ("wchar_t", "L", "%ls") if name == "wcstok" else ("char", "", "%s")
        )
        string(
            name,
            f'"{text}", ","',
            f'{unit} b[] = {pre}"{text}"; {setup} {unit} *t = ({name})({args}); '
            f'printf("first=[{fmt}]", t ? t : {pre}"NULL");',
        )

# Message wording is implementation-defined.
for name in ["strerror", "strerror_l", "strsignal"]:
    for code in ["SIGINT", "SIGTERM"] if name == "strsignal" else ["EINVAL", "ENOENT"]:
        extra = ", loc" if name.endswith("_l") else ""
        string(
            name,
            code,
            f'char *p = ({name})({code}{extra}); printf("nonempty=%d", p && *p);',
        )

for name in ["abs", "labs", "llabs", "imaxabs", "ffs", "ffsl", "ffsll"]:
    for v in [-7, 0, 12] if name.endswith("abs") else [0, 8, 13]:
        conversion(name, str(v), f'printf("%jd", (intmax_t)({name})({v}));')

for name in ["div", "ldiv", "lldiv", "imaxdiv"]:
    for args in ["7, 3", "-7, 3", "12, -4"]:
        conversion(
            name,
            args,
            f"{name}_t r = ({name})({args}); "
            'printf("quot=%jd rem=%jd", (intmax_t)r.quot, (intmax_t)r.rem);',
        )

for name in ["atoi", "atol", "atoll", "atof"]:
    for text in ["  -17!", "+42", "0"]:
        conversion(
            name, f'"{text}"', f'printf("%.21Lg", (long double)({name})("{text}"));'
        )

for text in ["/", "A", "12"]:
    conversion("a64l", text, f'printf("%ld", (a64l)("{text}"));')
for n in [1, 12, 259]:
    conversion("l64a", str(n), f'printf("[%s]", (l64a)({n}));')
for name in ["htons", "ntohs", "htonl", "ntohl"]:
    for v in ["0x1234", "0xff00" if name.endswith("s") else "0x01020304"]:
        conversion(name, v, f'printf("%#x", (unsigned)({name})({v}));')


def multibyte_state(name):
    if name in {"wctomb", "mblen", "mbtowc"}:
        return "", ""
    return "mbstate_t st = {0}; ", ", &st"


for char in ["A", "!", " "]:
    for name in ["btowc", "wctob", "wcwidth"]:
        conversion(name, repr(char), f"printf(\"%d\", (int)({name})('{char}'));")
    for name in ["wctomb", "wcrtomb", "c16rtomb", "c32rtomb"]:
        state, extra = multibyte_state(name)
        conversion(
            name,
            repr(char),
            f"char b[MB_LEN_MAX] = {{0}}; {state}"
            f"int n = ({name})(b, '{char}'{extra}); "
            'printf("length=%d byte=%d", n, (unsigned char)b[0]);',
        )
    for name in ["mblen", "mbrlen"]:
        state, extra = multibyte_state(name)
        conversion(
            name, repr(char), f'{state}printf("%d", (int)({name})("{char}", 1{extra}));'
        )
    for name, unit in [
        ("mbtowc", "wchar_t"),
        ("mbrtowc", "wchar_t"),
        ("mbrtoc16", "char16_t"),
        ("mbrtoc32", "char32_t"),
    ]:
        state, extra = multibyte_state(name)
        conversion(
            name,
            repr(char),
            f'{unit} c = 0; {state}int n = ({name})(&c, "{char}", 1{extra}); '
            'printf("length=%d code=%u", n, (unsigned)c);',
        )

for state in ["NULL", "&(mbstate_t){0}"]:
    conversion("mbsinit", state, f'printf("%d", (mbsinit)({state}));')

for text, limit in [("abc", 2), ("A B", 5), ("", 1)]:
    label = f'"{text}", {limit}'
    conversion("wcswidth", label, f'printf("%d", (wcswidth)(L"{text}", {limit}));')
    for src, dest, pre, fmt, simple, restart, bounded in [
        ("char", "wchar_t", "", "%ls", "mbstowcs", "mbsrtowcs", "mbsnrtowcs"),
        ("wchar_t", "char", "L", "%s", "wcstombs", "wcsrtombs", "wcsnrtombs"),
    ]:
        setup = f'{dest} b[8] = {{0}}; const {src} *a = {pre}"{text}"; '
        conversion(
            simple,
            label,
            setup + f"size_t n = ({simple})(b, a, {limit}); "
            f'printf("length=%zu text=[{fmt}]", n, b);',
        )
        for name, limits in [(restart, str(limit)), (bounded, f"{limit}, 7")]:
            conversion(
                name,
                label,
                setup + f"const {src} *p = a; mbstate_t st = {{0}}; "
                f"size_t n = ({name})(b, &p, {limits}, &st); "
                f'printf("length=%zu text=[{fmt}] remaining=[{("%s" if not pre else "%ls")}] complete=%d", '
                f'n, b, p ? p : {pre}"", p == NULL);',
            )

for v in [-42, 0, 1234]:
    for name, setup, args, fmt in [
        ("sprintf", "char b[32] = {0};", 'b, "%+05d"', "%s"),
        ("snprintf", "char b[32] = {0};", 'b, 32, "%+05d"', "%s"),
        ("swprintf", "wchar_t b[32] = {0};", 'b, 32, L"%+05d"', "%ls"),
        ("asprintf", "char *b = NULL;", '&b, "%+05d"', "%s"),
    ]:
        free = "free(b);" if name == "asprintf" else ""
        conversion(
            name,
            f"%+05d, {v}",
            f"{setup} int n = ({name})({args}, {v}); "
            f'if (n < 0) printf("error"); else {{ printf("length=%d text={fmt}", n, b); {free} }}',
        )
    for name, pre in [("sscanf", ""), ("swscanf", "L")]:
        conversion(
            name,
            f'"{v}!", %d%n',
            f'int val = 0, end = -1; int n = ({name})({pre}"{v}!", {pre}"%d%n", &val, &end); '
            'printf("assigned=%d value=%d consumed=%d", n, val, end);',
        )
