"""Fixed real, complex and floating-point environment examples."""

VECTORS = {}


def _add(name, inputs, body, module="math"):
    if name in VECTORS:
        raise ValueError(name)
    VECTORS[name] = (module, [(args, body(args)) for args in inputs])


def _precision(suffix, real):
    def scalar(names, *inputs, module="math"):
        for base in names.split():
            name = base + suffix
            _add(
                name,
                inputs,
                lambda args, name=name: (
                    f'printf("%.21Lg", (long double){name}({args}));'
                ),
                module,
            )

    scalar(
        "sin cos tan atan sinh cosh tanh asinh exp exp2 exp10 expm1 erf erfc",
        "-1.25",
        "0",
        "0.375",
        "2.5",
    )
    scalar("asin acos atanh log1p", "-0.75", "0", "0.5", "0.875")
    scalar("acosh", "1", "1.25", "4")
    scalar("log log2 log10 logb ilogb sqrt", "0.125", "1", "2.5", "16")
    scalar("lgamma tgamma", "-0.5", "0.5", "1", "4.25")
    scalar(
        "ceil floor trunc round lround llround rint lrint llrint nearbyint",
        "-2.5",
        "-1.75",
        "0.25",
        "1.5",
        "2.5",
    )
    scalar("fabs cbrt", "-8", "-0.125", "0", "3.25")
    scalar("atan2", "1,2", "1,-2", "-1,-2", "-1,2")
    scalar("pow", "-2,3", "2,-3", "2.5,0.5", "1.5,2.25")
    scalar("hypot", "3,4", "-1,0.75", "0,2", "2,2")
    scalar("ldexp scalbn scalbln", "1,3", "-1.25,-4", "0.375,0")
    divisions = ("7,3", "-8,3", "5,-2", "1.25,0.5")
    scalar("fmod remainder", *divisions)
    scalar("copysign fmin fmax fdim", "3,-2", "-1.25,4", "-2,-2")
    scalar("fma", "3,2,1", "-0.75,1.5,0.25", "1.125,2,-2.25")
    if suffix != "l":
        scalar("finite", "-2.5", "0", "3.125")
        scalar("j0 j1", "-1.5", "0", "2.25")
        scalar("y0 y1", "0.5", "1", "2.25")
        scalar("jn yn", "0,1.5", "1,2", "3,4.25")
        scalar("scalb", "1,2", "-1.25,-3")
        scalar("significand", "4", "-1.25", "0.375")
        scalar("drem", *divisions)

    # The numerical tolerance alone cannot distinguish adjacent values.
    for base in ("nextafter", "nexttoward"):
        _add(
            base + suffix,
            ("1,2", "-1,-2", "2,1", "1,1"),
            lambda args, base=base: (
                f"{real} x = {args.split(',')[0]}, y = {base}{suffix}({args}); "
                'printf("%.21Lg,%d", (long double)y, (y > x) - (y < x));'
            ),
        )
    _add(
        "nan" + suffix,
        ('""', '"42"'),
        lambda args: f'printf("%d", !!isnan(nan{suffix}({args})));',
    )
    for name, inputs in [
        ("frexp" + suffix, ("4", "-1.5", "0", "0.125")),
        ("lgamma" + suffix + "_r", ("-0.5", "0.5", "1", "4.25")),
        ("remquo" + suffix, divisions),
    ]:
        # Each selected quotient fits in the three guaranteed low bits.
        _add(
            name,
            inputs,
            lambda args, name=name: (
                f"int n; {real} y = {name}({args}, &n); "
                'printf("%.21Lg,%d", (long double)y, n);'
            ),
        )
    _add(
        "modf" + suffix,
        ("1.25", "-2.75", "0.375", "4"),
        lambda args: (
            f"{real} whole, part = modf{suffix}({args}, &whole); "
            'printf("%.21Lg,%.21Lg", (long double)part, (long double)whole);'
        ),
    )
    _add(
        "sincos" + suffix,
        ("0", "-0.75", "2.5"),
        lambda args: (
            f"{real} s, c; sincos{suffix}({args}, &s, &c); "
            'printf("%.21Lg,%.21Lg", (long double)s, (long double)c);'
        ),
    )

    points = ("0.5+0.25*I", "-1.25+0.75*I", "2-0.5*I", "-0.5-1.5*I")
    scalar("creal cimag cabs carg", *points, module="complex")
    for base in [
        "csin",
        "ccos",
        "ctan",
        "csinh",
        "ccosh",
        "ctanh",
        "casin",
        "cacos",
        "catan",
        "casinh",
        "cacosh",
        "catanh",
        "cexp",
        "clog",
        "csqrt",
        "conj",
        "cproj",
        "cpow",
    ]:
        _add(
            base + suffix,
            points if base != "cpow" else ("2,3", "1+I,0.5", "2-I,0.5+0.25*I"),
            lambda args, base=base: (
                f"{real} complex z = {base}{suffix}({args}); "
                f'printf("%.21Lg,%.21Lg", (long double)creal{suffix}(z), '
                f"(long double)cimag{suffix}(z));"
            ),
            "complex",
        )


for _suffix, _real in [("", "double"), ("f", "float"), ("l", "long double")]:
    _precision(_suffix, _real)


def _environment(name, inputs, setup, call, observation):
    # Start with a known exception state and leave the caller's state intact.
    declarations = "fenv_t prior;"
    if "&saved" in setup + call:
        declarations += " fenv_t saved;"
    if "&flag" in setup + call:
        declarations += " fexcept_t flag;"

    def body(arg):
        return (
            f"{declarations} fegetenv(&prior); feclearexcept(FE_ALL_EXCEPT); "
            f"{setup} int result = {call}; int observed = {observation}; "
            'fesetenv(&prior); printf("%d,%d", result, observed);'
        ).replace("@", arg)

    _add(name, inputs, body)


_modes = ("FE_DOWNWARD", "FE_UPWARD", "FE_TONEAREST")
_exceptions = ("FE_INVALID", "FE_DIVBYZERO")
_raised = "!!fetestexcept(@)"
_raise = "feraiseexcept(@);"
_environment("fesetround", _modes, "", "fesetround(@)", "fegetround() == @")
_environment("fegetround", _modes, "fesetround(@);", "fegetround() == @", "lrint(1.75)")
_environment("feraiseexcept", _exceptions, "", "feraiseexcept(@)", _raised)
_environment("feclearexcept", _exceptions, _raise, "feclearexcept(@)", _raised)
_environment(
    "fetestexcept", _exceptions, _raise, _raised, "!!fetestexcept(FE_OVERFLOW)"
)
_environment("feholdexcept", _exceptions, _raise, "feholdexcept(&saved)", _raised)
_environment(
    "feupdateenv",
    _exceptions,
    "fegetenv(&saved); " + _raise,
    "feupdateenv(&saved)",
    _raised,
)
for _get, _set in [
    ("fegetenv(&saved)", "fesetenv(&saved)"),
    ("fegetexceptflag(&flag, @)", "fesetexceptflag(&flag, @)"),
]:
    _clear = "feclearexcept(FE_ALL_EXCEPT)"
    _environment(
        _get.split("(")[0], _exceptions, _raise, _get, f"({_clear}, {_set}, {_raised})"
    )
    _environment(
        _set.split("(")[0], _exceptions, f"{_raise} {_get}; {_clear};", _set, _raised
    )
