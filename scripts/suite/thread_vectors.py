"""Single-threaded synchronization and spawn configuration examples."""

VECTORS = {}


def _add(name, inputs, body):
    module = "process" if name.startswith("posix_spawn") else "thread"
    if name in VECTORS:
        raise ValueError(name)
    VECTORS[name] = module, [(str(value), body(value)) for value in inputs]


def _status(name, setup, args):
    _add(name, args, lambda value: setup + f'printf("%d", {name}({value}));')


def _prepare(*calls):
    # A failed prerequisite makes the example unusable. Never use the object
    # after a failed initialization or enter a wait after a failed setup.
    return "".join(f"if ({call}) return 3; " for call in calls)


def _attributes(prefix, fields):
    obj = f"{prefix}_t a; "
    init = obj + _prepare(f"{prefix}_init(&a)")
    _status(prefix + "_init", obj, ("&a",))
    _status(prefix + "_destroy", init, ("&a",))
    for field, kind, inputs in fields:
        setter = prefix + "_set" + field
        getter = prefix + "_get" + field

        def example(value, read, kind=kind, setter=setter, getter=getter):
            code = init
            arg = value
            result = "(long long)out"
            if kind == "struct sched_param":
                code += f"struct sched_param p = {{.sched_priority = {value}}}; "
                arg = "&p"
                result = "(long long)out.sched_priority"
            elif kind == "sigset_t":
                code += "sigset_t s; " + _prepare(
                    "sigemptyset(&s)", f"sigaddset(&s,{value})"
                )
                arg = "&s"
                result = "(long long)(sigismember(&out,SIGUSR1) + 2*sigismember(&out,SIGUSR2))"
            set_call = f"{setter}(&a,{arg})"
            if not read:
                return code + f'printf("%d", {set_call});'
            return (
                code
                + _prepare(set_call)
                + f"{kind} out = {{0}}; int rc = {getter}(&a,&out); "
                f'printf("%d,%lld", rc, rc ? 0LL : {result});'
            )

        _add(setter, inputs, lambda x: example(x, False))
        if prefix == "posix_spawnattr" and field in ("schedpolicy", "schedparam"):
            # Scheduling setters can return ENOSYS. Query an initialized object
            # independently and omit its unspecified default scheduling value.
            _status(getter, init + f"{kind} out; ", ("&a,&out",))
        else:
            _add(getter, inputs, lambda x: example(x, True))


_sharing = ("PTHREAD_PROCESS_PRIVATE", "PTHREAD_PROCESS_SHARED")
_shared = ("pshared", "int", _sharing)
_policy = ("schedpolicy", "int", ("SCHED_OTHER", "SCHED_FIFO", "SCHED_RR"))
_types = ("PTHREAD_MUTEX_NORMAL", "PTHREAD_MUTEX_RECURSIVE", "PTHREAD_MUTEX_ERRORCHECK")

_attributes(
    "pthread_attr",
    [
        ("detachstate", "int", ("PTHREAD_CREATE_JOINABLE", "PTHREAD_CREATE_DETACHED")),
        ("guardsize", "size_t", (0, 4096, 8192)),
        ("inheritsched", "int", ("PTHREAD_INHERIT_SCHED", "PTHREAD_EXPLICIT_SCHED")),
        _policy,
        ("schedparam", "struct sched_param", (0,)),
        ("scope", "int", ("PTHREAD_SCOPE_SYSTEM",)),
        ("stacksize", "size_t", (65536, 131072)),
    ],
)
_attributes(
    "pthread_mutexattr",
    [
        _shared,
        ("type", "int", _types),
        ("robust", "int", ("PTHREAD_MUTEX_STALLED", "PTHREAD_MUTEX_ROBUST")),
        ("protocol", "int", ("PTHREAD_PRIO_NONE", "PTHREAD_PRIO_INHERIT")),
    ],
)
_attributes(
    "pthread_condattr",
    [
        _shared,
        ("clock", "clockid_t", ("CLOCK_REALTIME", "CLOCK_MONOTONIC")),
    ],
)
for _prefix in ("pthread_rwlockattr", "pthread_barrierattr"):
    _attributes(_prefix, [_shared])

_attributes(
    "posix_spawnattr",
    [
        (
            "flags",
            "short",
            (
                "0",
                "POSIX_SPAWN_RESETIDS",
                "POSIX_SPAWN_SETSIGMASK|POSIX_SPAWN_SETPGROUP",
            ),
        ),
        ("pgroup", "pid_t", (0, 42)),
        ("schedparam", "struct sched_param", (0, 1)),
        _policy,
        ("sigdefault", "sigset_t", ("SIGUSR1", "SIGUSR2")),
        ("sigmask", "sigset_t", ("SIGUSR1", "SIGUSR2")),
    ],
)
_actions = "posix_spawn_file_actions_t f; "
_status("posix_spawn_file_actions_init", _actions, ("&f",))
_actions += _prepare("posix_spawn_file_actions_init(&f)")
for _action, _args in [
    ("destroy", ("&f",)),
    ("addopen", ('&f,0,"/dev/null",O_RDONLY,0', '&f,1,"/dev/null",O_WRONLY,0')),
    ("addclose", ("&f,0", "&f,2")),
    ("adddup2", ("&f,1,2", "&f,2,1")),
    ("addchdir_np", ('&f,"."', '&f,"/"')),
    ("addfchdir_np", ("&f,3", "&f,4")),
]:
    _status("posix_spawn_file_actions_" + _action, _actions, _args)


def _stack(size):
    return f"_Alignas(4096) static char stack[{size}]; pthread_attr_t a; " + _prepare(
        "pthread_attr_init(&a)"
    )


_add(
    "pthread_attr_setstack",
    (65536, 131072),
    lambda n: _stack(n) + 'printf("%d", pthread_attr_setstack(&a,stack,sizeof stack));',
)
_add(
    "pthread_attr_getstack",
    (65536, 131072),
    lambda n: (
        _stack(n)
        + _prepare("pthread_attr_setstack(&a,stack,sizeof stack)")
        + "void *p = NULL; size_t len = 0; int rc = pthread_attr_getstack(&a,&p,&len); "
        'printf("%d,%d,%zu", rc, p == stack, len);'
    ),
)

# Only lock available objects, except for the explicitly nonblocking try calls.
_deadline = "&(struct timespec){0,0}"


def _mutex(kind):
    return "pthread_mutexattr_t a; pthread_mutex_t m; " + _prepare(
        "pthread_mutexattr_init(&a)", f"pthread_mutexattr_settype(&a,{kind})"
    )


_add(
    "pthread_mutex_init",
    _types,
    lambda kind: _mutex(kind) + 'printf("%d", pthread_mutex_init(&m,&a));',
)
for _op in ("lock", "trylock", "timedlock", "unlock", "destroy"):
    _name = "pthread_mutex_" + _op
    _extra = "," + _deadline if _op == "timedlock" else ""
    _locked = _prepare("pthread_mutex_lock(&m)") if _op in ("unlock", "trylock") else ""
    _add(
        _name,
        _types,
        lambda kind, _locked=_locked, _name=_name, _extra=_extra: (
            _mutex(kind)
            + _prepare("pthread_mutex_init(&m,&a)")
            + _locked
            + f'printf("%d", {_name}(&m{_extra}));'
        ),
    )

_cond = "pthread_cond_t c; "
_status("pthread_cond_init", _cond, ("&c,NULL",))
_cond += _prepare("pthread_cond_init(&c,NULL)")
for _op in ("signal", "broadcast", "destroy"):
    _status("pthread_cond_" + _op, _cond, ("&c",))
_status(
    "pthread_cond_timedwait",
    _cond
    + "pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER; "
    + _prepare("pthread_mutex_lock(&m)"),
    ("&c,&m," + _deadline,),
)

_rw = "pthread_rwlock_t r; "
_status("pthread_rwlock_init", _rw, ("&r,NULL",))
_rw += _prepare("pthread_rwlock_init(&r,NULL)")
_status("pthread_rwlock_destroy", _rw, ("&r",))
for _op in (
    "rdlock",
    "wrlock",
    "timedrdlock",
    "timedwrlock",
    "tryrdlock",
    "trywrlock",
    "unlock",
):
    _states = ("rdlock", "wrlock") if _op == "unlock" else ("free",)
    if _op in ("tryrdlock", "trywrlock", "rdlock"):
        _states += ("rdlock",)
    _extra = "," + _deadline if _op.startswith("timed") else ""
    _add(
        "pthread_rwlock_" + _op,
        _states,
        lambda state, _op=_op, _extra=_extra: (
            _rw
            + ("" if state == "free" else _prepare(f"pthread_rwlock_{state}(&r)"))
            + f'printf("%d", pthread_rwlock_{_op}(&r{_extra}));'
        ),
    )

_barrier = "pthread_barrier_t b; "
_status("pthread_barrier_init", _barrier, ("&b,NULL,1", "&b,NULL,2"))
_barrier += _prepare("pthread_barrier_init(&b,NULL,1)")
_status("pthread_barrier_wait", _barrier, ("&b",))
_status("pthread_barrier_destroy", _barrier, ("&b",))
_spin = "pthread_spinlock_t s; "
_status("pthread_spin_init", _spin, tuple("&s," + state for state in _sharing))
_spin += _prepare("pthread_spin_init(&s,PTHREAD_PROCESS_PRIVATE)")
for _op in ("lock", "trylock", "destroy", "unlock"):
    _locked = _prepare("pthread_spin_lock(&s)") if _op == "unlock" else ""
    _status("pthread_spin_" + _op, _spin + _locked, ("&s",))

# Observe the semaphore count alongside the operation and any error.
_status("sem_init", "sem_t s; ", ("&s,0,0", "&s,0,1", "&s,0,3"))
for _op in ("getvalue", "post", "wait", "trywait", "timedwait", "destroy"):
    _counts = (1, 3) if _op == "wait" else (0, 1, 3)

    def _semaphore(count, _op=_op):
        code = "sem_t s; int n = -1; " + _prepare(f"sem_init(&s,0,{count})")
        if _op == "getvalue":
            return code + 'int rc = sem_getvalue(&s,&n); printf("%d,%d",rc,n);'
        if _op == "destroy":
            return code + 'printf("%d",sem_destroy(&s));'
        extra = "," + _deadline if _op == "timedwait" else ""
        return (
            code
            + f"int rc = sem_{_op}(&s{extra}); int err = rc ? errno : 0; "
            + _prepare("sem_getvalue(&s,&n)")
            + 'printf("%d,%d,%d",rc,err,n);'
        )

    _add("sem_" + _op, _counts, _semaphore)

# Thread identifiers are opaque. Compare two observations in the same thread.
for _name in ("pthread_self", "pthread_equal"):
    _add(
        _name,
        ("current",),
        lambda _: 'printf("%d", !!(pthread_equal)(pthread_self(),pthread_self()));',
    )
for _name in ("thrd_current", "thrd_equal"):
    _add(
        _name,
        ("current",),
        lambda _: 'printf("%d", !!(thrd_equal)(thrd_current(),thrd_current()));',
    )
_add(
    "pthread_getconcurrency",
    ("current",),
    lambda _: 'printf("%d",pthread_getconcurrency());',
)
_status("pthread_getcpuclockid", "clockid_t id; ", ("pthread_self(),&id",))
_status("pthread_getattr_np", "pthread_attr_t a; ", ("pthread_self(),&a",))
_status("pthread_getattr_default_np", "pthread_attr_t a; ", ("&a",))
_status(
    "pthread_getaffinity_np", "cpu_set_t set; ", ("pthread_self(),sizeof set,&set",)
)
_status(
    "pthread_getschedparam",
    "int policy; struct sched_param p; ",
    ("pthread_self(),&policy,&p",),
)
_status("pthread_kill", "", ("pthread_self(),0",))
for _suffix, _values in [
    ("state", ("PTHREAD_CANCEL_ENABLE", "PTHREAD_CANCEL_DISABLE")),
    ("type", ("PTHREAD_CANCEL_DEFERRED", "PTHREAD_CANCEL_ASYNCHRONOUS")),
]:
    _name = "pthread_setcancel" + _suffix
    _add(
        _name,
        _values,
        lambda value, _name=_name: (
            f'int old = -1; int rc = {_name}({value},&old); printf("%d,%d",rc,old);'
        ),
    )
for _name in ("pthread_getname_np", "pthread_setname_np"):
    _add(
        _name,
        ("worker", "sample-2"),
        lambda value: (
            "char buf[16] = {0}; pthread_t t = pthread_self(); "
            + f'int rc = pthread_setname_np(t,"{value}"); '
            'if (!rc) rc = pthread_getname_np(t,buf,sizeof buf); printf("%d,%s",rc,buf);'
        ),
    )

for _key_type, _create, _set, _get in [
    (
        "pthread_key_t",
        "pthread_key_create",
        "pthread_setspecific",
        "pthread_getspecific",
    ),
    ("tss_t", "tss_create", "tss_set", "tss_get"),
]:
    _key = _key_type + " key; "
    _status(_create, _key, ("&key,NULL",))
    _key += _prepare(f"{_create}(&key,NULL)")
    _add(
        _set,
        ("NULL", "&data"),
        lambda value, _key=_key, _set=_set: (
            _key + f'int data = 17; printf("%d",{_set}(key,{value}));'
        ),
    )
    _add(
        _get,
        ("unset", "stored"),
        lambda state, _key=_key, _set=_set, _get=_get: (
            _key
            + "int data = 17; "
            + (_prepare(f"{_set}(key,&data)") if state == "stored" else "")
            + f'void *p = {_get}(key); printf("%s", !p ? "null" : p == &data ? "data" : "other");'
        ),
    )
_status(
    "pthread_key_delete",
    "pthread_key_t k; " + _prepare("pthread_key_create(&k,NULL)"),
    ("k",),
)

_modes = ("mtx_plain", "mtx_recursive", "mtx_timed", "mtx_timed|mtx_recursive")
_status("mtx_init", "mtx_t m; ", tuple("&m," + mode for mode in _modes))
for _op in ("lock", "trylock", "timedlock", "unlock"):
    _extra = "," + _deadline if _op == "timedlock" else ""
    _locked = _prepare("mtx_lock(&m)") if _op == "unlock" else ""
    _add(
        "mtx_" + _op,
        _modes[2:] if _op == "timedlock" else _modes,
        lambda mode, _locked=_locked, _op=_op, _extra=_extra: (
            "mtx_t m; "
            + _prepare(f"mtx_init(&m,{mode})")
            + _locked
            + f'printf("%d",mtx_{_op}(&m{_extra}));'
        ),
    )
_status("cnd_init", "cnd_t c; ", ("&c",))
_cnd = "cnd_t c; " + _prepare("cnd_init(&c)")
for _op in ("signal", "broadcast"):
    _status("cnd_" + _op, _cnd, ("&c",))
_status(
    "cnd_timedwait",
    _cnd + "mtx_t m; " + _prepare("mtx_init(&m,mtx_plain)", "mtx_lock(&m)"),
    ("&c,&m," + _deadline,),
)
_status("thrd_sleep", "", (_deadline + ",NULL",))
