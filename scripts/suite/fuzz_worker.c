/* Persistent worker for the difffuzz-v1 protocol.
 *
 * Usage: worker --protocol | worker --adapters | worker API
 *
 * Each input record on stdin is a little-endian u32 length followed by the
 * encoded input. For every record the worker prints one line:
 *   R <TAB> native <TAB> observed <TAB> edge-count <TAB> from:to ...
 *   I <TAB> reason            (the input failed validation and was not run)
 * "native" calls the installed static library. "observed" calls a renamed,
 * trace-pc instrumented copy of the same implementation units (fz_API__name).
 * Only the observed call is traced. Field arguments are copied into private
 * buffers that end at a PROT_NONE guard page, so reads past the declared
 * bounds fault instead of silently reading neighbouring data.
 *
 * _GNU_SOURCE is avoided on purpose: with it, glibc 2.38 redirects strtol to
 * its ISO C23 variant (__isoc23_strtol, which accepts 0b prefixes). The
 * classic symbol matches tests/libc_worker.c and the instrumented copy. */
#define _DEFAULT_SOURCE
#define _XOPEN_SOURCE 700
#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <wchar.h>

#define PROTOCOL "difffuzz-v1"
#define MAX_RECORD (1u << 20)
#define MAX_BYTES 4096u
#define MAX_WIDE 1024u
#define MAX_EDGES 65536u

_Static_assert(sizeof(wchar_t) == 4 && WCHAR_MIN == INT32_MIN,
               "The wide adapters require signed 32-bit wchar_t");

/* ---- Coverage runtime: exact (previous PC, current PC) pairs per call ---- */
static uintptr_t previous;
static int active, overflow;
static size_t edge_count;
static struct edge { uintptr_t from, to; } edges[MAX_EDGES];
static uint32_t slots[MAX_EDGES * 2]; /* open addressing, index+1, 0 = empty */

void __sanitizer_cov_trace_pc(void)
{
    if (!active) return;
    uintptr_t pc = (uintptr_t)__builtin_return_address(0);
    uintptr_t from = previous;
    previous = pc;
    uint64_t h = (from * 0x9e3779b97f4a7c15ull) ^ (pc * 0xc2b2ae3d27d4eb4full);
    size_t mask = sizeof slots / sizeof *slots - 1;
    for (size_t i = (size_t)(h ^ (h >> 29)) & mask;; i = (i + 1) & mask) {
        uint32_t slot = slots[i];
        if (!slot) {
            if (edge_count == MAX_EDGES) {
                overflow = 1;
                return;
            }
            edges[edge_count].from = from;
            edges[edge_count].to = pc;
            slots[i] = (uint32_t)++edge_count;
            return;
        }
        if (edges[slot - 1].from == from && edges[slot - 1].to == pc) return;
    }
}

static void coverage_begin(void)
{
    memset(slots, 0, sizeof slots);
    edge_count = 0;
    previous = 0;
    overflow = 0;
    active = 1;
}

static void coverage_end(void) { active = 0; }

/* ---- Guarded argument buffers ---- */
static size_t page;
static unsigned char *arena[3];
static size_t arena_size;

static void arenas(void)
{
    page = (size_t)sysconf(_SC_PAGESIZE);
    arena_size = ((MAX_BYTES + 8 + page - 1) / page + 1) * page;
    if (arena_size < MAX_WIDE * 4 + 8 + page) arena_size = ((MAX_WIDE * 4 + 8 + page - 1) / page + 1) * page;
    for (int i = 0; i < 3; i++) {
        unsigned char *p = mmap(NULL, arena_size + page, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED || mprotect(p + arena_size, page, PROT_NONE)) {
            perror("guard page");
            exit(3);
        }
        arena[i] = p;
    }
}

/* Copy len bytes followed by `pad` zero bytes so that the copy ends at the guard. */
static void *place(int slot, const unsigned char *data, size_t len, size_t pad)
{
    unsigned char *end = arena[slot] + arena_size;
    unsigned char *start = end - len - pad;
    memcpy(start, data, len);
    memset(start + len, 0, pad);
    return start;
}

/* ---- Record decoding ---- */
struct field { const unsigned char *data; size_t len; };

static int fields(const unsigned char *rec, size_t len, struct field *out, int count)
{
    size_t at = 0;
    for (int i = 0; i < count; i++) {
        if (len - at < 4) return -1;
        uint32_t n = (uint32_t)rec[at] | (uint32_t)rec[at + 1] << 8 |
                     (uint32_t)rec[at + 2] << 16 | (uint32_t)rec[at + 3] << 24;
        at += 4;
        if (n > len - at) return -1;
        out[i].data = rec + at;
        out[i].len = n;
        at += n;
    }
    return at == len ? 0 : -1;
}

static const char *text(struct field f) /* NUL-free byte string */
{
    if (f.len > MAX_BYTES) return "string too long";
    if (memchr(f.data, 0, f.len)) return "embedded NUL";
    return NULL;
}

static const char *memory(struct field f)
{
    return f.len > MAX_BYTES ? "memory too long" : NULL;
}

static const char *wide(struct field f, int terminated)
{
    if (f.len % 4) return "misaligned wide array";
    if (f.len / 4 > MAX_WIDE) return "wide array too long";
    if (terminated) {
        for (size_t i = 0; i < f.len; i += 4) {
            int32_t v;
            memcpy(&v, f.data + i, 4);
            if (!v) return "embedded wide NUL";
        }
    }
    return NULL;
}

static const char *size_field(struct field f, uint64_t *out)
{
    if (f.len != 8) return "size field must be 8 bytes";
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = v << 8 | f.data[i];
    *out = v;
    return NULL;
}

static const char *int_field(struct field f, int *out)
{
    if (f.len != 4) return "int field must be 4 bytes";
    int32_t v;
    memcpy(&v, f.data, 4);
    *out = v;
    return NULL;
}

/* ---- Output ---- */
static char native[128], observed[128];

static void emit(void)
{
    if (overflow) {
        printf("I\tcoverage overflow\n");
        return;
    }
    printf("R\t%s\t%s\t%zu\t", native, observed, edge_count);
    for (size_t i = 0; i < edge_count; i++)
        printf(i ? " %lx:%lx" : "%lx:%lx", (unsigned long)edges[i].from,
               (unsigned long)edges[i].to);
    putchar('\n');
}

#define INVALID(reason) do { printf("I\t%s\n", reason); return; } while (0)
#define CHECK(expr) do { const char *why_ = (expr); if (why_) INVALID(why_); } while (0)
#define OFFSET(buf, p, base) snprintf(buf, sizeof buf, (p) ? "%td" : "null", (p) ? (p) - (base) : 0)

/* Run the native call, then the traced instrumented copy, on identical buffers. */
#define BOTH(fmt, type, call_native, call_observed)                   \
    do {                                                              \
        errno = 0;                                                    \
        type n_ = call_native;                                        \
        snprintf(native, sizeof native, fmt, n_);                     \
        errno = 0;                                                    \
        coverage_begin();                                             \
        type o_ = call_observed;                                      \
        coverage_end();                                               \
        snprintf(observed, sizeof observed, fmt, o_);                 \
    } while (0)

#define PTR(type, call_native, call_observed, base)                   \
    do {                                                              \
        type n_ = call_native;                                        \
        OFFSET(native, n_, base);                                     \
        coverage_begin();                                             \
        type o_ = call_observed;                                      \
        coverage_end();                                               \
        OFFSET(observed, o_, base);                                   \
    } while (0)

#define DECLARE(api, name) extern __typeof__(name) fz_##api##__##name;

/* ---- Adapters ---- */
#ifdef FZ_strtol
DECLARE(strtol, strtol)
static const char *errname(int e)
{
    static char buf[16];
    if (!e) return "none";
    if (e == ERANGE) return "ERANGE";
    if (e == EINVAL) return "EINVAL";
    snprintf(buf, sizeof buf, "E%d", e);
    return buf;
}
static void run_strtol(const unsigned char *rec, size_t len)
{
    /* strtol-v2: one or two ASCII digits for base 0..36, LF, NUL-free payload. */
    const unsigned char *nl = memchr(rec, '\n', len < 3 ? len : 3);
    if (!nl || nl == rec || nl - rec > 2) INVALID("missing base line");
    int base = 0;
    for (const unsigned char *p = rec; p < nl; p++) {
        if (*p < '0' || *p > '9') INVALID("non-digit base");
        base = base * 10 + (*p - '0');
    }
    if (base > 36) INVALID("base above 36");
    struct field f = {nl + 1, len - (size_t)(nl + 1 - rec)};
    CHECK(text(f));
    const char *s = place(0, f.data, f.len, 1);
    /* An implementation may leave *endptr untouched (for example on EINVAL). */
    char *end = NULL;
    char consumed[32];
    errno = 0;
    long v = strtol(s, &end, base);
    int e = errno;
    if (end) snprintf(consumed, sizeof consumed, "%td", end - s);
    else strcpy(consumed, "unset");
    snprintf(native, sizeof native, "%ld,%s,%s", v, consumed, errname(e));
    end = NULL;
    errno = 0;
    coverage_begin();
    long w = fz_strtol__strtol(s, &end, base);
    e = errno;
    coverage_end();
    if (end) snprintf(consumed, sizeof consumed, "%td", end - s);
    else strcpy(consumed, "unset");
    snprintf(observed, sizeof observed, "%ld,%s,%s", w, consumed, errname(e));
    emit();
}
#endif

#define STR1(api)                                                               \
    DECLARE(api, api)                                                           \
    static void run_##api(const unsigned char *rec, size_t len)                 \
    {                                                                           \
        struct field f[1];                                                      \
        if (fields(rec, len, f, 1)) INVALID("bad framing");                     \
        CHECK(text(f[0]));                                                      \
        const char *a = place(0, f[0].data, f[0].len, 1);                       \
        BOTH("%zu", size_t, api(a), fz_##api##__##api(a));                      \
        emit();                                                                 \
    }

#define STR2_SIZE(api)                                                          \
    DECLARE(api, api)                                                           \
    static void run_##api(const unsigned char *rec, size_t len)                 \
    {                                                                           \
        struct field f[2];                                                      \
        if (fields(rec, len, f, 2)) INVALID("bad framing");                     \
        CHECK(text(f[0]));                                                      \
        CHECK(text(f[1]));                                                      \
        const char *a = place(0, f[0].data, f[0].len, 1);                       \
        const char *b = place(1, f[1].data, f[1].len, 1);                       \
        BOTH("%zu", size_t, api(a, b), fz_##api##__##api(a, b));                \
        emit();                                                                 \
    }

#define STR2_ORDER(api)                                                         \
    DECLARE(api, api)                                                           \
    static void run_##api(const unsigned char *rec, size_t len)                 \
    {                                                                           \
        struct field f[2];                                                      \
        if (fields(rec, len, f, 2)) INVALID("bad framing");                     \
        CHECK(text(f[0]));                                                      \
        CHECK(text(f[1]));                                                      \
        const char *a = place(0, f[0].data, f[0].len, 1);                       \
        const char *b = place(1, f[1].data, f[1].len, 1);                       \
        BOTH("%d", int, api(a, b), fz_##api##__##api(a, b));                    \
        emit();                                                                 \
    }

#define STR2_SEARCH(api)                                                        \
    DECLARE(api, api)                                                           \
    static void run_##api(const unsigned char *rec, size_t len)                 \
    {                                                                           \
        struct field f[2];                                                      \
        if (fields(rec, len, f, 2)) INVALID("bad framing");                     \
        CHECK(text(f[0]));                                                      \
        CHECK(text(f[1]));                                                      \
        char *a = place(0, f[0].data, f[0].len, 1);                             \
        const char *b = place(1, f[1].data, f[1].len, 1);                       \
        PTR(char *, api(a, b), fz_##api##__##api(a, b), a);                     \
        emit();                                                                 \
    }

#define STRCHR(api)                                                             \
    DECLARE(api, api)                                                           \
    static void run_##api(const unsigned char *rec, size_t len)                 \
    {                                                                           \
        struct field f[2];                                                      \
        int c;                                                                  \
        if (fields(rec, len, f, 2)) INVALID("bad framing");                     \
        CHECK(text(f[0]));                                                      \
        CHECK(int_field(f[1], &c));                                             \
        char *a = place(0, f[0].data, f[0].len, 1);                             \
        PTR(char *, api(a, c), fz_##api##__##api(a, c), a);                     \
        emit();                                                                 \
    }

#ifdef FZ_strlen
STR1(strlen)
#endif
#ifdef FZ_strcmp
STR2_ORDER(strcmp)
#endif
#ifdef FZ_strstr
STR2_SEARCH(strstr)
#endif
#ifdef FZ_strpbrk
STR2_SEARCH(strpbrk)
#endif
#ifdef FZ_strspn
STR2_SIZE(strspn)
#endif
#ifdef FZ_strcspn
STR2_SIZE(strcspn)
#endif
#ifdef FZ_strchr
STRCHR(strchr)
#endif
#ifdef FZ_strrchr
STRCHR(strrchr)
#endif

#ifdef FZ_strnlen
DECLARE(strnlen, strnlen)
static void run_strnlen(const unsigned char *rec, size_t len)
{
    struct field f[2];
    uint64_t n;
    if (fields(rec, len, f, 2)) INVALID("bad framing");
    CHECK(text(f[0]));
    CHECK(size_field(f[1], &n));
    const char *a = place(0, f[0].data, f[0].len, 1);
    BOTH("%zu", size_t, strnlen(a, n), fz_strnlen__strnlen(a, n));
    emit();
}
#endif

#ifdef FZ_strncmp
DECLARE(strncmp, strncmp)
static void run_strncmp(const unsigned char *rec, size_t len)
{
    struct field f[3];
    uint64_t n;
    if (fields(rec, len, f, 3)) INVALID("bad framing");
    CHECK(text(f[0]));
    CHECK(text(f[1]));
    CHECK(size_field(f[2], &n));
    const char *a = place(0, f[0].data, f[0].len, 1);
    const char *b = place(1, f[1].data, f[1].len, 1);
    BOTH("%d", int, strncmp(a, b, n), fz_strncmp__strncmp(a, b, n));
    emit();
}
#endif

#ifdef FZ_memcmp
DECLARE(memcmp, memcmp)
static void run_memcmp(const unsigned char *rec, size_t len)
{
    struct field f[3];
    uint64_t n;
    if (fields(rec, len, f, 3)) INVALID("bad framing");
    CHECK(memory(f[0]));
    CHECK(memory(f[1]));
    CHECK(size_field(f[2], &n));
    if (n > f[0].len || n > f[1].len) INVALID("size exceeds a buffer");
    const void *a = place(0, f[0].data, f[0].len, 0);
    const void *b = place(1, f[1].data, f[1].len, 0);
    BOTH("%d", int, memcmp(a, b, n), fz_memcmp__memcmp(a, b, n));
    emit();
}
#endif

#ifdef FZ_memchr
DECLARE(memchr, memchr)
static void run_memchr(const unsigned char *rec, size_t len)
{
    struct field f[3];
    int c;
    uint64_t n;
    if (fields(rec, len, f, 3)) INVALID("bad framing");
    CHECK(memory(f[0]));
    CHECK(int_field(f[1], &c));
    CHECK(size_field(f[2], &n));
    if (n > f[0].len) INVALID("size exceeds the buffer");
    const unsigned char *a = place(0, f[0].data, f[0].len, 0);
    PTR(const unsigned char *, memchr(a, c, n), fz_memchr__memchr(a, c, n), a);
    emit();
}
#endif

#ifdef FZ_wmemcmp
DECLARE(wmemcmp, wmemcmp)
static void run_wmemcmp(const unsigned char *rec, size_t len)
{
    struct field f[3];
    uint64_t n;
    if (fields(rec, len, f, 3)) INVALID("bad framing");
    CHECK(wide(f[0], 0));
    CHECK(wide(f[1], 0));
    CHECK(size_field(f[2], &n));
    if (n > f[0].len / 4 || n > f[1].len / 4) INVALID("size exceeds a wide buffer");
    const wchar_t *a = place(0, f[0].data, f[0].len, 0);
    const wchar_t *b = place(1, f[1].data, f[1].len, 0);
    BOTH("%d", int, wmemcmp(a, b, n), fz_wmemcmp__wmemcmp(a, b, n));
    emit();
}
#endif

#define WSEARCH(api)                                                            \
    DECLARE(api, api)                                                           \
    static void run_##api(const unsigned char *rec, size_t len)                 \
    {                                                                           \
        struct field f[2];                                                      \
        if (fields(rec, len, f, 2)) INVALID("bad framing");                     \
        CHECK(wide(f[0], 1));                                                   \
        CHECK(wide(f[1], 1));                                                   \
        wchar_t *a = place(0, f[0].data, f[0].len, 4);                          \
        const wchar_t *b = place(1, f[1].data, f[1].len, 4);                    \
        PTR(wchar_t *, api(a, b), fz_##api##__##api(a, b), a);                  \
        emit();                                                                 \
    }
#ifdef FZ_wcsstr
WSEARCH(wcsstr)
#endif
#ifdef FZ_wcswcs
WSEARCH(wcswcs)
#endif

static const struct adapter {
    const char *name;
    void (*run)(const unsigned char *, size_t);
} adapters[] = {
#define A(x) {#x, run_##x},
#ifdef FZ_strtol
    A(strtol)
#endif
#ifdef FZ_strlen
    A(strlen)
#endif
#ifdef FZ_strnlen
    A(strnlen)
#endif
#ifdef FZ_strcmp
    A(strcmp)
#endif
#ifdef FZ_strncmp
    A(strncmp)
#endif
#ifdef FZ_memcmp
    A(memcmp)
#endif
#ifdef FZ_strchr
    A(strchr)
#endif
#ifdef FZ_strrchr
    A(strrchr)
#endif
#ifdef FZ_memchr
    A(memchr)
#endif
#ifdef FZ_strstr
    A(strstr)
#endif
#ifdef FZ_strspn
    A(strspn)
#endif
#ifdef FZ_strcspn
    A(strcspn)
#endif
#ifdef FZ_strpbrk
    A(strpbrk)
#endif
#ifdef FZ_wmemcmp
    A(wmemcmp)
#endif
#ifdef FZ_wcsstr
    A(wcsstr)
#endif
#ifdef FZ_wcswcs
    A(wcswcs)
#endif
    {NULL, NULL},
};

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--protocol")) {
        puts(PROTOCOL);
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--adapters")) {
        for (const struct adapter *a = adapters; a->name; a++) puts(a->name);
        return 0;
    }
    const struct adapter *chosen = NULL;
    for (const struct adapter *a = adapters; argc == 2 && a->name; a++)
        if (!strcmp(a->name, argv[1])) chosen = a;
    if (!chosen) {
        fprintf(stderr, "Usage: %s --protocol | --adapters | API\n", argv[0]);
        return 2;
    }
    arenas();
    unsigned char *rec = malloc(MAX_RECORD);
    if (!rec) return 3;
    for (;;) {
        unsigned char hdr[4];
        size_t got = fread(hdr, 1, 4, stdin);
        if (got == 0 && feof(stdin)) break;
        if (got != 4) {
            fprintf(stderr, "Truncated record header\n");
            return 2;
        }
        uint32_t n = (uint32_t)hdr[0] | (uint32_t)hdr[1] << 8 |
                     (uint32_t)hdr[2] << 16 | (uint32_t)hdr[3] << 24;
        if (n > MAX_RECORD || fread(rec, 1, n, stdin) != n) {
            fprintf(stderr, "Truncated or oversized record\n");
            return 2;
        }
        chosen->run(rec, n);
    }
    return ferror(stdin) || fflush(stdout) ? 1 : 0;
}
