#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* Only selected library objects are instrumented, never this runtime. Exact
 * consecutive PC pairs avoid bitmap collisions. Collection is single-threaded
 * and limited to the target call, excluding input parsing and output routines. */
static struct { uintptr_t from, to; } edges[4096];
static size_t count;
static uintptr_t previous;
static int active, overflow;

void __sanitizer_cov_trace_pc(void)
{
    if (!active) return;
    uintptr_t pc = (uintptr_t)__builtin_return_address(0);
    uintptr_t from = previous;
    previous = pc;
    for (size_t i = 0; i < count; i++) {
        if (edges[i].from == from && edges[i].to == pc) return;
    }
    if (count == sizeof edges / sizeof edges[0]) {
        overflow = 1;
        return;
    }
    edges[count].from = from;
    edges[count++].to = pc;
}

void coverage_begin(void)
{
    count = 0;
    previous = 0;
    overflow = 0;
    active = 1;
}

int coverage_end(void)
{
    active = 0;
    const char *path = getenv("DIFF_COVERAGE_FILE");
    if (!path) return 0;
    if (overflow || !count) return -1;
    FILE *file = fopen(path, "w");
    if (!file) return -1;
    int failed = fprintf(file, "trace-pc-v1\n") < 0;
    for (size_t i = 0; i < count; i++) {
        if (fprintf(file, "%lx\t%lx\n", (unsigned long)edges[i].from,
                    (unsigned long)edges[i].to) < 0) failed = 1;
    }
    if (fclose(file) != 0) failed = 1;
    return failed ? -1 : 0;
}
