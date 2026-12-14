/* Export a separate gcov file per instrumented unit in the worker directory.
 * GCC's hosted gcov I/O library assumes a glibc host. Use the freestanding
 * serialization API on both sides and merge the files outside the worker. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct gcov_info;
extern const struct gcov_info *__start_gcov_info[], *__stop_gcov_info[];
extern void __gcov_info_to_gcda(const struct gcov_info *,
        void (*)(const char *, void *), void (*)(const void *, unsigned, void *),
        void *(*)(unsigned, void *), void *);

/* This object only exports counters. No previous profiles are read in-process. */
void __gcov_merge_add(long long *counters, unsigned count)
{
    (void)counters;
    (void)count;
    abort();
}

static void open_file(const char *path, void *context)
{
    if (!path) exit(4);
    const char *base = strrchr(path, '/');
    FILE **stream = context;
    *stream = fopen(base ? base + 1 : path, "wb");
    if (!*stream) exit(4);
}

static void emit(const void *data, unsigned size, void *context)
{
    if (fwrite(data, 1, size, *(FILE **)context) != size) exit(4);
}

static void *allocate(unsigned size, void *context)
{
    (void)context;
    return malloc(size);
}

static void save_profile(void)
{
    for (const struct gcov_info **p = __start_gcov_info; p < __stop_gcov_info; p++) {
        FILE *stream = NULL;
        __gcov_info_to_gcda(*p, open_file, emit, allocate, &stream);
        if (!stream || fclose(stream)) exit(4);
    }
}
