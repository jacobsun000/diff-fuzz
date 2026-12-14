#define _DEFAULT_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef DIFF_COVERAGE
void coverage_begin(void);
int coverage_end(void);
#endif

static int run_external_strtol(void)
{
    char *line = NULL;
    size_t capacity = 0;
    ssize_t length = getline(&line, &capacity, stdin);
    int base = 0;
    if (length < 2 || length > 3 || line[length - 1] != '\n') {
        goto invalid;
    }
    for (ssize_t i = 0; i < length - 1; i++) {
        if (line[i] < '0' || line[i] > '9') {
            goto invalid;
        }
        base = base * 10 + line[i] - '0';
    }
    if (base == 1 || base > 36) {
        goto invalid;
    }

    length = getdelim(&line, &capacity, '\0', stdin);
    if (ferror(stdin) || !feof(stdin) ||
        (length > 0 && line[length - 1] == '\0')) {
        goto invalid;
    }
    if (length < 0) {
        line[0] = '\0';
    }

    char *end;
    errno = 0;
#ifdef DIFF_COVERAGE
    coverage_begin();
#endif
    long value = strtol(line, &end, base);
    const char *range = errno == ERANGE ? "ERANGE" : "none";
#ifdef DIFF_COVERAGE
    if (coverage_end() != 0) {
        fprintf(stderr, "Coverage collection failed\n");
        free(line);
        return 3;
    }
#endif
    printf("strtol\texternal\t%ld\t%zu\t%s\n", value,
           (size_t)(end - line), range);
    free(line);
    return 0;

invalid:
    fprintf(stderr, "Expected a base line (0 or 2–36) and NUL-free input\n");
    free(line);
    return 2;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--strtol") == 0) {
        return run_external_strtol();
    }
    fprintf(stderr, "Usage: %s --strtol\n", argv[0]);
    return 2;
}
