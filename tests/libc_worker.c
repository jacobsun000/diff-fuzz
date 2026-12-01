#define _DEFAULT_SOURCE
#include <crypt.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    long value = strtol(line, &end, base);
    const char *range = errno == ERANGE ? "ERANGE" : "none";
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
    if (argc != 1) {
        fprintf(stderr, "Usage: %s [--strtol]\n", argv[0]);
        return 2;
    }
    const struct {
        const char *name, *input;
        int base;
        long expected;
        size_t consumed;
        int range_error;
    } numbers[] = {
        {"decimal", "42", 10, 42, 2, 0},
        {"suffix", " -17tail", 10, -17, 4, 0},
        {"hex", "0x2a!", 0, 42, 4, 0},
        {"octal", "077", 0, 63, 3, 0},
        {"overflow", "999999999999999999999999999999", 10, LONG_MAX, 30, 1},
        {"underflow", "-999999999999999999999999999999", 10, LONG_MIN, 31, 1},
    };
    for (size_t i = 0; i < sizeof numbers / sizeof numbers[0]; i++) {
        char *end;
        errno = 0;
        long value = strtol(numbers[i].input, &end, numbers[i].base);
        int error = errno;
        size_t consumed = (size_t)(end - numbers[i].input);
        if (value != numbers[i].expected || consumed != numbers[i].consumed ||
            (numbers[i].range_error && error != ERANGE)) {
            fprintf(stderr, "Unexpected strtol result: %s\n", numbers[i].name);
            return 1;
        }
        /* Only compare errno where the contract specifies a range error. */
        printf("strtol\t%s\t%ld\t%zu\t%s\n", numbers[i].name, value,
               consumed, numbers[i].range_error ? "ERANGE" : "ignored");
    }

    const size_t lengths[] = {0, 1, 255, 256, 257, 1024};
    const char *salts[] = {"$5$rounds=1000$salt$", "$6$rounds=1000$salt$"};
    for (size_t s = 0; s < 2; s++) {
        for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
            char key[1025];
            memset(key, 'a', lengths[i]);
            key[lengths[i]] = '\0';
            errno = 0;
            const char *hash = crypt(key, salts[s]);
            int error = errno;
            /* A local model of the unsafe caller comparison, not an SSH test. */
            int matches_disabled_account = hash && strcmp(hash, "*") == 0;
            printf("crypt\tsha%s-%zu\t%s\t%d\t%d\n",
                   s ? "512" : "256", lengths[i], hash ? hash : "<NULL>",
                   error, matches_disabled_account);
        }
    }
    return 0;
}
