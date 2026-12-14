#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define DECLARE(name) int name(int); int old_##name(int); int ref_##name(int)
DECLARE(score);
DECLARE(bucket);
DECLARE(parity);

static const struct {
    int (*before)(int);
    int (*after)(int);
    int (*reference)(int);
} functions[] = {
    {old_score, score, ref_score},
    {old_bucket, bucket, ref_bucket},
    {old_parity, parity, ref_parity},
};

// Each call must record exactly one of the two possible outcomes.
static unsigned outcome_bit;

int byte_test(int outcome) {
    if (outcome_bit)
        abort();
    outcome_bit = outcome ? 2 : 1;
    return outcome;
}

static int observe(int (*fn)(int), int x, unsigned *outcome) {
    outcome_bit = 0;
    int value = fn(x);
    if (!outcome_bit)
        abort();
    *outcome = outcome_bit;
    return value;
}

static int fuzz(int mask) {
    unsigned char input[4096];
    uint8_t results[4096];
    uint16_t count;
    if (mask != 1 && mask != 2 && mask != 4)
        return 2;
    int i = mask == 1 ? 0 : mask == 2 ? 1 : 2;
    while (fread(&count, sizeof(count), 1, stdin) == 1) {
        if (!count || count > sizeof(input) || fread(input, 1, count, stdin) != count)
            return 2;
        for (unsigned j = 0; j < count; j++) {
            int x = input[j];
            unsigned old, candidate, ref;
            int before = observe(functions[i].before, x, &old);
            int after = observe(functions[i].after, x, &candidate);
            int reference = observe(functions[i].reference, x, &ref);
            if (before != reference)
                return 3;
            results[j] = candidate | (ref << 2) | ((after != reference) << 4);
        }
        if (fwrite(results, sizeof(*results), count, stdout) != count || fflush(stdout))
            return 2;
    }
    return ferror(stdin) ? 2 : 0;
}

int main(int argc, char **argv) {
    if (argc != 3)
        return 2;
    int mask = atoi(argv[1]);
    int mode = atoi(argv[2]);
    if (mode == 3)
        return fuzz(mask);
    if (mode != 1 && mode != 2)
        return 2;
    int x;
    while ((x = getchar()) != EOF) {
        for (int i = 0; i < 3; ++i) {
            if (!(mask & (1 << i)))
                continue;
            unsigned ignored;
            if (mode == 1) {
                printf("%d\n", observe(functions[i].reference, x, &ignored));
            } else {
                int before = observe(functions[i].before, x, &ignored);
                int after = observe(functions[i].after, x, &ignored);
                printf("%d %d\n", before, after);
            }
        }
    }
    return 0;
}
