/* Single-element ordering property for the musl b928c723 regression. */
#include <stdint.h>
#include <stdio.h>
#include <wchar.h>

#ifdef PROFILE
#include "profile.c"
extern __typeof__(wmemcmp) observed_wmemcmp;
#define wmemcmp observed_wmemcmp
#endif

_Static_assert(WCHAR_MIN == INT32_MIN && WCHAR_MAX == INT32_MAX,
               "This demo requires signed 32-bit wchar_t");

int main(void)
{
    wchar_t pair[2];
    while (fread(pair, sizeof(pair), 1, stdin) == 1) {
        int result = wmemcmp(&pair[0], &pair[1], 1);
        if (printf("%d\n", result) < 0)
            return 1;
    }
#ifdef PROFILE
    save_profile();
#endif
    return ferror(stdin) || fflush(stdout) != 0;
}
