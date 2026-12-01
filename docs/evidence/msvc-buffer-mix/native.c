#include <stdint.h>
#include <stdio.h>
__declspec(dllimport) uint32_t __cdecl arith_mix(uint32_t *, uint32_t, uint32_t);
int main(void) {
    const uint32_t keys[] = {0, 1, 31, 0x80000000u, 0xffffffffu};
    const uint32_t sizes[] = {0, 1, 7, 16};
    for (int k = 0; k < 5; ++k) for (int s = 0; s < 4; ++s) {
        uint32_t data[18], key = keys[k], n = sizes[s];
        for (uint32_t i = 0; i < 18; ++i) data[i] = (i * 0x10203041u) ^ key;
        for (int pass = 0; pass < 2; ++pass) {
            uint32_t ret = arith_mix(data + 1, n, key);
            printf("%d,%d,%d,%08x", k,s,pass,ret);
            for (int i = 0; i < 18; ++i) printf(",%08x", data[i]);
            puts(""); key = ret ^ 0x55555555u; n = 16 - n;
        }
    }
    return 0;
}
