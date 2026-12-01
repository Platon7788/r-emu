/* Deliberately ordinary, bounded unsigned arithmetic, no external calls or
   global data. Same DLL is used by the native caller and the two emulators. */
#include <stdint.h>
__declspec(dllexport) uint32_t __cdecl arith_mix(uint32_t *p, uint32_t n, uint32_t key) {
    uint32_t acc = key ^ 0xa5c39e17u;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t x = p[i] + acc;
        uint32_t shift = (key + i) & 31u;
        uint32_t y = (x << shift) | (x >> ((0u - shift) & 31u));
        if ((x ^ key) & 1u) y ^= 0x9e3779b9u;
        else y += 0x7f4a7c15u;
        p[i] = y;
        acc = (acc ^ y) * 33u + i;
    }
    return acc;
}
