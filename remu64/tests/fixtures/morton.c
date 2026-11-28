#include <stdint.h>
#include <immintrin.h>
#define M3 UINT64_C(0x1249249249249249)
uint32_t pack2(uint32_t x, uint32_t y) {
    return _pdep_u32(x, 0x55555555u) | _pdep_u32(y, 0xaaaaaaaau);
}
uint32_t unpack2(uint32_t q) {
    return _pext_u32(q, 0x55555555u) | (_pext_u32(q, 0xaaaaaaaau) << 16);
}
// The 3D leaves use 64-bit BMI2 operands; only the 2D pair exists on i386.
#if defined(_M_X64) || defined(__x86_64__)
uint64_t pack3(uint32_t x, uint32_t y, uint32_t z) {
    return _pdep_u64(x, M3) | _pdep_u64(y, M3 << 1) | _pdep_u64(z, M3 << 2);
}
uint64_t unpack3x(uint64_t q) { return _pext_u64(q, M3); }
uint64_t unpack3y(uint64_t q) { return _pext_u64(q, M3 << 1); }
uint64_t unpack3z(uint64_t q) { return _pext_u64(q, M3 << 2); }
#endif
