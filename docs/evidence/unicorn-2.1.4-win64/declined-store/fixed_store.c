#include <stdint.h>
#include <string.h>
// Separate translation unit, not link-time inlined; memcpy permits unaligned data.
__declspec(noinline) void __fastcall fixed_store(void *dst, uint32_t value) {
    memcpy(dst, &value, sizeof value);
}
