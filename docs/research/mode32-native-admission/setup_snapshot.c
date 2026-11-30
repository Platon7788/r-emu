/* Diagnostic for this test process only. Caller supplies its own retained
   assembler prefix and owned buffers, never an exception-supplied pointer.
   Executed after the VEH has returned. This is NOT a fault-time snapshot. */
#include <windows.h>
#include <stdint.h>
#include <string.h>

static int span_is_committed_rw(const void *start) {
    MEMORY_BASIC_INFORMATION m;
    uintptr_t lo, offset;
    if (VirtualQuery(start, &m, sizeof(m)) != sizeof(m)) return 0;
    lo = (uintptr_t)m.BaseAddress;
    if ((uintptr_t)start < lo) return 0;
    offset = (uintptr_t)start - lo;
    return m.RegionSize >= 4 && offset <= m.RegionSize - 4 &&
           m.State == MEM_COMMIT && m.Protect == PAGE_READWRITE;
}
unsigned setup_snapshot(const void *flags, const void *push_slot, const void *body,
                        const unsigned char *expected, size_t count) {
    unsigned char actual[256];
    SIZE_T got = 0;
    unsigned bits = (unsigned)span_is_committed_rw(flags) |
                    ((unsigned)span_is_committed_rw(push_slot) << 1);
    if (count && count <= sizeof(actual) &&
        ReadProcessMemory(GetCurrentProcess(), body, actual, count, &got) &&
        got == count && memcmp(actual, expected, count) == 0) bits |= 4;
    return bits;
}
