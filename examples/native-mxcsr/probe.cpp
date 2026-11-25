#include <cstdio>
#include <xmmintrin.h>
#include "remu64_mxcsr.hpp"

using guest_call = int (*)(unsigned, int);

// Never enter Rust with a foreign rounding, DAZ, FTZ or trap configuration.
// This check also makes the unguarded negative control safe to execute.
static int checked_call(guest_call call, unsigned rc, int error, unsigned& entry, unsigned& after) {
    entry = _mm_getcsr();
    if ((entry & ~0x3fu) != 0x1f80u) return -4;
    int ret = call(rc, error);
    after = _mm_getcsr();
    return ret;
}

extern "C" int native_probe(guest_call call) {
    const unsigned original = _mm_getcsr();
    const unsigned modes[] = {0x1f80, 0x1f84, 0xbf84, 0xdf90};
    int failed = 0;
    for (unsigned outside : modes) {
        for (int path = 0; path < 3; ++path) {
            const unsigned rc = path == 0 ? 0u : 2u;
            unsigned entry = 0, after = 0, nested = 0;
            int ret = -9;
            _mm_setcsr(outside);
            try {
                remu64_native::mxcsr_scope boundary;
                ret = checked_call(call, rc, path == 1, entry, after);
                if (path == 2) {
                    // Give the nested boundary a known sticky flag to restore,
                    // independent of whether the Rust implementation sets any.
                    _mm_setcsr(0x1fa4);
                    { remu64_native::mxcsr_scope inner;
                      if (_mm_getcsr() != 0x1f80) ++failed; }
                    nested = _mm_getcsr();
                    throw 7; // C++ only; the Rust callback has returned
                }
            } catch (int kind) {
                if (path != 2 || kind != 7) ++failed;
            }
            const unsigned restored = _mm_getcsr();
            _mm_setcsr(original); // restore before formatting or returning to Rust
            std::printf("caller=%04x path=%d guest_rc=%u entry=%04x after=%04x return=%d nested=%04x restored=%04x\n",
                        outside, path, rc, entry, after, ret, nested, restored);
            if (entry != 0x1f80 || restored != outside || ret != (path == 1 ? 23 : 0)
                || (path == 2 && nested != 0x1fa4)) ++failed;
        }
    }
    _mm_setcsr(original);
    return failed;
}
