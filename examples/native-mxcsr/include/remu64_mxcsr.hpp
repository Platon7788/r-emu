#pragma once

#if !defined(_M_X64)
#error This embedding helper is for MSVC-compatible x64 native callers.
#endif
#include <xmmintrin.h>

namespace remu64_native {
// Stack-local, on the calling thread. Establish the Rust SSE environment
// BEFORE entering Rust; restore every caller status/control bit on return.
class mxcsr_scope final {
    unsigned saved_;
public:
    mxcsr_scope() noexcept : saved_(_mm_getcsr()) { _mm_setcsr(0x1f80u); }
    ~mxcsr_scope() noexcept { _mm_setcsr(saved_); }
    mxcsr_scope(const mxcsr_scope&) = delete;
    mxcsr_scope& operator=(const mxcsr_scope&) = delete;
};
} // namespace remu64_native
