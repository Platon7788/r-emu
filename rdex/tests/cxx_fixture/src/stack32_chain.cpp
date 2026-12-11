// The MSVC chain of the x86 call-stack witness (task x86-call-stack 1.4).
//
// Built by cl.exe for x86 at /O2, which implies /Oy: the frame pointer is
// omitted wherever the compiler can, so most of these functions keep no
// EBP frame and the EBP chain passes over them. The shapes a stack-height
// walker must survive are each one function:
//
//   m_entry   C++ try/catch (__EH_prolog3-style frame), a throw path
//   m_seh     __try/__except (the SEH4 frame and __SEH_prolog4)
//   m_switch  a jump table before the call (its cases are not followed)
//   m_alloca  _alloca: ESP unknown after it, EBP kept for the epilogue
//   m_stdcall frameless, __stdcall, locals: the callee pops its arguments
//   m_leaf    frameless, calls the park callback through a pointer
//
// `win32_fixture/stack32.rs` loads the DLL, and its worker calls
// `msvc_chain(park, n)`; `park` is the witness's own function that parks
// the thread, so the chain is on the stack while the witness walks it.
#include <malloc.h>

typedef void(__stdcall *park_fn)(int);

static volatile int sink;

extern "C" __declspec(noinline) int __stdcall m_leaf(park_fn park, int n) {
    volatile int local[4];
    local[n & 3] = n;
    park(local[n & 3] + 1);
    return local[n & 3] + sink;
}

extern "C" __declspec(noinline) int __stdcall m_stdcall(park_fn park, int n, int m) {
    int r = m_leaf(park, n + m);
    sink = r;
    return r * 3 + m;
}

extern "C" __declspec(noinline) int __cdecl m_alloca(park_fn park, int n) {
    volatile char *p = (volatile char *)_alloca((n & 15) * 16 + 16);
    p[n & 15] = (char)n;
    return m_stdcall(park, n + p[n & 15], n) + 1;
}

extern "C" __declspec(noinline) int __fastcall m_switch(park_fn park, int n) {
    int r;
    switch (n & 7) {
    case 0: r = m_alloca(park, n) + 10; break;
    case 1: r = m_alloca(park, n + 1) * 2; break;
    case 2: r = m_alloca(park, n - 1) ^ 5; break;
    case 3: r = m_alloca(park, n * 3) - 7; break;
    case 4: r = m_alloca(park, n) + sink; break;
    case 5: r = m_alloca(park, 5) | 1; break;
    case 6: r = m_alloca(park, n + 6) & 0xff; break;
    default: r = m_alloca(park, n) + 1; break;
    }
    sink = r;
    return r;
}

static int filter(int code) { return code == 0xE06D7363 ? 0 : 1; }

extern "C" __declspec(noinline) int m_seh(park_fn park, int n) {
    int r;
    __try {
        r = m_switch(park, n);
    } __except (filter(sink)) {
        r = -1;
    }
    return r;
}

extern "C" __declspec(noinline) int m_entry(park_fn park, int n) {
    try {
        int r = m_seh(park, n);
        if (r == 0x7fffffff)
            throw r;
        return r;
    } catch (int e) {
        return e - 1;
    }
}

// __cdecl, so the export is the plain name (stdcall would decorate it).
extern "C" __declspec(dllexport) int __cdecl msvc_chain(park_fn park, int n) {
    return m_entry(park, n) + 1;
}
