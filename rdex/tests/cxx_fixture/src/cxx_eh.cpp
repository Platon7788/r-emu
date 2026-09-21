// rdex C++ fixture: every C++ EH shape the FuncInfo reader has to decode,
// compiled AT TEST TIME by the host's own cl.exe — wave 6 task 3 (VectRE
// item 10b). `hierarchy.cpp` carries the typed catches, the catch(...) and
// the nested try with a rethrow; this file carries the shapes that file did
// not need: a `/GS` buffer beside a try (the `__GSHandlerCheck_EH4` /
// `__GSHandlerCheck_EH` wrappers), a try inside a catch (a catch funclet
// with a FuncInfo of its own — `isCatch` with `dispFrame` under FH4), locals
// with destructors and no try at all (an unwind map with real actions and
// no try block), a catch by pointer, a `noexcept` function (the `NoExcept`
// header flag), and a function with both a `__try` and a C++ `try` —
// which MSVC refuses (C2712: cannot use __try in functions that require
// object unwinding), so that shape does not exist and is not here.
//
// It is a separate file rather than an extension of `hierarchy.cpp` so
// that the RTTI class list in ../mod.rs stays what it is (nothing here is
// polymorphic or thrown by a type `hierarchy.cpp` does not already throw)
// and the cached builds of the other oracles are not invalidated.
//
// Built with `/EHsc` alone the handler is `__CxxFrameHandler4`; with
// `/d2FH4-` it is `__CxxFrameHandler3` (cl.exe 14.44, 14.51 and 14.52 all
// honour the switch, measured 2026-09-19). The x86 build has no `.pdata`:
// each function's `__ehhandler$` thunk does `mov eax, <FuncInfo>` and jumps
// to `___CxxFrameHandler3`, and the FuncInfo holds absolute pointers.

#define EXPORT extern "C" __declspec(dllexport)
#define EXPORT_CXX __declspec(dllexport)

namespace rdex_eh {

// Thrown; gets a type descriptor (`.?AUPayload@rdex_eh@@`).
struct Payload {
    int code;
};

// Not thrown, not polymorphic: no RTTI, only a destructor the unwind map
// has to run.
struct Guard {
    int* counter;
    explicit Guard(int* c) : counter(c) {}
    ~Guard() { ++*counter; }
};

}  // namespace rdex_eh

using namespace rdex_eh;

// C++ linkage on purpose: under /EHc an extern "C" function is assumed not
// to throw (C4297), and its callers would get no catch table.
EXPORT_CXX void eh_throw(int what) {
    if (what == 1) throw Payload{1};
    if (what == 2) throw 2;
    throw new Payload{what};
}

// A `/GS` buffer beside a try: the handler is `__GSHandlerCheck_EH4`
// (FH4) or `__GSHandlerCheck_EH` (FH3) and the handler data is the FuncInfo
// RVA and then the GS_HANDLER_DATA.
EXPORT int eh_catch_with_gs_buffer(int what) {
    char buffer[64];
    buffer[0] = static_cast<char>(what);
    try {
        eh_throw(what);
    } catch (const Payload& payload) {
        return buffer[0] + payload.code;
    }
    return 0;
}

// A try inside a catch: the outer catch funclet has states of its own, so
// under FH4 it gets a FuncInfo with `isCatch` set and a `dispFrame`.
EXPORT int eh_try_in_catch(int what) {
    try {
        eh_throw(what);
    } catch (...) {
        try {
            eh_throw(what + 1);
        } catch (int value) {
            return 600 + value;
        }
        return -3;
    }
    return 0;
}

// Locals with destructors and no try: an unwind map whose entries carry
// actions (the destructor calls), and no try-block map at all. C++ linkage
// is load-bearing here, measured 2026-09-19 on cl.exe 14.51: under `/EHsc`
// an `extern "C"` function with destructors and no `try` gets **no**
// handler at all (`Unwind flags: None`), while the same body with C++
// linkage gets `__CxxFrameHandler4` — a `try` forces the handler either
// way, which is why `hierarchy.cpp`'s `extern "C"` catchers have one.
EXPORT_CXX int eh_unwind_actions(int what, int* counter) {
    Guard outer(counter);
    {
        Guard inner(counter);
        eh_throw(what);
    }
    return 0;
}

// Catch by pointer: the type descriptor is the pointee's.
EXPORT int eh_catch_pointer(int what) {
    try {
        eh_throw(what);
    } catch (Payload* payload) {
        int code = payload->code;
        delete payload;
        return 700 + code;
    }
    return 0;
}

// A constructor whose body throws after a member with a destructor has been
// built: the partially-constructed member is destroyed through a *pointer*
// held in a frame slot rather than through the slot itself. This is the only
// shape found on this host that makes `cl.exe` emit an `UnwindMapEntry4` of
// type `DtorWithPtrToObj` (type 2) — measured 2026-09-21 at `/O2`, where
// `dumpbin` prints `Dtor with Object Pointer:` for it; at `/Od` the same
// source gives a plain `Dtor RVA`. Without it that decoder branch has no
// host evidence at all (fix round 1, H3).
struct Partial {
    Guard guard;
    int* counter;
    explicit Partial(int* c) : guard(c), counter(c) {
        if (*c == 7) throw Payload{7};
    }
    ~Partial() { ++*counter; }
};

EXPORT_CXX int eh_partially_constructed(int* counter) {
    Partial partial(counter);
    return partial.counter ? 1 : 0;
}

// noexcept: the `NoExcept` header flag (FH4) / `FI_EHNOEXCEPT_FLAG` (FH3),
// with a destructor to run so the function has states at all.
EXPORT_CXX int eh_noexcept(int what, int* counter) noexcept {
    Guard guard(counter);
    if (what > 100) eh_throw(what);
    return what;
}

extern "C" int __stdcall DllMain(void*, unsigned long, void*) {
    return 1;
}
