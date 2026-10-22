// rdex C++ fixture: the CRT helper roles C++ exception handling brings —
// task R22, compiled AT TEST TIME by the host's cl.exe (see ../mod.rs).
//
// A `/GS` buffer beside a C++ `try` gets, on x64, `__GSHandlerCheck_EH4`
// as its language handler under the default `__CxxFrameHandler4`, and
// `__GSHandlerCheck_EH` under `/d2FH4-` (`__CxxFrameHandler3`); both reach
// `__security_check_cookie` in the epilogue. A frame over a page beside the
// `try` calls the stack probe too. On x86 there is no GS handler: the same
// source gives the cookie check and the probe only.
//
// No header is included, on purpose (see crt_helpers.c).

#define EXPORT extern "C" __declspec(dllexport)
#define EXPORT_CXX __declspec(dllexport)

static volatile int sink;

static void touch(char* buffer, int length) {
    for (int i = 0; i < length; ++i) buffer[i] = static_cast<char>(i);
    sink = buffer[length - 1];
}

// C++ linkage on purpose: under /EHc an extern "C" function is assumed not
// to throw (C4297), and its callers would get no catch table.
EXPORT_CXX void crt_throw(int what) {
    if (what != 0) throw what;
}

// A `/GS` buffer beside a try: `__GSHandlerCheck_EH4` or `_EH`.
EXPORT int crt_eh_gs_buffer(int what) {
    char buffer[64];
    touch(buffer, sizeof buffer);
    try {
        crt_throw(what);
    } catch (int caught) {
        return buffer[caught & 63];
    }
    return buffer[0];
}

// A frame over a page with a `/GS` buffer beside a try: the probe, the
// cookie check and the GS handler in one function.
EXPORT int crt_eh_big_gs_frame(int what) {
    char buffer[0x2000];
    touch(buffer, sizeof buffer);
    try {
        crt_throw(what);
    } catch (int caught) {
        return buffer[caught & 0x1FFF];
    }
    return buffer[1];
}

extern "C" int __stdcall DllMain(void* instance, unsigned long reason, void* reserved) {
    (void)instance;
    (void)reason;
    (void)reserved;
    return 1;
}
