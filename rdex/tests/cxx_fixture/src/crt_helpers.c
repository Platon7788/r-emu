/* rdex C fixture: every statically linked CRT helper role, called by
 * construction — task R22 (CRT helpers by role and behaviour), compiled AT
 * TEST TIME by the host's cl.exe (x64 and x86) under the flag matrix of
 * `tests/crt_helpers_oracle.rs` — see ../mod.rs and audit decision D2.
 *
 * What each function makes the compiler emit (the PDB beside the DLL names
 * the helper, which is the oracle's ground truth):
 *
 * - a frame over a page: x64 `mov eax,N; call __chkstk; sub rsp,rax`, x86
 *   `mov eax,N; call __chkstk` (the probe moves esp itself);
 * - a `/GS` buffer: `__security_check_cookie` in the epilogue, which reaches
 *   `__report_gsfailure` on a mismatch, and on x64 the `__GSHandlerCheck`
 *   language handler; with a `__try`, `__GSHandlerCheck_SEH`;
 * - `_alloca` of a variable size: x86 `_alloca_probe_16` with the size
 *   computed into eax (no immediate: the oracle's "called, not anchored"),
 *   x64 `__chkstk` with no immediate;
 * - `_alloca` of a constant size over a page;
 * - x86 only, by hand in the anchor shapes: `_alloca_probe`, `_alloca_probe_8`
 *   and `_alloca_probe_16` called as `mov eax,N; call X`, because the
 *   compiler picks one alignment and the role table has three.
 *
 * Under `/GS-` the cookie helpers are absent (an empty answer, not a miss);
 * under `/Gs0` every frame is probed (the small-N anchor); under
 * `/INCREMENTAL` calls go through `jmp` thunks.
 *
 * No header is included, on purpose: `_alloca` is an intrinsic declared by
 * hand, so the compile needs no SDK include path.
 */

#define EXPORT __declspec(dllexport)

#ifdef _WIN64
typedef unsigned __int64 rdex_size;
#else
typedef unsigned int rdex_size;
#endif

void* __cdecl _alloca(rdex_size size);

#define EXCEPTION_EXECUTE_HANDLER 1

/* Something the optimiser cannot fold away. */
static volatile int sink;

static void touch(volatile char* buffer, int length) {
    int i;
    for (i = 0; i < length; ++i) buffer[i] = (char)i;
    sink = buffer[length - 1];
}

/* 1. A frame over a page, no /GS buffer (an int array is not one): the
 *    probe alone. */
EXPORT int crt_big_frame(int i) {
    volatile int words[0xC00];
    words[i & 0xBFF] = i;
    words[(i * 7) & 0xBFF] = i + 1;
    return words[(i * 3) & 0xBFF];
}

/* 2. A /GS buffer in a small frame: the cookie check, and on x64 the plain
 *    `__GSHandlerCheck` handler. */
EXPORT int crt_gs_buffer(int n) {
    char buffer[64];
    touch(buffer, sizeof buffer);
    return buffer[n & 63];
}

/* 3. Both: a /GS buffer in a frame over a page. */
EXPORT int crt_big_gs_frame(int n) {
    char buffer[0x2000];
    touch(buffer, sizeof buffer);
    return buffer[n & 0x1FFF];
}

/* 4. A /GS buffer and a __try: `__GSHandlerCheck_SEH` on x64. */
EXPORT int crt_gs_seh(volatile int* pointer) {
    char buffer[64];
    touch(buffer, sizeof buffer);
    __try {
        return *pointer + buffer[5];
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1 + buffer[7];
    }
}

/* 5. _alloca of a variable size: the probe with a computed size. */
EXPORT int crt_alloca_variable(int n) {
    volatile char* p;
    if (n < 1) n = 1;
    p = (volatile char*)_alloca((rdex_size)n);
    touch(p, n);
    return p[n - 1];
}

/* 6. _alloca of a constant size over a page. */
EXPORT int crt_alloca_constant(int i) {
    volatile char* p = (volatile char*)_alloca(0x2000);
    touch(p, 0x2000);
    return p[i & 0x1FFF];
}

#ifdef _M_IX86
/* 7. x86 only: each probe called by hand in the anchor shape, inside an
 *    ebp frame that the epilogue restores whatever the probe did to esp. */
void __cdecl _alloca_probe(void);
void __cdecl _alloca_probe_8(void);
void __cdecl _alloca_probe_16(void);

EXPORT __declspec(naked) void crt_calls_alloca_probe(void) {
    __asm {
        push ebp
        mov ebp, esp
        mov eax, 0x2000
        call _alloca_probe
        mov esp, ebp
        pop ebp
        ret
    }
}

EXPORT __declspec(naked) void crt_calls_alloca_probe_8(void) {
    __asm {
        push ebp
        mov ebp, esp
        mov eax, 0x2004
        call _alloca_probe_8
        mov esp, ebp
        pop ebp
        ret
    }
}

EXPORT __declspec(naked) void crt_calls_alloca_probe_16(void) {
    __asm {
        push ebp
        mov ebp, esp
        mov eax, 0x2008
        call _alloca_probe_16
        mov esp, ebp
        pop ebp
        ret
    }
}
#endif

int __stdcall DllMain(void* instance, unsigned long reason, void* reserved) {
    (void)instance;
    (void)reason;
    (void)reserved;
    return 1;
}
