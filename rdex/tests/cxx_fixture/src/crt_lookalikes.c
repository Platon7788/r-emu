/* rdex C fixture: bodies that look like CRT helpers and do not behave like
 * them, and one that behaves like one under another name — task R22,
 * compiled AT TEST TIME by the host's cl.exe (see ../mod.rs).
 *
 * The oracle (`tests/crt_helpers_oracle.rs`) asks rdex to certify each
 * lookalike as the role it imitates and requires a coded refusal, and
 * requires that neither pass reports any of them as a helper:
 *
 * - `lookalike_ret_only`: returns at once (a probe that probes nothing);
 * - `lookalike_memset`: a store loop over memory the caller names, not
 *   over the stack's pages in descending order;
 * - `lookalike_probe_no_move` (x86): touches the pages below esp and
 *   returns with esp unchanged — the alloca probe's reads without its move;
 * - `lookalike_cookie_check`: takes the cookie, stores it in a global and
 *   always returns (refused on the matching run, where the store stops it);
 * - `lookalike_cookie_compare`: compares the cookie with the global the
 *   check reads and returns the answer, writing nothing, so it returns on
 *   the matching run as a check does and only the mismatched run, which
 *   returns to its caller, tells it apart;
 * - `lookalike_cookie_spin`: returns on a match and spins on a mismatch
 *   (`jmp $`, inside its own body): the mismatched run never leaves the
 *   body and ends at the step budget, which certifies nothing (PE0335).
 *
 * `rdex_hand_stack_probe` (x86) is the other side: MinGW's `___chkstk_ms`
 * algorithm written by hand, a balanced probe that preserves eax and ecx.
 * It plays the `StackProbe` role under a name no table knows, and the
 * oracle pins it as an instance of that role. MSVC x86 has no balanced
 * probe of its own, so this is the role's only x86 instance in the matrix.
 * (On x64 cl.exe has no inline assembler, so the hand probe and the
 * anchor-shaped callers below are x86 only.)
 *
 * The x86 callers call each body in the anchor shape (`mov eax,N; call X`),
 * so a blind pass is proposed every one of them.
 */

#define EXPORT __declspec(dllexport)

static volatile int sink;

EXPORT void lookalike_ret_only(void) {
}

EXPORT void lookalike_memset(volatile char* pointer, int length) {
    while (length-- > 0) *pointer++ = 0;
}

#ifdef _WIN64
EXPORT void lookalike_cookie_check(unsigned __int64 cookie) {
    sink = (int)cookie;
}
#else
EXPORT void __fastcall lookalike_cookie_check(unsigned int cookie) {
    sink = (int)cookie;
}
#endif

/* The CRT's cookie, the global `__security_check_cookie` compares with. */
#ifdef _WIN64
extern unsigned __int64 __security_cookie;

EXPORT int lookalike_cookie_compare(unsigned __int64 cookie) {
    return cookie == __security_cookie ? 0 : -1;
}
#else
extern unsigned int __security_cookie;

EXPORT int __fastcall lookalike_cookie_compare(unsigned int cookie) {
    return cookie == __security_cookie ? 0 : -1;
}
#endif

#ifdef _WIN64
EXPORT void lookalike_cookie_spin(unsigned __int64 cookie) {
    if (cookie != __security_cookie) {
        for (;;) {
        }
    }
}
#else
EXPORT void __fastcall lookalike_cookie_spin(unsigned int cookie) {
    if (cookie != __security_cookie) {
        for (;;) {
        }
    }
}
#endif

#ifdef _M_IX86
EXPORT __declspec(naked) void lookalike_probe_no_move(void) {
    __asm {
        push ecx
        lea ecx, [esp + 8]
    probe_page:
        sub ecx, 0x1000
        test dword ptr [ecx], eax
        sub eax, 0x1000
        cmp eax, 0x1000
        jae probe_page
        pop ecx
        ret
    }
}

EXPORT __declspec(naked) void rdex_hand_stack_probe(void) {
    __asm {
        push ecx
        push eax
        cmp eax, 0x1000
        lea ecx, [esp + 12]
        jb last_page
    next_page:
        sub ecx, 0x1000
        or dword ptr [ecx], 0
        sub eax, 0x1000
        cmp eax, 0x1000
        ja next_page
    last_page:
        sub ecx, eax
        or dword ptr [ecx], 0
        pop eax
        pop ecx
        ret
    }
}

EXPORT __declspec(naked) void lookalike_calls_hand_probe(void) {
    __asm {
        push ebp
        mov ebp, esp
        mov eax, 0x3000
        call rdex_hand_stack_probe
        sub esp, eax
        mov esp, ebp
        pop ebp
        ret
    }
}

EXPORT __declspec(naked) void lookalike_calls_ret_only(void) {
    __asm {
        push ebp
        mov ebp, esp
        mov eax, 0x2000
        call lookalike_ret_only
        mov esp, ebp
        pop ebp
        ret
    }
}

EXPORT __declspec(naked) void lookalike_calls_probe_no_move(void) {
    __asm {
        push ebp
        mov ebp, esp
        mov eax, 0x2000
        call lookalike_probe_no_move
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
