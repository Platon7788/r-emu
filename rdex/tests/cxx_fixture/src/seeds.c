/* rdex C fixture: every kind of function *seed* a PE carries outside its
 * exports — compiled AT TEST TIME by the host's cl.exe (x64 and x86, /GS
 * /guard:cf, and /guard:xfg /guard:ehcont on x64 where the linker accepts
 * them — LNK1246 refuses /GUARD:XFG for x86) — see ../mod.rs, audit
 * decisions D2 and D9, and wave 6 Task 2.
 *
 * What this source puts in the binary, and which table each lands in:
 *
 *  - two TLS callbacks in `.CRT$XLB`/`.CRT$XLC`, so `IMAGE_TLS_DIRECTORY`'s
 *    `AddressOfCallBacks` names a two-entry array; each counts how often the
 *    loader called it and with which reason, and `seeds_tls_hits` reports the
 *    counts — so a host that really loaded the DLL proves it dispatched over
 *    the same array the reader walks;
 *  - three address-taken functions in `seeds_dispatch_table`, so the linker
 *    lists them in `GuardCFFunctionTable` (and, under /guard:xfg, gives each
 *    an XFG hash in the eight bytes before its first instruction and sets
 *    IMAGE_GUARD_FLAG_FID_XFG on its entry); `seeds_call_indirect` is the
 *    guarded indirect call that makes the module a CFG/XFG caller;
 *  - a `setjmp` whose `longjmp` return lands in `GuardLongJumpTargetTable`
 *    (`/guard:cf` records every setjmp return address there);
 *  - an `__except` whose landing pad is an EH continuation target on x64
 *    under /guard:ehcont (`GuardEHContinuationTable`);
 *  - an address-taken *import* (`seeds_take_import` stores an imported
 *    function's address), so `GuardAddressTakenIatEntryTable` names its IAT
 *    slot;
 *  - `__declspec(thread)` data, which is what makes the TLS directory exist
 *    at all.
 *
 * `<setjmp.h>` is included because `_setjmp` is an intrinsic the compiler
 * refuses to declare by hand; the builder's compiler environment carries the
 * UCRT include path (`cc::windows_registry::find_tool` sets INCLUDE), so the
 * include costs nothing the other fixtures do not already pay for LIB.
 */

#include <setjmp.h>

#define EXPORT __declspec(dllexport)

unsigned long __cdecl _exception_code(void);
#define EXCEPTION_EXECUTE_HANDLER 1

/* ---- TLS: data and two callbacks ------------------------------------- */

__declspec(thread) int seeds_tls_value = 5;

static volatile long seeds_tls_hits_a[4];
static volatile long seeds_tls_hits_b[4];

static void __stdcall seeds_tls_callback_a(void* instance, unsigned long reason, void* reserved) {
    (void)instance;
    (void)reserved;
    if (reason < 4) seeds_tls_hits_a[reason] += 1;
}

static void __stdcall seeds_tls_callback_b(void* instance, unsigned long reason, void* reserved) {
    (void)instance;
    (void)reserved;
    if (reason < 4) seeds_tls_hits_b[reason] += 1;
}

typedef void(__stdcall* seeds_tls_callback_t)(void*, unsigned long, void*);

#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:seeds_tls_slot_a")
#pragma comment(linker, "/INCLUDE:seeds_tls_slot_b")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_seeds_tls_slot_a")
#pragma comment(linker, "/INCLUDE:_seeds_tls_slot_b")
#endif

#pragma const_seg(".CRT$XLB")
extern const seeds_tls_callback_t seeds_tls_slot_a = seeds_tls_callback_a;
#pragma const_seg(".CRT$XLC")
extern const seeds_tls_callback_t seeds_tls_slot_b = seeds_tls_callback_b;
#pragma const_seg()

/* `out[0..4]` = callback A's count per reason, `out[4..8]` = callback B's. */
EXPORT int seeds_tls_hits(long* out) {
    int i;
    for (i = 0; i < 4; ++i) {
        out[i] = seeds_tls_hits_a[i];
        out[4 + i] = seeds_tls_hits_b[i];
    }
    return seeds_tls_value;
}

/* ---- Address-taken functions: the CFG table and XFG hashes ----------- */

static int seeds_target_one(int x) { return x + 1; }
static int seeds_target_two(int x) { return x * 2; }
static int seeds_target_three(int x) { return x - 3; }

typedef int (*seeds_fn)(int);

EXPORT seeds_fn seeds_dispatch_table[3] = {
    seeds_target_one,
    seeds_target_two,
    seeds_target_three,
};

/* The guarded indirect call. */
EXPORT int seeds_call_indirect(int index, int arg) {
    return seeds_dispatch_table[index & 3 ? (index & 3) - 1 : 0](arg);
}

/* ---- An address-taken import: GuardAddressTakenIatEntryTable ---------- */

__declspec(dllimport) unsigned long __stdcall GetCurrentProcessId(void);

EXPORT void* seeds_take_import(void) {
    return (void*)&GetCurrentProcessId;
}

/* ---- setjmp/longjmp: GuardLongJumpTargetTable ------------------------- */

static jmp_buf seeds_jump;

static void seeds_leap(int value) {
    longjmp(seeds_jump, value);
}

EXPORT int seeds_longjmp(int value) {
    int landed = setjmp(seeds_jump);
    if (landed != 0) return landed + 100;
    seeds_leap(value);
    return -1;
}

/* ---- An __except landing pad: GuardEHContinuationTable ---------------- */

EXPORT int seeds_except(volatile int* pointer) {
    __try {
        return *pointer;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -7;
    }
}

int __stdcall DllMain(void* instance, unsigned long reason, void* reserved) {
    (void)instance;
    (void)reason;
    (void)reserved;
    return 1;
}
