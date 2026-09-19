/* rdex C fixture: structured exception handling of every shape MSVC emits,
 * compiled AT TEST TIME by the host's cl.exe (x64 and x86, /GS, /Od and /O2)
 * — see ../mod.rs and audit decision D2.
 *
 * On x64 every function with a `__try` gets a `__C_specific_handler` (or,
 * with /GS and a local buffer, `__GSHandlerCheck_SEH`) and a `SCOPE_TABLE`;
 * on x86 the same source gets an `_except_handler4` registration on the
 * FS:[0] chain with a scope table indexed by `TryLevel`. Both are what the
 * SEH readers of later tasks are held to.
 *
 * No header is included, on purpose: `__try`/`__except`/`__finally` are
 * keywords and the intrinsics below are declared by hand, so the compile
 * needs no SDK include path and takes well under a second.
 */

#define EXPORT __declspec(dllexport)

unsigned long __cdecl _exception_code(void);
void* __cdecl _exception_info(void);
int __cdecl _abnormal_termination(void);

#define EXCEPTION_EXECUTE_HANDLER 1
#define EXCEPTION_CONTINUE_SEARCH 0
#define EXCEPTION_CONTINUE_EXECUTION (-1)
#define STATUS_ACCESS_VIOLATION 0xC0000005L
#define STATUS_INTEGER_DIVIDE_BY_ZERO 0xC0000094L

/* Something the optimiser cannot fold: every faulting read goes through a
 * volatile pointer the caller supplies. */
static volatile int sink;

static void touch_buffer(char* buffer, int length) {
    int i;
    for (i = 0; i < length; ++i) buffer[i] = (char)i;
    sink = buffer[length - 1];
}

/* 1. The simplest shape: one __try, one __except with a constant filter. */
EXPORT int seh_simple(volatile int* pointer) {
    __try {
        return *pointer;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

/* 2. A filter that inspects the code, so the filter is a real function
 *    (the scope table's `HandlerAddress` is a filter funclet). */
EXPORT int seh_filtered(volatile int* pointer, int divisor) {
    __try {
        return *pointer / divisor;
    } __except (_exception_code() == STATUS_INTEGER_DIVIDE_BY_ZERO
                    ? EXCEPTION_EXECUTE_HANDLER
                    : EXCEPTION_CONTINUE_SEARCH) {
        return -2;
    }
}

/* 3. __finally: a termination handler — `JumpTarget` = 0 in the scope
 *    table marks it, and `HandlerAddress` is the finally funclet
 *    (`seh_finally$fin$0`); measured 2026-09-19, the first draft of this
 *    comment had the two fields the other way round. */
EXPORT int seh_finally(volatile int* pointer, int* ran_finally) {
    int result = 0;
    __try {
        result = *pointer;
    } __finally {
        *ran_finally = _abnormal_termination() ? 2 : 1;
    }
    return result;
}

/* 4. Nested: an inner __try/__except inside an outer __try/__finally, so
 *    the scope table has entries at two nesting levels (x86: TryLevel 0
 *    and 1). */
EXPORT int seh_nested(volatile int* pointer, int* trace) {
    int result = 0;
    __try {
        trace[0] = 1;
        __try {
            result = *pointer;
            trace[1] = 2;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            trace[1] = -2;
            result = -3;
        }
        trace[2] = 3;
    } __finally {
        trace[3] = 4;
    }
    return result;
}

/* 5. /GS: a local buffer, so the function gets a security cookie and the
 *    handler becomes `__GSHandlerCheck_SEH` on x64 — the GS_HANDLER_DATA
 *    decision D8 names, which *follows* the scope table in the handler
 *    data (measured 2026-09-19: Count, the record, then 0x61; the brief
 *    called it a prefix). */
EXPORT int seh_with_gs_buffer(volatile int* pointer) {
    char buffer[64];
    touch_buffer(buffer, sizeof buffer);
    __try {
        return *pointer + buffer[3];
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -4 + buffer[5];
    }
}

/* 6. Continue-execution filter: the fault is *resumed*, not handled. The
 *    filter answers EXCEPTION_CONTINUE_EXECUTION after repairing the
 *    pointer through a global. */
static volatile int repaired = 77;

static int repair_filter(volatile int** slot) {
    *slot = &repaired;
    return EXCEPTION_CONTINUE_EXECUTION;
}

EXPORT int seh_continue(volatile int* pointer) {
    volatile int* slot = pointer;
    int attempts = 0;
    __try {
        for (;;) {
            ++attempts;
            if (attempts > 3) return -5;
            return *slot + attempts;
        }
    } __except (repair_filter(&slot)) {
        return -6;
    }
}

/* 7. Two sequential __try blocks in one function, so the scope table has
 *    two entries at the same level with disjoint ranges. */
EXPORT int seh_two_blocks(volatile int* first, volatile int* second) {
    int result = 0;
    __try {
        result += *first;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        result += 1000;
    }
    __try {
        result += *second;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        result += 2000;
    }
    return result;
}

/* 8. A leaf with /GS and *no* __try: the plain `__GSHandlerCheck`
 *    handler, whose handler data is the cookie offset alone. */
EXPORT int seh_gs_only(int n) {
    char buffer[128];
    touch_buffer(buffer, sizeof buffer);
    return buffer[n & 127];
}

/* 9. /GS with an over-aligned local and a __try: the frame base is
 *    realigned (`and rsp, -32`), so the GS_HANDLER_DATA after the scope
 *    table carries HasAlignment with AlignedBaseOffset and Alignment — the
 *    12-byte shape (wave 6 task 2 fix round 1, L8). */
EXPORT int seh_aligned_gs(volatile int* pointer) {
    __declspec(align(32)) char buffer[64];
    touch_buffer(buffer, sizeof buffer);
    __try {
        return *pointer + buffer[7];
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -8 + buffer[9];
    }
}

int __stdcall DllMain(void* instance, unsigned long reason, void* reserved) {
    (void)instance;
    (void)reason;
    (void)reserved;
    return 1;
}
