/* rdex C fixture for X86-NOCF-D2 rule (c): one __try/__except, compiled AT
 * TEST TIME (x86, clang-cl /Od, without /guard:cf) by
 * tests/x86_nocf_witness.rs. clang-cl registers a header-less scope table;
 * its handler is a label of the function, its filter an outlined function.
 * No header is included, as in seh.c.
 */

#define EXPORT __declspec(dllexport)

unsigned long __cdecl _exception_code(void);

__declspec(noinline) static int pick(unsigned long code) {
    return code == 0xC0000005UL ? 1 : 0;
}

/* A call in the __try: without /EHa clang-cl keeps a __try only around
 * code that can throw, which a call can. */
__declspec(noinline) static int load(volatile int *p) {
    return *p;
}

EXPORT int nocf_except(volatile int *p) {
    int r;
    __try {
        r = load(p);
    } __except (pick(_exception_code())) {
        r = -1;
    }
    return r;
}
