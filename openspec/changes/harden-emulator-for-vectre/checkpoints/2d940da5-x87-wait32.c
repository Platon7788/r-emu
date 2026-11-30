/* Ordinary x86 user-mode observation of a fixed, private numeric x87 state.
   The SEH handler only records the result; it never edits a thread context. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#ifndef _M_IX86
#error build for x86
#endif
static __declspec(align(16)) unsigned char state[108], output[108];
static DWORD sample(int op, int masked) {
    unsigned short cw=(unsigned short)(masked ? 0x37f : 0x37e), sw=1, observed=0;
    DWORD result=0;
    __asm fninit
    __asm fnstenv state
    memcpy(state,&cw,2);
    memcpy(state+4,&sw,2);
    __try {
        __asm fldenv state
        switch(op) {
        case 0: __asm fwait
            break;
        case 1: __asm fld1
            break;
        case 2: __asm fldcw cw
            break;
        case 3: __asm fnstcw observed
            break;
        case 4: __asm fnstenv output
            break;
        case 5: __asm fninit
            break;
        case 6: __asm fnclex
            break;
        case 7: __asm fnop
            break;
        case 8: __asm fldenv state
            break;
        case 10: __asm _emit 0xd9 __asm _emit 0xd8
            break;
        case 11: __asm _emit 0xdf __asm _emit 0xc0
            break;
        case 12: __asm _emit 0xdb __asm _emit 0xe0
            break;
        case 13: __asm _emit 0xdb __asm _emit 0xe1
            break;
        case 14: __asm _emit 0xdb __asm _emit 0xe4
            break;
        case 15: __asm frstor state
            break;
        case 16: __asm fnsave output
            break;
        case 9: __asm fnstsw observed
            break;
        }
        __asm fninit
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        result=GetExceptionCode();
        __asm fninit
    }
    return result;
}
int main(void) {
    for(int masked=0;masked<2;masked++)
        for(int op=0;op<17;op++)
            printf("%d %d %08lx\n",masked,op,sample(op,masked));
    return 0;
}
