/* Each path loads only private x87 numeric state. Never issue a waiting
   x87 operation while an exception might be pending. Output is observations,
   not verdicts. Invoke from an x86 developer prompt. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <intrin.h>
#ifndef _M_IX86
#error x86 only
#endif
__declspec(align(64)) static unsigned char snapshot[1024], observed[32];
static void sweep(unsigned op) {
    unsigned short src,sw,raw,seen,first,last,saved,afcw;
    unsigned off=op<=1 || op==3 ? 4 : 2;
    __asm fninit
    __asm fld1
    if(op<2) { __asm fnstenv snapshot }
    else if(op==2) { __asm _emit 0x66 __asm fnstenv snapshot }
    else if(op==3) { __asm fnsave snapshot }
    else if(op==4) { __asm _emit 0x66 __asm fnsave snapshot }
    else if(op==5) { __asm fxsave snapshot }
    else { __asm mov eax,1 __asm xor edx,edx __asm xsave snapshot }
    __asm fninit
    for(unsigned mask=0;mask<64;mask++) for(unsigned flags=0;flags<64;flags++)
    for(unsigned extra=0;extra<8;extra++) {
        raw=(unsigned short)(0xffc0|mask);
        src=op==0?0x37f:raw;
        sw=(unsigned short)(0x7d00|flags|((extra&1)<<6)|((extra&2)<<6)|((extra&4)<<13));
        memcpy(snapshot,&src,2);memcpy(snapshot+off,&sw,2);
        if(op==0) { __asm fldenv snapshot __asm fldcw raw }
        else if(op==1) { __asm fldenv snapshot }
        else if(op==2) { __asm _emit 0x66 __asm fldenv snapshot }
        else if(op==3) { __asm frstor snapshot }
        else if(op==4) { __asm _emit 0x66 __asm frstor snapshot }
        else if(op==5) { __asm fxrstor snapshot }
        else { __asm mov eax,1 __asm xor edx,edx __asm xrstor snapshot }
        __asm fnstsw first
        __asm fnstcw seen
        __asm fnstenv observed
        __asm fnstsw last
        __asm fnstcw afcw
        __asm fninit
        memcpy(&saved,observed+4,2);
        printf("%04x %04x %04x %04x %04x\n",seen,first,saved,last,afcw);
    }
}
int main(void) {
    int cpu[4];__cpuid(cpu,1);
    if(!(cpu[2]&(1<<27)) || !(_xgetbv(0)&1)) return 77;
    for(unsigned op=0;op<7;op++)sweep(op);
    return 0;
}
