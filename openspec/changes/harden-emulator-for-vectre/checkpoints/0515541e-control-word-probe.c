/* Compare only control words, applied to this process's own clean snapshots. */
#include <stdio.h>
#include <string.h>
#ifndef _M_IX86
#error x86 only
#endif
__declspec(align(16)) static unsigned char snapshot[512];
static void sweep(unsigned form) {
    unsigned short actual,a;
    __asm fninit
    if(form==0) { /* FLDCW needs no snapshot. */ }
    else if(form==1) { __asm fnstenv snapshot }
    else if(form==2) { __asm fnsave snapshot }
    else { __asm fxsave snapshot }
    for(unsigned i=0;i<65536;i++) {
        a=(unsigned short)i;
        memcpy(snapshot,&a,sizeof(a));
        if(form==0) { __asm fldcw a }
        else if(form==1) { __asm fldenv snapshot }
        else if(form==2) { __asm frstor snapshot }
        else { __asm fxrstor snapshot }
        __asm fnstcw actual
        printf("%u %04x %04x\n",form,i,actual);
    }
    __asm fninit
}
int main(void) {
    for(unsigned f=0;f<4;f++) sweep(f);
    return 0;
}
