/* Reach C1 through ordinary arithmetic rather than a planted status word. */
#include <stdio.h>
#ifndef _M_IX86
#error x86 only
#endif
static const double values[4]={1.75,-1.75,1.25,-1.25};
int main(void) {
    for(int op=0;op<3;op++) for(int i=0;i<4;i++) {
        const double val=values[i];
        int rounded;
        unsigned short before,after;
        __asm fninit
        __asm fld val
        __asm fist rounded
        __asm fnstsw before
        if(op==0) { __asm fdecstp }
        else if(op==1) { __asm fincstp }
        else { __asm fnop }
        __asm fnstsw after
        __asm fninit
        printf("%d %d %d %04x %04x\n",op,i,rounded,before,after);
    }
    return 0;
}
