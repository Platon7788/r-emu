/* Fixed, masked, PE32 numerical witness for TOP rotation and C1. */
#include <stdio.h>
#include <string.h>
#ifndef _M_IX86
#error x86 only
#endif
static unsigned char env28[28];
int main(void) {
    unsigned short src,sw;
    __asm fninit
    __asm fnstenv env28
    for(unsigned op=0;op<3;op++) for(unsigned top=0;top<8;top++)
    for(unsigned cc=0;cc<16;cc++) for(unsigned flags=0;flags<64;flags++) {
        src=(unsigned short)((top<<11)|((cc&7)<<8)|((cc&8)<<11)|flags);
        memcpy(env28+4,&src,2);
        __asm fldenv env28
        if(op==0) { __asm fdecstp }
        else if(op==1) { __asm fincstp }
        else { __asm fnop }
        __asm fnstsw sw
        printf("%u %04x %04x\n",op,src,sw);
    }
    __asm fninit
    return 0;
}
