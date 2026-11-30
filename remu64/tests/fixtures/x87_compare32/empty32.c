/* Fixed PE32 masked x87 compare with stale register values under empty tags.
   Only the occupancy, TOP and one of four compiled mnemonics vary. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#if !defined(_M_IX86)
#error Build for x86.
#endif
static void observe(unsigned form, unsigned rotate, unsigned empty) {
    unsigned short before, after, tags;
    unsigned flags;
    unsigned char env[28];
    __asm {
        fninit
        fld1
        fld1
        fld1
        fld1
        fld1
        fld1
        fld1
        fld1
    }
    for (unsigned i=0; i<rotate; ++i) { __asm fincstp }
    __asm {
        fchs
    }
    if (empty&1) { __asm ffree st(0) }
    if (empty&2) { __asm ffree st(3) }
    if (empty&4) { __asm ffree st(1) }
    __asm fxam
    __asm fnstsw before
#define DIRTY __asm mov al, 7fh __asm add al, 1 __asm stc
    switch (form) {
    case 0: DIRTY __asm _emit 0xdb __asm _emit 0xf3
        break;
    case 1: DIRTY __asm _emit 0xdf __asm _emit 0xf3
        break;
    case 2: DIRTY __asm _emit 0xdb __asm _emit 0xeb
        break;
    default: DIRTY __asm _emit 0xdf __asm _emit 0xeb
        break;
    }
    __asm {
        pushfd
        pop edx
        mov flags,edx
        fnstsw after
        lea edx,env
        fnstenv [edx]
        fninit
    }
    memcpy(&tags,env+8,sizeof(tags));
    printf("%u %u %u %04x %04x %04x %04x\n",form,rotate,empty,(unsigned)before,(unsigned)after,flags&0x8d5u,(unsigned)tags);
}
int main(void) {
    for(unsigned f=0;f<4;++f)
        for(unsigned t=0;t<8;++t)
            for(unsigned e=0;e<8;++e) observe(f,t,e);
    return 0;
}
