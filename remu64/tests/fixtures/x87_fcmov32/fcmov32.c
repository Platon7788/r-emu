/* Compile in an x86 MSVC developer prompt. Fixed instructions and inputs only. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#ifndef _M_IX86
#error x86 only
#endif
static void observe(unsigned form, unsigned f, unsigned t, unsigned mask, unsigned im) {
    unsigned short cw=(unsigned short)(0x037e|im), before, status, tags;
    unsigned flags;
    unsigned char want=(unsigned char)((f&1)|((f&2)<<1)|((f&4)<<4));
    unsigned char image[108];
    /* 1 + 2^-63, not representable even as binary64. */
    static const unsigned char precise[10] = {1,0,0,0,0,0,0,0x80,0xff,0x3f};
    /* Distinct low significand bits detect a partial ST(i) copy even
       when the high significand and exponent are equal. */
    static const unsigned char initial_top[10] = {2,0,0,0,0,0,0,0x80,0xff,0x3f};
    __asm {
        fninit
        fld tbyte ptr [precise]
        fld tbyte ptr [precise]
        fld tbyte ptr [precise]
        fld tbyte ptr [precise]
        fld tbyte ptr [precise]
        fld tbyte ptr [precise]
        fld tbyte ptr [precise]
        fld tbyte ptr [precise]
    }
    for(unsigned i=0;i<t;++i){ __asm fincstp }
    __asm fstp st(0)
    __asm fld tbyte ptr [initial_top]
    __asm fchs
    if(mask&1){ __asm ffree st(0) }
    if(mask&2){ __asm ffree st(3) }
    __asm fxam
    __asm fnstsw before
    __asm fldcw cw
#define FLAGS __asm xor eax,eax __asm mov ah,want __asm sahf
    switch(form) {
    case 0: FLAGS __asm fcmovb st(0),st(3)
        break;
    case 1: FLAGS __asm fcmovnb st(0),st(3)
        break;
    case 2: FLAGS __asm fcmove st(0),st(3)
        break;
    case 3: FLAGS __asm fcmovne st(0),st(3)
        break;
    case 4: FLAGS __asm fcmovbe st(0),st(3)
        break;
    case 5: FLAGS __asm fcmovnbe st(0),st(3)
        break;
    case 6: FLAGS __asm fcmovu st(0),st(3)
        break;
    default: FLAGS __asm fcmovnu st(0),st(3)
        break;
    }
    __asm {
        pushfd
        pop eax
        mov flags,eax
        lea edx,image
        fnsave [edx]
    }
    memcpy(&status,image+4,2);memcpy(&tags,image+8,2);
    printf("%u %u %u %u %u %04x %04x %04x %04x ",form,f,t,mask,im,before,status,flags&0x8d5u,tags);
    for(unsigned j=28;j<38;++j) printf("%02x",(unsigned)image[j]);
    putchar('\n');
}
int main(void) {
    for(unsigned op=0;op<8;++op) for(unsigned f=0;f<8;++f)
    for(unsigned t=0;t<8;++t) for(unsigned mask=0;mask<4;++mask)
    for(unsigned im=0;im<2;++im) observe(op,f,t,mask,im);
    return 0;
}
