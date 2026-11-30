/* Fixed PE32 x87 observation; no input program or external binary.
   Each line: form, operands, status before/after, integer flags, ST(0) after. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#if !defined(_M_IX86)
#error Build with the x86 MSVC developer environment.
#endif
typedef struct { uint64_t sig; uint16_t se; } Ext;
static const Ext values[] = {
    {0,0},{0,0x8000},{0x8000000000000000ULL,0x3fff},{0x8000000000000000ULL,0xbfff},
    {0x8000000000000000ULL,0x7fff},{0x8000000000000000ULL,0xffff},
    {0xc000000000000031ULL,0x7fff},{0xa000000000000021ULL,0x7fff},
    {0xc000000000000041ULL,0xffff},{0xa000000000000051ULL,0xffff}
};
static void one(unsigned form, unsigned a, unsigned b) {
    unsigned short before, after;
    unsigned flags;
#ifdef OBSERVE_UNMASKED
    unsigned short cw = 0x037e, tags;
    unsigned char saved[28];
#else
    unsigned char next[10];
#endif
    const Ext *pa = &values[a], *pb = &values[b];
    __asm {
        fninit
        mov edx,pb
        fld tbyte ptr [edx]
        mov edx,pa
        fld tbyte ptr [edx]
        fxam
        fnstsw before
    }
#ifdef OBSERVE_UNMASKED
    // Loads are done with masked exceptions and the exact m80 values. Only
    // the comparison runs with IM clear. Never execute a waiting operation
    // while an invalid exception may be pending.
    __asm fldcw cw
#endif
    // Establish the integer flags after the selector's comparisons, before
    // the fixed x87 instruction. In particular OF/SF/AF start set.
#define DIRTY __asm mov al, 7fh __asm add al, 1 __asm stc
    switch (form) {
    case 0: DIRTY __asm _emit 0xdb __asm _emit 0xf1
        break;
    case 1: DIRTY __asm _emit 0xdf __asm _emit 0xf1
        break;
    case 2: DIRTY __asm _emit 0xdb __asm _emit 0xe9
        break;
    default: DIRTY __asm _emit 0xdf __asm _emit 0xe9
        break;
    }
    __asm {
        pushfd
        pop edx
        mov flags,edx
        fnstsw after
#ifdef OBSERVE_UNMASKED
        lea edx,saved
        fnstenv [edx]
        fnclex
#else
        lea edx,next
        fstp tbyte ptr [edx]
#endif
        fninit
    }
    printf("%u %u %u %04x %04x %04x ",form,a,b,(unsigned)before,(unsigned)after,flags&0x8d5u);
#ifdef OBSERVE_UNMASKED
    memcpy(&tags,saved+8,sizeof(tags));
    printf("%04x",(unsigned)tags);
#else
    for(unsigned i=0;i<sizeof(next);++i) printf("%02x",(unsigned)next[i]);
#endif
    putchar('\n');
}
int main(void) {
    for(unsigned f=0;f<4;++f)
        for(unsigned a=0;a<sizeof(values)/sizeof(values[0]);++a)
            for(unsigned b=0;b<sizeof(values)/sizeof(values[0]);++b) one(f,a,b);
    return 0;
}
