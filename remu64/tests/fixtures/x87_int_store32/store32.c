/* Compile with x86 MSVC. All operations and binary80 inputs are fixed. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifndef _M_IX86
#error x86 only
#endif
typedef struct { uint64_t sig; uint16_t se; } Ext;
#define J 0x8000000000000000ULL
#define H 0xc000000000000000ULL
static const Ext src[] = {
    {0,0},{0,0x8000},{J,0x3fff},{J,0xbfff},{J,0x3ffe},{J,0xbffe},
    {H,0x3fff},{H,0xbfff},{0xa000000000000000ULL,0x4000},{0xa000000000000000ULL,0xc000},
    {1,0},{1,0x8000},{J+1,0x3fff},{J+1,0xbfff},
    {H+31,0x7fff},{J+1,0x7fff},{J,0x7fff},{1,0x4000},
    {0xffff000000000000ULL,0x400d},{J+(1ULL<<47),0xc00e},
    {0xffffffff00000000ULL,0x401d},{J+(1ULL<<31),0xc01e},
    {UINT64_MAX,0x403d},{J,0xc03e},{J+1,0xc03e},
    {H,0xbfff}  /* last entry is freed after loading */
};
static void one(unsigned form, unsigned rc, unsigned profile, unsigned index) {
    unsigned short ctl=(unsigned short)(0x037f | (rc<<10)),before,after,tags;
    unsigned char destination[8], image[108];
    const Ext *v=&src[index];
    if(profile==1) ctl&=(unsigned short)0xfffeu;
    if(profile==2) ctl&=(unsigned short)0xffdfu;
    memset(destination,0xa5,sizeof(destination));
    __asm fninit
    if(profile==3) {
        /* Seed sticky IE and PE separately before the measured operation. */
        static const double half=0.5;
        int sink;
        __asm fld qword ptr [half]
        __asm fistp dword ptr [sink]
        __asm fldz
        __asm fldz
        __asm fdivp st(1),st(0)
        __asm fstp st(0)
    }
    __asm {
        mov eax,v
        fld tbyte ptr [eax]
    }
    if(index+1==sizeof(src)/sizeof(src[0])) { __asm ffree st(0) }
    __asm fxam
    __asm fnstsw before
    __asm fldcw ctl
    __asm lea edx,destination
    switch(form) {
    case 0: __asm fist word ptr [edx]
        break;
    case 1: __asm fist dword ptr [edx]
        break;
    case 2: __asm fistp word ptr [edx]
        break;
    case 3: __asm fistp dword ptr [edx]
        break;
    case 4: __asm fistp qword ptr [edx]
        break;
    case 5: __asm _emit 0xdf __asm _emit 0x0a
        break;
    case 6: __asm _emit 0xdb __asm _emit 0x0a
        break;
    default: __asm _emit 0xdd __asm _emit 0x0a
        break;
    }
    __asm lea edx,image
    __asm fnsave [edx]
    memcpy(&after,image+4,2);memcpy(&tags,image+8,2);
    printf("%u %u %u %u %016llx %04x %04x %04x %04x ",form,rc,profile,index,
           (unsigned long long)v->sig,(unsigned)v->se,before,after,tags);
    for(unsigned i=0;i<8;i++)printf("%02x",(unsigned)destination[i]);
    putchar('\n');
}
int main(void) {
    for(unsigned f=0;f<8;++f) for(unsigned rc=0;rc<4;++rc)
    for(unsigned p=0;p<4;++p) for(unsigned i=0;i<sizeof(src)/sizeof(src[0]);++i) one(f,rc,p,i);
    return 0;
}
