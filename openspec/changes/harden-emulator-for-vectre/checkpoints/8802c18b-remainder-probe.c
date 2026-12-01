/* Observe only finite catalogue operands. No exception is pending when the
   subject begins. Only no-wait state operations follow until FNINIT. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifndef _M_IX86
#error x86 only
#endif
typedef struct { uint64_t sig; uint16_t se; } Ext;
#define J 0x8000000000000000ULL
static const Ext vals[]={
    {0,0},{0,0x8000},{J,0x3fff},{J,0xbfff},{J,0x7fff},
    {J,0xffff},{J+0x4000000000000033ULL,0x7fff},{J+2,0x7fff},
    {1,0},{J+0x6000000000000000ULL,0x4001},{J+0x1000000000000000ULL,0xc001}
};
static __declspec(align(16)) unsigned char state[512];
static void one(unsigned op,unsigned idx,unsigned den,unsigned profile) {
    unsigned short ctl=(unsigned short)(profile==0?0x37f:profile==1?0x37e:0x37d);
    const Ext *a=&vals[idx],*b=&vals[den];unsigned short sw=0;uint64_t sig=0;uint16_t se=0;
    __asm fninit
    __asm mov eax,b
    __asm fld tbyte ptr [eax]
    __asm mov eax,a
    __asm fld tbyte ptr [eax]
    __asm fnclex
    __asm fldcw ctl
    if(op==0){ __asm fprem } else { __asm fprem1 }
    __asm fxsave state
    __asm fninit
    memcpy(&sw,state+2,2);memcpy(&sig,state+32,8);memcpy(&se,state+40,2);
    printf("%u %u %u %u %04x %016llx %04x\n",op,idx,den,profile,sw,(unsigned long long)sig,se);
}
int main(void) {
    for(unsigned op=0;op<2;op++)for(unsigned i=0;i<11;i++)for(unsigned j=0;j<11;j++)
        for(unsigned p=0;p<3;p++)one(op,i,j,p);
    return 0;
}
