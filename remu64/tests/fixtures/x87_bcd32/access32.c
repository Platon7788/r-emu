/* Check page protection versus numeric exceptions for a private destination. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#ifndef _M_IX86
#error x86 only
#endif
static const double numbers[]={1.,1.75,1e25,-1e25};
int main(void) {
    unsigned char *dst=VirtualAlloc(NULL,4096,MEM_COMMIT | MEM_RESERVE,PAGE_READWRITE);
    if(!dst)return 2;
    for(unsigned op=0;op<9;op++)for(unsigned ro=0;ro<2;ro++)for(unsigned mask=0;mask<3;mask++)
    for(unsigned i=0;i<5;i++){
        DWORD old,code=0;unsigned short cw=(unsigned short)(mask==0?0x37f:mask==1?0x37e:0x35f),sw=0;
        double v=numbers[i%4];memset(dst,0xa5,10);
        if(!VirtualProtect(dst,4096,ro?PAGE_READONLY:PAGE_READWRITE,&old))return 3;
        __try {
            __asm fninit
            __asm fldcw cw
            if(i<4){ __asm fld qword ptr v }
            __asm mov edx,dst
            switch(op){
            case 0: __asm fbstp tbyte ptr [edx]
                break;
            case 1: __asm fist word ptr [edx]
                break;
            case 2: __asm fist dword ptr [edx]
                break;
            case 3: __asm fistp word ptr [edx]
                break;
            case 4: __asm fistp dword ptr [edx]
                break;
            case 5: __asm fistp qword ptr [edx]
                break;
            case 6: __asm _emit 0xdf __asm _emit 0x0a
                break;
            case 7: __asm _emit 0xdb __asm _emit 0x0a
                break;
            case 8: __asm _emit 0xdd __asm _emit 0x0a
                break;
            }
            __asm fnstsw sw
            __asm fninit
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            code=GetExceptionCode(); __asm fninit
        }
        if(!VirtualProtect(dst,4096,PAGE_READWRITE,&old))return 4;
        printf("%u %u %u %u %08lx %04x %02x\n",op,ro,mask,i,code,sw,dst[0]);
    }
    return VirtualFree(dst,0,MEM_RELEASE)?0:5;
}
