#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#if defined(_M_IX86)
static __declspec(noinline) void rotate(unsigned form, void *p, unsigned char count) {
    switch(form) {
        case 0: __asm mov edx,p
                __asm mov cl,count
                __asm clc
                __asm rcl byte ptr [edx],cl
                break;
        case 1: __asm mov edx,p
                __asm mov cl,count
                __asm clc
                __asm rcr byte ptr [edx],cl
                break;
        case 2: __asm mov edx,p
                __asm mov cl,count
                __asm clc
                __asm rcl word ptr [edx],cl
                break;
        case 3: __asm mov edx,p
                __asm mov cl,count
                __asm clc
                __asm rcr word ptr [edx],cl
                break;
    }
}
#elif defined(_M_X64)
extern void rotate(unsigned,void *,unsigned char);
#else
#error unsupported architecture
#endif
static int write_fault(EXCEPTION_POINTERS *ep, void *p) {
    const EXCEPTION_RECORD *r=ep->ExceptionRecord;
    return (r->ExceptionCode==EXCEPTION_ACCESS_VIOLATION && r->NumberParameters>=2 &&
            r->ExceptionInformation[0]==1 && r->ExceptionInformation[1]==(ULONG_PTR)p)
            ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}
int main(void) {
    unsigned char counts[]={0,1,9,17,18,27,32};DWORD old;
    unsigned char *p=(unsigned char*)VirtualAlloc(NULL,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    if(!p) return 2;
    for(unsigned ro=0;ro<2;ro++) {

        for(unsigned form=0;form<4;form++) for(unsigned i=0;i<sizeof(counts);i++) {
            int fault=0;
            const unsigned bits=form>=2?16u:8u, mask=(1u<<bits)-1;
            unsigned n=(counts[i]&31u)%(bits+1),v=0xa593u & mask,cf=0;
            for(unsigned j=0;j<n;j++){
                unsigned next=form%2?(v&1):((v>>(bits-1))&1);
                v=form%2?((v>>1)|(cf<<(bits-1))):(((v<<1)&mask)|cf);
                cf=next;
            }
            if(!VirtualProtect(p,4096,PAGE_READWRITE,&old))return 3;
            *(volatile unsigned short*)p=0xa593;
            if(ro && !VirtualProtect(p,4096,PAGE_READONLY,&old))return 3;
            __try {rotate(form,p,counts[i]);}
            __except(write_fault(GetExceptionInformation(),p)){fault=1;}
            printf("ro=%u form=%u count=%u write_fault=%d\n",ro,form,counts[i],fault);
            if(fault!=(int)ro)return 4;
            if(*(volatile unsigned short*)p!=(ro?0xa593u:((0xa593u & ~mask)|v)))return 6;
        }
    }
    return VirtualFree(p,0,MEM_RELEASE)?0:5;
}
