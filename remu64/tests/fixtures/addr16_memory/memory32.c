/* Win32-only reference for five fixed addr16 subjects. Uses an owned 64 KiB
   data block and verifies the entire block is unchanged after each refusal. */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifndef _M_IX86
#error Build for x86
#endif
uint32_t startwide, axseed, entrysp;
const unsigned char *faultsite;
void loadxlat(void), loadbx(void), storebp(void), pushbxsi(void), storemask(void);
static uint32_t badbyte,kind,ax,bx,bp,si,di,esp_;
static LONG capture(EXCEPTION_POINTERS *ep) {
    const EXCEPTION_RECORD *r=ep->ExceptionRecord;
    const CONTEXT *c=ep->ContextRecord;
    if(r->ExceptionCode!=EXCEPTION_ACCESS_VIOLATION||r->NumberParameters!=2 ||
       !faultsite||r->ExceptionAddress!=faultsite||c->Eip!=(uintptr_t)faultsite)
        return EXCEPTION_CONTINUE_SEARCH;
    kind=r->ExceptionInformation[0];badbyte=r->ExceptionInformation[1];
    ax=c->Eax;bx=c->Ebx;bp=c->Ebp;si=c->Esi;di=c->Edi;esp_=c->Esp;
    return EXCEPTION_EXECUTE_HANDLER;
}
typedef void (*Subject)(void);
static __declspec(noinline) int measure(Subject subject) {
    __try {subject();return 0;} __except(capture(GetExceptionInformation())){return 1;}
}
int main(void) {
    static const Subject ops[]={loadxlat,loadbx,storebp,pushbxsi,storemask};
    static const unsigned offsets[]={0x800,0x910,0xff80};
    unsigned char *p=VirtualAlloc(NULL,65536,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    static unsigned char seed[65536];
    if(!p||((uintptr_t)p&0xffff))return 2;
    MEMORY_BASIC_INFORMATION q;
    if(!VirtualQuery(NULL,&q,sizeof q)||q.State!=MEM_FREE||q.BaseAddress!=NULL||q.RegionSize<65536)return 3;
    memset(seed,0x61,sizeof seed);memcpy(p,seed,sizeof seed);
    for(unsigned op=0;op<5;op++)for(unsigned j=0;j<3;j++)for(unsigned low=0;low<256;low++){
        const unsigned off=offsets[j];startwide=(uint32_t)(uintptr_t)(p+off);axseed=0x9a8b7c00u|low;
        faultsite=NULL;
        if(!measure(ops[op])||esp_!=entrysp||ax!=axseed||bx!=startwide||bp!=startwide||si!=0||di!=startwide||memcmp(p,seed,sizeof seed))return 4;
        if(badbyte!=((off+(op==0?low:op==2?16:0))&65535)||kind!=(uint32_t)(op==2||op==4))return 5;
        printf("%u %u %u %u %u\n",op,off,low,kind,badbyte);
    }
    return !VirtualFree(p,0,MEM_RELEASE);
}
