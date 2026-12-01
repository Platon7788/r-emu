/* Fixed, ordinary Win32 string-address conformance probe. All subject entry
   points are assembler literals in .text; the only allocated data is 4 KiB
   of this process's read/write memory. No input and no permission changes. */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifndef _M_IX86
#error Build an ordinary x86 executable
#endif
#define B(x) __asm _emit x
#define FN(name,op) static __declspec(naked) void name(void) { op __asm ret }
#define PAIR(name,opcode) FN(s_##name,B(0x67) B(opcode)) FN(r_##name,B(0x67) B(0xf3) B(opcode))
PAIR(movsb,0xa4) PAIR(movsd,0xa5) PAIR(stosb,0xaa) PAIR(stosd,0xab)
PAIR(lodsb,0xac) PAIR(lodsd,0xad) PAIR(scasb,0xae) PAIR(cmpsb,0xa6)
FN(n_scasb,B(0x67) B(0xf2) B(0xae)) FN(n_cmpsb,B(0x67) B(0xf2) B(0xa6))
typedef void (*Subject)(void);
typedef struct { const char *name; Subject func; unsigned rep; } Row;
#define ROW(name) {#name,s_##name,0},{"rep_"#name,r_##name,1}
static const Row subjects[]={ROW(movsb),ROW(movsd),ROW(stosb),ROW(stosd),ROW(lodsb),ROW(lodsd),ROW(scasb),ROW(cmpsb),{"repne_scasb",n_scasb,1},{"repne_cmpsb",n_cmpsb,1}};
static Subject subject;
static DWORD kind, address, observed_s,observed_d,observed_c,observed_a;
static LONG capture(EXCEPTION_POINTERS *p) {
    EXCEPTION_RECORD *r=p->ExceptionRecord;
    if(r->ExceptionCode!=EXCEPTION_ACCESS_VIOLATION || r->NumberParameters<2 ||
       (uintptr_t)r->ExceptionAddress!=(uintptr_t)subject || p->ContextRecord->Eip!=(uintptr_t)subject)
        return EXCEPTION_CONTINUE_SEARCH;
    kind=r->ExceptionInformation[0];address=r->ExceptionInformation[1];
    observed_s=p->ContextRecord->Esi;observed_d=p->ContextRecord->Edi;observed_c=p->ContextRecord->Ecx;observed_a=p->ContextRecord->Eax;
    return EXCEPTION_EXECUTE_HANDLER;
}
static __declspec(noinline) int measure(DWORD s_,DWORD d_,DWORD c_) {
    __try {
        __asm mov esi,s_ __asm mov edi,d_ __asm mov ecx,c_ __asm mov eax,0x19576155
        __asm cld __asm call dword ptr [subject]
        __asm mov observed_s,esi __asm mov observed_d,edi __asm mov observed_c,ecx __asm mov observed_a,eax
        return 0;
    } __except(capture(GetExceptionInformation())) {return 1;}
}
int main(void) {
    void *p=VirtualAlloc(NULL,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    if(!p||((uintptr_t)p & 0xffff))return 2;
    MEMORY_BASIC_INFORMATION q;
    if(!VirtualQuery((void*)(uintptr_t)0x800,&q,sizeof q)||q.State!=MEM_FREE)return 3;
    unsigned char before[4096];memset(before,0x51,sizeof before);memcpy(p,before,sizeof before);
    for(unsigned i=0;i<sizeof(subjects)/sizeof(subjects[0]);i++)for(unsigned rev=0;rev<2;rev++)for(unsigned lo=0;lo<2;lo++){
        DWORD s_=(DWORD)(uintptr_t)p+(rev?0x900:0x800),d_=(DWORD)(uintptr_t)p+(rev?0x800:0x900),c_=0xabcd0000u+lo;
        subject=subjects[i].func;kind=0xffffffffu;address=0xffffffffu;
        int fault=measure(s_,d_,c_);
        if(fault!=(int)(!subjects[i].rep||lo!=0)||observed_s!=s_||observed_d!=d_||observed_a!=0x19576155u||observed_c!=c_||memcmp(p,before,sizeof before))return 4;
        if(fault&& (kind>1 || (address!=(s_&0xffff)&&address!=(d_&0xffff))))return 5;
        printf("%s %u %u %d %08x %08x\n",subjects[i].name,rev,lo,fault,(unsigned)kind,(unsigned)address);
    }
    return !VirtualFree(p,0,MEM_RELEASE);
}
