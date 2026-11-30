#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
extern void __fastcall fixed_store(void *, uint32_t);
static int filter(EXCEPTION_POINTERS *e, uint8_t *expected, unsigned *calls) {
    const EXCEPTION_RECORD *r=e->ExceptionRecord;
    if (r->ExceptionCode!=EXCEPTION_ACCESS_VIOLATION || r->NumberParameters!=2 ||
        r->ExceptionInformation[0]!=1 || r->ExceptionInformation[1]!=(ULONG_PTR)expected ||
        (uintptr_t)r->ExceptionAddress!=(uintptr_t)fixed_store) return EXCEPTION_CONTINUE_SEARCH;
    ++*calls; return EXCEPTION_EXECUTE_HANDLER;
}
static int check(int seam) {
    SYSTEM_INFO si; GetSystemInfo(&si);
    if (si.dwPageSize!=4096) return 10;
    uint8_t *p=(uint8_t *)VirtualAlloc(NULL,8192,MEM_RESERVE,PAGE_NOACCESS);
    if (!p || VirtualAlloc(p,4096,MEM_COMMIT,PAGE_READWRITE)!=p) return 11;
    memset(p,0xa5,4096);
    uint8_t *next_page=p+4096, *dst=seam?next_page-2:next_page+17, *first=seam?next_page:dst;
    unsigned faults=0;
    __try { fixed_store(dst,0x12345678); }
    __except(filter(GetExceptionInformation(),first,&faults)) {}
    if(faults!=1) return 12;
    unsigned changed=0; for(unsigned i=0;i<4096;i++) changed+=(p[i]!=0xa5);
    printf("REFUSED %s offset=%u faults=%u changed=%u tail=%02x%02x%02x%02x\n",
           seam?"seam":"hole",(unsigned)(first-p),faults,changed,p[4092],p[4093],p[4094],p[4095]);
    if(VirtualAlloc(next_page,4096,MEM_COMMIT,PAGE_READWRITE)!=next_page)return 13;
    fixed_store(dst,0x12345678);
    uint8_t expected[8192];memset(expected,0xa5,4096);memset(expected+4096,0,4096);
    const uint8_t answer[4]={0x78,0x56,0x34,0x12};memcpy(expected+(dst-p),answer,4);
    if(memcmp(expected,p,8192)!=0)return 14;
    if(!VirtualFree(p,0,MEM_RELEASE))return 15;
    printf("RESUMED %s bytes=78563412 all8192=ok\n",seam?"seam":"hole"); return 0;
}
int main(void) {
    int code=check(0);return code?code:check(1);
}
