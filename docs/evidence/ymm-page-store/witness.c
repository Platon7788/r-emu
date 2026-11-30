#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
extern void fixed_store(void *, const void *);
extern const char fixed_write_ip;
static int filter(EXCEPTION_POINTERS *e, void *far_page) {
    const EXCEPTION_RECORD *r=e->ExceptionRecord;
    return r->ExceptionCode==EXCEPTION_ACCESS_VIOLATION && r->ExceptionAddress==&fixed_write_ip
        && r->NumberParameters==2 && r->ExceptionInformation[0]==1
        && r->ExceptionInformation[1]==(ULONG_PTR)far_page
        ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}
static int check(unsigned near_bytes, int ro) {
    uint8_t bytes[32], expected[8192];
    for (unsigned i=0;i<32;i++) bytes[i]=(uint8_t)(i+1);
    uint8_t *p=VirtualAlloc(NULL,8192,MEM_RESERVE,PAGE_NOACCESS);
    if (!p || VirtualAlloc(p,4096,MEM_COMMIT,PAGE_READWRITE)!=p) return 11;
    uint8_t *next=p+4096, *dst=next-near_bytes;
    if (ro && VirtualAlloc(next,4096,MEM_COMMIT,PAGE_READONLY)!=next) return 12;
    memset(p,0xa5,4096);
    __try { fixed_store(dst,bytes); return 13; }
    __except(filter(GetExceptionInformation(),next)) {}
    memset(expected,0xa5,4096); memset(expected+4096,0,4096);
    if (memcmp(expected,p,ro ? 8192 : 4096)!=0) return 14;
    DWORD old=0;
    if (ro ? !VirtualProtect(next,4096,PAGE_READWRITE,&old)
           : VirtualAlloc(next,4096,MEM_COMMIT,PAGE_READWRITE)!=next) return 15;
    fixed_store(dst,bytes); memcpy(expected+(dst-p),bytes,32);
    if (memcmp(expected,p,8192)!=0 || !VirtualFree(p,0,MEM_RELEASE)) return 16;
    printf("near=%u ro=%d unchanged=yes retry=all8192\n",near_bytes,ro);
    return 0;
}
int main(void) {
    SYSTEM_INFO si; GetSystemInfo(&si);
    if (si.dwPageSize!=4096 || !IsProcessorFeaturePresent(PF_AVX_INSTRUCTIONS_AVAILABLE)) return 10;
    const unsigned near_bytes[]={1,15,16,17,31};
    for(unsigned i=0;i<5;i++) for(int ro=0;ro<=1;ro++) {
        int rc=check(near_bytes[i],ro); if(rc) return rc;
    }
    return 0;
}
