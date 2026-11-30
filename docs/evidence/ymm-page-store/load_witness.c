#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* The first instruction in fixed_store.asm loads a YMM register from src;
   the second copies it to dst. Never modify the exception context. */
extern void fixed_store(void *dst, const void *src);
struct pages {
    uint8_t *boundary, *src;
    volatile unsigned repairs; /* written by the exception filter */
    int committed;
};
static const char fresh[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
C_ASSERT(sizeof(fresh) == 33);

static int repair(EXCEPTION_POINTERS *exc, struct pages *p) {
    const EXCEPTION_RECORD *r = exc->ExceptionRecord;
    if (p->repairs || r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        (uintptr_t)r->ExceptionAddress != (uintptr_t)fixed_store ||
        r->NumberParameters != 2 || r->ExceptionInformation[0] != 0 ||
        r->ExceptionInformation[1] != (uintptr_t)p->boundary)
        return EXCEPTION_CONTINUE_SEARCH;
    DWORD old;
    if (p->committed ? !VirtualProtect(p->boundary,4096,PAGE_READWRITE,&old)
                     : VirtualAlloc(p->boundary,4096,MEM_COMMIT,PAGE_READWRITE) != p->boundary)
        return EXCEPTION_EXECUTE_HANDLER;
    /* Alter the previously accessible bytes too: a lane kept across the fault
       would yield a hybrid answer even though the address becomes readable. */
    memcpy(p->src,fresh,32);
    ++p->repairs;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static int check(unsigned near_bytes, int committed) {
    uint8_t out[32];
    uint8_t *base = VirtualAlloc(NULL,8192,MEM_RESERVE,PAGE_NOACCESS);
    if (!base || VirtualAlloc(base,4096,MEM_COMMIT,PAGE_READWRITE) != base) return 11;
    struct pages p = {base+4096,base+4096-near_bytes,0,committed};
    if (committed && VirtualAlloc(p.boundary,4096,MEM_COMMIT,PAGE_NOACCESS) != p.boundary) return 12;
    memset(base,0xa5,4096); memset(out,0,32);
    __try { fixed_store(out,p.src); }
    __except(repair(GetExceptionInformation(),&p)) { return 13; }
    if (p.repairs != 1 || memcmp(out,fresh,32) != 0) {
        fprintf(stderr,"near=%u committed=%d repairs=%u out=",near_bytes,committed,p.repairs);
        for (unsigned i=0;i<32;i++) fprintf(stderr,"%02x",out[i]);
        fprintf(stderr,"\n");
        return 14;
    }
    if (!VirtualFree(base,0,MEM_RELEASE)) return 15;
    printf("read near=%u committed=%d repair=1 fresh=32\n",near_bytes,committed);
    return 0;
}
int main(void) {
    SYSTEM_INFO si; GetSystemInfo(&si);
    if (si.dwPageSize != 4096 || !IsProcessorFeaturePresent(PF_AVX_INSTRUCTIONS_AVAILABLE)) return 10;
    const unsigned offsets[] = {1,15,16,17,31};
    for (unsigned i=0;i<5;i++) for (int c=0;c<=1;c++) {
        int rc=check(offsets[i],c); if (rc) return rc;
    }
    return 0;
}
