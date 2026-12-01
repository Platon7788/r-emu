/* Ordinary Win32 data-page RMW witness. No external input or executable data. */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifndef _M_IX86
#error Compile for Win32
#endif
static unsigned char *base;
static DWORD access_kind, fault_off, fault_flags;
static LONG record(EXCEPTION_POINTERS *e) {
    const EXCEPTION_RECORD *r=e->ExceptionRecord;
    if(r->ExceptionCode!=EXCEPTION_ACCESS_VIOLATION || r->NumberParameters<2 ||
       r->ExceptionInformation[1]<(ULONG_PTR)base || r->ExceptionInformation[1]>=(ULONG_PTR)base+8192)
        return EXCEPTION_CONTINUE_SEARCH;
    access_kind=(DWORD)r->ExceptionInformation[0];
    fault_off=(DWORD)(r->ExceptionInformation[1]-(ULONG_PTR)base);
    fault_flags=e->ContextRecord->EFlags;
    return EXCEPTION_EXECUTE_HANDLER;
}
#define PREP __asm mov edx,ptr_ __asm mov eax,source __asm mov ecx,seed __asm test ecx,ecx __asm pushfd __asm pop before
#define SUBJECT __asm _emit 0x63 __asm _emit 0x02
#define FINISH __asm pushfd __asm pop after
int main(void) {
    static const unsigned offsets[]={64,4094,4095,4096};
    static const DWORD perms[]={PAGE_READWRITE,PAGE_READONLY,PAGE_NOACCESS};
    base=(unsigned char*)VirtualAlloc(NULL,8192,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    if(!base)return 2;
    for(unsigned prefix=0;prefix<2;prefix++)for(unsigned where=0;where<4;where++)
    for(unsigned page=0;page<2;page++)for(unsigned perm=0;perm<3;perm++)
    for(unsigned dst=0;dst<4;dst++)for(unsigned src=0;src<4;src++)for(unsigned seed=0;seed<2;seed++) {
        unsigned char *ptr_=base+offsets[where];DWORD old, before=0,after=0,code=0;
        uint32_t image=0x5a5ac000u|dst,source=0xababfff0u|src;
        memcpy(ptr_,&image,4);
        access_kind=fault_off=fault_flags=0;
        if(!VirtualProtect(base+page*4096,4096,perms[perm],&old))return 3;
        __try {
            if(prefix) { PREP __asm _emit 0x66 SUBJECT FINISH }
            else { PREP SUBJECT FINISH }
        } __except(record(GetExceptionInformation())) { code=GetExceptionCode(); after=fault_flags; }
        if(!VirtualProtect(base+page*4096,4096,PAGE_READWRITE,&old))return 4;
        memcpy(&image,ptr_,4);
        printf("%u %u %u %u %u %u %u %08lx %lu %lu %04lx %04lx %08x\n",
            prefix,where,page,perm,dst,src,seed,code,access_kind,fault_off,before&0x8d5,after&0x8d5,image);
    }
    return VirtualFree(base,0,MEM_RELEASE)?0:5;
}
