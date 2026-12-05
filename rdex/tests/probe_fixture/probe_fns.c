/* R21 known-truth fixture: built on this host at both widths, /O2 /GS.
 * Compiled in C++ mode only for the real x86 __thiscall member; all other
 * exports have C linkage. Volatile buffer stores prevent ISA dispatch based
 * on CRT initialisation flags from choosing different native/emulated paths.
 * Native LoadLibrary runs CRT initialisation; PeProcess does not. Only the
 * security cookie and CRT initialisation flags may differ. No compared
 * function reads any other initialised global. probe_buffer starts zero.
 */
#include <windows.h>
#include <malloc.h>
#include <stdint.h>
#include <emmintrin.h>
#include <new>
#define API __declspec(dllexport) __declspec(noinline)
extern "C" {
__declspec(dllexport) unsigned char probe_buffer[8];
API unsigned int probe_leaf(unsigned int x) { return (x * 37u) ^ 0xa513u; }
API unsigned int __stdcall probe_sd1(unsigned int a) { return a*3u+5u; }
API unsigned int __stdcall probe_sd3(unsigned int a,unsigned int b,unsigned int c) {return a+3u*b+7u*c;}
API unsigned int __stdcall probe_sd5(unsigned int a,unsigned int b,unsigned int c,unsigned int d,unsigned int e) {return a+3u*b+7u*c+11u*d+13u*e;}
API unsigned int __fastcall probe_fc3(unsigned int a,unsigned int b,unsigned int c) {return a^((b<<3)+c);}
#ifdef _WIN64
API unsigned int probe_tc3(const unsigned int* a,unsigned int b,unsigned int c) {return (*a+17u*b)^c;}
#else
} /* extern C: MSVC only accepts __thiscall on an actual C++ member. */
struct ProbeThis {
    unsigned int a;
    API unsigned int probe_tc3(unsigned int b,unsigned int c) {
        return (a+17u*b)^c;
    }
};
extern "C" {
API void probe_construct_this(void* where) {new(where) ProbeThis();}
#endif
API unsigned __int64 probe_ret64(void) {return 0xcafe12345678abcdULL;}
API double probe_double(void) {return 123.625;}
API unsigned int probe_sum5(unsigned int a,unsigned int b,unsigned int c,unsigned int d,unsigned int e) {return a+b*19u+c*23u+d*29u+e*31u;}
API unsigned int probe_mix(unsigned int a,unsigned int b) {return ((a<<7)|(a>>25))^b;}
API unsigned __int64 probe_write(volatile unsigned char* p) {
    unsigned int i;
    for(i=0;i<8;++i) p[i]=(unsigned char)(0x21u+13u*i);
    /* Return all eight bytes by a guest readback, so the public report can
     * compare the entire buffer without exposing mutable environment memory. */
    return *(const unsigned __int64*)p;
}
API unsigned int probe_read(unsigned char* p) {return p[0]+p[7];}
static __declspec(noinline) unsigned int frame_body(unsigned int n) {
    volatile unsigned int frame[16384];
    frame[0]=n+1;frame[16383]=n+7;return frame[0]^frame[16383];
}
API unsigned int probe_frame(unsigned int n) {return frame_body(n);}
static __declspec(noinline) void gs_touch(volatile char* bytes,unsigned int n) {
    unsigned int i;for(i=0;i<64;++i)bytes[i]=(char)(i+n);
}
static __declspec(noinline) unsigned int gs_body(unsigned int n) {
    char bytes[64];gs_touch(bytes,n);return (unsigned char)bytes[n&63];
}
static __declspec(noinline) unsigned int alloca_body(unsigned int n) {
    volatile char* p=(volatile char*)_alloca(n);
    p[0]=3;p[n-1]=9;return (unsigned char)p[0]+(unsigned char)p[n-1];
}
API unsigned int probe_gs(unsigned int n) {
    unsigned int result=gs_body(n);
#ifndef _WIN64
    __asm {xor ecx,ecx}
    __asm {xor edx,edx}
#endif
    return result;
}
API unsigned int probe_alloca(unsigned int n) {
    unsigned int result=alloca_body(n);
#ifndef _WIN64
    __asm {xor ecx,ecx}
    __asm {xor edx,edx}
#endif
    return result;
}
API unsigned __int64 probe_heap(unsigned char* out) {
    HANDLE h=GetProcessHeap();volatile unsigned char* p=(unsigned char*)HeapAlloc(h,0,8);
    unsigned int i;
    if(!p)return 0;
    for(i=0;i<8;++i)p[i]=(unsigned char)(0x31+7*i);
    *(unsigned __int64*)out=*(unsigned __int64*)p;
    HeapFree(h,0,(void*)p);
    return *(unsigned __int64*)out;
}
API void* probe_heap_pointer(void) {return HeapAlloc(GetProcessHeap(),0,8);}
/* Fixed unmodelled name: the Rust oracle asserts it is absent from
 * implemented_names(), by name, rather than picking a current gap. */
API unsigned int probe_unmodelled(void) {return GetSystemRegistryQuota(0,0);}
API unsigned int probe_div0(volatile unsigned int* p) {return 123u / *p;}
API unsigned int probe_native_fault(void) {
    volatile unsigned int zero=0;
    __try {return probe_div0(&zero);} __except(EXCEPTION_EXECUTE_HANDLER) {return GetExceptionCode();}
}
/* 70,000 iterations; deliberately above the probe's default step budget. */
API unsigned int probe_loop(void) {volatile unsigned int n=70000;while(n)--n;return n;}
#ifndef _WIN64
API __declspec(naked) unsigned int probe_nonvolatile(void) {
    __asm {push ebx}
    __asm {push ebp}
    __asm {push esi}
    __asm {push edi}
    __asm {xor ebx,ebx}
    __asm {xor ebp,ebp}
    __asm {xor esi,esi}
    __asm {xor edi,edi}
    __asm {mov eax,05ah}
    __asm {pop edi}
    __asm {pop esi}
    __asm {pop ebp}
    __asm {pop ebx}
    __asm {ret}
}
#else
/* MSVC x64 has no inline assembler. This one assembly-only register stress
 * body is emitted into an executable COFF subsection by cl.exe. It saves,
 * uses, and restores RBX/RBP/RSI/RDI/R12..R15 and XMM6..XMM15. The oracle
 * decodes it to assert every named nonvolatile really appears. The other
 * functions above are ordinary compiler-generated C. */
#pragma section(".nvcode",read,execute)
__declspec(dllexport) __declspec(allocate(".nvcode")) extern const unsigned char probe_nonvolatile[] = {
    0x53,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57,0x48,0x81,0xec,0xa0,
    0x00,0x00,0x00,0xf3,0x0f,0x7f,0xb4,0x24,0x00,0x00,0x00,0x00,0xf3,0x0f,0x7f,0xbc,
    0x24,0x10,0x00,0x00,0x00,0xf3,0x44,0x0f,0x7f,0x84,0x24,0x20,0x00,0x00,0x00,0xf3,
    0x44,0x0f,0x7f,0x8c,0x24,0x30,0x00,0x00,0x00,0xf3,0x44,0x0f,0x7f,0x94,0x24,0x40,
    0x00,0x00,0x00,0xf3,0x44,0x0f,0x7f,0x9c,0x24,0x50,0x00,0x00,0x00,0xf3,0x44,0x0f,
    0x7f,0xa4,0x24,0x60,0x00,0x00,0x00,0xf3,0x44,0x0f,0x7f,0xac,0x24,0x70,0x00,0x00,
    0x00,0xf3,0x44,0x0f,0x7f,0xb4,0x24,0x80,0x00,0x00,0x00,0xf3,0x44,0x0f,0x7f,0xbc,
    0x24,0x90,0x00,0x00,0x00,0x48,0x31,0xdb,0x48,0x31,0xed,0x48,0x31,0xf6,0x48,0x31,
    0xff,0x4d,0x31,0xe4,0x4d,0x31,0xed,0x4d,0x31,0xf6,0x4d,0x31,0xff,0x66,0x0f,0xef,
    0xf6,0x66,0x0f,0xef,0xff,0x66,0x45,0x0f,0xef,0xc0,0x66,0x45,0x0f,0xef,0xc9,0x66,
    0x45,0x0f,0xef,0xd2,0x66,0x45,0x0f,0xef,0xdb,0x66,0x45,0x0f,0xef,0xe4,0x66,0x45,
    0x0f,0xef,0xed,0x66,0x45,0x0f,0xef,0xf6,0x66,0x45,0x0f,0xef,0xff,0xf3,0x0f,0x6f,
    0xb4,0x24,0x00,0x00,0x00,0x00,0xf3,0x0f,0x6f,0xbc,0x24,0x10,0x00,0x00,0x00,0xf3,
    0x44,0x0f,0x6f,0x84,0x24,0x20,0x00,0x00,0x00,0xf3,0x44,0x0f,0x6f,0x8c,0x24,0x30,
    0x00,0x00,0x00,0xf3,0x44,0x0f,0x6f,0x94,0x24,0x40,0x00,0x00,0x00,0xf3,0x44,0x0f,
    0x6f,0x9c,0x24,0x50,0x00,0x00,0x00,0xf3,0x44,0x0f,0x6f,0xa4,0x24,0x60,0x00,0x00,
    0x00,0xf3,0x44,0x0f,0x6f,0xac,0x24,0x70,0x00,0x00,0x00,0xf3,0x44,0x0f,0x6f,0xb4,
    0x24,0x80,0x00,0x00,0x00,0xf3,0x44,0x0f,0x6f,0xbc,0x24,0x90,0x00,0x00,0x00,0x48,
    0x81,0xc4,0xa0,0x00,0x00,0x00,0x41,0x5f,0x41,0x5e,0x41,0x5d,0x41,0x5c,0x5f,0x5e,
    0x5d,0x5b,0xb8,0x5a,0x00,0x00,0x00,0xc3,
};
#endif

} /* extern C */
