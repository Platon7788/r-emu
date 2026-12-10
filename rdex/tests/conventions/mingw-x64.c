
struct S8 { int a, b; };
struct S24 { long long a, b, c; };

__declspec(dllexport) int  win64_v0(void) { return (int)(7); }
__declspec(dllexport) int  win64_i1(int a0) { return (int)((long long)(a0) * 3); }
__declspec(dllexport) int  win64_i2(int a0, int a1) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int  win64_i3(int a0, int a1, int a2) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5); }
__declspec(dllexport) int  win64_i5(int a0, int a1, int a2, int a3, int a4) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6 + (long long)(a4) * 7); }
__declspec(dllexport) long long  win64_q2(long long a0, int a1) { return (long long)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) double  win64_d2(double a0, int a1) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) float  win64_f2(float a0, float a1) { return (float)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) void*  win64_p2(void* a0, int a1) { return (char*)a0 + a1; }
__declspec(dllexport) void  win64_n2(int* a0, int a1) { *a0 = (int)((long long)(long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int  win64_m4(char a0, short a1, int a2, long long a3) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) double  win64_dmix(int a0, double a1, float a2, int a3) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) struct S8  win64_s8(int a0, int a1) { struct S8 r; r.a = a0 * 3; r.b = a1 * 5; return r; }
__declspec(dllexport) struct S24  win64_s24(int a0, int a1, int a2) { struct S24 r; r.a = a0; r.b = (long long)a1 * 7; r.c = (long long)a2 * 11; return r; }
__declspec(dllexport) int __attribute__((sysv_abi)) sysv_v0(void) { return (int)(7); }
__declspec(dllexport) int __attribute__((sysv_abi)) sysv_i1(int a0) { return (int)((long long)(a0) * 3); }
__declspec(dllexport) int __attribute__((sysv_abi)) sysv_i2(int a0, int a1) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __attribute__((sysv_abi)) sysv_i3(int a0, int a1, int a2) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5); }
__declspec(dllexport) int __attribute__((sysv_abi)) sysv_i5(int a0, int a1, int a2, int a3, int a4) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6 + (long long)(a4) * 7); }
__declspec(dllexport) long long __attribute__((sysv_abi)) sysv_q2(long long a0, int a1) { return (long long)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) double __attribute__((sysv_abi)) sysv_d2(double a0, int a1) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) float __attribute__((sysv_abi)) sysv_f2(float a0, float a1) { return (float)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) void* __attribute__((sysv_abi)) sysv_p2(void* a0, int a1) { return (char*)a0 + a1; }
__declspec(dllexport) void __attribute__((sysv_abi)) sysv_n2(int* a0, int a1) { *a0 = (int)((long long)(long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __attribute__((sysv_abi)) sysv_m4(char a0, short a1, int a2, long long a3) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) double __attribute__((sysv_abi)) sysv_dmix(int a0, double a1, float a2, int a3) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) struct S8 __attribute__((sysv_abi)) sysv_s8(int a0, int a1) { struct S8 r; r.a = a0 * 3; r.b = a1 * 5; return r; }
__declspec(dllexport) struct S24 __attribute__((sysv_abi)) sysv_s24(int a0, int a1, int a2) { struct S24 r; r.a = a0; r.b = (long long)a1 * 7; r.c = (long long)a2 * 11; return r; }
#include <stdarg.h>
__declspec(dllexport) int  cdecl_va(int n, ...) { va_list ap; int s = 0; int i; va_start(ap, n); for (i = 0; i < n; i++) s += va_arg(ap, int) * (i + 3); va_end(ap); return s; }
