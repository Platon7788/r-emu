
struct S8 { int a, b; };
struct S24 { long long a, b, c; };

__declspec(dllexport) int __attribute__((cdecl)) cdecl_v0(void) { return (int)(7); }
__declspec(dllexport) int __attribute__((cdecl)) cdecl_i1(int a0) { return (int)((long long)(a0) * 3); }
__declspec(dllexport) int __attribute__((cdecl)) cdecl_i2(int a0, int a1) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __attribute__((cdecl)) cdecl_i3(int a0, int a1, int a2) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5); }
__declspec(dllexport) int __attribute__((cdecl)) cdecl_i5(int a0, int a1, int a2, int a3, int a4) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6 + (long long)(a4) * 7); }
__declspec(dllexport) long long __attribute__((cdecl)) cdecl_q2(long long a0, int a1) { return (long long)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) double __attribute__((cdecl)) cdecl_d2(double a0, int a1) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) float __attribute__((cdecl)) cdecl_f2(float a0, float a1) { return (float)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) void* __attribute__((cdecl)) cdecl_p2(void* a0, int a1) { return (char*)a0 + a1; }
__declspec(dllexport) void __attribute__((cdecl)) cdecl_n2(int* a0, int a1) { *a0 = (int)((long long)(long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __attribute__((cdecl)) cdecl_m4(char a0, short a1, int a2, long long a3) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) double __attribute__((cdecl)) cdecl_dmix(int a0, double a1, float a2, int a3) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) struct S8 __attribute__((cdecl)) cdecl_s8(int a0, int a1) { struct S8 r; r.a = a0 * 3; r.b = a1 * 5; return r; }
__declspec(dllexport) struct S24 __attribute__((cdecl)) cdecl_s24(int a0, int a1, int a2) { struct S24 r; r.a = a0; r.b = (long long)a1 * 7; r.c = (long long)a2 * 11; return r; }
__declspec(dllexport) int __attribute__((stdcall)) stdcall_v0(void) { return (int)(7); }
__declspec(dllexport) int __attribute__((stdcall)) stdcall_i1(int a0) { return (int)((long long)(a0) * 3); }
__declspec(dllexport) int __attribute__((stdcall)) stdcall_i2(int a0, int a1) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __attribute__((stdcall)) stdcall_i3(int a0, int a1, int a2) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5); }
__declspec(dllexport) int __attribute__((stdcall)) stdcall_i5(int a0, int a1, int a2, int a3, int a4) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6 + (long long)(a4) * 7); }
__declspec(dllexport) long long __attribute__((stdcall)) stdcall_q2(long long a0, int a1) { return (long long)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) double __attribute__((stdcall)) stdcall_d2(double a0, int a1) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) float __attribute__((stdcall)) stdcall_f2(float a0, float a1) { return (float)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) void* __attribute__((stdcall)) stdcall_p2(void* a0, int a1) { return (char*)a0 + a1; }
__declspec(dllexport) void __attribute__((stdcall)) stdcall_n2(int* a0, int a1) { *a0 = (int)((long long)(long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __attribute__((stdcall)) stdcall_m4(char a0, short a1, int a2, long long a3) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) double __attribute__((stdcall)) stdcall_dmix(int a0, double a1, float a2, int a3) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) struct S8 __attribute__((stdcall)) stdcall_s8(int a0, int a1) { struct S8 r; r.a = a0 * 3; r.b = a1 * 5; return r; }
__declspec(dllexport) struct S24 __attribute__((stdcall)) stdcall_s24(int a0, int a1, int a2) { struct S24 r; r.a = a0; r.b = (long long)a1 * 7; r.c = (long long)a2 * 11; return r; }
__declspec(dllexport) int __attribute__((fastcall)) fastcall_v0(void) { return (int)(7); }
__declspec(dllexport) int __attribute__((fastcall)) fastcall_i1(int a0) { return (int)((long long)(a0) * 3); }
__declspec(dllexport) int __attribute__((fastcall)) fastcall_i2(int a0, int a1) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __attribute__((fastcall)) fastcall_i3(int a0, int a1, int a2) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5); }
__declspec(dllexport) int __attribute__((fastcall)) fastcall_i5(int a0, int a1, int a2, int a3, int a4) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6 + (long long)(a4) * 7); }
__declspec(dllexport) long long __attribute__((fastcall)) fastcall_q2(long long a0, int a1) { return (long long)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) double __attribute__((fastcall)) fastcall_d2(double a0, int a1) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) float __attribute__((fastcall)) fastcall_f2(float a0, float a1) { return (float)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) void* __attribute__((fastcall)) fastcall_p2(void* a0, int a1) { return (char*)a0 + a1; }
__declspec(dllexport) void __attribute__((fastcall)) fastcall_n2(int* a0, int a1) { *a0 = (int)((long long)(long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __attribute__((fastcall)) fastcall_m4(char a0, short a1, int a2, long long a3) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) double __attribute__((fastcall)) fastcall_dmix(int a0, double a1, float a2, int a3) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) struct S8 __attribute__((fastcall)) fastcall_s8(int a0, int a1) { struct S8 r; r.a = a0 * 3; r.b = a1 * 5; return r; }
__declspec(dllexport) struct S24 __attribute__((fastcall)) fastcall_s24(int a0, int a1, int a2) { struct S24 r; r.a = a0; r.b = (long long)a1 * 7; r.c = (long long)a2 * 11; return r; }
__declspec(dllexport) int __attribute__((thiscall)) thiscall_v0(void) { return (int)(7); }
__declspec(dllexport) int __attribute__((thiscall)) thiscall_i1(int a0) { return (int)((long long)(a0) * 3); }
__declspec(dllexport) int __attribute__((thiscall)) thiscall_i2(int a0, int a1) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __attribute__((thiscall)) thiscall_i3(int a0, int a1, int a2) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5); }
__declspec(dllexport) int __attribute__((thiscall)) thiscall_i5(int a0, int a1, int a2, int a3, int a4) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6 + (long long)(a4) * 7); }
__declspec(dllexport) long long __attribute__((thiscall)) thiscall_q2(long long a0, int a1) { return (long long)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) double __attribute__((thiscall)) thiscall_d2(double a0, int a1) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) float __attribute__((thiscall)) thiscall_f2(float a0, float a1) { return (float)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) void* __attribute__((thiscall)) thiscall_p2(void* a0, int a1) { return (char*)a0 + a1; }
__declspec(dllexport) void __attribute__((thiscall)) thiscall_n2(int* a0, int a1) { *a0 = (int)((long long)(long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __attribute__((thiscall)) thiscall_m4(char a0, short a1, int a2, long long a3) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) double __attribute__((thiscall)) thiscall_dmix(int a0, double a1, float a2, int a3) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) struct S8 __attribute__((thiscall)) thiscall_s8(int a0, int a1) { struct S8 r; r.a = a0 * 3; r.b = a1 * 5; return r; }
__declspec(dllexport) struct S24 __attribute__((thiscall)) thiscall_s24(int a0, int a1, int a2) { struct S24 r; r.a = a0; r.b = (long long)a1 * 7; r.c = (long long)a2 * 11; return r; }
__declspec(dllexport) int __attribute__((regparm(3))) regparm3_v0(void) { return (int)(7); }
__declspec(dllexport) int __attribute__((regparm(3))) regparm3_i1(int a0) { return (int)((long long)(a0) * 3); }
__declspec(dllexport) int __attribute__((regparm(3))) regparm3_i2(int a0, int a1) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __attribute__((regparm(3))) regparm3_i3(int a0, int a1, int a2) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5); }
__declspec(dllexport) int __attribute__((regparm(3))) regparm3_i5(int a0, int a1, int a2, int a3, int a4) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6 + (long long)(a4) * 7); }
__declspec(dllexport) long long __attribute__((regparm(3))) regparm3_q2(long long a0, int a1) { return (long long)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) double __attribute__((regparm(3))) regparm3_d2(double a0, int a1) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) float __attribute__((regparm(3))) regparm3_f2(float a0, float a1) { return (float)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) void* __attribute__((regparm(3))) regparm3_p2(void* a0, int a1) { return (char*)a0 + a1; }
__declspec(dllexport) void __attribute__((regparm(3))) regparm3_n2(int* a0, int a1) { *a0 = (int)((long long)(long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __attribute__((regparm(3))) regparm3_m4(char a0, short a1, int a2, long long a3) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) double __attribute__((regparm(3))) regparm3_dmix(int a0, double a1, float a2, int a3) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) struct S8 __attribute__((regparm(3))) regparm3_s8(int a0, int a1) { struct S8 r; r.a = a0 * 3; r.b = a1 * 5; return r; }
__declspec(dllexport) struct S24 __attribute__((regparm(3))) regparm3_s24(int a0, int a1, int a2) { struct S24 r; r.a = a0; r.b = (long long)a1 * 7; r.c = (long long)a2 * 11; return r; }
#include <stdarg.h>
__declspec(dllexport) int __cdecl cdecl_va(int n, ...) { va_list ap; int s = 0; int i; va_start(ap, n); for (i = 0; i < n; i++) s += va_arg(ap, int) * (i + 3); va_end(ap); return s; }
