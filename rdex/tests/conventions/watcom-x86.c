
struct S8 { int a, b; };
struct S24 { long long a, b, c; };

__declspec(dllexport) int __watcall watcall_v0(void) { return (int)(7); }
__declspec(dllexport) int __watcall watcall_i1(int a0) { return (int)((long long)(a0) * 3); }
__declspec(dllexport) int __watcall watcall_i2(int a0, int a1) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __watcall watcall_i3(int a0, int a1, int a2) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5); }
__declspec(dllexport) int __watcall watcall_i5(int a0, int a1, int a2, int a3, int a4) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6 + (long long)(a4) * 7); }
__declspec(dllexport) long long __watcall watcall_q2(long long a0, int a1) { return (long long)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) double __watcall watcall_d2(double a0, int a1) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) float __watcall watcall_f2(float a0, float a1) { return (float)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) void* __watcall watcall_p2(void* a0, int a1) { return (char*)a0 + a1; }
__declspec(dllexport) void __watcall watcall_n2(int* a0, int a1) { *a0 = (int)((long long)(long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __watcall watcall_m4(char a0, short a1, int a2, long long a3) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) double __watcall watcall_dmix(int a0, double a1, float a2, int a3) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) int __cdecl cdecl_v0(void) { return (int)(7); }
__declspec(dllexport) int __cdecl cdecl_i1(int a0) { return (int)((long long)(a0) * 3); }
__declspec(dllexport) int __cdecl cdecl_i2(int a0, int a1) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __cdecl cdecl_i3(int a0, int a1, int a2) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5); }
__declspec(dllexport) int __cdecl cdecl_i5(int a0, int a1, int a2, int a3, int a4) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6 + (long long)(a4) * 7); }
__declspec(dllexport) long long __cdecl cdecl_q2(long long a0, int a1) { return (long long)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) double __cdecl cdecl_d2(double a0, int a1) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) float __cdecl cdecl_f2(float a0, float a1) { return (float)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) void* __cdecl cdecl_p2(void* a0, int a1) { return (char*)a0 + a1; }
__declspec(dllexport) void __cdecl cdecl_n2(int* a0, int a1) { *a0 = (int)((long long)(long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __cdecl cdecl_m4(char a0, short a1, int a2, long long a3) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) double __cdecl cdecl_dmix(int a0, double a1, float a2, int a3) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) struct S8 __cdecl cdecl_s8(int a0, int a1) { struct S8 r; r.a = a0 * 3; r.b = a1 * 5; return r; }
__declspec(dllexport) struct S24 __cdecl cdecl_s24(int a0, int a1, int a2) { struct S24 r; r.a = a0; r.b = (long long)a1 * 7; r.c = (long long)a2 * 11; return r; }
__declspec(dllexport) int __stdcall stdcall_v0(void) { return (int)(7); }
__declspec(dllexport) int __stdcall stdcall_i1(int a0) { return (int)((long long)(a0) * 3); }
__declspec(dllexport) int __stdcall stdcall_i2(int a0, int a1) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __stdcall stdcall_i3(int a0, int a1, int a2) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5); }
__declspec(dllexport) int __stdcall stdcall_i5(int a0, int a1, int a2, int a3, int a4) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6 + (long long)(a4) * 7); }
__declspec(dllexport) long long __stdcall stdcall_q2(long long a0, int a1) { return (long long)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) double __stdcall stdcall_d2(double a0, int a1) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) float __stdcall stdcall_f2(float a0, float a1) { return (float)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) void* __stdcall stdcall_p2(void* a0, int a1) { return (char*)a0 + a1; }
__declspec(dllexport) void __stdcall stdcall_n2(int* a0, int a1) { *a0 = (int)((long long)(long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __stdcall stdcall_m4(char a0, short a1, int a2, long long a3) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) double __stdcall stdcall_dmix(int a0, double a1, float a2, int a3) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) struct S8 __stdcall stdcall_s8(int a0, int a1) { struct S8 r; r.a = a0 * 3; r.b = a1 * 5; return r; }
__declspec(dllexport) struct S24 __stdcall stdcall_s24(int a0, int a1, int a2) { struct S24 r; r.a = a0; r.b = (long long)a1 * 7; r.c = (long long)a2 * 11; return r; }
__declspec(dllexport) int __pascal pascal_v0(void) { return (int)(7); }
__declspec(dllexport) int __pascal pascal_i1(int a0) { return (int)((long long)(a0) * 3); }
__declspec(dllexport) int __pascal pascal_i2(int a0, int a1) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __pascal pascal_i3(int a0, int a1, int a2) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5); }
__declspec(dllexport) int __pascal pascal_i5(int a0, int a1, int a2, int a3, int a4) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6 + (long long)(a4) * 7); }
__declspec(dllexport) long long __pascal pascal_q2(long long a0, int a1) { return (long long)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) double __pascal pascal_d2(double a0, int a1) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) float __pascal pascal_f2(float a0, float a1) { return (float)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) void* __pascal pascal_p2(void* a0, int a1) { return (char*)a0 + a1; }
__declspec(dllexport) void __pascal pascal_n2(int* a0, int a1) { *a0 = (int)((long long)(long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __pascal pascal_m4(char a0, short a1, int a2, long long a3) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) double __pascal pascal_dmix(int a0, double a1, float a2, int a3) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) int __fortran fortran_v0(void) { return (int)(7); }
__declspec(dllexport) int __fortran fortran_i1(int a0) { return (int)((long long)(a0) * 3); }
__declspec(dllexport) int __fortran fortran_i2(int a0, int a1) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __fortran fortran_i3(int a0, int a1, int a2) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5); }
__declspec(dllexport) int __fortran fortran_i5(int a0, int a1, int a2, int a3, int a4) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6 + (long long)(a4) * 7); }
__declspec(dllexport) long long __fortran fortran_q2(long long a0, int a1) { return (long long)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) double __fortran fortran_d2(double a0, int a1) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) float __fortran fortran_f2(float a0, float a1) { return (float)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) void* __fortran fortran_p2(void* a0, int a1) { return (char*)a0 + a1; }
__declspec(dllexport) void __fortran fortran_n2(int* a0, int a1) { *a0 = (int)((long long)(long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __fortran fortran_m4(char a0, short a1, int a2, long long a3) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) double __fortran fortran_dmix(int a0, double a1, float a2, int a3) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) int __syscall syscall_v0(void) { return (int)(7); }
__declspec(dllexport) int __syscall syscall_i1(int a0) { return (int)((long long)(a0) * 3); }
__declspec(dllexport) int __syscall syscall_i2(int a0, int a1) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __syscall syscall_i3(int a0, int a1, int a2) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5); }
__declspec(dllexport) int __syscall syscall_i5(int a0, int a1, int a2, int a3, int a4) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6 + (long long)(a4) * 7); }
__declspec(dllexport) long long __syscall syscall_q2(long long a0, int a1) { return (long long)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) double __syscall syscall_d2(double a0, int a1) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) float __syscall syscall_f2(float a0, float a1) { return (float)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) void* __syscall syscall_p2(void* a0, int a1) { return (char*)a0 + a1; }
__declspec(dllexport) void __syscall syscall_n2(int* a0, int a1) { *a0 = (int)((long long)(long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __syscall syscall_m4(char a0, short a1, int a2, long long a3) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) double __syscall syscall_dmix(int a0, double a1, float a2, int a3) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) struct S8 __syscall syscall_s8(int a0, int a1) { struct S8 r; r.a = a0 * 3; r.b = a1 * 5; return r; }
__declspec(dllexport) struct S24 __syscall syscall_s24(int a0, int a1, int a2) { struct S24 r; r.a = a0; r.b = (long long)a1 * 7; r.c = (long long)a2 * 11; return r; }
__declspec(dllexport) int __fastcall fastcall_v0(void) { return (int)(7); }
__declspec(dllexport) int __fastcall fastcall_i1(int a0) { return (int)((long long)(a0) * 3); }
__declspec(dllexport) int __fastcall fastcall_i2(int a0, int a1) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __fastcall fastcall_i3(int a0, int a1, int a2) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5); }
__declspec(dllexport) int __fastcall fastcall_i5(int a0, int a1, int a2, int a3, int a4) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6 + (long long)(a4) * 7); }
__declspec(dllexport) long long __fastcall fastcall_q2(long long a0, int a1) { return (long long)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) double __fastcall fastcall_d2(double a0, int a1) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) float __fastcall fastcall_f2(float a0, float a1) { return (float)((long long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) void* __fastcall fastcall_p2(void* a0, int a1) { return (char*)a0 + a1; }
__declspec(dllexport) void __fastcall fastcall_n2(int* a0, int a1) { *a0 = (int)((long long)(long)(a0) * 3 + (long long)(a1) * 4); }
__declspec(dllexport) int __fastcall fastcall_m4(char a0, short a1, int a2, long long a3) { return (int)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
__declspec(dllexport) double __fastcall fastcall_dmix(int a0, double a1, float a2, int a3) { return (double)((long long)(a0) * 3 + (long long)(a1) * 4 + (long long)(a2) * 5 + (long long)(a3) * 6); }
#include <stdarg.h>
__declspec(dllexport) int __cdecl cdecl_va(int n, ...) { va_list ap; int s = 0; int i; va_start(ap, n); for (i = 0; i < n; i++) s += va_arg(ap, int) * (i + 3); va_end(ap); return s; }
