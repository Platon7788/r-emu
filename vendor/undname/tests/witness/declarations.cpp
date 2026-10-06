// The compiler witness (task DEMANGLE-UNDNAME, phase B fix round 2): each
// declaration's meaning, in the default style's spelling, after `//`.
// `cargo xtask demangle-witness` compiles this file with cl.exe, reads the
// manglings back with dumpbin, and writes cl.tsv; tests/compiler_witness.rs
// holds the crate to it. A const or volatile variable is `extern` so that it
// has external linkage and is emitted.
extern const int* p1 = 0; // int const * p1
extern int* const p2 = 0; // int * const p2
extern const int* const p3 = 0; // int const * const p3
extern volatile int* p4 = 0; // int volatile * p4
extern int* volatile p5 = 0; // int * volatile p5
extern const volatile int* p6 = 0; // int const volatile * p6
extern int** p7 = 0; // int * * p7
extern const int** p8 = 0; // int const * * p8
extern int* const* p9 = 0; // int * const * p9
extern int** const p10 = 0; // int * * const p10
extern const int* const* const p11 = 0; // int const * const * const p11
extern int* volatile* p12 = 0; // int * volatile * p12
extern int* __restrict p13 = 0; // int * __restrict p13
extern int __unaligned* p14 = 0; // int __unaligned * p14
extern const int p15 = 0; // int const p15
extern volatile int p16 = 0; // int volatile p16
extern const int& r17 = p15; // int const & r17
extern int* const& r18 = p2; // int * const & r18
// Review round 2: the cv of a pointer the mangling carries on a return value
// and inside a template argument, which dbghelp drops.
extern int* volatile f19() { return 0; } // int * volatile __cdecl f19(void)
extern int* const f20() { return 0; } // int * const __cdecl f20(void)
template <class T> struct T21 { static int v21; };
template <> int T21<int* const[5]>::v21 = 0; // public: static int T21<int * const [5]>::v21
// Task DEMANGLE-SIG: function signatures. Each is also held, by structure,
// in rdex's tests/demangle_structure.rs (calling convention, parameters,
// class, member kind, thunk): the compiler says what the mangling means.
struct S23 {
  int m23(int, char*) const;
  static void s23();
  virtual long v23(short, ...);
};
int S23::m23(int, char*) const { return 0; } // public: int __cdecl S23::m23(int,char *)const
void S23::s23() {} // public: static void __cdecl S23::s23(void)
long S23::v23(short, ...) { return 0; } // public: virtual long __cdecl S23::v23(short,...)
extern void f24(...) {} // void __cdecl f24(...)
typedef int (*fp25)(int);
extern fp25 f25(fp25 p) { return p; } // int (__cdecl*__cdecl f25(int (__cdecl*)(int)))(int)
extern void f26(int S23::*, int (S23::*)(int, char*) const) {} // void __cdecl f26(int S23::*,int (__cdecl S23::*)(int,char *)const)
extern void __stdcall f27(int) {} // void __cdecl f27(int)
extern void __vectorcall f28(double) {} // void __vectorcall f28(double)
struct B29 { virtual void h29(); };
struct C29 { virtual void h29(); };
struct D29 : B29, C29 { void h29() override; };
void D29::h29() {} // public: virtual void __cdecl D29::h29(void) // [thunk]:public: virtual void __cdecl D29::h29`adjustor{8}' (void)
D29* make29() { return new D29; }
// Task R28 (VectRE): a static data member's trailing cv is its pointee's
// too, the pointer's own being its letter (P/Q/R/S). dbghelp prints
// `* const` for m30 (VectRE's `?m_pLastAttrName@FL2XMLNode@@0PB_WB` is
// its x86 twin), `* volatile` for v30 and `& const` for r30.
class C30 {
  static const wchar_t* m30;
  static const wchar_t* const c30;
  static volatile int* v30;
  static const int& r30;
  static const int C30::* const mp30;
  int x30;
};
const wchar_t* C30::m30 = 0; // private: static wchar_t const * C30::m30
const wchar_t* const C30::c30 = 0; // private: static wchar_t const * const C30::c30
volatile int* C30::v30 = 0; // private: static int volatile * C30::v30
const int& C30::r30 = p15; // private: static int const & C30::r30
const int C30::* const C30::mp30 = 0; // private: static int const C30::* const C30::mp30
