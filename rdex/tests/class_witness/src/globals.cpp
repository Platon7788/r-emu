// The global-objects witness (task K3a, plan K3 of
// `docs/superpowers/plans/2026-10-09-k3-data-map.md`).
//
// `cargo xtask class-witness` compiles this file with cl.exe for each of
// {x86, x64} x {/GR, /GR-} x {/Od, /O2} x {/MD, /MT}, with /Zi and
// /DEBUG:FULL, and reads the data truth back from each PDB: the data symbols
// with their types and sizes, the data publics, the CRT table brackets
// (`__x?_a`/`__x?_z`) and their entries, each `??__E` dynamic initializer
// and `??__F` atexit destructor with the global it serves, the `??_C@`
// string literals and the `__imp_` slots. The PDB carries no record of an
// explicit `atexit` call, so this file does: the line that registers one
// ends in
//
//     // @atexit <the registered function, as the PDB names its procedure>
//
// No #include, as in `witness.cpp`: a header's globals would be truth nobody
// wrote down. What the CRT declares is declared here by hand. Every object is
// reached from `main` through values chosen from `argc`, so that no optimiser
// can drop or fold it.

extern "C" int __cdecl atexit(void(__cdecl*)(void));

// The TLS callback's type (`PIMAGE_TLS_CALLBACK`), spelled without
// <winnt.h>.
typedef void(__stdcall* tls_callback_fn)(void*, unsigned long, void*);

namespace gw {

// ---------------------------------------------------------------------------
// Plain typed globals: counters of three widths, a const table in .rdata,
// exported mangled data, a zero-filled array in .bss.
// ---------------------------------------------------------------------------
volatile int g_seed = 3;
int g_counter_int = 1;
short g_counter_short = 2;
char g_counter_char = 3;
int g_bss_block[64];
const int g_const_table[6] = {2, 3, 5, 7, 11, 13};
__declspec(dllexport) int g_exported_int = 0x1234;
__declspec(dllexport) double g_exported_doubles[3] = {0.5, 1.5, 2.5};
const char g_name_array[] = "a typed char array, not a literal";

__declspec(noinline) int seed() { return g_seed; }

// ---------------------------------------------------------------------------
// Polymorphic globals, dynamically initialised: a constructor inlined into
// the initializer, one called out of line, multiple inheritance, a virtual
// base, and an array of them.
// ---------------------------------------------------------------------------
struct Base {
    int b;
    Base() : b(seed()) {}
    virtual ~Base() { g_counter_int += b; }
    virtual int f() const { return b; }
};

struct OutOfLine : Base {
    int o;
    OutOfLine();
    ~OutOfLine() override;
    int f() const override;
};
__declspec(noinline) OutOfLine::OutOfLine() : o(seed() + 1) {}
__declspec(noinline) OutOfLine::~OutOfLine() { g_counter_int += o; }
__declspec(noinline) int OutOfLine::f() const { return o * 2; }

struct Left {
    int lv;
    Left() : lv(seed() + 2) {}
    virtual ~Left() {}
    virtual int left() const { return lv; }
};

struct Right {
    int rv;
    Right() : rv(seed() + 3) {}
    virtual ~Right() {}
    virtual int right() const { return rv; }
};

struct Multi : Left, Right {
    int m;
    Multi() : m(seed() + 4) {}
    int left() const override { return m + lv; }
    int right() const override { return m + rv; }
};

struct VBase {
    int vb;
    VBase() : vb(seed() + 5) {}
    virtual ~VBase() {}
    virtual int v() const { return vb; }
};

struct VDerived : virtual VBase {
    int vd;
    VDerived() : vd(seed() + 6) {}
    int v() const override { return vd + vb; }
};

Base g_inline;
OutOfLine g_out_of_line;
Multi g_multi;
VDerived g_vderived;
Base g_base_array[3];

// A non-polymorphic global with a constructor and a destructor: a `??__E`
// and a `??__F`, and no vftable for anything to find.
struct Plain {
    int a;
    int c;
    Plain() : a(seed()), c(seed() * 2) {}
    ~Plain() { g_counter_short = static_cast<short>(a + c); }
};
Plain g_plain;

// ---------------------------------------------------------------------------
// Pointer tables: a const function-pointer table (.rdata), a writable one
// (.data), and a pointer to a global.
// ---------------------------------------------------------------------------
typedef int (*op_fn)(int);
__declspec(noinline) int op_add(int x) { return x + g_seed; }
__declspec(noinline) int op_mul(int x) { return x * (g_seed + 1); }
__declspec(noinline) int op_neg(int x) { return -x - g_seed; }
__declspec(noinline) int op_xor(int x) { return x ^ (g_seed + 7); }
op_fn const g_fn_table[3] = {op_add, op_mul, op_neg};
op_fn g_fn_table_rw[2] = {op_xor, op_add};
int* g_pointer_to_counter = &g_counter_int;

// ---------------------------------------------------------------------------
// The decoys. A null-bracketed run of function pointers in .rdata: the shape
// of a CRT table that is not one. A polymorphic object initialised at
// compile time: its vptr word equals a vftable head and no initializer
// stores it.
// ---------------------------------------------------------------------------
__declspec(noinline) void decoy_a() { g_counter_char = 'a'; }
__declspec(noinline) void decoy_b() { g_counter_char = 'b'; }
typedef void (*void_fn)();
void_fn const g_decoy_bracket[4] = {nullptr, decoy_a, decoy_b, nullptr};

struct Literal {
    int x;
    constexpr explicit Literal(int v) : x(v) {}
    virtual int lit() const { return x; }
};
constinit Literal g_constinit_poly{9};

// ---------------------------------------------------------------------------
// A dynamically initialised int whose initializer registers an explicit
// `atexit` function.
// ---------------------------------------------------------------------------
}  // namespace gw

extern "C" void __cdecl gw_on_exit() { gw::g_counter_int = 0; }

namespace gw {
int g_registered = atexit(gw_on_exit) + seed();  // @atexit gw_on_exit

// A `thread_local` with a dynamic initializer (`__dyn_tls_init`, `.CRT$XDL`).
thread_local int t_dynamic = seed() + 40;
}  // namespace gw

// ---------------------------------------------------------------------------
// A C initializer in `.CRT$XIU` and a TLS callback in `.CRT$XLB`.
// ---------------------------------------------------------------------------
extern "C" int __cdecl gw_c_initializer(void) {
    gw::g_counter_char = 'i';
    return 0;
}
#pragma section(".CRT$XIU", long, read)
extern "C" __declspec(allocate(".CRT$XIU")) int(__cdecl* const gw_xiu_entry)(void) = gw_c_initializer;

extern "C" void __stdcall gw_tls_callback(void*, unsigned long reason, void*) {
    if (reason == 1) {
        gw::g_counter_short = static_cast<short>(gw::g_counter_short + 1);
    }
}
#pragma section(".CRT$XLB", long, read)
extern "C" __declspec(allocate(".CRT$XLB")) const tls_callback_fn gw_tls_entry = gw_tls_callback;

#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:gw_tls_entry")
#pragma comment(linker, "/INCLUDE:gw_xiu_entry")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_gw_tls_entry")
#pragma comment(linker, "/INCLUDE:_gw_xiu_entry")
#endif

// The sink every string literal is handed to, so that each stays in the
// image under its `??_C@` name.
static volatile const void* g_sink;
__declspec(noinline) static int sink(const void* p) {
    g_sink = p;
    return 1;
}

int main(int argc, char**) {
    using namespace gw;
    int k = argc;
    int total = 0;
    total += sink("the narrow literal");
    total += sink(L"the wide literal");
    total += sink(k > 2 ? "a second narrow literal" : g_name_array);

    Base* bases[5] = {&g_inline, &g_out_of_line, &g_base_array[0], &g_base_array[1],
                      &g_base_array[2]};
    total += bases[k % 5]->f();
    Left* l = &g_multi;
    Right* r = &g_multi;
    total += l->left() + r->right();
    VBase* vb = &g_vderived;
    total += vb->v();
    total += g_plain.a + g_plain.c;

    total += g_fn_table[k % 3](k) + g_fn_table_rw[k % 2](k);
    total += *g_pointer_to_counter + g_counter_short + g_counter_char;
    total += g_const_table[k % 6] + g_bss_block[k % 64] + g_exported_int;
    total += static_cast<int>(g_exported_doubles[k % 3]);
    void_fn d = g_decoy_bracket[1 + k % 2];
    d();
    total += g_constinit_poly.lit();
    total += g_registered + t_dynamic;
    return total & 0x7f;
}
