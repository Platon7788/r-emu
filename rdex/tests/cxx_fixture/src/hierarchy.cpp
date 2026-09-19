// rdex C++ fixture: a designed class hierarchy, compiled AT TEST TIME by the
// host's own cl.exe (x64 and x86, /Od and /O2) — see ../mod.rs and audit
// decision D2 in docs/superpowers/plans/2026-09-18-vectre-requests-wave-6.md.
//
// Every class here exists so that a reader in a later task has a ground
// truth it knows *because we wrote the source*: MSVC RTTI (type descriptors,
// class hierarchy descriptors, base class arrays with the displacement
// triples), C++ EH FuncInfo (typed catches, catch(...)), vtables (one per
// base subobject, so `Multi` has two), COM-style interfaces with IIDs, and
// the mangled names the demangle oracle holds against UnDecorateSymbolName.
//
// It deliberately includes no header. The SDK's headers cost seconds per
// compile and nothing below needs them; what a Windows header would give —
// `GUID`, `__declspec(dllexport)` — is spelled out.
//
// Rules for editing: every class must be *used* by an exported function (or
// thrown, for the enum and the struct), or MSVC emits no RTTI for it and the
// oracle's class list (../mod.rs::HIERARCHY_TYPE_DESCRIPTORS) stops being true. Add a
// class, add it to that list, add a use.

#define EXPORT extern "C" __declspec(dllexport)
#define EXPORT_CXX __declspec(dllexport)

namespace rdex_fixture {

struct Guid {
    unsigned long data1;
    unsigned short data2;
    unsigned short data3;
    unsigned char data4[8];
};

// {8b8ac3f6-0e6a-4a4b-9a0c-6d3e0f1a2b3c}
extern "C" __declspec(selectany) const Guid IID_IWidget = {
    0x8b8ac3f6, 0x0e6a, 0x4a4b, {0x9a, 0x0c, 0x6d, 0x3e, 0x0f, 0x1a, 0x2b, 0x3c}};
// {1f2e3d4c-5b6a-7988-a1b2-c3d4e5f60718}
extern "C" __declspec(selectany) const Guid IID_IGadget = {
    0x1f2e3d4c, 0x5b6a, 0x7988, {0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18}};

// COM-style interfaces: pure virtual, no data, `novtable`.
struct __declspec(novtable) IUnknownLike {
    virtual long __stdcall QueryInterface(const Guid& iid, void** out) = 0;
    virtual unsigned long __stdcall AddRef() = 0;
    virtual unsigned long __stdcall Release() = 0;
};

struct __declspec(novtable) IWidget : IUnknownLike {
    virtual int __stdcall Size() = 0;
};

struct __declspec(novtable) IGadget : IUnknownLike {
    virtual int __stdcall Weight() = 0;
};

// The root of the polymorphic hierarchy.
class Base {
public:
    Base() : value_(1) {}
    virtual ~Base() {}
    virtual int id() const { return 1; }
    virtual int value() const { return value_; }

protected:
    int value_;
};

// Single inheritance.
class Single : public Base {
public:
    Single() { value_ = 2; }
    int id() const override { return 2; }
};

// Multiple inheritance, two vtables for one object (Base's and IWidget's),
// plus a COM interface: the `this` adjustment case.
class Multi : public Single, public IWidget, public IGadget {
public:
    Multi() : refs_(1) { value_ = 3; }
    int id() const override { return 3; }
    long __stdcall QueryInterface(const Guid& iid, void** out) override {
        if (iid.data1 == IID_IWidget.data1) {
            *out = static_cast<IWidget*>(this);
            return 0;
        }
        if (iid.data1 == IID_IGadget.data1) {
            *out = static_cast<IGadget*>(this);
            return 0;
        }
        *out = nullptr;
        return 0x80004002L;  // E_NOINTERFACE
    }
    unsigned long __stdcall AddRef() override { return ++refs_; }
    unsigned long __stdcall Release() override { return --refs_; }
    int __stdcall Size() override { return 42; }
    int __stdcall Weight() override { return 7; }

private:
    unsigned long refs_;
};

// Virtual inheritance: the diamond, so the base class array carries a
// vbtable displacement (`pdisp`/`vdisp`) rather than -1.
class Left : public virtual Base {
public:
    Left() { value_ = 4; }
    int id() const override { return 4; }
    int left_only() const { return 40; }
};

class Right : public virtual Base {
public:
    Right() { value_ = 5; }
    int id() const override { return 5; }
    int right_only() const { return 50; }
};

class Diamond : public Left, public Right {
public:
    Diamond() { value_ = 6; }
    int id() const override { return 6; }
};

// Constructor displacement (`vtordisp`): a virtual base whose overriding
// derived class calls a virtual function from its constructor. MSVC emits
// the vtordisp field and the `$4` mangled thunks for this shape.
class VBase {
public:
    virtual ~VBase() {}
    virtual int f() const { return 100; }
};

class Displaced : public virtual VBase {
public:
    Displaced() : seen_(f()) {}
    int f() const override { return 101; }
    int seen() const { return seen_; }

private:
    int seen_;
};

// Templates: instantiated for two types, so two type descriptors with the
// `?$` template form.
template <typename T>
class Boxed : public Base {
public:
    explicit Boxed(T value) : boxed_(value) { value_ = 7; }
    int id() const override { return 7; }
    T boxed() const { return boxed_; }

private:
    T boxed_;
};

// Nested namespaces.
namespace inner {
namespace deep {
class Nested : public Base {
public:
    Nested() { value_ = 8; }
    int id() const override { return 8; }
};
}  // namespace deep
}  // namespace inner

// Thrown, so they get type descriptors without a vtable: a struct (`.?AU`)
// and an enum (`.?AW4`).
struct PlainError {
    int code;
};

enum class Reason : int { None = 0, Overflow = 1, Underflow = 2 };

// A non-polymorphic struct with a nested class, thrown as well.
struct Outer {
    struct InnerType {
        int x;
    };
    InnerType inner;
};

}  // namespace rdex_fixture

using namespace rdex_fixture;

// Exported factory: every class is constructed here so that every vtable,
// every RTTI object and every type descriptor is emitted and kept.
EXPORT void* rdex_make(int kind) {
    switch (kind) {
    case 1: return new Single();
    case 2: return static_cast<Base*>(new Multi());
    case 3: return new Diamond();
    case 4: return new Displaced();
    case 5: return new Boxed<int>(5);
    case 6: return new Boxed<double>(6.0);
    case 7: return new inner::deep::Nested();
    case 8: return new Left();
    case 9: return new Right();
    default: return new Base();
    }
}

EXPORT int rdex_id(void* object) {
    return static_cast<Base*>(object)->id();
}

EXPORT void rdex_destroy(void* object) {
    delete static_cast<Base*>(object);
}

EXPORT int rdex_query_widget(void* object) {
    Multi* multi = new Multi();
    void* widget = nullptr;
    multi->QueryInterface(IID_IWidget, &widget);
    int size = widget ? static_cast<IWidget*>(widget)->Size() : -1;
    delete multi;
    (void)object;
    return size;
}

EXPORT int rdex_displaced_seen() {
    Displaced displaced;
    return displaced.seen();
}

// C++ EH: a typed throw of each of the four thrown types, and the catches
// that give the FuncInfo a catch table with typed entries and a catch(...).
// C++ linkage on purpose: under /EHc (the `c` of /EHsc) an `extern "C"`
// function is assumed not to throw, so its callers would get no catch
// table — C4297 says exactly that.
EXPORT_CXX void rdex_throw(int what) {
    switch (what) {
    case 1: throw PlainError{1};
    case 2: throw Reason::Overflow;
    case 3: throw Outer{{3}};
    case 4: throw 4;
    default: throw Single();
    }
}

EXPORT int rdex_catch_typed(int what) {
    try {
        rdex_throw(what);
    } catch (const PlainError& error) {
        return 100 + error.code;
    } catch (Reason reason) {
        return 200 + static_cast<int>(reason);
    } catch (const Outer& outer) {
        return 300 + outer.inner.x;
    } catch (int value) {
        return 400 + value;
    } catch (const Base& base) {
        return 500 + base.id();
    }
    return 0;
}

EXPORT int rdex_catch_all(int what) {
    try {
        rdex_throw(what);
    } catch (...) {
        return -1;
    }
    return 0;
}

// Nested try blocks: two FuncInfo try-block entries at different nesting
// depths, and a rethrow.
EXPORT int rdex_catch_nested(int what) {
    try {
        try {
            rdex_throw(what);
        } catch (const PlainError&) {
            throw;
        }
    } catch (...) {
        return -2;
    }
    return 0;
}

// dynamic_cast, so the RTTI is actually *walked* by the CRT at run time and
// the complete-object locator is referenced from code.
EXPORT int rdex_dynamic_cast(int kind) {
    Base* base = static_cast<Base*>(rdex_make(kind));
    int result = 0;
    if (dynamic_cast<Multi*>(base)) result |= 1;
    if (dynamic_cast<Diamond*>(base)) result |= 2;
    if (dynamic_cast<Left*>(base)) result |= 4;
    if (dynamic_cast<Right*>(base)) result |= 8;
    delete base;
    return result;
}

// A static (non-exported) function with an unmistakable name, so the PDB
// test has a symbol that is *only* in the PDB: not in the export table.
static int rdex_only_in_the_pdb(int x) {
    return x * 3 + 1;
}

EXPORT int rdex_call_static(int x) {
    return rdex_only_in_the_pdb(x);
}

// A C++-mangled export too, so the export table carries one `?…@@` name
// for the demangle oracle beside the `extern "C"` ones.
namespace rdex_fixture {
EXPORT_CXX int mangled_export(const Base& base, Boxed<int>* boxed) {
    return base.id() + (boxed ? boxed->boxed() : 0);
}
}  // namespace rdex_fixture

extern "C" int __stdcall DllMain(void*, unsigned long, void*) {
    return 1;
}
