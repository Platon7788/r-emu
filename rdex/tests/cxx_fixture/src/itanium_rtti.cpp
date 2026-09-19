// rdex C++ fixture: Itanium-ABI RTTI laid out by a real compiler, compiled AT
// TEST TIME by the host's clang as
//
//     clang++ --target=x86_64-w64-windows-gnu -shared -nostdlib -fuse-ld=lld
//
// — see ../mod.rs and audit decision D2. This host has clang and lld but no
// MinGW sysroot, so there is no libstdc++/libsupc++ to link the three
// `__cxxabiv1` typeinfo vtables from. They are **defined here as dummies**:
// a class with the right mangled name and a key function is enough for the
// compiler to emit `_ZTVN10__cxxabiv117__class_type_infoE` (and the `si` and
// `vmi` variants) into this very DLL, so every `_ZTI…` object below can
// point its vtable slot at them and the DLL links with no sysroot at all.
// What the vtables *contain* is irrelevant to a reader: the Itanium RTTI
// reader distinguishes the three typeinfo kinds by which vtable a typeinfo
// object points at, which is a name, not a body.
//
// No header is included (`-nostdinc`): `std::type_info` is declared here in
// the shape the ABI fixes (a vptr and a `const char*` name).
//
// Rules for editing: the class list ../mod.rs::ITANIUM_TYPEINFO_NAMES is the demangle
// oracle's ground truth for the `_ZTS` names this DLL exports. Add a class,
// add it there, and make sure it is used by an exported function (an unused
// class emits no typeinfo).

namespace std {
class type_info {
public:
    virtual ~type_info();
    const char* __type_name;
};
type_info::~type_info() {}
}  // namespace std

namespace __cxxabiv1 {
class __class_type_info : public std::type_info {
public:
    virtual ~__class_type_info();
};
__class_type_info::~__class_type_info() {}

class __si_class_type_info : public __class_type_info {
public:
    virtual ~__si_class_type_info();
};
__si_class_type_info::~__si_class_type_info() {}

class __vmi_class_type_info : public __class_type_info {
public:
    virtual ~__vmi_class_type_info();
};
__vmi_class_type_info::~__vmi_class_type_info() {}
}  // namespace __cxxabiv1

// A deleting destructor calls `operator delete`; with no libstdc++ that is
// ours to define. Nothing here allocates, so it is a no-op.
void operator delete(void*) noexcept {}
void operator delete(void*, unsigned long long) noexcept {}
extern "C" void __cxa_pure_virtual() {}

// Placement new, declared by hand since <new> is not included.
inline void* operator new(unsigned long long, void* where) noexcept {
    return where;
}

#define EXPORT extern "C" __attribute__((dllexport))

namespace rdex_fixture {

// The root: `__class_type_info` (no bases).
class Base {
public:
    Base() : value_(1) {}
    virtual ~Base() {}
    virtual int id() const { return 1; }

protected:
    int value_;
};

// Single public non-virtual inheritance: `__si_class_type_info`.
class Single : public Base {
public:
    Single() { value_ = 2; }
    int id() const override { return 2; }
};

// An interface with no data, for the multiple-inheritance case.
class IWidget {
public:
    virtual ~IWidget() {}
    virtual int size() const = 0;
};

// Multiple inheritance: `__vmi_class_type_info` with two base entries, the
// second at a non-zero offset (the `offset_flags` field).
class Multi : public Single, public IWidget {
public:
    Multi() { value_ = 3; }
    int id() const override { return 3; }
    int size() const override { return 42; }
};

// Virtual inheritance: `__vmi_class_type_info` with the `__virtual_mask`
// flag and a negative vbase offset in `offset_flags`.
class Left : public virtual Base {
public:
    Left() { value_ = 4; }
    int id() const override { return 4; }
};

class Right : public virtual Base {
public:
    Right() { value_ = 5; }
    int id() const override { return 5; }
};

class Diamond : public Left, public Right {
public:
    Diamond() { value_ = 6; }
    int id() const override { return 6; }
};

// A template, instantiated twice.
template <typename T>
class Boxed : public Base {
public:
    explicit Boxed(T value) : boxed_(value) { value_ = 7; }
    int id() const override { return 7; }

private:
    T boxed_;
};

namespace inner {
namespace deep {
class Nested : public Base {
public:
    Nested() { value_ = 8; }
    int id() const override { return 8; }
};
}  // namespace deep
}  // namespace inner

// Non-public inheritance: the `__non_diamond_repeat_mask`/`__public_mask`
// bits are what differ in `offset_flags`.
class Hidden : private Base {
public:
    Hidden() { value_ = 9; }
    int id() const override { return 9; }
    int reveal() const { return value_; }
};

}  // namespace rdex_fixture

using namespace rdex_fixture;

// Storage for the objects: no heap without a CRT, so a static arena.
alignas(16) static unsigned char arena[16][128];

EXPORT void* rdex_make(int kind) {
    void* slot = arena[kind & 15];
    switch (kind) {
    case 1: return new (slot) Single();
    case 2: return static_cast<Base*>(new (slot) Multi());
    case 3: return new (slot) Diamond();
    case 4: return new (slot) Boxed<int>(4);
    case 5: return new (slot) Boxed<double>(5.0);
    case 6: return new (slot) inner::deep::Nested();
    case 7: return new (slot) Left();
    case 8: return new (slot) Right();
    case 9: {
        Hidden* hidden = new (slot) Hidden();
        return hidden;
    }
    default: return new (slot) Base();
    }
}

EXPORT int rdex_id(void* object) {
    return static_cast<Base*>(object)->id();
}

EXPORT int rdex_hidden_reveal(void* object) {
    return static_cast<Hidden*>(object)->reveal();
}

// The MinGW DLL entry point, with the CRT's name and nothing behind it.
extern "C" int __stdcall DllMainCRTStartup(void*, unsigned long, void*) {
    return 1;
}
