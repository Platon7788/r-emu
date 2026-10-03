/* Task DUMP-CORPUS: the heap witness's known object set.
 *
 * C++ classes with vftables, single and multiple inheritance, allocated
 * with `new` (the CRT's heap, which is the process heap), placed on a
 * private heap, on the stack of the parked frame, and as globals; some are
 * freed, so that stale vptrs lie in free blocks; and a heap block holds a
 * copy of a vptr as plain data (a decoy, not an object).
 *
 * Task K2 adds, each with its truth:
 * - arrays from `new[]`, with the count cookie;
 * - a UE-style pool: one big heap block, objects carved inside it at a
 *   fixed stride, one slot destroyed and returned to the pool;
 * - embedded polymorphic members;
 * - virtual inheritance (a diamond over a virtual base);
 * - one thread parked inside a constructor and one inside a destructor
 *   (each inside the base's, so the object holds the base's vptr);
 * - an object referenced only from a register (a thread parked in a
 *   machine-code stub that holds it in ebx/rbx);
 * - leaked objects, referenced from nowhere.
 *
 * Every record is taken into static storage before the heap walk; the
 * witness formats nothing until it is released (heap_witness.c). Every
 * address and vftable word a record keeps is WITNESS_ENC-encoded, so the
 * records are neither a reference to the objects nor a false vptr.
 *
 * The class names are compile-time strings, not `typeid`, so the truth is
 * the same under /GR-.
 */
#include <new>
#include <string.h>
#include "objects.h"

WitnessVftable witness_vftables[WITNESS_MAX_OBJECTS];
int witness_vftables_count;
WitnessObject witness_live[WITNESS_MAX_OBJECTS];
int witness_live_count;
WitnessFreed witness_freed[WITNESS_MAX_OBJECTS];
int witness_freed_count;
WitnessGlobal witness_globals[WITNESS_MAX_OBJECTS];
int witness_globals_count;
WitnessDecoy witness_decoys[WITNESS_MAX_OBJECTS];
int witness_decoys_count;
WitnessArray witness_arrays[WITNESS_MAX_OBJECTS];
int witness_arrays_count;
HANDLE witness_object_heap;

namespace {

/* Single inheritance: one vfptr at offset 0. */
struct Shape {
    static const char *const kName;
    virtual ~Shape() {}
    virtual int area() const { return 0; }
    int id = 0x5a5a;
};
const char *const Shape::kName = "Shape";

struct Circle : Shape {
    static const char *const kName;
    int area() const override { return 3 * r * r; }
    int r = 7;
};
const char *const Circle::kName = "Circle";

struct Rect : Shape {
    static const char *const kName;
    int area() const override { return w * h; }
    int w = 3, h = 4;
};
const char *const Rect::kName = "Rect";

/* A second polymorphic base, for multiple inheritance. Its subobject sits
 * after Shape's in Widget, at 16 on x64 and 8 on x86: past a free block's
 * list links on both, so its vptr can survive a free. */
struct Named {
    static const char *const kName;
    virtual ~Named() {}
    virtual const char *name() const { return "named"; }
    char tag[8] = {'w', 'i', 't', 'n', 'e', 's', 's', 0};
};
const char *const Named::kName = "Named";

/* Multiple inheritance: two vfptrs. */
struct Widget : Shape, Named {
    static const char *const kName;
    int area() const override { return 11; }
    const char *name() const override { return "widget"; }
    double weight = 2.5;
};
const char *const Widget::kName = "Widget";

struct Counted {
    static const char *const kName;
    virtual ~Counted() {}
    virtual int count() const { return n; }
    int n = 3;
};
const char *const Counted::kName = "Counted";

/* Three vfptrs: Widget's two and Counted's. */
struct Gadget : Widget, Counted {
    static const char *const kName;
    int count() const override { return 99; }
    char payload[40] = {0};
};
const char *const Gadget::kName = "Gadget";

/* Big enough to be a back-end block, not an LFH one, on both widths. */
struct BigShape : Shape {
    static const char *const kName;
    int area() const override { return 1; }
    char pad[20000] = {0};
};
const char *const BigShape::kName = "BigShape";

/* Task K2: virtual inheritance. Left and Right each add a virtual function,
 * so each has its own vfptr, and share one VBase: a Diamond has three
 * vfptrs, the last in the virtual base. */
struct VBase {
    static const char *const kName;
    virtual ~VBase() {}
    virtual int vb() const { return 1; }
    int v = 5;
};
const char *const VBase::kName = "VBase";

struct Left : virtual VBase {
    static const char *const kName;
    virtual int left() const { return 2; }
    int l = 6;
};
const char *const Left::kName = "Left";

struct Right : virtual VBase {
    static const char *const kName;
    virtual int right() const { return 3; }
    int rr = 7;
};
const char *const Right::kName = "Right";

struct Diamond : Left, Right {
    static const char *const kName;
    int vb() const override { return 4; }
    int d = 8;
};
const char *const Diamond::kName = "Diamond";

/* Task K2: a polymorphic class with polymorphic members: a Circle and a
 * Named embedded at offsets that are not Holder's own vfptr offsets. */
struct Holder {
    static const char *const kName;
    virtual ~Holder() {}
    virtual int held() const { return member.r; }
    int x = 1;
    Circle member;
    Named named;
};
const char *const Holder::kName = "Holder";

/* Task K2: the lifecycle classes. Phase's constructor and destructor park
 * the thread the witness chose for each, so the Built under construction
 * or destruction holds Phase's vptr while it waits. */
struct Phase {
    static const char *const kName;
    Phase();
    virtual ~Phase();
    virtual int phase() const { return p; }
    int p = 1;
};
const char *const Phase::kName = "Phase";

struct Built : Phase {
    static const char *const kName;
    Built() { b = 2; }
    ~Built() { b = 0; }
    int phase() const override { return b; }
    volatile int b = 2;
};
const char *const Built::kName = "Built";

/* The globals: dynamically initialised by the CRT before main. */
Circle g_circle;
Widget g_widget;
Gadget g_gadget;
Diamond g_diamond;
volatile ULONG_PTR g_plain[16] = {1, 2, 3, 4};

ULONG_PTR word_at(const void *p, ULONG_PTR offset) {
    return *reinterpret_cast<const ULONG_PTR *>(static_cast<const char *>(p) + offset);
}

ULONG_PTR offset_of(const void *complete, const void *sub) {
    return static_cast<ULONG_PTR>(static_cast<const char *>(sub) - static_cast<const char *>(complete));
}

/* The vfptr offsets of each class, from the casts the compiler makes. */
template <class T> int vfptrs_of(const T *p, ULONG_PTR *out) {
    out[0] = 0;
    (void)p;
    return 1;
}
int vfptrs_of(const Widget *p, ULONG_PTR *out) {
    out[0] = offset_of(p, static_cast<const Shape *>(p));
    out[1] = offset_of(p, static_cast<const Named *>(p));
    return 2;
}
int vfptrs_of(const Gadget *p, ULONG_PTR *out) {
    out[0] = offset_of(p, static_cast<const Shape *>(static_cast<const Widget *>(p)));
    out[1] = offset_of(p, static_cast<const Named *>(static_cast<const Widget *>(p)));
    out[2] = offset_of(p, static_cast<const Counted *>(p));
    return 3;
}
int vfptrs_of(const Left *p, ULONG_PTR *out) {
    out[0] = 0;
    out[1] = offset_of(p, static_cast<const VBase *>(p));
    return 2;
}
int vfptrs_of(const Right *p, ULONG_PTR *out) {
    out[0] = 0;
    out[1] = offset_of(p, static_cast<const VBase *>(p));
    return 2;
}
int vfptrs_of(const Diamond *p, ULONG_PTR *out) {
    out[0] = offset_of(p, static_cast<const Left *>(p));
    out[1] = offset_of(p, static_cast<const Right *>(p));
    out[2] = offset_of(p, static_cast<const VBase *>(p));
    return 3;
}

template <class T>
void live_as(const T *p, const char *storage, const char *state, const char *reach, const void *container,
             int index) {
    if (witness_live_count >= WITNESS_MAX_OBJECTS) return;
    WitnessObject *o = &witness_live[witness_live_count++];
    o->address = WITNESS_ENC(p);
    o->cls = T::kName;
    o->storage = storage;
    o->size = sizeof(T);
    o->vfptrs = vfptrs_of(p, o->vf_offset);
    for (int i = 0; i < o->vfptrs; i++) o->vf_value[i] = WITNESS_ENC(word_at(p, o->vf_offset[i]));
    o->state = state;
    o->reach = reach;
    o->container = container ? WITNESS_ENC(container) : 0;
    o->index = index;
}

template <class T> void live(const T *p, const char *storage, const char *reach) {
    live_as(p, storage, "live", reach, nullptr, -1);
}

/* Each class's destructor chain, per vfptr (in vfptrs_of's order): the
 * class, then every base whose destructor runs on that subobject, the
 * root last. Each destructor leaves its own class's vftable in the object
 * before the next runs, so a freed object's stale vptr is one of these. */
typedef const char *const Chain[WITNESS_MAX_CHAIN];
static Chain shape_chain[] = {{"Shape"}};
static Chain circle_chain[] = {{"Circle", "Shape"}};
static Chain rect_chain[] = {{"Rect", "Shape"}};
static Chain named_chain[] = {{"Named"}};
static Chain widget_chain[] = {{"Widget", "Shape"}, {"Widget", "Named"}};
static Chain counted_chain[] = {{"Counted"}};
static Chain gadget_chain[] = {{"Gadget", "Widget", "Shape"}, {"Gadget", "Widget", "Named"}, {"Gadget", "Counted"}};
static Chain bigshape_chain[] = {{"BigShape", "Shape"}};
static Chain vbase_chain[] = {{"VBase"}};
static Chain left_chain[] = {{"Left"}, {"Left", "VBase"}};
static Chain right_chain[] = {{"Right"}, {"Right", "VBase"}};
static Chain diamond_chain[] = {{"Diamond", "Left"}, {"Diamond", "Right"}, {"Diamond", "Right", "Left", "VBase"}};
static Chain holder_chain[] = {{"Holder"}};
static Chain phase_chain[] = {{"Phase"}};
static Chain built_chain[] = {{"Built", "Phase"}};

/* The vftables of a complete T, read from a temporary on the stack, and
 * the destructor chain of each of its vfptrs. */
template <class T> __declspec(noinline) void vftables_of(const Chain *chains) {
    T t;
    ULONG_PTR offsets[WITNESS_MAX_VFPTRS];
    int n = vfptrs_of(&t, offsets);
    for (int i = 0; i < n && witness_vftables_count < WITNESS_MAX_OBJECTS; i++) {
        WitnessVftable *v = &witness_vftables[witness_vftables_count++];
        v->cls = T::kName;
        v->offset = offsets[i];
        v->value = WITNESS_ENC(word_at(&t, offsets[i]));
        v->chain = chains[i];
    }
}

template <class T> void freed(const T *p, const char *storage) {
    if (witness_freed_count >= WITNESS_MAX_OBJECTS) return;
    WitnessFreed *f = &witness_freed[witness_freed_count++];
    f->address = WITNESS_ENC(p);
    f->cls = T::kName;
    f->storage = storage;
    f->size = sizeof(T);
}

template <class T> void global(const char *name, const T *p) {
    if (witness_globals_count >= WITNESS_MAX_OBJECTS) return;
    WitnessGlobal *g = &witness_globals[witness_globals_count++];
    g->name = name;
    g->address = WITNESS_ENC(p);
    g->size = sizeof(T);
    g->cls = T::kName;
    live(p, "global", "self");
}

/* Kept alive until the process exits: the program's own references. */
void *kept[64];
int kept_count;

template <class T> T *on_heap() {
    T *p = new T();
    kept[kept_count++] = p;
    live(p, "heap", "referenced");
    return p;
}

template <class T> T *on_private_heap() {
    void *raw = HeapAlloc(witness_object_heap, 0, sizeof(T));
    if (!raw) return nullptr;
    T *p = new (raw) T();
    kept[kept_count++] = p;
    live(p, "private_heap", "referenced");
    return p;
}

template <class T> void delete_from_heap() {
    T *p = new T();
    freed(p, "heap");
    delete p;
}

/* Freed with a live object allocated after it, so the free block lies
 * between busy ones instead of joining the heap's trailing free space,
 * and the address is not reused by a later object. */
template <class T> void free_from_private_heap() {
    void *raw = HeapAlloc(witness_object_heap, 0, sizeof(T));
    if (!raw) return;
    T *p = new (raw) T();
    freed(p, "private_heap");
    on_private_heap<Circle>();
    p->~T();
    HeapFree(witness_object_heap, 0, raw);
}

/* Task K2: leaked. The pointer is dropped; only the encoded record knows. */
template <class T> __declspec(noinline) void leak() {
    T *p = new T();
    live(p, "heap", "leaked");
}

/* Task K2: an array from new[], its elements, and the count cookie. */
template <class T> __declspec(noinline) void array_of(int count) {
    T *a = new T[count];
    kept[kept_count++] = a;
    const char *raw = reinterpret_cast<const char *>(a);
    /* MSVC writes the count in the size_t before the first element of an
     * array of a class with a destructor: recorded only when it is there. */
    const void *cookie = raw - sizeof(size_t);
    bool has_cookie = *reinterpret_cast<const size_t *>(cookie) == static_cast<size_t>(count);
    if (witness_arrays_count < WITNESS_MAX_OBJECTS) {
        WitnessArray *w = &witness_arrays[witness_arrays_count++];
        w->address = WITNESS_ENC(has_cookie ? cookie : static_cast<const void *>(raw));
        w->cls = T::kName;
        w->count = has_cookie ? static_cast<ULONG_PTR>(count) : 0;
        w->stride = sizeof(T);
    }
    for (int i = 0; i < count; i++)
        live_as(&a[i], "array", "live", "referenced", has_cookie ? cookie : static_cast<const void *>(raw), i);
}

/* Task K2: a UE-style pool, one big process-heap block with a header and
 * fixed-size slots carved inside it; the program's own table of the live
 * slots (like UObject::GObjObjects), and one slot destroyed in place and
 * linked onto the header's free list, its stale vptr left behind. */
struct PoolHeader {
    ULONG_PTR magic;
    void *free_head;
    ULONG_PTR slots;
    ULONG_PTR stride;
};
const ULONG_PTR kPoolBytes = 64 * 1024;
const ULONG_PTR kPoolFirst = 64;
const ULONG_PTR kPoolStride = 128;
void *pool_table[16];
int pool_table_count;

template <class T> T *in_pool(char *pool, int slot) {
    T *p = new (pool + kPoolFirst + slot * kPoolStride) T();
    pool_table[pool_table_count++] = p;
    live_as(p, "pool", "live", "referenced", pool, -1);
    return p;
}

__declspec(noinline) void make_pool() {
    char *pool = static_cast<char *>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, kPoolBytes));
    if (!pool) return;
    PoolHeader *h = reinterpret_cast<PoolHeader *>(pool);
    h->magic = 0x4c4f4f50; /* 'POOL' */
    h->slots = (kPoolBytes - kPoolFirst) / kPoolStride;
    h->stride = kPoolStride;
    kept[kept_count++] = pool;
    in_pool<Circle>(pool, 0);
    in_pool<Widget>(pool, 1);
    in_pool<Gadget>(pool, 2);
    in_pool<Diamond>(pool, 3);
    /* Slot 4: constructed, destroyed in place, returned to the pool. */
    Rect *gone = new (pool + kPoolFirst + 4 * kPoolStride) Rect();
    freed(gone, "pool");
    gone->~Rect();
    h->free_head = gone;
    in_pool<Rect>(pool, 5);
}

/* ---- Task K2: the threads parked mid-lifecycle -------------------------- */

HANDLE g_never;          /* never signalled: the parked threads wait on it */
HANDLE g_ctor_ready, g_dtor_ready;
volatile DWORD g_ctor_tid, g_dtor_tid;

/* Phase's constructor and destructor park the chosen threads. Built is the
 * complete class; the record is taken from inside Phase, with the vptr the
 * object holds while it waits (Phase's). */
__declspec(noinline) void park_mid(const Phase *self, const char *state, HANDLE ready) {
    const Built *as_built = static_cast<const Built *>(self);
    live_as(as_built, "heap", state, "referenced", nullptr, -1);
    SetEvent(ready);
    WaitForSingleObject(g_never, INFINITE);
}

Phase::Phase() {
    if (g_ctor_tid && GetCurrentThreadId() == g_ctor_tid) park_mid(this, "in_construction", g_ctor_ready);
}

Phase::~Phase() {
    if (g_dtor_tid && GetCurrentThreadId() == g_dtor_tid) park_mid(this, "in_destruction", g_dtor_ready);
}

DWORD WINAPI ctor_thread(void *) {
    g_ctor_tid = GetCurrentThreadId();
    Built *b = new Built();
    return static_cast<DWORD>(b->phase());
}

DWORD WINAPI dtor_thread(void *arg) {
    g_dtor_tid = GetCurrentThreadId();
    Built *b = static_cast<Built *>(arg);
    delete b;
    return 0;
}

/* The register-only object: a thread parked in a stub that holds the
 * object's address in ebx/rbx (callee-saved, so the syscall it waits in
 * keeps it there) and nowhere else. The stub's code carries the address
 * xor-ed with a key; it sets `ready` just before it waits. */
volatile LONG g_reg_ready;

__declspec(noinline) bool start_register_thread() {
    typedef LONG(NTAPI * Wait)(HANDLE, BOOLEAN, PLARGE_INTEGER);
    Wait wait = reinterpret_cast<Wait>(GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWaitForSingleObject"));
    if (!wait) return false;
    unsigned char *code = static_cast<unsigned char *>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!code) return false;
    Circle *only = new Circle();
    live(only, "heap", "register");
    const ULONG_PTR key = WITNESS_MASK;
    const ULONG_PTR enc = WITNESS_ENC(only);
    only = nullptr;
    unsigned char *c = code;
    auto put = [&c](const void *bytes, size_t n) {
        memcpy(c, bytes, n);
        c += n;
    };
    auto byte = [&c](unsigned char b) { *c++ = b; };
    ULONG_PTR ready = reinterpret_cast<ULONG_PTR>(&g_reg_ready);
    ULONG_PTR event = reinterpret_cast<ULONG_PTR>(g_never);
    ULONG_PTR target = reinterpret_cast<ULONG_PTR>(wait);
#ifdef _WIN64
    byte(0x53);                                          /* push rbx */
    put("\x48\x83\xec\x20", 4);                          /* sub rsp, 0x20 */
    put("\x48\xbb", 2); put(&enc, 8);                    /* mov rbx, enc */
    put("\x48\xb8", 2); put(&key, 8);                    /* mov rax, key */
    put("\x48\x31\xc3", 3);                              /* xor rbx, rax */
    put("\x48\xb8", 2); put(&ready, 8);                  /* mov rax, &ready */
    put("\xc7\x00\x01\x00\x00\x00", 6);                  /* mov dword [rax], 1 */
    put("\x48\xb9", 2); put(&event, 8);                  /* mov rcx, event */
    put("\x31\xd2", 2);                                  /* xor edx, edx */
    put("\x45\x31\xc0", 3);                              /* xor r8d, r8d */
    put("\x48\xb8", 2); put(&target, 8);                 /* mov rax, NtWaitForSingleObject */
    put("\xff\xd0", 2);                                  /* call rax */
    put("\x31\xc0", 2);                                  /* xor eax, eax */
    put("\x48\x83\xc4\x20", 4);                          /* add rsp, 0x20 */
    byte(0x5b);                                          /* pop rbx */
    byte(0xc3);                                          /* ret */
#else
    byte(0x53);                                          /* push ebx */
    byte(0xbb); put(&enc, 4);                            /* mov ebx, enc */
    byte(0xb8); put(&key, 4);                            /* mov eax, key */
    put("\x31\xc3", 2);                                  /* xor ebx, eax */
    byte(0xb8); put(&ready, 4);                          /* mov eax, &ready */
    put("\xc7\x00\x01\x00\x00\x00", 6);                  /* mov dword [eax], 1 */
    put("\x6a\x00", 2);                                  /* push 0 (no timeout) */
    put("\x6a\x00", 2);                                  /* push 0 (not alertable) */
    byte(0x68); put(&event, 4);                          /* push event */
    byte(0xb8); put(&target, 4);                         /* mov eax, NtWaitForSingleObject */
    put("\xff\xd0", 2);                                  /* call eax (stdcall: pops 12) */
    put("\x31\xc0", 2);                                  /* xor eax, eax */
    byte(0x5b);                                          /* pop ebx */
    put("\xc2\x04\x00", 3);                              /* ret 4 */
#endif
    FlushInstructionCache(GetCurrentProcess(), code, 4096);
    HANDLE t = CreateThread(nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(code), nullptr, 0, nullptr);
    if (!t) return false;
    CloseHandle(t);
    return true;
}

__declspec(noinline) void start_lifecycle_threads() {
    g_never = CreateEventA(nullptr, TRUE, FALSE, nullptr);
    g_ctor_ready = CreateEventA(nullptr, TRUE, FALSE, nullptr);
    g_dtor_ready = CreateEventA(nullptr, TRUE, FALSE, nullptr);
    if (!g_never || !g_ctor_ready || !g_dtor_ready) return;
    HANDLE a = CreateThread(nullptr, 0, ctor_thread, nullptr, 0, nullptr);
    Built *dying = new Built();
    HANDLE b = CreateThread(nullptr, 0, dtor_thread, dying, 0, nullptr);
    if (a) WaitForSingleObject(g_ctor_ready, 30000);
    if (b) WaitForSingleObject(g_dtor_ready, 30000);
    if (a) CloseHandle(a);
    if (b) CloseHandle(b);
    if (start_register_thread()) {
        for (int i = 0; i < 30000 && !g_reg_ready; i++) Sleep(1);
        /* From the flag to the syscall is a few instructions. */
        Sleep(100);
    }
}

__declspec(noinline) int park_in_this_frame(int (*park)(void)) {
    Circle stack_circle;
    Widget stack_widget;
    Gadget stack_gadget;
    Diamond stack_diamond;
    live(&stack_circle, "stack", "self");
    live(&stack_widget, "stack", "self");
    live(&stack_gadget, "stack", "self");
    live(&stack_diamond, "stack", "self");
    int result = park();
    /* Used after the park, so the frame holds them while it lasts. */
    volatile int sink = stack_circle.area() + stack_widget.area() + stack_gadget.count() + stack_diamond.vb();
    (void)sink;
    return result;
}

} // namespace

extern "C" int witness_objects_park(int (*park)(void)) {
    vftables_of<Shape>(shape_chain);
    vftables_of<Circle>(circle_chain);
    vftables_of<Rect>(rect_chain);
    vftables_of<Named>(named_chain);
    vftables_of<Widget>(widget_chain);
    vftables_of<Counted>(counted_chain);
    vftables_of<Gadget>(gadget_chain);
    vftables_of<BigShape>(bigshape_chain);
    vftables_of<VBase>(vbase_chain);
    vftables_of<Left>(left_chain);
    vftables_of<Right>(right_chain);
    vftables_of<Diamond>(diamond_chain);
    vftables_of<Holder>(holder_chain);
    vftables_of<Phase>(phase_chain);
    vftables_of<Built>(built_chain);
    global("g_circle", &g_circle);
    global("g_widget", &g_widget);
    global("g_gadget", &g_gadget);
    global("g_diamond", &g_diamond);
    if (witness_globals_count < WITNESS_MAX_OBJECTS) {
        WitnessGlobal *g = &witness_globals[witness_globals_count++];
        g->name = "g_plain";
        g->address = WITNESS_ENC(&g_plain[0]);
        g->size = sizeof g_plain;
        g->cls = nullptr;
    }

    witness_object_heap = HeapCreate(0, 0, 0);

    /* Interleaved with frees, so the freed blocks lie among live ones. */
    on_heap<Circle>();
    delete_from_heap<Circle>();
    /* The root class itself, freed: its stale vptr can only be its own. */
    on_heap<Rect>();
    delete_from_heap<Shape>();
    on_heap<Rect>();
    on_heap<Widget>();
    delete_from_heap<Widget>();
    on_heap<Gadget>();
    delete_from_heap<Gadget>();
    on_heap<Circle>();
    on_heap<BigShape>();
    delete_from_heap<BigShape>();
    on_heap<Rect>();
    on_heap<Widget>();
    on_heap<Diamond>();
    delete_from_heap<Diamond>();
    on_heap<Diamond>();

    /* The embedded members of a heap Holder. */
    Holder *holder = on_heap<Holder>();
    live_as(&holder->member, "embedded", "live", "embedded", holder, -1);
    live_as(&holder->named, "embedded", "live", "embedded", holder, -1);

    array_of<Circle>(3);
    array_of<Widget>(2);
    make_pool();
    leak<Rect>();
    leak<Widget>();

    if (witness_object_heap) {
        on_private_heap<Circle>();
        on_private_heap<Widget>();
        on_private_heap<Gadget>();
        free_from_private_heap<Widget>();
        free_from_private_heap<Gadget>();
    }

    /* A decoy: Circle's vptr copied into a plain heap block. */
    ULONG_PTR *decoy = static_cast<ULONG_PTR *>(HeapAlloc(GetProcessHeap(), 0, 4 * sizeof(ULONG_PTR)));
    if (decoy) {
        decoy[0] = word_at(&g_circle, 0);
        decoy[1] = decoy[2] = decoy[3] = 0;
        WitnessDecoy *d = &witness_decoys[witness_decoys_count++];
        d->address = WITNESS_ENC(decoy);
        d->value = WITNESS_ENC(decoy[0]);
        d->cls = Circle::kName;
    }

    start_lifecycle_threads();

    return park_in_this_frame(park);
}
