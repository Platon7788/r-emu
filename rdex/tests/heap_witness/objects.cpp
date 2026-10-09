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
 * - leaked objects, referenced from nowhere;
 * - the code review's counter-examples (task K2, stage RED), each with
 *   classes of its own: an inline constructor that finished in a parked
 *   frame, two objects of one class on one thread, a vftable whose first
 *   slot is not the destructor, a destructor that constructs, a vftable
 *   compared and never stored, an array whose element has a polymorphic
 *   member, a header pointing at a live member, and an MI object copied
 *   into a byte buffer (a decoy).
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
#include <typeinfo>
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
WitnessForeign witness_foreign[WITNESS_MAX_FOREIGN];
int witness_foreign_count;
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
    /* Mid-lifecycle objects are recorded by the thread that parks with them. */
    o->thread = strcmp(state, "live") != 0 ? GetCurrentThreadId() : 0;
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
template <class T> __declspec(noinline) T *array_of(int count) {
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
    return a;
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
}

/* ---- Task K2, stage RED: the code review's counter-examples -------------
 *
 * Each case has classes of its own, so the truth of the cases above stays
 * as it was. Every thread here is started, records its objects and parks
 * before the next one starts (the records are not shared safely), and
 * waits on g_never like the lifecycle threads. Nothing here writes code:
 * the shapes are whatever MSVC makes of ordinary C++, and which mechanism
 * each build produced is read from its disassembly, not assumed. */

HANDLE g_red_ready[10];

/* Signal `ready` and wait forever: the frames below this one are parked. */
__declspec(noinline) void park_here(HANDLE ready) {
    SetEvent(ready);
    WaitForSingleObject(g_never, INFINITE);
}

/* 1. A constructor that may be inlined, finished in the frame that parks.
 * Truth: the Widget2 is live (its construction is over). */
struct Base2 {
    static const char *const kName;
    virtual ~Base2() {}
    virtual int f() const { return a; }
    int a = 1;
};
const char *const Base2::kName = "Base2";

struct Widget2 : Base2 {
    static const char *const kName;
    Widget2() { w = 3; }
    int f() const override { return w; }
    volatile int w;
};
const char *const Widget2::kName = "Widget2";

DWORD WINAPI inline_ctor_thread(void *) {
    Widget2 *w = new Widget2();
    live(w, "heap", "referenced");
    park_here(g_red_ready[0]);
    /* Used after the park, so the parked frame holds it. */
    return static_cast<DWORD>(w->f());
}

/* 2. Two objects of one class on one thread: the first finished and held
 * by the outer frame, the second parked inside its base's (not inlined)
 * constructor. Truth: the first live, the second in construction. */
struct Phase2 {
    static const char *const kName;
    Phase2();
    virtual ~Phase2() {}
    virtual int phase() const { return p; }
    int p = 1;
};
const char *const Phase2::kName = "Phase2";

struct Built2 : Phase2 {
    static const char *const kName;
    Built2() { b = 2; }
    int phase() const override { return b; }
    volatile int b = 2;
};
const char *const Built2::kName = "Built2";

volatile DWORD g_two_tid;
volatile LONG g_two_park;

__declspec(noinline) Phase2::Phase2() {
    if (g_two_park && GetCurrentThreadId() == g_two_tid) {
        live_as(static_cast<const Built2 *>(this), "heap", "in_construction", "referenced", nullptr, -1);
        park_here(g_red_ready[1]);
    }
}

__declspec(noinline) Built2 *second_built2() { return new Built2(); }

DWORD WINAPI two_objects_thread(void *) {
    g_two_tid = GetCurrentThreadId();
    Built2 *done = new Built2();
    live(done, "heap", "referenced");
    g_two_park = 1;
    Built2 *second = second_built2();
    return static_cast<DWORD>(done->phase() + second->phase());
}

/* 3. A vftable whose first slot is not the destructor: the thread parks two
 * direct calls inside run() (slot 0), holding the Runner, while a Note a
 * helper constructed (and returned from) lives in run()'s frame, and a
 * second Note run() constructed itself (its implicit constructor inlined
 * where the compiler inlines: a Note vptr store inside slot 0's function).
 * Truth: all three live. */
struct Runner {
    static const char *const kName;
    virtual void run();
    virtual ~Runner() {}
    volatile int n = 4;
};
const char *const Runner::kName = "Runner";

struct Note {
    static const char *const kName;
    virtual ~Note() {}
    virtual int note() const { return v; }
    int v = 9;
};
const char *const Note::kName = "Note";

__declspec(noinline) Note *construct_note(void *at) { return new (at) Note(); }

__declspec(noinline) void runner_inner(Runner *r) {
    park_here(g_red_ready[2]);
    r->n += 1;
}

__declspec(noinline) void runner_outer(Runner *r) {
    runner_inner(r);
    r->n += 2;
}

__declspec(noinline) void Runner::run() {
    alignas(Note) unsigned char storage[sizeof(Note)];
    Note *note = construct_note(storage);
    live(note, "stack", "self");
    Note direct;
    live(&direct, "stack", "self");
    runner_outer(this);
    n += note->note() + direct.note();
    note->~Note();
}

DWORD WINAPI runner_thread(void *) {
    Runner *r = new Runner();
    live(r, "heap", "referenced");
    r->run();
    return static_cast<DWORD>(r->n);
}

/* 4. A destructor that constructs: ~Holder2 makes a Logger on its stack,
 * and Logger's constructor parks the chosen thread. Truth: the Holder2 in
 * destruction, the Logger in construction. The Holder2's address reaches
 * the constructor encoded, so no plain pointer to it is added. */
struct Logger {
    static const char *const kName;
    Logger();
    virtual ~Logger() {}
    virtual int lines() const { return l; }
    int l = 0;
};
const char *const Logger::kName = "Logger";

struct Holder2 {
    static const char *const kName;
    virtual ~Holder2();
    virtual int h() const { return x; }
    volatile int x = 2;
};
const char *const Holder2::kName = "Holder2";

volatile DWORD g_logger_tid;
ULONG_PTR g_holder2_enc;

__declspec(noinline) Logger::Logger() {
    if (g_logger_tid && GetCurrentThreadId() == g_logger_tid) {
        live_as(this, "stack", "in_construction", "self", nullptr, -1);
        const Holder2 *dying = reinterpret_cast<const Holder2 *>(WITNESS_DEC(g_holder2_enc));
        live_as(dying, "heap", "in_destruction", "referenced", nullptr, -1);
        park_here(g_red_ready[3]);
    }
}

__declspec(noinline) Holder2::~Holder2() {
    Logger l;
    x = l.lines();
}

DWORD WINAPI holder2_thread(void *arg) {
    g_logger_tid = GetCurrentThreadId();
    delete static_cast<Holder2 *>(arg);
    return 0;
}

/* 5. A vftable compared and never stored: a Final5 made elsewhere, tested
 * with typeid and dynamic_cast against its final class and called through
 * it, in the frame that parks. MSVC may or may not compare the vptr with
 * the vftable's address; the disassembly says which. Truth: live. */
struct Base5 {
    static const char *const kName;
    virtual ~Base5() {}
    virtual int f() const { return 1; }
    int a = 1;
};
const char *const Base5::kName = "Base5";

struct Final5 final : Base5 {
    static const char *const kName;
    int f() const override { return b; }
    int b = 2;
};
const char *const Final5::kName = "Final5";

__declspec(noinline) Base5 *make_final5() { return new Final5(); }

DWORD WINAPI final_thread(void *) {
    Base5 *p = make_final5();
    live(static_cast<Final5 *>(p), "heap", "referenced");
    int k = typeid(*p) == typeid(Final5) ? 1 : 0;
    Final5 *q = dynamic_cast<Final5 *>(p);
    if (q) k += q->f();
    park_here(g_red_ready[4]);
    return static_cast<DWORD>(k + p->f() + (q ? q->f() : 0));
}

/* 6. An array whose element has a polymorphic member. */
struct Member {
    static const char *const kName;
    virtual ~Member() {}
    virtual int m() const { return k; }
    int k = 6;
};
const char *const Member::kName = "Member";

struct Cell {
    static const char *const kName;
    virtual ~Cell() {}
    virtual int c() const { return m.m() + z; }
    int z = 1;
    Member m;
};
const char *const Cell::kName = "Cell";

/* 7. A header pointing at a live member: Holder3 is not polymorphic, its
 * first word points at its second Item. */
struct Item {
    static const char *const kName;
    virtual ~Item() {}
    virtual int item() const { return i; }
    int i = 7;
};
const char *const Item::kName = "Item";

struct Holder3 {
    Item *current;
    Item items[2];
};

__declspec(noinline) void make_holder3() {
    Holder3 *h = new Holder3();
    h->current = &h->items[1];
    kept[kept_count++] = h;
    live_as(&h->items[0], "embedded", "live", "embedded", h, -1);
    live_as(&h->items[1], "embedded", "live", "embedded", h, -1);
}

/* 8. An MI object copied byte for byte into a heap byte buffer larger than
 * it, at offset 16: vptr words that are data, not an object. Each copied
 * vptr word is a decoy. */
__declspec(noinline) void make_copy_decoy() {
    const ULONG_PTR at = 16;
    const ULONG_PTR bytes = at + sizeof(Gadget) + 64;
    char *buf = new char[bytes];
    memset(buf, 0, bytes);
    memcpy(buf + at, &g_gadget, sizeof(Gadget));
    kept[kept_count++] = buf;
    ULONG_PTR offsets[WITNESS_MAX_VFPTRS];
    int n = vfptrs_of(&g_gadget, offsets);
    for (int i = 0; i < n && witness_decoys_count < WITNESS_MAX_OBJECTS; i++) {
        WitnessDecoy *d = &witness_decoys[witness_decoys_count++];
        d->address = WITNESS_ENC(buf + at + offsets[i]);
        d->value = WITNESS_ENC(word_at(buf + at, offsets[i]));
        d->cls = Gadget::kName;
    }
}

/* ---- Task K2, fix round G3: the re-review's counter-examples ------------
 *
 * Each has classes of its own, and each parks the same way as the cases
 * above: started alone, recorded from inside the parked thread, waiting on
 * g_never. Plain C++; which mechanism each build produced is read from its
 * disassembly. */

/* 9. (C1) A copy constructor parked inside its member's copy: Whole9's copy
 * constructor stores its vptr, then copies `part` through Part9's copy
 * constructor, which parks; the source is used after the member copy, so the
 * copying frame holds it (a callee-saved register, or the frame). Truth: the
 * copy and its Part9 in construction, the source and its Part9 live. */
struct Part9 {
    static const char *const kName;
    Part9() {}
    Part9(const Part9 &o);
    virtual ~Part9() {}
    virtual int part() const { return q; }
    volatile int q = 3;
};
const char *const Part9::kName = "Part9";

struct Whole9 {
    static const char *const kName;
    Whole9() {}
    Whole9(const Whole9 &o);
    virtual ~Whole9() {}
    virtual int whole() const { return y + z + part.part(); }
    volatile int y = 4;
    Part9 part;
    volatile int z = 5;
};
const char *const Whole9::kName = "Whole9";

volatile DWORD g_copy_tid;
ULONG_PTR g_copy_src_enc, g_copy_dst_enc;

__declspec(noinline) Part9::Part9(const Part9 &o) : q(o.q) {
    if (g_copy_tid && GetCurrentThreadId() == g_copy_tid) {
        const Whole9 *dst = reinterpret_cast<const Whole9 *>(WITNESS_DEC(g_copy_dst_enc));
        const Whole9 *src = reinterpret_cast<const Whole9 *>(WITNESS_DEC(g_copy_src_enc));
        live_as(dst, "heap", "in_construction", "referenced", nullptr, -1);
        live_as(this, "embedded", "in_construction", "embedded", dst, -1);
        live(src, "heap", "referenced");
        live_as(&src->part, "embedded", "live", "embedded", src, -1);
        park_here(g_red_ready[5]);
        /* Used after the park, so a frame holds it. */
        q = q + 1;
    }
}

__declspec(noinline) Whole9::Whole9(const Whole9 &o) : y(o.y), part(o.part) { z = o.z + 1; }

DWORD WINAPI copy_thread(void *) {
    Whole9 *src = new Whole9();
    kept[kept_count++] = src;
    g_copy_src_enc = WITNESS_ENC(src);
    void *raw = operator new(sizeof(Whole9));
    g_copy_dst_enc = WITNESS_ENC(raw);
    g_copy_tid = GetCurrentThreadId();
    Whole9 *dst = new (raw) Whole9(*src);
    return static_cast<DWORD>(dst->whole());
}

/* 10. (C2) A constructor that stores its two vptrs and parks inside a case
 * of a switch dense enough for a jump table (twelve cases, each its own
 * call: seven made a chain of compares at /O1). Truth: in construction. */
struct SwA {
    static const char *const kName;
    virtual ~SwA() {}
    virtual int a() const { return ia; }
    int ia = 1;
};
const char *const SwA::kName = "SwA";

struct SwB {
    static const char *const kName;
    virtual ~SwB() {}
    virtual int b() const { return ib; }
    int ib = 2;
};
const char *const SwB::kName = "SwB";

struct Switch10 : SwA, SwB {
    static const char *const kName;
    explicit Switch10(int mode = 0);
    int a() const override { return s; }
    int b() const override { return s + 1; }
    volatile int s = 0;
};
const char *const Switch10::kName = "Switch10";

int vfptrs_of(const Switch10 *p, ULONG_PTR *out) {
    out[0] = offset_of(p, static_cast<const SwA *>(p));
    out[1] = offset_of(p, static_cast<const SwB *>(p));
    return 2;
}

volatile int g_switch_mode;
__declspec(noinline) int sw0() { return 10; }
__declspec(noinline) int sw1() { return 11; }
__declspec(noinline) int sw2() { return 12; }
__declspec(noinline) int sw3() { return 13; }
__declspec(noinline) int sw4() { return 14; }
__declspec(noinline) int sw5() { return 15; }
__declspec(noinline) int sw7() { return 17; }
__declspec(noinline) int sw8() { return 18; }
__declspec(noinline) int sw9() { return 19; }
__declspec(noinline) int sw10() { return 20; }
__declspec(noinline) int sw11() { return 21; }

__declspec(noinline) void park_switch(const Switch10 *self) {
    live_as(self, "heap", "in_construction", "referenced", nullptr, -1);
    park_here(g_red_ready[6]);
}

__declspec(noinline) Switch10::Switch10(int mode) {
    switch (mode) {
    case 0: s = sw0(); break;
    case 1: s = sw1(); break;
    case 2: s = sw2(); break;
    case 3: s = sw3(); break;
    case 4: s = sw4(); break;
    case 5: s = sw5(); break;
    case 6: park_switch(this); break;
    case 7: s = sw7(); break;
    case 8: s = sw8(); break;
    case 9: s = sw9(); break;
    case 10: s = sw10(); break;
    case 11: s = sw11(); break;
    default: s = -1; break;
    }
    s = s + 2;
}

DWORD WINAPI switch_thread(void *) {
    Switch10 *p = new Switch10(g_switch_mode);
    return static_cast<DWORD>(p->s);
}

/* 11. (C3) A virtual destructor that is not the vftable's first slot: the
 * thread parks inside ~Late11 while deleting a Later11. Truth: in
 * destruction, holding Late11's vptr. */
struct Late11 {
    static const char *const kName;
    virtual int first() const { return 1; }
    virtual int second() const { return v; }
    virtual ~Late11();
    volatile int v = 3;
};
const char *const Late11::kName = "Late11";

struct Later11 : Late11 {
    static const char *const kName;
    int first() const override { return w; }
    ~Later11() { w = 0; }
    volatile int w = 5;
};
const char *const Later11::kName = "Later11";

volatile DWORD g_late_tid;

__declspec(noinline) Late11::~Late11() {
    if (g_late_tid && GetCurrentThreadId() == g_late_tid) {
        live_as(static_cast<const Later11 *>(this), "heap", "in_destruction", "referenced", nullptr, -1);
        park_here(g_red_ready[7]);
    }
    v = 0;
}

DWORD WINAPI late_thread(void *arg) {
    g_late_tid = GetCurrentThreadId();
    delete static_cast<Late11 *>(arg);
    return 0;
}

/* 12. (I1) A structure whose first word is 1, then a polymorphic member: the
 * shape of a new[] block of one element. Truth: the member, embedded. */
struct Poly12 {
    static const char *const kName;
    virtual ~Poly12() {}
    virtual int p() const { return k; }
    int k = 12;
};
const char *const Poly12::kName = "Poly12";

struct Counted12 {
    size_t n = 1;
    Poly12 p;
};

__declspec(noinline) void make_counted12() {
    Counted12 *c = new Counted12();
    kept[kept_count++] = c;
    live_as(&c->p, "embedded", "live", "embedded", c, -1);
}

/* 13. (I2) A polymorphic owner whose byte buffer holds a copied vptr word.
 * Truth: the owner live, the word a decoy. */
struct Copied13 {
    static const char *const kName;
    virtual ~Copied13() {}
    virtual int c() const { return c13; }
    int c13 = 13;
};
const char *const Copied13::kName = "Copied13";

struct Owner13 {
    static const char *const kName;
    virtual ~Owner13() {}
    virtual int o() const { return k; }
    int k = 1;
    alignas(8) char buf[48];
};
const char *const Owner13::kName = "Owner13";

__declspec(noinline) ULONG_PTR copied13_vptr() {
    Copied13 tmp;
    return word_at(&tmp, 0);
}

__declspec(noinline) void make_owner13() {
    Owner13 *o = new Owner13();
    memset(o->buf, 0, sizeof o->buf);
    ULONG_PTR word = copied13_vptr();
    memcpy(o->buf + 8, &word, sizeof word);
    kept[kept_count++] = o;
    live(o, "heap", "referenced");
    if (witness_decoys_count < WITNESS_MAX_OBJECTS) {
        WitnessDecoy *d = &witness_decoys[witness_decoys_count++];
        d->address = WITNESS_ENC(o->buf + 8);
        d->value = WITNESS_ENC(word);
        d->cls = Copied13::kName;
    }
}

static Chain part9_chain[] = {{"Part9"}};
static Chain whole9_chain[] = {{"Whole9"}};
static Chain swa_chain[] = {{"SwA"}};
static Chain swb_chain[] = {{"SwB"}};
static Chain switch10_chain[] = {{"Switch10", "SwA"}, {"Switch10", "SwB"}};
static Chain late11_chain[] = {{"Late11"}};
static Chain later11_chain[] = {{"Later11", "Late11"}};
static Chain poly12_chain[] = {{"Poly12"}};
static Chain copied13_chain[] = {{"Copied13"}};
static Chain owner13_chain[] = {{"Owner13"}};

/* ---- Task K2, fix round G4: the second review's counter-examples ------- */

/* 14. (M-3) A virtual f(int flags) that tests its low bit and calls a
 * function, in a slot before the virtual destructor: it is not the deleting
 * destructor, and must not take the destructor's place as the walk's seed.
 * The thread parks inside ~Steal14 while deleting a Stolen14. Truth: in
 * destruction. */
volatile int g_steal14;
__declspec(noinline) int steal14_g() { return g_steal14 + 14; }

struct Steal14 {
    static const char *const kName;
    virtual void f(int flags) {
        if (flags & 1) g_steal14 = steal14_g();
    }
    virtual ~Steal14();
    volatile int s = 14;
};
const char *const Steal14::kName = "Steal14";

struct Stolen14 : Steal14 {
    static const char *const kName;
    ~Stolen14() { t = 0; }
    volatile int t = 4;
};
const char *const Stolen14::kName = "Stolen14";

volatile DWORD g_steal_tid;

__declspec(noinline) Steal14::~Steal14() {
    if (g_steal_tid && GetCurrentThreadId() == g_steal_tid) {
        live_as(static_cast<const Stolen14 *>(this), "heap", "in_destruction", "referenced", nullptr, -1);
        park_here(g_red_ready[8]);
    }
    s = 0;
}

DWORD WINAPI steal_thread(void *arg) {
    g_steal_tid = GetCurrentThreadId();
    delete static_cast<Steal14 *>(arg);
    return 0;
}

/* 15. (I-3) A COM-style structure: a reference count of 2, then two members
 * of a class with two vfptrs. The shape of a new[] block of two elements;
 * the class is never allocated by new[]. Truth: the members, embedded. */
struct IA15 {
    static const char *const kName;
    virtual ~IA15() {}
    virtual int a() const { return 1; }
};
const char *const IA15::kName = "IA15";

struct IB15 {
    static const char *const kName;
    virtual ~IB15() {}
    virtual int b() const { return 2; }
};
const char *const IB15::kName = "IB15";

struct CFoo15 : IA15, IB15 {
    static const char *const kName;
    int a() const override { return 3; }
    int b() const override { return 4; }
};
const char *const CFoo15::kName = "CFoo15";

int vfptrs_of(const CFoo15 *p, ULONG_PTR *out) {
    out[0] = offset_of(p, static_cast<const IA15 *>(p));
    out[1] = offset_of(p, static_cast<const IB15 *>(p));
    return 2;
}

struct Com15 {
    ULONG cRef = 2;
    CFoo15 a;
    CFoo15 b;
};

__declspec(noinline) void make_com15() {
    Com15 *c = new Com15();
    kept[kept_count++] = c;
    live_as(&c->a, "embedded", "live", "embedded", c, -1);
    live_as(&c->b, "embedded", "live", "embedded", c, -1);
}

static Chain steal14_chain[] = {{"Steal14"}};
static Chain stolen14_chain[] = {{"Stolen14", "Steal14"}};
static Chain ia15_chain[] = {{"IA15"}};
static Chain ib15_chain[] = {{"IB15"}};
static Chain cfoo15_chain[] = {{"CFoo15", "IA15"}, {"CFoo15", "IB15"}};

static Chain base2_chain[] = {{"Base2"}};
static Chain widget2_chain[] = {{"Widget2", "Base2"}};
static Chain phase2_chain[] = {{"Phase2"}};
static Chain built2_chain[] = {{"Built2", "Phase2"}};
static Chain runner_chain[] = {{"Runner"}};
static Chain note_chain[] = {{"Note"}};
static Chain logger_chain[] = {{"Logger"}};
static Chain holder2_chain[] = {{"Holder2"}};
static Chain base5_chain[] = {{"Base5"}};
static Chain final5_chain[] = {{"Final5", "Base5"}};
static Chain member_chain[] = {{"Member"}};
static Chain cell_chain[] = {{"Cell"}};
static Chain item_chain[] = {{"Item"}};

__declspec(noinline) void red_vftables() {
    vftables_of<Base2>(base2_chain);
    vftables_of<Widget2>(widget2_chain);
    vftables_of<Phase2>(phase2_chain);
    vftables_of<Built2>(built2_chain);
    vftables_of<Runner>(runner_chain);
    vftables_of<Note>(note_chain);
    vftables_of<Logger>(logger_chain);
    vftables_of<Holder2>(holder2_chain);
    vftables_of<Base5>(base5_chain);
    vftables_of<Final5>(final5_chain);
    vftables_of<Member>(member_chain);
    vftables_of<Cell>(cell_chain);
    vftables_of<Item>(item_chain);
    vftables_of<Part9>(part9_chain);
    vftables_of<Whole9>(whole9_chain);
    vftables_of<SwA>(swa_chain);
    vftables_of<SwB>(swb_chain);
    vftables_of<Switch10>(switch10_chain);
    vftables_of<Late11>(late11_chain);
    vftables_of<Later11>(later11_chain);
    vftables_of<Poly12>(poly12_chain);
    vftables_of<Copied13>(copied13_chain);
    vftables_of<Owner13>(owner13_chain);
    vftables_of<Steal14>(steal14_chain);
    vftables_of<Stolen14>(stolen14_chain);
    vftables_of<IA15>(ia15_chain);
    vftables_of<IB15>(ib15_chain);
    vftables_of<CFoo15>(cfoo15_chain);
}

/* One thread at a time: started, parked, then the next. */
__declspec(noinline) void start_one(LPTHREAD_START_ROUTINE body, void *arg, int slot) {
    g_red_ready[slot] = CreateEventA(nullptr, TRUE, FALSE, nullptr);
    if (!g_red_ready[slot]) return;
    HANDLE t = CreateThread(nullptr, 0, body, arg, 0, nullptr);
    if (!t) return;
    WaitForSingleObject(g_red_ready[slot], 30000);
    CloseHandle(t);
}

__declspec(noinline) void start_red_threads() {
    if (!g_never) return;
    start_one(inline_ctor_thread, nullptr, 0);
    start_one(two_objects_thread, nullptr, 1);
    start_one(runner_thread, nullptr, 2);
    Holder2 *dying = new Holder2();
    g_holder2_enc = WITNESS_ENC(dying);
    start_one(holder2_thread, dying, 3);
    start_one(final_thread, nullptr, 4);
    /* Task K2, fix round G3. */
    start_one(copy_thread, nullptr, 5);
    g_switch_mode = 6;
    start_one(switch_thread, nullptr, 6);
    Later11 *late = new Later11();
    start_one(late_thread, late, 7);
    /* Task K2, fix round G4. */
    Stolen14 *stolen = new Stolen14();
    start_one(steal_thread, stolen, 8);
}

/* The heap cases: the array of Cells with their members, the Holder3, and
 * the copied Gadget. */
__declspec(noinline) void make_red_heap() {
    Cell *cells = array_of<Cell>(3);
    for (int i = 0; i < 3; i++) live_as(&cells[i].m, "embedded", "live", "embedded", &cells[i], -1);
    make_holder3();
    make_copy_decoy();
    /* Task K2, fix round G3. */
    make_counted12();
    make_owner13();
    /* Task K2, fix round G4. */
    make_com15();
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
    /* Task K2 fix round G3: `type_info`'s vftable, from a type descriptor of
     * this module: the toolchain's class, every descriptor an instance. */
    if (witness_foreign_count < WITNESS_MAX_FOREIGN) {
        WitnessForeign *f = &witness_foreign[witness_foreign_count++];
        f->cls = "type_info";
        f->value = WITNESS_ENC(word_at(&typeid(Shape), 0));
    }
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
    red_vftables();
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

    make_red_heap();

    start_lifecycle_threads();
    start_red_threads();

    return park_in_this_frame(park);
}
