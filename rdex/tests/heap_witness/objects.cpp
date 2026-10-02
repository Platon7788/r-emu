/* Task DUMP-CORPUS: the heap witness's known object set.
 *
 * C++ classes with vftables, single and multiple inheritance, allocated
 * with `new` (the CRT's heap, which is the process heap), placed on a
 * private heap, on the stack of the parked frame, and as globals; some are
 * freed, so that stale vptrs lie in free blocks; and a heap block holds a
 * copy of a vptr as plain data (a decoy, not an object).
 *
 * Every record is taken into static storage before the heap walk; the
 * witness formats nothing until it is released (heap_witness.c).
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

/* The globals: dynamically initialised by the CRT before main. */
Circle g_circle;
Widget g_widget;
Gadget g_gadget;
volatile ULONG_PTR g_plain[16] = {1, 2, 3, 4};

ULONG_PTR word_at(const void *p, ULONG_PTR offset) {
    return *reinterpret_cast<const ULONG_PTR *>(static_cast<const char *>(p) + offset);
}

ULONG_PTR offset_of(const void *complete, const void *sub) {
    return static_cast<ULONG_PTR>(static_cast<const char *>(sub) - static_cast<const char *>(complete));
}

/* The vfptr offsets of each class, from the casts the compiler makes. */
int vfptrs_of(const Shape *p, ULONG_PTR *out) {
    out[0] = 0;
    (void)p;
    return 1;
}
int vfptrs_of(const Named *p, ULONG_PTR *out) {
    out[0] = 0;
    (void)p;
    return 1;
}
int vfptrs_of(const Counted *p, ULONG_PTR *out) {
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

template <class T> void live(const T *p, const char *storage) {
    if (witness_live_count >= WITNESS_MAX_OBJECTS) return;
    WitnessObject *o = &witness_live[witness_live_count++];
    o->address = reinterpret_cast<ULONG_PTR>(p);
    o->cls = T::kName;
    o->storage = storage;
    o->size = sizeof(T);
    o->vfptrs = vfptrs_of(p, o->vf_offset);
    for (int i = 0; i < o->vfptrs; i++) o->vf_value[i] = word_at(p, o->vf_offset[i]);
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
        v->value = word_at(&t, offsets[i]);
        v->chain = chains[i];
    }
}

template <class T> void freed(const T *p, const char *storage) {
    if (witness_freed_count >= WITNESS_MAX_OBJECTS) return;
    WitnessFreed *f = &witness_freed[witness_freed_count++];
    f->address = reinterpret_cast<ULONG_PTR>(p);
    f->cls = T::kName;
    f->storage = storage;
    f->size = sizeof(T);
}

template <class T> void global(const char *name, const T *p) {
    if (witness_globals_count >= WITNESS_MAX_OBJECTS) return;
    WitnessGlobal *g = &witness_globals[witness_globals_count++];
    g->name = name;
    g->address = reinterpret_cast<ULONG_PTR>(p);
    g->size = sizeof(T);
    g->cls = T::kName;
    live(p, "global");
}

/* Kept alive until the process exits. */
Shape *kept[32];
int kept_count;

template <class T> T *on_heap() {
    T *p = new T();
    kept[kept_count++] = p;
    live(p, "heap");
    return p;
}

template <class T> T *on_private_heap() {
    void *raw = HeapAlloc(witness_object_heap, 0, sizeof(T));
    if (!raw) return nullptr;
    T *p = new (raw) T();
    live(p, "private_heap");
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

__declspec(noinline) int park_in_this_frame(int (*park)(void)) {
    Circle stack_circle;
    Widget stack_widget;
    Gadget stack_gadget;
    live(&stack_circle, "stack");
    live(&stack_widget, "stack");
    live(&stack_gadget, "stack");
    int result = park();
    /* Used after the park, so the frame holds them while it lasts. */
    volatile int sink = stack_circle.area() + stack_widget.area() + stack_gadget.count();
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
    global("g_circle", &g_circle);
    global("g_widget", &g_widget);
    global("g_gadget", &g_gadget);
    if (witness_globals_count < WITNESS_MAX_OBJECTS) {
        WitnessGlobal *g = &witness_globals[witness_globals_count++];
        g->name = "g_plain";
        g->address = reinterpret_cast<ULONG_PTR>(&g_plain[0]);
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
        d->address = reinterpret_cast<ULONG_PTR>(decoy);
        d->value = decoy[0];
        d->cls = Circle::kName;
    }

    return park_in_this_frame(park);
}
