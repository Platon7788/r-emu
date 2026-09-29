// The C++ class-recovery witness (task CLASS-EVAL, plan P0).
//
// `cargo xtask class-witness` compiles this file with cl.exe for each of
// {x86, x64} x {/GR, /GR-} x {/Od, /O2}, with /Zi and /DEBUG:FULL, and reads
// the truth back from each PDB: classes, bases, vfptrs, virtual methods,
// fields, the `??_7` vftables and their slots. The PDB carries no call-site
// truth, so this file does: every virtual call site under measurement is on a
// line of its own that ends in
//
//     // @site <id>: <qualified target>[; <qualified target> ...]
//
// where the targets are every function the call can reach in this program
// (the dynamic types `main` builds and hands to the site), each named as the
// PDB names its procedure; an adjustor or vtordisp thunk to a target (a call
// through a secondary vftable) is that target too. The harness maps
// the line to its code through the PDB's line records and takes the first
// indirect call there. A site the compiler devirtualised has no indirect call
// and is recorded as such.
//
// No #include: nothing here needs the headers, and a header's classes would
// be truth nobody wrote down. The objects are chosen from argc so that no
// optimiser can know a dynamic type at a site.

namespace cw {

// ---------------------------------------------------------------------------
// Single inheritance, a pure virtual (`_purecall` in Shape's own vftable),
// and a `final` class.
// ---------------------------------------------------------------------------
struct Shape {
    int id;
    explicit Shape(int i) : id(i) {}
    virtual ~Shape() {}
    virtual int area() const = 0;
    virtual int perimeter() const { return 0; }
    virtual const char* label() const { return "shape"; }
};

struct Rect : Shape {
    int w;
    int h;
    Rect(int i, int w_, int h_) : Shape(i), w(w_), h(h_) {}
    int area() const override { return w * h; }
    int perimeter() const override { return 2 * (w + h); }
    const char* label() const override { return "rect"; }
};

struct Square final : Rect {
    Square(int i, int s) : Rect(i, s, s) {}
    const char* label() const override { return "square"; }
};

// A non-polymorphic base: RTTI lists it among Circle's bases, and no
// vftable-based reader can see it on its own.
struct Counted {
    int count;
    Counted() : count(0) {}
    __declspec(noinline) int bump() { return ++count; }
};

struct Circle : Shape, Counted {
    int r;
    double scale;
    Circle(int i, int r_) : Shape(i), r(r_), scale(1.5) {}
    int area() const override { return 3 * r * r; }
    virtual int radius() const { return r; }
};

// ---------------------------------------------------------------------------
// Multiple inheritance: two vfptrs, a secondary vftable, adjustor thunks.
// ---------------------------------------------------------------------------
struct Readable {
    int rpos;
    Readable() : rpos(0) {}
    virtual ~Readable() {}
    virtual int read(char* out, int n) = 0;
};

struct Writable {
    int wpos;
    Writable() : wpos(0) {}
    virtual ~Writable() {}
    virtual int write(const char* in, int n) = 0;
    virtual void flush() {}
};

struct Stream : Readable, Writable {
    char buf[16];
    long long length;
    Stream() : length(0) { buf[0] = 0; }
    int read(char* out, int n) override { out[0] = buf[0]; rpos += n; return n; }
    int write(const char* in, int n) override { buf[0] = in[0]; wpos += n; return n; }
    void flush() override { length = rpos + wpos; }
    virtual int seek(int to) { rpos = to; return to; }
};

// ---------------------------------------------------------------------------
// Virtual inheritance: a diamond over a virtual base.
// ---------------------------------------------------------------------------
struct Node {
    int nid;
    Node() : nid(1) {}
    virtual ~Node() {}
    virtual int kind() const { return 0; }
};

struct Left : virtual Node {
    int l;
    Left() : l(2) {}
    int kind() const override { return 1; }
    virtual int left() const { return l; }
};

struct Right : virtual Node {
    int r;
    Right() : r(3) {}
    virtual int right() const { return r; }
};

struct Diamond : Left, Right {
    int d;
    Diamond() : d(4) {}
    int kind() const override { return 3; }
    int right() const override { return d; }
};

// ---------------------------------------------------------------------------
// Templates.
// ---------------------------------------------------------------------------
template <class T>
struct Box {
    T value;
    explicit Box(T v) : value(v) {}
    virtual ~Box() {}
    virtual T get() const { return value; }
    virtual void set(T v) { value = v; }
};

template <class T>
struct CountedBox : Box<T> {
    mutable int hits;
    explicit CountedBox(T v) : Box<T>(v), hits(0) {}
    T get() const override { ++hits; return this->value; }
};

// ---------------------------------------------------------------------------
// Two identical classes: under /GR- and /OPT:ICF the linker may fold their
// vftables into one, which then belongs to both.
// ---------------------------------------------------------------------------
struct TwinA {
    int x;
    TwinA() : x(7) {}
    virtual ~TwinA() {}
    virtual int f() const { return x + 1; }
    virtual int g() const { return x * 2; }
};

struct TwinB {
    int x;
    TwinB() : x(7) {}
    virtual ~TwinB() {}
    virtual int f() const { return x + 1; }
    virtual int g() const { return x * 2; }
};

// ---------------------------------------------------------------------------
// COM-style interfaces: __stdcall methods, IUnknown's three slots first,
// __declspec(novtable) interfaces, a QueryInterface that compares IIDs.
// ---------------------------------------------------------------------------
struct Guid {
    unsigned long d1;
    unsigned short d2;
    unsigned short d3;
    unsigned char d4[8];
};

extern const Guid IID_IUnknown_ = {0x00000000, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};
extern const Guid IID_IWidget_ = {0x6b1f0c4e, 0x2d8a, 0x4f11, {0x9a, 0x3c, 0x10, 0x55, 0x7e, 0x21, 0xd4, 0x08}};
extern const Guid IID_IGadget_ = {0x0d7c3a92, 0x51e6, 0x4c3b, {0xb8, 0x04, 0x6e, 0x9f, 0x12, 0xa7, 0x33, 0xc5}};

inline bool same(const Guid& a, const Guid& b) {
    const unsigned long long* x = reinterpret_cast<const unsigned long long*>(&a);
    const unsigned long long* y = reinterpret_cast<const unsigned long long*>(&b);
    return x[0] == y[0] && x[1] == y[1];
}

struct __declspec(novtable) IUnknownLike {
    virtual long __stdcall QueryInterface(const Guid& iid, void** out) = 0;
    virtual unsigned long __stdcall AddRef() = 0;
    virtual unsigned long __stdcall Release() = 0;
};

struct __declspec(novtable) IWidget : IUnknownLike {
    virtual long __stdcall Draw(int x) = 0;
};

struct __declspec(novtable) IGadget : IUnknownLike {
    virtual long __stdcall Poke() = 0;
};

struct Widget : IWidget, IGadget {
    unsigned long refs;
    int drawn;
    Widget() : refs(1), drawn(0) {}
    virtual ~Widget() {}
    long __stdcall QueryInterface(const Guid& iid, void** out) override {
        if (same(iid, IID_IUnknown_) || same(iid, IID_IWidget_)) {
            *out = static_cast<IWidget*>(this);
        } else if (same(iid, IID_IGadget_)) {
            *out = static_cast<IGadget*>(this);
        } else {
            *out = 0;
            return 0x80004002L;
        }
        AddRef();
        return 0;
    }
    unsigned long __stdcall AddRef() override { return ++refs; }
    unsigned long __stdcall Release() override {
        unsigned long left = --refs;
        if (left == 0) delete this;
        return left;
    }
    long __stdcall Draw(int x) override { drawn += x; return drawn; }
    long __stdcall Poke() override { return drawn; }
};

volatile int trace = 0;

// ---------------------------------------------------------------------------
// The sites. Each is a function of its own, never inlined, that receives its
// object through a pointer the optimiser cannot see through. Each stores its
// own number in `trace` first, so that no two have the same code and
// /OPT:ICF cannot fold one site into another (it did, before the store: the
// folded sites lost their line records).
// ---------------------------------------------------------------------------
__declspec(noinline) int site_area(const Shape* s) {
    trace = 1;
    return s->area(); // @site area: cw::Rect::area; cw::Circle::area
}

__declspec(noinline) const char* site_label(const Shape* s) {
    trace = 2;
    return s->label(); // @site label: cw::Rect::label; cw::Square::label; cw::Shape::label
}

__declspec(noinline) int site_perimeter(const Shape* s) {
    trace = 3;
    return s->perimeter(); // @site perimeter: cw::Rect::perimeter; cw::Shape::perimeter
}

__declspec(noinline) int site_final(const Square* s) {
    trace = 4;
    return s->area(); // @site final_area: cw::Rect::area
}

__declspec(noinline) int site_write(Writable* w, const char* in) {
    trace = 5;
    return w->write(in, 1); // @site write: cw::Stream::write
}

__declspec(noinline) int site_read(Readable* r, char* out) {
    trace = 6;
    return r->read(out, 1); // @site read: cw::Stream::read
}

__declspec(noinline) int site_kind(const Node* n) {
    trace = 7;
    return n->kind(); // @site kind: cw::Node::kind; cw::Left::kind; cw::Diamond::kind
}

__declspec(noinline) int site_right(const Right* r) {
    trace = 8;
    return r->right(); // @site right: cw::Right::right; cw::Diamond::right
}

__declspec(noinline) int site_box(const Box<int>* b) {
    trace = 9;
    return b->get(); // @site box_get: cw::Box<int>::get; cw::CountedBox<int>::get
}

__declspec(noinline) double site_box_double(const Box<double>* b) {
    trace = 10;
    return b->get(); // @site box_double_get: cw::Box<double>::get
}

__declspec(noinline) int site_twin(const TwinA* t) {
    trace = 11;
    return t->f(); // @site twin_f: cw::TwinA::f
}

__declspec(noinline) long site_draw(IWidget* w, int x) {
    trace = 12;
    return w->Draw(x); // @site draw: cw::Widget::Draw
}

__declspec(noinline) unsigned long site_release(IUnknownLike* u) {
    trace = 13;
    return u->Release(); // @site release: cw::Widget::Release
}

__declspec(noinline) void site_delete(Shape* s) {
    trace = 14;
    delete s; // @site delete_shape: cw::Rect::`scalar deleting destructor'; cw::Square::`scalar deleting destructor'; cw::Circle::`scalar deleting destructor'
}

} // namespace cw

int main(int argc, char** argv) {
    using namespace cw;
    const int k = argc + (argv[0] != 0 ? 1 : 0);
    Shape* shapes[3] = {new Rect(1, k, 2), new Square(2, k), new Circle(3, k)};
    Shape* s = shapes[k % 3];
    int total = site_area(s) + site_perimeter(shapes[(k + 1) % 3]);
    total += site_label(shapes[(k + 2) % 3])[0];
    Square* sq = static_cast<Square*>(shapes[1]);
    total += site_final(sq);
    total += static_cast<Circle*>(shapes[2])->radius();
    total += static_cast<Circle*>(shapes[2])->bump();

    Stream* st = new Stream;
    char c = 'x';
    total += site_write(st, &c) + site_read(st, &c) + st->seek(k);
    st->flush();

    Left* left = new Left;
    Node* nodes[3] = {new Node, left, new Diamond};
    total += site_kind(nodes[k % 3]);
    Right* rights[2] = {new Right, new Diamond};
    total += site_right(rights[k % 2]);
    total += left->left();

    Box<int>* boxes[2] = {new Box<int>(k), new CountedBox<int>(k)};
    total += site_box(boxes[k % 2]);
    boxes[0]->set(k);
    Box<double>* bd = new Box<double>(1.0 * k);
    total += static_cast<int>(site_box_double(bd));

    TwinA* ta = new TwinA;
    TwinB* tb = new TwinB;
    total += site_twin(ta) + tb->f() + tb->g() + ta->g();

    Widget* w = new Widget;
    void* out = 0;
    w->QueryInterface(IID_IGadget_, &out);
    total += site_draw(w, k) + static_cast<IGadget*>(out)->Poke();
    total += static_cast<int>(site_release(static_cast<IWidget*>(w)));

    for (int i = 0; i < 3; ++i) site_delete(shapes[i]);
    delete st;
    for (int i = 0; i < 3; ++i) delete nodes[i];
    delete rights[0];
    for (int i = 0; i < 2; ++i) delete boxes[i];
    delete bd;
    delete ta;
    delete tb;
    return total & 0x7f;
}
