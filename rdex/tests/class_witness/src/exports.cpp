// The exported-C++-members witness (task CLASS-EVAL, plan P0): a DLL that
// exports whole classes by name, as Unreal Engine 2 modules do
// (`class CORE_API UObject`), so that the export table carries each class's
// constructors, destructor, member functions, static data and `??_7`
// vftables under their mangled names. The question it answers is how much
// class and hierarchy truth rdex recovers from the exported names alone,
// without RTTI and without EH: the /GR- builds carry neither RTTI nor, since
// nothing here throws, any ThrowInfo.
//
// Built by `cargo xtask class-witness` with /LD beside witness.cpp, in the
// same {x86, x64} x {/GR, /GR-} x {/Od, /O2} matrix. The `// @site` markers
// follow witness.cpp's format.
//
// No #include, for the reason witness.cpp gives.

#define CORE_API __declspec(dllexport)
#define ENGINE_API __declspec(dllexport)

class UObject;

class CORE_API FArchive {
public:
    FArchive();
    virtual ~FArchive();
    virtual FArchive& Serialize(void* data, int length);
    virtual FArchive& operator<<(UObject*& object);
    int ArVer;
    int ArIsLoading;
};

class CORE_API FExec {
public:
    virtual int Exec(const char* cmd) = 0;
};

class CORE_API UObject {
public:
    UObject();
    virtual ~UObject();
    virtual void Serialize(FArchive& ar);
    virtual void Destroy();
    virtual int IsA(const char* name) const;
    void AddToRoot();
    static int GObjCount;

protected:
    int Index;
    unsigned int ObjectFlags;
    UObject* Outer;
};

class CORE_API UField : public UObject {
public:
    UField();
    void Serialize(FArchive& ar) override;
    virtual void Bind();
    UField* Next;
};

class CORE_API UProperty : public UField {
public:
    UProperty();
    virtual int GetSize() const = 0;
    virtual void CopyValue(void* dest, const void* src) const;
    int ArrayDim;
    int Offset;
};

class CORE_API UIntProperty : public UProperty {
public:
    int GetSize() const override;
    void CopyValue(void* dest, const void* src) const override;
};

class CORE_API UStruct : public UField {
public:
    UStruct();
    void Serialize(FArchive& ar) override;
    void Bind() override;
    virtual void Link(FArchive& ar);
    UField* Children;
    int PropertiesSize;
};

class CORE_API UClass final : public UStruct {
public:
    UClass();
    void Link(FArchive& ar) override;
    unsigned int ClassFlags;
    UObject* Default;
};

// An exported non-polymorphic class, as UE2 exports FString: its members
// are named in the export table, and it has no vftable.
class CORE_API FString {
public:
    FString();
    ~FString();
    int Len() const;
    const char* Data;
    int Num;
};

class ENGINE_API AActor : public UObject {
public:
    AActor();
    void Destroy() override;
    virtual void Tick(float delta);
    virtual void PostBeginPlay();
    float Location[3];
    AActor* Owner;
};

class ENGINE_API APawn : public AActor {
public:
    APawn();
    void Tick(float delta) override;
    virtual void PossessedBy(AActor* controller);
    int Health;
};

class ENGINE_API UEngine : public UObject, public FExec {
public:
    UEngine();
    int Exec(const char* cmd) override;
    virtual void Init();
    int TickCount;
};

// Polymorphic members (task P2 fix round 1). A member's constructor runs in
// its owner's, after the owner's own vptr: it stores the member's vtable at
// this + k, and that vtable is not the owner's. The member class is not
// exported, so no `??_7` name settles whose table it is.
struct FMemberArchive {
    FMemberArchive() : Pos(0) {}
    virtual ~FMemberArchive() {}
    virtual int Read() { return ++Pos; }
    int Pos;
};

// A polymorphic class with a polymorphic member at a non-zero offset.
class ENGINE_API ULevel : public UObject {
public:
    ULevel();
    void Destroy() override;
    FMemberArchive Saver;
    int Actors;
};

// A non-polymorphic class whose first member is polymorphic: its constructor
// stores the member's vtable at this + 0, and the class has no vftable.
class ENGINE_API FLevelHandle {
public:
    FLevelHandle();
    int Count() const;
    FMemberArchive Ar;
    int Num;
};

template <class T>
class TBox {
public:
    explicit TBox(T v) : Value(v) {}
    virtual ~TBox() {}
    virtual T Get() const { return Value; }
    T Value;
};
template class CORE_API TBox<int>;

// ---------------------------------------------------------------------------
// Definitions.
// ---------------------------------------------------------------------------
int UObject::GObjCount = 0;

FArchive::FArchive() : ArVer(0), ArIsLoading(0) {}
FArchive::~FArchive() {}
FArchive& FArchive::Serialize(void*, int length) { ArVer += length; return *this; }
FArchive& FArchive::operator<<(UObject*& object) { object = 0; return *this; }

UObject::UObject() : Index(GObjCount++), ObjectFlags(0), Outer(0) {}
UObject::~UObject() { --GObjCount; }
void UObject::Serialize(FArchive& ar) { ar << Outer; }
void UObject::Destroy() { ObjectFlags |= 1; }
int UObject::IsA(const char* name) const { return name[0] == 'U'; }
void UObject::AddToRoot() { ObjectFlags |= 2; }

UField::UField() : Next(0) {}
void UField::Serialize(FArchive& ar) { UObject::Serialize(ar); ar.Serialize(&Next, 4); }
void UField::Bind() { Next = this; }

UProperty::UProperty() : ArrayDim(1), Offset(0) {}
void UProperty::CopyValue(void* dest, const void* src) const {
    for (int i = 0; i < GetSize(); ++i) static_cast<char*>(dest)[i] = static_cast<const char*>(src)[i];
}

int UIntProperty::GetSize() const { return 4 * ArrayDim; }
void UIntProperty::CopyValue(void* dest, const void* src) const {
    *static_cast<int*>(dest) = *static_cast<const int*>(src);
}

UStruct::UStruct() : Children(0), PropertiesSize(0) {}
void UStruct::Serialize(FArchive& ar) { UField::Serialize(ar); ar.Serialize(&PropertiesSize, 4); }
void UStruct::Bind() { UField::Bind(); Children = Next; }
void UStruct::Link(FArchive& ar) { PropertiesSize = ar.ArVer; }

UClass::UClass() : ClassFlags(0), Default(0) {}
void UClass::Link(FArchive& ar) { UStruct::Link(ar); ClassFlags |= 4; }

AActor::AActor() : Owner(0) { Location[0] = Location[1] = Location[2] = 0.0f; }
void AActor::Destroy() { UObject::Destroy(); Owner = 0; }
void AActor::Tick(float delta) { Location[0] += delta; }
void AActor::PostBeginPlay() { Location[1] = 1.0f; }

APawn::APawn() : Health(100) {}
void APawn::Tick(float delta) { AActor::Tick(delta); Health -= 1; }
void APawn::PossessedBy(AActor* controller) { Owner = controller; }

FString::FString() : Data(0), Num(0) {}
FString::~FString() { Num = -1; }
int FString::Len() const { return Num; }

UEngine::UEngine() : TickCount(0) {}

ULevel::ULevel() : Actors(0) {}
void ULevel::Destroy() { UObject::Destroy(); Actors = Saver.Read(); }

FLevelHandle::FLevelHandle() : Num(0) {}
int FLevelHandle::Count() const { return Num; }
int UEngine::Exec(const char* cmd) { return cmd[0] == 'Q'; }
void UEngine::Init() { TickCount = 1; }

// ---------------------------------------------------------------------------
// Sites, each distinct so that /OPT:ICF folds none of them (see witness.cpp).
// ---------------------------------------------------------------------------
volatile int trace = 0;

extern "C" CORE_API void SiteTick(AActor* actor, float delta) {
    trace = 1;
    actor->Tick(delta); // @site tick: AActor::Tick; APawn::Tick
}

extern "C" CORE_API void SiteSerialize(UObject* object, FArchive* ar) {
    trace = 2;
    object->Serialize(*ar); // @site serialize: UObject::Serialize; UField::Serialize; UStruct::Serialize
}

extern "C" CORE_API int SiteExec(FExec* exec, const char* cmd) {
    trace = 3;
    return exec->Exec(cmd); // @site exec: UEngine::Exec
}

extern "C" CORE_API int SiteSize(const UProperty* property) {
    trace = 4;
    return property->GetSize(); // @site get_size: UIntProperty::GetSize
}

extern "C" CORE_API void* Spawn(int which) {
    switch (which) {
    case 0: return new AActor;
    case 1: return new APawn;
    case 2: return new UEngine;
    case 3: return new UIntProperty;
    case 4: return new UClass;
    case 5: return new FArchive;
    case 7: return new ULevel;
    case 8: return new FLevelHandle;
    default: return new TBox<int>(which);
    }
}
