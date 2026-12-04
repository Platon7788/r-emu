/* A program that finds functions as packers and shellcode do: it walks the loader's
   lists from the PEB and looks for names in the export tables by their hash. */
#include <windows.h>
#include <intrin.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    USHORT length, room;
    WCHAR *text;
} COUNTED;

typedef struct {
    LIST_ENTRY load, memory, start;
    BYTE *base, *entry;
    ULONG size;
    COUNTED path, name;
    ULONG flags;
    USHORT references, slot;
    LIST_ENTRY hash_links;
    ULONG stamp;
} MODULE;

typedef struct {
    ULONG length;
    BOOLEAN ready;
    void *handle;
    LIST_ENTRY load, memory, start;
} LOADER;

static LOADER *loader(void) {
#ifdef _WIN64
    return *(LOADER **)(__readgsqword(0x60) + 0x18);
#else
    return *(LOADER **)(__readfsdword(0x30) + 0x0c);
#endif
}

static DWORD hash(const char *name) {
    DWORD value = 0;
    for (; *name; ++name) value = _rotr(value, 13) + *name;
    return value;
}

static IMAGE_NT_HEADERS *headers(BYTE *base) {
    return (void *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew);
}

/* The export whose name has this hash, in the module of this name. */
static void *find(const WCHAR *module, DWORD wanted) {
    LIST_ENTRY *first = &loader()->memory, *at;
    for (at = first->Flink; at != first; at = at->Flink) {
        MODULE *own = CONTAINING_RECORD(at, MODULE, memory);
        IMAGE_EXPORT_DIRECTORY *table;
        DWORD rva, n, *names;
        if (_wcsicmp(own->name.text, module)) continue;
        rva = headers(own->base)->OptionalHeader.DataDirectory[0].VirtualAddress;
        table = (void *)(own->base + rva);
        names = (DWORD *)(own->base + table->AddressOfNames);
        for (n = 0; n < table->NumberOfNames; ++n) {
            if (hash((char *)own->base + names[n]) == wanted) {
                WORD index = ((WORD *)(own->base + table->AddressOfNameOrdinals))[n];
                return own->base + ((DWORD *)(own->base + table->AddressOfFunctions))[index];
            }
        }
    }
    return NULL;
}

static void list(const char *what, LIST_ENTRY *first, size_t offset, int count) {
    LIST_ENTRY *at;
    printf("%s:", what);
    for (at = first->Flink; at != first && count--; at = at->Flink) {
        MODULE *own = (MODULE *)((BYTE *)at - offset);
        IMAGE_NT_HEADERS *pe = headers(own->base);
        printf(" %ls", own->base == (BYTE *)GetModuleHandleA(NULL) ? L"program" : own->name.text);
        if (own->size != pe->OptionalHeader.SizeOfImage) printf(" (its size)");
        if (own->entry != (pe->OptionalHeader.AddressOfEntryPoint
                               ? own->base + pe->OptionalHeader.AddressOfEntryPoint
                               : NULL))
            printf(" (its entry)");
        if (own->stamp != pe->FileHeader.TimeDateStamp) printf(" (its time)");
        if (own->path.length <= own->name.length || own->path.text[1] != L':') printf(" (its path)");
        if (at->Flink->Blink != at) printf(" (its links)");
    }
    printf("\n");
}

int main(void) {
    typedef DWORD(WINAPI * NUMBER)(void);
    typedef FARPROC(WINAPI * ADDRESS)(HMODULE, const char *);
    typedef HMODULE(WINAPI * HANDLE_OF)(const char *);
    typedef LPVOID(WINAPI * ALLOCATE)(LPVOID, SIZE_T, DWORD, DWORD);
    LOADER *own = loader();
    NUMBER id = (NUMBER)find(L"kernel32.dll", hash("GetCurrentProcessId"));
    ADDRESS address = (ADDRESS)find(L"KERNEL32.DLL", hash("GetProcAddress"));
    HANDLE_OF handle = (HANDLE_OF)find(L"kernel32.dll", hash("GetModuleHandleA"));
    ALLOCATE allocate = (ALLOCATE)address(handle("kernel32.dll"), "VirtualAlloc");
    char *memory;
    list("loaded", &own->load, offsetof(MODULE, load), 4);
    list("in memory", &own->memory, offsetof(MODULE, memory), 4);
    /* The program itself is not started by the loader. */
    list("started first", &own->start, offsetof(MODULE, start), 1);
    printf("ready %d\n", own->ready);
    printf("found %d %d %d %d\n", id != NULL, address != NULL, handle != NULL, allocate != NULL);
    printf("the same process %d\n", id() == GetCurrentProcessId());
    printf("the same module %d\n", handle("kernel32.dll") == GetModuleHandleA("KERNEL32"));
    printf("the same function %d\n", address(handle("kernel32.dll"), "GetCurrentProcessId") == (FARPROC)id);
    printf("the program's own %d\n", (void *)GetCurrentProcessId == (void *)id);
    printf("no such function %d\n", address(handle("kernel32.dll"), "NoSuchFunction") == NULL);
    memory = allocate(NULL, 100, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    strcpy(memory, "written");
    printf("%s\n", memory);
    return 5;
}
