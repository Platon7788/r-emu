/* Task K1: the heap witness.
 *
 *   heap_witness <out.tsv> <out.dmp> [writer.exe]
 *   heap_witness --dump <pid> <out.dmp> <event name>      (the writer)
 *   heap_witness --write <pid> <out.dmp> <type hex>       (task DUMP-CORPUS)
 *   heap_witness --park <truth.json>                      (task DUMP-CORPUS)
 *
 * Builds a known heap state (private heaps with and without the LFH, a
 * fixed-size heap, an executable heap, many sizes including LFH-eligible
 * ones, frees, a block above the virtual-allocation threshold), then walks
 * every heap of the process with HeapWalk into static storage and has a
 * second copy of itself write a full-memory minidump of this process at that
 * same point. Only after the dump is written does it format the walk into the
 * TSV, so nothing between the walk and the dump touches a heap.
 *
 * The writer is a second process, by default a copy of this one (a 32-bit
 * witness dumped by a 32-bit writer: the view rdex presents for WOW64; a
 * 64-bit one by a 64-bit writer); a third argument names another build of
 * this program to be the writer instead (the 64-bit witness writing a
 * 32-bit one: the native view of a WOW64 process, task K1 fix round 1). A
 * process cannot safely dump itself (the writer loads DLLs while the other
 * threads are suspended).
 */
#include <windows.h>
#include <dbghelp.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#ifdef _DEBUG
#include <crtdbg.h>
#endif
#ifdef RDEX_WITNESS_OBJECTS
#include "objects.h"
#endif

#pragma comment(lib, "dbghelp.lib")

#define MAX_ENTRIES 400000
#define MAX_HEAPS 64

typedef struct {
    ULONG_PTR heap;
    ULONG_PTR data;
    ULONG_PTR size;
    ULONG_PTR overhead;
    ULONG_PTR region_index;
    ULONG_PTR flags;
    ULONG_PTR committed;
    ULONG_PTR uncommitted;
    ULONG_PTR first;
    ULONG_PTR last;
} Entry;

/* Task K2: each entry's user address is kept xor-ed with this mask, so the
 * walk's own static copy is not a pointer to every heap block (which would
 * make every heap object referenced from the image's data in the dump). */
#ifdef _WIN64
#define ENTRY_MASK ((ULONG_PTR)0x3c3c3c3c3c3c3c3cull)
#else
#define ENTRY_MASK ((ULONG_PTR)0x3c3c3c3cul)
#endif
#define ENTRY_ENC(x) ((ULONG_PTR)(x) ^ ENTRY_MASK)
#define ENTRY_DEC(x) ((ULONG_PTR)(x) ^ ENTRY_MASK)

static Entry entries[MAX_ENTRIES];
static Entry after[MAX_ENTRIES];
static HANDLE heaps[MAX_HEAPS];
static char line[512];

/* The debug CRT's blocks this witness made, and what each was asked for. */
typedef struct {
    void *p;
    size_t size;
    int use;
} CrtBlock;
static CrtBlock crt_blocks[16];
static int crt_count;

static int dump_mode(int argc, char **argv) {
    if (argc < 5) return 2;
    DWORD pid = (DWORD)strtoul(argv[2], NULL, 10);
    HANDLE go = OpenEventA(SYNCHRONIZE, FALSE, argv[4]);
    if (!go) return 3;
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!process) return 4;
    if (WaitForSingleObject(go, 120000) != WAIT_OBJECT_0) return 5;
    HANDLE file = CreateFileA(argv[3], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 6;
    MINIDUMP_TYPE type = (MINIDUMP_TYPE)(MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo |
                                         MiniDumpWithThreadInfo | MiniDumpWithHandleData);
    BOOL ok = MiniDumpWriteDump(process, pid, file, type, NULL, NULL, NULL);
    CloseHandle(file);
    return ok ? 0 : 7;
}

/* A pattern of sizes on one heap: `rounds` blocks of each size, then every
 * third block of each size freed. */
static void fill(HANDLE heap, const SIZE_T *sizes, int count, int rounds, void **keep, int *kept) {
    for (int s = 0; s < count; s++) {
        for (int r = 0; r < rounds; r++) {
            void *p = HeapAlloc(heap, 0, sizes[s]);
            if (!p) continue;
            memset(p, 0x40 + (s & 0x1f), sizes[s] < 16 ? sizes[s] : 16);
            if (r % 3 == 1) {
                HeapFree(heap, 0, p);
            } else if (*kept < 100000) {
                keep[(*kept)++] = p;
            }
        }
    }
}

static void *kept_blocks[100000];

/* Every heap's HeapWalk into `out`, at most MAX_ENTRIES: its count. */
static int walk(Entry *out, DWORD heap_count) {
    int n = 0;
    for (DWORD h = 0; h < heap_count; h++) {
        PROCESS_HEAP_ENTRY e;
        e.lpData = NULL;
        while (n < MAX_ENTRIES && HeapWalk(heaps[h], &e)) {
            Entry *x = &out[n++];
            x->heap = (ULONG_PTR)heaps[h];
            x->data = ENTRY_ENC((ULONG_PTR)e.lpData);
            x->size = e.cbData;
            x->overhead = e.cbOverhead;
            x->region_index = e.iRegionIndex;
            x->flags = e.wFlags;
            x->committed = (e.wFlags & PROCESS_HEAP_REGION) ? e.Region.dwCommittedSize : 0;
            x->uncommitted = (e.wFlags & PROCESS_HEAP_REGION) ? e.Region.dwUnCommittedSize : 0;
            x->first = (e.wFlags & PROCESS_HEAP_REGION) ? (ULONG_PTR)e.Region.lpFirstBlock : 0;
            x->last = (e.wFlags & PROCESS_HEAP_REGION) ? (ULONG_PTR)e.Region.lpLastBlock : 0;
        }
    }
    return n;
}

/* The known heap state, the same in every mode. */
static void build_heaps(void) {
    int kept = 0;

    static const SIZE_T small_sizes[] = {1, 8, 16, 24, 40, 64, 100, 128, 200, 256, 500, 1000, 1024, 3000, 4000, 8000, 16000};
    static const SIZE_T large_sizes[] = {17000, 30000, 70000, 200000};
#ifdef _WIN64
    const SIZE_T huge = 3 * 1024 * 1024; /* above the x64 VirtualMemoryThreshold */
#else
    const SIZE_T huge = 1536 * 1024; /* above the x86 VirtualMemoryThreshold */
#endif
    const int n_small = sizeof small_sizes / sizeof small_sizes[0];
    const int n_large = sizeof large_sizes / sizeof large_sizes[0];

    /* The process heap. */
    HANDLE process_heap = GetProcessHeap();
    fill(process_heap, small_sizes, n_small, 40, kept_blocks, &kept);
    fill(process_heap, large_sizes, n_large, 4, kept_blocks, &kept);
    kept_blocks[kept++] = HeapAlloc(process_heap, 0, huge);
    /* Larger still: a segment heap's large-block tree (an NT heap's virtual
     * blocks again). */
    kept_blocks[kept++] = HeapAlloc(process_heap, 0, 20 * 1024 * 1024 + 123);

    /* A growable private heap with the LFH asked for explicitly. */
    HANDLE lfh = HeapCreate(0, 0, 0);
    ULONG two = 2;
    HeapSetInformation(lfh, HeapCompatibilityInformation, &two, sizeof two);
    fill(lfh, small_sizes, n_small, 40, kept_blocks, &kept);
    fill(lfh, large_sizes, n_large, 3, kept_blocks, &kept);
    kept_blocks[kept++] = HeapAlloc(lfh, 0, huge);
    void *gone = HeapAlloc(lfh, 0, huge);
    HeapFree(lfh, 0, gone); /* a virtual block freed: released, not listed */

    /* A no-serialize heap: the LFH is never enabled on one. */
    HANDLE serial = HeapCreate(HEAP_NO_SERIALIZE, 0, 0);
    fill(serial, small_sizes, n_small, 25, kept_blocks, &kept);
    fill(serial, large_sizes, n_large, 2, kept_blocks, &kept);

    /* A fixed-size heap: no growth, no virtual blocks. */
    HANDLE fixed = HeapCreate(0, 0x10000, 0x80000);
    fill(fixed, small_sizes, 12, 10, kept_blocks, &kept);

    /* An executable heap, few blocks, LFH left to its heuristics. */
    HANDLE exec = HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0, 0);
    fill(exec, small_sizes, n_small, 3, kept_blocks, &kept);

    /* An empty heap. */
    HANDLE empty = HeapCreate(0, 0, 0);
    (void)empty;

    HeapSetInformation(NULL, HeapEnableTerminationOnCorruption, NULL, 0);

#ifdef _DEBUG
    /* The debug CRT (built with /MDd): malloc goes through _malloc_dbg, so
     * each block carries a _CrtMemBlockHeader inside a process-heap block.
     * Recorded here, with what was asked for, for the CRT leg. */
    {
        static const size_t sizes[] = {1, 13, 100, 1000, 5000, 70000};
        for (int i = 0; i < 6; i++) {
            void *p = malloc(sizes[i]);
            crt_blocks[crt_count++] = (CrtBlock){p, sizes[i], 1};
        }
        void *gone = malloc(64);
        free(gone);
        void *client = _malloc_dbg(48, _CLIENT_BLOCK | (7 << 16), __FILE__, __LINE__);
        crt_blocks[crt_count++] = (CrtBlock){client, 48, _CLIENT_BLOCK | (7 << 16)};
        void *zeroed = calloc(10, 12);
        crt_blocks[crt_count++] = (CrtBlock){zeroed, 120, 1};
    }
#endif
}

/* ---- Task DUMP-CORPUS: the writer and the park ---------------------------
 *
 *   heap_witness --write <pid> <out.dmp> <minidump type, hex>
 *   heap_witness --park <truth.json>
 *
 * `--write` is MiniDumpWriteDump of another process with the flags given:
 * the x86 build is the 32-bit writer, the x64 build the 64-bit one.
 *
 * `--park` builds the same heaps (and, built with RDEX_WITNESS_OBJECTS and
 * objects.cpp, the known object set), locks every heap, walks them, prints
 * `parked\t<pid>\t<arch>` on stdout, and waits for a line (or the end) on
 * stdin. While it waits, any number of writers dump it; the heaps cannot
 * change, because its own thread holds every lock. On release it walks
 * again (the drift check), unlocks, and only then formats truth.json.
 */
static int write_mode(int argc, char **argv) {
    if (argc < 5) return 2;
    DWORD pid = (DWORD)strtoul(argv[2], NULL, 10);
    MINIDUMP_TYPE type = (MINIDUMP_TYPE)strtoul(argv[4], NULL, 16);
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE, FALSE, pid);
    if (!process) return 4;
    HANDLE file = CreateFileA(argv[3], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 6;
    BOOL ok = MiniDumpWriteDump(process, pid, file, type, NULL, NULL, NULL);
    CloseHandle(file);
    CloseHandle(process);
    return ok ? 0 : 7;
}

#define MAX_THREADS 256
#define MAX_MODULES 256
static DWORD threads_before[MAX_THREADS], threads_after[MAX_THREADS];
static int n_threads_before, n_threads_after;
typedef struct {
    ULONG_PTR base;
    ULONG_PTR size;
    char path[MAX_PATH];
} ModuleTruth;
static ModuleTruth modules[MAX_MODULES];
static int n_modules;
static int n_park_entries, n_park_after;
static DWORD n_park_heaps;

static int snapshot_threads(DWORD *out) {
    int n = 0;
    DWORD pid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 t;
    t.dwSize = sizeof t;
    if (Thread32First(snap, &t)) {
        do {
            if (t.th32OwnerProcessID == pid && n < MAX_THREADS) out[n++] = t.th32ThreadID;
            t.dwSize = sizeof t;
        } while (Thread32Next(snap, &t));
    }
    CloseHandle(snap);
    return n;
}

static void snapshot_modules(void) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return;
    MODULEENTRY32 m;
    m.dwSize = sizeof m;
    if (Module32First(snap, &m)) {
        do {
            if (n_modules < MAX_MODULES) {
                ModuleTruth *x = &modules[n_modules++];
                x->base = (ULONG_PTR)m.modBaseAddr;
                x->size = m.modBaseSize;
                strncpy_s(x->path, sizeof x->path, m.szExePath, _TRUNCATE);
            }
            m.dwSize = sizeof m;
        } while (Module32Next(snap, &m));
    }
    CloseHandle(snap);
}

static int park_body(void) {
    n_threads_before = snapshot_threads(threads_before);
    n_park_heaps = GetProcessHeaps(MAX_HEAPS, heaps);
    if (n_park_heaps > MAX_HEAPS) return 11;
    for (DWORD h = 0; h < n_park_heaps; h++) HeapLock(heaps[h]);
    n_park_entries = walk(entries, n_park_heaps);
    /* Announce, then wait: no heap call until the release. */
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written;
#ifdef _WIN64
    int len = sprintf_s(line, sizeof line, "parked\t%lu\tx64\n", GetCurrentProcessId());
#else
    int len = sprintf_s(line, sizeof line, "parked\t%lu\tx86\n", GetCurrentProcessId());
#endif
    WriteFile(out, line, len, &written, NULL);
    FlushFileBuffers(out);
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    char c;
    DWORD got;
    while (ReadFile(in, &c, 1, &got, NULL) && got == 1 && c != '\n') {
    }
    n_park_after = walk(after, n_park_heaps);
    for (DWORD h = 0; h < n_park_heaps; h++) HeapUnlock(heaps[h]);
    n_threads_after = snapshot_threads(threads_after);
    return 0;
}

static HANDLE truth_file;
static char out_buf[1 << 16];
static int out_len;

static void put(const char *s, int len) {
    if (out_len + len > (int)sizeof out_buf) {
        DWORD written;
        WriteFile(truth_file, out_buf, out_len, &written, NULL);
        out_len = 0;
    }
    if (len > (int)sizeof out_buf) {
        DWORD written;
        WriteFile(truth_file, s, len, &written, NULL);
        return;
    }
    memcpy(out_buf + out_len, s, len);
    out_len += len;
}

static void puts_raw(const char *s) { put(s, (int)strlen(s)); }

/* A JSON string: quotes, backslashes and control bytes escaped. */
static void put_string(const char *s) {
    put("\"", 1);
    for (; s && *s; s++) {
        unsigned char ch = (unsigned char)*s;
        if (ch == '"' || ch == '\\') {
            char e[2] = {'\\', (char)ch};
            put(e, 2);
        } else if (ch < 0x20) {
            char e[8];
            int n = sprintf_s(e, sizeof e, "\\u%04x", ch);
            put(e, n);
        } else {
            put((const char *)&ch, 1);
        }
    }
    put("\"", 1);
}

static void put_hex(ULONG_PTR v) {
    char e[32];
    int n = sprintf_s(e, sizeof e, "\"0x%llx\"", (unsigned long long)v);
    put(e, n);
}

static void put_walk(const char *name, const Entry *xs, int n, int full) {
    put_string(name);
    puts_raw(":[");
    for (int i = 0; i < n; i++) {
        const Entry *x = &xs[i];
        puts_raw(i ? ",\n[" : "\n[");
        put_hex(x->heap);
        puts_raw(",");
        put_hex(ENTRY_DEC(x->data));
        puts_raw(",");
        put_hex(x->size);
        puts_raw(",");
        put_hex(x->overhead);
        puts_raw(",");
        put_hex(x->flags);
        if (full) {
            puts_raw(",");
            put_hex(x->region_index);
            puts_raw(",");
            put_hex(x->committed);
            puts_raw(",");
            put_hex(x->uncommitted);
        }
        puts_raw("]");
    }
    puts_raw("]");
}

static void put_threads(const char *name, const DWORD *xs, int n) {
    put_string(name);
    puts_raw(":[");
    for (int i = 0; i < n; i++) {
        char e[32];
        int len = sprintf_s(e, sizeof e, "%s%lu", i ? "," : "", xs[i]);
        put(e, len);
    }
    puts_raw("]");
}

static int write_truth(const char *path) {
    truth_file = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (truth_file == INVALID_HANDLE_VALUE) return 12;
    snapshot_modules();
    char e[160];
    int n;
    puts_raw("{\"schema\":\"rdex-dump-corpus-truth/1\",\n");
#ifdef _WIN64
    puts_raw("\"arch\":\"x64\",\"pointer_bytes\":8,\n");
#else
    puts_raw("\"arch\":\"x86\",\"pointer_bytes\":4,\n");
#endif
    n = sprintf_s(e, sizeof e, "\"pid\":%lu,\n\"image_base\":", GetCurrentProcessId());
    put(e, n);
    put_hex((ULONG_PTR)GetModuleHandleA(NULL));
    puts_raw(",\n\"heaps\":[");
    for (DWORD h = 0; h < n_park_heaps; h++) {
        if (h) puts_raw(",");
        put_hex((ULONG_PTR)heaps[h]);
    }
    puts_raw("],\n\"heapwalk_columns\":[\"heap\",\"data\",\"size\",\"overhead\",\"flags\",\"region_index\",\"committed\",\"uncommitted\"],\n");
    put_walk("heapwalk", entries, n_park_entries, 1);
    puts_raw(",\n");
    put_walk("heapwalk_after", after, n_park_after, 0);
    puts_raw(",\n\"objects\":[");
#ifdef RDEX_WITNESS_OBJECTS
    for (int i = 0; i < witness_live_count; i++) {
        const WitnessObject *o = &witness_live[i];
        puts_raw(i ? ",\n{\"address\":" : "\n{\"address\":");
        put_hex(WITNESS_DEC(o->address));
        puts_raw(",\"class\":");
        put_string(o->cls);
        puts_raw(",\"storage\":");
        put_string(o->storage);
        puts_raw(",\"size\":");
        put_hex(o->size);
        puts_raw(",\"state\":");
        put_string(o->state);
        puts_raw(",\"reach\":");
        put_string(o->reach);
        puts_raw(",\"container\":");
        put_hex(o->container ? WITNESS_DEC(o->container) : 0);
        n = sprintf_s(e, sizeof e, ",\"index\":%d,\"thread\":%lu", o->index, (unsigned long)o->thread);
        put(e, n);
        puts_raw(",\"vfptrs\":[");
        for (int v = 0; v < o->vfptrs; v++) {
            puts_raw(v ? ",{\"offset\":" : "{\"offset\":");
            put_hex(o->vf_offset[v]);
            puts_raw(",\"value\":");
            put_hex(WITNESS_DEC(o->vf_value[v]));
            puts_raw(",\"rva\":");
            put_hex(WITNESS_DEC(o->vf_value[v]) - (ULONG_PTR)GetModuleHandleA(NULL));
            puts_raw("}");
        }
        puts_raw("]}");
    }
#endif
    puts_raw("],\n\"freed\":[");
#ifdef RDEX_WITNESS_OBJECTS
    for (int i = 0; i < witness_freed_count; i++) {
        const WitnessFreed *f = &witness_freed[i];
        puts_raw(i ? ",\n{\"address\":" : "\n{\"address\":");
        put_hex(WITNESS_DEC(f->address));
        puts_raw(",\"class\":");
        put_string(f->cls);
        puts_raw(",\"storage\":");
        put_string(f->storage);
        puts_raw(",\"size\":");
        put_hex(f->size);
        puts_raw("}");
    }
#endif
    puts_raw("],\n\"globals\":[");
#ifdef RDEX_WITNESS_OBJECTS
    for (int i = 0; i < witness_globals_count; i++) {
        const WitnessGlobal *g = &witness_globals[i];
        puts_raw(i ? ",\n{\"name\":" : "\n{\"name\":");
        put_string(g->name);
        puts_raw(",\"address\":");
        put_hex(WITNESS_DEC(g->address));
        puts_raw(",\"size\":");
        put_hex(g->size);
        puts_raw(",\"class\":");
        if (g->cls) {
            put_string(g->cls);
        } else {
            puts_raw("null");
        }
        puts_raw("}");
    }
#endif
    puts_raw("],\n\"decoys\":[");
#ifdef RDEX_WITNESS_OBJECTS
    for (int i = 0; i < witness_decoys_count; i++) {
        const WitnessDecoy *d = &witness_decoys[i];
        puts_raw(i ? ",\n{\"address\":" : "\n{\"address\":");
        put_hex(WITNESS_DEC(d->address));
        puts_raw(",\"value\":");
        put_hex(WITNESS_DEC(d->value));
        puts_raw(",\"class\":");
        put_string(d->cls);
        puts_raw("}");
    }
#endif
    puts_raw("],\n\"foreign\":[");
#ifdef RDEX_WITNESS_OBJECTS
    for (int i = 0; i < witness_foreign_count; i++) {
        const WitnessForeign *f = &witness_foreign[i];
        puts_raw(i ? ",\n{\"class\":" : "\n{\"class\":");
        put_string(f->cls);
        puts_raw(",\"value\":");
        put_hex(WITNESS_DEC(f->value));
        puts_raw("}");
    }
#endif
    puts_raw("],\n\"arrays\":[");
#ifdef RDEX_WITNESS_OBJECTS
    for (int i = 0; i < witness_arrays_count; i++) {
        const WitnessArray *a = &witness_arrays[i];
        puts_raw(i ? ",\n{\"address\":" : "\n{\"address\":");
        put_hex(WITNESS_DEC(a->address));
        puts_raw(",\"class\":");
        put_string(a->cls);
        puts_raw(",\"count\":");
        put_hex(a->count);
        puts_raw(",\"stride\":");
        put_hex(a->stride);
        puts_raw("}");
    }
#endif
    puts_raw("],\n\"vftables\":[");
#ifdef RDEX_WITNESS_OBJECTS
    for (int i = 0; i < witness_vftables_count; i++) {
        const WitnessVftable *v = &witness_vftables[i];
        puts_raw(i ? ",\n{\"class\":" : "\n{\"class\":");
        put_string(v->cls);
        puts_raw(",\"offset\":");
        put_hex(v->offset);
        puts_raw(",\"value\":");
        put_hex(WITNESS_DEC(v->value));
        puts_raw(",\"rva\":");
        put_hex(WITNESS_DEC(v->value) - (ULONG_PTR)GetModuleHandleA(NULL));
        puts_raw(",\"chain\":[");
        for (int c = 0; v->chain && c < WITNESS_MAX_CHAIN && v->chain[c]; c++) {
            if (c) puts_raw(",");
            put_string(v->chain[c]);
        }
        puts_raw("]}");
    }
#endif
    puts_raw("],\n\"modules\":[");
    for (int i = 0; i < n_modules; i++) {
        puts_raw(i ? ",\n{\"path\":" : "\n{\"path\":");
        put_string(modules[i].path);
        puts_raw(",\"base\":");
        put_hex(modules[i].base);
        puts_raw(",\"size\":");
        put_hex(modules[i].size);
        puts_raw("}");
    }
    puts_raw("],\n");
    put_threads("threads", threads_before, n_threads_before);
    puts_raw(",\n");
    put_threads("threads_after", threads_after, n_threads_after);
    n = sprintf_s(e, sizeof e, ",\n\"done\":%d}\n", n_park_entries);
    put(e, n);
    DWORD written;
    WriteFile(truth_file, out_buf, out_len, &written, NULL);
    out_len = 0;
    CloseHandle(truth_file);
    return 0;
}

static int park_mode(int argc, char **argv) {
    if (argc < 3) return 2;
    build_heaps();
#ifdef RDEX_WITNESS_OBJECTS
    int result = witness_objects_park(park_body);
#else
    int result = park_body();
#endif
    if (result) return result;
    return write_truth(argv[2]);
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--dump") == 0) return dump_mode(argc, argv);
    if (argc >= 2 && strcmp(argv[1], "--write") == 0) return write_mode(argc, argv);
    if (argc >= 2 && strcmp(argv[1], "--park") == 0) return park_mode(argc, argv);
    if (argc < 3) return 2;
    build_heaps();

    /* The writer is started before the walk: creating a process allocates. */
    char event_name[64];
    sprintf_s(event_name, sizeof event_name, "Local\\rdex_k1_heap_witness_%lu", GetCurrentProcessId());
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, event_name);
    char self[MAX_PATH];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    const char *writer = argc >= 4 ? argv[3] : self;
    static char command[2048];
    sprintf_s(command, sizeof command, "\"%s\" --dump %lu \"%s\" %s", writer, GetCurrentProcessId(), argv[2], event_name);
    STARTUPINFOA si = {sizeof si};
    PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 10;

    /* The walk, into static storage. */
    DWORD heap_count = GetProcessHeaps(MAX_HEAPS, heaps);
    if (heap_count > MAX_HEAPS) return 11;
    /* Every heap locked from the walk until the dump is written: another
     * thread of this process (a thread-pool worker, the WOW64 layer) that
     * allocates in between would make the walk and the dump two states
     * (measured: one x86 run in four). The writer is another process and
     * reads without the locks. */
    for (DWORD h = 0; h < heap_count; h++) HeapLock(heaps[h]);
    int n = walk(entries, heap_count);

    /* The dump, at this same point. */
    SetEvent(go);
    WaitForSingleObject(pi.hProcess, 120000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    /* The walk again, after the dump: a block another thread changed in
     * between (the LFH takes no heap lock) differs between the two walks,
     * and the test leaves it out as unstable. */
    int n_after = walk(after, heap_count);
    for (DWORD h = 0; h < heap_count; h++) HeapUnlock(heaps[h]);
    if (code != 0) return 20 + (int)code;

    /* Only now, the TSV. */
    HANDLE out = CreateFileA(argv[1], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (out == INVALID_HANDLE_VALUE) return 12;
    DWORD written;
    for (DWORD h = 0; h < heap_count; h++) {
        int len = sprintf_s(line, sizeof line, "heap\t%llx\n", (unsigned long long)(ULONG_PTR)heaps[h]);
        WriteFile(out, line, len, &written, NULL);
    }
    for (int i = 0; i < n; i++) {
        Entry *x = &entries[i];
        int len = sprintf_s(line, sizeof line, "entry\t%llx\t%llx\t%llx\t%llx\t%llx\t%llx\t%llx\t%llx\t%llx\t%llx\n",
                            (unsigned long long)x->heap, (unsigned long long)ENTRY_DEC(x->data), (unsigned long long)x->size,
                            (unsigned long long)x->overhead, (unsigned long long)x->region_index,
                            (unsigned long long)x->flags, (unsigned long long)x->committed,
                            (unsigned long long)x->uncommitted, (unsigned long long)x->first,
                            (unsigned long long)x->last);
        WriteFile(out, line, len, &written, NULL);
    }
    for (int i = 0; i < n_after; i++) {
        Entry *x = &after[i];
        int len = sprintf_s(line, sizeof line, "after\t%llx\t%llx\t%llx\t%llx\n", (unsigned long long)x->heap,
                            (unsigned long long)ENTRY_DEC(x->data), (unsigned long long)x->size, (unsigned long long)x->flags);
        WriteFile(out, line, len, &written, NULL);
    }
    for (int i = 0; i < crt_count; i++) {
        int len = sprintf_s(line, sizeof line, "crt\t%llx\t%llx\t%x\n",
                            (unsigned long long)(ULONG_PTR)crt_blocks[i].p,
                            (unsigned long long)crt_blocks[i].size, crt_blocks[i].use);
        WriteFile(out, line, len, &written, NULL);
    }
    int len = sprintf_s(line, sizeof line, "done\t%d\n", n);
    WriteFile(out, line, len, &written, NULL);
    CloseHandle(out);
    return 0;
}
