/* Task K1: the heap witness.
 *
 *   heap_witness <out.tsv> <out.dmp> [writer.exe]
 *   heap_witness --dump <pid> <out.dmp> <event name>      (the writer)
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
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#ifdef _DEBUG
#include <crtdbg.h>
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
            x->data = (ULONG_PTR)e.lpData;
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

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--dump") == 0) return dump_mode(argc, argv);
    if (argc < 3) return 2;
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
                            (unsigned long long)x->heap, (unsigned long long)x->data, (unsigned long long)x->size,
                            (unsigned long long)x->overhead, (unsigned long long)x->region_index,
                            (unsigned long long)x->flags, (unsigned long long)x->committed,
                            (unsigned long long)x->uncommitted, (unsigned long long)x->first,
                            (unsigned long long)x->last);
        WriteFile(out, line, len, &written, NULL);
    }
    for (int i = 0; i < n_after; i++) {
        Entry *x = &after[i];
        int len = sprintf_s(line, sizeof line, "after\t%llx\t%llx\t%llx\t%llx\n", (unsigned long long)x->heap,
                            (unsigned long long)x->data, (unsigned long long)x->size, (unsigned long long)x->flags);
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
