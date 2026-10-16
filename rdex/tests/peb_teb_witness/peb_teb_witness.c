/* Task PEB-TEB64: the PEB/TEB witness.
 *
 *   peb_teb_witness <out.tsv> <out.dmp> <writer.exe> <query.exe> <full|normal>
 *   peb_teb_witness --query <pid> <tid> <out.tsv>               (the 64-bit view)
 *   peb_teb_witness --dump <pid> <out.dmp> <event name> <full|normal>
 *
 * The truth is the host OS, asked through its own information classes and
 * never through a TEB offset:
 *
 *   - the witness asks about itself, at its own width:
 *     NtQueryInformationProcess(ProcessBasicInformation).PebBaseAddress and
 *     NtQueryInformationThread(ThreadBasicInformation).TebBaseAddress of its
 *     main thread (a WOW64 process gets its 32-bit PEB and TEB);
 *   - `query.exe`, the 64-bit build, asks about the witness from outside:
 *     ProcessBasicInformation (the 64-bit PEB), ProcessWow64Information (the
 *     32-bit PEB, zero for a process that is not WOW64), and
 *     ThreadBasicInformation of the main thread (its 64-bit TEB).
 *
 * Then `writer.exe` (a build of this program of the width under test) writes
 * a minidump of the witness while its main thread waits, and the witness
 * writes the TSV. A process cannot safely dump itself, so the writer is
 * always another process.
 */
#include <windows.h>
#include <winternl.h>
#include <dbghelp.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#pragma comment(lib, "dbghelp.lib")
#pragma comment(lib, "ntdll.lib")

/* THREAD_BASIC_INFORMATION, which winternl.h does not declare. */
typedef struct {
    NTSTATUS ExitStatus;
    PVOID TebBaseAddress;
    CLIENT_ID ClientId;
    ULONG_PTR AffinityMask;
    LONG Priority;
    LONG BasePriority;
} WITNESS_THREAD_BASIC_INFORMATION;

#define WITNESS_THREAD_BASIC_INFORMATION_CLASS 0

static char text[4096];
static int text_len;

static void put(const char *key, unsigned long long value) {
    text_len += sprintf_s(text + text_len, sizeof text - text_len, "%s\t%llx\n", key, value);
}

static int write_text(const char *path) {
    HANDLE out = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (out == INVALID_HANDLE_VALUE) return 0;
    DWORD written;
    BOOL ok = WriteFile(out, text, (DWORD)text_len, &written, NULL);
    CloseHandle(out);
    return ok && written == (DWORD)text_len;
}

static int query_mode(int argc, char **argv) {
    if (argc < 5) return 2;
    DWORD pid = (DWORD)strtoul(argv[2], NULL, 10);
    DWORD tid = (DWORD)strtoul(argv[3], NULL, 10);
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process) return 3;
    PROCESS_BASIC_INFORMATION basic;
    ULONG got;
    if (NtQueryInformationProcess(process, ProcessBasicInformation, &basic, sizeof basic, &got) != 0) return 4;
    ULONG_PTR wow64_peb = 0;
    if (NtQueryInformationProcess(process, ProcessWow64Information, &wow64_peb, sizeof wow64_peb, &got) != 0) return 5;
    HANDLE thread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!thread) return 6;
    WITNESS_THREAD_BASIC_INFORMATION tbi;
    if (NtQueryInformationThread(thread, (THREADINFOCLASS)WITNESS_THREAD_BASIC_INFORMATION_CLASS, &tbi, sizeof tbi, &got) != 0) return 7;
    put("query_width", sizeof(void *) * 8);
    put("query_peb", (ULONG_PTR)basic.PebBaseAddress);
    put("query_wow64_peb", wow64_peb);
    put("query_teb", (ULONG_PTR)tbi.TebBaseAddress);
    put("query_done", 1);
    return write_text(argv[4]) ? 0 : 8;
}

static int dump_mode(int argc, char **argv) {
    if (argc < 6) return 2;
    DWORD pid = (DWORD)strtoul(argv[2], NULL, 10);
    HANDLE go = OpenEventA(SYNCHRONIZE, FALSE, argv[4]);
    if (!go) return 3;
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!process) return 4;
    if (WaitForSingleObject(go, 120000) != WAIT_OBJECT_0) return 5;
    HANDLE file = CreateFileA(argv[3], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 6;
    /* `normal-info`: MiniDumpNormal with the memory map, the cross-capture
     * oracle's C3 (task ARCH-AUDIT-2a1). */
    MINIDUMP_TYPE type = strcmp(argv[5], "normal") == 0
                             ? MiniDumpNormal
                             : strcmp(argv[5], "normal-info") == 0
                                   ? (MINIDUMP_TYPE)(MiniDumpNormal | MiniDumpWithFullMemoryInfo)
                                   : (MINIDUMP_TYPE)(MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo |
                                                     MiniDumpWithThreadInfo);
    BOOL ok = MiniDumpWriteDump(process, pid, file, type, NULL, NULL, NULL);
    /* The reason, kept (task FLAKE-ROOT): the exit code alone said only that
     * the call failed. MiniDumpWriteDump reports an HRESULT through
     * GetLastError. */
    DWORD why = ok ? 0 : GetLastError();
    CloseHandle(file);
    if (!ok)
        fprintf(stderr, "peb_teb_witness --dump: MiniDumpWriteDump(%s) of pid %lu failed, GetLastError 0x%08lx\n",
                argv[5], pid, why);
    return ok ? 0 : 7;
}

static int run(const char *command, DWORD timeout) {
    STARTUPINFOA si = {sizeof si};
    PROCESS_INFORMATION pi;
    static char line[2048];
    strcpy_s(line, sizeof line, command);
    if (!CreateProcessA(NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return -1;
    if (WaitForSingleObject(pi.hProcess, timeout) != WAIT_OBJECT_0) return -2;
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--query") == 0) return query_mode(argc, argv);
    if (argc >= 2 && strcmp(argv[1], "--dump") == 0) return dump_mode(argc, argv);
    if (argc < 6) return 2;
    const char *tsv = argv[1], *dmp = argv[2], *writer = argv[3], *query = argv[4], *kind = argv[5];

    /* This process, asked at its own width. */
    PROCESS_BASIC_INFORMATION basic;
    ULONG got;
    if (NtQueryInformationProcess(GetCurrentProcess(), ProcessBasicInformation, &basic, sizeof basic, &got) != 0) return 10;
    WITNESS_THREAD_BASIC_INFORMATION tbi;
    if (NtQueryInformationThread(GetCurrentThread(), (THREADINFOCLASS)WITNESS_THREAD_BASIC_INFORMATION_CLASS, &tbi, sizeof tbi, &got) != 0) return 11;

    /* The 64-bit view of this process, asked from outside. */
    static char command[2048];
    char query_tsv[MAX_PATH];
    sprintf_s(query_tsv, sizeof query_tsv, "%s.query", tsv);
    sprintf_s(command, sizeof command, "\"%s\" --query %lu %lu \"%s\"", query, GetCurrentProcessId(), GetCurrentThreadId(), query_tsv);
    int code = run(command, 120000);
    if (code != 0) return 30 + (code < 0 ? 9 : code);

    /* The dump, written by the writer while this thread waits for it. */
    char event_name[64];
    sprintf_s(event_name, sizeof event_name, "Local\\rdex_peb_teb_witness_%lu", GetCurrentProcessId());
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, event_name);
    if (!go) return 12;
    sprintf_s(command, sizeof command, "\"%s\" --dump %lu \"%s\" %s %s", writer, GetCurrentProcessId(), dmp, event_name, kind);
    STARTUPINFOA si = {sizeof si};
    PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 13;
    SetEvent(go);
    if (WaitForSingleObject(pi.hProcess, 300000) != WAIT_OBJECT_0) return 14;
    DWORD written_code = 1;
    GetExitCodeProcess(pi.hProcess, &written_code);
    if (written_code != 0) return 20 + (int)written_code;

    put("self_width", sizeof(void *) * 8);
    put("self_pid", GetCurrentProcessId());
    put("self_tid", GetCurrentThreadId());
    put("self_peb", (ULONG_PTR)basic.PebBaseAddress);
    put("self_teb", (ULONG_PTR)tbi.TebBaseAddress);
    put("done", 1);
    return write_text(tsv) ? 0 : 15;
}
