/* Task K3g: dump a program at a named function's first instruction.
 *
 *   dump_at <dump> <MiniDumpWriteDump flags, hex> <function> <exe> [args...]
 *
 * Starts <exe> under the Windows debugging API, looks <function> up in the
 * exe's PDB through dbghelp (the PDB beside the exe), and at the loader's
 * initial breakpoint writes an `int3` over the function's first byte (a
 * hardware breakpoint set there does not survive the loader on this host,
 * measured 2026-10-09). When a thread reaches it, the process is stopped in
 * a debug event: the byte is put back and the thread's instruction pointer
 * set back to the function, so the dump holds the program's own code, and
 * the dump is written from here with MiniDumpWriteDump. The process is then
 * terminated by the handle CreateProcess returned. Exit 0 only when the dump
 * was written.
 *
 * `cargo xtask dump-corpus --globals` uses it to dump the globals witness at
 * `main` (every dynamic initializer has run, no atexit function has) and the
 * globals DLL's host at `host_loaded` (the DLL's initializers have run).
 * Build it for the target's architecture: a 32-bit target with the 32-bit
 * compiler, so the dump is a 32-bit writer's. Plain C, no CRT tricks. */
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "dbghelp.lib")

#ifndef STATUS_WX86_BREAKPOINT
#define STATUS_WX86_BREAKPOINT 0x4000001F
#endif

static int fail(const char *what) {
    fprintf(stderr, "dump_at: %s (error %lu)\n", what, GetLastError());
    return 1;
}

/* Writes `byte` at `at`, keeping what was there in `*was`. */
static int poke(HANDLE process, DWORD64 at, unsigned char byte, unsigned char *was) {
    SIZE_T n = 0;
    LPVOID address = (LPVOID)(ULONG_PTR)at;
    DWORD old = 0, ignored = 0;
    if (was && (!ReadProcessMemory(process, address, was, 1, &n) || n != 1)) return 0;
    if (!VirtualProtectEx(process, address, 1, PAGE_EXECUTE_READWRITE, &old)) return 0;
    if (!WriteProcessMemory(process, address, &byte, 1, &n) || n != 1) return 0;
    VirtualProtectEx(process, address, 1, old, &ignored);
    return FlushInstructionCache(process, address, 1);
}

/* The thread's instruction pointer set back to `at`. */
static int rewind_to(DWORD thread_id, DWORD64 at) {
    HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, thread_id);
    CONTEXT context;
    int ok;
    if (!thread) return 0;
    memset(&context, 0, sizeof context);
    context.ContextFlags = CONTEXT_CONTROL;
    ok = GetThreadContext(thread, &context);
    if (ok) {
#ifdef _WIN64
        context.Rip = at;
#else
        context.Eip = (DWORD)at;
#endif
        ok = SetThreadContext(thread, &context);
    }
    CloseHandle(thread);
    return ok;
}

int main(int argc, char **argv) {
    char command[32768];
    size_t used = 0;
    int i;
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    DEBUG_EVENT event;
    DWORD flags;
    DWORD64 target = 0;
    int initial_seen = 0, dumped = 0, armed = 0;
    unsigned char original = 0;
    char directory[MAX_PATH];
    char *slash;

    if (argc < 5) {
        fprintf(stderr, "usage: dump_at <dump> <flags hex> <function> <exe> [args...]\n");
        return 2;
    }
    flags = strtoul(argv[2], NULL, 16);
    for (i = 4; i < argc; i++) {
        int n = _snprintf(command + used, sizeof command - used, "%s\"%s\"", i > 4 ? " " : "", argv[i]);
        if (n < 0) return fail("command line too long");
        used += (size_t)n;
    }
    if (strlen(argv[4]) >= MAX_PATH) return fail("the exe's path is too long");
    memcpy(directory, argv[4], strlen(argv[4]) + 1);
    slash = strrchr(directory, '\\');
    if (slash) *slash = 0; else memcpy(directory, ".", 2);

    memset(&startup, 0, sizeof startup);
    startup.cb = sizeof startup;
    if (!CreateProcessA(argv[4], command, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL,
                        directory, &startup, &process))
        return fail("CreateProcess");

    for (;;) {
        DWORD resume = DBG_CONTINUE;
        if (!WaitForDebugEvent(&event, 120000)) {
            TerminateProcess(process.hProcess, 3);
            return fail("no debug event within 120 s; the process was terminated");
        }
        switch (event.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT: {
            char buffer[sizeof(SYMBOL_INFO) + MAX_SYM_NAME];
            SYMBOL_INFO *symbol = (SYMBOL_INFO *)buffer;
            DWORD64 base = (DWORD64)(ULONG_PTR)event.u.CreateProcessInfo.lpBaseOfImage;
            SymSetOptions(SYMOPT_UNDNAME | SYMOPT_FAIL_CRITICAL_ERRORS);
            if (!SymInitialize(process.hProcess, directory, FALSE)) {
                TerminateProcess(process.hProcess, 3);
                return fail("SymInitialize");
            }
            if (!SymLoadModuleEx(process.hProcess, event.u.CreateProcessInfo.hFile, argv[4], NULL,
                                 base, 0, NULL, 0)) {
                TerminateProcess(process.hProcess, 3);
                return fail("SymLoadModuleEx");
            }
            memset(buffer, 0, sizeof buffer);
            symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
            symbol->MaxNameLen = MAX_SYM_NAME;
            if (!SymFromName(process.hProcess, argv[3], symbol)) {
                TerminateProcess(process.hProcess, 3);
                return fail("the function is not in the exe's PDB");
            }
            target = symbol->Address;
            if (event.u.CreateProcessInfo.hFile) CloseHandle(event.u.CreateProcessInfo.hFile);
            break;
        }
        case LOAD_DLL_DEBUG_EVENT:
            if (event.u.LoadDll.hFile) CloseHandle(event.u.LoadDll.hFile);
            break;
        case EXCEPTION_DEBUG_EVENT: {
            EXCEPTION_RECORD *record = &event.u.Exception.ExceptionRecord;
            if ((record->ExceptionCode == EXCEPTION_BREAKPOINT ||
                 record->ExceptionCode == STATUS_WX86_BREAKPOINT) && !initial_seen) {
                initial_seen = 1;
                if (!poke(process.hProcess, target, 0xCC, &original)) {
                    TerminateProcess(process.hProcess, 3);
                    return fail("the breakpoint was not written");
                }
                armed = 1;
            } else if (record->ExceptionCode == EXCEPTION_BREAKPOINT && armed &&
                       (DWORD64)(ULONG_PTR)record->ExceptionAddress == target && !dumped) {
                HANDLE file;
                if (!poke(process.hProcess, target, original, NULL) ||
                    !rewind_to(event.dwThreadId, target)) {
                    TerminateProcess(process.hProcess, 3);
                    return fail("the breakpoint was not taken back");
                }
                file = CreateFileA(argv[1], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                          FILE_ATTRIBUTE_NORMAL, NULL);
                if (file == INVALID_HANDLE_VALUE) {
                    TerminateProcess(process.hProcess, 3);
                    return fail("CreateFile for the dump");
                }
                dumped = MiniDumpWriteDump(process.hProcess, process.dwProcessId, file,
                                           (MINIDUMP_TYPE)flags, NULL, NULL, NULL);
                CloseHandle(file);
                printf("dumped %s at %s (%#llx) pid %lu: %s\n", argv[1], argv[3],
                       (unsigned long long)target, process.dwProcessId, dumped ? "ok" : "failed");
                TerminateProcess(process.hProcess, 0);
            } else if (!(record->ExceptionCode == EXCEPTION_BREAKPOINT ||
                         record->ExceptionCode == STATUS_WX86_BREAKPOINT) ||
                       armed) {
                resume = DBG_EXCEPTION_NOT_HANDLED;
            }
            break;
        }
        case EXIT_PROCESS_DEBUG_EVENT:
            ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE);
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
            if (!dumped) {
                fprintf(stderr, "dump_at: the process exited before reaching %s\n", argv[3]);
                return 1;
            }
            return 0;
        default:
            break;
        }
        ContinueDebugEvent(event.dwProcessId, event.dwThreadId, resume);
    }
}
