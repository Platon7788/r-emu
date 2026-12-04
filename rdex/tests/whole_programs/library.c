/* A library of `library_user.c`, with the C runtime inside it. */
#include <windows.h>
#include <stdio.h>

__declspec(dllexport) int shared = 5;
static const char *started = "not started";
static int (*callback)(int);

__declspec(dllexport) const char *state(void) {
    return started;
}

__declspec(dllexport) int __stdcall twice(int value) {
    return value * 2 + shared;
}

__declspec(dllexport) void set_callback(int (*function)(int)) {
    callback = function;
}

__declspec(dllexport) int call_back(int value) {
    return callback(value) + 1;
}

__declspec(dllexport) void fail(void) {
    RaiseException(0xE0001234, 0, 0, NULL);
}

/* Its own copy of the runtime formats this. */
__declspec(dllexport) int format(char *out, size_t size, double value) {
    return snprintf(out, size, "<%.3f>", value);
}

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, void *reserved) {
    static char text[64];
    if (reason == DLL_PROCESS_ATTACH) {
        snprintf(text, sizeof text, "started, %s, %s", reserved ? "static" : "dynamic",
                 module == GetModuleHandleW(L"library.dll") ? "found" : "not found");
        started = text;
        shared = 7;
    } else if (reason == DLL_PROCESS_DETACH) {
        printf("the end, %s\n", reserved ? "of the program" : "of the library");
    }
    return TRUE;
}
