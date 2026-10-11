/* Task K3g: the host of the globals witness built as a DLL (`globals.cpp`
 * with /LD). It loads the DLL named on its command line, so the DLL's
 * dynamic initializers run and its `atexit` destructors are registered in
 * its module-local onexit table, then calls `host_loaded`, where
 * `dump_at` stops it and writes the dump. Plain C. */
#include <windows.h>

__declspec(noinline) int host_loaded(HMODULE module) {
    return module != NULL;
}

int main(int argc, char **argv) {
    HMODULE module = LoadLibraryA(argc > 1 ? argv[1] : "globals.dll");
    return host_loaded(module) ? 0 : 1;
}
