/* Writes by the guest, by an API and by both (openspec emulate-call). Built with
 * the CRT as a DLL and without intrinsics, so `memcpy` is an imported API. */
#include <windows.h>
#include <string.h>

#pragma function(memcpy)

__declspec(dllexport) unsigned __cdecl w_authors(unsigned char *out) {
    static const char guest[] = "by the guest", pages[] = "in pages of its own";
    volatile unsigned char *p = out;
    DWORD old;
    int i;
    for (i = 0; guest[i]; i++) p[i] = guest[i];
    memcpy(out + 32, "by memcpy\0with zeros\0", 22);
    for (i = 0; i < 16; i++) p[128 + i] = 'x';
    for (i = 0; i < 16; i++) p[128 + i] = 0;
    p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return 0;
    for (i = 0; pages[i]; i++) p[i] = pages[i];
    /* Unreadable from here on, for the guest. */
    if (!VirtualProtect((void *)p, 4096, PAGE_NOACCESS, &old)) return 0;
    GetSystemTimeAsFileTime((FILETIME *)(out + 192));
    return 1;
}

static __declspec(thread) unsigned own = 5;

__declspec(dllexport) unsigned __cdecl w_thread(unsigned char *out) {
    return out[0] = (unsigned char)++own;
}
