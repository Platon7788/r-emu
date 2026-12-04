/* What a packed program starts with: it unpacks the program over the image, finds
   the functions that program imports, and goes to its entry point. */
#include <windows.h>


typedef int (*START)(void);

#pragma function(memset)
void *__cdecl memset(void *to, int value, size_t size) {
    char *at = to;
    while (size--) *at++ = (char)value;
    return to;
}

/* One bit says whether a byte is next or a copy of 3 to 258 earlier ones. */
static void unpack(const BYTE *from, BYTE *to, DWORD size) {
    BYTE *end = to + size, key = 0x5a;
    while (to < end) {
        BYTE bits = *from++, n;
        for (n = 0; n < 8 && to < end; ++n, bits >>= 1) {
            if (bits & 1) {
                DWORD back = from[0] | from[1] << 8, count = from[2] + 3;
                from += 3;
                while (count--) *to = to[-(int)back], ++to;
            } else {
                *to++ = *from++ ^ key++;
            }
        }
    }
}

static void find_functions(BYTE *image, DWORD imports) {
    IMAGE_IMPORT_DESCRIPTOR *library = (void *)(image + imports);
    for (; library->Name; ++library) {
        HMODULE module = LoadLibraryA((char *)image + library->Name);
        ULONG_PTR *name = (void *)(image + library->OriginalFirstThunk);
        ULONG_PTR *slot = (void *)(image + library->FirstThunk);
        for (; *name; ++name, ++slot) {
            const char *wanted = IMAGE_SNAP_BY_ORDINAL(*name) ? (char *)IMAGE_ORDINAL(*name)
                                                              : (char *)image + *name + 2;
            *slot = (ULONG_PTR)GetProcAddress(module, wanted);
        }
        /* The names are not needed again. */
        memset(image + library->OriginalFirstThunk, 0, 4);
    }
    memset(image + imports, 0, 20);
}

int start(void) {
    BYTE *image = (BYTE *)IMAGE;
    const DWORD *packed = (const DWORD *)DATA;
    DWORD parts = packed[2], old, n;
    const DWORD *part = packed + 3;
    for (n = 0; n < parts; ++n, part += 3) {
        VirtualProtect(image + part[0], part[1], PAGE_EXECUTE_READWRITE, &old);
        unpack((const BYTE *)DATA + part[2], image + part[0], part[1]);
    }
    find_functions(image, packed[1]);
    return ((START)(image + packed[0]))();
}
