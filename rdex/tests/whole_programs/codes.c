/* Bytes written as text, and LZNT1: what programs hide their data in. */
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>
#pragma comment(lib, "crypt32")

typedef LONG(NTAPI *UNPACK)(USHORT, void *, ULONG, const void *, ULONG, ULONG *);

static void show(const char *what, BOOL good, const BYTE *bytes, DWORD size) {
    DWORD n;
    printf("%s: %d %lu", what, good, size);
    if (!good) printf(" error %lx", GetLastError());
    printf(" ");
    for (n = 0; good && bytes && n < size; ++n) printf(bytes[n] >= 32 && bytes[n] < 127 ? "%c" : "<%x>", bytes[n]);
    printf("\n");
}

static void decode(const char *text, DWORD length, DWORD flags) {
    BYTE out[200] = {0};
    WCHAR wide[200];
    char what[40];
    DWORD size = sizeof out, skip = 9, found = 9, n;
    BOOL good;
    sprintf(what, "from %lx, %d", flags, (int)length);
    good = CryptStringToBinaryA(text, length, flags, out, &size, &skip, &found);
    show(what, good, out, size);
    if (good) printf("  skipped %lu, found %lu\n", skip, found);
    for (n = 0; n == 0 || text[n - 1]; ++n) wide[n] = text[n];
    size = sizeof out;
    good = CryptStringToBinaryW(wide, length, flags, out, &size, NULL, NULL);
    show("  wide", good, out, size);
    size = 0;
    good = CryptStringToBinaryA(text, length, flags, NULL, &size, NULL, NULL);
    show("  size", good, NULL, size);
    if (flags < 4 || flags == 6) return;
    size = 2;
    good = CryptStringToBinaryA(text, length, flags, out, &size, NULL, NULL);
    show("  no room", good, out, size);
}

static void encode(DWORD count, DWORD flags) {
    BYTE in[60];
    char out[300] = {0}, what[40];
    WCHAR wide[300] = {0};
    DWORD size = sizeof out, n;
    BOOL good;
    for (n = 0; n < sizeof in; ++n) in[n] = (BYTE)(n * 37 + 200);
    sprintf(what, "to %lx, %lu", flags, count);
    good = CryptBinaryToStringA(in, count, flags, out, &size);
    show(what, good, (BYTE *)out, size);
    size = 300;
    good = CryptBinaryToStringW(in, count, flags, wide, &size);
    for (n = 0; n < size; ++n) out[n] = (char)wide[n];
    show("  wide", good, (BYTE *)out, size);
    size = 0;
    good = CryptBinaryToStringA(in, count, flags, NULL, &size);
    show("  size", good, NULL, size);
    size = 3;
    good = CryptBinaryToStringA(in, count, flags, out, &size);
    show("  no room", good, (BYTE *)out, size);
}

static void unpack(const char *what, const BYTE *in, ULONG length, ULONG room, USHORT format) {
    UNPACK own = (UNPACK)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlDecompressBuffer");
    BYTE out[5000];
    ULONG size = 77;
    LONG status;
    memset(out, '.', sizeof out);
    status = own(format, out, room, in, length, &size);
    printf("%s: %lx ", what, status);
    if (!status) {
        show("", 1, out, size < 60 ? size : 60);
        printf("  all %lu\n", size);
    } else
        printf("\n");
}

int main(void) {
    /* "abcabcabcabcabcabc", packed as Windows does, and a chunk kept as it is. */
    static const BYTE packed[] = {0x05, 0xb0, 0x08, 'a', 'b', 'c', 0x0c, 0x20, 0, 0};
    static const BYTE plain[] = {0x02, 0x30, 'x', 'y', 'z', 0, 0};
    static const BYTE both[] = {0x05, 0xb0, 0x08, 'a', 'b', 'c', 0x0c, 0x20, 0x02, 0x30, 'x', 'y', 'z', 0, 0};
    static const BYTE back[] = {0x03, 0xb0, 0x02, 'a', 0x0c, 0x20, 0, 0};
    static const BYTE literals[] = {0x04, 0xb0, 0x00, 'a', 'b', 'c', 'd', 0, 0};
    static const BYTE mark[] = {0x04, 0x80, 0x00, 'a', 'b', 'c', 'd', 0, 0};
    decode("SGVsbG8sIHdvcmxkIQ==", 0, 1);
    decode("SGVsbG8sIHdvcmxkIQ==", 4, 1);
    decode("SGVs\r\nbG8s IHdv\tcmxkIQ==\r\n", 0, 1);
    decode("SGVsbG8", 0, 1);
    decode("SGVsbG8=", 0, 6 - 5);
    decode("", 0, 1);
    decode("-----BEGIN X-----\r\nSGVsbG8=\r\n-----END X-----\r\n", 0, 0);
    decode("-----BEGIN X-----\r\nSGVsbG8=\r\n-----END X-----\r\n", 0, 6);
    decode("before\r\n-----BEGIN X-----\r\nSGVsbG8=\r\n-----END X-----\r\nafter", 0, 0);
    decode("SGVsbG8=", 0, 0);
    decode("48656c6C6f", 0, 4);
    decode("48 65 6c\r\n6C 6f", 0, 4);
    decode("48656c6C6f", 0, 12);
    decode("48 65 6c", 0, 12);
    decode("486", 0, 4);
    decode("4x", 0, 4);
    decode("", 0, 4);
    encode(0, 1);
    encode(0, 12);
    encode(16, 4);
    encode(10, 1);
    encode(50, 1);
    encode(48, 1);
    encode(50, 0x40000001);
    encode(50, 0x80000001);
    encode(10, 0);
    encode(20, 4);
    encode(8, 4);
    encode(20, 12);
    encode(5, 0x4000000c);
    encode(20, 0x40000004);
    unpack("packed", packed, sizeof packed, 5000, 2);
    unpack("plain", plain, sizeof plain, 5000, 2);
    unpack("both", both, sizeof both, 5000, 2);
    unpack("no end", both, sizeof both - 2, 5000, 2);
    unpack("cut", packed, 6, 5000, 2);
    unpack("no room", packed, sizeof packed, 10, 2);
    unpack("room for one", both, sizeof both, 18, 2);
    unpack("no room for a letter", literals, sizeof literals, 2, 2);
    unpack("no room, plain", plain, sizeof plain, 2, 2);
    unpack("room for all", literals, sizeof literals, 4, 2);
    unpack("a byte left", literals, sizeof literals - 1, 50, 2);
    unpack("plain, cut", plain, 4, 50, 2);
    unpack("room in the second", both, sizeof both, 4098, 2);
    unpack("room between", both, sizeof both, 100, 2);
    unpack("another mark", mark, sizeof mark, 100, 2);
    unpack("best", packed, sizeof packed, 5000, 0x102);
    unpack("too far back", back, sizeof back, 5000, 2);
    unpack("no bytes", back, 0, 5000, 2);
    unpack("no format", packed, sizeof packed, 5000, 0);
    unpack("another format", packed, sizeof packed, 5000, 9);
    return 0;
}
