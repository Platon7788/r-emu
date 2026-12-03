/* The pilot's string decryptors (openspec emulate-call, EMU-0). Each one
 * decrypts a text whose cipher bytes `data.h` carries. `data.h` is written by
 * the test from its own, independent encryptors, so the right text is known.
 * Each returns FNV-1a of what it produced; `out` receives the text where the
 * function writes to a caller's buffer. Nothing here touches the machine. */
#include <windows.h>
#include "data.h"

#define API __declspec(dllexport) unsigned __cdecl
typedef unsigned char u8;
typedef unsigned u32;

static __declspec(noinline) u32 sum(const void *p, int n) {
    const u8 *b = p;
    u32 h = 2166136261u;
    while (n--) h = (h ^ *b++) * 16777619u;
    return h;
}

API d_xor1(u8 *out) {
    int i;
    for (i = 0; i < E_XOR1_LEN; i++) out[i] = e_xor1[i] ^ 0x5A;
    return sum(out, E_XOR1_LEN);
}
/* Zero-terminated cipher, repeating key. */
API d_xorkey(u8 *out) {
    const char *key = "k3y!";
    int i = 0;
    while (e_xorkey[i]) { out[i] = e_xorkey[i] ^ key[i & 3]; i++; }
    return sum(out, i);
}
API d_xorroll(u8 *out) {
    u8 k = 0x21;
    int i;
    for (i = 0; i < E_XORROLL_LEN; i++) { out[i] = e_xorroll[i] ^ k; k = (u8)(k * 5 + 1); }
    return sum(out, E_XORROLL_LEN);
}
API d_addrot(u8 *out) {
    int i;
    for (i = 0; i < E_ADDROT_LEN; i++) { u8 c = e_addrot[i]; c = (u8)((c >> 3) | (c << 5)); out[i] = (u8)(c - i - 7); }
    return sum(out, E_ADDROT_LEN);
}
API d_rc4(u8 *out) {
    u8 s[256], t;
    int i, j = 0, n;
    for (i = 0; i < 256; i++) s[i] = (u8)i;
    for (i = 0; i < 256; i++) { j = (j + s[i] + (u8)"pilot"[i % 5]) & 255; t = s[i]; s[i] = s[j]; s[j] = t; }
    for (i = j = n = 0; n < E_RC4_LEN; n++) {
        i = (i + 1) & 255; j = (j + s[i]) & 255; t = s[i]; s[i] = s[j]; s[j] = t;
        out[n] = e_rc4[n] ^ s[(s[i] + s[j]) & 255];
    }
    return sum(out, E_RC4_LEN);
}
API d_xtea(u8 *out) {
    static const u32 k[4] = {1, 22, 333, 4444};
    int b, r;
    for (b = 0; b < E_XTEA_LEN; b += 8) {
        u32 v0, v1, s = 0x9E3779B9u * 32;
        memcpy(&v0, e_xtea + b, 4); memcpy(&v1, e_xtea + b + 4, 4);
        for (r = 0; r < 32; r++) {
            v1 -= (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]);
            s -= 0x9E3779B9u;
            v0 -= (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]);
        }
        memcpy(out + b, &v0, 4); memcpy(out + b + 4, &v1, 4);
    }
    return sum(out, E_XTEA_LEN);
}
API d_base64(u8 *out) {
    static const char a[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    u32 bits = 0;
    int have = 0, n = 0, i, v;
    for (i = 0; i < E_BASE64_LEN && e_base64[i] != '='; i++) {
        for (v = 0; a[v] != (char)e_base64[i]; v++) {}
        bits = bits << 6 | v; have += 6;
        if (have >= 8) { have -= 8; out[n++] = (u8)(bits >> have); }
    }
    return sum(out, n);
}
/* In place, in a writable global. */
API d_inplace(u8 *out) {
    int i;
    (void)out;
    for (i = 0; i < E_INPLACE_LEN; i++) e_inplace[i] ^= 0x33;
    return sum(e_inplace, E_INPLACE_LEN);
}
__declspec(dllexport) u8 g_text[128];
API d_global(u8 *out) {
    int i;
    (void)out;
    for (i = 0; i < E_GLOBAL_LEN; i++) g_text[i] = (u8)(e_global[i] - 13);
    return sum(g_text, E_GLOBAL_LEN);
}
API d_stack(u8 *out) {
    u8 local[128];
    int i;
    (void)out;
    for (i = 0; i < E_STACK_LEN; i++) local[i] = e_stack[i] ^ (u8)(0xA5 + i);
    return sum(local, E_STACK_LEN);
}
API d_heap(u8 *out) {
    u8 *p = HeapAlloc(GetProcessHeap(), 0, E_HEAP_LEN);
    int i;
    (void)out;
    if (!p) return 0;
    for (i = 0; i < E_HEAP_LEN; i++) p[i] = (u8)~e_heap[i];
    return sum(p, E_HEAP_LEN);
}
API d_virtual(u8 *out) {
    u8 *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    int i;
    DWORD old;
    (void)out;
    if (!p) return 0;
    for (i = 0; i < E_VIRTUAL_LEN; i++) p[i] = e_virtual[i] ^ 0x77;
    if (!VirtualProtect(p, 4096, PAGE_READONLY, &old)) return 0;
    return sum(p, E_VIRTUAL_LEN);
}
/* Freed before the function returns: the caller can only see it afterwards. */
API d_heapfree(u8 *out) {
    u8 *p = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, E_HEAPFREE_LEN + 1);
    int i;
    u32 h;
    (void)out;
    if (!p) return 0;
    for (i = 0; i < E_HEAPFREE_LEN; i++) p[i] = e_heapfree[i] ^ 0x3C;
    h = sum(p, E_HEAPFREE_LEN);
    HeapFree(GetProcessHeap(), 0, p);
    /* The next owner of the block. */
    p = HeapAlloc(GetProcessHeap(), 0, E_HEAPFREE_LEN + 1);
    if (p) p[0] = '!';
    return h;
}
API d_pagesfree(u8 *out) {
    u8 *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    int i;
    u32 h;
    (void)out;
    if (!p) return 0;
    for (i = 0; i < E_PAGESFREE_LEN; i++) p[i] = e_pagesfree[i] ^ 0x3D;
    h = sum(p, E_PAGESFREE_LEN);
    VirtualFree(p, 0, MEM_RELEASE);
    return h;
}
API d_wide(u8 *out) {
    wchar_t *w = (wchar_t *)out;
    int i;
    for (i = 0; i < E_WIDE_LEN; i++) w[i] = (wchar_t)(e_wide[i] ^ 0x42);
    return sum(out, E_WIDE_LEN * 2);
}
/* The length is stored before the data. */
API d_prefixed(u8 *out) {
    int n = e_prefixed[0] | e_prefixed[1] << 8, i;
    for (i = 0; i < n; i++) out[i] = e_prefixed[2 + i] ^ 0x11;
    return sum(out, n);
}
API d_runtimekey(u8 *out) {
    u32 k = 5381;
    const char *seed = "not a literal key";
    int i;
    while (*seed) k = k * 33 + (u8)*seed++;
    for (i = 0; i < E_RUNTIMEKEY_LEN; i++) { out[i] = e_runtimekey[i] ^ (u8)(k >> 8 * (i & 3)); }
    return sum(out, E_RUNTIMEKEY_LEN);
}
/* memcpy, then words: what an optimizer turns into SSE. */
API d_bulk(u8 *out) {
    u32 *w = (u32 *)out;
    int i;
    memcpy(out, e_bulk, E_BULK_LEN);
    for (i = 0; i < E_BULK_LEN / 4; i++) w[i] ^= 0xDEADBEEFu;
    return sum(out, E_BULK_LEN);
}
/* Floating point: x87 in a 32-bit /arch:IA32 build. */
API d_float(u8 *out) {
    volatile double x = 0.5;
    int i;
    for (i = 0; i < E_FLOAT_LEN; i++) { x = x * 1.5 + 1.25; if (x > 200.0) x -= 190.5; out[i] = e_float[i] ^ (u8)(int)x; }
    return sum(out, E_FLOAT_LEN);
}
/* The API's name is found by hash, then its result is the key. */
API d_byhash(u8 *out) {
    static const char *const names[] = {"GetTickCount", "lstrlenA", "Sleep"};
    int (WINAPI *len)(LPCSTR) = 0;
    int i, k;
    for (i = 0; i < 3; i++)
        if (sum(names[i], (int)strlen(names[i])) == H_LSTRLENA)
            len = (int (WINAPI *)(LPCSTR))GetProcAddress(GetModuleHandleA("kernel32.dll"), names[i]);
    if (!len) return 0;
    k = len("seven77");
    for (i = 0; i < E_BYHASH_LEN; i++) out[i] = e_byhash[i] ^ (u8)(k * 9);
    return sum(out, E_BYHASH_LEN);
}
/* Must stop at an API nobody models, by name, with the text decrypted. */
API d_unknown(u8 *out) {
    int i;
    for (i = 0; i < E_UNKNOWN_LEN; i++) out[i] = e_unknown[i] ^ 0x61;
    return GetDriveTypeA("C:\\");
}
/* Must stop at the limit. */
API d_forever(u8 *out) {
    volatile u8 *p = out;
    for (;;) ++*p;
}
