/* What an American keyboard types. Nothing is typed and nothing is listened to. */
#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "user32")

static HKL american = (HKL)(ULONG_PTR)0x04090409;
static DWORD sum;

static void add(DWORD value) {
    sum = (sum ^ value) * 16777619;
}

int main(void) {
    static BYTE keys[256];
    WCHAR text[8];
    WORD word;
    int key, held, kind, count;
    for (kind = 0; kind < 5; kind++) {
        sum = 0;
        for (key = 0; key < 256; key++) add(MapVirtualKeyExA(key, kind, american));
        printf("map %d %08lx\n", kind, sum);
    }
    for (key = 0x30; key < 0x60; key++) add(MapVirtualKeyExW(key | 0xE000, MAPVK_VSC_TO_VK_EX, american));
    printf("second %08lx\n", sum);
    for (held = 0; held < 16; held++) {
        sum = 0;
        keys[VK_SHIFT] = held & 1 ? 0x80 : 0;
        keys[VK_CONTROL] = held & 2 ? 0x80 : 0;
        keys[VK_MENU] = held & 4 ? 0x80 : 0;
        keys[VK_CAPITAL] = held & 8 ? 1 : 0;
        for (key = 1; key < 0xE5; key++) {
            text[0] = 0;
            count = ToUnicodeEx(key, MapVirtualKeyExA(key, 0, american), keys, text, 8, 4, american);
            add(count);
            add(text[0]);
        }
        printf("held %d %08lx\n", held, sum);
    }
    sum = 0;
    for (key = 1; key < 128; key++) {
        add((WORD)VkKeyScanExA((char)key, american));
        add((WORD)VkKeyScanExW((WCHAR)key, american));
    }
    printf("scan %08lx\n", sum);
    keys[VK_CAPITAL] = keys[VK_CONTROL] = keys[VK_MENU] = 0;
    word = 0;
    printf("one %d", ToAsciiEx('Q', 0x10, keys, &word, 0, american));
    printf(" %x\n", word);
    printf("up %d\n", ToUnicodeEx('Q', 0x8010, keys, text, 8, 4, american));
    printf("bad %u\n", MapVirtualKeyExA('Q', 9, american));
    return 0;
}
