/* What the window library does with text: cases, kinds of letters, and numbers in text. */
#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "user32")

static void cases(void) {
    char text[] = "MiXeD 1";
    WCHAR wide[] = L"MiXeD \x416\x44f\xe9";
    int i;
    printf("%s", CharLowerA(text));
    printf(" %s", CharUpperA(text));
    printf(" %d", (int)(INT_PTR)CharLowerA((char *)'Q'));
    printf(" %d\n", (int)(INT_PTR)CharUpperW((WCHAR *)'q'));
    CharLowerW(wide);
    for (i = 0; wide[i]; i++) printf("%x ", wide[i]);
    CharUpperW(wide);
    for (i = 0; wide[i]; i++) printf("%x ", wide[i]);
    puts("");
    strcpy(text, "MiXeD 1");
    printf("%lu %s", CharLowerBuffA(text, 3), text);
    wcscpy(wide, L"MiXeD");
    printf(" %lu %ls\n", CharUpperBuffW(wide, 3), wide);
    printf("next %s", CharNextA("abc"));
    printf(" [%s]", CharNextA(""));
    printf(" %ls", CharNextW(L"abc"));
    printf(" %s", CharPrevA(text, text + 2));
    printf(" %d", CharPrevA(text, text) == text);
    printf(" %ls\n", CharPrevW(wide, wide + 2));
    for (i = 0; i < 128; i++)
        if (!IsCharAlphaA((char)i) != !IsCharAlphaW((WCHAR)i) || !IsCharAlphaNumericA((char)i) != !IsCharAlphaNumericW((WCHAR)i))
            printf("%d differs\n", i);
    for (i = 0; i < 128; i++)
        if (IsCharAlphaA((char)i)) putchar(i);
    for (i = 0; i < 128; i++)
        if (IsCharAlphaNumericA((char)i) && !IsCharUpperA((char)i) && !IsCharLowerW((WCHAR)i)) putchar(i);
    puts("");
}

static void numbers(void) {
    static const char *formats[] = {
        "%d|%i|%u", "%5d|%-5d|%05d", "%x|%X|%#x", "%#X|%08X|%#010x", "%.3d|%8.3d|%-8.3x", "%ld|%lu|%lx", "%c|%C|%5c",
        "%hd|%hu|%hx", "%%|%5%|%q", "%+d|% d|%d", "%02d|%2d|%d", "%-05d|%.0d|%d", "%lX|%lc|%hc", "%#d|%#u|%d",
    };
    char text[1100];
    WCHAR wide[1100];
    int i;
    for (i = 0; i < sizeof formats / sizeof *formats; i++) {
        printf("%s -> %d", formats[i], wsprintfA(text, formats[i], 65, -66, 67));
        printf(" %s\n", text);
    }
    printf("%d", wsprintfA(text, "%s|%10s|%-10s|%.2s|%5.1s", "one", "two", "three", "four", "five"));
    printf(" %s\n", text);
    printf("%d", wsprintfA(text, "%S|%ls|%hs|%ws", L"one", L"two", "three", L"four"));
    printf(" %s\n", text);
    printf("%d", wsprintfW(wide, L"%s|%10s|%S|%hs|%ls|%d|%c", L"one", L"two", "three", "four", L"five", -5, 'c'));
    printf(" %ls\n", wide);
    printf("%d", wsprintfA(text, "%I64d|%I64x|%I64u", -5000000000LL, 0x123456789abcLL, 1ULL << 63));
    printf(" %s\n", text);
    printf("%d", wsprintfA(text, "%s|%d", (char *)NULL, 5));
    printf(" %s\n", text);
    memset(text, 'x', sizeof text);
    text[1050] = 0;
    memcpy(wide, text, sizeof text);
    i = wsprintfA(text + 0, "%s", (char *)wide);
    printf("long %d %d\n", i, (int)strlen(text));
    printf("pointer %d\n", wsprintfA(text, "%p", (void *)0x1234) == 2 * sizeof(void *));
}

static int list(char *to, const char *format, ...) {
    va_list arguments;
    int result;
    va_start(arguments, format);
    result = wvsprintfA(to, format, arguments);
    va_end(arguments);
    return result;
}

int main(void) {
    char text[100];
    cases();
    numbers();
    printf("%d", list(text, "%s %d %I64d %c", "list", 7, 1LL << 40, 'z'));
    printf(" %s\n", text);
    return 0;
}
