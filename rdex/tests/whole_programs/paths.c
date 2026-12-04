/* What shlwapi does with paths and texts. */
#include <windows.h>
#include <shlwapi.h>
#include <stdio.h>
#pragma comment(lib, "shlwapi")

static const char *paths[] = {
    "C:\\one\\two.txt", "C:\\one\\", "C:\\", "C:", "one", "one\\two", "\\one\\two", "\\\\server\\share\\x.y", "", "\\",
    "C:one", "one.two.three", "one.two\\three", ".", "..", "C:\\one\\..\\two", "C:\\one\\.\\two", "a b.txt", "C:/one/two", "one\\two\\",
    "\\\\server", "\\\\server\\share", "C:\\one \\two ", "x.",
};
#define COUNT (sizeof paths / sizeof *paths)

static void one(const char *path) {
    char text[MAX_PATH];
    WCHAR wide[MAX_PATH];
    int i, done;
    for (i = 0; (wide[i] = path[i]) != 0; i++);
    printf("[%s] name [%s]", path, PathFindFileNameA(path));
    printf(" ext [%s]", PathFindExtensionA(path));
    printf(" args [%s]", PathGetArgsA(path));
    printf(" rel %d unc %d root %d spec %d", PathIsRelativeA(path), PathIsUNCA(path), PathIsRootA(path), PathIsFileSpecA(path));
    printf(" drive %d next [%s]\n", PathGetDriveNumberA(path), PathFindNextComponentA(path) ? PathFindNextComponentA(path) : "none");
    strcpy(text, path), done = PathRemoveFileSpecA(text);
    printf("  folder %d [%s]", done, text);
    done = PathRemoveFileSpecW(wide);
    printf(" %d [%ls]", done, wide);
    strcpy(text, path), PathRemoveExtensionA(text);
    printf(" noext [%s]", text);
    strcpy(text, path), done = PathRenameExtensionA(text, ".new");
    printf(" newext %d [%s]", done, text);
    strcpy(text, path), done = PathAddExtensionA(text, ".add");
    printf(" addext %d [%s]\n", done, text);
    strcpy(text, path), PathStripPathA(text);
    printf("  strip [%s]", text);
    strcpy(text, path), done = PathStripToRootA(text);
    printf(" root %d [%s]", done, text);
    strcpy(text, path), PathAddBackslashA(text);
    printf(" slash [%s]", text);
    strcpy(text, path), PathRemoveBackslashA(text);
    printf(" noslash [%s]", text);
    strcpy(text, path), PathQuoteSpacesA(text);
    printf(" quoted [%s]", text);
    PathUnquoteSpacesA(text);
    printf(" [%s]\n", text);
    memset(text, 0, sizeof text), done = PathCanonicalizeA(text, path);
    printf("  canonical %d [%s]", done, text);
    strcpy(text, path), done = PathAppendA(text, "more.x");
    printf(" append %d [%s]", done, text);
    strcpy(text, path), done = PathAppendA(text, "\\more");
    printf(" %d [%s]", done, text);
    printf(" combine [%s]", PathCombineA(text, "D:\\base", path) ? text : "none");
    printf(" [%s]\n", PathCombineA(text, path, "..\\up") ? text : "none");
}

static void texts(void) {
    static const char *numbers[] = {"12", "-12", "0x1F", " 7", "+5", "9x", "", "x", "4294967296", "--3", "0X1f"};
    char text[100], *made = NULL;
    int i, value;
    for (i = 0; i < sizeof numbers / sizeof *numbers; i++) {
        value = 77;
        printf("[%s] %d", numbers[i], StrToIntA(numbers[i]));
        printf(" %d", StrToIntExA(numbers[i], STIF_SUPPORT_HEX, &value));
        printf(" %d\n", value);
    }
    printf("%s %s %s\n", StrStrA("one two", "two"), StrStrIA("one TWO x", "two"), StrStrA("one", "x") ? "found" : "none");
    printf("%s %s %s %s\n", StrChrA("a.b.c", '.'), StrRChrA("a.b.c", NULL, '.'), StrChrIA("aBc", 'b'), StrRStrIA("one ONE x", NULL, "one"));
    printf("%d %d %d %d %d\n", StrCmpNA("abc", "abd", 2), StrCmpNA("abc", "abd", 3), StrCmpNIA("ABc", "abC", 3), StrCmpW(L"a", L"b"), StrCmpIW(L"A", L"a"));
    printf("%d %d %d\n", StrSpnA("aabbc", "ab"), StrCSpnA("aabbc", "c"), StrCSpnIA("aabBc", "B"));
    strcpy(text, "  trim me  ");
    printf("%d [%s]\n", StrTrimA(text, " "), text);
    made = StrDupA("copy");
    printf("%s\n", made);
    LocalFree(made);
    StrCpyNW((WCHAR *)text, L"abcdef", 4);
    printf("%ls\n", (WCHAR *)text);
    printf("%s\n", StrNCatA(strcpy(text, "ab"), "cdef", 3));
    printf("%d %s", wnsprintfA(text, 100, "%d %s", 5, "five"), text);
    printf(" %d", wnsprintfA(text, 5, "%d %s", 5, "five"));
    printf(" %s\n", text);
    printf("%d %d %d\n", StrToIntW(L"55"), StrToIntW(L"-6x"), PathMatchSpecA("file.txt", "*.TXT"));
    printf("%d %d %d %d\n", PathMatchSpecA("file.txt", "*.doc;*.t?t"), PathMatchSpecA("file", "*.*"), PathMatchSpecA("", "*"), PathMatchSpecA("ab", "a"));
    printf("%d %d %d\n", PathFileExistsA("C:\\Windows"), PathFileExistsA("C:\\no such"), PathIsDirectoryA("C:\\Windows") != 0);
    printf("%d %d %d", PathIsPrefixA("C:\\a", "C:\\a\\b"), PathIsSameRootA("C:\\a", "C:\\b"), PathCommonPrefixA("C:\\one\\two", "C:\\one\\three", text));
    printf(" %s", text);
    printf(" %s\n", PathBuildRootA(text, 3));
    printf("%d %d\n", PathIsURLA("http://x"), PathIsURLA("x"));
}

int main(void) {
    int i;
    for (i = 0; i < COUNT; i++) one(paths[i]);
    texts();
    return 0;
}
