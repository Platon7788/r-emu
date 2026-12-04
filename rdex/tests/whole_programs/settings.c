/* Settings in .ini files. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define FILE_NAME ".\\own.ini"

/* A list of texts, each with its end. */
static void show(const char *what, DWORD result, const char *text, DWORD size) {
    DWORD i;
    printf("%s %lu %lu ", what, result, GetLastError());
    for (i = 0; i < size; i++) putchar(text[i] ? text[i] : '|');
    printf("\n");
    SetLastError(0);
}

static void get(const char *section, const char *key, const char *other, DWORD size) {
    char text[200];
    DWORD result;
    memset(text, '.', sizeof text);
    result = GetPrivateProfileStringA(section, key, other, text, size, FILE_NAME);
    show(key ? key : "(keys)", result, text, result + 3);
}

static void content(void) {
    char text[1000];
    DWORD size = 0, i;
    HANDLE file = CreateFileA(FILE_NAME, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(file, text, sizeof text, &size, NULL);
    CloseHandle(file);
    for (i = 0; i < size; i++) {
        if (text[i] == '\r') printf("\\r");
        else if (text[i] == '\n') printf("\\n");
        else putchar(text[i]);
    }
    printf("\n");
    SetLastError(0);
}

static void set(const char *section, const char *key, const char *value) {
    BOOL result = WritePrivateProfileStringA(section, key, value, FILE_NAME);
    printf("set %d %lu ", result, GetLastError());
    content();
}

int main(void) {
    static const char START[] = "before=0\r\n[One]\r\nkey=value\r\n Spaces = some text  \r\nquoted=\"in quotes\"\r\nsingle='  x '\r\n"
                                "; note=1\r\nkey=second\r\nempty=\r\nalone\r\nhalf=\"open\r\nnumber=12abc\r\nnegative=-5\r\nhex=0x1F\r\n\r\n"
                                "[Two]\nKEY=two\n[one]\nlate=1\r\n[ Three ]\r\na=b=c\r\nb=text ; note";
    DWORD size, result;
    char text[300];
    WCHAR wide[50];
    HANDLE file = CreateFileA(FILE_NAME, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(file, START, sizeof START - 1, &size, NULL);
    CloseHandle(file);
    SetLastError(0);
    get("One", "key", "none", 200);
    get("ONE", "KEY", "none", 200);
    get("One", "spaces", "none", 200);
    get("One", "quoted", "none", 200);
    get("One", "single", "none", 200);
    get("One", "; note", "none", 200);
    get("One", "empty", "none", 200);
    get("One", "alone", "none", 200);
    get("One", "half", "none", 200);
    get("One", "late", "none", 200);
    get("One", "missing", "other  ", 200);
    get("One", "missing", NULL, 200);
    get("Two", "key", "none", 200);
    get("Three", "a", "none", 200);
    get("Three", "b", "none", 200);
    get("Four", "a", "none", 200);
    get("One", "key", "none", 4);
    get("One", "key", "none", 1);
    get("One", "missing", "long text", 5);
    get("One", NULL, "none", 200);
    get("One", NULL, "none", 12);
    get(NULL, NULL, "none", 200);
    get(NULL, NULL, "none", 8);
    get("Four", NULL, "none", 200);
    get(" One ", " key ", "none", 200);
    printf("%d ", GetPrivateProfileIntA("One", "number", 7, FILE_NAME));
    printf("%d ", (int)GetPrivateProfileIntA("One", "negative", 7, FILE_NAME));
    printf("%d ", GetPrivateProfileIntA("One", "hex", 7, FILE_NAME));
    printf("%d ", GetPrivateProfileIntA("One", "key", 7, FILE_NAME));
    printf("%d ", GetPrivateProfileIntA("One", "empty", 7, FILE_NAME));
    printf("%d\n", GetPrivateProfileIntW(L"One", L"missing", 7, L".\\own.ini"));
    SetLastError(0);
    memset(text, '.', sizeof text);
    result = GetPrivateProfileSectionA("One", text, sizeof text, FILE_NAME);
    show("section", result, text, result + 3);
    memset(text, '.', sizeof text);
    result = GetPrivateProfileSectionA("One", text, 12, FILE_NAME);
    show("section", result, text, result + 3);
    memset(text, '.', sizeof text);
    result = GetPrivateProfileSectionA("Four", text, 12, FILE_NAME);
    show("section", result, text, result + 3);
    memset(text, '.', sizeof text);
    result = GetPrivateProfileSectionNamesA(text, sizeof text, FILE_NAME);
    show("names", result, text, result + 3);
    result = GetPrivateProfileStringW(L"Two", L"key", L"", wide, 50, L".\\own.ini");
    printf("wide %lu %ls\n", result, wide);
    result = GetPrivateProfileStringA("Two", "key", "none", text, 50, ".\\missing.ini");
    show("no file", result, text, result + 1);
    set("One", "key", "new");
    set("One", "added", "text");
    set("Two", "KEY", "x");
    set("Two", "kEy", "newer");
    set(" New ", " a ", "b");
    set("New", "c", " spaces ");
    set("One", "empty", NULL);
    set("One", "nothing", NULL);
    set("Two", NULL, NULL);
    set("Three", "a", "\"quoted\"");
    set("NoSuch", NULL, NULL);
    set(NULL, NULL, NULL);
    DeleteFileA(FILE_NAME);
    set("First", "a", "b");
    set("First", "c", "");
    printf("%d\n", WritePrivateProfileStringW(L"First", L"wide", L"w", L".\\own.ini"));
    content();
    return 0;
}
