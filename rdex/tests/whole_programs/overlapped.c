/* Transfers at a place of a file, and their results. */
#include <windows.h>
#include <stdio.h>

static HANDLE event;

static void show(const char *what, HANDLE file, BOOL ok, OVERLAPPED *at) {
    DWORD error = ok ? 0 : GetLastError(), count = 99;
    /* Windows may take its time, or not. */
    if (ok || error == ERROR_IO_PENDING) {
        ok = GetOverlappedResult(file, at, &count, TRUE);
        error = ok ? 0 : GetLastError();
    }
    printf("%s %d %lu", what, ok, error);
    if (ok) printf(": %lu, status %Ix, count %Iu, done %d", count, at->Internal, at->InternalHigh, HasOverlappedIoCompleted(at));
    if (at->hEvent) printf(", event %lu", WaitForSingleObject(at->hEvent, 0));
    printf("\n");
}

static OVERLAPPED at(DWORD place, HANDLE told) {
    OVERLAPPED result = {0};
    result.Offset = place;
    result.hEvent = told;
    if (told) ResetEvent(told);
    return result;
}

static void file(const char *what, DWORD flags) {
    char text[32] = {0};
    OVERLAPPED o;
    HANDLE f = CreateFileA("transfer.txt", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, flags, NULL);
    printf("%s\n", what);
    o = at(0, event);
    show("write", f, WriteFile(f, "0123456789", 10, NULL, &o), &o);
    o = at(5, NULL);
    show("write", f, WriteFile(f, "abcdefghij", 10, NULL, &o), &o);
    o = at(3, event);
    show("read", f, ReadFile(f, text, 6, NULL, &o), &o);
    printf("%s\n", text);
    o = at(12, NULL);
    show("read", f, ReadFile(f, text, 20, NULL, &o), &o);
    printf("%s\n", text);
    o = at(15, event);
    show("end", f, ReadFile(f, text, 20, NULL, &o), &o);
    o = at(40, event);
    show("past", f, ReadFile(f, text, 20, NULL, &o), &o);
    o = at(0xffffffff, NULL);
    o.OffsetHigh = 0xffffffff;
    show("append", f, WriteFile(f, "!", 1, NULL, &o), &o);
    printf("size %lu\n", GetFileSize(f, NULL));
    if (!(flags & FILE_FLAG_OVERLAPPED)) {
        DWORD count = 77;
        printf("place %lu\n", SetFilePointer(f, 0, NULL, FILE_CURRENT));
        o = at(2, NULL);
        printf("%d", ReadFile(f, text, 4, &count, &o));
        printf(" %lu, place %lu\n", count, SetFilePointer(f, 0, NULL, FILE_CURRENT));
    }
    printf("cancel %d", CancelIoEx(f, NULL));
    printf(" %lu\n", GetLastError());
    printf("cancel %d\n", CancelIo(f));
    CloseHandle(f);
}

int main(void) {
    event = CreateEventA(NULL, TRUE, FALSE, NULL);
    file("plain", 0);
    file("overlapped", FILE_FLAG_OVERLAPPED);
    DeleteFileA("transfer.txt");
    return 0;
}
