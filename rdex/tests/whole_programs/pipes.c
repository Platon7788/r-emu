/* Pipes: with and without a name. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define NAME "\\\\.\\pipe\\rdex own pipe"

static void say(const char *what, DWORD value) {
    printf("%s %lu %lu\n", what, value, GetLastError());
    SetLastError(0);
}

static void take(HANDLE pipe, DWORD size) {
    char text[100];
    DWORD count = 99;
    BOOL result = ReadFile(pipe, text, size, &count, NULL);
    printf("read %d %lu %lu %.*s\n", result, GetLastError(), count, (int)count, text);
    SetLastError(0);
}

static void put(HANDLE pipe, const char *text) {
    DWORD count = 99;
    BOOL result = WriteFile(pipe, text, (DWORD)strlen(text), &count, NULL);
    printf("write %d %lu %lu\n", result, GetLastError(), count);
    SetLastError(0);
}

static void peek(HANDLE pipe, DWORD size) {
    char text[100] = "";
    DWORD count = 99, all = 99, left = 99;
    BOOL result = PeekNamedPipe(pipe, text, size, &count, &all, &left);
    printf("peek %d %lu %lu %lu %lu %s\n", result, GetLastError(), count, all, left < 100 ? left : 0, text);
    SetLastError(0);
}

static DWORD WINAPI writer(LPVOID pipe) {
    DWORD count;
    WriteFile(pipe, "from a thread", 13, &count, NULL);
    CloseHandle(pipe);
    return 0;
}

static void anonymous(void) {
    HANDLE in, out, thread;
    say("pipe", CreatePipe(&in, &out, NULL, 0));
    say("type", GetFileType(in));
    peek(in, 10);
    put(out, "some ");
    put(out, "text");
    peek(in, 3);
    take(in, 4);
    take(in, 50);
    put(in, "wrong");
    take(out, 5);
    put(out, "last");
    say("close", CloseHandle(out));
    peek(in, 10);
    take(in, 50);
    take(in, 50);
    peek(in, 10);
    say("close", CloseHandle(in));
    CreatePipe(&in, &out, NULL, 0);
    CloseHandle(in);
    put(out, "nobody");
    CloseHandle(out);
    CreatePipe(&in, &out, NULL, 100);
    thread = CreateThread(NULL, 0, writer, out, 0, NULL);
    take(in, 50);
    WaitForSingleObject(thread, INFINITE);
    take(in, 50);
    CloseHandle(in);
    CloseHandle(thread);
}

static DWORD WINAPI client(LPVOID answered) {
    HANDLE pipe;
    DWORD count, mode = PIPE_READMODE_MESSAGE;
    SetLastError(0);
    say("wait", WaitNamedPipeA(NAME, 1000));
    pipe = CreateFileA(NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    say("client", pipe != INVALID_HANDLE_VALUE);
    say("mode", SetNamedPipeHandleState(pipe, &mode, NULL, NULL));
    WriteFile(pipe, "question", 8, &count, NULL);
    WaitForSingleObject(answered, INFINITE);
    take(pipe, 3);
    take(pipe, 50);
    take(pipe, 50);
    CloseHandle(pipe);
    return 0;
}

static void named(void) {
    HANDLE pipe, other, thread, answered = CreateEventA(NULL, FALSE, FALSE, NULL);
    DWORD mode = PIPE_READMODE_MESSAGE;
    say("none", CreateFileA(NAME, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE);
    say("wait", WaitNamedPipeA(NAME, 10));
    pipe = CreateNamedPipeA(NAME, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 100, 100, 0, NULL);
    say("made", pipe != INVALID_HANDLE_VALUE);
    say("type", GetFileType(pipe));
    say("second", CreateNamedPipeA(NAME, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE, 1, 0, 0, 0, NULL) != INVALID_HANDLE_VALUE);
    take(pipe, 10);
    put(pipe, "early");
    peek(pipe, 5);
    thread = CreateThread(NULL, 0, client, answered, 0, NULL);
    ConnectNamedPipe(pipe, NULL);
    SetLastError(0);
    take(pipe, 50);
    put(pipe, "answer");
    put(pipe, "more");
    SetEvent(answered);
    WaitForSingleObject(thread, INFINITE);
    take(pipe, 50);
    put(pipe, "late");
    say("again", ConnectNamedPipe(pipe, NULL));
    say("disconnect", DisconnectNamedPipe(pipe));
    say("disconnect", DisconnectNamedPipe(pipe));
    take(pipe, 50);
    other = CreateFileA(NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    say("client", other != INVALID_HANDLE_VALUE);
    CloseHandle(pipe);
    pipe = CreateNamedPipeW(L"\\\\.\\pipe\\rdex own pipe", PIPE_ACCESS_DUPLEX, 0, PIPE_UNLIMITED_INSTANCES, 100, 100, 0, NULL);
    other = CreateFileA(NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    say("client", other != INVALID_HANDLE_VALUE);
    say("connected", ConnectNamedPipe(pipe, NULL));
    say("busy", CreateFileA(NAME, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE);
    say("mode", SetNamedPipeHandleState(other, &mode, NULL, NULL));
    put(other, "one ");
    put(other, "two");
    peek(pipe, 50);
    take(pipe, 50);
    put(pipe, "lost");
    say("disconnect", DisconnectNamedPipe(pipe));
    take(other, 50);
    put(other, "x");
    CloseHandle(other);
    CloseHandle(pipe);
    say("gone", WaitNamedPipeA(NAME, 10));
}

int main(void) {
    SetLastError(0);
    anonymous();
    named();
    return 0;
}
