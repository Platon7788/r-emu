/* A program that asks web servers. The file "port" says where they are. */
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
#include <string.h>
#pragma comment(lib, "winhttp")
#pragma comment(lib, "wininet")
#pragma comment(lib, "urlmon")

/* winhttp.h and wininet.h do not go together. */
#define WINHTTP(type) __declspec(dllimport) type WINAPI
WINHTTP(HINTERNET) WinHttpOpen(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
WINHTTP(HINTERNET) WinHttpConnect(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
WINHTTP(HINTERNET) WinHttpOpenRequest(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
WINHTTP(BOOL) WinHttpAddRequestHeaders(HINTERNET, LPCWSTR, DWORD, DWORD);
WINHTTP(BOOL) WinHttpSendRequest(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
WINHTTP(BOOL) WinHttpWriteData(HINTERNET, LPCVOID, DWORD, LPDWORD);
WINHTTP(BOOL) WinHttpReceiveResponse(HINTERNET, LPVOID);
WINHTTP(BOOL) WinHttpQueryHeaders(HINTERNET, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
WINHTTP(BOOL) WinHttpQueryDataAvailable(HINTERNET, LPDWORD);
WINHTTP(BOOL) WinHttpReadData(HINTERNET, LPVOID, DWORD, LPDWORD);
WINHTTP(BOOL) WinHttpCloseHandle(HINTERNET);
WINHTTP(BOOL) WinHttpSetTimeouts(HINTERNET, int, int, int, int);
HRESULT WINAPI URLDownloadToFileA(void *, LPCSTR, LPCSTR, DWORD, void *);

static INTERNET_PORT port;

static void say(const char *what, int result) {
    printf("%s: %d", what, result);
    if (!result) printf(", error %lu", GetLastError());
    printf("\n");
    SetLastError(0);
}

static void query(HINTERNET request, DWORD what, const WCHAR *name) {
    WCHAR text[300] = {0};
    DWORD size = sizeof text, index = 0;
    BOOL result = WinHttpQueryHeaders(request, what, name, text, &size, &index);
    printf("%lx: %d %lu %lu ", what, result, size, index);
    if (result && what & 0x20000000) printf("%lu\n", *(DWORD *)text);
    else printf("[%ls]\n", result ? text : L"");
    if (!result) printf("  error %lu\n", GetLastError());
}

static void modern(const WCHAR *verb, const WCHAR *path, const WCHAR *headers, char *body, DWORD flags) {
    HINTERNET session = WinHttpOpen(L"Agent/1.0", 1, NULL, NULL, 0);
    HINTERNET connection = WinHttpConnect(session, L"127.0.0.1", port, 0);
    HINTERNET request = WinHttpOpenRequest(connection, verb, path, NULL, NULL, NULL, flags);
    DWORD size = body ? (DWORD)strlen(body) : 0, left, count;
    char data[8];
    printf("\n%d%d%d\n", session != NULL, connection != NULL, request != NULL);
    say("timeouts", WinHttpSetTimeouts(session, 5000, 5000, 5000, 5000));
    say("early", WinHttpReceiveResponse(request, NULL));
    if (headers) say("headers", WinHttpAddRequestHeaders(request, headers, (DWORD)-1, 0x20000000));
    say("send", WinHttpSendRequest(request, headers ? L"X-More: 2\r\n" : NULL, headers ? (DWORD)-1 : 0, body, size, size ? size + 2 : 0, 0));
    if (size) {
        say("write", WinHttpWriteData(request, "!!", 2, &count));
        printf("%lu\n", count);
    }
    say("receive", WinHttpReceiveResponse(request, NULL));
    query(request, 19, NULL);
    query(request, 19 | 0x20000000, NULL);
    query(request, 20, NULL);
    query(request, 22, NULL);
    query(request, 5 | 0x20000000, NULL);
    query(request, 65535, L"X-Own");
    query(request, 65535, L"X-None");
    while (WinHttpQueryDataAvailable(request, &left)) {
        printf("left %lu", left);
        if (!WinHttpReadData(request, data, sizeof data, &count)) break;
        printf(" %lu [%.*s]\n", count, (int)count, data);
        if (!count) break;
    }
    say("close", WinHttpCloseHandle(request));
    say("close", WinHttpCloseHandle(connection));
    say("close", WinHttpCloseHandle(session));
}

static void show(HINTERNET request) {
    char data[300];
    DWORD size = sizeof data, count, number = 0;
    SetLastError(0);
    printf("status %d", HttpQueryInfoA(request, HTTP_QUERY_STATUS_CODE, data, &size, NULL));
    printf(" %lu [%s]\n", size, data);
    size = 4;
    printf("number %d", HttpQueryInfoA(request, HTTP_QUERY_CONTENT_LENGTH | HTTP_QUERY_FLAG_NUMBER, &number, &size, NULL));
    printf(" %lu %lu\n", size, number);
    size = 3;
    printf("small %d", HttpQueryInfoA(request, HTTP_QUERY_STATUS_TEXT, data, &size, NULL));
    printf(" %lu %lu\n", size, GetLastError());
    while (InternetReadFile(request, data, 9, &count) && count) printf("%lu [%.*s]\n", count, (int)count, data);
    printf("end %lu\n", count);
}

static void older(void) {
    HINTERNET session = InternetOpenA("Old", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET connection = InternetConnectA(session, "127.0.0.1", port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    DWORD flags = INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_NO_COOKIES;
    HINTERNET request = HttpOpenRequestA(connection, "POST", "/plain", NULL, NULL, NULL, flags, 0);
    LPCSTR accepts[] = {"text/html", "*/*", NULL};
    char url[99], text[1000];
    DWORD size = sizeof text;
    printf("\n%d%d%d\n", session != NULL, connection != NULL, request != NULL);
    say("send", HttpSendRequestA(request, "X-Own: 1\r\n", (DWORD)-1, "data", 4));
    show(request);
    say("close", InternetCloseHandle(request));
    sprintf(url, "http://127.0.0.1:%d/chunks?a=b", port);
    request = InternetOpenUrlA(session, url, NULL, 0, flags, 0);
    say("open", request != NULL);
    show(request);
    say("close", InternetCloseHandle(request));
    request = HttpOpenRequestA(connection, NULL, "many", NULL, "http://from/", accepts, INTERNET_FLAG_KEEP_CONNECTION, 0);
    say("agent", HttpAddRequestHeadersA(request, "User-Agent: own", (DWORD)-1, HTTP_ADDREQ_FLAG_ADD));
    say("send", HttpSendRequestA(request, NULL, 0, NULL, 0));
    if (HttpQueryInfoA(request, HTTP_QUERY_RAW_HEADERS_CRLF, text, &size, NULL)) printf("%lu %s", size, text);
    say("close", InternetCloseHandle(request));
    say("url", InternetOpenUrlA(session, "nothing", NULL, 0, flags, 0) != NULL);
    say("kind", InternetReadFile(session, text, 1, &size));
    say("host", InternetConnectA(session, "", 0, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) != NULL);
    say("close", InternetCloseHandle(connection));
    say("close", InternetCloseHandle(session));
    say("close", InternetCloseHandle(session));
}

static void download(void) {
    char url[99], data[99] = {0};
    FILE *file;
    sprintf(url, "http://127.0.0.1:%d/plain", port);
    printf("\ndownload %lx\n", URLDownloadToFileA(NULL, url, "down.txt", 0, NULL));
    file = fopen("down.txt", "rb");
    if (file) {
        fread(data, 1, 98, file);
        fclose(file);
        remove("down.txt");
    }
    printf("[%s]\n", data);
    sprintf(url, "http://127.0.0.1:%d/missing", port);
    printf("download %lx %d\n", URLDownloadToFileA(NULL, url, "down.txt", 0, NULL), fopen("down.txt", "rb") != NULL);
}

int main(void) {
    char text[9] = {0};
    FILE *file = fopen("port", "rb");
    fread(text, 1, 8, file);
    fclose(file);
    port = (INTERNET_PORT)atoi(text);
    modern(NULL, L"/plain", NULL, NULL, 0);
    modern(L"POST", L"chunks", L"X-Own: 1", "a=1&b=2", 0);
    modern(L"GET", L"/moved", NULL, NULL, 0x100);
    modern(L"GET", L"/missing", NULL, NULL, 0);
    modern(L"HEAD", L"/plain", NULL, NULL, 0);
    modern(L"GET", L"/wrong", NULL, NULL, 0);
    modern(L"put", L"/many", L"Content-Type: text/x\r\nAccept: a/b\r\nCookie: c=d\r\nAccept-Language: en", "abc", 0);
    older();
    download();
    return 0;
}
