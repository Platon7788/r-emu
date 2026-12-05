/* Services of Windows, as a program without rights sees them: nothing is made or changed. */
#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "advapi32")

static void WINAPI body(DWORD count, char **arguments) {
}

static void WINAPI handler(DWORD control) {
}

static void config(SC_HANDLE service) {
    static BYTE room[4000];
    QUERY_SERVICE_CONFIGA *own = (QUERY_SERVICE_CONFIGA *)room;
    QUERY_SERVICE_CONFIGW *wide = (QUERY_SERVICE_CONFIGW *)room;
    DWORD needed = 77;
    SetLastError(77);
    printf("config %d", QueryServiceConfigA(service, NULL, 0, &needed));
    printf(" %lu %d\n", GetLastError(), needed > 100);
    printf("config %d", QueryServiceConfigA(service, own, sizeof room, &needed));
    printf(" %lx %lu %lu", own->dwServiceType & 0x20, own->dwStartType, own->dwErrorControl);
    printf(" %.31s %d %d", own->lpBinaryPathName, *own->lpServiceStartName != 0, *own->lpDisplayName != 0);
    printf(" %d\n", own->dwTagId != 0);
    printf("config %d", QueryServiceConfigW(service, wide, sizeof room, &needed));
    printf(" %.31ls\n", wide->lpBinaryPathName);
}

static void status(SC_HANDLE service) {
    SERVICE_STATUS own;
    SERVICE_STATUS_PROCESS more;
    DWORD needed = 77;
    printf("status %d", QueryServiceStatus(service, &own));
    printf(" %lu", own.dwCurrentState);
    printf(" %lu %lu %lu\n", own.dwWin32ExitCode, own.dwCheckPoint, own.dwWaitHint);
    SetLastError(77);
    printf("more %d", QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (BYTE *)&more, 5, &needed));
    printf(" %lu %lu", GetLastError(), needed);
    printf(" %d", QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (BYTE *)&more, sizeof more, &needed));
    printf(" %lu %d\n", more.dwCurrentState, more.dwProcessId != 0);
}

static void each(SC_HANDLE manager) {
    static BYTE room[200000];
    ENUM_SERVICE_STATUS_PROCESSA *own = (ENUM_SERVICE_STATUS_PROCESSA *)room;
    DWORD needed = 77, count = 77, next = 0, i, found = 0;
    SetLastError(77);
    printf("each %d", EnumServicesStatusExA(manager, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &needed, &count, &next, NULL));
    printf(" %lu %d %lu %lu\n", GetLastError(), needed > 100, count, next);
    next = 0;
    printf("each %d", EnumServicesStatusExA(manager, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, room, sizeof room, &needed, &count, &next, NULL));
    for (i = 0; i < count; i++) {
        if (!lstrcmpiA(own[i].lpServiceName, "EventLog")) found |= own[i].ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING;
        if (!lstrcmpiA(own[i].lpServiceName, "RpcSs")) found |= 2;
    }
    printf(" %lu %lu %lu\n", needed, next, found);
}

int main(void) {
    SERVICE_TABLE_ENTRYA table[] = {{"own", body}, {NULL, NULL}};
    SERVICE_STATUS own = {SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING};
    SC_HANDLE manager = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE), service;
    char text[100];
    DWORD size = 100;
    printf("manager %d", manager != NULL);
    SetLastError(77);
    printf(" %d", OpenSCManagerA(NULL, "Other", SC_MANAGER_CONNECT) != NULL);
    printf(" %lu\n", GetLastError());
    service = OpenServiceA(manager, "eventlog", SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    printf("open %d\n", service != NULL);
    status(service);
    config(service);
    SetLastError(77);
    printf("refused %d", ControlService(service, SERVICE_CONTROL_STOP, &own));
    printf(" %lu", GetLastError());
    printf(" %d", StartServiceA(service, 0, NULL));
    printf(" %lu", GetLastError());
    printf(" %d", DeleteService(service));
    printf(" %lu\n", GetLastError());
    printf("name %d", GetServiceKeyNameA(manager, "missing", text, &size));
    printf(" %lu\n", GetLastError());
    CloseServiceHandle(service);
    SetLastError(77);
    printf("closed %d", QueryServiceStatus(service, &own));
    printf(" %lu", GetLastError());
    printf(" %d", QueryServiceStatus(manager, &own));
    printf(" %lu", GetLastError());
    printf(" %d", OpenServiceA(manager, "no such", SERVICE_QUERY_STATUS) != NULL);
    printf(" %lu\n", GetLastError());
    each(manager);
    SetLastError(77);
    printf("dispatcher %d", StartServiceCtrlDispatcherA(table));
    printf(" %lu", GetLastError());
    SetLastError(77);
    printf(" %d", RegisterServiceCtrlHandlerA("own", handler) != NULL);
    SetLastError(77);
    printf(" %d", SetServiceStatus(NULL, &own));
    printf(" %lu\n", GetLastError());
    CloseServiceHandle(manager);
    return 0;
}
