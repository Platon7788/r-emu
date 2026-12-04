/* Looking files up, long names, volumes; jobs; the console. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static char here[MAX_PATH];

/* The text without the folder of the test. */
static const char *own(char *text) {
    size_t size = strlen(here);
    if (_strnicmp(text, here, size) == 0) {
        memmove(text + 1, text + size, strlen(text + size) + 1);
        text[0] = '@';
    }
    return text;
}

static void look(const char *folder, const char *name, const char *ending, DWORD size) {
    char text[MAX_PATH] = "before";
    char *last = (char *)1;
    DWORD result;
    SetLastError(0);
    result = SearchPathA(folder, name, ending, size, text, &last);
    if (result > strlen(here)) result -= (DWORD)strlen(here);
    printf("look %s %s: %lu %lu", name, ending ? ending : "-", result, GetLastError());
    printf(" %s", result && size > 100 ? last : last == (char *)1 ? "unset" : last ? "set" : "null");
    printf(" %s\n", own(text));
}

static void lengthen(const char *name, DWORD size) {
    char text[MAX_PATH] = "before";
    DWORD result;
    SetLastError(0);
    result = GetLongPathNameA(name, text, size);
    printf("long %s: %lu %lu %s", name, result, GetLastError(), text);
    strcpy(text, "before");
    SetLastError(0);
    result = GetShortPathNameA(name, text, size);
    printf(" short: %lu %lu %s\n", result, GetLastError(), text);
}

static void volume(const char *name, DWORD size) {
    char text[MAX_PATH] = "before", drive = here[0];
    BOOL result;
    SetLastError(0);
    result = GetVolumePathNameA(name, text, size);
    if (text[0] == drive) text[0] = '@';
    printf("volume %s: %d %lu %s\n", name, result, result ? 0 : GetLastError(), text);
}

static void jobs(void) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION facts;
    JOBOBJECT_BASIC_UI_RESTRICTIONS screen = {JOB_OBJECT_UILIMIT_EXITWINDOWS};
    HANDLE job, again;
    DWORD size = 0;
    BOOL in = 9;
    SetLastError(5);
    job = CreateJobObjectA(NULL, "own job");
    printf("job %d %lu\n", job != NULL, GetLastError());
    again = CreateJobObjectW(NULL, L"own job");
    printf("again %d %lu\n", again != NULL, GetLastError());
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    printf("set %d\n", SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof limits));
    SetLastError(0);
    printf("short %d ", SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, 20));
    printf("%lu\n", GetLastError());
    memset(&limits, 1, sizeof limits);
    printf("get %d", QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof limits, &size));
    printf(" %d %lx\n", size == sizeof limits, limits.BasicLimitInformation.LimitFlags);
    printf("screen %d\n", SetInformationJobObject(job, JobObjectBasicUIRestrictions, &screen, sizeof screen));
    printf("in %d %d\n", IsProcessInJob(GetCurrentProcess(), job, &in), in);
    printf("facts %d", QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &facts, sizeof facts, &size));
    printf(" %lu %lu %lu\n", facts.TotalProcesses, facts.ActiveProcesses, facts.TotalTerminatedProcesses);
    limits.BasicLimitInformation.LimitFlags = 0;
    printf("set %d\n", SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof limits));
    printf("assign %d\n", AssignProcessToJobObject(job, GetCurrentProcess()));
    printf("in %d %d\n", IsProcessInJob(GetCurrentProcess(), job, &in), in);
    printf("facts %d", QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &facts, sizeof facts, &size));
    printf(" %lu %lu %lu\n", facts.TotalProcesses, facts.ActiveProcesses, facts.TotalTerminatedProcesses);
    SetLastError(0);
    printf("wrong %d ", AssignProcessToJobObject((HANDLE)0x1234, GetCurrentProcess()));
    printf("%lu\n", GetLastError());
    printf("close %d %d\n", CloseHandle(again), CloseHandle(job));
}

static void console(void) {
    CONSOLE_SCREEN_BUFFER_INFO info;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    SetLastError(0);
    printf("screen %d ", GetConsoleScreenBufferInfo(out, &info));
    printf("%lu\n", GetLastError());
    SetLastError(0);
    printf("color %d ", SetConsoleTextAttribute(out, 7));
    printf("%lu\n", GetLastError());
}

int main(void) {
    HANDLE file;
    GetCurrentDirectoryA(sizeof here, here);
    if (here[strlen(here) - 1] == '\\') here[strlen(here) - 1] = 0;
    CreateDirectoryA("folder", NULL);
    file = CreateFileA("folder\\Some longer name.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CloseHandle(file);
    file = CreateFileA("plain", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CloseHandle(file);
    look(NULL, "plain", NULL, 260);
    look(NULL, "plain", ".txt", 260);
    look(NULL, "missing", ".txt", 260);
    look("folder", "some longer name", ".txt", 260);
    look("folder", "some longer name.txt", ".exe", 260);
    look("nowhere;folder", "some longer name.txt", NULL, 260);
    look("folder", "plain", NULL, 260);
    look(NULL, "folder", NULL, 260);
    look(NULL, "plain", NULL, 3);
    look(NULL, "folder\\some longer name.txt", NULL, 260);
    look("folder", ".\\plain", NULL, 260);
    look("folder", ".\\some longer name.txt", NULL, 260);
    look(NULL, "", NULL, 260);
    lengthen("folder\\SOME LONGER name.txt", 260);
    lengthen("FOLDER", 260);
    lengthen("missing", 260);
    lengthen("FOLDER", 3);
    lengthen(".", 260);
    lengthen("folder\\..\\PLAIN", 260);
    lengthen("", 260);
    volume("folder", 260);
    volume("missing\\other", 260);
    volume("folder", 2);
    volume("", 260);
    jobs();
    console();
    return 0;
}
