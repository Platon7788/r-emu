#include <windows.h>
#include <stdio.h>
static __declspec(thread) struct {
    ULONG code, count;
    ULONG_PTR address, a0, a1;
} first;
void sdk_observe(const EXCEPTION_POINTERS *p) {
    const EXCEPTION_RECORD *e=p->ExceptionRecord;
    if(first.code || e->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return;
    first.code=e->ExceptionCode;
    first.count=e->NumberParameters;
    first.address=(ULONG_PTR)e->ExceptionAddress;
    if(first.count>=1) first.a0=e->ExceptionInformation[0];
    if(first.count>=2) first.a1=e->ExceptionInformation[1];
}
void sdk_report(void) {
    fprintf(stderr,"SDK code=%08lx count=%lu pc=%llx arg0=%llx arg1=%llx\n",
      first.code,first.count,(unsigned long long)first.address,
      (unsigned long long)first.a0,(unsigned long long)first.a1);
}
