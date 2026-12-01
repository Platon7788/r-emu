/* Two fixed INTO subjects in normal, separate, Win32 control flow. */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#ifndef _M_IX86
#error x86 required
#endif
uint32_t site,code,at,ip,fl,entry_sp,delta,entry_ax,after_ax;
extern const unsigned char subject[];
void overflow_fixed(int of);
static LONG observe(EXCEPTION_POINTERS *ep) {
 const EXCEPTION_RECORD *r=ep->ExceptionRecord;
 const CONTEXT *x=ep->ContextRecord;
 if(r->ExceptionCode!=EXCEPTION_INT_OVERFLOW)return EXCEPTION_CONTINUE_SEARCH;
 code=r->ExceptionCode;at=(uintptr_t)r->ExceptionAddress;ip=x->Eip;fl=x->EFlags;delta=x->Esp-entry_sp;after_ax=x->Eax;
 return EXCEPTION_EXECUTE_HANDLER;
}
static __declspec(noinline) int measure(int overflow) {
 __try {
   site=(uintptr_t)subject;overflow_fixed(overflow);
   return 0;
 } __except(observe(GetExceptionInformation())) {return 1;}
}
int main(void) {
 for(int of=0;of<=1;of++){
   int trapped=measure(of);
   printf("OF=%d trapped=%d code=%08x site=%08x record=%08x eip=%08x flags=%08x sp_delta=%u eax=%08x\n",of,trapped,code,site,at,ip,fl,delta,after_ax);
   if((of && (at!=site||ip!=site+1||code!=0xc0000095u))||of!=trapped||((fl>>11)&1)!=(uint32_t)of||entry_ax!=after_ax||delta!=0)return 5;
 }
 return 0;
}