#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#ifndef _M_IX86
#error x86 only
#endif
extern const unsigned char jno_site[],jae_site[];
int branch_jno(int); int branch_jae(int);
static DWORD ip,kind,addr,exception_ip,ef;
static LONG observe(EXCEPTION_POINTERS *p) {
 const EXCEPTION_RECORD *r=p->ExceptionRecord;
 if(r->ExceptionCode!=EXCEPTION_ACCESS_VIOLATION||r->NumberParameters!=2)return EXCEPTION_CONTINUE_SEARCH;
 ip=p->ContextRecord->Eip;ef=p->ContextRecord->EFlags;exception_ip=(DWORD)(uintptr_t)r->ExceptionAddress;
 kind=r->ExceptionInformation[0];addr=r->ExceptionInformation[1];return EXCEPTION_EXECUTE_HANDLER;
}
static __declspec(noinline) int measure(unsigned op,int flag) {
 __try {return op?branch_jae(flag):branch_jno(flag);}
 __except(observe(GetExceptionInformation())) {return 1;}
}
int main(void) {
 MEMORY_BASIC_INFORMATION q;
 if(!VirtualQuery(NULL,&q,sizeof q)||q.State!=MEM_FREE||q.BaseAddress!=NULL||q.RegionSize<65536)return 3;
 for(unsigned op=0;op<2;op++)for(int flag=0;flag<=1;flag++){
  const unsigned char *p=op?jae_site:jno_site;
  DWORD origin=(DWORD)(uintptr_t)p,target=(origin+9u)&65535u;
  if(origin<65536||p[0]!=0x66||p[1]!=0x0f||p[2]!=(op?0x83:0x81)||p[3]!=4||p[4]!=0)return 4;
  ip=kind=addr=exception_ip=ef=0;int mode=measure(op,flag);
  printf("%u %d %u %u %d %u %u %u %u %u\n",op,flag,origin,target,mode,kind,ip,exception_ip,addr,ef);
  if(flag ? (mode!=0) : (mode!=1||kind!=8||ip!=target||exception_ip!=target||addr!=target||(ef&(op?1u:0x800u))))return 5;
 }
 return 0;
}