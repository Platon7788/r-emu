/* Independent Win32 witness: only the twelve literal PUSH encodings below
   run, on the process's normal stack. No input, code generation or WHP. */
#include <stdint.h>
#include <stdio.h>
#ifndef _M_IX86
#error Build an ordinary x86 executable.
#endif
typedef struct { uint32_t delta, word, before, after; } Observation;
#define B(x) __asm _emit x
#define FORM(name, op) static __declspec(naked) void __cdecl name(Observation *out_) { \
    __asm mov eax, [esp+4] __asm pushfd __asm pop ecx __asm mov [eax+8], ecx \
    __asm mov edx, esp op \
    __asm pushfd __asm pop ecx __asm mov [eax+12], ecx \
    __asm movzx ecx, word ptr [esp] __asm mov [eax+4], ecx \
    __asm mov ecx, esp __asm mov esp, edx __asm sub edx, ecx __asm mov [eax], edx __asm ret }
#pragma warning(push)
#pragma warning(disable:4100) /* the naked procedures read their argument from ESP+4 */
FORM(dcs,B(0x0e)) FORM(dss,B(0x16)) FORM(dds,B(0x1e)) FORM(des,B(0x06))
FORM(dfs,B(0x0f) B(0xa0)) FORM(dgs,B(0x0f) B(0xa8))
FORM(wcs,B(0x66) B(0x0e)) FORM(wss,B(0x66) B(0x16)) FORM(wds,B(0x66) B(0x1e))
FORM(wes,B(0x66) B(0x06)) FORM(wfs,B(0x66) B(0x0f) B(0xa0)) FORM(wgs,B(0x66) B(0x0f) B(0xa8))
#pragma warning(pop)
typedef void (__cdecl *Subject)(Observation *);
int main(void) {
    static const Subject forms[]={dcs,dss,dds,des,dfs,dgs,wcs,wss,wds,wes,wfs,wgs};
    static const char *const names[]={"CS","SS","DS","ES","FS","GS"};
    uint16_t selectors[6]; Observation o; unsigned failures=0;
    __asm mov ax,cs __asm mov selectors[0],ax
    __asm mov ax,ss __asm mov selectors[2],ax
    __asm mov ax,ds __asm mov selectors[4],ax
    __asm mov ax,es __asm mov selectors[6],ax
    __asm mov ax,fs __asm mov selectors[8],ax
    __asm mov ax,gs __asm mov selectors[10],ax
    for(unsigned i=0;i<12;i++){
        unsigned reg=i%6, width=i<6?4:2;
        forms[i](&o);
        printf("%s %u %04x %04x %u %08x\n",names[reg],width,(unsigned)selectors[reg],
               (unsigned)o.word,(unsigned)o.delta,(unsigned)(o.before^o.after));
        failures+=(selectors[reg]!=o.word || o.delta!=width || o.before!=o.after);
    }
    return failures!=0;
}
