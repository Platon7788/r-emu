/* Fixed Mode32 branch reference. Never consumes instruction bytes, a host
   stack pointer, or an external destination. All indirect targets are zero. */
#include <fcntl.h>
#include <io.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#ifndef _M_IX86
#error Win32 x86 required
#endif
void br00(void);
void br01(void);
void br02(void);
void br03(void);
void br04(void);
void br05(void);
void br06(void);
void br07(void);
void br08(void);
void br09(void);
void br10(void);
void br11(void);
void br12(void);
void br13(void);
void br14(void);
void br15(void);
void br16(void);
void br17(void);
void br18(void);
void br19(void);
void br20(void);
void br21(void);
void br22(void);
void br23(void);
void br24(void);
void br25(void);
void br26(void);
void br27(void);
void br28(void);
void br29(void);
void br30(void);
void br31(void);
void br32(void);
void br33(void);
void br34(void);
void br35(void);
void br36(void);
void br37(void);
void br38(void);
void br39(void);
void br40(void);
void br41(void);
void br42(void);
void br43(void);
void br44(void);
void br45(void);
void br46(void);
static void (*const rows[])(void) = {
    br00, br01, br02, br03, br04, br05, br06, br07, br08, br09, br10, br11,
    br12, br13, br14, br15, br16, br17, br18, br19, br20, br21, br22, br23,
    br24, br25, br26, br27, br28, br29, br30, br31, br32, br33, br34, br35,
    br36, br37, br38, br39, br40, br41, br42, br43, br44, br45, br46};
static const unsigned char lengths[] = {
    3, 5, 3, 5, 3, 5, 3, 5, 3, 5, 3, 5, 3, 5, 3, 5, 3, 5, 3, 5, 3, 5, 3, 5,
    3, 5, 3, 5, 3, 5, 3, 5, 4, 3, 4, 3, 3, 2, 4, 3, 4, 3, 4, 3, 4, 3, 4};
enum { MAGIC = 0x32504552, PAGE = 4096, SP_OFF = 0xc00, COUNT = 47 };
C_ASSERT(ARRAYSIZE(rows) == COUNT && ARRAYSIZE(lengths) == COUNT);
uint32_t before_sp, entry_sp, flag_in, cx_in, ax_in, si_in, di_in, stack_top;
const unsigned char *site;
static uint32_t reply[16], trailer[5], op;
static unsigned char page[PAGE];

static LONG observe(EXCEPTION_POINTERS *ep) {
  const EXCEPTION_RECORD *r = ep->ExceptionRecord;
  const CONTEXT *x = ep->ContextRecord;
  __asm { cld }
  if (!site || r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
      r->NumberParameters != 2 || r->ExceptionInformation[0] != 8 ||
      x->Eip >= 65536 || (uintptr_t)r->ExceptionAddress != x->Eip ||
      r->ExceptionInformation[1] != x->Eip || ((x->SegCs & 3) != 3) ||
      ((x->SegSs & 3) != 3)) return EXCEPTION_CONTINUE_SEARCH;
  const int call = op == 34 || op == 36, ret = op == 37 || op == 38;
  const uint32_t target =
      op >= 35 && op <= 38
          ? 0u
          : (((uint32_t)(uintptr_t)site + lengths[op] + 4u) & 65535u);
  if (x->Eip != target ||
      x->Esp != before_sp + (call  ? -2
                             : ret ? 2
                                   : 0) ||
      (x->EFlags & 0x3ed7u) != (flag_in & 0x3ed7u))
    return EXCEPTION_CONTINUE_SEARCH;
  /* Only observe bytes at or above the live ESP (the dispatcher can use
     space below it). The return slot for CALL is read from the real frame. */
  if (call)
    memcpy(page + SP_OFF - 2, (void *)(uintptr_t)x->Esp, 2);
  const unsigned skip = ret ? 2u : 0u;
  if (memcmp(page + SP_OFF + skip, (void *)(uintptr_t)(before_sp + skip),
             4u - skip))
    return EXCEPTION_CONTINUE_SEARCH;
  reply[3] = x->Eip;
  reply[4] = (uintptr_t)r->ExceptionAddress;
  reply[5] = r->ExceptionCode;
  reply[6] = r->ExceptionInformation[0];
  reply[7] = r->ExceptionInformation[1];
  reply[10] = x->Esi;
  reply[11] = x->Edi;
  reply[8] = x->Eax;
  reply[9] = x->Ecx;
  reply[12] = x->EFlags;
  reply[13] = x->SegCs;
  reply[14] = x->SegSs;
  trailer[0] = (uintptr_t)site;
  trailer[1] = lengths[op];
  trailer[2] = x->Esp - before_sp;
  memcpy(trailer + 3, site, lengths[op]);
  return EXCEPTION_EXECUTE_HANDLER;
}
static __declspec(noinline) int measure(void) {
  __try {
    rows[op]();
    return 0;
  } __except (observe(GetExceptionInformation())) {
    return 1;
  }
}
int main(void) {
  USHORT proc, native;
  MEMORY_BASIC_INFORMATION q;
  if (!IsWow64Process2(GetCurrentProcess(), &proc, &native) || proc != 0x14c ||
      native != 0x8664)
    return 9;
  if (!VirtualQuery(NULL, &q, sizeof q) || q.State != MEM_FREE ||
      q.BaseAddress != NULL || q.RegionSize < 65536)
    return 5;
  _setmode(_fileno(stdin), _O_BINARY);
  _setmode(_fileno(stdout), _O_BINARY);
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
  /* Guest-only scratch address; the worker never dereferences it. */
  // Choose a guest scratch page outside this executable's module. ASLR may
  // place the subjects anywhere, including near the usual scratch address.
  MEMORY_BASIC_INFORMATION module;
  uint32_t base = 0x18000000;
  if (!VirtualQuery((void *)(uintptr_t)base, &module, sizeof module))
    return 5;
  if (module.AllocationBase == GetModuleHandleW(NULL))
    base = 0x10000000;
  const uint32_t hello[] = {MAGIC, base, proc, native};
  if (fwrite(hello, sizeof hello, 1, stdout) != 1 || fflush(stdout))
    return 7;
  uint32_t count = 0, in[9];
  for (;;) {
    size_t n = fread(in, 1, sizeof in, stdin);
    if (!n && feof(stdin))
      break;
    if (n != sizeof in || fread(page, PAGE, 1, stdin) != 1)
      return 2;
    op = in[3];
    si_in = in[6];
    di_in = in[7];
    ax_in = in[4];
    cx_in = in[5];
    flag_in = in[8];
    site = NULL;
    if (in[0] != MAGIC || in[1] != count || in[2] != base || op >= COUNT ||
        count == UINT32_MAX || (flag_in & ~0xed7u) ||
        (flag_in & 0x202u) != 0x202u)
      return 3;
    memcpy(&stack_top, page + SP_OFF, 4);
    if (((op == 35 || op == 36) && ax_in != 0) ||
        ((op == 37 || op == 38) && (stack_top & 65535u) != 0))
      return 4;
    memset(reply, 0, sizeof reply);
    memset(trailer, 0, sizeof trailer);
    reply[0] = MAGIC;
    reply[1] = count;
    reply[2] = op;
    if (!measure())
      return 6;
    if (fwrite(reply, sizeof reply, 1, stdout) != 1 ||
        fwrite(page, PAGE, 1, stdout) != 1 ||
        fwrite(trailer, sizeof trailer, 1, stdout) != 1 || fflush(stdout))
      return 7;
    count++;
  }
  const uint32_t end[] = {MAGIC, count};
  return fwrite(end, sizeof end, 1, stdout) != 1 || fflush(stdout);
}