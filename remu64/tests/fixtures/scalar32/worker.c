/* Ordinary x86 user-mode arithmetic trap and effective address witness. */
#include <fcntl.h>
#include <io.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#ifndef _M_IX86
#error Win32 x86 required
#endif
enum { MAGIC = 0x32504552, FLAGS = 0xed7 };
void fixed_into(void), fixed_lea32(void), fixed_lea16(void);
uint32_t in_ax, in_cx, in_si, in_di, in_fl, out_ax, out_cx, out_si, out_di,
    out_fl;
uint32_t before_sp, after_sp, after_pc;
const unsigned char *site;
static uint32_t code, at, op, cs_, ss_;
static LONG observe(EXCEPTION_POINTERS *ep) {
  const EXCEPTION_RECORD *r = ep->ExceptionRecord;
  const CONTEXT *x = ep->ContextRecord;
  __asm { cld }
  if (op != 0 || !site || r->ExceptionCode != EXCEPTION_INT_OVERFLOW ||
      !(in_fl & 0x800) || r->ExceptionAddress != site ||
      x->Eip != (uintptr_t)site + 1 || !(*site == 0xce) ||
      x->Esp != before_sp) return EXCEPTION_CONTINUE_SEARCH;
  code = r->ExceptionCode;
  at = (uintptr_t)r->ExceptionAddress;
  after_pc = x->Eip;
  after_sp = x->Esp;
  out_ax = x->Eax;
  out_cx = x->Ecx;
  out_si = x->Esi;
  out_di = x->Edi;
  out_fl = x->EFlags;
  cs_ = x->SegCs;
  ss_ = x->SegSs;
  return EXCEPTION_EXECUTE_HANDLER;
}
static __declspec(noinline) void measure(void) {
  static void (*const ops[])(void) = {fixed_into, fixed_lea32, fixed_lea16};
  __try {
    ops[op]();
  } __except (observe(GetExceptionInformation())) {
  }
}
int main(void) {
  USHORT proc, native;
  const unsigned char lengths[] = {1, 4, 5};
  if (!IsWow64Process2(GetCurrentProcess(), &proc, &native) || proc != 0x14c ||
      native != 0x8664 || !NtCurrentTeb())
    return 9;
  _setmode(_fileno(stdin), _O_BINARY);
  _setmode(_fileno(stdout), _O_BINARY);
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
  /* No guest scratch page is dereferenced by these instructions. */
  const uint32_t hello[] = {MAGIC, 0x18000000, proc, native};
  if (fwrite(hello, sizeof hello, 1, stdout) != 1 || fflush(stdout))
    return 7;
  uint32_t count = 0, in[8];
  for (;;) {
    size_t n = fread(in, 1, sizeof in, stdin);
    if (!n && feof(stdin))
      break;
    if (n != sizeof in)
      return 2;
    op = in[2];
    if (in[0] != MAGIC || in[1] != count || op >= ARRAYSIZE(lengths) ||
        count == UINT32_MAX || (in[7] & ~FLAGS) || (in[7] & 0x202u) != 0x202u)
      return 3;
    in_ax = in[3];
    in_cx = in[4];
    in_si = in[5];
    in_di = in[6];
    in_fl = in[7];
    __asm { xor eax,eax }
    __asm { mov ax, cs }
    __asm { mov cs_,eax }
    __asm { mov ax, ss }
    __asm { mov ss_,eax }
    code = at = after_pc = after_sp = 0;
    site = NULL;
    measure();
    if (!site || after_pc != (uintptr_t)site + lengths[op] ||
        after_sp != before_sp || (out_fl & 0x3ed7u) != (in_fl & 0x3ed7u) ||
        ((cs_ & 3) != 3) || ((ss_ & 3) != 3) ||
        ((code != 0) != (op == 0 && (in_fl & 0x800u) != 0)))
      return 6;
    uint32_t row[18] = {MAGIC,
                        count,
                        op,
                        lengths[op],
                        (uintptr_t)site,
                        at,
                        after_pc,
                        code,
                        out_ax,
                        out_cx,
                        out_si,
                        out_di,
                        out_fl,
                        after_sp - before_sp,
                        cs_,
                        ss_,
                        0,
                        0};
    memcpy(row + 16, site, lengths[op]);
    if (fwrite(row, sizeof row, 1, stdout) != 1 || fflush(stdout))
      return 7;
    count++;
  }
  const uint32_t end[] = {MAGIC, count};
  return fwrite(end, sizeof end, 1, stdout) != 1 || fflush(stdout);
}