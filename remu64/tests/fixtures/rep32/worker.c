#include <fcntl.h>
#include <io.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#if !defined(_M_IX86)
#error This fixed fixture must be built as PE32 for x86.
#endif
#define PAGE 4096u
#define MAGIC 0x32504552u
#define N 6u
#define FLAGS 0xcd5u
uint32_t init_ax, init_cx, init_si, init_di, init_flags;
const unsigned char *site;
#define DECL(n)                                                                \
  void op##n##bf3(void), op##n##bf2(void), op##n##wf3(void), op##n##wf2(void), \
      op##n##df3(void), op##n##df2(void)
DECL(movs);
DECL(stos);
DECL(lods);
DECL(scas);
DECL(cmps);
#define SIX(n)                                                                 \
  op##n##bf3, op##n##bf2, op##n##wf3, op##n##wf2, op##n##df3, op##n##df2
void op_cli(void), op_sti(void);
enum { CLI_ID = 30, STI_ID };
static void (*const operations[])(void) = {SIX(movs), SIX(stos), SIX(lods),
                                           SIX(scas), SIX(cmps), op_cli, op_sti};
enum { TAG, ID, BASE, OP, AX, CX, SI, DI, FL, IN_WORDS };
enum {
  OUT_TAG,
  OUT_ID,
  OUT_OP,
  IP,
  AT,
  ERR,
  KIND,
  BAD_ADDRESS,
  EAX_,
  ECX_,
  ESI_,
  EDI_,
  EFLAGS_,
  CS_,
  SS_,
  ENCODING,
  OUT_WORDS
};
static uint32_t reply[OUT_WORDS];
static unsigned op;
static int at_subject(EXCEPTION_POINTERS *e) {
  const EXCEPTION_RECORD *rec = e->ExceptionRecord;
  const CONTEXT *c = e->ContextRecord;
  const int privilege = op == CLI_ID || op == STI_ID;
  const unsigned len = privilege ? 1 : (op % 6) / 2 == 1 ? 3 : 2;
  __asm { cld }
  if (!site || rec->ExceptionAddress != site || c->Eip != (uintptr_t)site)
    return EXCEPTION_CONTINUE_SEARCH;
  if (privilege) {
    if (rec->ExceptionCode != EXCEPTION_PRIV_INSTRUCTION || rec->NumberParameters != 0)
      return EXCEPTION_CONTINUE_SEARCH;
  } else {
    if (rec->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || rec->NumberParameters != 2)
      return EXCEPTION_CONTINUE_SEARCH;
    reply[KIND] = rec->ExceptionInformation[0];
    reply[BAD_ADDRESS] = rec->ExceptionInformation[1];
  }
  reply[IP] = c->Eip;
  reply[AT] = (uintptr_t)rec->ExceptionAddress;
  reply[ERR] = rec->ExceptionCode;
  reply[EAX_] = c->Eax;
  reply[ECX_] = c->Ecx;
  reply[ESI_] = c->Esi;
  reply[EDI_] = c->Edi;
  reply[EFLAGS_] = c->EFlags;
  reply[CS_] = c->SegCs;
  reply[SS_] = c->SegSs;
  memcpy(&reply[ENCODING], site, len);
  return EXCEPTION_EXECUTE_HANDLER;
}
int main(void) {
  uint32_t in[IN_WORDS];
  unsigned char bytes[PAGE], *area = NULL;
  DWORD old;
  _setmode(_fileno(stdin), _O_BINARY);
  _setmode(_fileno(stdout), _O_BINARY);
  USHORT process_machine, native_machine;
  if (!IsWow64Process2(GetCurrentProcess(), &process_machine,
                       &native_machine) ||
      process_machine != IMAGE_FILE_MACHINE_I386 ||
      native_machine != IMAGE_FILE_MACHINE_AMD64)
    return 9;
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
  uint32_t base;
  for (base = 0x10000000u; base < 0x20000000u; base += 65536u) {
    area = VirtualAlloc((void *)(uintptr_t)base, 3 * PAGE,
                        MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    if (area)
      break;
  }
  if (!area || (uintptr_t)area != base ||
      !VirtualProtect(area + PAGE, PAGE, PAGE_READWRITE, &old))
    return 5;
  const uint32_t hello[] = {MAGIC, base, process_machine, native_machine};
  if (fwrite(hello, sizeof hello, 1, stdout) != 1 || fflush(stdout))
    return 7;
  uint32_t processed = 0;
  for (;;) {
    size_t got = fread(in, 1, sizeof in, stdin);
    if (!got && feof(stdin))
      break;
    if (got != sizeof in || fread(bytes, PAGE, 1, stdin) != 1)
      return 2;
    if (in[BASE] != base || in[ID] != processed || processed == UINT32_MAX)
      return 3;
    if (in[TAG] != MAGIC || in[OP] >= ARRAYSIZE(operations) ||
        (in[FL] & ~(FLAGS | 0x202u)) || (in[FL] & 0x202u) != 0x202u ||
        base < 0x10000000u || base >= 0x20000000u || (base & 65535u))
      return 3;
    // Even a nonfaulting count-six dword operation must stay in our three
    // reserved data pages, in either direction. No external pointer is used.
    if (in[OP] < CLI_ID) {
      if (processed >= 4096 || in[CX] != N)
        return 3;
      for (unsigned k = SI; k <= DI; k++)
        if (in[k] < base + 24 || in[k] > base + 3 * PAGE - 25)
          return 4;
    }
    memset(reply, 0, sizeof reply);
    memcpy(area + PAGE, bytes, PAGE);
    op = in[OP];
    init_ax = in[AX];
    init_cx = in[CX];
    init_si = in[SI];
    init_di = in[DI];
    init_flags = in[FL];
    reply[OUT_TAG] = MAGIC;
    reply[OUT_ID] = in[ID];
    reply[OUT_OP] = op;
    __try {
      operations[op]();
      return 6;
    } // an unexpectedly completed subject is not an observation
    __except (at_subject(GetExceptionInformation())) {
    }
    if (fwrite(reply, sizeof reply, 1, stdout) != 1 ||
        fwrite(area + PAGE, PAGE, 1, stdout) != 1 || fflush(stdout))
      return 7;
    ++processed;
  }
  const uint32_t footer[] = {MAGIC, processed};
  if (fwrite(footer, sizeof footer, 1, stdout) != 1 || fflush(stdout))
    return 7;
  return VirtualFree(area, 0, MEM_RELEASE) ? 0 : 8;
}
