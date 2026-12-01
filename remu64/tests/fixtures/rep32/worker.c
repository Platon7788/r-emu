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
void a16_movsb_one(void);
void a16_movsb_rep(void);
void a16_movsd_one(void);
void a16_movsd_rep(void);
void a16_stosb_one(void);
void a16_stosb_rep(void);
void a16_stosd_one(void);
void a16_stosd_rep(void);
void a16_lodsb_one(void);
void a16_lodsb_rep(void);
void a16_lodsd_one(void);
void a16_lodsd_rep(void);
void a16_scasb_one(void);
void a16_scasb_rep(void);
void a16_scasb_repne(void);
void a16_cmpsb_one(void);
void a16_cmpsb_rep(void);
void a16_cmpsb_repne(void);
static const unsigned char a16_lengths[] = {2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 3, 2, 3, 3};
enum { CLI_ID = 30, STI_ID, A16_FIRST, MEM_FIRST = A16_FIRST + ARRAYSIZE(a16_lengths) };
void loadxlat(void), loadbx(void), storebp(void), pushbxsi(void), storemask(void);
static const unsigned char mem_len[] = {2,3,4,3,9};
uint32_t operand_base, operand_sp;
const unsigned char *sequence_start;
unsigned char init_vec[32];
static struct { uint32_t length, offset; unsigned char bytes[12]; } mem_reply;
C_ASSERT(sizeof(mem_reply)==20);
static void (*const operations[])(void) = {SIX(movs), SIX(stos), SIX(lods),
                                           SIX(scas), SIX(cmps), op_cli, op_sti,
    a16_movsb_one, a16_movsb_rep, a16_movsd_one,
    a16_movsd_rep, a16_stosb_one, a16_stosb_rep,
    a16_stosd_one, a16_stosd_rep, a16_lodsb_one,
    a16_lodsb_rep, a16_lodsd_one, a16_lodsd_rep,
    a16_scasb_one, a16_scasb_rep, a16_scasb_repne,
    a16_cmpsb_one, a16_cmpsb_rep, a16_cmpsb_repne,
    loadxlat, loadbx, storebp, pushbxsi, storemask,
};
C_ASSERT(ARRAYSIZE(operations) - MEM_FIRST == ARRAYSIZE(mem_len));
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
  const unsigned len = op >= MEM_FIRST ? 0 : op >= A16_FIRST ? a16_lengths[op-A16_FIRST] : privilege ? 1 : (op % 6) / 2 == 1 ? 3 : 2;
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
  if (op >= MEM_FIRST) {
    const unsigned k = op - MEM_FIRST;
    static const unsigned char ones[16] = {255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255};
    const unsigned char *xmm = &c->ExtendedRegisters[FIELD_OFFSET(XSAVE_FORMAT, XmmRegisters)];
    if ((c->ContextFlags & CONTEXT_EXTENDED_REGISTERS) != CONTEXT_EXTENDED_REGISTERS ||
        c->Esp != operand_sp || c->Ebx != operand_base || c->Ebp != operand_base ||
        memcmp(xmm,init_vec,16) || memcmp(xmm+16,k==4 ? ones : init_vec+16,16))
      return EXCEPTION_CONTINUE_SEARCH;
    mem_reply.offset = (uint32_t)(site - sequence_start);
    mem_reply.length = mem_len[k];
    if (mem_reply.offset != (k==4 ? 4u : 0u)) return EXCEPTION_CONTINUE_SEARCH;
    memcpy(mem_reply.bytes,sequence_start,mem_reply.length);
  } else memcpy(&reply[ENCODING], site, len);
  return EXCEPTION_EXECUTE_HANDLER;
}
int main(int argc, char **argv) {
  const int memory = argc == 2 && !strcmp(argv[1], "--a16-memory");
  const int a16 = memory || (argc == 2 && !strcmp(argv[1], "--a16-string"));
  if (argc != 1 && !a16) return 3;
  if (a16) {
    MEMORY_BASIC_INFORMATION q;
    if (!VirtualQuery((void *)(uintptr_t)0x800, &q, sizeof q) ||
        q.State != MEM_FREE || (uintptr_t)q.BaseAddress > 0x800 ||
        (uintptr_t)q.BaseAddress + q.RegionSize < 0x900) return 5;
  }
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
      !VirtualProtect(area + (a16 ? 0 : PAGE), PAGE, PAGE_READWRITE, &old))
    return 5;
  unsigned char *const data = area + (a16 ? 0 : PAGE);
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
    if ((in[OP] >= A16_FIRST) != a16) return 3;
    if ((in[OP] >= MEM_FIRST) != memory) return 3;
    if (memory) {
      /* BX/BP are never addresses supplied by the request. The only other
         data addresses used are DI on the mask store and SI in [BX+SI]. */
      if ((in[OP] == MEM_FIRST + 3 && in[SI] != 0) ||
          (in[OP] == MEM_FIRST + 4 && in[DI] != base + 0x800)) return 4;
      if (fread(init_vec, sizeof init_vec, 1, stdin) != 1) return 2;
      operand_base = base + 0x800;
    } else if (a16) {
      /* Both original wide pointers must be inside our own aligned page.
         The immutable address override narrows them to exactly 0x800. */
      if (in[SI] != base + 0x800 || in[DI] != base + 0x800 ||
          (a16_lengths[in[OP]-A16_FIRST] == 3 && in[CX] != 1)) return 4;
    }
    memset(reply, 0, sizeof reply);
    memcpy(data, bytes, PAGE);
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
        fwrite(data, PAGE, 1, stdout) != 1 ||
        (memory && fwrite(&mem_reply, sizeof mem_reply, 1, stdout) != 1) || fflush(stdout))
      return 7;
    ++processed;
  }
  const uint32_t footer[] = {MAGIC, processed};
  if (fwrite(footer, sizeof footer, 1, stdout) != 1 || fflush(stdout))
    return 7;
  return VirtualFree(area, 0, MEM_RELEASE) ? 0 : 8;
}
