// A private x86 partition, not a general-purpose guest runner. Its only
// executable memory consists of one of the immutable numeric, counter or byte-order fixtures.
// The wire carries an enum and numerical data, never code or addresses.
#include <windows.h>
#pragma warning(push)
#pragma warning(disable : 4324) // SDK: alignment padding in WHV structures.
#include <WinHvPlatform.h>
#pragma warning(pop)
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <io.h>
#if !defined(_M_AMD64)
#error Build this WHP witness on Windows x64.
#endif

#define MAGIC 0x37574858u
#define PAGE 4096u
#define CODE 0x10000u
#define DATA 0x20000000u
#define WINDOW 3072u
#define MAX_ROWS (16u * 1024u * 1024u)
static const uint8_t precision53[] = {
    0x66, 0xc7, 0x84, 0x24, 0x70, 0xf9, 0xff, 0xff, 0x7f, 0x02, // mov word [esp-690h],027fh
    0xd9, 0xac, 0x24, 0x70, 0xf9, 0xff, 0xff                    // fldcw
};
static const uint8_t load_ba[] = {
    0xdd, 0x84, 0x24, 0x20, 0xf9, 0xff, 0xff, // fld B
    0xdd, 0x84, 0x24, 0x00, 0xf9, 0xff, 0xff  // fld A
};
static const uint8_t ops[][2] = {{0xd8, 0xc1}, {0xd8, 0xe1}, {0xd8, 0xe9}, {0xd8, 0xc9},
                                 {0xd8, 0xf1}, {0xd8, 0xf9}, {0xdc, 0xc1}, {0xdc, 0xe9},
                                 {0xdc, 0xe1}, {0xdc, 0xc9}, {0xdc, 0xf9}, {0xdc, 0xf1},
                                 {0xde, 0xc1}, {0xde, 0xe9}, {0xde, 0xe1}, {0xde, 0xc9},
                                 {0xde, 0xf9}, {0xde, 0xf1}, {0xd9, 0xfd}};
static const uint8_t suffix[] = {0xdd, 0x9c, 0x24, 0x40, 0xf9, 0xff, 0xff};
// Closed, forward-only counter fixtures. ID order matches counters32.rs.
static const uint8_t counter_ops[] = {0xe2, 0xe2, 0xe1, 0xe1, 0xe0, 0xe0, 0xe3, 0xe3};
static const uint8_t shape[] = {0x81, 0xe1, 1, 0, 1, 0}; // and ecx, 0x10001
static const uint8_t arms[] = {0xbf, 0x4e, 0, 0, 0, 0xeb, 5, 0xbf, 0x7a, 0, 0, 0};
// These four original MOVBE cases use the same unaligned [esp-0x6df]
// address. Only the operand-size prefix and transfer direction differ.
static const uint8_t movbe_opcode[] = {0xf0, 0xf1, 0xf0, 0xf1};
static const uint8_t movbe_address[] = {0x84, 0x24, 0x21, 0xf9, 0xff, 0xff};
#define FIRST_MOVBE (ARRAYSIZE(ops) + ARRAYSIZE(counter_ops))
#define FIRST_ARITH (FIRST_MOVBE + ARRAYSIZE(movbe_opcode))

// Register-only decimal and integer arithmetic. These complete, immutable
// encodings also provide a witness independent of the Rust assembler.
#define ONE(op) {1, {op}}
#define TWO(a, b) {2, {a, b}}
#define THREE(a, b, c) {3, {a, b, c}}
static const struct { uint8_t length, bytes[3]; } arith[] = {
    // All eight registers, first INC then DEC, in opcode order.
    ONE(0x40), ONE(0x41), ONE(0x42), ONE(0x43), ONE(0x44), ONE(0x45), ONE(0x46), ONE(0x47),
    ONE(0x48), ONE(0x49), ONE(0x4a), ONE(0x4b), ONE(0x4c), ONE(0x4d), ONE(0x4e), ONE(0x4f),
    TWO(0x66,0x40), TWO(0x66,0x41), TWO(0x66,0x42), TWO(0x66,0x43),
    TWO(0x66,0x44), TWO(0x66,0x45), TWO(0x66,0x46), TWO(0x66,0x47),
    TWO(0x66,0x48), TWO(0x66,0x49), TWO(0x66,0x4a), TWO(0x66,0x4b),
    TWO(0x66,0x4c), TWO(0x66,0x4d), TWO(0x66,0x4e), TWO(0x66,0x4f),
    // 82 /0 through /7, CL, imm8.
    THREE(0x82,0xc1,0x5a), THREE(0x82,0xc9,0x5a), THREE(0x82,0xd1,0x5a), THREE(0x82,0xd9,0x5a),
    THREE(0x82,0xe1,0x5a), THREE(0x82,0xe9,0x5a), THREE(0x82,0xf1,0x5a), THREE(0x82,0xf9,0x5a),
    // AAA, AAS, DAA, DAS; AAM and AAD with two different nonzero radices.
    ONE(0x37), ONE(0x3f), ONE(0x27), ONE(0x2f),
    TWO(0xd4,10), TWO(0xd4,7), TWO(0xd5,10), TWO(0xd5,7),
};
#undef THREE
#undef TWO
#undef ONE
// Original CMOVcc and SETcc rosters use mnemonic order, not opcode order.
static const uint8_t cc_by_name[] = {7, 3, 2, 6, 4, 15, 13, 12, 14, 5, 1, 11, 9, 0, 10, 8};
#define FIRST_JCC (FIRST_ARITH + ARRAYSIZE(arith))
#define FIRST_CMOV (FIRST_JCC + 2 * ARRAYSIZE(cc_by_name))
#define FIRST_SET (FIRST_CMOV + 2 * ARRAYSIZE(cc_by_name))
#define FORM_SALC (FIRST_SET + ARRAYSIZE(cc_by_name))
// Register-only Group 2 roster: SHL, SHR, SAR, SAL (/6 alias), then
// ROL, ROR, RCL, RCR. Each has three count forms times three widths.
static const uint8_t group2_ext[] = {4, 5, 7, 6, 0, 1, 2, 3};
static const uint8_t group2_opcode[] = {0xd0, 0xd2, 0xc0}; // 1, CL, imm8
#define FIRST_SHIFT (FORM_SALC + 1)
#define FIRST_DOUBLE (FIRST_SHIFT + 9 * ARRAYSIZE(group2_ext))
// Complete SHLD/SHRD sequences. Only the two 16-bit CL cases normalize
// ECX first, exactly as the original independently assembled roster does.
static const struct { uint8_t len, bytes[7]; } double_shift[] = {
    {3,{0x0f,0xa5,0xc3}}, {4,{0x0f,0xa4,0xc3,37}},
    {5,{0x66,0x0f,0xa4,0xc3,43}}, {4,{0x0f,0xa4,0xc3,1}},
    {7,{0x83,0xe1,15,0x66,0x0f,0xa5,0xc3}},
    {3,{0x0f,0xad,0xc3}}, {4,{0x0f,0xac,0xc3,37}},
    {5,{0x66,0x0f,0xac,0xc3,43}}, {4,{0x0f,0xac,0xc3,1}},
    {7,{0x83,0xe1,15,0x66,0x0f,0xad,0xc3}},
    // Supplemental direct forms: count data is restricted by the test to
    // the architecturally defined 0..16 interval (inclusive).
    {4,{0x66,0x0f,0xa5,0xc3}}, {5,{0x66,0x0f,0xa4,0xc3,16}},
    {4,{0x66,0x0f,0xad,0xc3}}, {5,{0x66,0x0f,0xac,0xc3,16}},
};
#define FIRST_X87_MEM (FIRST_DOUBLE + ARRAYSIZE(double_shift))
#define FIRST_X87_INT (FIRST_X87_MEM + 12)
#define FIRST_X87_CMP (FIRST_X87_INT + 12)
#define FIRST_X87_CLASS (FIRST_X87_CMP + 17)
#define FIRST_CMP_STATE (FIRST_X87_CLASS + 7)
#define FIRST_CMP_EMPTY (FIRST_CMP_STATE + 4)
#define FIRST_FCMOV (FIRST_CMP_EMPTY + 8)
#define FIRST_X87_IO (FIRST_FCMOV + 8)
#define FIRST_X87_ENV (FIRST_X87_IO + 32)
#define FIRST_STACK (FIRST_X87_ENV + 8 + 14 + 10 + 1)
#define FIRST_SCALAR (FIRST_STACK + 36)
#define MXCSR_FORM (FIRST_SCALAR + 41)
#define FIRST_STRING (MXCSR_FORM + 1)
#define FIRST_FINAL (FIRST_STRING + 36)
#define FIRST_SEG_PUSH (FIRST_FINAL + 55)
#define FIRST_VEX (FIRST_SEG_PUSH + 12)
#define FIRST_AVX (FIRST_VEX + 39)
#define FIRST_UPPER_WITNESS (FIRST_AVX + 4)
#define FIRST_POP_FLAGS (FIRST_UPPER_WITNESS + 3)
#define FIRST_NEAR (FIRST_POP_FLAGS + 3)
#define FIRST_SAVE (FIRST_NEAR+4)
#define FIRST_MASK (FIRST_SAVE+3)
#define FIRST_FAULT (FIRST_MASK+2)
#define WORD_AND (FIRST_FAULT+3)
#define CACHE_FLUSH (WORD_AND+1)
#define FORM_COUNT (CACHE_FLUSH+2)
// These offsets always name the worker's fixed scratch window. No fixture
// accepts a program, base address, or addressing mode in the request.
static const uint8_t float_ext[] = {0, 4, 5, 1, 6, 7};
static const uint8_t int_ext[] = {0, 1, 4, 5, 6, 7};
static const uint8_t cmp_reg[][2] = {
    {0xd8,0xd1}, {0xd8,0xd9}, {0xde,0xd9}, {0xdd,0xe1}, {0xdd,0xe9}, {0xda,0xe9},
    {0xdb,0xf1}, {0xdf,0xf1}, {0xdb,0xe9}, {0xdf,0xe9},
    {0xdc,0xd1}, {0xdc,0xd9}, {0xde,0xd1},
};
static const uint8_t zero_prefix[PAGE - WINDOW] = {0};
typedef struct {
    uint32_t magic, id, form, gpr[8], flags, mxcsr;
    uint8_t xmm[8][16], window[WINDOW];
} Request;
typedef struct {
    uint32_t magic, id, form, rip, gpr[8], flags, mxcsr;
    uint8_t xmm[8][16], window[WINDOW];
    uint32_t length;
    uint8_t bytes[1024];
} Reply;
C_ASSERT(sizeof(Request) == 3252);
C_ASSERT(sizeof(Reply) == 3516+768);
C_ASSERT(sizeof(precision53) + sizeof(load_ba) + 2 + 2 + sizeof(suffix) <= 48);
C_ASSERT(sizeof(shape) + 2 + 1 + 2 + sizeof(arms) <= 48);

static WHV_PARTITION_HANDLE part;
static uint8_t *code, *data;
static uint32_t lengths[FORM_COUNT];
static unsigned mapped = FORM_COUNT;

static void check(HRESULT hr, const char *op) {
    if (hr != S_OK) {
        fprintf(stderr, "%s: HRESULT 0x%08lx\n", op, (unsigned long)hr);
        exit(3);
    }
}
#define CHECK(x) check((x), #x)
static void require(int predicate, const char *why) {
    if (!predicate) {
        fprintf(stderr, "fixed Mode32: %s\n", why);
        exit(4);
    }
}
static void emit(const void *p, size_t n) {
    require(fwrite(p, n, 1, stdout) == 1 && fflush(stdout) == 0, "incomplete output");
}

// Fixed [esp + disp32] operand in slot A (-700h), B (-6e0h) or output
// (-6c0h). All callers are catalogue construction, before the first request.
static size_t x87_slot(uint8_t *dst, uint8_t opcode, unsigned ext, uint8_t slot) {
    dst[0] = opcode;
    dst[1] = (uint8_t)(0x84 | (ext << 3));
    dst[2] = 0x24;
    dst[3] = slot;
    dst[4] = 0xf9;
    dst[5] = dst[6] = 0xff;
    return 7;
}

static size_t x87_numeric_image(uint8_t *dst, unsigned id) {
    size_t n = 0;
    if (id < FIRST_X87_CMP) {
        const int integer = id >= FIRST_X87_INT;
        unsigned k = id - (integer ? (unsigned)FIRST_X87_INT : (unsigned)FIRST_X87_MEM);
        uint8_t fp = integer || k < 6 ? 0xdd : 0xd9;
        // Set the same 53-bit precision as the original arithmetic cases.
        memcpy(dst, precision53, sizeof(precision53));
        n = sizeof(precision53);
        n += x87_slot(dst + n, fp, 0, 0x00); // FLD A
        uint8_t opcode = integer ? (k % 2 ? 0xde : 0xda) : (k < 6 ? 0xdc : 0xd8);
        n += x87_slot(dst + n, opcode, integer ? int_ext[k / 2] : float_ext[k % 6], 0x20);
        n += x87_slot(dst + n, fp, 3, 0x40); // FSTP output
        return n;
    }
    if (id < FIRST_X87_CLASS) {
        unsigned k = id - (unsigned)FIRST_X87_CMP;
        if (k < ARRAYSIZE(cmp_reg)) {
            n += x87_slot(dst + n, 0xdd, 0, 0x20); // push B, then A
            n += x87_slot(dst + n, 0xdd, 0, 0x00);
            memcpy(dst + n, cmp_reg[k], 2);
            n += 2;
            if (k >= 6 && k < 10)
                return n; // FCOMI family: the original case observes EFLAGS
        } else {
            k -= (unsigned)ARRAYSIZE(cmp_reg);
            n += x87_slot(dst + n, k % 2 ? 0xd9 : 0xdd, 0, 0x00);
            n += x87_slot(dst + n, k % 2 ? 0xd8 : 0xdc, k < 2 ? 2 : 3, 0x20);
        }
    } else if (id < FIRST_CMP_STATE) {
        unsigned k = id - (unsigned)FIRST_X87_CLASS;
        n += x87_slot(dst + n, 0xdd, 0, 0x00);
        if (k < 4) {
            n += x87_slot(dst + n, k % 2 ? 0xde : 0xda, k < 2 ? 2 : 3, 0x20);
        } else {
            if (k == 6) {
                dst[n++] = 0xdd;
                dst[n++] = 0xc0; // FFREE ST(0) before FXAM
            }
            dst[n++] = 0xd9;
            dst[n++] = k == 4 ? 0xe4 : 0xe5; // FTST, FXAM
        }
    } else if (id < FIRST_CMP_EMPTY) {
        unsigned k = id - (unsigned)FIRST_CMP_STATE;
        static const uint8_t before[] = {
            0xd9,0xee, 0xd9,0xe5, 0xdd,0xd8, // FLDZ; FXAM; FSTP ST(0)
            0xdf,0xe0, 0x89,0xc2             // FNSTSW AX; MOV EDX,EAX
        };
        n += x87_slot(dst + n, 0xdd, 0, 0x20);
        n += x87_slot(dst + n, 0xdd, 0, 0x00);
        memcpy(dst + n, before, sizeof(before));
        n += sizeof(before);
        memcpy(dst + n, cmp_reg[6 + k], 2);
        n += 2;
        dst[n++] = 0xdf;
        dst[n++] = 0xe0;
        n += x87_slot(dst + n, 0xdb, 7, 0x40); // FSTP m80
        return n;
    } else {
        unsigned k = id - (unsigned)FIRST_CMP_EMPTY;
        static const uint8_t before[] = {0xd9,0xe5, 0xdf,0xe0, 0x89,0xc2};
        n += x87_slot(dst + n, 0xdd, 0, 0x20);
        n += x87_slot(dst + n, 0xdd, 0, 0x00);
        dst[n++] = 0xdd; // FFREE ST(0) or ST(1); physical value stays behind
        dst[n++] = (uint8_t)(0xc0 + k % 2);
        memcpy(dst + n, before, sizeof(before));
        n += sizeof(before);
        memcpy(dst + n, cmp_reg[6 + k / 2], 2);
        n += 2;
    }
    dst[n++] = 0xdf;
    dst[n++] = 0xe0; // FNSTSW AX
    return n;
}

// A closed catalogue of the original Mode32 x87 value-transfer sequences.
// All displacements and opcodes are compile-time constants. The byte limit
// is checked for each complete image, including the 48-byte FILD sequence.
static size_t x87_io_image(uint8_t *dst, unsigned id) {
#define MEM(op,modrm,slot) op,modrm,0x24,slot,0xf9,0xff,0xff
#define LOAD_A MEM(0xdd,0x84,0x00)
#define LOAD_BA MEM(0xdd,0x84,0x20),LOAD_A
#define SAVE_FP(slot) MEM(0xdd,0x9c,slot)
#define SET_CW(hi) 0x66,MEM(0xc7,0x84,0x70),0x7f,hi,MEM(0xd9,0xac,0x70)
#define STATUS 0xdf,0xe0 /* FNSTSW AX, full word */
#define FIX(...) { static const uint8_t bytes[] = {__VA_ARGS__}; \
    C_ASSERT(sizeof(bytes) <= sizeof(((Reply *)0)->bytes)); \
    memcpy(dst, bytes, sizeof(bytes)); return sizeof(bytes); }
    switch (id - (unsigned)FIRST_X87_IO) {
    // Constants, unary operations, split exponent.
    case 0: FIX(0xd9,0xee,0xd9,0xe8,SAVE_FP(0x40),SAVE_FP(0x50))
    case 1: FIX(0xd9,0xeb,SAVE_FP(0x40))
    case 2: FIX(0xd9,0xea,SAVE_FP(0x40))
    case 3: FIX(0xd9,0xe9,SAVE_FP(0x40))
    case 4: FIX(0xd9,0xec,SAVE_FP(0x40))
    case 5: FIX(0xd9,0xed,SAVE_FP(0x40))
    case 6: FIX(SET_CW(2),LOAD_A,0xd9,0xe1,SAVE_FP(0x40))
    case 7: FIX(SET_CW(2),LOAD_A,0xd9,0xe0,SAVE_FP(0x40))
    case 8: FIX(SET_CW(2),LOAD_A,0xd9,0xfa,SAVE_FP(0x40))
    case 9: FIX(SET_CW(2),LOAD_A,0xd9,0xfc,SAVE_FP(0x40))
    case 10: FIX(LOAD_A,0xd9,0xf4,SAVE_FP(0x40),SAVE_FP(0x50))
    // FILD, FIST, FISTP and truncating stores under RC=up.
    case 11: FIX(MEM(0xdf,0x84,0x00),MEM(0xdb,0x9c,0x40))
    case 12: FIX(MEM(0xdb,0x84,0x00),SAVE_FP(0x40))
    case 13: FIX(MEM(0x8b,0x84,0x00),MEM(0x8b,0x94,0x04),
                 0xc1,0xe2,12,0xc1,0xfa,12,MEM(0x89,0x84,0x50),MEM(0x89,0x94,0x54),
                 MEM(0xdf,0xac,0x50),MEM(0xdf,0xbc,0x40))
    case 14: FIX(LOAD_A,MEM(0xdf,0x94,0x40),STATUS)
    case 15: FIX(LOAD_A,MEM(0xdb,0x94,0x40),STATUS)
    case 16: FIX(LOAD_A,MEM(0xdf,0x9c,0x40),STATUS)
    case 17: FIX(LOAD_BA,MEM(0xdb,0x9c,0x40),MEM(0xdb,0x9c,0x50))
    case 18: FIX(SET_CW(0x0b),LOAD_A,MEM(0xdf,0x8c,0x40))
    case 19: FIX(SET_CW(0x0b),LOAD_A,MEM(0xdb,0x8c,0x40))
    case 20: FIX(SET_CW(0x0b),LOAD_A,MEM(0xdd,0x8c,0x40),STATUS)
    // Memory widths, logical ST registers and the extended-format round trip.
    case 21: FIX(LOAD_A,SAVE_FP(0x40))
    case 22: FIX(MEM(0xd9,0x84,0x00),MEM(0xd9,0x9c,0x40))
    case 23: FIX(MEM(0xd9,0x84,0x00),SAVE_FP(0x40))
    case 24: FIX(LOAD_A,MEM(0xd9,0x9c,0x40))
    case 25: FIX(LOAD_A,MEM(0xdd,0x94,0x40),SAVE_FP(0x50))
    case 26: FIX(MEM(0xd9,0x84,0x00),MEM(0xd9,0x94,0x40),MEM(0xd9,0x9c,0x50))
    case 27: FIX(LOAD_BA,0xd9,0xc1,SAVE_FP(0x40),SAVE_FP(0x50),SAVE_FP(0x60))
    case 28: FIX(LOAD_BA,0xdd,0xd2,SAVE_FP(0x40),SAVE_FP(0x50))
    case 29: FIX(LOAD_BA,0xdd,0xda,0xdf,0xe0,SAVE_FP(0x40))
    case 30: FIX(LOAD_A,MEM(0xdb,0xbc,0x40),MEM(0xdb,0xac,0x40),SAVE_FP(0x50))
    case 31: FIX(LOAD_BA,0xd9,0xc9,SAVE_FP(0x40))
    default: require(0, "unknown x87 I/O fixture"); return 0;
    }
#undef FIX
#undef STATUS
#undef SET_CW
#undef SAVE_FP
#undef LOAD_BA
#undef LOAD_A
#undef MEM
}

// Fixed protected-mode legacy state operations, independently encoded against
// the Rust assembler. Every address below is a constant in the scratch page.
static size_t x87_env_image(uint8_t *dst, unsigned id) {
#define DISP(n) ((0xf900u+(n)) & 255u), ((0xf900u+(n)) >> 8), 0xff, 0xff
#define MEM(op,ext,n) op,(0x84u | ((ext)<<3)),0x24,DISP(n)
#define LOAD_A MEM(0xdd,0,0x00)
#define LOAD_B MEM(0xdd,0,0x20)
#define WIMM(n,lo,hi) 0x66,MEM(0xc7,0,n),lo,hi
#define ZERODW(n) MEM(0xc7,0,n),0,0,0,0
#define ERASE28(n) WIMM(n+2,0,0),WIMM(n+6,0,0),WIMM(n+10,0,0), \
    ZERODW(n+12),ZERODW(n+16),ZERODW(n+20),ZERODW(n+24)
#define ERASE14(n) WIMM(n+6,0,0),ZERODW(n+8),WIMM(n+12,0,0)
#define FULL LOAD_A,LOAD_B,LOAD_A,LOAD_B,LOAD_A,LOAD_B,LOAD_A,LOAD_B
#define UP WIMM(0x70,0x7f,0x0b),MEM(0xd9,5,0x70)
#define FIX(...) { static const uint8_t bytes[] = {__VA_ARGS__}; \
    C_ASSERT(sizeof(bytes) <= sizeof(((Reply *)0)->bytes)); \
    memcpy(dst, bytes, sizeof(bytes)); return sizeof(bytes); }
    switch (id - (unsigned)FIRST_X87_ENV) {
    case 0: FIX(WIMM(0x40,0xff,0xff),MEM(0xd9,5,0x40),MEM(0xd9,7,0x50))
    case 1: FIX(LOAD_A,LOAD_A,LOAD_A,MEM(0xdd,7,0x40))
    case 2: FIX(LOAD_A,LOAD_A,LOAD_A,MEM(0xd9,6,0x80),ERASE28(0x80))
    case 3: FIX(LOAD_A,LOAD_A,LOAD_A,0x66,MEM(0xd9,6,0x80),ERASE14(0x80))
    case 4: FIX(LOAD_A,LOAD_B,MEM(0xd9,6,0x80),UP,MEM(0xd9,4,0x80),
                MEM(0xd9,6,0x180),ERASE28(0x80),ERASE28(0x180))
    case 5: FIX(LOAD_A,LOAD_B,0x66,MEM(0xd9,6,0x80),UP,0x66,MEM(0xd9,4,0x80),
                0x66,MEM(0xd9,6,0x180),ERASE14(0x80),ERASE14(0x180))
    case 6: FIX(FULL,MEM(0xdd,6,0xa0),MEM(0xdd,4,0xa0),MEM(0xdd,6,0x110),
                ERASE28(0xa0),ERASE28(0x110))
    case 7: FIX(FULL,0x66,MEM(0xdd,6,0xa0),0x66,MEM(0xdd,4,0xa0),
                0x66,MEM(0xdd,6,0x110),ERASE14(0xa0),ERASE14(0x110))
    // A filled stack, non-default CW, the specific control operation, and
    // the same two independent memory outputs as the Rust test. FNINIT
    // empties the stack, so only its environment is read.
#define STORE_A MEM(0xdd,3,0x40)
#define STORE_B MEM(0xdd,3,0x50)
#define ENV MEM(0xd9,6,0x80)
#define STACK(op,b) FIX(FULL,UP,op,b,ENV,STORE_A,STORE_B,ERASE28(0x80))
    case 8:  STACK(0xd9,0xd0) // FNOP
    case 9:  STACK(0xd9,0xf6) // FDECSTP
    case 10: STACK(0xd9,0xf7) // FINCSTP
    case 11: STACK(0xdb,0xe2) // FNCLEX
    case 12: STACK(0xdb,0xe0) // FNENI
    case 13: STACK(0xdb,0xe1) // FNDISI
    case 14: STACK(0xdb,0xe4) // FNSETPM
    case 15: FIX(FULL,UP,0xdb,0xe3,ENV,ERASE28(0x80)) // FNINIT
    case 16: STACK(0xdf,0xc0) // FFREEP ST(0)
    case 17: STACK(0xd9,0xd9) // FSTPNCE ST(1)
    case 18: STACK(0xdf,0xd1)
    case 19: STACK(0xdf,0xd9)
    case 20: STACK(0xdd,0xc9)
    case 21: STACK(0xdf,0xc9)
    // FNSTSW AX; SAHF; JP back over this fixed FPREM/FPREM1. Only the
    // completed remainder is portable; the original cases specify bounds
    // or unpinned result slots separately for the transcendental functions.
#define REDUCE(sub) 0xd9,sub,0xdf,0xe0,0x9e,0x7a,0xf9
#define CLEAR_EAX 0x31,0xc0
#define QUARTER 0xd9,0xe8,0xd9,0xe8,0xde,0xc1,0xd9,0xc0,0xde,0xc1,0xd9,0xe8,0xde,0xf1
    case 22: FIX(LOAD_B,LOAD_A,REDUCE(0xf8),STORE_A,STORE_B,CLEAR_EAX)
    case 23: FIX(LOAD_B,LOAD_A,REDUCE(0xf5),STORE_A,STORE_B,CLEAR_EAX)
    case 24: FIX(0xd9,0xe8,LOAD_A,REDUCE(0xf8),0xd9,0xf0,STORE_A,STORE_B,CLEAR_EAX)
    case 25: FIX(LOAD_B,LOAD_A,0xd9,0xf1,STORE_A)
    case 26: FIX(LOAD_B,QUARTER,LOAD_A,REDUCE(0xf8),0xdd,0xd9,0xd9,0xf9,STORE_A,CLEAR_EAX)
    case 27: FIX(LOAD_B,LOAD_A,0xd9,0xf3,STORE_A)
    case 28: FIX(LOAD_A,0xd9,0xfe,STORE_A)
    case 29: FIX(LOAD_A,0xd9,0xff,STORE_A)
    case 30: FIX(0xd9,0xee,LOAD_A,0xd9,0xfb,STORE_A,STORE_B)
    case 31: FIX(0xd9,0xee,LOAD_A,0xd9,0xf2,STORE_A,STORE_B)
    // Drawn signed 52-bit integer -> packed decimal image -> integer.
    case 32: FIX(MEM(0x8b,0,0),MEM(0x8b,2,4),0xc1,0xe2,12,0xc1,0xfa,12,
        MEM(0x89,0,0x1b0),MEM(0x89,2,0x1b4),MEM(0xdf,5,0x1b0),
        MEM(0xdf,6,0x1a0),MEM(0xdf,4,0x1a0),MEM(0xdf,7,0x40))
    default: require(0, "unknown x87 state/math fixture"); return 0;
#undef QUARTER
#undef CLEAR_EAX
#undef REDUCE
#undef STACK
#undef ENV
#undef STORE_B
#undef STORE_A
    }
#undef FIX
#undef UP
#undef FULL
#undef ERASE14
#undef ERASE28
#undef ZERODW
#undef WIMM
#undef LOAD_B
#undef LOAD_A
#undef MEM
#undef DISP
}

/* Closed numeric stack operations. POP ESP may produce any register
   value, but no fixture uses it for a later access. Only the fixed
   leave sequence reads a derived pointer, always in the data window. */
static size_t stack_image(uint8_t *dst, unsigned id) {
    unsigned k = id - FIRST_STACK;
    if (k < 16) {
        dst[0] = (uint8_t)(0x50 + k); /* PUSH / POP each GPR */
        return 1;
    }
#define BYTES(...) { static const uint8_t bytes[] = {__VA_ARGS__}; \
    C_ASSERT(sizeof(bytes) <= sizeof(((Reply *)0)->bytes)); \
    memcpy(dst, bytes, sizeof(bytes)); return sizeof(bytes); }
    switch (k) {
    case 16: BYTES(0x6a,0x42)
    case 17: BYTES(0x68,0x78,0x56,0x34,0x12)
    case 18: BYTES(0x9c)
    case 19: BYTES(0xc7,0x04,0x24,0x02,0x02,0,0,0x9d)
    case 20: BYTES(0xc7,0x04,0x24,0xd7,0x0e,0,0,0x9d)
    case 21: BYTES(0x66,0xc7,0x04,0x24,0x02,0x02,0x66,0x9d)
    case 22: BYTES(0x66,0xc7,0x04,0x24,0xd7,0x0e,0x66,0x9d)
    case 23: BYTES(0x83,0xe5,0x3c,0x01,0xe5,0xc9)
    case 24: BYTES(0xc8,0,0,0)
    case 25: BYTES(0xc8,0,1,0)
    case 26: BYTES(0x60)
    case 27: BYTES(0x61)
    case 28: BYTES(0x66,0x60)
    case 29: BYTES(0x66,0x61)
    case 30: case 31: case 32: case 33: case 34: case 35: {
        static const uint8_t level[] = {1,3,31,32,33,255};
        /* LEA EBP,[ESP+100h]; ENTER 48,level. Ancestors are bounded
           to 30 dwords by the instruction's five-bit nesting field. */
        static const uint8_t prefix[] = {0x8d,0xac,0x24,0,1,0,0,0xc8,0x30,0};
        memcpy(dst, prefix, sizeof(prefix));
        dst[sizeof(prefix)] = level[k - 30];
        return sizeof(prefix) + 1;
    }
    default: require(0, "unknown stack fixture"); return 0;
    }
#undef BYTES
}

/* Only compiled images can be selected. No guest addresses or instruction
   bytes are accepted from the request. Absolute operands name the data page. */
static const struct { uint8_t length, bytes[8]; } scalar_images[] = {
    /* BMI: fixed register-only encodings, in original roster order. */
    {5, {0xc4, 0xe2, 0x78, 0xf2, 0xd9}},
    {5, {0xc4, 0xe2, 0x70, 0xf7, 0xd8}},
    {5, {0xc4, 0xe2, 0x60, 0xf3, 0xd8}},
    {5, {0xc4, 0xe2, 0x60, 0xf3, 0xd0}},
    {5, {0xc4, 0xe2, 0x60, 0xf3, 0xc8}},
    {5, {0xc4, 0xe2, 0x70, 0xf5, 0xd8}},
    {5, {0xc4, 0xe2, 0x73, 0xf6, 0xde}},
    {5, {0xc4, 0xe2, 0x7b, 0xf5, 0xd9}},
    {5, {0xc4, 0xe2, 0x7a, 0xf5, 0xd9}},
    {6, {0xc4, 0xe3, 0x7b, 0xf0, 0xd8, 0x25}},
    {5, {0xc4, 0xe2, 0x72, 0xf7, 0xd8}},
    {5, {0xc4, 0xe2, 0x71, 0xf7, 0xd8}},
    {5, {0xc4, 0xe2, 0x73, 0xf7, 0xd8}},
    /* LEA: 16-bit address, with 32-bit and 16-bit destinations. */
    {3, {0x67, 0x8d, 0x00}},
    {3, {0x67, 0x8d, 0x01}},
    {3, {0x67, 0x8d, 0x02}},
    {3, {0x67, 0x8d, 0x03}},
    {5, {0x67, 0x8d, 0x84, 0x00, 0x80}},
    {5, {0x67, 0x8d, 0x85, 0x00, 0x80}},
    {5, {0x67, 0x8d, 0x86, 0x00, 0x80}},
    {5, {0x67, 0x8d, 0x87, 0x00, 0x80}},
    {4, {0x67, 0x8d, 0x40, 0xff}},
    {4, {0x66, 0x67, 0x8d, 0x00}},
    {6, {0x66, 0x67, 0x8d, 0x85, 0x00, 0x80}},
    {5, {0x67, 0x8d, 0x06, 0x34, 0xf2}},
    /* Fixed source/destination at entry ESP+40h. */
    {6, {0x8d, 0x5c, 0x24, 0x40, 0xff, 0x33}},
    {6, {0x8d, 0x5c, 0x24, 0x40, 0x8f, 0x03}},
    /* Operand-size-prefixed ARPL. */
    {3, {0x66, 0x63, 0xd1}},
    /* ARPL register and fixed DATA+500h. */
    {2, {0x63, 0xc3}},
    {2, {0x63, 0xf7}},
    {6, {0x63, 0x05, 0x00, 0x05, 0x00, 0x20}},
    /* Absolute ModRM operands at DATA+500h. */
    {6, {0x8b, 0x0d, 0x00, 0x05, 0x00, 0x20}},
    {6, {0x89, 0x0d, 0x00, 0x05, 0x00, 0x20}},
    {6, {0x03, 0x05, 0x00, 0x05, 0x00, 0x20}},
    {6, {0x01, 0x05, 0x00, 0x05, 0x00, 0x20}},
    /* Accumulator moffs forms, all at DATA+520h. */
    {5, {0xa0, 0x20, 0x05, 0x00, 0x20}},
    {6, {0x66, 0xa1, 0x20, 0x05, 0x00, 0x20}},
    {5, {0xa1, 0x20, 0x05, 0x00, 0x20}},
    {5, {0xa2, 0x20, 0x05, 0x00, 0x20}},
    {6, {0x66, 0xa3, 0x20, 0x05, 0x00, 0x20}},
    {5, {0xa3, 0x20, 0x05, 0x00, 0x20}},
};
C_ASSERT(ARRAYSIZE(scalar_images) == MXCSR_FORM - FIRST_SCALAR);
C_ASSERT(DATA == 0x20000000u); /* embedded disp32 and moffs operands */

/* Each family has three fixed operand sizes (byte/word/dword). Input
   can select neither an opcode nor an address for a string operation. */
typedef struct { uint8_t prefix, byte_opcode, src, dst; } StringShape;
static const StringShape string_shapes[] = {
    {0,0xa4,1,1}, {0,0xaa,0,1}, {0,0xac,1,0}, {0,0xae,0,1}, {0,0xa6,1,1},
    {0xf3,0xa4,1,1}, {0xf3,0xaa,0,1}, {0xf3,0xac,1,0},
    {0xf3,0xae,0,1}, {0xf3,0xa6,1,1}, {0xf2,0xae,0,1}, {0xf2,0xa6,1,1},
};
C_ASSERT(ARRAYSIZE(string_shapes) * 3 == FIRST_FINAL - FIRST_STRING);
/* After the 24 register-form fence encodings, this table is the entire
   scalar roster. No request supplies an opcode, displacement or length. */
#define FINAL_FENCES 24
#define FINAL_XLAT (FIRST_SEG_PUSH - 7)
static const struct { uint8_t length, bytes[9]; } final_scalar[] = {
    /* nop/PAUSE */
    {1, {0x90}},
    {2, {0x66, 0x90}},
    {2, {0xf3, 0x90}},
    {8, {0x0f, 0x1f, 0x84, 0x24, 0x00, 0xf9, 0xff, 0xff}},
    {9, {0x66, 0x0f, 0x1f, 0x84, 0x24, 0x00, 0xf9, 0xff, 0xff}},
    /* flag operations */
    {1, {0xf8}},
    {1, {0xf9}},
    {1, {0xf5}},
    {1, {0xfc}},
    {1, {0xfd}},
    {1, {0x9f}},
    {1, {0x9e}},
    /* sign extension */
    {2, {0x66, 0x98}},
    {1, {0x98}},
    {2, {0x66, 0x99}},
    {1, {0x99}},
    /* NOT */
    {2, {0xf6, 0xd3}},
    {3, {0x66, 0xf7, 0xd3}},
    {2, {0xf7, 0xd3}},
    /* XCHG */
    {2, {0x66, 0x91}},
    {1, {0x91}},
    {2, {0x86, 0xcb}},
    {3, {0x66, 0x87, 0xcb}},
    {2, {0x87, 0xcb}},
    /* XLAT */
    {1, {0xd7}},
    /* DIV/IDIV */
    {2, {0xf6, 0xf3}},
    {3, {0x66, 0xf7, 0xf3}},
    {2, {0xf7, 0xf3}},
    {2, {0xf6, 0xfb}},
    {3, {0x66, 0xf7, 0xfb}},
    {2, {0xf7, 0xfb}},
};
C_ASSERT(ARRAYSIZE(final_scalar) + FINAL_FENCES == FIRST_SEG_PUSH - FIRST_FINAL);

/* Independent i686 encodings of the original 128-bit vector roster.
   The wire contains only enum IDs and numerical state, never code. */
static const struct { uint8_t n, bytes[31]; } vex_images[] = {
    {9, {0xc5, 0xf8, 0x28, 0x84, 0x24, 0x10, 0xf9, 0xff, 0xff}}, /* vmovaps xmm0,xmmword ptr [esp-0x6f0] */
    {9, {0xc5, 0xf8, 0x29, 0x84, 0x24, 0x50, 0xf9, 0xff, 0xff}}, /* vmovaps xmmword ptr [esp-0x6b0],xmm0 */
    {9, {0xc5, 0xf9, 0x29, 0x84, 0x24, 0x50, 0xf9, 0xff, 0xff}}, /* vmovapd xmmword ptr [esp-0x6b0],xmm0 */
    {9, {0xc5, 0xf8, 0x10, 0x84, 0x24, 0x07, 0xf9, 0xff, 0xff}}, /* vmovups xmm0,xmmword ptr [esp-0x6f9] */
    {9, {0xc5, 0xf8, 0x11, 0x84, 0x24, 0x47, 0xf9, 0xff, 0xff}}, /* vmovups xmmword ptr [esp-0x6b9],xmm0 */
    {9, {0xc5, 0xf9, 0x11, 0x84, 0x24, 0x47, 0xf9, 0xff, 0xff}}, /* vmovupd xmmword ptr [esp-0x6b9],xmm0 */
    {9, {0xc5, 0xf9, 0x6f, 0x84, 0x24, 0x10, 0xf9, 0xff, 0xff}}, /* vmovdqa xmm0,xmmword ptr [esp-0x6f0] */
    {9, {0xc5, 0xf9, 0x7f, 0x84, 0x24, 0x50, 0xf9, 0xff, 0xff}}, /* vmovdqa xmmword ptr [esp-0x6b0],xmm0 */
    {9, {0xc5, 0xfa, 0x6f, 0x84, 0x24, 0x07, 0xf9, 0xff, 0xff}}, /* vmovdqu xmm0,xmmword ptr [esp-0x6f9] */
    {9, {0xc5, 0xfa, 0x7f, 0x84, 0x24, 0x47, 0xf9, 0xff, 0xff}}, /* vmovdqu xmmword ptr [esp-0x6b9],xmm0 */
    {4, {0xc5, 0xea, 0x11, 0xc8}}, /* VMOVSS merge, alternate 0F11 encoding */
    {4, {0xc5, 0xeb, 0x11, 0xc8}}, /* VMOVSD merge, alternate 0F11 encoding */
    {4, {0xc5, 0xf1, 0xef, 0xc2}}, /* vpxor xmm0,xmm1,xmm2 */
    {10, {0xc4, 0xe2, 0x79, 0x18, 0x84, 0x24, 0x00, 0xf9, 0xff, 0xff}}, /* vbroadcastss xmm0,dword ptr [esp-0x700] */
    {6, {0xc4, 0xe3, 0x71, 0x41, 0xc2, 0x31}}, /* vdppd xmm0,xmm1,xmm2,0x31 */
    {6, {0xc4, 0xe3, 0x71, 0x40, 0xc2, 0x5d}}, /* vdpps xmm0,xmm1,xmm2,0x5d */
    {9, {0xc5, 0xf8, 0xae, 0x9c, 0x24, 0x40, 0xf9, 0xff, 0xff}}, /* vstmxcsr dword ptr [esp-0x6c0] */
    {29, {0xc7, 0x84, 0x24, 0x00, 0xf9, 0xff, 0xff, 0xb5, 0x1f, 0x00, 0x00, 0xc5, 0xf8, 0xae, 0x94, 0x24, 0x00, 0xf9, 0xff, 0xff, 0xc5, 0xf8, 0xae, 0x9c, 0x24, 0x40, 0xf9, 0xff, 0xff}}, /* mov dword ptr [esp-0x700],0x1fb5;vldmxcsr dword ptr [esp-0x700];vstmxcsr dword ptr [esp-0x6c0] */
    {4, {0xc5, 0xf8, 0x50, 0xc1}}, /* vmovmskps eax,xmm1 */
    {4, {0xc5, 0xf9, 0x50, 0xc1}}, /* vmovmskpd eax,xmm1 */
    {4, {0xc5, 0xf9, 0xd7, 0xc1}}, /* vpmovmskb eax,xmm1 */
    {6, {0xc4, 0xe3, 0x79, 0x17, 0xc8, 0x01}}, /* vextractps eax,xmm1,1 */
    {11, {0xc4, 0xe3, 0x79, 0x15, 0x8c, 0x24, 0x40, 0xf9, 0xff, 0xff, 0x03}}, /* vpextrw word ptr [esp-0x6c0],xmm1,3 */
    {10, {0xc4, 0xe2, 0x69, 0x2c, 0x84, 0x24, 0x00, 0xf9, 0xff, 0xff}}, /* vmaskmovps xmm0,xmm2,xmmword ptr [esp-0x700] */
    {10, {0xc4, 0xe2, 0x69, 0x2e, 0x84, 0x24, 0x40, 0xf9, 0xff, 0xff}}, /* vmaskmovps xmmword ptr [esp-0x6c0],xmm2,xmm0 */
    {10, {0xc4, 0xe2, 0x69, 0x2d, 0x84, 0x24, 0x00, 0xf9, 0xff, 0xff}}, /* vmaskmovpd xmm0,xmm2,xmmword ptr [esp-0x700] */
    {10, {0xc4, 0xe2, 0x69, 0x2f, 0x84, 0x24, 0x40, 0xf9, 0xff, 0xff}}, /* vmaskmovpd xmmword ptr [esp-0x6c0],xmm2,xmm0 */
    {10, {0xc4, 0xe2, 0x69, 0x8c, 0x84, 0x24, 0x00, 0xf9, 0xff, 0xff}}, /* vpmaskmovd xmm0,xmm2,xmmword ptr [esp-0x700] */
    {10, {0xc4, 0xe2, 0x69, 0x8e, 0x84, 0x24, 0x40, 0xf9, 0xff, 0xff}}, /* vpmaskmovd xmmword ptr [esp-0x6c0],xmm2,xmm0 */
    {10, {0xc4, 0xe2, 0xe9, 0x8c, 0x84, 0x24, 0x00, 0xf9, 0xff, 0xff}}, /* vpmaskmovq xmm0,xmm2,xmmword ptr [esp-0x700] */
    {10, {0xc4, 0xe2, 0xe9, 0x8e, 0x84, 0x24, 0x40, 0xf9, 0xff, 0xff}}, /* vpmaskmovq xmmword ptr [esp-0x6c0],xmm2,xmm0 */
    {7, {0xc4, 0xe2, 0x69, 0x90, 0x44, 0x8b, 0x40}}, /* vpgatherdd xmm0,[ebx+xmm1*4+0x40],xmm2 */
    {7, {0xc4, 0xe2, 0xe9, 0x90, 0x44, 0xcb, 0x40}}, /* vpgatherdq xmm0,[ebx+xmm1*8+0x40],xmm2 */
    {7, {0xc4, 0xe2, 0x69, 0x91, 0x44, 0x4b, 0x40}}, /* vpgatherqd xmm0,[ebx+xmm1*2+0x40],xmm2 */
    {7, {0xc4, 0xe2, 0xe9, 0x91, 0x44, 0xcb, 0x40}}, /* vpgatherqq xmm0,[ebx+xmm1*8+0x40],xmm2 */
    {7, {0xc4, 0xe2, 0x69, 0x92, 0x44, 0x8b, 0x40}}, /* vgatherdps xmm0,[ebx+xmm1*4+0x40],xmm2 */
    {7, {0xc4, 0xe2, 0xe9, 0x92, 0x44, 0xcb, 0x40}}, /* vgatherdpd xmm0,[ebx+xmm1*8+0x40],xmm2 */
    {7, {0xc4, 0xe2, 0x69, 0x93, 0x44, 0x8b, 0x40}}, /* vgatherqps xmm0,[ebx+xmm1*4+0x40],xmm2 */
    {7, {0xc4, 0xe2, 0xe9, 0x93, 0x44, 0x4b, 0x40}}, /* vgatherqpd xmm0,[ebx+xmm1*2+0x40],xmm2 */
};
C_ASSERT(ARRAYSIZE(vex_images) == FIRST_AVX - FIRST_VEX);
static int vex128, fault_profile;
static void *initial_xstate;
static UINT32 xstate_bytes;

/* These three fixed save/destroy/restore programs use only [ESP+constant]
   inside the worker's private data page (ESP=DATA+0xc00). Their request
   bitmap is always 7; XRSTOR only reads the image just saved by this VP.
   None of the following encoding parameters comes from the wire. */
static size_t save_image(uint8_t *image,unsigned which) {
    size_t n=0;
#define BYTE_(v) do { require(n < 1024, "save fixture overflow"); image[n++]=(uint8_t)((v) & 255u); } while(0)
#define DWORD_(v) do { uint32_t val_=(uint32_t)(v); for(unsigned bi_=0;bi_<4;bi_++) BYTE_(val_>>(8*bi_)); } while(0)
#define MEM_(reg,where) do { int off_=(where); if(off_>=-128 && off_<=127) { BYTE_(0x44+8*(reg)); BYTE_(0x24); BYTE_(off_); } else { BYTE_(0x84+8*(reg)); BYTE_(0x24); DWORD_(off_); } } while(0)
#define MOVD_(at,v) do { BYTE_(0xc7); MEM_(0,at); DWORD_(v); } while(0)
#define MOVW_(at,v) do { BYTE_(0x66); BYTE_(0xc7); MEM_(0,at); BYTE_(v); BYTE_((v)>>8); } while(0)
#define AE_(reg,at) do { BYTE_(0x0f); BYTE_(0xae); MEM_(reg,at); } while(0)
#define FLD_(at) do { BYTE_(0xdd); MEM_(0,at); } while(0)
#define VMOV_(i,at) do { BYTE_(0xc5); BYTE_(0xfc); BYTE_(0x10); MEM_(i,at); } while(0)
#define FNINIT_() do { BYTE_(0xdb); BYTE_(0xe3); } while(0)
#define REQUEST_() do { BYTE_(0xb8); DWORD_(7); BYTE_(0xba); DWORD_(0); } while(0)
    require(which < 3,"unknown save fixture");
    const int extended=which!=0;
    if(extended) {
        for(int i=0;i<8;i++) VMOV_(i,-0x800+32*i);
        MOVW_(-0x520,0xf7f); BYTE_(0xd9); MEM_(5,-0x520);
    }
    for(int i=0;i<8;i++) FLD_((i&1)?-0x6e0:-0x700);
    for(int pass=0;pass<2;pass++) {
        const int area=pass?(extended?-0x1c0:-0x300):-0x500;
        if(extended) {
            if(!pass) MOVD_(area+24,0x1fa0);
            for(int j=512;j<576;j+=4) MOVD_(area+j,0);
            REQUEST_(); BYTE_(0x0f); BYTE_(which==2?0xc7:0xae); MEM_(4,area);
        } else AE_(0,area);
        MOVD_(area+8,0); MOVD_(area+12,0); MOVD_(area+20,0);
        if(!extended) for(int j=416;j<512;j+=4) MOVD_(area+j,0);
        if(!pass) {
            FNINIT_();
            if(extended) {
                for(int j=0;j<3;j++) FLD_(-0x6e0);
                MOVD_(-0x518,0x1f90); AE_(2,-0x518);
                for(int i=0;i<8;i++) VMOV_(i,-0x700+32*i);
                REQUEST_(); AE_(5,area);
            } else AE_(1,area);
        }
    }
    if(extended) {
        AE_(3,-0x510); BYTE_(0xd9); MEM_(6,-0x600);
        for(int j=2;j<=10;j+=4) MOVW_(-0x600+j,0);
        for(int j=12;j<=24;j+=4) MOVD_(-0x600+j,0);
    }
#undef REQUEST_
#undef FNINIT_
#undef VMOV_
#undef FLD_
#undef AE_
#undef MOVW_
#undef MOVD_
#undef MEM_
#undef DWORD_
#undef BYTE_
    return n;
}

// Build the complete catalogue before reading any requests.
static void build_images(void) {
    DWORD old;
    code = VirtualAlloc(NULL, FORM_COUNT * PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    data = VirtualAlloc(NULL, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    require(code != NULL && data != NULL, "VirtualAlloc");
    for (unsigned i = 0; i < FORM_COUNT; i++) {
        uint8_t *image = code + i * PAGE;
        memset(image, 0xcc, PAGE);
        size_t n;
        if (i < ARRAYSIZE(ops)) {
            memcpy(image, precision53, sizeof(precision53));
            n = sizeof(precision53);
            memcpy(image + n, load_ba, sizeof(load_ba));
            n += sizeof(load_ba);
            memcpy(image + n, ops[i], 2);
            n += 2;
            if (ops[i][0] == 0xdc) {
                image[n++] = 0xdd;
                image[n++] = 0xd8;
            }
            memcpy(image + n, suffix, sizeof(suffix));
            n += sizeof(suffix);
        } else if (i < FIRST_MOVBE) {
            unsigned k = i - (unsigned)ARRAYSIZE(ops);
            memcpy(image, shape, sizeof(shape));
            n = sizeof(shape);
            if (counter_ops[k] == 0xe0 || counter_ops[k] == 0xe1) {
                image[n++] = 0x39; // cmp eax, ebx
                image[n++] = 0xd8;
            }
            if (k % 2)
                image[n++] = 0x67;
            image[n++] = counter_ops[k];
            image[n++] = 7; // taken skips fall-through marker plus jump
            memcpy(image + n, arms, sizeof(arms));
            n += sizeof(arms);
        } else if (i < FIRST_ARITH) {
            unsigned k = i - (unsigned)FIRST_MOVBE;
            n = 0;
            if (k < 2)
                image[n++] = 0x66;
            image[n++] = 0x0f;
            image[n++] = 0x38;
            image[n++] = movbe_opcode[k];
            memcpy(image + n, movbe_address, sizeof(movbe_address));
            n += sizeof(movbe_address);
        } else if (i < FIRST_JCC) {
            unsigned k = i - (unsigned)FIRST_ARITH;
            n = arith[k].length;
            require(n > 0 && n <= sizeof(arith[k].bytes), "invalid arithmetic fixture length");
            memcpy(image, arith[k].bytes, n);
        } else if (i < FIRST_CMOV) {
            unsigned k = i - (unsigned)FIRST_JCC;
            n = 0;
            image[n++] = 0x39; // cmp eax, ebx
            image[n++] = 0xd8;
            if (k % 2) {
                image[n++] = 0x0f;
                image[n++] = (uint8_t)(0x80 + k / 2);
                image[n++] = 7; // rel32 to taken marker
                memset(image + n, 0, 3);
                n += 3;
            } else {
                image[n++] = (uint8_t)(0x70 + k / 2);
                image[n++] = 7;
            }
            memcpy(image + n, arms, sizeof(arms));
            n += sizeof(arms);
        } else if (i < FIRST_SET) {
            unsigned k = i - (unsigned)FIRST_CMOV;
            n = 0;
            if (!(k % 2))
                image[n++] = 0x66;
            image[n++] = 0x0f;
            image[n++] = (uint8_t)(0x40 + cc_by_name[k / 2]);
            image[n++] = 0xd8; // (e)bx, (e)ax
        } else if (i < FORM_SALC) {
            unsigned k = i - (unsigned)FIRST_SET;
            n = 0;
            image[n++] = 0x0f;
            image[n++] = (uint8_t)(0x90 + cc_by_name[k]);
            image[n++] = 0xc3; // bl
        } else if (i == FORM_SALC) {
            image[0] = 0xd6; // SALC: AL follows incoming CF; no flags written
            n = 1;
        } else if (i < FIRST_DOUBLE) {
            unsigned k = i - (unsigned)FIRST_SHIFT;
            unsigned width = k % 3, count = k / 3 % 3;
            n = 0;
            if (width == 1)
                image[n++] = 0x66;
            image[n++] = (uint8_t)(group2_opcode[count] + (width != 0));
            image[n++] = (uint8_t)(0xc3 | (group2_ext[k / 9] << 3)); // BL/BX/EBX
            if (count == 2)
                image[n++] = 37;
        } else if (i < FIRST_X87_MEM) {
            unsigned k = i - (unsigned)FIRST_DOUBLE;
            n = double_shift[k].len;
            require(n > 0 && n <= sizeof(double_shift[k].bytes), "invalid double shift fixture length");
            memcpy(image, double_shift[k].bytes, n);
        } else if (i < FIRST_FCMOV) {
            n = x87_numeric_image(image, i);
            require(n > 0 && n <= 48, "x87 fixture too long");
        } else if (i < FIRST_X87_IO) {
            // Fixed FCMOVcc followed by the same condition's Jcc marker.
            static const uint8_t cc[] = {2,3,4,5,6,7,10,11};
            unsigned k = i - (unsigned)FIRST_FCMOV;
            n = 0;
            image[n++] = 0x39; image[n++] = 0xd8; // CMP EAX, EBX
            n += x87_slot(image+n, 0xdd, 0, 0x20); // FLD B, FLD A
            n += x87_slot(image+n, 0xdd, 0, 0x00);
            image[n++] = (uint8_t)(0xda + k % 2);
            image[n++] = (uint8_t)(0xc1 + 8 * (k / 2)); // ST(0), ST(1)
            n += x87_slot(image+n, 0xdd, 3, 0x40); // FSTP A', FSTP B'
            n += x87_slot(image+n, 0xdd, 3, 0x50);
            image[n++] = (uint8_t)(0x70 + cc[k]); image[n++] = 7;
            memcpy(image+n, arms, sizeof(arms));
            n += sizeof(arms);
            require(n <= 48, "FCMOV fixture too long");
        } else if (i < FIRST_X87_ENV) {
            n = x87_io_image(image, i);
        } else if (i < FIRST_STACK) {
            n = x87_env_image(image, i);
        } else if (i < FIRST_SCALAR) {
            n = stack_image(image, i);
        } else if (i < MXCSR_FORM) {
            unsigned k = i - FIRST_SCALAR;
            n = scalar_images[k].length;
            require(n > 0 && n <= sizeof(scalar_images[k].bytes), "invalid scalar fixture size");
            memcpy(image, scalar_images[k].bytes, n);
        } else if (i == MXCSR_FORM) {
            /* Store a valid constant MXCSR, load it, then expose its value in
               the original output slot. Neither operand is supplied by input. */
            static const uint8_t bytes[] = {
                0xc7,0x84,0x24,0x20,0xf9,0xff,0xff,0xb5,0x1f,0,0,
                0x0f,0xae,0x94,0x24,0x20,0xf9,0xff,0xff,
                0x0f,0xae,0x9c,0x24,0x40,0xf9,0xff,0xff
            };
            n = sizeof(bytes);
            memcpy(image, bytes, n);
        } else if (i < FIRST_FINAL) {
            unsigned k = i - FIRST_STRING;
            const StringShape *string_form = &string_shapes[k / 3];
            unsigned width = k % 3; /* byte, word, dword */
            n = 0;
            if (string_form->prefix) image[n++] = string_form->prefix;
            if (width == 1) image[n++] = 0x66;
            image[n++] = string_form->byte_opcode + (width != 0);
        } else if (i < FIRST_FINAL + FINAL_FENCES) {
            image[0] = 0x0f;
            image[1] = 0xae;
            image[2] = (uint8_t)(0xe8 + i - FIRST_FINAL);
            n = 3;
        } else if (i < FIRST_SEG_PUSH) {
            unsigned k = i - FIRST_FINAL - FINAL_FENCES;
            n = final_scalar[k].length;
            require(n > 0 && n <= sizeof(final_scalar[k].bytes), "invalid final scalar length");
            memcpy(image, final_scalar[k].bytes, n);
        } else if (i < FIRST_VEX) {
            /* CS, SS, DS, ES, FS, GS, first dword then word. */
            static const uint8_t opcode[] = {0x0e, 0x16, 0x1e, 0x06, 0xa0, 0xa8};
            unsigned k = i - FIRST_SEG_PUSH;
            unsigned segment = k % ARRAYSIZE(opcode);
            n = 0;
            if (k >= ARRAYSIZE(opcode)) image[n++] = 0x66;
            if (segment >= 4) image[n++] = 0x0f;
            image[n++] = opcode[segment];
        } else if (i < FIRST_AVX) {
            unsigned k = i - FIRST_VEX;
            n = vex_images[k].n;
            require(n > 0 && n <= sizeof(vex_images[k].bytes), "invalid VEX fixture");
            memcpy(image, vex_images[k].bytes, n);
        } else if (i < FIRST_UPPER_WITNESS) {
            static const uint8_t bytes[][6] = {
                {0xc4,0xe1,0x31,0xef,0xc2}, {0xc4,0xe3,0x71,0x4c,0xc2,0x90},
                {0xc5,0xf8,0x77}, {0xc5,0xfc,0x77}
            };
            static const uint8_t lens[] = {5,6,3,3};
            n = lens[i - FIRST_AVX]; memcpy(image, bytes[i - FIRST_AVX], n);
        } else if (i < FIRST_POP_FLAGS) {
            /* Seed each upper half from the next register's low half. After NOP,
               VZEROUPPER or VZEROALL, store all eight upper halves into the
               private window. The protocol also observes all eight low halves. */
            n = 0;
            for (unsigned j = 0; j < 8; j++) {
                image[n++] = 0xc4; image[n++] = 0xe3;
                image[n++] = (uint8_t)(0x7d - 8*j); image[n++] = 0x18;
                image[n++] = (uint8_t)(0xc0 + j*8 + (j+1)%8); image[n++] = 1;
            }
            if (i == FIRST_UPPER_WITNESS) image[n++] = 0x90;
            else { image[n++] = 0xc5; image[n++] = i == FIRST_UPPER_WITNESS+1 ? 0xf8 : 0xfc; image[n++] = 0x77; }
            for (unsigned j = 0; j < 8; j++) {
                /* vextractf128 [esp-0x600 + j*16], ymmJ, 1 */
                int32_t disp = -0x600 + (int32_t)j*16;
                image[n++] = 0xc4; image[n++] = 0xe3; image[n++] = 0x7d; image[n++] = 0x19;
                image[n++] = (uint8_t)(0x84 + 8*j); image[n++] = 0x24;
                memcpy(image+n,&disp,sizeof(disp)); n+=sizeof(disp); image[n++] = 1;
            }
        } else if (i < FIRST_NEAR) {
            /* The popped flags images come from embedded immediates, never the request. */
            static const uint8_t images[][7] = {
                {0x68,0x02,0x30,0x00,0x00,0x9d,0x9c},
                {0x68,0xd7,0x38,0x00,0x00,0x9d,0x9c},
                {0x66,0x68,0x02,0x30,0x66,0x9d,0x9c}
            };
            n = sizeof(images[0]); memcpy(image, images[i - FIRST_POP_FLAGS], n);
        } else if (i < FIRST_SAVE) {
            /* No branch target comes from a request. Indirect forms derive
               it from their own return address; RET consumes an address
               deposited by the same immutable sequence, on the private page. */
#define CALL_PC 0xe8,0,0,0,0,0x58
#define SCRUB_RET 0xc7,0x44,0x24,0xfc,0,0,0,0
            static const struct { uint8_t n, bytes[39]; } images[] = {
                {15,{0xe9,5,0,0,0,0xbf,0x4e,0,0,0,0xbf,0x7a,0,0,0}},
                {23,{CALL_PC,SCRUB_RET,0x05,16,0,0,0,0xff,0xe0,0x31,0xc0}},
                {34,{CALL_PC,SCRUB_RET,0x05,28,0,0,0,0xff,0xd0,SCRUB_RET,0x31,0xc0,0xeb,1,0xc3}},
                {39,{CALL_PC,SCRUB_RET,0x05,31,0,0,0,0xff,0xd0,0x83,0xec,4,SCRUB_RET,0x31,0xc0,0xeb,3,0xc2,4,0}}
            };
#undef SCRUB_RET
#undef CALL_PC
            unsigned k = i - FIRST_NEAR;
            n = images[k].n; memcpy(image,images[k].bytes,n);
        } else if (i<FIRST_MASK) n=save_image(image,i-FIRST_SAVE);
        else if(i<FIRST_FAULT) {
            // Fixed MASM encodings: VPCMPEQB k1,{x,y}mm2,{x,y}mm1;
            // VPXORQ {x,y}mm0{k1},{x,y}mm3,{x,y}mm4. No address operands.
            static const uint8_t bytes[][12]={
              {0x62,0xf1,0x6d,0x08,0x74,0xc9,0x62,0xf1,0xe5,0x09,0xef,0xc4},
              {0x62,0xf1,0x6d,0x28,0x74,0xc9,0x62,0xf1,0xe5,0x29,0xef,0xc4}
            };
            n=sizeof(bytes[0]); memcpy(image,bytes[i-FIRST_MASK],n);
        } else if (i < WORD_AND) {
            static const uint8_t subjects[][2]={{0x0f,0x0b},{0xcf,0},{0x66,0xcf}};
            n=i==FIRST_FAULT+1?1:2;memcpy(image,subjects[i-FIRST_FAULT],n);
        } else if (i < CACHE_FLUSH) {
            // Fixed AND AX,0xfddf: the accumulator form, not the ModRM alias.
            static const uint8_t word_and[]={0x66,0x25,0xdf,0xfd};
            n=sizeof(word_and); memcpy(image,word_and,n);
        } else {
            // Fixed CLFLUSH/CLFLUSHOPT byte ptr [esp-0x6e0], inside the window.
            static const uint8_t flush[][9]={
              {0x0f,0xae,0xbc,0x24,0x20,0xf9,0xff,0xff},
              {0x66,0x0f,0xae,0xbc,0x24,0x20,0xf9,0xff,0xff}
            };
            n=i==CACHE_FLUSH?8:9; memcpy(image,flush[i-CACHE_FLUSH],n);
        }
        lengths[i] = (uint32_t)n;
        image[n++] = 0x0f;
        image[n] = 0xa2; // intercepted CPUID, never retired
    }
    require(VirtualProtect(code, FORM_COUNT * PAGE, PAGE_READONLY, &old), "code read-only");
}

static void setup_vp(void) {
    WHV_REGISTER_NAME names[] = {WHvX64RegisterCr0, WHvX64RegisterCr4, WHvX64RegisterEfer,
                                 WHvX64RegisterCs,  WHvX64RegisterSs,  WHvX64RegisterDs,
                                 WHvX64RegisterEs,  WHvX64RegisterFs,  WHvX64RegisterGs};
    WHV_REGISTER_VALUE values[ARRAYSIZE(names)] = {0};
    values[0].Reg64 = 0x31;  // PE, ET, NE; no paging, task switch or FPU emulation.
    values[1].Reg64 = vex128 ? 0x40600 : 0x600; // OSFXSR and OSXMMEXCPT, no long mode.
    for (unsigned i = 3; i < ARRAYSIZE(names); i++) {
        WHV_X64_SEGMENT_REGISTER *s = &values[i].Segment;
        s->Selector = (uint16_t)(0x11b + (i - 3) * 0x108); /* six distinct ring-three selectors */
        s->Attributes = (uint16_t)(i == 3 ? 0xc0fb : 0xc0f3); // present, DPL 3, 32-bit, flat
        s->Limit = UINT32_MAX;
    }
    CHECK(WHvSetVirtualProcessorRegisters(part, 0, names, ARRAYSIZE(names), values));
    if (vex128) {
        WHV_REGISTER_NAME name = WHvX64RegisterXCr0;
        WHV_REGISTER_VALUE x = {0}, seen = {0};
        x.Reg64 = vex128 == 3 ? 0xe7u : 7u; /* add opmask/ZMM state only for the two fixed EVEX rows */
        CHECK(WHvSetVirtualProcessorRegisters(part, 0, &name, 1, &x));
        CHECK(WHvGetVirtualProcessorRegisters(part, 0, &name, 1, &seen));
        require(seen.Reg64 == x.Reg64, "vector XCR0 mismatch");
        /* Opaque reset image of this new VP. Never transfer XSAVE bytes
           supplied by a caller or assume vendor-specific component offsets. */
        const UINT32 cap = 65536;
        initial_xstate = VirtualAlloc(NULL, cap, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        require(initial_xstate != NULL, "VEX XSAVE reset buffer");
        CHECK(WHvGetVirtualProcessorState(part, 0, WHvVirtualProcessorStateTypeXsaveState,
                                          initial_xstate, cap, &xstate_bytes));
        require(xstate_bytes > 0 && xstate_bytes <= cap, "VEX XSAVE reset length");
    }
}

enum { GPRS = 0, IP = 8, FL, XMMS, XSTATUS = XMMS + 8, FSTATUS, FPS, REG_COUNT = FPS + 8 };
static const WHV_REGISTER_NAME rn[REG_COUNT] = {WHvX64RegisterRax,
                                                WHvX64RegisterRcx,
                                                WHvX64RegisterRdx,
                                                WHvX64RegisterRbx,
                                                WHvX64RegisterRsp,
                                                WHvX64RegisterRbp,
                                                WHvX64RegisterRsi,
                                                WHvX64RegisterRdi,
                                                WHvX64RegisterRip,
                                                WHvX64RegisterRflags,
                                                WHvX64RegisterXmm0,
                                                WHvX64RegisterXmm1,
                                                WHvX64RegisterXmm2,
                                                WHvX64RegisterXmm3,
                                                WHvX64RegisterXmm4,
                                                WHvX64RegisterXmm5,
                                                WHvX64RegisterXmm6,
                                                WHvX64RegisterXmm7,
                                                WHvX64RegisterXmmControlStatus,
                                                WHvX64RegisterFpControlStatus,
                                                WHvX64RegisterFpMmx0,
                                                WHvX64RegisterFpMmx1,
                                                WHvX64RegisterFpMmx2,
                                                WHvX64RegisterFpMmx3,
                                                WHvX64RegisterFpMmx4,
                                                WHvX64RegisterFpMmx5,
                                                WHvX64RegisterFpMmx6,
                                                WHvX64RegisterFpMmx7};

/* Only the eight fixed VSIB cases have data-dependent addresses. The
   original generator puts every enabled index in [0,255]; a disabled lane
   adds exactly one unmapped guest page divided by the fixed scale. */
static void check_vsib(const Request *q, unsigned k) {
    static const struct { uint8_t elem, index, lanes, scale; } spec[] = {
        {4,4,4,4}, {8,4,2,8}, {4,8,2,2}, {8,8,2,8},
        {4,4,4,4}, {8,4,2,8}, {4,8,2,4}, {8,8,2,2}
    };
    require(k < ARRAYSIZE(spec) && q->gpr[3] == DATA + PAGE - WINDOW, "invalid gather base");
    for (unsigned i = 0; i < spec[k].lanes; i++) {
        unsigned w = spec[k].elem, v = spec[k].index;
        unsigned active = q->xmm[2][(i+1)*w-1] >> 7;
        uint64_t index = 0;
        memcpy(&index, &q->xmm[1][i*v], v);
        require((index & ~UINT64_C(255)) == (active ? 0 : PAGE / spec[k].scale),
                "invalid gather lane");
    }
}

static void observe(const Request *q, Reply *o,uint32_t exception[3]) {
    uint32_t f = q->form;
    require(f < FORM_COUNT && q->gpr[4] == DATA + 0xc00 && (q->flags & ~0xcd5u) == 0x202u &&
                (q->mxcsr & ~0x603fu) == 0x1f80u,
            "invalid form or state");
    const int want_vector = (f >= FIRST_MASK && f < FIRST_FAULT) ? 3 :
                            ((f > FIRST_SAVE && f < FIRST_MASK) || (f >= FIRST_AVX && f < FIRST_POP_FLAGS)) ? 1 :
                            (f >= FIRST_VEX && f < FIRST_AVX) ? 2 : 0;
    require(vex128 == want_vector, "invalid vector profile");
    require(fault_profile == (f>=FIRST_FAULT && f<WORD_AND), "fault profile/subject mismatch");
    if (fault_profile && f>FIRST_FAULT) {
        /* Only the original invalid null-CS frames: no other selector can
           reach IRET. The VP owns its stack; zero CS cannot load any target. */
        const unsigned off=0xc00-(PAGE-WINDOW)+(f==FIRST_FAULT+1?4u:2u);
        uint16_t cs; memcpy(&cs,q->window+off,sizeof cs);
        require(cs==0,"IRET requires original null CS");
    }
    if (f >= FIRST_VEX + 31 && f < FIRST_AVX) check_vsib(q, f - (FIRST_VEX + 31));
    if (vex128) {
        CHECK(WHvSetVirtualProcessorState(part, 0, WHvVirtualProcessorStateTypeXsaveState,
                                          initial_xstate, xstate_bytes));
    }
    if (f == FINAL_XLAT)
        require(q->gpr[3] == DATA + 0x500, "invalid XLAT base");
    if (f >= FIRST_STRING && f < FIRST_FINAL) {
        const StringShape *string_form = &string_shapes[(f - FIRST_STRING) / 3];
        /* The original generator's maxima are 24 iterations, four bytes
           each. These fixed starts fit the window in either direction. */
        require((!string_form->prefix || q->gpr[1] <= 24) &&
                (!string_form->src || q->gpr[6] == DATA + 0x500) &&
                (!string_form->dst || q->gpr[7] == DATA + 0x700), "invalid string window or count");
    }
    if (mapped != f) {
        if (mapped < FORM_COUNT)
            CHECK(WHvUnmapGpaRange(part, CODE, PAGE));
        CHECK(WHvMapGpaRange(part, code + f * PAGE, CODE, PAGE,
                             WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagExecute));
        mapped = f;
    }
    memset(data, 0, sizeof(zero_prefix));
    memcpy(data + sizeof(zero_prefix), q->window, WINDOW);
    WHV_REGISTER_VALUE v[REG_COUNT] = {0}, seen[REG_COUNT];
    for (unsigned i = 0; i < 8; i++) {
        v[GPRS + i].Reg64 = q->gpr[i];
        memcpy(&v[XMMS + i].Reg128, q->xmm[i], 16);
    }
    v[IP].Reg64 = CODE;
    v[FL].Reg64 = q->flags;
    v[XSTATUS].XmmControlStatus.XmmStatusControl = q->mxcsr;
    v[XSTATUS].XmmControlStatus.XmmStatusControlMask = 0xffbf;
    v[FSTATUS].FpControlStatus.FpControl = 0x37f; // FNINIT: no sticky flags, all tags empty
    CHECK(WHvSetVirtualProcessorRegisters(part, 0, rn, REG_COUNT, v));
    CHECK(WHvGetVirtualProcessorRegisters(part, 0, rn, REG_COUNT, seen));
    for (unsigned i = 0; i < 8; i++)
        require(seen[i].Reg64 == q->gpr[i] && memcmp(&seen[XMMS + i].Reg128, q->xmm[i], 16) == 0,
                "input register mismatch");
    require(seen[IP].Reg64 == CODE && seen[FL].Reg64 == q->flags &&
                seen[XSTATUS].XmmControlStatus.XmmStatusControl == q->mxcsr &&
                seen[FSTATUS].FpControlStatus.FpControl == 0x37f &&
                !seen[FSTATUS].FpControlStatus.FpStatus && !seen[FSTATUS].FpControlStatus.FpTag,
            "input execution state mismatch");
    WHV_RUN_VP_EXIT_CONTEXT ex;
    CHECK(WHvRunVirtualProcessor(part, 0, &ex, sizeof(ex)));
    if (ex.ExitReason != (fault_profile?WHvRunVpExitReasonException:WHvRunVpExitReasonX64Cpuid) ||
        ex.VpContext.Rip != (fault_profile?CODE:CODE+lengths[f]) ||
        ex.VpContext.ExecutionState.Cpl != 3 || !ex.VpContext.ExecutionState.Cr0Pe ||
        ex.VpContext.ExecutionState.EferLma || !ex.VpContext.Cs.Default || ex.VpContext.Cs.Long ||
        ex.VpContext.Cs.Base != 0) {
        fprintf(stderr, "unexpected exit=0x%x RIP=0x%llx CS=%x state=%x\n", (unsigned)ex.ExitReason,
                (unsigned long long)ex.VpContext.Rip, ex.VpContext.Cs.Attributes,
                ex.VpContext.ExecutionState.AsUINT16);
        exit(5);
    }
    CHECK(WHvGetVirtualProcessorRegisters(part, 0, rn, REG_COUNT, seen));
    if(fault_profile) {
        const WHV_VP_EXCEPTION_CONTEXT *trap=&ex.VpException;
        const int gp=f!=FIRST_FAULT;
        require(trap->ExceptionType==(gp?13:6) && trap->ExceptionInfo.ErrorCodeValid==(unsigned)gp &&
                (!gp || trap->ErrorCode==0), "unexpected architectural exception");
        exception[0]=trap->ExceptionType;
        exception[1]=trap->ExceptionInfo.ErrorCodeValid;
        exception[2]=gp?trap->ErrorCode:0;
        require(!memcmp(data+sizeof(zero_prefix),q->window,WINDOW),"invalid subject changed its frame");
    }
    require(seen[IP].Reg64 == ex.VpContext.Rip, "register/exit RIP mismatch");
    require(!memcmp(data, zero_prefix, sizeof(zero_prefix)), "write outside original window");
    o->magic = MAGIC;
    o->id = q->id;
    o->form = f;
    o->rip = (uint32_t)seen[IP].Reg64;
    for (unsigned i = 0; i < 8; i++) {
        require(seen[i].Reg64 <= UINT32_MAX, "unexpected high GPR bits");
        o->gpr[i] = (uint32_t)seen[i].Reg64;
        memcpy(o->xmm[i], &seen[XMMS + i].Reg128, 16);
    }
    o->flags = (uint32_t)seen[FL].Reg64;
    o->mxcsr = seen[XSTATUS].XmmControlStatus.XmmStatusControl;
    memcpy(o->window, data + sizeof(zero_prefix), WINDOW);
    o->length = lengths[f];
    memcpy(o->bytes, code + f * PAGE, o->length);
}

// Delay imports let a Windows installation without WHP start this executable
// and report unavailability. Never interpret a broken *installed* DLL as absent.
static HMODULE load_system_whp(void) {
    static const wchar_t name[] = L"WinHvPlatform.dll";
    HMODULE module = LoadLibraryExW(name, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module) {
        DWORD why = GetLastError();
        if (why == ERROR_MOD_NOT_FOUND) {
            wchar_t path[MAX_PATH];
            UINT n = GetSystemDirectoryW(path, ARRAYSIZE(path));
            require(n > 0 && n < ARRAYSIZE(path) - ARRAYSIZE(name), "system directory");
            path[n++] = L'\\';
            memcpy(path + n, name, sizeof(name));
            if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES &&
                GetLastError() == ERROR_FILE_NOT_FOUND)
                return NULL;
        }
        check(HRESULT_FROM_WIN32(why), "LoadLibraryExW(WinHvPlatform)");
    }
    return module;
}

int main(int argc, char **argv) {
    vex128 = argc != 2 ? 0 : !strcmp(argv[1], "--evex-mask") ? 3 : !strcmp(argv[1], "--avx2") ? 2 : !strcmp(argv[1], "--avx");
    fault_profile = argc==2 && !strcmp(argv[1],"--fixed-faults");
    require(argc == 1 || vex128 || fault_profile, "unknown worker profile");
    HMODULE module = load_system_whp();
    if (!module)
        return 77;
    BOOL present = FALSE;
    UINT32 written = 0;
    CHECK(
        WHvGetCapability(WHvCapabilityCodeHypervisorPresent, &present, sizeof(present), &written));
    require(written == sizeof(present), "invalid capability length");
    if (!present)
        return 77;
    require(_setmode(_fileno(stdin), _O_BINARY) >= 0 && _setmode(_fileno(stdout), _O_BINARY) >= 0,
            "binary streams");
    if (vex128) {
        WHV_PROCESSOR_XSAVE_FEATURES features = {0};
        CHECK(WHvGetCapability(WHvCapabilityCodeProcessorXsaveFeatures, &features,
                               sizeof(features), &written));
        require(written == sizeof(features) && features.XsaveSupport &&
                features.AvxSupport && (vex128 != 2 || features.Avx2Support) &&
                (vex128 != 3 || (features.Avx512Support && features.Avx512BWSupport && features.Avx512VLSupport)), "WHP vector profile unavailable");
    }
    CHECK(WHvCreatePartition(&part));
    UINT32 one = 1;
    WHV_EXTENDED_VM_EXITS exits = {0};
    exits.X64CpuidExit = 1; exits.ExceptionExit=fault_profile!=0;
    CHECK(WHvSetPartitionProperty(part, WHvPartitionPropertyCodeProcessorCount, &one, sizeof(one)));
    CHECK(WHvSetPartitionProperty(part, WHvPartitionPropertyCodeExtendedVmExits, &exits,
                                  sizeof(exits)));
    if(fault_profile) {
        const UINT64 bitmap=(1u<<6)|(1u<<13);
        CHECK(WHvSetPartitionProperty(part,WHvPartitionPropertyCodeExceptionExitBitmap,&bitmap,sizeof bitmap));
    }
    CHECK(WHvSetupPartition(part));
    build_images();
    CHECK(WHvMapGpaRange(part, data, DATA, PAGE, WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite));
    CHECK(WHvCreateVirtualProcessor(part, 0, 0));
    setup_vp();
    const uint32_t hello[] = {MAGIC, 17, FORM_COUNT};
    emit(hello, sizeof(hello));
    uint32_t rows = 0;
    Request q;
    for (;;) {
        size_t got = fread(&q, 1, sizeof(q), stdin);
        if (!got && feof(stdin) && !ferror(stdin))
            break;
        require(got == sizeof(q) && rows < MAX_ROWS && q.magic == MAGIC && q.id == rows, "bad row");
        Reply o = {0};
        uint32_t exception[3]={0};
        observe(&q, &o, exception);
        /* Short rows retain the original 256-byte instruction field. */
        const size_t field=(q.form>=FIRST_SAVE && q.form<FIRST_MASK)?sizeof(o.bytes):256u;
        emit(&o, FIELD_OFFSET(Reply,bytes)+field);
        if(fault_profile) emit(exception,sizeof(exception));
        ++rows;
    }
    CHECK(WHvDeleteVirtualProcessor(part, 0));
    if (mapped < FORM_COUNT)
        CHECK(WHvUnmapGpaRange(part, CODE, PAGE));
    CHECK(WHvUnmapGpaRange(part, DATA, PAGE));
    CHECK(WHvDeletePartition(part));
    require(VirtualFree(code, 0, MEM_RELEASE) && VirtualFree(data, 0, MEM_RELEASE),
            "release pages");
    if (initial_xstate) require(VirtualFree(initial_xstate, 0, MEM_RELEASE), "release XSAVE reset buffer");
    require(FreeLibrary(module), "release WHP library");
    const uint32_t footer[] = {MAGIC, rows};
    emit(footer, sizeof(footer));
    return 0;
}
