/* Owned HOST-26300 fixture, assembled at test time by clang's x64 COFF
 * assembler through cxx_fixture::Target::CLANG_GNU_X64. No system bytes.
 *
 * Entry-relative instruction offsets and executed state:
 *   0 push rbx                 ; caller's RBX at entry_rsp - 8
 *   1 sub rsp, 32             ; body RSP = entry_rsp - 40
 *   5 nop; 6 nop              ; two ordinary body PCs
 *   7 add rsp, 32; 11 pop rbx ; epilogue RSP becomes entry_rsp
 *  12 f2 e9 rel32             ; BND JMP to a separate function
 *  18 end                    ; the six-byte terminator ends the function
 *
 * The .seh directives describe the actual push/allocation. Emitting the
 * owned jump opcode explicitly prevents an assembler relaxing it to EB.
 * The rel32 expression is relocated/resolved by the assembler and linker.
 */
__asm__(
    ".text\n"
    ".p2align 4\n"
    ".globl rdex_bnd_epilogue\n"
    ".def rdex_bnd_epilogue; .scl 2; .type 32; .endef\n"
    ".seh_proc rdex_bnd_epilogue\n"
    "rdex_bnd_epilogue:\n"
    "pushq %rbx\n"
    ".seh_pushreg %rbx\n"
    "subq $32, %rsp\n"
    ".seh_stackalloc 32\n"
    ".seh_endprologue\n"
    "nop\n"
    "nop\n"
    "addq $32, %rsp\n"
    "popq %rbx\n"
    ".byte 0xf2, 0xe9\n"
    ".long rdex_bnd_target - . - 4\n"
    ".seh_endproc\n"
    ".p2align 4\n"
    ".globl rdex_bnd_target\n"
    ".def rdex_bnd_target; .scl 2; .type 32; .endef\n"
    ".seh_proc rdex_bnd_target\n"
    "rdex_bnd_target:\n"
    ".seh_endprologue\n"
    "retq\n"
    ".seh_endproc\n"
);

/* Same owned no-CRT entrypoint as itanium_rtti.cpp. The fixture builder
 * invokes clang++; retain the C linker name for either input language. */
#ifdef __cplusplus
extern "C"
#endif
int __stdcall DllMainCRTStartup(void* module, unsigned long reason, void* reserved) {
    return 1;
}
