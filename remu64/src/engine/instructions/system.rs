use super::x87::{MXCSR_MASK, X87_LEGACY_CONTROL_AREA, X87_LEGACY_REGISTER_AREA, XMM_REGISTERS};
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use crate::{HookManager, Register};
use iced_x86::{Instruction, OpKind, Register as IcedRegister};

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    pub(crate) fn execute_cpuid(&mut self, _inst: &Instruction) -> Result<()> {
        // CPUID: CPU Identification
        // Input: EAX = function number, ECX = sub-function (for some functions)
        // Output: EAX, EBX, ECX, EDX with CPU information

        let function = self.engine.cpu.read_reg(Register::RAX) as u32;
        let sub_function = self.engine.cpu.read_reg(Register::RCX) as u32;

        let (eax, ebx, ecx, edx) = match function {
            // Basic CPUID Information
            0x00 => {
                // Maximum input value for basic CPUID information
                // Vendor ID string, EBX:EDX:ECX order per the real CPUID
                // convention (e.g. "GenuineIntel" = EBX "Genu" EDX "ineI"
                // ECX "ntel"). "RemuEmulator" — an honest, real-format
                // vendor ID rather than the previous "AMDEmu64Rust", which
                // (besides being a joke string) had EDX/ECX swapped
                // relative to how hardware actually orders the chunks.
                (
                    0x16,       // Maximum supported standard level
                    0x756d6552, // "Remu"
                    0x726f7461, // "ator"
                    0x6c756d45, // "Emul"
                )
            }
            // Processor Info and Feature Bits
            0x01 => {
                // EAX: Version Information (Family, Model, Stepping)
                // EBX: Brand Index, CLFLUSH line size, Max IDs, Initial APIC ID
                // ECX/EDX: Feature flags
                //
                // These used to be hardcoded real-CPU bitmasks claiming ~20
                // features (AVX, SSE4.1/4.2, FMA, AES-NI, ...) this engine did
                // not dispatch *at the time*. Each of those four has since
                // landed and each waited for its own bit, which is the process
                // working rather than a reason to stop naming them. The
                // concrete failure mode: MSVC's CRT
                // startup (`__isa_available_init`) checks OSXSAVE+AVX here
                // and then unconditionally executes XGETBV, which used to
                // have nowhere to dispatch to.
                //
                // The rule these words follow: a bit that promises an
                // *instruction* stays clear until `engine.rs`'s `Mnemonic`
                // match dispatches it, because detection-based code that
                // believes the bit then dies on an unsupported instruction.
                // Bits that promise only a *capability* no user-mode
                // instruction can observe (PAE, MTRR, PGE, APIC, ...) are
                // left alone — nothing executes them. `engine.rs`'s match is
                // the source of truth, and `tests/cpuid_honesty_test.rs`
                // enforces the rule in both directions: every set bit needs a
                // row in its table, every instruction a set bit promises has
                // to survive being executed, and every bit cleared here has
                // to *stay* unimplemented until someone turns it back on.
                //
                // ECX — cleared relative to a real CPU's word:
                //   bit 26 XSAVE — XSAVE/XRSTOR have no dispatch arm. Only
                //     XGETBV (which OSXSAVE, bit 27, is what actually
                //     promises), XSAVEC64 and XRSTOR64 do, and leaf 0x0D —
                //     which is how software sizes the save area — answers
                //     zeros, so a believer would XSAVE into a 0-byte buffer.
                //     Turn it back on with XSAVE/XRSTOR *and* leaf 0x0D.
                // Left set: SSE3, PCLMULQDQ, SSSE3, FMA, CMPXCHG16B, SSE4.1,
                // SSE4.2, POPCNT, AES, OSXSAVE and AVX.
                //
                //   bit 25 AES — set by P1.8b, the last piece of P1.8, and not
                //     before all six of its instructions dispatched:
                //     `AESENC`, `AESENCLAST`, `AESDEC`, `AESDECLAST`, `AESIMC`
                //     and `AESKEYGENASSIST`. Like PCLMULQDQ below, this bit
                //     promises two encodings of each — the legacy form and,
                //     because CPUID.1:ECX.AVX is also set, the VEX.128 form —
                //     and all twelve arms landed together. The **256-bit**
                //     forms are a different bit: CPUID.(07H,0):ECX bit 9,
                //     below. See engine/instructions/aes.rs.
                //
                //   bit 1 PCLMULQDQ — set by P1.8, and, like FMA and SSE3
                //     below, not before the instruction it promises
                //     dispatched. This bit is the narrowest promise in the
                //     word: one mnemonic, `PCLMULQDQ xmm, xmm/m128, imm8`,
                //     plus — because CPUID.1:ECX.AVX is also set — its VEX.128
                //     form `VPCLMULQDQ xmm, xmm, xmm/m128, imm8`. Both
                //     dispatch; the 256-bit form is a *different* bit, and it
                //     is CPUID.(07H,0):ECX bit 10 below that promises it.
                //
                //   bit 12 FMA — set by P1.10, and, like SSE3 below, not
                //     before every instruction it promises dispatched. That
                //     is what decided the scope of the work rather than the
                //     other way round: FMA appears in shipped binaries as
                //     about sixteen encodings, but the bit promises all
                //     ninety-six, so implementing the sixteen and setting the
                //     bit would have been the exact dishonesty these words
                //     exist to prevent — and leaving the bit clear would have
                //     kept the whole family outside `isa_surface.expected`'s
                //     claimed set, where nothing measures it. The family is
                //     uniform enough for the other eighty to cost a table row
                //     each; see engine/instructions/fma.rs.
                //
                //   bit 0 SSE3 — set here for the first time, and only after
                //     all nine of its instructions had a dispatch arm:
                //     HADDPS/HADDPD/HSUBPS/HSUBPD, ADDSUBPS/ADDSUBPD and
                //     MOVDDUP/MOVSHDUP/MOVSLDUP. It was correctly clear before
                //     that, and the SSE3 row in tests/cpuid_honesty_test.rs is
                //     what keeps the two moving together from here.
                //
                // EDX — cleared relative to a real CPU's word:
                //   bit 5 MSR — RDMSR/WRMSR have no dispatch arm. Both are
                //     CPL0-only, so a user-mode believer #GPs on real
                //     hardware too; the bit is cleared because it is false,
                //     not because it is dangerous. Turn it back on with
                //     RDMSR/WRMSR (which need an MSR model).
                //   bit 11 SEP — SYSENTER/SYSEXIT have no dispatch arm, and
                //     this is the one that bites: on 32-bit Windows SYSENTER
                //     *is* the system-call gateway, so code that sees the bit
                //     takes the fast path and dies on it. Cleared, the
                //     fallback is `int 2Eh`, which does dispatch. Turn it
                //     back on with SYSENTER/SYSEXIT.
                //   bit 23 MMX — no MM registers/MMX dispatch anywhere (see
                //     tests/differential/main.rs's own note).
                (
                    0x000906EA,    // Version info
                    0x00040800,    // Brand/Cache info
                    0x1A983203,    // ECX
                    0xBF6BF3DFu32, // EDX
                )
            }
            // Cache and TLB Information
            0x02 => {
                // Return zeros for simplicity
                (0, 0, 0, 0)
            }
            // Extended Features
            0x07 if sub_function == 0 => {
                // EAX: Maximum sub-leaves
                // EBX, ECX, EDX: Extended feature flags
                // EBX keeps TSC_ADJUST, BMI1, AVX2, SMEP, BMI2, ERMS,
                // "deprecates FPU CS/DS", ADX, SMAP, CLFLUSHOPT, Processor
                // Trace and SHA.
                // AVX2 (bit 5) is now backed — the full VEX.256 integer roster
                // is implemented (see engine/instructions/avx2_integer.rs).
                // Still dropped, as none are dispatched: FSGSBASE, HLE/RTM,
                // INVPCID, MPX and RDSEED.
                //
                // Two bits joined this word in P1.9/P1.8b, each with its whole
                // family in the same change:
                //
                //   bit 19 ADX — `ADCX` and `ADOX`, in all four of their
                //     encodings. The broadest single finding left in the
                //     measured sample by value rather than by breadth: they
                //     are in 3 of 59 binaries, but 2,055 of the sites are in
                //     `bcryptprimitives.dll` alone, roughly four times all of
                //     AES and VAES there, because they are the bignum inner
                //     loop of every RSA and ECC routine in it. See
                //     `engine/instructions/arithmetic.rs`'s `execute_adx` for
                //     the flag discipline that is their entire reason to
                //     exist.
                //   bit 29 SHA — the seven SHA-1/SHA-256 round primitives, in
                //     `engine/instructions/sha.rs`. Set only because all seven
                //     dispatch *and* because this project's build host
                //     executes them, which is what lets
                //     `tests/differential/packed.rs` prove them against
                //     silicon rather than against a second reading of the
                //     manual.
                //
                // Of the bits that stay set, the instruction-promising ones are
                // BMI1, BMI2, AVX2, ERMS (REP MOVSB/STOSB), CLFLUSHOPT, ADX
                // and SHA, all dispatched. TSC_ADJUST (bit 1), SMEP (7),
                // "deprecates FPU CS/DS" (13), SMAP (20) and Processor Trace
                // (25) promise no instruction at all. TSC_ADJUST and Processor
                // Trace are reached only through MSRs, which CPUID.1:EDX.MSR
                // no longer advertises and `engine.rs` cannot execute — they
                // are inert rather than false, so they are left set; a
                // user-mode believer goes looking for an MSR interface, not
                // for an opcode.
                //
                // ECX was zero until P1.8, and now carries exactly two bits,
                // both of them the 256-bit half of a family whose 128-bit half
                // lives in CPUID.1:ECX:
                //
                //   bit 9 VAES — the **256-bit** AES rounds, `VAESENC`,
                //     `VAESENCLAST`, `VAESDEC` and `VAESDECLAST` on `ymm`.
                //     (`VAESIMC` and `VAESKEYGENASSIST` have no 256-bit form
                //     at all, so this bit does not promise one.) Separate from
                //     CPUID.1:ECX.AES for the same real reason bit 10 is
                //     separate from CPUID.1:ECX.PCLMULQDQ — hardware exists
                //     with the 128-bit forms and not these — so it is a
                //     separate claim, and it is set only because the YMM forms
                //     dispatch *and* because this project's build host
                //     executes them: `CPUID.(07H,0):ECX` bit 9 read back 1
                //     here and a real `vaesenc ymm` was assembled and run with
                //     unequal 128-bit lanes before the scope of the work was
                //     decided. That is what lets `tests/differential/aes.rs`
                //     prove the 256-bit forms against silicon rather than
                //     against a second reading of the manual. (With AVX-512
                //     the same bit would also promise the ZMM forms; remu64
                //     advertises no AVX-512, and `evex.rs` refuses a 512-bit
                //     operand before dispatch, so nothing here promises them.)
                //
                //   bit 10 VPCLMULQDQ — the **256-bit** carry-less multiply,
                //     `VPCLMULQDQ ymm, ymm, ymm/m256, imm8`. It is a separate
                //     bit from CPUID.1:ECX.PCLMULQDQ for a real reason —
                //     hardware exists that has the 128-bit forms and not this
                //     one — so setting it is a separate claim, and it is set
                //     here only because the YMM form dispatches *and* because
                //     this project's build host executes it, which is what
                //     lets `tests/differential/clmul.rs` prove it against
                //     silicon rather than against a second reading of the
                //     manual. (With AVX-512 the same bit would also promise
                //     the ZMM form; remu64 advertises no AVX-512, and
                //     `evex.rs` refuses a 512-bit operand before dispatch, so
                //     nothing here promises it.)
                (
                    0,          // Max sub-leaves
                    0x229823AA, // Extended features EBX
                    0x00000600, // Extended features ECX
                    0x00000000, // Extended features EDX
                )
            }
            // Extended CPUID Information
            0x80000000 => {
                // Maximum extended function supported
                (0x80000008u32, 0, 0, 0)
            }
            // Extended Processor Info and Feature Bits
            0x80000001 => {
                // Extended feature flags.
                //
                // ECX: LAHF/SAHF in 64-bit mode (bit 0), LZCNT/ABM (5) and
                // PREFETCHW (8) — LAHF, SAHF, LZCNT, POPCNT and PREFETCHW all
                // dispatch. (AMD's reading of bit 8 also covers plain PREFETCH,
                // which does not dispatch; Intel's, which this follows, is
                // PREFETCHW alone. PREFETCH is a hint, so a believer loses
                // nothing but the hint — but see cpuid_honesty_test.rs.)
                //
                // EDX: SYSCALL/SYSRET (bit 11), XD/NX (20), 1-GByte pages (26),
                // RDTSCP (27) and Long Mode (29). SYSCALL and RDTSCP dispatch;
                // SYSRET is CPL0-only and cannot appear in a user-mode trace.
                // NX, 1-GByte pages and Long Mode are paging/mode capabilities,
                // not instructions.
                (
                    0,          // Reserved
                    0,          // Reserved
                    0x00000121, // Extended feature flags ECX
                    0x2C100800, // Extended feature flags EDX
                )
            }
            // Processor Brand String (Part 1)
            0x80000002 => {
                // "AMD64 Emulator  "
                (0x34444d41, 0x6d452036, 0x74616c75, 0x2020726f)
            }
            // Processor Brand String (Part 2)
            0x80000003 => {
                // "in Pure Rust    "
                (0x50206e69, 0x20657275, 0x74737552, 0x20202020)
            }
            // Processor Brand String (Part 3)
            0x80000004 => {
                // "                "
                (0x20202020, 0x20202020, 0x20202020, 0x20202020)
            }
            _ => {
                // Unknown function, return zeros
                (0, 0, 0, 0)
            }
        };

        // CPUID writes EAX/EBX/ECX/EDX, and in 64-bit mode any write to a
        // 32-bit register name architecturally zero-extends into the full
        // 64-bit register — writing through the 32-bit register name (rather
        // than OR-ing into the old RAX/RBX/RCX/RDX) is what gets that for
        // free; see `CpuState::try_write_reg`'s EAX/EBX/ECX/EDX arms.
        self.engine.cpu.write_reg(Register::EAX, eax as u64);
        self.engine.cpu.write_reg(Register::EBX, ebx as u64);
        self.engine.cpu.write_reg(Register::ECX, ecx as u64);
        self.engine.cpu.write_reg(Register::EDX, edx as u64);

        Ok(())
    }

    /// XGETBV: read an extended control register (XCR) into EDX:EAX.
    ///
    /// CPUID.1:ECX advertises OSXSAVE (bit 27) and AVX (bit 28), and MSVC's
    /// CRT startup (`__isa_available_init`) checks exactly that pair and then
    /// unconditionally runs XGETBV — unprivileged, so it needs no CPL check,
    /// unlike XSETBV which is CPL0-only and essentially never appears in a
    /// user-mode trace, which is why only this half is implemented.
    ///
    /// ECX selects the XCR; only XCR0 (ECX=0) is architecturally defined here,
    /// so any other index is the real #GP a real CPU raises for an
    /// unsupported/reserved index, not a made-up answer. XCR0 itself is fixed
    /// at x87 | SSE | AVX (bits 0-2), matching the AVX support CPUID.1:ECX
    /// advertises: an OS that had enabled AVX state would report exactly this.
    pub(crate) fn execute_xgetbv(&mut self, _inst: &Instruction) -> Result<()> {
        let xcr = self.engine.cpu.read_reg(Register::RCX) as u32;
        if xcr != 0 {
            return Err(EmulatorError::FaultsInUserMode(format!(
                "XGETBV with unsupported XCR index {xcr} (#GP)"
            )));
        }

        // x87 (bit 0) | SSE (bit 1) | AVX (bit 2)
        let xcr0: u64 = 0x7;
        let rax =
            (self.engine.cpu.read_reg(Register::RAX) & 0xFFFFFFFF00000000) | (xcr0 & 0xFFFFFFFF);
        let rdx = (self.engine.cpu.read_reg(Register::RDX) & 0xFFFFFFFF00000000) | (xcr0 >> 32);

        self.engine.cpu.write_reg(Register::RAX, rax);
        self.engine.cpu.write_reg(Register::RDX, rdx);

        Ok(())
    }

    pub(crate) fn execute_rdtsc(&mut self, _inst: &Instruction) -> Result<()> {
        // RDTSC: Read Time-Stamp Counter
        // Returns the current value of the processor's time-stamp counter in EDX:EAX

        // Reads an emulated counter, NOT the host clock. This used to
        // return `SystemTime::now()` in nanoseconds, which made any trace
        // that branches on the TSC nondeterministic — the same input took
        // a different path run to run. It also reported implausibly huge
        // deltas between consecutive reads, which is exactly what an
        // anti-debug timing check treats as "being single-stepped".
        // See `CpuState::tsc` / `TSC_TICKS_PER_READ`.
        let tsc = self.engine.cpu.tsc;
        self.engine.cpu.tsc = tsc.wrapping_add(crate::cpu::TSC_TICKS_PER_READ);

        // Split into EDX:EAX (high:low 32-bit parts)
        let eax = tsc as u32 as u64;
        let edx = (tsc >> 32) as u32 as u64;

        // Write through the 32-bit register names so the write
        // zero-extends into the full 64-bit register, as it architecturally
        // must in 64-bit mode — see the matching CPUID fix above.
        self.engine.cpu.write_reg(Register::EAX, eax);
        self.engine.cpu.write_reg(Register::EDX, edx);

        Ok(())
    }

    pub(crate) fn execute_rdtscp(&mut self, _inst: &Instruction) -> Result<()> {
        // RDTSCP: Read Time-Stamp Counter and Processor ID
        // Like RDTSC but also returns processor ID in ECX

        // First do the same as RDTSC
        self.execute_rdtsc(_inst)?;

        // Additionally, set ECX to processor ID (we'll use 0 for simplicity).
        // Zero-extend via the 32-bit register name, same as EAX/EDX above.
        self.engine.cpu.write_reg(Register::ECX, 0u64);

        Ok(())
    }

    pub(crate) fn execute_int(&mut self, inst: &Instruction) -> Result<()> {
        // INT: Software Interrupt
        let intno = self.read_operand(inst, 0)?;

        // Call interrupt hook
        self.hooks.on_interrupt(self.engine, intno, inst.len())?;

        // In a real system, this would trigger an interrupt handler
        // For emulation, we just call the hook and continue
        // The hook implementation can decide what to do (e.g., emulate syscalls)

        Ok(())
    }

    pub(crate) fn execute_int3(&mut self, inst: &Instruction) -> Result<()> {
        // INT3: Breakpoint (single-byte INT 3)
        // Call interrupt hook with interrupt number 3
        self.hooks.on_interrupt(self.engine, 3, inst.len())?;

        // INT3 is typically used for debugging breakpoints
        // The debugger/hook can decide how to handle it

        Ok(())
    }

    pub(crate) fn execute_syscall(&mut self, inst: &Instruction) -> Result<()> {
        // SYSCALL: Fast System Call
        // In x86-64, SYSCALL is used for system calls instead of INT 0x80

        // Save return address (next instruction) in RCX
        let return_addr = inst.next_ip();
        self.engine.cpu.write_reg(Register::RCX, return_addr);

        // Save RFLAGS in R11 (masked according to IA32_FMASK MSR, but we'll save all for simplicity)
        let rflags = self.engine.cpu.rflags.bits();
        self.engine.cpu.write_reg(Register::R11, rflags);

        // The syscall number is typically in RAX, parameters in RDI, RSI, RDX, R10, R8, R9
        // Call the interrupt hook with a special interrupt number for SYSCALL (e.g., 0x80 for Linux compatibility)
        // The actual syscall number is in RAX, so the hook can read it from there
        self.hooks.on_interrupt(self.engine, 0x80, inst.len())?;

        // Note: The actual kernel entry point would be loaded from MSR registers
        // For emulation purposes, the hook handles the syscall and we continue

        Ok(())
    }

    pub(crate) fn execute_mfence(&mut self, _inst: &Instruction) -> Result<()> {
        // MFENCE: Memory Fence
        // Serializes all load and store operations that occurred prior to the MFENCE instruction
        // In emulation, this is essentially a no-op since we're single-threaded
        // But for completeness, we could flush any pending memory operations here

        // In a real CPU, this ensures:
        // - All loads and stores before the fence are globally visible before any after
        // - Used for strong memory ordering guarantees

        Ok(())
    }

    pub(crate) fn execute_sfence(&mut self, _inst: &Instruction) -> Result<()> {
        // SFENCE: Store Fence
        // Serializes all store operations that occurred prior to the SFENCE instruction
        // Stores before SFENCE are guaranteed to be globally visible before stores after

        // In emulation, this is a no-op since we execute instructions sequentially
        // In real hardware, ensures store ordering for weakly-ordered memory types

        Ok(())
    }

    pub(crate) fn execute_lfence(&mut self, _inst: &Instruction) -> Result<()> {
        // LFENCE: Load Fence
        // Serializes all load operations that occurred prior to the LFENCE instruction
        // Loads before LFENCE are guaranteed to be globally visible before loads after

        // In emulation, this is a no-op since we execute instructions sequentially
        // In real hardware, ensures load ordering and can prevent speculative execution

        Ok(())
    }

    pub(crate) fn execute_clflush(&mut self, inst: &Instruction) -> Result<()> {
        // CLFLUSH: Cache Line Flush
        // Flushes the cache line containing the linear address from all levels of the processor cache hierarchy
        // CLFLUSHOPT is an optimized version but functionally the same for emulation

        // In real hardware, this instruction:
        // 1. Invalidates the cache line from all processor caches
        // 2. Writes back modified data to memory if the cache line is dirty
        // 3. Does not affect the TLBs

        // Get the memory address to flush
        // CLFLUSH takes a memory operand (m8)
        if inst.op_count() != 1 {
            return Err(EmulatorError::InvalidArgument(
                "CLFLUSH requires exactly one operand".to_string(),
            ));
        }

        // Calculate the effective address
        let _address = match inst.op_kind(0) {
            OpKind::Memory => {
                // Calculate effective address from memory operand
                let mut addr;
                if inst.memory_base() == IcedRegister::RIP {
                    // RIP-relative addressing
                    addr = inst.memory_displacement64();
                } else {
                    // Standard addressing: disp + base + index*scale
                    addr = inst.memory_displacement64();
                    if inst.memory_base() != IcedRegister::None {
                        let base_reg = self.convert_register(inst.memory_base())?;
                        addr = addr.wrapping_add(self.engine.cpu.try_read_reg(base_reg)?);
                    }
                    if inst.memory_index() != IcedRegister::None {
                        let index_reg = self.convert_register(inst.memory_index())?;
                        let index_value = self.engine.cpu.try_read_reg(index_reg)?;
                        let scale = inst.memory_index_scale() as u64;
                        addr = addr.wrapping_add(index_value.wrapping_mul(scale));
                    }
                }
                addr
            }
            _ => return Err(EmulatorError::InvalidOperand),
        };

        // In emulation, we don't have actual CPU caches to flush
        // This is effectively a no-op for correctness of execution
        // Real implementations would interact with the cache subsystem here

        // CLFLUSH does not affect RFLAGS
        Ok(())
    }

    pub(crate) fn execute_fnstcw(&mut self, inst: &Instruction) -> Result<()> {
        // FNSTCW: Store x87 FPU Control Word
        // Stores the current value of the FPU control word to the specified memory location
        // Format: FNSTCW m16

        if inst.op_count() != 1 {
            return Err(EmulatorError::UnsupportedInstruction(
                "FNSTCW requires exactly 1 operand".to_string(),
            ));
        }

        match inst.op_kind(0) {
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 0)?;

                let fpu_control_word = self.engine.cpu.fpu.control_word;

                // Store as 16-bit value
                self.write_memory_sized(addr, fpu_control_word as u64, 2)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(
                "FNSTCW requires memory operand".to_string(),
            )),
        }
    }

    pub(crate) fn execute_ldmxcsr(&mut self, inst: &Instruction) -> Result<()> {
        // LDMXCSR m32: load the SSE control/status register from memory.
        // Keep only the bits MXCSR_MASK reports as implemented; the reserved
        // upper bits are held at zero (a real CPU #GPs if any is set, but a
        // functional emulator has no reason to fault a benign nonzero-reserved
        // image). It is the same constant FXSAVE and XSAVEC64 write at offset
        // 28, so what this engine reports and what it accepts cannot drift
        // apart.
        if inst.op_count() != 1 || inst.op_kind(0) != OpKind::Memory {
            return Err(EmulatorError::UnsupportedInstruction(
                "LDMXCSR requires a single memory operand".to_string(),
            ));
        }
        let addr = self.calculate_memory_address(inst, 0)?;
        let value = self.read_memory_32(addr)?;
        self.engine.cpu.mxcsr = value & MXCSR_MASK;
        Ok(())
    }

    pub(crate) fn execute_stmxcsr(&mut self, inst: &Instruction) -> Result<()> {
        // STMXCSR: Store SSE Control and Status Register (MXCSR)
        // Stores the current value of the MXCSR register to the specified memory location
        // Format: STMXCSR m32

        if inst.op_count() != 1 {
            return Err(EmulatorError::UnsupportedInstruction(
                "STMXCSR requires exactly 1 operand".to_string(),
            ));
        }

        match inst.op_kind(0) {
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 0)?;
                // Store the live MXCSR (bits: 0-5 exception flags, 6 DAZ,
                // 7-12 masks, 13-14 rounding control, 15 FTZ).
                let mxcsr_value = self.engine.cpu.mxcsr;
                self.write_memory_sized(addr, mxcsr_value as u64, 4)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(
                "STMXCSR requires memory operand".to_string(),
            )),
        }
    }

    pub(crate) fn execute_rdsspq(&mut self, inst: &Instruction) -> Result<()> {
        // RDSSPQ: Read Shadow Stack Pointer (64-bit)
        // CET (Control-flow Enforcement Technology) instruction
        // Reads the current shadow stack pointer and stores it in the destination register
        // Format: RDSSPQ reg64

        if inst.op_count() != 1 {
            return Err(EmulatorError::UnsupportedInstruction(
                "RDSSPQ requires exactly 1 operand".to_string(),
            ));
        }

        match inst.op_kind(0) {
            OpKind::Register => {
                let dst_reg = self.convert_register(inst.op_register(0))?;

                // In emulation, we don't have a real shadow stack
                // For compatibility, we'll return a reasonable dummy value
                // Typically this would be close to but separate from the main stack
                let rsp = self.engine.cpu.read_reg(Register::RSP);
                let shadow_stack_ptr = rsp.wrapping_add(0x10000); // Offset from main stack

                self.engine.cpu.try_write_reg(dst_reg, shadow_stack_ptr)?;
                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(
                "RDSSPQ requires register operand".to_string(),
            )),
        }
    }

    pub(crate) fn execute_endbr64(&mut self, _inst: &Instruction) -> Result<()> {
        // ENDBR64: End Branch 64-bit
        // CET (Control-flow Enforcement Technology) instruction
        // This is a landing pad instruction for indirect branches and calls
        // In emulation, this is effectively a no-op since we don't enforce CET
        // The instruction serves as a valid target for indirect control flow transfers

        // No registers or flags are affected by this instruction
        // It simply marks a valid landing point for indirect jumps/calls

        Ok(())
    }

    pub(crate) fn execute_kmovd(&mut self, inst: &Instruction) -> Result<()> {
        // KMOVD: Move 32-bit mask register value
        // Format: KMOVD r32, k
        //         KMOVD k, r32
        //         KMOVD k, m32
        //         KMOVD m32, k

        if inst.op_count() != 2 {
            return Err(EmulatorError::UnsupportedInstruction(
                "KMOVD requires exactly 2 operands".to_string(),
            ));
        }

        // Determine direction based on operand types
        match (inst.op_kind(0), inst.op_kind(1)) {
            // KMOVD r32, k - Move from mask register to general register
            (OpKind::Register, OpKind::Register) => {
                let dst_iced_reg = inst.op_register(0);
                let src_iced_reg = inst.op_register(1);

                // Check if source is mask register and destination is general register
                if src_iced_reg.is_k() {
                    let src_reg = self.convert_register(src_iced_reg)?;
                    let dst_reg = self.convert_register(dst_iced_reg)?;

                    // Read from mask register (K0-K7)
                    let mask_value = self.engine.cpu.try_read_reg(src_reg)?;

                    // Write to general register (only lower 32 bits for KMOVD)
                    // Zero-extend to 64 bits for 64-bit registers
                    let value_32 = (mask_value & 0xFFFFFFFF) as u32;
                    self.engine.cpu.try_write_reg(dst_reg, value_32 as u64)?;
                } else if dst_iced_reg.is_k() {
                    // KMOVD k, r32 - Move from general register to mask register
                    let dst_reg = self.convert_register(dst_iced_reg)?;
                    let src_reg = self.convert_register(src_iced_reg)?;

                    // Read from general register (only lower 32 bits)
                    let src_value = self.engine.cpu.try_read_reg(src_reg)?;
                    let value_32 = (src_value & 0xFFFFFFFF) as u32;

                    // Write to mask register
                    self.engine.cpu.try_write_reg(dst_reg, value_32 as u64)?;
                } else {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "KMOVD requires one operand to be a mask register".to_string(),
                    ));
                }
            }
            // KMOVD k, m32 - Move from memory to mask register
            (OpKind::Register, OpKind::Memory) => {
                let dst_iced_reg = inst.op_register(0);
                if !dst_iced_reg.is_k() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "KMOVD destination must be a mask register for memory source".to_string(),
                    ));
                }

                let dst_reg = self.convert_register(dst_iced_reg)?;
                let addr = self.calculate_memory_address(inst, 1)?;

                // Read 32-bit value from memory
                let value = self.read_memory_32(addr)? as u64;

                // Write to mask register
                self.engine.cpu.try_write_reg(dst_reg, value)?;
            }
            // KMOVD m32, k - Move from mask register to memory
            (OpKind::Memory, OpKind::Register) => {
                let src_iced_reg = inst.op_register(1);
                if !src_iced_reg.is_k() {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "KMOVD source must be a mask register for memory destination".to_string(),
                    ));
                }

                let src_reg = self.convert_register(src_iced_reg)?;
                let addr = self.calculate_memory_address(inst, 0)?;

                // Read from mask register (only lower 32 bits)
                let mask_value = self.engine.cpu.try_read_reg(src_reg)?;
                let value_32 = (mask_value & 0xFFFFFFFF) as u32;

                // Write to memory
                self.write_memory_sized(addr, value_32 as u64, 4)?;
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Unsupported KMOVD operand combination".to_string(),
                ));
            }
        }

        Ok(())
    }

    /// XSAVEC64: save the state components EDX:EAX asks for, in the compacted
    /// format. Components 0 (x87) and 1 (SSE) live in the **legacy region**,
    /// the first 512 bytes, which is laid out identically in the standard and
    /// the compacted forms — compaction only rearranges the extended region
    /// from offset 576 on, which this engine writes nothing into. So the
    /// offsets below are `FXSAVE`'s, and are right for `XSAVEC` too.
    ///
    /// # Why the differential oracle does not cover this
    ///
    /// The oracle runs the same encoding on the host and compares registers,
    /// flags and the scratch-stack window, and a 576-byte area does fit in
    /// that window — but four fields of the image cannot agree, by
    /// construction rather than by accident:
    ///
    /// * **XSTATE_BV and XCOMP_BV** are computed on the host from XCR0 and
    ///   XINUSE. This engine models neither: it reports every component it was
    ///   asked for as present, where the host reports `RFBM & XINUSE` and
    ///   masks RFBM by XCR0 first.
    /// * **FIP/FDP/FOP** are the host's real x87 instruction and data
    ///   pointers, inside the oracle's own JIT stub. This engine tracks none
    ///   of the three and writes zeros.
    /// * **MXCSR_MASK** is whatever the executing processor reports; this
    ///   engine writes a fixed constant, measured on one host (see
    ///   [`MXCSR_MASK`]), which another processor is entitled to disagree with.
    /// * **The ST slots** are 80-bit on the host and `f64` here — exact for a
    ///   value loaded by `FLD m64fp`, not for one the FPU computed (see
    ///   `FpuState::st_regs`).
    ///
    /// Masking all four out would leave an oracle case that agrees precisely
    /// where this engine already fabricates. `tests/xsave_state_test.rs`
    /// covers both directions hand-written instead, against `FpuState` and the
    /// bytes `FXSAVE` writes. Real coverage here needs an XCR0/XINUSE model —
    /// P1.14 — not another test.
    pub(crate) fn execute_xsavec64(&mut self, inst: &Instruction) -> Result<()> {
        match inst.op_kind(0) {
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 0)?;

                // Read the request mask from EDX:EAX
                let eax = self.engine.cpu.read_reg(Register::RAX) as u32;
                let edx = self.engine.cpu.read_reg(Register::RDX) as u32;
                let requested_features = ((edx as u64) << 32) | (eax as u64);

                // XSAVE area layout:
                // Bytes 0-1: FCW (FPU Control Word)
                // Bytes 2-3: FSW (FPU Status Word)
                // Byte 4: FTW (FPU Tag Word - abridged)
                // Byte 5: Reserved
                // Bytes 6-7: FOP (FPU Opcode)
                // Bytes 8-15: FPU IP (Instruction Pointer)
                // Bytes 16-23: FPU DP (Data Pointer)
                // Bytes 24-27: MXCSR
                // Bytes 28-31: MXCSR_MASK
                // Bytes 32-159: ST0-ST7 / MM0-MM7 (x87/MMX registers, 16 bytes each)
                // Bytes 160-415: XMM0-XMM15 (16 bytes each)
                // Bytes 416-511: Reserved
                // Bytes 512-519: XSTATE_BV (which state components are present)
                // Bytes 520-527: XCOMP_BV (compaction vector, bit 63 = compaction mode)
                // Bytes 528-575: Reserved header space

                // For XSAVEC, the compaction bit (bit 63 of XCOMP_BV) is always set
                // State components requested via EDX:EAX are saved

                // Track which components we actually save
                let mut xstate_bv: u64 = 0;

                // Component 0: x87 FPU state — FCW/FSW/FTW/FOP/FIP/FDP at
                // 0-23 and the eight ST slots at 32-159.
                //
                // These are the bytes FXSAVE writes there, produced by the
                // same code (`store_x87_legacy_state`), because they are one
                // layout and two implementations of one layout drift: this
                // handler used to hold the second one, and wrote a constant
                // 0x037F control word, a zero status word, a tag byte saying
                // "all empty" whatever the stack held, and no ST registers at
                // all.
                if requested_features & 1 != 0 {
                    let mut image = [0u8; 512];
                    self.store_x87_legacy_state(&mut image);

                    // Two writes rather than one: the eight bytes between the
                    // ranges are MXCSR and MXCSR_MASK, which belong to
                    // component 1. A request for component 0 alone must not
                    // touch them — that is the whole point of a component
                    // mask, and it is what a naive "just call FXSAVE" would
                    // get wrong.
                    self.mem_write_with_hooks(addr, &image[X87_LEGACY_CONTROL_AREA])?;
                    self.mem_write_with_hooks(
                        addr + X87_LEGACY_REGISTER_AREA.start as u64,
                        &image[X87_LEGACY_REGISTER_AREA],
                    )?;

                    xstate_bv |= 1;
                }

                // Component 1: SSE state (MXCSR and XMM registers)
                if requested_features & 2 != 0 {
                    // Save the live MXCSR at offset 24.
                    let mxcsr = self.engine.cpu.mxcsr;
                    self.write_memory_sized(addr + 24, mxcsr as u64, 4)?;

                    // Save MXCSR_MASK at offset 28 — the same constant
                    // FXSAVE writes to the same four bytes of the same layout.
                    // It used to be a second literal here, and it disagreed.
                    self.write_memory_sized(addr + 28, MXCSR_MASK as u64, 4)?;

                    // Save XMM0-XMM15 at offsets 160-415 (16 bytes each)
                    for (i, xmm_reg) in XMM_REGISTERS.into_iter().enumerate() {
                        let xmm_value = self.engine.cpu.try_read_xmm(xmm_reg)?;
                        let xmm_addr = addr + 160 + (i as u64 * 16);
                        self.write_memory_128(xmm_addr, xmm_value)?;
                    }

                    xstate_bv |= 2;
                }

                // Component 2 (YMM_Hi128) and above are neither saved nor
                // refused: a request for one is dropped, and the header then
                // says that component was in its initial state. That is a
                // claim this engine cannot back — the upper halves of the YMM
                // registers are real state here — and it is left standing
                // only because fixing it means modelling XCR0 and the
                // compacted extended region (P1.14), not because it is right.

                // Write XSAVE header (bytes 512-575)
                // XSTATE_BV at offset 512 (8 bytes) - indicates which components are present
                self.write_memory_sized(addr + 512, xstate_bv, 8)?;

                // XCOMP_BV at offset 520 (8 bytes) - compaction vector
                // Bit 63 = 1 indicates compacted format (XSAVEC)
                // Lower bits indicate which components are in the compacted area
                let xcomp_bv: u64 = (1u64 << 63) | xstate_bv;
                self.write_memory_sized(addr + 520, xcomp_bv, 8)?;

                // Reserved bytes 528-575 should be cleared
                for i in 0..6 {
                    self.write_memory_sized(addr + 528 + (i * 8), 0, 8)?;
                }

                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(
                "XSAVEC64 requires memory operand".to_string(),
            )),
        }
    }

    pub(crate) fn execute_xrstor64(&mut self, inst: &Instruction) -> Result<()> {
        // XRSTOR64: Restore Processor Extended States (64-bit)
        // Restores state components specified by EDX:EAX from memory
        // Format: XRSTOR64 mem

        match inst.op_kind(0) {
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 0)?;

                // Read the request mask from EDX:EAX
                let eax = self.engine.cpu.read_reg(Register::RAX) as u32;
                let edx = self.engine.cpu.read_reg(Register::RDX) as u32;
                let requested_features = ((edx as u64) << 32) | (eax as u64);

                // Read XSTATE_BV from header to see which components are actually present
                let xstate_bv = self.read_memory_64(addr + 512)?;

                // Component 0: x87 FPU state.
                //
                // This used to be an empty block whose comment said the engine
                // "doesn't track full x87 state". It does — `CpuState::fpu` —
                // so the block silently threw away everything XSAVEC64 had
                // saved, and a guest that saved and restored around a call
                // lost its whole FPU stack with no error to show for it.
                if requested_features & 1 != 0 {
                    if xstate_bv & 1 != 0 {
                        // Only the two ranges component 0 owns: the eight
                        // bytes skipped between them are MXCSR and
                        // MXCSR_MASK, which an x87-only restore must not read
                        // and must not apply.
                        let mut image = [0u8; 512];
                        self.mem_read_with_hooks(addr, &mut image[X87_LEGACY_CONTROL_AREA])?;
                        self.mem_read_with_hooks(
                            addr + X87_LEGACY_REGISTER_AREA.start as u64,
                            &mut image[X87_LEGACY_REGISTER_AREA],
                        )?;
                        self.load_x87_legacy_state(&image);
                    } else {
                        // Requested, but the header says the component is not
                        // in the image: per the SDM the component is loaded
                        // with its initial configuration, not left alone.
                        // Real images take this path — XSAVEC clears the
                        // XSTATE_BV bit of any component that was already in
                        // its initial state.
                        self.initialize_x87_state();
                    }
                }

                // Component 1: SSE state (MXCSR and XMM registers)
                //
                // This only ever restores component 1 (the legacy XMM save
                // area) — component 2 (AVX/YMM_Hi128) isn't modeled here. Per
                // the SDM, XRSTOR leaves YMM_Hi128 unmodified when component 2
                // isn't part of the restore, so component 1 alone must use
                // the preserving (legacy) XMM write, exactly like FXRSTOR.
                if requested_features & 2 != 0 {
                    if xstate_bv & 2 != 0 {
                        // Restore MXCSR from offset 24 (defined bits only).
                        let mxcsr = self.read_memory_32(addr + 24)?;
                        self.engine.cpu.mxcsr = mxcsr & MXCSR_MASK;

                        // Restore XMM0-XMM15 from offsets 160-415 (16 bytes each)
                        for (i, xmm_reg) in XMM_REGISTERS.into_iter().enumerate() {
                            let xmm_addr = addr + 160 + (i as u64 * 16);
                            let xmm_value = self.read_memory_128(xmm_addr)?;
                            self.engine.cpu.try_write_xmm_legacy(xmm_reg, xmm_value)?;
                        }
                    } else {
                        // The same initial-configuration rule as component 0:
                        // MXCSR back to 0x1F80 and every XMM register zeroed,
                        // through the legacy write so YMM_Hi128 is untouched.
                        self.engine.cpu.mxcsr = 0x1F80;
                        for xmm_reg in XMM_REGISTERS {
                            self.engine.cpu.try_write_xmm_legacy(xmm_reg, 0)?;
                        }
                    }
                }

                // Component 2 and above: a request for one is dropped rather
                // than refused, the mirror of the same gap in XSAVEC64. See
                // the note there.

                Ok(())
            }
            _ => Err(EmulatorError::UnsupportedInstruction(
                "XRSTOR64 requires memory operand".to_string(),
            )),
        }
    }
}
