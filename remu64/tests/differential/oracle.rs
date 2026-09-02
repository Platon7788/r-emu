//! The reference oracle: the host CPU itself.
//!
//! Every instruction under test is run twice — once by remu64, once by the
//! silicon this process is executing on — from the same input state, and the
//! resulting registers, flags and stack memory are compared.
//!
//! Using the CPU rather than a second software emulator is deliberate. A
//! reference emulator is only as good as *its* author's reading of the manual,
//! which is the same class of single-source-of-truth problem the oracle exists
//! to eliminate. The hardware is what the manual describes.
//!
//! ## How the stub works
//!
//! For each instruction we JIT a stub into an RWX page:
//!
//! 1. save the host's callee-saved registers and stack pointer to a fixed
//!    address (not a register — every register is about to be overwritten),
//!    and its non-volatile XMM6-XMM15 and its MXCSR alongside them,
//! 2. load MXCSR, then all 16 XMM registers, then RFLAGS — including DF, which
//!    a string operation reads as an input — then all 16 GPRs, from the input
//!    block,
//! 3. execute the instruction under test, byte-for-byte the same encoding
//!    remu64 is handed,
//! 4. capture RAX via the `mov moffs64, rax` form, which needs no scratch
//!    register, then the other 15 GPRs, then all 16 XMM registers, then MXCSR,
//!    then RFLAGS,
//! 5. restore the host context — MXCSR included — and return.
//!
//! Steps 2-4 use only MOV, MOVAPS, LDMXCSR/STMXCSR, PUSH/POP and the
//! instruction under test, none of which perturb the flags we are trying to
//! observe, and none of which read DF. The stub clears DF before returning,
//! since Rust's ABI requires it and the input state is entitled to have set it.
//!
//! ## Out of scope for this oracle
//!
//! - Instructions that fault (DIV by zero, #UD): a fault inside the stub takes
//!   the whole test process down, so faulting cases must be excluded by the
//!   generator rather than caught.
//! - Anything legal only outside 64-bit mode (AAA/AAS/DAA/DAS/AAM/AAD, and the
//!   32-bit forms of PUSHA/POPA/BOUND). See `main.rs` for what this leaves
//!   uncovered.
//! - RIP-relative operands: the instruction executes at a different address in
//!   each engine, so a RIP-relative displacement would not name the same byte.
//! - ZMM state: no EVEX support to compare against. YMM *is* transferred, but
//!   only for a stub compiled `wide` — see `compile` — so that a case which
//!   never asked for 256 bits keeps running through byte-for-byte the stub it
//!   always did.
//! - MMX state: not transferred, and nothing to transfer it for — remu64 has no
//!   MM registers.
//! - x87 state: not transferred either, but reachable all the same. The stub
//!   issues FNINIT, so both engines start from the same empty FPU, and the x87
//!   cases build the stack they need from the scratch page. See `x87.rs`.

use iced_x86::code_asm::*;
use std::ffi::c_void;

use super::state::{RFLAGS_BASE, STATE_FLAGS, X86State};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualAlloc(
        lp_address: *mut c_void,
        dw_size: usize,
        fl_allocation_type: u32,
        fl_protect: u32,
    ) -> *mut c_void;
    fn FlushInstructionCache(h_process: *mut c_void, base: *const c_void, size: usize) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
}

const MEM_COMMIT_RESERVE: u32 = 0x1000 | 0x2000;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;

const PAGE_SIZE: usize = 0x1000;

/// Two pages. The first is the one both engines share — inputs, outputs and the
/// scratch stack, and the only one remu64 maps. The second holds the XMM
/// transfer and host-save areas, which exist purely for the host stub: remu64
/// receives those values through its register API and never addresses them, so
/// putting them out of the mapped window keeps the shared page's layout, and the
/// stack window inside it, exactly as it was.
const DATA_SIZE: usize = 2 * PAGE_SIZE;

/// Where the search for a page below 4 GiB starts, and how far it runs.
///
/// Both of the oracle's pages are placed through it, for two independent
/// reasons that happen to want the same thing.
///
/// The **data** page: left to itself VirtualAlloc places it above 4 GiB in a
/// 64-bit process, and an address-size-32 string case names its buffers through
/// ESI/EDI, which zero-extend into the full address — a buffer above 4 GiB
/// cannot be named by one at all. Pinning the page low is what makes those cases
/// expressible.
///
/// The **code** page: a stub that leaves 64-bit mode comes back through a
/// compatibility-mode `retf`, which pops a **32-bit** offset. A return
/// trampoline above 4 GiB has no address such a `retf` can name, so the page
/// the stub is assembled into has to be low as well.
///
/// The search walks upward in allocation-granularity steps and takes the first
/// base that is free. Every test function builds its own `Harness`, and the
/// pages are never released, so a fixed shortlist of bases runs out; asking for
/// the next free one instead scales with however many cases the suite grows.
const LOW_SEARCH_START: usize = 0x2000_0000;
const LOW_SEARCH_END: usize = 0x8000_0000;
const ALLOC_GRANULARITY: usize = 0x1_0000;

// Offsets within the data page.
const OFF_IN: i32 = 0x000;
const OFF_OUT: i32 = 0x100;
const OFF_HOST: i32 = 0x200;
const OFF_SCRATCH: i32 = 0x280;
const OFF_RFLAGS: i32 = 0x80;

// Second page: 16-byte aligned, as MOVAPS requires.
const OFF_XMM_IN: i32 = 0x1000;
const OFF_XMM_OUT: i32 = 0x1100;
/// XMM6-XMM15 are non-volatile under the Windows x64 ABI, so the stub must give
/// them back exactly as it found them or it corrupts its own caller.
const OFF_HOST_XMM: i32 = 0x1200;
const HOST_XMM_FIRST: usize = 6;

// MXCSR decides how every SSE result is rounded, so it is transferred like a
// register rather than inherited from whatever the host process left behind.
// The host's own copy is saved and restored around the run for the same reason
// its callee-saved registers are.
const OFF_MXCSR_IN: i32 = 0x1300;
const OFF_MXCSR_OUT: i32 = 0x1304;
const OFF_HOST_MXCSR: i32 = 0x1308;

// The 256-bit transfer areas, used only by a stub compiled `wide`. They are
// separate from the XMM ones rather than replacing them so that a case that
// does not ask for AVX runs through byte-for-byte the same stub it always did.
const OFF_YMM_IN: i32 = 0x1400;
const OFF_YMM_OUT: i32 = 0x1600;
/// The low half of XMM6-XMM15 is non-volatile under the Windows x64 ABI; the
/// upper halves of every YMM are volatile. Saving and restoring all 256 bits of
/// YMM6-YMM15 covers the requirement without needing to distinguish.
const OFF_HOST_YMM: i32 = 0x1800;

/// Window of the data page that both engines treat as the scratch stack and
/// that gets compared after every run.
pub const STACK_LO: usize = 0x400;
pub const STACK_HI: usize = PAGE_SIZE;
/// Where RSP starts, far enough from either end that a push or a pop stays in
/// the window.
pub const STACK_OFF: usize = 0xC00;

// Offsets within the host-save area.
const HOST_RBX: i32 = 0x00;
const HOST_RBP: i32 = 0x08;
const HOST_RSI: i32 = 0x10;
const HOST_RDI: i32 = 0x18;
const HOST_RSP: i32 = 0x20;
const HOST_R12: i32 = 0x28;
const HOST_R13: i32 = 0x30;
const HOST_R14: i32 = 0x38;
const HOST_R15: i32 = 0x40;

pub struct NativeOracle {
    data: *mut u8,
    code: *mut u8,
    code_used: usize,
    /// Whether the compiled stub transfers 256 bits per vector register.
    wide: bool,
}

/// Reserve and commit `size` bytes at the first free allocation-granularity
/// base in the low window, or panic saying which page could not be placed and
/// what its being low buys.
///
/// Every caller needs the address to fit in 32 bits, so the fit is asserted
/// here rather than at each call site: `LOW_SEARCH_END` already guarantees it,
/// and the assertion is what keeps that true if the window is ever widened.
fn alloc_low(size: usize, protect: u32, what: &str, why: &str) -> *mut u8 {
    let p = (LOW_SEARCH_START..LOW_SEARCH_END)
        .step_by(ALLOC_GRANULARITY)
        .map(|base| unsafe {
            VirtualAlloc(base as *mut c_void, size, MEM_COMMIT_RESERVE, protect) as *mut u8
        })
        .find(|p| !p.is_null())
        .unwrap_or_else(|| {
            panic!(
                "no free {what} below 4 GiB in [{LOW_SEARCH_START:#x}, \
                 {LOW_SEARCH_END:#x}); {why}"
            )
        });
    assert!(
        (p as u64) + size as u64 <= u32::MAX as u64,
        "{what} at {:#x} does not fit below 4 GiB",
        p as u64
    );
    p
}

impl NativeOracle {
    pub fn new() -> Self {
        let data = alloc_low(
            DATA_SIZE,
            PAGE_READWRITE,
            "data page",
            "the address-size-32 string cases cannot address a buffer above it",
        );

        // One page of code is far more than any single-instruction stub needs.
        let code = alloc_low(
            PAGE_SIZE,
            PAGE_EXECUTE_READWRITE,
            "code page",
            "a stub that returns from compatibility mode does so through a `retf` \
             that pops a 32-bit offset, which cannot name a trampoline above it",
        );

        Self {
            data,
            code,
            code_used: 0,
            wide: false,
        }
    }

    pub fn data_base(&self) -> u64 {
        self.data as u64
    }

    pub fn stack_pointer(&self) -> u64 {
        self.data as u64 + STACK_OFF as u64
    }

    /// JIT the save/load/execute/capture stub around `insn` and leave it ready
    /// to run. One compile serves every input state for that instruction.
    pub fn compile(&mut self, insn: &[u8], wide: bool) -> Result<(), IcedError> {
        let base = self.data as u64;
        let mut a = CodeAssembler::new(64)?;

        let regs: [AsmRegister64; 16] = [
            rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15,
        ];
        let xmms: [AsmRegisterXmm; 16] = [
            xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13,
            xmm14, xmm15,
        ];
        let ymms: [AsmRegisterYmm; 16] = [
            ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, ymm6, ymm7, ymm8, ymm9, ymm10, ymm11, ymm12, ymm13,
            ymm14, ymm15,
        ];
        self.wide = wide;

        // --- prologue: stash the host context somewhere register-independent
        a.mov(rax, base + OFF_HOST as u64)?;
        a.mov(qword_ptr(rax + HOST_RBX), rbx)?;
        a.mov(qword_ptr(rax + HOST_RBP), rbp)?;
        a.mov(qword_ptr(rax + HOST_RSI), rsi)?;
        a.mov(qword_ptr(rax + HOST_RDI), rdi)?;
        a.mov(qword_ptr(rax + HOST_RSP), rsp)?;
        a.mov(qword_ptr(rax + HOST_R12), r12)?;
        a.mov(qword_ptr(rax + HOST_R13), r13)?;
        a.mov(qword_ptr(rax + HOST_R14), r14)?;
        a.mov(qword_ptr(rax + HOST_R15), r15)?;

        if wide {
            a.mov(rax, base + OFF_HOST_YMM as u64)?;
            for (slot, y) in ymms[HOST_XMM_FIRST..].iter().enumerate() {
                a.vmovups(ymmword_ptr(rax + (slot as i32) * 32), *y)?;
            }
        } else {
            a.mov(rax, base + OFF_HOST_XMM as u64)?;
            for (slot, x) in xmms[HOST_XMM_FIRST..].iter().enumerate() {
                a.movaps(xmmword_ptr(rax + (slot as i32) * 16), *x)?;
            }
        }

        // --- x87: reset the FPU to the state remu64's `FpuState::default()`
        // describes — empty stack, TOP zero, control word 0x037F, status word
        // zero, tag word all-empty — which is exactly what FNINIT establishes.
        //
        // This is how the x87 cases are made comparable without transferring
        // FPU state at all: they are *sequences* that build the stack they need
        // from the scratch page, so both engines only have to start from the
        // same empty FPU. Doing it unconditionally costs nothing — no other
        // case touches x87 — and it also removes a dependency on the host
        // process having left the FPU stack empty, which the ABI requires but
        // nothing checks. FNINIT writes no EFLAGS and no GPR.
        a.fninit()?;

        // --- MXCSR: put the host's aside and install the run's. Neither
        // STMXCSR nor LDMXCSR writes a flag or a GPR, so this is safe anywhere
        // before the flag load.
        a.mov(rax, base + OFF_HOST_MXCSR as u64)?;
        a.stmxcsr(dword_ptr(rax))?;
        a.mov(rax, base + OFF_MXCSR_IN as u64)?;
        a.ldmxcsr(dword_ptr(rax))?;

        // --- load the vector state before the flags: MOVAPS writes no flag and
        // no GPR but RAX, which the flag load overwrites anyway.
        if wide {
            a.mov(rax, base + OFF_YMM_IN as u64)?;
            for (i, y) in ymms.iter().enumerate() {
                a.vmovups(*y, ymmword_ptr(rax + (i as i32) * 32))?;
            }
        } else {
            a.mov(rax, base + OFF_XMM_IN as u64)?;
            for (i, x) in xmms.iter().enumerate() {
                a.movaps(*x, xmmword_ptr(rax + (i as i32) * 16))?;
            }
        }

        // --- load the test state. Flags first, while the host stack is still
        // live; then the GPRs, none of which disturb flags.
        a.mov(rax, base + OFF_IN as u64)?;
        a.push(qword_ptr(rax + OFF_RFLAGS))?;
        a.popfq()?;
        // `i` indexes `regs` and drives the OFF_IN byte offset in lockstep.
        #[allow(clippy::needless_range_loop)]
        for i in 1..16 {
            a.mov(regs[i], qword_ptr(rax + OFF_IN + (i as i32) * 8))?;
        }
        a.mov(rax, qword_ptr(rax))?;

        // --- the instruction under test, exactly as remu64 will see it
        a.db(insn)?;

        // --- capture. `mov moffs64, rax` frees RAX without touching any other
        // register or the stack, which is the only way out of "every register
        // holds a result I still need".
        let mut moffs = vec![0x48u8, 0xA3];
        moffs.extend_from_slice(&(base + OFF_SCRATCH as u64).to_le_bytes());
        a.db(&moffs)?;

        a.mov(rax, base + OFF_OUT as u64)?;
        // `i` indexes `regs` and drives the OFF_OUT byte offset in lockstep.
        #[allow(clippy::needless_range_loop)]
        for i in 1..16 {
            a.mov(qword_ptr(rax + (i as i32) * 8), regs[i])?;
        }

        // RBX is recorded now, so it can carry the vector-capture pointer.
        // MOVAPS leaves the flags alone, so this stays ahead of PUSHFQ safely.
        if wide {
            a.mov(rbx, base + OFF_YMM_OUT as u64)?;
            for (i, y) in ymms.iter().enumerate() {
                a.vmovups(ymmword_ptr(rbx + (i as i32) * 32), *y)?;
            }
        } else {
            a.mov(rbx, base + OFF_XMM_OUT as u64)?;
            for (i, x) in xmms.iter().enumerate() {
                a.movaps(xmmword_ptr(rbx + (i as i32) * 16), *x)?;
            }
        }

        a.mov(rbx, base + OFF_MXCSR_OUT as u64)?;
        a.stmxcsr(dword_ptr(rbx))?;

        // RSP is now recorded, so the host stack can come back and PUSHFQ has
        // somewhere safe to land.
        a.mov(rbx, base + OFF_HOST as u64)?;
        a.mov(rsp, qword_ptr(rbx + HOST_RSP))?;
        a.pushfq()?;
        a.pop(rcx)?;
        a.mov(qword_ptr(rax + OFF_RFLAGS), rcx)?;

        a.mov(rcx, base + OFF_SCRATCH as u64)?;
        a.mov(rcx, qword_ptr(rcx))?;
        a.mov(qword_ptr(rax), rcx)?;

        // The test state may have left DF set; Rust's ABI assumes it is clear.
        a.cld()?;

        a.mov(rbp, qword_ptr(rbx + HOST_RBP))?;
        a.mov(rsi, qword_ptr(rbx + HOST_RSI))?;
        a.mov(rdi, qword_ptr(rbx + HOST_RDI))?;
        a.mov(r12, qword_ptr(rbx + HOST_R12))?;
        a.mov(r13, qword_ptr(rbx + HOST_R13))?;
        a.mov(r14, qword_ptr(rbx + HOST_R14))?;
        a.mov(r15, qword_ptr(rbx + HOST_R15))?;
        a.mov(rbx, qword_ptr(rbx + HOST_RBX))?;

        a.mov(rcx, base + OFF_HOST_MXCSR as u64)?;
        a.ldmxcsr(dword_ptr(rcx))?;

        if wide {
            a.mov(rcx, base + OFF_HOST_YMM as u64)?;
            for (slot, y) in ymms[HOST_XMM_FIRST..].iter().enumerate() {
                a.vmovups(*y, ymmword_ptr(rcx + (slot as i32) * 32))?;
            }
        } else {
            a.mov(rcx, base + OFF_HOST_XMM as u64)?;
            for (slot, x) in xmms[HOST_XMM_FIRST..].iter().enumerate() {
                a.movaps(*x, xmmword_ptr(rcx + (slot as i32) * 16))?;
            }
        }
        a.ret()?;

        let bytes = a.assemble(self.code as u64)?;
        assert!(bytes.len() <= PAGE_SIZE, "stub overflowed its code page");
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.code, bytes.len());
            FlushInstructionCache(GetCurrentProcess(), self.code as *const c_void, bytes.len());
        }
        self.code_used = bytes.len();
        Ok(())
    }

    /// Run the compiled stub against `state` over `stack` and report what the
    /// hardware produced.
    pub fn run(&mut self, state: &X86State, stack: &[u8]) -> (X86State, Vec<u8>) {
        assert!(self.code_used > 0, "run() before compile()");
        assert_eq!(stack.len(), STACK_HI - STACK_LO);

        unsafe {
            let in_ptr = self.data.offset(OFF_IN as isize) as *mut u64;
            for i in 0..16 {
                in_ptr.add(i).write(state.gpr[i]);
            }
            // Belt and braces: never let a stray TF or IOPL bit reach POPFQ.
            in_ptr
                .add(OFF_RFLAGS as usize / 8)
                .write(RFLAGS_BASE | (state.rflags & STATE_FLAGS));

            if self.wide {
                let ymm_in = self.data.offset(OFF_YMM_IN as isize) as *mut u128;
                for i in 0..16 {
                    ymm_in.add(2 * i).write(state.xmm[i]);
                    ymm_in.add(2 * i + 1).write(state.ymm_hi[i]);
                }
            } else {
                let xmm_in = self.data.offset(OFF_XMM_IN as isize) as *mut u128;
                for i in 0..16 {
                    xmm_in.add(i).write(state.xmm[i]);
                }
            }

            (self.data.offset(OFF_MXCSR_IN as isize) as *mut u32).write(state.mxcsr);

            std::ptr::copy_nonoverlapping(
                stack.as_ptr(),
                self.data.add(STACK_LO),
                STACK_HI - STACK_LO,
            );

            let stub: extern "C" fn() = std::mem::transmute(self.code);
            stub();

            let out_ptr = self.data.offset(OFF_OUT as isize) as *const u64;
            let mut out = X86State::zeroed();
            for i in 0..16 {
                out.gpr[i] = out_ptr.add(i).read();
            }
            out.rflags = out_ptr.add(OFF_RFLAGS as usize / 8).read();

            if self.wide {
                let ymm_out = self.data.offset(OFF_YMM_OUT as isize) as *const u128;
                for i in 0..16 {
                    out.xmm[i] = ymm_out.add(2 * i).read();
                    out.ymm_hi[i] = ymm_out.add(2 * i + 1).read();
                }
            } else {
                let xmm_out = self.data.offset(OFF_XMM_OUT as isize) as *const u128;
                for i in 0..16 {
                    out.xmm[i] = xmm_out.add(i).read();
                }
            }

            out.mxcsr = (self.data.offset(OFF_MXCSR_OUT as isize) as *const u32).read();

            let mut stack_out = vec![0u8; STACK_HI - STACK_LO];
            std::ptr::copy_nonoverlapping(
                self.data.add(STACK_LO),
                stack_out.as_mut_ptr(),
                STACK_HI - STACK_LO,
            );

            (out, stack_out)
        }
    }
}
