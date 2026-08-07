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
//! - YMM/ZMM state: the stub transfers the low 128 bits of each vector register
//!   and nothing above it. A VEX.256 instruction would run correctly on the
//!   host but its upper half would be neither seeded nor compared, so the
//!   comparison would silently cover only half the result. Reaching AVX means
//!   switching the transfer to VMOVUPS on YMM (and saving the host's YMM upper
//!   halves, which the ABI does *not* preserve across a call the way it does
//!   XMM6-15) first.
//! - x87/MMX state: not transferred at all.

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

/// Where the search for a data page below 4 GiB starts, and how far it runs.
///
/// Left to itself VirtualAlloc places this page above 4 GiB in a 64-bit
/// process, and an address-size-32 string case names its buffers through
/// ESI/EDI, which zero-extend into the full address — a buffer above 4 GiB
/// cannot be named by one at all. Pinning the page low is what makes those cases
/// expressible.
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
}

impl NativeOracle {
    pub fn new() -> Self {
        let data = (LOW_SEARCH_START..LOW_SEARCH_END)
            .step_by(ALLOC_GRANULARITY)
            .map(|base| unsafe {
                VirtualAlloc(
                    base as *mut c_void,
                    DATA_SIZE,
                    MEM_COMMIT_RESERVE,
                    PAGE_READWRITE,
                ) as *mut u8
            })
            .find(|p| !p.is_null())
            .unwrap_or_else(|| {
                panic!(
                    "no free data page below 4 GiB in [{LOW_SEARCH_START:#x}, \
                     {LOW_SEARCH_END:#x}); the address-size-32 string cases cannot \
                     address a buffer above it"
                )
            });
        assert!(
            (data as u64) + DATA_SIZE as u64 <= u32::MAX as u64,
            "data page at {:#x} does not fit below 4 GiB",
            data as u64
        );

        // One page of code is far more than any single-instruction stub needs.
        let code = unsafe {
            VirtualAlloc(
                std::ptr::null_mut(),
                PAGE_SIZE,
                MEM_COMMIT_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        } as *mut u8;
        assert!(!code.is_null(), "VirtualAlloc failed for the code page");

        Self {
            data,
            code,
            code_used: 0,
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
    pub fn compile(&mut self, insn: &[u8]) -> Result<(), IcedError> {
        let base = self.data as u64;
        let mut a = CodeAssembler::new(64)?;

        let regs: [AsmRegister64; 16] = [
            rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15,
        ];
        let xmms: [AsmRegisterXmm; 16] = [
            xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13,
            xmm14, xmm15,
        ];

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

        a.mov(rax, base + OFF_HOST_XMM as u64)?;
        for (slot, x) in xmms[HOST_XMM_FIRST..].iter().enumerate() {
            a.movaps(xmmword_ptr(rax + (slot as i32) * 16), *x)?;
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
        a.mov(rax, base + OFF_XMM_IN as u64)?;
        for (i, x) in xmms.iter().enumerate() {
            a.movaps(*x, xmmword_ptr(rax + (i as i32) * 16))?;
        }

        // --- load the test state. Flags first, while the host stack is still
        // live; then the GPRs, none of which disturb flags.
        a.mov(rax, base + OFF_IN as u64)?;
        a.push(qword_ptr(rax + OFF_RFLAGS))?;
        a.popfq()?;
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
        for i in 1..16 {
            a.mov(qword_ptr(rax + (i as i32) * 8), regs[i])?;
        }

        // RBX is recorded now, so it can carry the vector-capture pointer.
        // MOVAPS leaves the flags alone, so this stays ahead of PUSHFQ safely.
        a.mov(rbx, base + OFF_XMM_OUT as u64)?;
        for (i, x) in xmms.iter().enumerate() {
            a.movaps(xmmword_ptr(rbx + (i as i32) * 16), *x)?;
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

        a.mov(rcx, base + OFF_HOST_XMM as u64)?;
        for (slot, x) in xmms[HOST_XMM_FIRST..].iter().enumerate() {
            a.movaps(*x, xmmword_ptr(rcx + (slot as i32) * 16))?;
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

            let xmm_in = self.data.offset(OFF_XMM_IN as isize) as *mut u128;
            for i in 0..16 {
                xmm_in.add(i).write(state.xmm[i]);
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

            let xmm_out = self.data.offset(OFF_XMM_OUT as isize) as *const u128;
            for i in 0..16 {
                out.xmm[i] = xmm_out.add(i).read();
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
