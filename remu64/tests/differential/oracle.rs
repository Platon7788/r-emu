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
//! - ~~Instructions that fault~~ — **this bullet was wrong and is kept in the
//!   past tense because of how long it was believed.** It said that a fault
//!   inside the stub takes the whole test process down, so faulting cases must
//!   be excluded by the generator rather than caught, and seven census rows
//!   sat behind it. [`super::veh`] catches the exception before the process
//!   dies, names it, and resumes at [`NativeOracle::recovery_stub`]; `run`
//!   arms that net around every stub call and reports what it caught through
//!   [`NativeOracle::last_fault`]. A faulting case is now expressible
//!   (`faults.rs`) and an *un*expected fault is a named failure rather than a
//!   dead process. What is still excluded by the generator is only the case a
//!   constraint can shape out of existence — `DivPlan`'s `#DE` — and that is a
//!   choice about what is worth comparing rather than a limit.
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
//!
//! ## The 32-bit oracle
//!
//! [`Mode32Oracle`] is the same machine one mode down. It exists because the
//! list above says "anything legal only outside 64-bit mode" is out of reach,
//! and that is only true of a stub that never leaves 64-bit mode. This process
//! can far-jump into the operating system's 32-bit user code segment, run
//! genuine 32-bit instructions there, and `retf` back — see [`super::mode32`]
//! for the host check that has to pass first.
//!
//! Structurally it is `NativeOracle` with a compatibility-mode excursion
//! wrapped around the middle of it, and it deliberately reads the same way.
//! Three things differ, and only these:
//!
//! 1. The instruction-bearing body is assembled with `CodeAssembler::new(32)`.
//! 2. Only 8 GPRs, 8 XMMs, EFLAGS and MXCSR are transferred. R8-R15 and
//!    XMM8-XMM15 do not exist in 32-bit mode, so the stub cannot read them and
//!    the state it is handed must not claim to carry them.
//! 3. The body is wrapped in a fixed 64-bit prologue, the far jump, and a
//!    `push 0x33; push imm32; retf` epilogue into a 64-bit trampoline.
//!
//! Two facts about the excursion decide the shape of that wrapper, and both
//! were measured rather than assumed:
//!
//! - **Compatibility mode leaves only ESP.** The host's RSP is far above
//!   4 GiB, and the first push in 32-bit mode would write to its truncated low
//!   half — an address that is not the stack and is usually not mapped at all.
//!   Omitting the switch to a low stack is an access violation, not a wrong
//!   answer, so the prologue switches and the trampoline restores.
//! - **A 32-bit write zero-extends, so the body destroys the upper half of
//!   every GPR it loads** — which is all eight of them. The *excursion itself*
//!   preserves what it does not write (a register the body never touches comes
//!   back with all 64 bits intact), but that is no help here: the discipline
//!   `NativeOracle` already follows — save the host context **to memory**, never
//!   to a register — is what makes the difference irrelevant, and it is followed
//!   here for the same reason.
//!
//! Both oracle variants arm the per-thread fault observer. The Mode32 wrapper
//! uses a separate read/write stack for its control frames. Dispatch on that
//! stack must never overwrite the guest window or the host state needed for
//! recovery; see [`CompatStack`].

use iced_x86::Code;
use iced_x86::code_asm::*;
use std::ffi::c_void;

use super::mode32::COMPAT32_CS;
use super::state::{RFLAGS_BASE, STATE_FLAGS, X86State};
use super::veh::HostFault;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualAlloc(
        lp_address: *mut c_void,
        dw_size: usize,
        fl_allocation_type: u32,
        fl_protect: u32,
    ) -> *mut c_void;
    fn VirtualFree(address: *mut c_void, size: usize, free_type: u32) -> i32;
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
/// Public because `vex_vector_forms.rs` needs it: a gather aims its
/// masked-*off* elements at the second page precisely because the host has
/// committed it and remu64 has not mapped it, and the assertion that keeps
/// those addresses inside it has to name the end of the allocation.
pub const DATA_SIZE: usize = 2 * PAGE_SIZE;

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
/// data and code pages live for the process lifetime; asking for
/// the next free one instead scales with however many cases the suite grows.
const LOW_SEARCH_START: usize = 0x2000_0000;
const LOW_SEARCH_END: usize = 0x8000_0000;
const ALLOC_GRANULARITY: usize = 0x1_0000;

/// Committed bytes reserved **below** the data page for Windows' exception
/// dispatch to land in, and the measurement that fixes the number.
///
/// The stub runs on the scratch stack — `data + STACK_OFF` — because that is
/// the stack both engines compare. When an instruction inside the stub faults,
/// the kernel builds the user-mode dispatch frame *on that stack*: a `CONTEXT`,
/// an `EXCEPTION_RECORD`, and then `RtlDispatchException` walking the vectored
/// handler list, all below `STACK_OFF`'s 3 KiB of page. It does not fit.
///
/// Measured rather than guessed, with a standalone probe that faulted on a
/// two-page `VirtualAlloc` region exactly like this one: **the handler's own
/// frame sits 4,272 bytes below the stub's RSP**, so the dispatch had already
/// walked 1.2 KiB past the bottom of the allocation before this file's handler
/// was reached. Without headroom that write is to unmapped memory, the
/// dispatch faults while dispatching, and the process dies carrying the
/// *original* exception code — which is exactly what "the stub dies" looked
/// like, and is why the first attempt at catching a `UD2` in this harness
/// still died with `STATUS_ILLEGAL_INSTRUCTION` even with the handler
/// installed and working.
///
/// 64 KiB is fifteen times the measured depth and one allocation granule, so
/// the data page stays granularity-aligned and every offset below is unchanged.
/// The headroom is never read or written by either engine; it exists so that a
/// fault has somewhere to be reported *from*.
const DISPATCH_HEADROOM: usize = 0x1_0000;

// Offsets within the data page.
const OFF_IN: i32 = 0x000;
const OFF_OUT: i32 = 0x100;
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

/// The host's callee-saved GPRs and its RSP, and the **only** save area that
/// has to survive a fault — which is why it is up here in the second page
/// rather than at `0x200` where it used to live.
///
/// [`DISPATCH_HEADROOM`] says what the exception dispatch does to the memory
/// below the stub's RSP: it overwrites roughly 4 KiB of it, which at
/// `STACK_OFF = 0xC00` is the whole of the first page. `OFF_IN` and `OFF_OUT`
/// are in that range and do not care — the input has already been loaded by
/// the time anything can fault, and a stub that faulted has no output to keep.
/// This block does care: `NativeOracle::recovery_stub` reads the host's RSP and
/// its callee-saved registers back out of it *after* the dispatch has run, and
/// reading a dispatch frame instead would return to nowhere with seven
/// corrupted registers.
///
/// Above `OFF_HOST_YMM` in the data reservation, never in the private
/// control stack's reservation.
const OFF_HOST: i32 = 0x1940;

/// Space for the wrapper's ordinary pushes in addition to (not taken out of)
/// the exception dispatch budget. Top is one past the read/write allocation.
const COMPAT_STACK_BYTES: usize = DISPATCH_HEADROOM + PAGE_SIZE;

struct CompatStack {
    base: std::ptr::NonNull<u8>,
}

impl CompatStack {
    fn new() -> Self {
        let base = alloc_low(
            COMPAT_STACK_BYTES,
            0,
            PAGE_READWRITE,
            "control stack",
            "the wrapper needs its own low stack, separate from guest data and host saves",
        );
        Self {
            base: std::ptr::NonNull::new(base).expect("alloc_low returns a non-null reservation"),
        }
    }

    fn top(&self) -> u32 {
        // alloc_low checked the end of the whole reservation fits in u32.
        (self.base.as_ptr() as usize + COMPAT_STACK_BYTES) as u32
    }
}

impl Drop for CompatStack {
    fn drop(&mut self) {
        const MEM_RELEASE: u32 = 0x8000;
        // SAFETY: sole owner; with no headroom, base is VirtualAlloc's
        // original reservation address. MEM_RELEASE requires a zero size.
        unsafe {
            VirtualFree(self.base.as_ptr().cast(), 0, MEM_RELEASE);
        }
    }
}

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
    /// What the host did instead of finishing the last [`NativeOracle::run`],
    /// if it did not finish. See [`super::veh`].
    fault: Option<HostFault>,
}

/// Where [`NativeOracle::recovery_stub`] is placed in the code page.
///
/// Far above anything the stub assembles to — the widest of them is under 900
/// bytes and `compile` asserts the gap rather than trusting it — and at a
/// fixed offset because the vectored handler has to know the address before
/// the blob that might need it has faulted.
///
/// **Nothing jumps here.** The main blob is byte-for-byte what it was before
/// the pad existed; the pad is reached only by the exception handler writing
/// `Rip`, so a case that never faults executes exactly the instructions it
/// always did. That property is why the pad is a separate blob at a fixed
/// offset instead of a label inside the stub.
const OFF_RECOVERY: usize = 0xC00;

/// Reserve and commit `size` bytes at the first free allocation-granularity
/// base in the low window, or panic saying which page could not be placed and
/// what its being low buys.
///
/// Every caller needs the address to fit in 32 bits, so the fit is asserted
/// here rather than at each call site: `LOW_SEARCH_END` already guarantees it,
/// and the assertion is what keeps that true if the window is ever widened.
fn alloc_low(size: usize, headroom: usize, protect: u32, what: &str, why: &str) -> *mut u8 {
    let p = (LOW_SEARCH_START..LOW_SEARCH_END)
        .step_by(ALLOC_GRANULARITY)
        .map(|base| unsafe {
            VirtualAlloc(
                base as *mut c_void,
                headroom + size,
                MEM_COMMIT_RESERVE,
                protect,
            ) as *mut u8
        })
        .find(|p| !p.is_null())
        .unwrap_or_else(|| {
            panic!(
                "no free {what} below 4 GiB in [{LOW_SEARCH_START:#x}, \
                 {LOW_SEARCH_END:#x}); {why}"
            )
        });
    assert!(
        (p as u64) + (headroom + size) as u64 <= u32::MAX as u64,
        "{what} at {:#x} does not fit below 4 GiB",
        p as u64
    );
    assert!(
        headroom.is_multiple_of(ALLOC_GRANULARITY),
        "headroom must keep the returned base allocation-granularity aligned"
    );
    // The caller's page starts *above* the headroom, so every offset it names
    // is unchanged and the headroom is only ever reached by growing down out
    // of the scratch stack. See [`DISPATCH_HEADROOM`].
    unsafe { p.add(headroom) }
}

impl NativeOracle {
    pub fn new() -> Self {
        let data = alloc_low(
            DATA_SIZE,
            DISPATCH_HEADROOM,
            PAGE_READWRITE,
            "data page",
            "the address-size-32 string cases cannot address a buffer above it",
        );

        // One page of code is far more than any single-instruction stub needs.
        let code = alloc_low(
            PAGE_SIZE,
            0,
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
            fault: None,
        }
    }

    /// What the host did instead of finishing the last [`Self::run`] — `None`
    /// on the overwhelmingly common path where it finished.
    ///
    /// The caller must consult this **before** reading the state `run`
    /// returned: a stub that faulted never reached its capture, so the output
    /// block holds the previous iteration's answers and comparing them would
    /// be comparing a ghost.
    pub fn last_fault(&self) -> Option<HostFault> {
        self.fault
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
        assert!(
            bytes.len() <= OFF_RECOVERY,
            "the stub is {} bytes and would run into the recovery pad at {OFF_RECOVERY:#x}",
            bytes.len()
        );
        let recovery = self.recovery_stub(self.code as u64 + OFF_RECOVERY as u64, wide)?;
        assert!(
            OFF_RECOVERY + recovery.len() <= PAGE_SIZE,
            "the recovery pad overflowed the code page"
        );
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.code, bytes.len());
            std::ptr::copy_nonoverlapping(
                recovery.as_ptr(),
                self.code.add(OFF_RECOVERY),
                recovery.len(),
            );
            FlushInstructionCache(GetCurrentProcess(), self.code as *const c_void, PAGE_SIZE);
        }
        self.code_used = bytes.len();
        Ok(())
    }

    /// The stub's epilogue without the capture: where the vectored handler
    /// resumes a run the hardware refused to finish.
    ///
    /// Instruction for instruction the tail of [`Self::compile`], from the
    /// point at which the host stack comes back, and for exactly the same
    /// reasons — which is why it is worth reading the two side by side. What
    /// it deliberately omits is everything between the instruction under test
    /// and that point: the output block, the vector capture, the MXCSR store
    /// and the `PUSHFQ`. A stub that faulted has no result, and writing one
    /// would be manufacturing the answer the fault is the absence of.
    ///
    /// It touches nothing but memory the prologue itself wrote, so it cannot
    /// fault; [`super::veh`]'s header says what would happen if that were
    /// wrong and why the handler disarms rather than finding out twice.
    fn recovery_stub(&self, at: u64, wide: bool) -> Result<Vec<u8>, IcedError> {
        let base = self.data as u64;
        let mut a = CodeAssembler::new(64)?;
        let xmms: [AsmRegisterXmm; 16] = [
            xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13,
            xmm14, xmm15,
        ];
        let ymms: [AsmRegisterYmm; 16] = [
            ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, ymm6, ymm7, ymm8, ymm9, ymm10, ymm11, ymm12, ymm13,
            ymm14, ymm15,
        ];

        a.mov(rbx, base + OFF_HOST as u64)?;
        a.mov(rsp, qword_ptr(rbx + HOST_RSP))?;
        // The input state may have left DF set; Rust's ABI assumes it clear.
        a.cld()?;
        // And the x87 unit as a fault left it: an x87-image case can land here
        // with an unmasked exception pending or the register stack in use,
        // and the Win64 ABI treats the control word as nonvolatile. FNINIT
        // does not wait, so a pending exception cannot fire on it.
        a.fninit()?;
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
        a.assemble(at)
    }

    /// Run the compiled stub against `state` over `stack` and report what the
    /// hardware produced.
    pub fn run(&mut self, state: &X86State, stack: &[u8]) -> (X86State, Vec<u8>) {
        assert!(self.code_used > 0, "run() before compile()");
        assert_eq!(stack.len(), STACK_HI - STACK_LO);

        unsafe {
            let in_ptr = self.data.offset(OFF_IN as isize) as *mut u64;
            for (i, &gpr) in state.gpr.iter().enumerate() {
                in_ptr.add(i).write(gpr);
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
                for (i, &xmm) in state.xmm.iter().enumerate() {
                    xmm_in.add(i).write(xmm);
                }
            }

            (self.data.offset(OFF_MXCSR_IN as isize) as *mut u32).write(state.mxcsr);

            std::ptr::copy_nonoverlapping(
                stack.as_ptr(),
                self.data.add(STACK_LO),
                STACK_HI - STACK_LO,
            );

            // The fault net, armed around every stub call rather than only the
            // ones expected to fault. An unexpected fault used to take this
            // process down with it, taking every other test's result along;
            // now it comes back as a value the harness can name. See
            // [`super::veh`] for what that costs and what it refuses to catch.
            super::veh::arm(
                self.code as u64,
                self.code as u64 + PAGE_SIZE as u64,
                self.code as u64 + OFF_RECOVERY as u64,
            );
            let stub: extern "C" fn() = std::mem::transmute(self.code);
            stub();
            self.fault = super::veh::disarm();

            let out_ptr = self.data.offset(OFF_OUT as isize) as *const u64;
            let mut out = X86State::zeroed();
            for (i, gpr) in out.gpr.iter_mut().enumerate() {
                *gpr = out_ptr.add(i).read();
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
                for (i, xmm) in out.xmm.iter_mut().enumerate() {
                    *xmm = xmm_out.add(i).read();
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

// ---------------------------------------------------------------------------
// The 32-bit oracle
// ---------------------------------------------------------------------------

/// Layout of the Mode32 stub's code region.
///
/// `NativeOracle` assembles one blob and copies it to the top of its page.
/// This one cannot: it is three blobs — two at bitness 64, one at bitness 32 —
/// and the prologue has to know where the body starts *before* the body is
/// assembled, so they cannot be laid out by concatenation either. Fixed slots
/// with a size assertion each is the simplest arrangement that gives every
/// blob an address up front. The slots are far larger than the blobs (the
/// biggest is under 300 bytes), because the only cost of that is address space
/// and the cost of being wrong is a stub that overwrites its own body.
const MODE32_CODE_SIZE: usize = 2 * PAGE_SIZE;
/// The `m16:32` far pointer the outbound `jmp far` reads: the body's 32-bit
/// offset followed by [`COMPAT32_CS`].
const OFF_FAR_PTR: usize = 0x0000;
const OFF_ENTRY: usize = 0x0010;
const OFF_BODY32: usize = 0x0400;
const OFF_TRAMPOLINE: usize = 0x1000;

/// Decode from the known 32-bit body boundary, never from an exception PC
/// that could point inside an instruction. Only called for diagnostics.
fn recorded_setup_instruction(bytes: &[u8], start: u64, pc: u64) -> Option<iced_x86::Instruction> {
    use iced_x86::{Decoder, DecoderOptions};
    if pc.checked_sub(start)? >= bytes.len() as u64 {
        return None;
    }
    for insn in Decoder::with_ip(32, bytes, start, DecoderOptions::NONE) {
        if insn.is_invalid() || insn.ip() > pc {
            break;
        }
        if insn.ip() == pc {
            return Some(insn);
        }
    }
    None
}

/// `NativeOracle` one mode down: the same save/load/execute/capture stub, with
/// a compatibility-mode excursion wrapped around the middle of it. See this
/// file's header for what differs and why.
pub struct Mode32Oracle {
    data: *mut u8,
    code: *mut u8,
    control_stack: CompatStack,
    /// Half-open extent of the guest bytes in the final assembler layout.
    guest_bounds: Option<(u64, u64)>,
    /// Final assembler output up to (never including) the guest, kept as
    /// ordinary data. No executable page or fault address is dereferenced.
    setup_image: Vec<u8>,
    /// What the host did instead of finishing the last [`Self::run`].
    /// Same contract as [`NativeOracle::last_fault`].
    fault: Option<HostFault>,
}

impl Mode32Oracle {
    pub fn new() -> Self {
        let data = alloc_low(
            DATA_SIZE,
            DISPATCH_HEADROOM,
            PAGE_READWRITE,
            "data page",
            "a 32-bit body can only name an address that fits in 32 bits — its \
             inputs, its outputs and the stack it runs on alike — and a faulting instruction still has ESP on this page, so the dispatch needs the same headroom NativeOracle already pays",
        );
        let code = alloc_low(
            MODE32_CODE_SIZE,
            0,
            PAGE_EXECUTE_READWRITE,
            "code region",
            "the excursion returns through a `retf` that pops a 32-bit offset, \
             which cannot name a trampoline above it",
        );

        Self {
            data,
            code,
            control_stack: CompatStack::new(),
            guest_bounds: None,
            setup_image: Vec::new(),
            fault: None,
        }
    }

    pub fn data_base(&self) -> u64 {
        self.data as u64
    }

    /// What the host did instead of finishing the last [`Self::run`].
    /// Same contract as [`NativeOracle::last_fault`].
    pub fn last_fault(&self) -> Option<HostFault> {
        self.fault
    }

    pub fn stack_pointer(&self) -> u64 {
        self.data as u64 + STACK_OFF as u64
    }

    /// Top of the excursion's private stack. See [`CompatStack`].
    fn compat_stack(&self) -> u32 {
        self.control_stack.top()
    }

    /// JIT the whole excursion around `insn` and leave it ready to run. One
    /// compile serves every input state for that instruction, exactly as
    /// [`NativeOracle::compile`] does.
    ///
    /// **The caller must have established
    /// [`super::mode32::host_supports_mode32`] first.** A far jump through a
    /// selector that is absent, or that describes a 64-bit or a data segment,
    /// faults inside the stub. The net is armed around [`Self::run`], so that
    /// fault is a [`super::veh::HostFault`] rather than a process death.
    pub fn compile(&mut self, insn: &[u8]) -> Result<(), IcedError> {
        self.guest_bounds = None;
        self.setup_image.clear();
        self.fault = None;
        let code = self.code as u64;
        let body32 = code + OFF_BODY32 as u64;
        let trampoline = code + OFF_TRAMPOLINE as u64;

        let mut far_ptr = Vec::with_capacity(6);
        far_ptr.extend_from_slice(&(body32 as u32).to_le_bytes());
        far_ptr.extend_from_slice(&COMPAT32_CS.to_le_bytes());

        let entry = self.entry_stub(code + OFF_ENTRY as u64, code + OFF_FAR_PTR as u64)?;
        let (body, guest_start) = self.body32_stub(insn, body32, trampoline)?;
        let back = self.trampoline_stub(trampoline)?;

        for (off, end, bytes, what) in [
            (OFF_FAR_PTR, OFF_ENTRY, &far_ptr, "far pointer"),
            (OFF_ENTRY, OFF_BODY32, &entry, "64-bit prologue"),
            (OFF_BODY32, OFF_TRAMPOLINE, &body, "32-bit body"),
            (OFF_TRAMPOLINE, MODE32_CODE_SIZE, &back, "64-bit trampoline"),
        ] {
            assert!(
                bytes.len() <= end - off,
                "the {what} is {} bytes and its slot is {}",
                bytes.len(),
                end - off
            );
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.code.add(off), bytes.len());
            }
        }
        unsafe {
            FlushInstructionCache(
                GetCurrentProcess(),
                self.code as *const c_void,
                MODE32_CODE_SIZE,
            );
        }
        // body32_stub emits the input verbatim with db(); the slot check above
        // bounds the entire encoded body, including this range.
        self.setup_image
            .extend_from_slice(&body[..(guest_start - body32) as usize]);
        self.guest_bounds = Some((guest_start, guest_start + insn.len() as u64));
        Ok(())
    }

    /// The 64-bit prologue: put the host's context somewhere no 32-bit write
    /// can reach, move to a stack a 32-bit ESP can name, and leave long mode.
    ///
    /// Everything here is what `NativeOracle::compile`'s prologue does, for the
    /// same reasons, plus the stack switch. The MXCSR *save* is here rather
    /// than in the body because this is the last point at which a 64-bit
    /// register is available to address it; the MXCSR *load* is in the body,
    /// next to the rest of the state transfer.
    fn entry_stub(&self, at: u64, far_ptr: u64) -> Result<Vec<u8>, IcedError> {
        let base = self.data as u64;
        let mut a = CodeAssembler::new(64)?;
        let xmms: [AsmRegisterXmm; 16] = [
            xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13,
            xmm14, xmm15,
        ];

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

        // As in the 64-bit stub: both engines start from the state FNINIT
        // establishes, which is the one `FpuState::default()` describes.
        a.fninit()?;

        a.mov(rax, base + OFF_HOST_MXCSR as u64)?;
        a.stmxcsr(dword_ptr(rax))?;

        // The stack switch. In compatibility mode only ESP is consulted, so the
        // host's RSP — far above 4 GiB — becomes its own truncated low half,
        // which is not the stack and is usually not mapped. Omitting this line
        // is an access violation on the excursion's first push; that was
        // measured, not reasoned about.
        a.mov(rsp, self.compat_stack() as u64)?;

        let mut bytes = a.assemble(at)?;

        // `jmp far ptr [rip+disp32]` — `FF /5` through the `m16:32` pointer at
        // `far_ptr`. `code_asm` has no far-jump mnemonic, and these are the
        // bytes the measured excursion used.
        bytes.extend_from_slice(&[0xFF, 0x2D]);
        let next_insn = at + bytes.len() as u64 + 4;
        bytes.extend_from_slice(&((far_ptr as i64 - next_insn as i64) as i32).to_le_bytes());
        Ok(bytes)
    }

    /// The instruction-bearing body, assembled at bitness 32 and executed in
    /// compatibility mode. Step for step the middle of `NativeOracle::compile`,
    /// over eight registers instead of sixteen.
    fn body32_stub(
        &self,
        insn: &[u8],
        at: u64,
        trampoline: u64,
    ) -> Result<(Vec<u8>, u64), IcedError> {
        // Every address the body names has to fit in 32 bits; `alloc_low`
        // asserted that for the whole data page.
        let base = self.data as usize as u32;
        let mut a = CodeAssembler::new(32)?;
        let regs: [AsmRegister32; 8] = [eax, ecx, edx, ebx, esp, ebp, esi, edi];
        let xmms: [AsmRegisterXmm; 8] = [xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7];

        // --- MXCSR: install the run's. The host's went aside in the prologue.
        a.mov(eax, base + OFF_MXCSR_IN as u32)?;
        a.ldmxcsr(dword_ptr(eax))?;

        // --- the vector state, before the flags: MOVAPS writes no flag and no
        // GPR but EAX, which the flag load overwrites anyway.
        a.mov(eax, base + OFF_XMM_IN as u32)?;
        for (i, x) in xmms.iter().enumerate() {
            a.movaps(*x, xmmword_ptr(eax + (i as i32) * 16))?;
        }

        // --- the test state. Flags first, while ESP is still the excursion's
        // own stack; then the GPRs, none of which disturb flags. ESP is loaded
        // among them, and that is what puts the instruction under test on the
        // scratch-stack window both engines compare.
        a.mov(eax, base + OFF_IN as u32)?;
        a.push(dword_ptr(eax + OFF_RFLAGS))?;
        a.popfd()?;
        // `i` indexes `regs` and drives the OFF_IN byte offset in lockstep.
        #[allow(clippy::needless_range_loop)]
        for i in 1..8 {
            a.mov(regs[i], dword_ptr(eax + OFF_IN + (i as i32) * 8))?;
        }
        a.mov(eax, dword_ptr(eax))?;

        // --- the instruction under test, exactly as remu64 will see it
        let mut guest = a.create_label();
        a.set_label(&mut guest)?;
        a.db(insn)?;

        // --- capture. `mov moffs32, eax` is the 32-bit form of the same trick,
        // and it matters more here: there are eight registers rather than
        // sixteen, and the stack a spill would otherwise use is inside the
        // window this run compares.
        a.mov(dword_ptr(base + OFF_SCRATCH as u32), eax)?;

        a.mov(eax, base + OFF_OUT as u32)?;
        // `i` indexes `regs` and drives the OFF_OUT byte offset in lockstep.
        // The slots stay eight bytes apart, as in the 64-bit block, so that one
        // layout describes both oracles; the body writes the low half of each
        // and `run` clears the block beforehand.
        #[allow(clippy::needless_range_loop)]
        for i in 1..8 {
            a.mov(dword_ptr(eax + (i as i32) * 8), regs[i])?;
        }

        // EBX is recorded now, so it can carry the vector-capture pointer.
        a.mov(ebx, base + OFF_XMM_OUT as u32)?;
        for (i, x) in xmms.iter().enumerate() {
            a.movaps(xmmword_ptr(ebx + (i as i32) * 16), *x)?;
        }
        a.mov(ebx, base + OFF_MXCSR_OUT as u32)?;
        a.stmxcsr(dword_ptr(ebx))?;

        // ESP has been recorded, so the excursion's own stack can come back —
        // and it has to, before anything is pushed: PUSHFD at the instruction's
        // ESP would write four bytes into the compared window, and the
        // far-return frame below would write eight more.
        a.mov(esp, self.compat_stack())?;
        a.pushfd()?;
        a.pop(ecx)?;
        a.mov(dword_ptr(eax + OFF_RFLAGS), ecx)?;

        a.mov(ecx, dword_ptr(base + OFF_SCRATCH as u32))?;
        a.mov(dword_ptr(eax), ecx)?;

        // --- back to long mode: push the 64-bit code selector and the
        // trampoline's 32-bit offset, and far-return through them. Byte for
        // byte the sequence the measured excursion used.
        let mut tail = vec![0x6A, 0x33, 0x68];
        tail.extend_from_slice(&(trampoline as u32).to_le_bytes());
        tail.push(0xCB);
        a.db(&tail)?;

        let encoded = a.assemble_options(
            at,
            iced_x86::BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
        )?;
        let guest_start = encoded.label_ip(&guest)?;
        Ok((encoded.inner.code_buffer, guest_start))
    }

    /// Where the `retf` lands. Its whole job is to undo the prologue.
    ///
    /// RSP arrives as the excursion's ESP, zero-extended — a real address, but
    /// not the host's stack — so nothing here may touch the stack until it has
    /// been put back, and nothing does.
    fn trampoline_stub(&self, at: u64) -> Result<Vec<u8>, IcedError> {
        let base = self.data as u64;
        let mut a = CodeAssembler::new(64)?;
        let xmms: [AsmRegisterXmm; 16] = [
            xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13,
            xmm14, xmm15,
        ];

        a.mov(rax, base + OFF_HOST as u64)?;
        a.mov(rsp, qword_ptr(rax + HOST_RSP))?;

        // The test state may have left DF set; Rust's ABI assumes it is clear.
        // DF survives the mode switch, so clearing it here covers the excursion
        // as well as the instruction.
        a.cld()?;

        a.mov(rbx, qword_ptr(rax + HOST_RBX))?;
        a.mov(rbp, qword_ptr(rax + HOST_RBP))?;
        a.mov(rsi, qword_ptr(rax + HOST_RSI))?;
        a.mov(rdi, qword_ptr(rax + HOST_RDI))?;
        a.mov(r12, qword_ptr(rax + HOST_R12))?;
        a.mov(r13, qword_ptr(rax + HOST_R13))?;
        a.mov(r14, qword_ptr(rax + HOST_R14))?;
        a.mov(r15, qword_ptr(rax + HOST_R15))?;

        a.mov(rcx, base + OFF_HOST_MXCSR as u64)?;
        a.ldmxcsr(dword_ptr(rcx))?;
        a.mov(rcx, base + OFF_HOST_XMM as u64)?;
        for (slot, x) in xmms[HOST_XMM_FIRST..].iter().enumerate() {
            a.movaps(*x, xmmword_ptr(rcx + (slot as i32) * 16))?;
        }
        a.ret()?;
        a.assemble(at)
    }

    fn publish_guest_fault(
        &mut self,
        record: Option<HostFault>,
        guest_bounds: (u64, u64),
        draw: Option<(&str, usize)>,
    ) {
        self.fault = None;
        // offset alone is ambiguous: for an out-of-window event the VEH
        // puts the absolute address there. Use ExceptionAddress instead.
        // Neither the setup nor the code that captures results and returns
        // to the host belongs to the guest. An external fetch (for example
        // after a truncated near branch) still follows normal case policy.
        let base = self.code as u64;
        let (first, end) = guest_bounds;
        if let Some(f) = record
            && (base..base + MODE32_CODE_SIZE as u64).contains(&f.address)
            && !(first..end).contains(&f.address)
        {
            let phase = if f.address < first {
                "setup"
            } else {
                "capture_or_return"
            };
            let (case, iter) = draw.unzip();
            let site =
                recorded_setup_instruction(&self.setup_image, base + OFF_BODY32 as u64, f.address);
            let op = site.map(|i| i.code());
            // Only interpret input registers for the exact staged FLAGS push,
            // not for other stack operations (or synthetic/unavailable data).
            let flags_push = site.is_some_and(|i| {
                i.code() == iced_x86::Code::Push_rm32
                    && i.op0_kind() == iced_x86::OpKind::Memory
                    && i.memory_segment() == iced_x86::Register::DS
                    && i.memory_base() == iced_x86::Register::EAX
                    && i.memory_index() == iced_x86::Register::None
                    && i.memory_displacement32() == OFF_RFLAGS as u32
            });
            let expected_eax =
                flags_push.then(|| f.rax as u32 == self.data_base() as u32 + OFF_IN as u32);
            let expected_esp = f
                .rsp
                .filter(|_| flags_push)
                .map(|saved| saved as u32 == self.compat_stack());
            let _ = crate::write_native_witness(
                &mut std::io::stderr().lock(),
                format_args!(
                    "mode=32 phase={phase} case={case:?} draw={iter:?} recorded_setup_op={op:?} context_cs={:#x} context_ss={:#x} flags_source_base_matches={expected_eax:?} control_stack_top_matches={expected_esp:?}",
                    f.cs, f.ss
                ),
                &f,
            );
            panic!(
                "Mode32 oracle {phase} fault, not a guest result: case={case:?} draw={iter:?} code={:#010x} address={:#x} rip={:#x} stub_offset={:#x} guest=[{first:#x},{end:#x})",
                f.code, f.address, f.rip, f.offset
            );
        }
        self.fault = record;
    }

    /// Serialize exactly what the 32-bit preparation sequence will read.
    /// Separate from entering native code so the boundary can be checked as data.
    fn stage_input(&mut self, state: &X86State, stack: &[u8], draw: Option<(&str, usize)>) {
        assert_eq!(stack.len(), STACK_HI - STACK_LO);
        assert_mode32_expressible(state, draw);

        unsafe {
            let in_ptr = self.data.offset(OFF_IN as isize) as *mut u64;
            for (i, &gpr) in state.gpr.iter().enumerate().take(8) {
                in_ptr.add(i).write(gpr);
            }
            // Belt and braces, as in the 64-bit stub: never let a stray TF or
            // IOPL bit reach POPFD.
            in_ptr
                .add(OFF_RFLAGS as usize / 8)
                .write(RFLAGS_BASE | (state.rflags & STATE_FLAGS));

            let xmm_in = self.data.offset(OFF_XMM_IN as isize) as *mut u128;
            for (i, &xmm) in state.xmm.iter().enumerate().take(8) {
                xmm_in.add(i).write(xmm);
            }

            (self.data.offset(OFF_MXCSR_IN as isize) as *mut u32).write(state.mxcsr);

            // Clear every output slot before the run. Nothing downstream needs
            // it — the body writes all of them — which is exactly why it is
            // here: a body that stopped writing one would otherwise hand back
            // the *previous* run's value for it, and a round-trip test would
            // still pass.
            std::ptr::write_bytes(self.data.offset(OFF_OUT as isize), 0, 0x100);
            std::ptr::write_bytes(self.data.offset(OFF_XMM_OUT as isize), 0, 8 * 16);
            std::ptr::write_bytes(self.data.offset(OFF_MXCSR_OUT as isize), 0, 4);

            std::ptr::copy_nonoverlapping(
                stack.as_ptr(),
                self.data.add(STACK_LO),
                STACK_HI - STACK_LO,
            );
        }
    }

    /// Run the compiled excursion against `state` over `stack` and report what
    /// the hardware produced.
    pub fn run(&mut self, state: &X86State, stack: &[u8]) -> (X86State, Vec<u8>) {
        self.run_with_draw(state, stack, None)
    }

    /// Include the originating draw in admission failures. Direct callers
    /// without a generated case keep the same checks and messages.
    pub fn run_with_draw(
        &mut self,
        state: &X86State,
        stack: &[u8],
        draw: Option<(&str, usize)>,
    ) -> (X86State, Vec<u8>) {
        let guest_bounds = self
            .guest_bounds
            .expect("run() before successful compile()");
        self.stage_input(state, stack, draw);

        unsafe {
            // Landing is the 64-bit trampoline. Measured: CONTEXT.SegCs is
            // COMPAT32_CS at the fault, but CONTINUE_EXECUTION with only Rip
            // rewritten resumes long-mode code; a 32-bit retf gadget dies #GP.
            // See veh.rs.
            super::veh::arm(
                self.code as u64,
                self.code as u64 + MODE32_CODE_SIZE as u64,
                self.code as u64 + OFF_TRAMPOLINE as u64,
            );
            let stub: extern "C" fn() = std::mem::transmute(self.code.add(OFF_ENTRY));
            stub();
            self.publish_guest_fault(super::veh::disarm(), guest_bounds, draw);

            let out_base = self.data.offset(OFF_OUT as isize);
            let mut out = X86State::zeroed();
            for (i, gpr) in out.gpr.iter_mut().enumerate().take(8) {
                *gpr = (out_base.add(i * 8) as *const u32).read() as u64;
            }
            out.rflags = (out_base.add(OFF_RFLAGS as usize) as *const u32).read() as u64;

            let xmm_out = self.data.offset(OFF_XMM_OUT as isize) as *const u128;
            for (i, xmm) in out.xmm.iter_mut().enumerate().take(8) {
                *xmm = xmm_out.add(i).read();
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

/// The contract [`Mode32Oracle::run`] enforces on the state it is handed.
///
/// A 32-bit excursion cannot carry the upper half of a GPR, and it cannot carry
/// R8-R15 or XMM8-XMM15 at all — they do not exist in the mode the body runs
/// in. Refusing such a state is the point: truncating it quietly would hand the
/// hardware a *different* input than the one the case gave remu64, and the two
/// would then agree about something nobody asked.
fn assert_mode32_expressible(state: &X86State, draw: Option<(&str, usize)>) {
    // Only build the prefix on rejection, never on a successful draw.
    let prefix = || match draw {
        Some((name, iter)) => format!("{name} at iteration {iter}: "),
        None => String::new(),
    };
    for (i, &gpr) in state.gpr.iter().enumerate().take(8) {
        assert!(
            gpr <= u32::MAX as u64,
            "{}{} is {:#x}: a 32-bit excursion carries 32 bits of it, so a state \
             holding more is one the two engines would not share",
            prefix(),
            super::state::GPR_NAMES[i],
            state.gpr[i]
        );
    }
    for i in 8..16 {
        assert_eq!(
            state.gpr[i],
            0,
            "{}{} does not exist in 32-bit mode and must be zero here",
            prefix(),
            super::state::GPR_NAMES[i]
        );
        assert_eq!(
            state.xmm[i],
            0,
            "{}xmm{i} does not exist in 32-bit mode and must be zero here",
            prefix()
        );
    }
    assert!(
        state.ymm_hi.iter().all(|&hi| hi == 0),
        "{}the Mode32 oracle transfers no YMM upper half",
        prefix()
    );
}

/// Narrow a generated state into the subset a 32-bit excursion can carry: the
/// low 32 bits of the eight architectural GPRs, the low eight XMMs, the flags
/// and MXCSR.
///
/// Everything the excursion cannot transfer is zeroed here, deliberately and in
/// one place, so that [`assert_mode32_expressible`] accepts the result and both
/// engines are afterwards given the identical thing.
pub fn narrow_to_mode32(state: &X86State) -> X86State {
    let mut out = X86State::zeroed();
    for i in 0..8 {
        out.gpr[i] = state.gpr[i] & u32::MAX as u64;
    }
    out.xmm[..8].copy_from_slice(&state.xmm[..8]);
    out.rflags = RFLAGS_BASE | (state.rflags & STATE_FLAGS);
    out.mxcsr = state.mxcsr;
    out
}

/// The six segment selectors this process is executing with, read out of the
/// segment registers themselves.
///
/// This is [`NativeOracle::data_base`]'s shape applied to a second host fact:
/// a value the **host** determines, that remu64 is then handed, so the two
/// engines are given the same input rather than compared on two different
/// ones. It exists for `final_forms.rs`'s `the_segment_reads`, which stores
/// and pushes selectors, and it is deliberately not a hard-coded `0x53`:
/// whatever a platform numbers its selectors, the case seeds remu64 with the
/// number this process actually has.
///
/// Read once. A user-mode thread's own CS, SS, DS, ES, FS and GS do not change
/// under it — the Mode32 excursion in this file restores every one of them
/// before it returns — so caching the answer costs nothing and keeps the
/// per-draw path free of inline assembly.
pub fn host_selectors() -> &'static HostSelectors {
    static SELECTORS: std::sync::OnceLock<HostSelectors> = std::sync::OnceLock::new();
    SELECTORS.get_or_init(HostSelectors::read)
}

/// See [`host_selectors`]. Ordered as `iced`'s `Register::CS..GS` are, which is
/// the order the seeding loop in `remu.rs` walks.
pub struct HostSelectors {
    pub cs: u16,
    pub ss: u16,
    pub ds: u16,
    pub es: u16,
    pub fs: u16,
    pub gs: u16,
}

impl HostSelectors {
    fn read() -> Self {
        // Named `sel_*` rather than `cs`/`ss`/...: this file glob-imports
        // `iced_x86::code_asm`, where those six names are assembler operands.
        let sel_cs: u16;
        let sel_ss: u16;
        let sel_ds: u16;
        let sel_es: u16;
        let sel_fs: u16;
        let sel_gs: u16;
        // SAFETY: `tests/` is exempt from the workspace's `unsafe` ban so that
        // the oracle can ask the machine directly, which is what this is. Six
        // register-to-register reads of a segment register: no memory, no
        // stack, no flags, and nothing written but the six destinations.
        unsafe {
            std::arch::asm!(
                "mov {a:x}, cs",
                "mov {b:x}, ss",
                "mov {c:x}, ds",
                "mov {d:x}, es",
                "mov {e:x}, fs",
                "mov {f:x}, gs",
                a = out(reg) sel_cs,
                b = out(reg) sel_ss,
                c = out(reg) sel_ds,
                d = out(reg) sel_es,
                e = out(reg) sel_fs,
                f = out(reg) sel_gs,
                options(nomem, nostack, preserves_flags),
            );
        }
        Self {
            cs: sel_cs,
            ss: sel_ss,
            ds: sel_ds,
            es: sel_es,
            fs: sel_fs,
            gs: sel_gs,
        }
    }
}

/// Regain the host only from storage outside both dispatch stacks.
const _: () = {
    assert!(
        OFF_HOST >= OFF_HOST_YMM + 10 * 32,
        "the host-save block must sit above every transfer area"
    );
    assert!(
        OFF_HOST as usize >= PAGE_SIZE,
        "the host-save block must be above the stub's stack, or the exception \
         dispatch a fault runs writes over it before the recovery pad can read \
         it -- see DISPATCH_HEADROOM"
    );

    assert!(OFF_HOST as usize + 0x48 <= DATA_SIZE);
    assert!(COMPAT_STACK_BYTES >= DISPATCH_HEADROOM + 8);
    assert!(COMPAT_STACK_BYTES.is_multiple_of(16));
};

/// The exemptions this file owns: encodings **no case can be written for**
/// because of something that is true of the *reference*, not of remu64.
///
/// They live here rather than in `census.rs` because the reason is a property
/// of the stub above and of the machine it runs on, and this is the file that
/// argues both. `main.rs`'s "Not covered, and why" list states each of them in
/// prose; this is the same statement in a form the census can subtract, so
/// that "exempt" is a decision a reader can see and count rather than a silent
/// absence from a gap list.
///
/// # Why DIV and IDIV are not here
///
/// They used to be in the first exemption below, on the strength of #DE. That
/// was a *choice* dressed as an impossibility, and the review caught it. The
/// harness already constrains generated inputs **after** the draw and in one
/// place — [`Case::cl_max`](crate::Case::cl_max) rewrites the low byte of RCX
/// so a shift count stays in range, and
/// [`Case::implicit_pointer`](crate::Case::implicit_pointer) rewrites a whole
/// GPR so an implicitly-addressed destination lands in the scratch window. A
/// constraint of the same shape (`divisor |= 1` and then `rdx %= divisor`, or
/// its signed counterpart) makes #DE **architecturally impossible** rather than
/// merely unlikely, and the stub never sees a fault at all.
///
/// So a DIV/IDIV case can be written. It was not, for a while, and "not yet
/// written" is a gap rather than an exemption — which is the one thing an
/// exemption must never be used to hide, and is why the eight `CODE64` rows and
/// six `CODE32` rows sat in the gap list where the next planner would see them.
///
/// **They are covered now.** The constraint is
/// [`DivPlan`](crate::DivPlan) — `divisor |= 1`, then the dividend's high half
/// bounded so the quotient must fit — and it is applied in `run_case` and
/// `run_mode32_case` alike; the cases are `final_forms.rs`'s `the_divides` and
/// the six divide rows of its `CODE32` roster. What stays exempt is only the
/// *faulting inputs*: with the constraint removed the test process exits with
/// `STATUS_INTEGER_OVERFLOW` rather than a case going red, which is this
/// item's first exemption happening for real and is how that claim was
/// checked rather than asserted. remu64's own `#DE` path is
/// `remu64/tests/mul_div_test.rs`'s `test_div_by_zero`.
pub(crate) const ORACLE_EXEMPTIONS: &[crate::census::Exemption] = &[
    crate::census::Exemption {
        label: "remu64 delegates the interrupt to a hook",
        reason: "INT3, INT imm8 and SYSCALL are not uncomparable because of the \
                 harness -- that reason was measured and it is gone. The \
                 vectored handler in veh.rs catches all three inside the stub \
                 and resumes: measured on this host, int3 arrives as 0x80000003 \
                 and int 0x40 as 0xC0000005, while SYSCALL does not fault at all \
                 because it is a legal user-mode instruction that enters the \
                 kernel. What has no second half is remu64's side, and by \
                 design: execute_int, execute_int3 and execute_syscall call \
                 HookManager::on_interrupt and return Ok, which is how a \
                 minidump trace emulates a syscall, and this harness installs no \
                 hook. A case would be red on every draw for a design decision \
                 rather than a defect, and would be silenced by whoever hit it \
                 next -- the RDTSC argument, one instruction class along. UD2 \
                 and the three IRET widths were exempt on the old sentence and \
                 are covered now; see faults.rs. Hand-written for these three: \
                 interrupt_test.rs. See this item's doc comment.",
        covers: delegated_to_an_interrupt_hook,
    },
    crate::census::Exemption {
        label: "host state remu64 deliberately does not model",
        reason: "these are not merely hard to compare, they are wrong to \
                 compare: since cb5bfdd remu64's TSC is a deterministic \
                 emulated counter precisely so that traces reproduce, while \
                 the host's is a free-running clock, and remu64's CPUID \
                 answers for remu64 rather than for this machine. A case for \
                 one would report a divergence on every iteration and be \
                 silenced by whoever hit it next. SGDT and SIDT are the same \
                 case one register file along, and measurably so: the host \
                 stores a live kernel descriptor-table base -- 0xfffff8534b590000 \
                 and 0xfffff80000100000 on this machine, per-processor values \
                 that move when the thread migrates -- against remu64's zeroed \
                 gdtr/idtr, on every draw. SLDT and SMSW are NOT here; they are \
                 the next entry, for the opposite reason. See this item's doc \
                 comment and main.rs.",
        covers: reads_host_state_remu64_does_not_model,
    },
    crate::census::Exemption {
        label: "no architectural answer to compare",
        reason: "SLDT and SMSW read state that has no architecturally-fixed \
                 value: remu64 answers from a fixed plausible constant \
                 (`CpuState::new` sets ldtr = 0 and cr0 = 0x80050033) and the \
                 host answers for whatever OS it booted. Measured on this \
                 machine, the two answers are IDENTICAL -- host sldt = 0x0000, \
                 smsw = 0x80050033; remu64 sldt = 0x0000, smsw = 0x80050033 -- \
                 so a case here would be green today, and that is exactly why \
                 there is not one. The agreement is a coincidence of two \
                 constants, not a property either engine has to keep: 0x80050033 \
                 is the standard Windows x64 CR0 and Windows x64 uses no LDT. A \
                 case would pin remu64's constant to this host's and go red the \
                 day either moved, for no defect -- which is CLAUDE.md's \
                 'follow the SDM rather than the host' rule. What the exemption \
                 does not say is that remu64's answers are right; whether it \
                 should answer at all is P1.13-shaped, and this oracle cannot \
                 be what decides it. See this item's doc comment and main.rs.",
        covers: has_no_architectural_answer,
    },
];

/// The encodings that leave the stub the hard way and **still** have no case,
/// now that the harness can catch the ones that do.
///
/// This used to be one list of eight names under one sentence -- *the stub is
/// executed in-process, so an exception it raises kills the test process
/// instead of failing a case* -- and that sentence has been measured and is
/// false. [`super::veh`] catches an exception inside the stub, names it and
/// resumes; `UD2` and the three `IRET` widths are covered by `faults.rs` and
/// have left both lists. What remains is two facts that were hiding inside
/// one sentence, and they are opposite to each other in the way `SLDT`/`SMSW`
/// turned out to be opposite to `SGDT`/`SIDT`:
///
/// * [`DELEGATED_TO_AN_INTERRUPT_HOOK`] -- the hardware refuses (or, for
///   `SYSCALL`, does something considerably worse than refuse) and **remu64
///   does not**, deliberately. Nothing about the harness is in the way.
/// * [`FAULTS_INSIDE_THE_EXCURSION`] -- empty since `INTO` is covered by
///   `mode32_trunc.rs`. Kept as a list so the census walk still compiles.
///
/// Both are `const` slices rather than `matches!` bodies so that
/// `census::tests::every_faulting_encoding_named_is_a_live_row` can walk the
/// entries themselves. `no_exemption_is_dead` cannot: it iterates *rules*, so
/// a name that stops matching any `Executes` row hides behind its neighbours.
/// `Code::Int1` did exactly that -- `NoArm` in both bitnesses, exempting
/// nothing, and passing -- until the entry-level test found it and it was
/// dropped.
pub(crate) const DELEGATED_TO_AN_INTERRUPT_HOOK: &[Code] =
    &[Code::Int3, Code::Int_imm8, Code::Syscall];

/// Empty: `INTO` is a Mode32 `.faulting()` case in `mode32_trunc.rs`.
/// Kept as a list so `every_faulting_encoding_named_is_a_live_row` still walks it.
pub(crate) const FAULTS_INSIDE_THE_EXCURSION: &[Code] = &[];

fn delegated_to_an_interrupt_hook(code: Code) -> bool {
    DELEGATED_TO_AN_INTERRUPT_HOOK.contains(&code)
}

/// The encodings whose correct answer is that the two engines disagree, **on
/// every draw**.
///
/// # Why `SGDT` and `SIDT` are here and not in the gap list
///
/// They are the `RDTSC` case rather than the `DIV` one. Both already execute in
/// remu64 and store a base and limit for descriptor tables remu64 does not
/// have; on the host they store the kernel's real GDT and IDT bases, which are
/// per-processor and change when the thread migrates. Measured on this machine,
/// with remu64 driven through the engine and the host asked by inline `asm!`:
///
/// ```text
/// host   sgdt=[7f, 00, 00, 00, 59, 4b, 53, f8, ff, ff]   (base 0xfffff853_4b590000)
/// host   sidt=[ff, 0f, 00, 10, 00, 00, 00, f8, ff, ff]   (base 0xfffff800_00100000)
/// remu64 sgdt=[00, 00, 00, 00, 00, 00, 00, 00, 00, 00]
/// remu64 sidt=[00, 00, 00, 00, 00, 00, 00, 00, 00, 00]
/// ```
///
/// That is not a gap a constraint can close, and the distinction from `DIV` is
/// exactly the one the review drew there. `DIV` faults on a *subset* of inputs
/// and the harness can shape the input out of that subset, after which the
/// remaining comparison is arithmetic both engines are obliged to agree about.
/// There is no subset of any input for which remu64's zeroed `gdtr` equals a
/// live kernel address: the divergence is in the *answer*, on every draw, and a
/// case for one would be red from the first iteration and silenced by whoever
/// hit it next. That is the `RDTSC` argument verbatim, which is why they join
/// it.
///
/// **`SLDT` and `SMSW` used to be here and are not any more**, and the entry is
/// worth keeping in the past tense because the reason this list gave for them
/// was measurably false: it said there is no subset of any input for which
/// remu64's invented `CR0` equals this machine's, and on this machine the two
/// are equal on every draw. They are [`has_no_architectural_answer`] now, which
/// is the true reason and the opposite fact.
fn reads_host_state_remu64_does_not_model(code: Code) -> bool {
    matches!(
        code,
        Code::Cpuid
            | Code::Rdtsc
            | Code::Rdtscp
            | Code::Sgdt_m1632
            | Code::Sgdt_m1664
            | Code::Sidt_m1632
            | Code::Sidt_m1664
            // The `66`-prefixed forms, which exist only at CODE32 and store a
            // 24-bit base: the same live kernel address against the same
            // zeroed `gdtr`/`idtr`, three bytes narrower. They were the census's
            // two `no-twin-row` residue rows until `mode32_residue.rs` named
            // them here; see its header.
            | Code::Sgdt_m1632_16
            | Code::Sidt_m1632_16
    )
}

/// `SLDT` and `SMSW`: the encodings whose two answers **agree today, by
/// coincidence**.
///
/// The opposite fact from the exemption above, which is why it is a second
/// entry rather than six more names in the first one. `CpuState::new`
/// (`cpu.rs`) sets `ldtr: 0` and `cr0: 0x8005_0033`; this host answers with
/// exactly those. Measured, remu64 driven through the engine and the host asked
/// by inline `asm!`:
///
/// ```text
/// host   sldt=0x0000 smsw=0x80050033
/// remu64 sldt=0x0000 smsw=0x80050033
/// agree: sldt=true smsw=true
/// ```
///
/// So six `CODE64` rows would compare equal on every draw with no seeding and
/// no harness change, and they are still exempt — because a green case is not
/// the same thing as a case worth having. `0x8005_0033` is the standard Windows
/// x64 `CR0` (PG, AM, WP, NE, ET, MP, PE) and Windows x64 does not use an LDT;
/// the agreement is between two constants nobody is obliged to keep equal, and
/// a case would pin remu64's to this host's. That is CLAUDE.md's "follow the
/// SDM rather than the host" rule, and the day either constant moved — a
/// different OS, or remu64 deciding to model `CR0` properly — the case would go
/// red for no defect. There is no architectural answer here to compare against
/// instead: the SDM fixes neither value.
///
/// What the exemption does **not** say is that the invented answers are right.
/// Whether remu64 should answer at all, or refuse, is a live question and it is
/// P1.13-shaped: a decision about the emulator, recorded in the surface file as
/// `Executes` today. Exempting the rows says only that this oracle cannot be
/// the thing that decides it.
fn has_no_architectural_answer(code: Code) -> bool {
    matches!(
        code,
        Code::Sldt_rm16
            | Code::Sldt_r32m16
            | Code::Sldt_r64m16
            | Code::Smsw_rm16
            | Code::Smsw_r32m16
            | Code::Smsw_r64m16
    )
}

#[cfg(test)]
mod admission_context {
    use super::{X86State, assert_mode32_expressible};

    #[test]
    fn private_control_stack_keeps_its_full_dispatch_budget_outside_the_data_reservation() {
        use super::{COMPAT_STACK_BYTES, DATA_SIZE, DISPATCH_HEADROOM, Mode32Oracle};
        // Construction only: test Windows' actual placements, with no stub or
        // exception. Do not write into a suspect overlap in order to detect it.
        let oracle = Mode32Oracle::new();
        let top = oracle.compat_stack() as usize;
        let private = oracle.control_stack.base.as_ptr() as usize..top;
        let data = oracle.data as usize;
        let shared = data - DISPATCH_HEADROOM..data + DATA_SIZE;
        assert_eq!(private.len(), COMPAT_STACK_BYTES);
        assert_eq!(top % 16, 0);
        assert!(private.contains(&(top - 8 - DISPATCH_HEADROOM)));
        assert!(private.end <= shared.start || shared.end <= private.start);
    }

    #[test]
    fn setup_opcode_requires_an_exact_complete_instruction_in_the_retained_prefix() {
        use iced_x86::Code;
        let ip = 0x3000;
        // The middle byte would decode independently as NOP; the final 0F
        // is incomplete. Neither is evidence for an instruction boundary.
        let bytes = [0x6a, 0x90, 0x90, 0x0f];
        let op = |at| super::recorded_setup_instruction(&bytes, ip, at).map(|i| i.code());
        assert_eq!(op(ip), Some(Code::Pushd_imm8));
        assert_eq!(op(ip + 2), Some(Code::Nopd));
        for at in [0, ip - 1, ip + 1, ip + 3, ip + 4, u64::MAX] {
            assert_eq!(op(at), None);
        }
        assert_eq!(super::recorded_setup_instruction(&[], ip, ip), None);
    }

    #[test]
    fn setup_ends_at_the_first_guest_byte_in_the_final_encoding() {
        use super::{Mode32Oracle, OFF_BODY32, OFF_TRAMPOLINE};
        use iced_x86::{Decoder, DecoderOptions, Mnemonic};

        let oracle = Mode32Oracle::new();
        for at in [0x3010_0000u64, 0x7100_0000] {
            // One ordinary MOV with a distinct immediate, also as the first
            // of a multi-instruction body that spans two assembler data rows.
            let mut guest = vec![0xb8, 0x78, 0x56, 0x34, 0x12];
            for pad in [0, 20] {
                guest.extend(std::iter::repeat_n(0x90, pad));
                let body = at + OFF_BODY32 as u64;
                let (bytes, first) = oracle
                    .body32_stub(&guest, body, at + OFF_TRAMPOLINE as u64)
                    .unwrap();
                let mut matches = Decoder::with_ip(32, &bytes, body, DecoderOptions::NONE)
                    .into_iter()
                    .filter(|i| i.mnemonic() == Mnemonic::Mov && i.immediate32() == 0x12345678);
                assert_eq!(matches.next().expect("fixture guest MOV").ip(), first);
                assert!(matches.next().is_none());
                let begin = (first - body) as usize;
                assert_eq!(&bytes[begin..begin + guest.len()], guest);
            }
        }
    }

    #[test]
    fn harness_faults_clear_the_last_guest_fault_without_hiding_external_events() {
        use super::{HostFault, Mode32Oracle, OFF_BODY32};
        let mut o = Mode32Oracle::new();
        let base = o.code as u64;
        let insn = [0xb8, 0x78, 0x56, 0x34, 0x12];
        o.compile(&insn).unwrap(); // Obtain the real layout; never call the stub.
        let bounds @ (first, end) = o.guest_bounds.unwrap();
        assert!(first > base + OFF_BODY32 as u64);
        assert_eq!(end - first, insn.len() as u64);
        let offset = 17;
        let external = HostFault {
            in_stub: false,
            address: offset,
            offset,
            rip: offset,
            code: 0,
            rcx: 0,
            rsi: 0,
            rdi: 0,
            rax: 0,
            rsp: None,
            eflags: 0,
            access: None,
            cs: 0,
            ss: 0,
        };
        o.publish_guest_fault(Some(external), bounds, None);
        assert_eq!(o.last_fault(), Some(external));
        let setup = HostFault {
            in_stub: true,
            address: base + offset,
            ..external
        };
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            o.publish_guest_fault(Some(setup), bounds, Some(("fixture", 1)))
        }));
        assert!(refused.is_err());
        assert_eq!(o.last_fault(), None);
        let guest = HostFault {
            in_stub: true,
            address: first,
            ..external
        };
        o.publish_guest_fault(Some(guest), bounds, None);
        assert_eq!(o.last_fault(), Some(guest));
        // At the exclusive end the guest has finished. Accepting an AV in
        // output capture as a guest refusal can produce false hardware parity.
        for address in [end, base + super::OFF_TRAMPOLINE as u64] {
            let event = HostFault {
                code: 0xc0000005,
                address,
                rip: address,
                offset: address - base,
                ..guest
            };
            let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                o.publish_guest_fault(Some(event), bounds, None)
            }));
            assert!(refused.is_err());
            assert_eq!(o.last_fault(), None);
        }
    }

    /// Exercise both halves of setup (the Rust writer and the assembled reader).
    /// Stop before MOVBE, never enter compatibility mode on the host, and give
    /// simulated setup no write access to the oracle's transfer or guest data.
    #[test]
    fn movbe_store_inputs_reach_the_guest_boundary_intact() {
        use super::{
            DATA_SIZE, Mode32Oracle, OFF_BODY32, OFF_TRAMPOLINE, PAGE_SIZE, RFLAGS_BASE, STACK_HI,
            STACK_LO, STATE_FLAGS,
        };
        use crate::state::{GPR_REGS, XMM_REGS};
        use crate::{
            Case, DEFAULT_SEED, Rng, X87_SRC_B, apply_pins, asm32, gen_state, narrow_to_mode32,
            seed_for,
        };
        use iced_x86::code_asm::{dword_ptr, eax, esp};
        use remu64::memory::MemoryTrait as _;
        use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register};

        let mut o = Mode32Oracle::new();
        let case = Case::mode32(
            "mode32 movbe m32,eax",
            asm32(|a| a.movbe(dword_ptr(esp + X87_SRC_B + 1), eax)),
        );
        let data = o.data_base();
        let code = o.code as u64;
        let begin = code + OFF_BODY32 as u64;
        let (bytes, end) = o
            .body32_stub(&case.insn, begin, code + OFF_TRAMPOLINE as u64)
            .unwrap();
        let prefix = &bytes[..(end - begin) as usize];
        let private_top = u64::from(o.compat_stack());
        let mut stack = vec![0; STACK_HI - STACK_LO];
        let mut rng = Rng::new(seed_for(DEFAULT_SEED, &case.name));
        for draw in 0..256 {
            let mut wanted = narrow_to_mode32(&gen_state(
                &mut rng,
                o.stack_pointer(),
                case.lanes,
                case.kind,
                false,
            ));
            apply_pins(&case, &mut wanted);
            for chunk in stack.chunks_mut(8) {
                chunk.copy_from_slice(&rng.next_u64().to_le_bytes()[..chunk.len()]);
            }
            if draw == 29 {
                assert_eq!(
                    [
                        wanted.gpr[0],
                        wanted.gpr[1],
                        wanted.gpr[2],
                        wanted.gpr[3],
                        wanted.gpr[5],
                        wanted.gpr[6],
                        wanted.gpr[7]
                    ],
                    [0xaaaaaaaa, 0, 0xfffffffd, 0x7ffffffe, 0x1f, 0xf, 0x7f],
                    "not the recorded MOVBE stream"
                );
            }
            o.stage_input(&wanted, &stack, Some((&case.name, draw)));
            // SAFETY: the oracle owns a VirtualAlloc-initialized DATA_SIZE-byte
            // region, still live here, without concurrent access.
            let staged = unsafe { std::slice::from_raw_parts(o.data, DATA_SIZE) };
            let rw = Permission::READ | Permission::WRITE;
            let mut e: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
            e.memory.map(code, PAGE_SIZE, rw).unwrap();
            e.memory.write(begin, prefix).unwrap();
            e.memory
                .protect(code, PAGE_SIZE, Permission::READ | Permission::EXEC)
                .unwrap();
            e.memory.map(data, DATA_SIZE, rw).unwrap();
            e.memory.write(data, staged).unwrap();
            e.memory.protect(data, DATA_SIZE, Permission::READ).unwrap();
            e.memory
                .map(private_top - PAGE_SIZE as u64, PAGE_SIZE, rw)
                .unwrap();
            e.reg_write(Register::ESP, private_top);
            e.emu_start(begin, end, 0, 64).unwrap();
            assert_eq!(
                e.reg_read(Register::RIP),
                end,
                "draw {draw}: setup did not finish"
            );
            for (i, r) in GPR_REGS[..8].iter().enumerate() {
                assert_eq!(e.reg_read(*r), wanted.gpr[i], "draw {draw}: GPR {i}");
            }
            for (i, r) in XMM_REGS[..8].iter().enumerate() {
                assert_eq!(e.xmm_read(*r), wanted.xmm[i], "draw {draw}: XMM {i}");
            }
            assert_eq!(
                e.flags_read().bits(),
                RFLAGS_BASE | (wanted.rflags & STATE_FLAGS),
                "draw {draw}: EFLAGS"
            );
            assert_eq!(e.cpu.mxcsr, wanted.mxcsr, "draw {draw}: MXCSR");
            assert_eq!(
                &staged[STACK_LO..STACK_HI],
                stack.as_slice(),
                "draw {draw}: staged guest stack"
            );
        }
    }

    #[test]
    fn valid_boundary_input_is_not_modified() {
        let mut state = X86State::zeroed();
        state.gpr[7] = u64::from(u32::MAX);
        state.xmm[7] = u128::MAX;
        let before = state;
        assert_mode32_expressible(&state, Some(("valid", 3)));
        assert!(state == before);
    }

    #[test]
    fn every_refusal_keeps_the_draw_and_the_reason() {
        for (index, reason) in ["rax", "r8", "xmm8", "YMM upper half"].iter().enumerate() {
            let mut state = X86State::zeroed();
            match index {
                0 => state.gpr[0] = 1 << 32,
                1 => state.gpr[8] = 1,
                2 => state.xmm[8] = 1,
                _ => state.ymm_hi[0] = 1,
            }
            let before = state;
            let panic = std::panic::catch_unwind(|| {
                assert_mode32_expressible(&state, Some(("fixture", index)));
            })
            .expect_err("unrepresentable state must still be refused");
            let message = panic.downcast_ref::<String>().expect("formatted assertion");
            assert!(message.contains(&format!("fixture at iteration {index}: ")));
            assert!(message.contains(reason));
            assert!(state == before);
        }
    }
}
