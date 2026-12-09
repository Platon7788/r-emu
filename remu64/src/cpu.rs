//! Architectural state: what a register is here, and what [`CpuState`] holds.
//!
//! # Registers are named, not numbered
//!
//! [`Register`] has one variant per architectural register *name*, so `RAX`,
//! `EAX`, `AX`, `AL` and `AH` are five variants that all reach `regs[0]`. That
//! is what lets an accessor take a decoded operand and do the right width
//! without a separate size argument, and it is why
//! [`Register::parent_64`] exists: to get back to the storage.
//!
//! # Reading a register: two lanes
//!
//! Every accessor comes in a panicking form ([`CpuState::read_reg`]) and a
//! fallible one ([`CpuState::try_read_reg`]). They are not two styles of the
//! same thing: the first is for a register named in source, where the wrong
//! class is a bug in the file you are reading; the second is for a register that
//! arrived from a decoded instruction, a socket or a user. Keep the panicking
//! lane off any path that takes a register from outside.
//!
//! # What is state here and is not modelled
//!
//! [`CpuState`] holds several fields the engine stores faithfully and never
//! *acts* on — the descriptor-table registers, `CR0`, and nine of the
//! [`Flags`]. They exist so that `PUSHF`, `SGDT`, `SMSW` and their neighbours
//! report something a protected binary recognises, and so that a host can set
//! them. Each says so on its own doc; the one most likely to surprise is
//! [`Flags::TF`], which does not single-step anything.

use crate::error::{EmulatorError, Result};
use crate::f80::{Class, F80};
use bitflags::bitflags;
use std::fmt;

/// Every register this engine can name, at every width.
///
/// # What the families are, and which of them a guest can reach
///
/// * **General purpose**, at four widths — `RAX`/`EAX`/`AX`/`AL`/`AH` and the
///   same for the other fifteen. All of them index the same sixteen `u64`s;
///   [`parent_64`](Self::parent_64) maps a name back to its storage and
///   [`size`](Self::size) gives the width in bytes.
/// * **`RIP` and `RFLAGS`**, which are readable and writable through the same
///   accessors as a GPR. Writing `RIP` from a hook is how a consumer redirects
///   execution — with the caveats in
///   [`HookManager`](crate::hooks::HookManager#redirect--only-from-hooks-that-run-during-execution).
/// * **The six segment registers.** Reading one yields its **selector**, not
///   its base. The base is a separate field a *host* sets
///   ([`Engine::set_gs_base`](crate::Engine::set_gs_base)); no guest
///   instruction moves it.
/// * **`XMM0`-`XMM31` and `YMM0`-`YMM31`**, which are the same storage seen at
///   two widths — `XMM`*n* is the low half of `YMM`*n*. The upper sixteen of
///   each exist in [`CpuState`] and are addressable through this API, but **no
///   guest instruction can reach them**: they require an EVEX encoding, and
///   `engine/evex.rs` refuses those by feature rather than running them on a VEX
///   handler.
/// * **`K0`-`K7`**, the AVX-512 mask registers, present on the same terms: real
///   storage, no encoding that touches it.
///
/// # Why there is no `MM0`-`MM7`
///
/// `MMi` is not storage of its own: it is the significand of physical x87
/// register `Ri`, read and written through [`FpuState::mm_read`] and
/// [`FpuState::mm_write`]. A variant here would be a second name for state the
/// x87 file already holds. See the [crate root](crate).
///
/// The variants themselves carry no documentation, deliberately. They are the
/// architecture's own register names, they mean exactly what the manual says
/// they mean, and a hundred and forty-eight lines of `/// The RCX register.`
/// would bury the four paragraphs above without adding anything to them.
///
/// `expect` rather than `allow`: if the variants are ever documented, the
/// attribute is stale, and this way the compiler says so instead of the line
/// sitting here claiming a decision nobody is making any more.
#[expect(missing_docs)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Register {
    RAX,
    RBX,
    RCX,
    RDX,
    RSI,
    RDI,
    RBP,
    RSP,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    RIP,
    RFLAGS,
    CS,
    DS,
    ES,
    FS,
    GS,
    SS,
    EAX,
    EBX,
    ECX,
    EDX,
    ESI,
    EDI,
    EBP,
    ESP,
    R8D,
    R9D,
    R10D,
    R11D,
    R12D,
    R13D,
    R14D,
    R15D,
    AX,
    BX,
    CX,
    DX,
    SI,
    DI,
    BP,
    SP,
    R8W,
    R9W,
    R10W,
    R11W,
    R12W,
    R13W,
    R14W,
    R15W,
    AL,
    BL,
    CL,
    DL,
    AH,
    BH,
    CH,
    DH,
    SIL,
    DIL,
    BPL,
    SPL,
    R8B,
    R9B,
    R10B,
    R11B,
    R12B,
    R13B,
    R14B,
    R15B,
    XMM0,
    XMM1,
    XMM2,
    XMM3,
    XMM4,
    XMM5,
    XMM6,
    XMM7,
    XMM8,
    XMM9,
    XMM10,
    XMM11,
    XMM12,
    XMM13,
    XMM14,
    XMM15,
    XMM16,
    XMM17,
    XMM18,
    XMM19,
    XMM20,
    XMM21,
    XMM22,
    XMM23,
    XMM24,
    XMM25,
    XMM26,
    XMM27,
    XMM28,
    XMM29,
    XMM30,
    XMM31,
    YMM0,
    YMM1,
    YMM2,
    YMM3,
    YMM4,
    YMM5,
    YMM6,
    YMM7,
    YMM8,
    YMM9,
    YMM10,
    YMM11,
    YMM12,
    YMM13,
    YMM14,
    YMM15,
    YMM16,
    YMM17,
    YMM18,
    YMM19,
    YMM20,
    YMM21,
    YMM22,
    YMM23,
    YMM24,
    YMM25,
    YMM26,
    YMM27,
    YMM28,
    YMM29,
    YMM30,
    YMM31,
    K0,
    K1,
    K2,
    K3,
    K4,
    K5,
    K6,
    K7,
}

impl Register {
    /// Width in bytes of the register this name denotes.
    ///
    /// A property of the *name*, not of the storage: `AL` is 1 and `RAX` is 8
    /// though both live in `regs[0]`. The two answers worth checking before
    /// relying on them are the segment registers, which are 2 (a selector, not
    /// the 8-byte base beside it), and `K0`-`K7`, which are 8 because an
    /// AVX-512BW mask is 64 bits wide however few of them an instruction uses.
    pub fn size(&self) -> usize {
        use Register::*;
        match self {
            XMM0 | XMM1 | XMM2 | XMM3 | XMM4 | XMM5 | XMM6 | XMM7 | XMM8 | XMM9 | XMM10 | XMM11
            | XMM12 | XMM13 | XMM14 | XMM15 | XMM16 | XMM17 | XMM18 | XMM19 | XMM20 | XMM21
            | XMM22 | XMM23 | XMM24 | XMM25 | XMM26 | XMM27 | XMM28 | XMM29 | XMM30 | XMM31 => 16,
            YMM0 | YMM1 | YMM2 | YMM3 | YMM4 | YMM5 | YMM6 | YMM7 | YMM8 | YMM9 | YMM10 | YMM11
            | YMM12 | YMM13 | YMM14 | YMM15 | YMM16 | YMM17 | YMM18 | YMM19 | YMM20 | YMM21
            | YMM22 | YMM23 | YMM24 | YMM25 | YMM26 | YMM27 | YMM28 | YMM29 | YMM30 | YMM31 => 32,
            K0 | K1 | K2 | K3 | K4 | K5 | K6 | K7 => 8,
            RAX | RBX | RCX | RDX | RSI | RDI | RBP | RSP | R8 | R9 | R10 | R11 | R12 | R13
            | R14 | R15 | RIP | RFLAGS => 8,
            EAX | EBX | ECX | EDX | ESI | EDI | EBP | ESP | R8D | R9D | R10D | R11D | R12D
            | R13D | R14D | R15D => 4,
            AX | BX | CX | DX | SI | DI | BP | SP | CS | DS | ES | FS | GS | SS | R8W | R9W
            | R10W | R11W | R12W | R13W | R14W | R15W => 2,
            AL | BL | CL | DL | AH | BH | CH | DH | SIL | DIL | BPL | SPL | R8B | R9B | R10B
            | R11B | R12B | R13B | R14B | R15B => 1,
        }
    }

    /// The 64-bit register this name is part of, or `None` if it is not part
    /// of one.
    ///
    /// The way to ask "do these two operands touch the same storage?", which a
    /// bare `==` cannot answer: `AH` and `AL` are different variants and the
    /// same byte-pair of `RAX`. `None` covers the vector and mask files and the
    /// segment registers - the last of these because a selector is not a slice
    /// of any 64-bit register, whatever `size()` reports.
    ///
    /// `RIP` and `RFLAGS` map to themselves. They have no narrower spellings
    /// here, so the identity is the honest answer rather than a special case.
    pub fn parent_64(&self) -> Option<Register> {
        use Register::*;
        match self {
            RAX | EAX | AX | AL | AH => Some(RAX),
            RBX | EBX | BX | BL | BH => Some(RBX),
            RCX | ECX | CX | CL | CH => Some(RCX),
            RDX | EDX | DX | DL | DH => Some(RDX),
            RSI | ESI | SI | SIL => Some(RSI),
            RDI | EDI | DI | DIL => Some(RDI),
            RBP | EBP | BP | BPL => Some(RBP),
            RSP | ESP | SP | SPL => Some(RSP),
            R8 | R8D | R8W | R8B => Some(R8),
            R9 | R9D | R9W | R9B => Some(R9),
            R10 | R10D | R10W | R10B => Some(R10),
            R11 | R11D | R11W | R11B => Some(R11),
            R12 | R12D | R12W | R12B => Some(R12),
            R13 | R13D | R13W | R13B => Some(R13),
            R14 | R14D | R14W | R14B => Some(R14),
            R15 | R15D | R15W | R15B => Some(R15),
            RIP => Some(RIP),
            RFLAGS => Some(RFLAGS),
            _ => None,
        }
    }

    /// Whether this names a 128-bit vector register.
    ///
    /// `XMM`*n* and `YMM`*n* are the same storage, so this is a question about
    /// the *name* and about which accessor will take it: it is exactly the set
    /// [`CpuState::try_read_xmm`] accepts. `YMM0` answers `false` here even
    /// though its low half is `XMM0`.
    pub fn is_xmm(&self) -> bool {
        use Register::*;
        matches!(
            self,
            XMM0 | XMM1
                | XMM2
                | XMM3
                | XMM4
                | XMM5
                | XMM6
                | XMM7
                | XMM8
                | XMM9
                | XMM10
                | XMM11
                | XMM12
                | XMM13
                | XMM14
                | XMM15
                | XMM16
                | XMM17
                | XMM18
                | XMM19
                | XMM20
                | XMM21
                | XMM22
                | XMM23
                | XMM24
                | XMM25
                | XMM26
                | XMM27
                | XMM28
                | XMM29
                | XMM30
                | XMM31
        )
    }

    /// Whether this names a 256-bit vector register - the counterpart of
    /// [`is_xmm`](Self::is_xmm), and the set [`CpuState::try_read_ymm`]
    /// accepts.
    pub fn is_ymm(&self) -> bool {
        use Register::*;
        matches!(
            self,
            YMM0 | YMM1
                | YMM2
                | YMM3
                | YMM4
                | YMM5
                | YMM6
                | YMM7
                | YMM8
                | YMM9
                | YMM10
                | YMM11
                | YMM12
                | YMM13
                | YMM14
                | YMM15
                | YMM16
                | YMM17
                | YMM18
                | YMM19
                | YMM20
                | YMM21
                | YMM22
                | YMM23
                | YMM24
                | YMM25
                | YMM26
                | YMM27
                | YMM28
                | YMM29
                | YMM30
                | YMM31
        )
    }
}

/// `reg` is too wide for the accessor that was called; `alternative` names
/// the one that fits.
fn wrong_class(reg: Register, alternative: &str) -> EmulatorError {
    EmulatorError::InvalidRegister(format!(
        "{:?} does not fit in a u64, use {} instead",
        reg, alternative
    ))
}

/// `reg` belongs to some other register file than the one the accessor serves.
fn not_in_file(reg: Register, file: &str) -> EmulatorError {
    EmulatorError::InvalidRegister(format!("{:?} is not in the {} register file", reg, file))
}

bitflags! {
    /// `RFLAGS`, named bit by bit.
    ///
    /// **Eight of these the engine computes and acts on; one it reads only to
    /// gate a pop; the other nine it only stores.** That split is the useful
    /// thing to know here, and it is not visible from the SDM:
    ///
    /// * *Live* — `CF`, `PF`, `AF`, `ZF`, `SF`, `OF` are written by arithmetic
    ///   and read by the conditional branches and `SETcc`; `DF` is read by every
    ///   string operation; `RESERVED1` is forced set.
    /// * *Read by `POPF` alone* — `IOPL`. The engine models execution at CPL 3,
    ///   and `POPF`/`POPFD`/`POPFQ` read `IOPL` from the *current* flags to
    ///   decide whether the image's `IF` is installed: it is not when
    ///   `CPL > IOPL`, which is the SDM's rule and, with `IOPL` zero, the
    ///   common case. `IOPL` itself, `VIP`, `VIF` and `VM` are *kept* across
    ///   every pop rather than loaded from the image, whatever the width; the
    ///   32- and 64-bit pops clear `RF` and the 16-bit one leaves it. Nothing
    ///   else reads `IOPL`: `IN`/`OUT` reach a hook rather than a permission
    ///   check.
    /// * *Stored only* — `TF`, `IF`, `NT`, `RF`, `VM`, `AC`, `VIF`, `VIP`,
    ///   `ID`. They survive `PUSHF`/`POPF` (subject to the pop rule above, and
    ///   `PUSHFD`/`PUSHFQ` store `RF` and `VM` as 0 in the image) and
    ///   `LAHF`/`SAHF` so a guest that saves and restores its flags gets them
    ///   back, and `CLI`/`STI` move `IF`. Nothing in the engine reads any of
    ///   them, and the one most likely to be assumed otherwise is
    ///   [`TF`](Self::TF).
    ///
    /// One known inconsistency in the CPL 3 model: `CLI`/`STI` still move `IF`
    /// unconditionally, where silicon at `CPL > IOPL` raises `#GP` and moves
    /// nothing. `POPF` follows the privilege rule and `CLI`/`STI` do not; that
    /// is a follow-up, recorded here rather than fixed here.
    ///
    /// `bits()` is the raw `u64`, which is what a trace records — a
    /// [`Flags`] value names only the bits above, and `POPF` can leave others
    /// set.
    #[derive(Debug, Clone, Copy)]
    pub struct Flags: u64 {
        /// Carry out of the most significant bit; also the borrow for
        /// subtraction and the bit `RCL`/`RCR`/`ADC`/`SBB` rotate through.
        const CF = 1 << 0;
        /// Hardwired to 1 on real hardware. Modelled so PUSHF/LAHF report it
        /// and POPF/SAHF cannot clear it.
        const RESERVED1 = 1 << 1;
        /// Even parity of the **low byte** of the result, not of the whole
        /// result.
        const PF = 1 << 2;
        /// Carry out of bit 3, for the BCD instructions.
        const AF = 1 << 4;
        /// The result was zero.
        const ZF = 1 << 6;
        /// Copy of the result's most significant bit.
        const SF = 1 << 7;
        /// Trap flag. **Stored and never acted on: setting it does not
        /// single-step.** A guest that sets `TF` expecting a `#DB` after the
        /// next instruction gets nothing; to step, drive the engine one
        /// instruction at a time or install an `on_code` hook.
        const TF = 1 << 8;
        /// Interrupt enable. Moved by `CLI`/`STI` and read by nothing — this
        /// engine models user-mode execution and delivers no interrupts. A
        /// `POPF` at the modelled CPL 3 keeps it rather than installing the
        /// image's bit whenever `CPL > IOPL`; see the type doc.
        const IF = 1 << 9;
        /// Direction flag: string operations count down when set. One of the
        /// live ones, and the only live flag no arithmetic instruction writes.
        const DF = 1 << 10;
        /// Signed overflow.
        const OF = 1 << 11;
        /// I/O privilege level, two bits wide. Read by `POPF`/`POPFD`/`POPFQ`
        /// to decide whether `IF` is installed from the image (it is not when
        /// `CPL > IOPL`, at the modelled CPL 3), and kept rather than loaded
        /// by every pop. That is the whole of the privilege model: `IN`/`OUT`
        /// reach a hook rather than a permission check.
        const IOPL = 3 << 12;
        /// Nested task. Stored only; there are no task gates here.
        const NT = 1 << 14;
        /// Resume flag. Stored only, as debug exceptions are not delivered;
        /// never set by the engine, and cleared by the 32- and 64-bit `POPF`
        /// as the SDM's pseudocode says.
        const RF = 1 << 16;
        /// Virtual-8086 mode. Stored only — see
        /// [`EngineMode::Mode16`](crate::EngineMode::Mode16), which is 16-bit
        /// decoding on a flat address space and not a real-mode model.
        const VM = 1 << 17;
        /// Alignment check. Stored only: no access in this engine faults for
        /// misalignment on account of this bit. The instructions that *do*
        /// require alignment enforce it unconditionally.
        const AC = 1 << 18;
        /// Virtual interrupt flag. Stored only.
        const VIF = 1 << 19;
        /// Virtual interrupt pending. Stored only.
        const VIP = 1 << 20;
        /// Whether `CPUID` is available — settable, which is how a guest tests
        /// for it. Stored only: `CPUID` executes here regardless.
        const ID = 1 << 21;
    }
}

/// All architectural state, in one clonable struct.
///
/// Every field is public: setting a run up, saving a context and inspecting one
/// from a hook are all direct field access, and the accessor methods on this
/// type exist for the cases where a [`Register`] value has to be resolved to a
/// field rather than named in source.
///
/// **This is what a [`Trace`](crate::trace::Trace) must reproduce exactly.**
/// Replaying a trace's deltas onto its initial state has to be bit-equal to
/// [`Engine::context_save`](crate::Engine::context_save), so every field here
/// has a [`StateWrite`](crate::trace::StateWrite) arm — a field added without
/// one is a field replay would silently leave behind.
#[derive(Debug, Clone)]
pub struct CpuState {
    /// The sixteen 64-bit general-purpose registers, in the architecture's own
    /// encoding order: `RAX`, `RCX`, `RDX`, `RBX`, `RSP`, `RBP`, `RSI`, `RDI`,
    /// then `R8`-`R15`. Not the order [`Register`] declares them in.
    pub regs: [u64; 16],
    /// The vector register file as `[low_128, high_128]` per register. `XMM`*n*
    /// **is** `ymm_regs[n][0]`, which is why an SSE write must leave
    /// `ymm_regs[n][1]` alone and a VEX write must zero it.
    ///
    /// Thirty-two entries though only sixteen are reachable: the upper half
    /// needs an EVEX encoding, and this engine refuses those.
    pub ymm_regs: [[u128; 2]; 32],
    /// `K0`-`K7`. Real storage that no executable encoding reaches, for the
    /// reason above; a host may still read and write them.
    pub k_regs: [u64; 8],
    /// SSE control/status register (MXCSR): bits 0-5 exception flags (sticky),
    /// 6 DAZ, 7-12 exception masks, 13-14 rounding control, 15 FTZ. Only the
    /// low 16 bits are defined; 16-31 are reserved and read as zero.
    pub mxcsr: u32,
    /// The instruction pointer. `step` advances it past the decoded instruction
    /// *before* executing, so a handler that reads it sees the next
    /// instruction's address — which is what the relative branches need.
    pub rip: u64,
    /// `RFLAGS`. See [`Flags`] for which of the bits the engine acts on and
    /// which it only carries.
    pub rflags: Flags,
    /// The six segment registers, selector and base each. A guest can move only
    /// the selectors.
    pub segments: SegmentRegisters,
    /// The x87 stack, its control and status words, and its tag word — in the
    /// hardware's 80-bit format rather than as `f64`s, which is a correctness
    /// requirement and not an implementation detail. [`FpuState::st_regs`]
    /// records why.
    pub fpu: FpuState,
    /// Global descriptor table register, as reported by `SGDT`.
    pub gdtr: DescriptorTableRegister,
    /// Interrupt descriptor table register, as reported by `SIDT`.
    pub idtr: DescriptorTableRegister,
    /// Local descriptor table selector, as reported by `SLDT`.
    pub ldtr: u16,
    /// Control register 0, as reported by `SMSW`.
    pub cr0: u64,
    /// Time-stamp counter reported by `RDTSC`/`RDTSCP`, advanced by a
    /// fixed [`TSC_TICKS_PER_READ`] per read.
    ///
    /// Deliberately a counter rather than the host clock. Emulation has to
    /// be reproducible to be useful — a trace that reads the TSC and
    /// branches on it otherwise takes a different path run to run, and the
    /// same input stops producing the same output. It also keeps the
    /// deltas an anti-debug timing check computes small and constant,
    /// which is what such a check expects to see on an unwatched process.
    ///
    /// Set this directly to start from some other value.
    pub tsc: u64,
}

/// How far [`CpuState::tsc`] advances per `RDTSC`/`RDTSCP`.
///
/// Nonzero so back-to-back reads strictly increase (code that spins until
/// the TSC changes must terminate), and small so the elapsed time a
/// timing check infers stays well under any "am I being single-stepped"
/// threshold.
pub const TSC_TICKS_PER_READ: u64 = 100;

/// The base/limit pair a `SGDT`/`SIDT` pseudo-descriptor exposes.
///
/// Nothing in the engine consults these — there is no descriptor table walk —
/// but protected binaries read them as an environment fingerprint, so a
/// consumer that wants a specific answer sets them on [`CpuState`] directly.
/// They default to zero, which is honest about the emulator not having a real
/// table rather than impersonating some particular host.
///
/// # The instructions that query a descriptor are refused, on purpose
///
/// `LAR`, `LSL`, `VERR`, `VERW` and `STR` take a *selector* and answer from the
/// descriptor it names. There is no table here for them to read, so all fifteen
/// encodings fall through the dispatch match and halt the guest with
/// `UnsupportedInstruction`. That is the decision (plan item X2), not an
/// omission, and the reasoning is worth keeping next to the state a reader would
/// otherwise assume backs them:
///
/// * **A model would answer wrongly and silently.** An empty GDT — which is what
///   `gdtr`'s default is — makes every selector fail its limit check, so `VERR`
///   on a perfectly ordinary Windows selector would clear `ZF` where the machine
///   sets it and the guest would take the other branch with nothing raised.
///   Halting is the worse-looking answer and the better one.
/// * **It could not be held honest either.** The differential oracle can read a
///   selector's rights on the host (`tests/differential/mode32.rs`'s `lar`), but
///   the host's GDT lives in kernel memory and is unreadable at CPL 3, so the
///   harness cannot give both engines the same table. A case would either check
///   `LAR` against `LAR` or have no second engine at all. This is the
///   `SLDT`/`SMSW` problem — an invented constant that happens to match this
///   host — with a whole table instead of one value.
/// * **They are barely there.** Measured over the 43-binary `SysWOW64` sample:
///   605 sites across the five, in 13-16 of 43 files by a *linear* sweep — and
///   exactly **one** survives an export-anchored decode, against a baseline that
///   predicts ~141. Like most of that sample's tail, they are jump-table bytes
///   read as code. See `remu64-coverage/src/main.rs`, "How much noise, measured".
///   The x64 sample — 58 of the 59 entries in `samples/deep64.list` are present
///   on the measuring host — is *function-scoped*, so that discount does not
///   apply to it and it was measured separately, against a `.pdata`-seeded
///   descent with **88.22%** recall: `STR` 0 of 20 sites, `VERR` 0 of 37,
///   `VERW` 0 of 19, `LAR` 0 of 4 — and `LSL` **2 of 3, both in `ntdll.dll`**.
///   Those two are one real idiom, and it argues the same way: `mov eax, 0x53;
///   lsl eax, eax` reads the limit of a Windows-specific selector on the way to
///   `gs:[0x1860]`. The right answer there is a platform constant this engine
///   cannot know, which is the `SLDT`/`SMSW` case exactly — so halting is right,
///   and inventing a limit would be a fingerprint of a machine remu64 is not.
///
/// A consumer that genuinely needs them wants a descriptor model, and that is a
/// feature to argue for in the change that adds it — including what it does
/// about a guest whose table is empty.
// `PartialEq`/`Eq`/`Hash` are here for
// [`DescriptorTableOutcome`](crate::DescriptorTableOutcome): a hook answers
// `SGDT`/`SIDT` with one of these, and a test that pins what the guest saw has
// to be able to compare two of them. Two `u64`/`u16` pairs, so the derives are
// the obvious ones and carry no argument beyond that.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct DescriptorTableRegister {
    /// Linear address the table would start at. Zero by default, and nothing
    /// reads it — see the type's own documentation for why that is the honest
    /// answer rather than a placeholder.
    pub base: u64,
    /// Size of the table minus one, as the pseudo-descriptor encodes it.
    pub limit: u16,
}

/// x87 FPU state
///
/// A client may load and read the whole state, at the registers' full 80 bits:
///
/// ```
/// use remu64::{Engine, EngineMode, F80, OwnedMemory};
///
/// let mut engine: Engine<OwnedMemory> = Engine::new(EngineMode::Mode64);
/// let (control, status, tags) = (0x027fu16, 0x3000u16, 0x0fffu16);
/// let mut st = [[0u8; 10]; 8];
/// st[0] = F80::PI.to_bytes();
/// st[1] = F80::ONE.to_bytes();
///
/// let fpu = &mut engine.cpu.fpu;
/// fpu.control_word = control;
/// // TOP lives in its own field: set it before any `ST(i)` is written.
/// fpu.top = (status >> 11 & 7) as u8;
/// fpu.status_word = status & !0x3800;
/// for (i, bytes) in st.into_iter().enumerate() {
///     fpu.write_st(i as u8, F80::from_bytes(bytes));
/// }
/// // As `FRSTOR` does: only "empty" is taken from the word, the rest follows
/// // from the registers.
/// fpu.load_tag_word(tags);
///
/// let fpu = &engine.cpu.fpu;
/// assert_eq!(fpu.status_word_with_top(), status);
/// assert_eq!(fpu.tag_word, tags);
/// assert_eq!(fpu.read_st(0).to_bytes(), st[0]);
/// ```
#[derive(Debug, Clone)]
pub struct FpuState {
    /// FPU register stack (ST0-ST7), in the hardware's own 80-bit double
    /// extended format.
    ///
    /// **This used to be an `[f64; 8]`, and that was the largest measured
    /// correctness divergence in the engine.** The record is worth keeping,
    /// because the shape of the defect is not obvious and the fix is not a
    /// tolerance.
    ///
    /// Precision control (`FCW[9:8]`) narrows the *significand* and leaves the
    /// exponent alone. So the hardware computes at 64, 53 or 24 significand bits
    /// into a register that still has a 15-bit exponent, and the store to
    /// `m64fp` rounds a **second** time; an engine computing straight into an
    /// `f64` rounds once. Two populations diverge by one ulp as a result:
    ///
    /// * results below `2^-1022` at any precision control, which sit in the
    ///   register as ordinary normals and are put onto the subnormal grid by the
    ///   store; and
    /// * at `0x037F` — PC = `11b`, the control word the FPU powers up in, that
    ///   `FNINIT` restores and that real x87 code does not change — **2.18% of
    ///   `FDIV` and 2.47% of `FSQRT` results**, plus `FDIVR` 0.17% and `FMUL`
    ///   0.001%. That is the regime nearly every program this engine runs is in.
    ///
    /// Both are now zero, because the arithmetic happens where the hardware's
    /// does: [`crate::f80`] holds add, subtract, multiply, divide and square
    /// root over a 64-bit significand, honoring both the precision-control and
    /// the rounding-control fields, and the narrowing to `m32fp`/`m64fp` is a
    /// separate, second rounding exactly as the store is. `FLD m80fp` and
    /// `FSTP m80fp` round-trip bit for bit, which retired the oracle exemption
    /// those two forms used to hold, and `FILD m64int` no longer rounds integers
    /// past `2^53`.
    ///
    /// FPREM and FPREM1 reduce the binary80 operands in bounded steps.
    /// F2XM1, FYL2X and FYL2XP1 retain extended inputs in their defined
    /// numerical domains. FPATAN and the trigonometric kernels still narrow
    /// finite operands to binary64; do not assume hardware-bit-exact
    /// transcendental results.
    ///
    /// Two tests in `tests/differential/x87.rs` —
    /// `subnormal_quotient_agrees_with_the_hardware` and
    /// `default_precision_control_agrees_with_the_hardware` — pin one draw from
    /// each precision regime by its exact bytes, so this stays a checked fact
    /// rather than a paragraph.
    pub st_regs: [F80; 8],
    /// Top of stack pointer (0-7), `ST(0) = st_regs[top]`
    pub top: u8,
    /// FPU control word
    pub control_word: u16,
    /// FPU status word
    pub status_word: u16,
    /// FPU tag word (2 bits per register: 00=valid, 01=zero, 10=special, 11=empty)
    pub tag_word: u16,
    /// Address of the last non-control x87 instruction executed (FIP).
    ///
    /// Maintained by the engine rather than by the individual handlers,
    /// because `FNSTENV` and friends must *not* overwrite it with their own
    /// address — that exception is what makes the packer `GetEIP` idiom
    /// (`fldz; fnstenv [esp-0Ch]; pop eax`) yield the address of the `fldz`.
    pub last_instruction_pointer: u64,
}

impl Default for FpuState {
    fn default() -> Self {
        Self {
            st_regs: [F80::ZERO; 8],
            top: 0,
            control_word: 0x037F, // Default: all exceptions masked, round to nearest, 64-bit precision
            status_word: 0,
            tag_word: 0xFFFF, // All registers empty (11 for each)
            last_instruction_pointer: 0,
        }
    }
}

/// x87 tag values (Intel SDM Vol. 1 Table 8-1), two bits per register in
/// [`FpuState::tag_word`]. Named because `0b11` at a call site says nothing
/// about which of the four it is, and because `FXAM`'s empty class is decided
/// by exactly this comparison.
pub const FPU_TAG_VALID: u16 = 0b00;
/// See [`FPU_TAG_VALID`].
pub const FPU_TAG_ZERO: u16 = 0b01;
/// See [`FPU_TAG_VALID`]. NaN or infinity — *not* a denormal, for the reason
/// `FpuState::tag_for` gives.
pub const FPU_TAG_SPECIAL: u16 = 0b10;
/// See [`FPU_TAG_VALID`].
pub const FPU_TAG_EMPTY: u16 = 0b11;

impl FpuState {
    /// Get the physical register index for ST(i)
    #[inline]
    pub fn st_index(&self, i: u8) -> usize {
        ((self.top + i) & 7) as usize
    }

    /// Read ST(i)
    #[inline]
    pub fn read_st(&self, i: u8) -> F80 {
        self.st_regs[self.st_index(i)]
    }

    /// Read ST(i) narrowed to an `f64`, round-to-nearest.
    ///
    /// A convenience for callers *outside* the engine — tests, tracers, a host
    /// that wants a number to print. It is lossy by construction: the register
    /// is 80 bits wide and this is 64 of them. Nothing in `src/` may use it on a
    /// path that then writes the value back, which is the whole reason
    /// [`FpuState::st_regs`] stopped being an `f64` array.
    #[inline]
    pub fn read_st_f64(&self, i: u8) -> f64 {
        self.read_st(i).to_f64()
    }

    /// The two-bit tag of ST(i) — [`FPU_TAG_VALID`], [`FPU_TAG_ZERO`],
    /// [`FPU_TAG_SPECIAL`] or [`FPU_TAG_EMPTY`].
    ///
    /// Indexed by `ST(i)`, not by physical register: [`Self::tag_word`] is laid
    /// out physically, which is what `FXSAVE` and `FNSTENV` want, and which is
    /// the *other* order from the one `FXAM` and the stack-fault rules ask
    /// questions in. Doing the rotation here rather than at each call site is
    /// what keeps the two from being confused.
    #[inline]
    pub fn tag_of(&self, i: u8) -> u16 {
        (self.tag_word >> (self.st_index(i) * 2)) & 0b11
    }

    /// Write ST(i)
    #[inline]
    pub fn write_st(&mut self, i: u8, value: F80) {
        let idx = self.st_index(i);
        self.st_regs[idx] = value;
        self.set_tag(idx, Self::tag_for(value));
    }

    /// Push a value onto the FPU stack (decrements TOP and writes to new ST(0))
    pub fn push(&mut self, value: F80) {
        self.top = (self.top.wrapping_sub(1)) & 7;
        self.st_regs[self.top as usize] = value;
        self.set_tag(self.top as usize, Self::tag_for(value));
    }

    /// Tag `FSTENV`/`FNSAVE` report for a slot holding `value`
    /// (Intel SDM Vol. 1 Table 8-1): 00 valid, 01 zero, 10 special
    /// (NaN, infinity, denormal or an unsupported encoding), 11 empty.
    ///
    /// The tag describes the *register*, in the register's own 80-bit format —
    /// which is the distinction that decides the denormal row, and decides it
    /// the other way from the obvious reading. Extended precision's exponent
    /// range is vastly wider than double's, so every finite nonzero `f64`,
    /// subnormals emphatically included, is an ordinary **normal** number once
    /// it is on the stack and tags as valid. `FLD m64fp` of `5e-324` followed by
    /// `FNSTENV` reports valid on the hardware, not special.
    ///
    /// A register that genuinely is denormal — exponent field zero, integer bit
    /// clear — reaches this engine only through `FLD m80fp`, `FRSTOR`,
    /// `FXRSTOR` or an arithmetic underflow past `2^-16382`, all of which became
    /// possible when the stack stopped being an `f64`. It tags special, and so
    /// does an unsupported encoding.
    fn tag_for(value: F80) -> u16 {
        match value.class() {
            Class::Zero => FPU_TAG_ZERO,
            Class::Normal => FPU_TAG_VALID,
            Class::Denormal | Class::Infinity | Class::Nan | Class::Unsupported => FPU_TAG_SPECIAL,
        }
    }

    fn set_tag(&mut self, idx: usize, tag: u16) {
        let shift = idx * 2;
        self.tag_word = (self.tag_word & !(0b11 << shift)) | (tag << shift);
    }

    /// Install the tag word an `FLDENV` or `FRSTOR` image carries — which is
    /// **not** the same as storing it.
    ///
    /// The hardware keeps one *valid* bit per physical register and derives the
    /// two-bit tag from the register's contents whenever it is asked for one,
    /// so only "empty against not-empty" survives a load. Measured on the host:
    /// `fninit; fld 1.5; fldenv <tag word 0xAAAA>; fnstenv` reports `0x1555`,
    /// not the `0xAAAA` that went in — every not-empty slot came back re-derived
    /// from its value, seven zeros tagged `01` and the loaded 1.5 tagged `00`.
    /// `0x5555` and `0x0000` over the same stack report `0x1555` too, and
    /// `0xFFFF` — all empty — is the one word that survives unchanged.
    ///
    /// So an implementation that assigned `tag_word = stored` would agree with
    /// the hardware only on the all-empty image, and disagree on every image a
    /// real `FNSAVE` ever wrote.
    ///
    /// `FXRSTOR`'s abridged byte says the same thing in one bit per register;
    /// [`FpuState::load_fxsave`] spells that path out separately because the
    /// field is a different width, but it is this rule.
    pub fn load_tag_word(&mut self, stored: u16) {
        let mut rebuilt = 0u16;
        for (physical, &reg) in self.st_regs.iter().enumerate() {
            let tag = if (stored >> (physical * 2)) & 0b11 == FPU_TAG_EMPTY {
                FPU_TAG_EMPTY
            } else {
                Self::tag_for(reg)
            };
            rebuilt |= tag << (physical * 2);
        }
        self.tag_word = rebuilt;
    }

    /// The status word as `FNSTSW`/`FNSTENV` observe it.
    ///
    /// TOP is kept in its own field for convenience, but architecturally it
    /// lives in status-word bits 11-13, so it has to be folded back in
    /// whenever the word is handed to guest code.
    pub fn status_word_with_top(&self) -> u16 {
        (self.status_word & !0x3800) | ((self.top as u16 & 7) << 11)
    }

    /// Pop the FPU stack (increments TOP, marks old ST(0) as empty)
    pub fn pop(&mut self) {
        // Mark current ST(0) as empty (11)
        let tag_shift = (self.top as usize) * 2;
        self.tag_word |= FPU_TAG_EMPTY << tag_shift;
        self.top = (self.top + 1) & 7;
    }

    /// `MMi`: the low 64 bits (the significand) of **physical** register `Ri`,
    /// whatever TOP is.
    ///
    /// MMX has no register file of its own; its eight registers are the x87
    /// registers' significands (Intel SDM Vol. 3A §12.2, Table 12-2). Measured on
    /// the host: with TOP 6, `movq mm3, m64` writes physical register 3. Reading
    /// changes nothing here; the state change every MMX instruction makes is
    /// [`FpuState::enter_mmx`].
    #[inline]
    pub fn mm_read(&self, i: u8) -> u64 {
        let bytes = self.st_regs[usize::from(i & 7)].to_bytes();
        u64::from_le_bytes(bytes[..8].try_into().expect("eight of ten bytes"))
    }

    /// Write `MMi`: `value` into the significand of physical register `Ri`, and
    /// bits 79:64 (sign and exponent) set to all ones, as an MMX write does
    /// (SDM Vol. 3A Table 12-2; measured on the host). The register's tag is
    /// re-derived from its new contents, which is what the hardware reports.
    pub fn mm_write(&mut self, i: u8, value: u64) {
        let index = usize::from(i & 7);
        let register = F80::new(true, 0x7FFF, value);
        self.st_regs[index] = register;
        self.set_tag(index, Self::tag_for(register));
    }

    /// What every MMX instruction except `EMMS` does to the x87 state, reading
    /// or writing: TOP to 0 and every register not empty (SDM Vol. 3A Table
    /// 12-2). The tags are then derived from the contents, as the hardware
    /// reports them: the probe's `fninit; fld1; fldz; movq mm3, m64; fnstenv`
    /// gives `0x1595`. The rest of the status word, the control word and the
    /// instruction and data pointers are untouched.
    pub fn enter_mmx(&mut self) {
        self.top = 0;
        self.load_tag_word(0);
    }

    /// `EMMS`: every tag empty and TOP to 0 (SDM Vol. 3A Table 12-2, and the
    /// host from TOP 6); the registers keep their contents.
    pub fn emms(&mut self) {
        self.top = 0;
        self.tag_word = 0xFFFF;
    }
}

/// The six segment registers.
///
/// Ordinary code touches at most one of them: on Win64 `GS` carries the TEB, on
/// Win32 `FS` does, and the other four have zero bases that no reference adds
/// anyway. Set the one you need through
/// [`Engine::set_gs_base`](crate::Engine::set_gs_base) or
/// [`set_fs_base`](crate::Engine::set_fs_base) rather than by hand, so the
/// intent is greppable.
#[derive(Debug, Clone)]
pub struct SegmentRegisters {
    /// Code segment. Its selector is what a far branch writes; nothing derives
    /// a code base from it in `Mode64`.
    pub cs: SegmentDescriptor,
    /// Data segment.
    pub ds: SegmentDescriptor,
    /// Extra segment.
    pub es: SegmentDescriptor,
    /// The TEB pointer on 32-bit Windows, where user code reads `fs:[0x18]`.
    pub fs: SegmentDescriptor,
    /// The TEB pointer on 64-bit Windows, where user code reads `gs:[0x30]`.
    pub gs: SegmentDescriptor,
    /// Stack segment.
    pub ss: SegmentDescriptor,
}

/// One segment register: the selector a guest can move, and the descriptor
/// fields a host supplies.
///
/// **Only `selector` and `base` do anything.** `selector` is what reading the
/// register through [`Register::CS`] and friends yields and what a segment load
/// writes; `base` is what an explicit segment prefix adds to an address. The
/// other two are carried faithfully through a context and a trace and are read
/// by nothing — there is no limit check and no rights check in this engine,
/// because there is no descriptor table for one to come from. See
/// [`DescriptorTableRegister`] for the argument.
#[derive(Debug, Clone, Copy)]
pub struct SegmentDescriptor {
    /// The 16-bit selector. The only part a guest instruction can change: a
    /// `mov ds, ax` writes this and leaves `base` exactly as it was.
    pub selector: u16,
    /// Linear base added to a reference that carries this segment's prefix.
    /// Established by the host; no guest instruction moves it.
    pub base: u64,
    /// Segment limit. Stored and never enforced.
    pub limit: u32,
    /// Type, DPL, present bit and the rest of the access-rights byte-pair.
    /// Stored and never consulted.
    pub attributes: u16,
}

impl Default for SegmentDescriptor {
    fn default() -> Self {
        Self {
            selector: 0,
            base: 0,
            limit: 0xFFFFFFFF,
            attributes: 0x0093,
        }
    }
}

impl Default for SegmentRegisters {
    fn default() -> Self {
        Self {
            cs: SegmentDescriptor {
                selector: 0x10,
                ..Default::default()
            },
            ds: Default::default(),
            es: Default::default(),
            fs: Default::default(),
            gs: Default::default(),
            ss: Default::default(),
        }
    }
}

impl Default for CpuState {
    fn default() -> Self {
        Self::new()
    }
}

impl CpuState {
    /// MXCSR control and status bits supported by this virtual CPU.
    ///
    /// This is the mask reported by FXSAVE, not the current value of MXCSR
    /// or a property of the host. Use it when serializing guest CPU state.
    /// The fixed guest includes DAZ and does not advertise AMD MisAlignSse (MM).
    pub const fn mxcsr_mask(&self) -> u32 {
        0x0000_ffff
    }

    /// The state a user-mode thread actually starts in, not an all-zero
    /// struct.
    ///
    /// Registers and the vector file are zero, but four fields are not, and the
    /// values are chosen so a guest that inspects its environment sees a
    /// plausible one: `MXCSR = 0x1F80` (every exception masked,
    /// round-to-nearest), `RFLAGS = 0x202`, `CR0 = 0x8005_0033` — what `SMSW`
    /// reports on a paged protected-mode OS — and `CS` selector `0x10`. Each is
    /// commented at its line with what it stands for.
    pub fn new() -> Self {
        Self {
            regs: [0; 16],
            ymm_regs: [[0; 2]; 32],
            k_regs: [0; 8],
            // 0x1F80: all exceptions masked, round-to-nearest, FTZ/DAZ off —
            // the architectural power-on / thread-start default.
            mxcsr: 0x1F80,
            rip: 0,
            // 0x202 — what a user-mode thread actually starts with.
            rflags: Flags::RESERVED1 | Flags::IF,
            segments: SegmentRegisters::default(),
            fpu: FpuState::default(),
            gdtr: DescriptorTableRegister::default(),
            idtr: DescriptorTableRegister::default(),
            ldtr: 0,
            // PE|MP|ET|NE|WP|PG — what a user-mode thread on a paged
            // protected-mode OS actually observes through SMSW.
            cr0: 0x8005_0033,
            tsc: 0,
        }
    }

    /// Read a register whose value is a 64-bit scalar.
    ///
    /// # Panics
    ///
    /// If `reg` is a vector register, which is wider than the return type.
    /// Call this only with a register named in source; when the register
    /// comes from a decoded operand, use [`try_read_reg`](Self::try_read_reg).
    pub fn read_reg(&self, reg: Register) -> u64 {
        self.try_read_reg(reg)
            .unwrap_or_else(|err| panic!("{}", err))
    }

    /// [`read_reg`](Self::read_reg) for a register that is not known to be a
    /// 64-bit scalar one — a decoded operand, say.
    pub fn try_read_reg(&self, reg: Register) -> Result<u64> {
        use Register::*;
        Ok(match reg {
            RAX => self.regs[0],
            RBX => self.regs[3],
            RCX => self.regs[1],
            RDX => self.regs[2],
            RSI => self.regs[6],
            RDI => self.regs[7],
            RBP => self.regs[5],
            RSP => self.regs[4],
            R8 => self.regs[8],
            R9 => self.regs[9],
            R10 => self.regs[10],
            R11 => self.regs[11],
            R12 => self.regs[12],
            R13 => self.regs[13],
            R14 => self.regs[14],
            R15 => self.regs[15],
            RIP => self.rip,
            RFLAGS => self.rflags.bits(),
            EAX => self.regs[0] as u32 as u64,
            EBX => self.regs[3] as u32 as u64,
            ECX => self.regs[1] as u32 as u64,
            EDX => self.regs[2] as u32 as u64,
            ESI => self.regs[6] as u32 as u64,
            EDI => self.regs[7] as u32 as u64,
            EBP => self.regs[5] as u32 as u64,
            ESP => self.regs[4] as u32 as u64,
            R8D => self.regs[8] as u32 as u64,
            R9D => self.regs[9] as u32 as u64,
            R10D => self.regs[10] as u32 as u64,
            R11D => self.regs[11] as u32 as u64,
            R12D => self.regs[12] as u32 as u64,
            R13D => self.regs[13] as u32 as u64,
            R14D => self.regs[14] as u32 as u64,
            R15D => self.regs[15] as u32 as u64,
            AX => self.regs[0] as u16 as u64,
            BX => self.regs[3] as u16 as u64,
            CX => self.regs[1] as u16 as u64,
            DX => self.regs[2] as u16 as u64,
            SI => self.regs[6] as u16 as u64,
            DI => self.regs[7] as u16 as u64,
            BP => self.regs[5] as u16 as u64,
            SP => self.regs[4] as u16 as u64,
            R8W => self.regs[8] as u16 as u64,
            R9W => self.regs[9] as u16 as u64,
            R10W => self.regs[10] as u16 as u64,
            R11W => self.regs[11] as u16 as u64,
            R12W => self.regs[12] as u16 as u64,
            R13W => self.regs[13] as u16 as u64,
            R14W => self.regs[14] as u16 as u64,
            R15W => self.regs[15] as u16 as u64,
            AL => self.regs[0] as u8 as u64,
            BL => self.regs[3] as u8 as u64,
            CL => self.regs[1] as u8 as u64,
            DL => self.regs[2] as u8 as u64,
            AH => (self.regs[0] >> 8) as u8 as u64,
            BH => (self.regs[3] >> 8) as u8 as u64,
            CH => (self.regs[1] >> 8) as u8 as u64,
            DH => (self.regs[2] >> 8) as u8 as u64,
            SIL => self.regs[6] as u8 as u64,
            DIL => self.regs[7] as u8 as u64,
            BPL => self.regs[5] as u8 as u64,
            SPL => self.regs[4] as u8 as u64,
            R8B => self.regs[8] as u8 as u64,
            R9B => self.regs[9] as u8 as u64,
            R10B => self.regs[10] as u8 as u64,
            R11B => self.regs[11] as u8 as u64,
            R12B => self.regs[12] as u8 as u64,
            R13B => self.regs[13] as u8 as u64,
            R14B => self.regs[14] as u8 as u64,
            R15B => self.regs[15] as u8 as u64,
            CS => self.segments.cs.selector as u64,
            DS => self.segments.ds.selector as u64,
            ES => self.segments.es.selector as u64,
            FS => self.segments.fs.selector as u64,
            GS => self.segments.gs.selector as u64,
            SS => self.segments.ss.selector as u64,
            XMM0 | XMM1 | XMM2 | XMM3 | XMM4 | XMM5 | XMM6 | XMM7 | XMM8 | XMM9 | XMM10 | XMM11
            | XMM12 | XMM13 | XMM14 | XMM15 | XMM16 | XMM17 | XMM18 | XMM19 | XMM20 | XMM21
            | XMM22 | XMM23 | XMM24 | XMM25 | XMM26 | XMM27 | XMM28 | XMM29 | XMM30 | XMM31 => {
                return Err(wrong_class(reg, "read_xmm"));
            }
            YMM0 | YMM1 | YMM2 | YMM3 | YMM4 | YMM5 | YMM6 | YMM7 | YMM8 | YMM9 | YMM10 | YMM11
            | YMM12 | YMM13 | YMM14 | YMM15 | YMM16 | YMM17 | YMM18 | YMM19 | YMM20 | YMM21
            | YMM22 | YMM23 | YMM24 | YMM25 | YMM26 | YMM27 | YMM28 | YMM29 | YMM30 | YMM31 => {
                return Err(wrong_class(reg, "read_ymm"));
            }
            K0 => self.k_regs[0],
            K1 => self.k_regs[1],
            K2 => self.k_regs[2],
            K3 => self.k_regs[3],
            K4 => self.k_regs[4],
            K5 => self.k_regs[5],
            K6 => self.k_regs[6],
            K7 => self.k_regs[7],
        })
    }

    /// # Panics
    ///
    /// If `reg` is not an XMM register. Use
    /// [`try_read_xmm`](Self::try_read_xmm) for a decoded operand.
    pub fn read_xmm(&self, reg: Register) -> u128 {
        self.try_read_xmm(reg)
            .unwrap_or_else(|err| panic!("{}", err))
    }

    /// Read the low 128 bits of a vector register.
    ///
    /// Accepts exactly the names [`Register::is_xmm`] answers `true` for. A
    /// `YMM*` is **refused rather than truncated**: the two names denote the
    /// same storage, so quietly taking one would lose the caller's statement
    /// about which half they meant, and that is the mistake the fallible lane
    /// exists to catch. Everything else is refused as belonging to another
    /// register file.
    pub fn try_read_xmm(&self, reg: Register) -> Result<u128> {
        use Register::*;
        Ok(match reg {
            XMM0 => self.ymm_regs[0][0],
            XMM1 => self.ymm_regs[1][0],
            XMM2 => self.ymm_regs[2][0],
            XMM3 => self.ymm_regs[3][0],
            XMM4 => self.ymm_regs[4][0],
            XMM5 => self.ymm_regs[5][0],
            XMM6 => self.ymm_regs[6][0],
            XMM7 => self.ymm_regs[7][0],
            XMM8 => self.ymm_regs[8][0],
            XMM9 => self.ymm_regs[9][0],
            XMM10 => self.ymm_regs[10][0],
            XMM11 => self.ymm_regs[11][0],
            XMM12 => self.ymm_regs[12][0],
            XMM13 => self.ymm_regs[13][0],
            XMM14 => self.ymm_regs[14][0],
            XMM15 => self.ymm_regs[15][0],
            XMM16 => self.ymm_regs[16][0],
            XMM17 => self.ymm_regs[17][0],
            XMM18 => self.ymm_regs[18][0],
            XMM19 => self.ymm_regs[19][0],
            XMM20 => self.ymm_regs[20][0],
            XMM21 => self.ymm_regs[21][0],
            XMM22 => self.ymm_regs[22][0],
            XMM23 => self.ymm_regs[23][0],
            XMM24 => self.ymm_regs[24][0],
            XMM25 => self.ymm_regs[25][0],
            XMM26 => self.ymm_regs[26][0],
            XMM27 => self.ymm_regs[27][0],
            XMM28 => self.ymm_regs[28][0],
            XMM29 => self.ymm_regs[29][0],
            XMM30 => self.ymm_regs[30][0],
            XMM31 => self.ymm_regs[31][0],
            _ => return Err(not_in_file(reg, "XMM")),
        })
    }

    /// # Panics
    ///
    /// If `reg` is not a YMM register. Use
    /// [`try_read_ymm`](Self::try_read_ymm) for a decoded operand.
    pub fn read_ymm(&self, reg: Register) -> [u128; 2] {
        self.try_read_ymm(reg)
            .unwrap_or_else(|err| panic!("{}", err))
    }

    /// Read a whole vector register as `[low_128, high_128]`.
    ///
    /// Accepts exactly the names [`Register::is_ymm`] answers `true` for, and
    /// refuses `XMM*` for the reason [`try_read_xmm`](Self::try_read_xmm)
    /// gives from the other side.
    pub fn try_read_ymm(&self, reg: Register) -> Result<[u128; 2]> {
        use Register::*;
        Ok(match reg {
            YMM0 => self.ymm_regs[0],
            YMM1 => self.ymm_regs[1],
            YMM2 => self.ymm_regs[2],
            YMM3 => self.ymm_regs[3],
            YMM4 => self.ymm_regs[4],
            YMM5 => self.ymm_regs[5],
            YMM6 => self.ymm_regs[6],
            YMM7 => self.ymm_regs[7],
            YMM8 => self.ymm_regs[8],
            YMM9 => self.ymm_regs[9],
            YMM10 => self.ymm_regs[10],
            YMM11 => self.ymm_regs[11],
            YMM12 => self.ymm_regs[12],
            YMM13 => self.ymm_regs[13],
            YMM14 => self.ymm_regs[14],
            YMM15 => self.ymm_regs[15],
            YMM16 => self.ymm_regs[16],
            YMM17 => self.ymm_regs[17],
            YMM18 => self.ymm_regs[18],
            YMM19 => self.ymm_regs[19],
            YMM20 => self.ymm_regs[20],
            YMM21 => self.ymm_regs[21],
            YMM22 => self.ymm_regs[22],
            YMM23 => self.ymm_regs[23],
            YMM24 => self.ymm_regs[24],
            YMM25 => self.ymm_regs[25],
            YMM26 => self.ymm_regs[26],
            YMM27 => self.ymm_regs[27],
            YMM28 => self.ymm_regs[28],
            YMM29 => self.ymm_regs[29],
            YMM30 => self.ymm_regs[30],
            YMM31 => self.ymm_regs[31],
            _ => return Err(not_in_file(reg, "YMM")),
        })
    }

    /// # Panics
    ///
    /// If `reg` is a vector register. See [`read_reg`](Self::read_reg); use
    /// [`try_write_reg`](Self::try_write_reg) for a decoded operand.
    pub fn write_reg(&mut self, reg: Register, value: u64) {
        self.try_write_reg(reg, value)
            .unwrap_or_else(|err| panic!("{}", err))
    }

    /// Write a scalar register, at the width its name denotes.
    ///
    /// The width rules are the architecture's and they are not symmetric: a
    /// 32-bit name (`EAX`) **zeroes the upper 32 bits** of the parent, while a
    /// 16- or 8-bit name (`AX`, `AL`, `AH`) leaves everything above it intact.
    /// Getting this wrong is invisible in 32-bit-only code and corrupts the
    /// high half everywhere else, which is why it is the accessor and not the
    /// callers that owns the rule.
    ///
    /// A segment name writes the **selector** and leaves the base untouched -
    /// the same asymmetry a real `mov ds, ax` has, and the reason a host sets
    /// bases through [`Engine::set_gs_base`](crate::Engine::set_gs_base)
    /// instead.
    ///
    /// `XMM*` and `YMM*` are refused; use the vector accessors.
    pub fn try_write_reg(&mut self, reg: Register, value: u64) -> Result<()> {
        use Register::*;
        match reg {
            RAX => self.regs[0] = value,
            RBX => self.regs[3] = value,
            RCX => self.regs[1] = value,
            RDX => self.regs[2] = value,
            RSI => self.regs[6] = value,
            RDI => self.regs[7] = value,
            RBP => self.regs[5] = value,
            RSP => self.regs[4] = value,
            R8 => self.regs[8] = value,
            R9 => self.regs[9] = value,
            R10 => self.regs[10] = value,
            R11 => self.regs[11] = value,
            R12 => self.regs[12] = value,
            R13 => self.regs[13] = value,
            R14 => self.regs[14] = value,
            R15 => self.regs[15] = value,
            RIP => self.rip = value,
            RFLAGS => self.rflags = Flags::from_bits_truncate(value),
            EAX => self.regs[0] = value & 0xFFFFFFFF, // In x86-64, writing to 32-bit reg zeros upper 32 bits
            EBX => self.regs[3] = value & 0xFFFFFFFF,
            ECX => self.regs[1] = value & 0xFFFFFFFF,
            EDX => self.regs[2] = value & 0xFFFFFFFF,
            ESI => self.regs[6] = value & 0xFFFFFFFF,
            EDI => self.regs[7] = value & 0xFFFFFFFF,
            EBP => self.regs[5] = value & 0xFFFFFFFF,
            ESP => self.regs[4] = value & 0xFFFFFFFF,
            R8D => self.regs[8] = value & 0xFFFFFFFF,
            R9D => self.regs[9] = value & 0xFFFFFFFF,
            R10D => self.regs[10] = value & 0xFFFFFFFF,
            R11D => self.regs[11] = value & 0xFFFFFFFF,
            R12D => self.regs[12] = value & 0xFFFFFFFF,
            R13D => self.regs[13] = value & 0xFFFFFFFF,
            R14D => self.regs[14] = value & 0xFFFFFFFF,
            R15D => self.regs[15] = value & 0xFFFFFFFF,
            AX => self.regs[0] = (self.regs[0] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            BX => self.regs[3] = (self.regs[3] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            CX => self.regs[1] = (self.regs[1] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            DX => self.regs[2] = (self.regs[2] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            SI => self.regs[6] = (self.regs[6] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            DI => self.regs[7] = (self.regs[7] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            BP => self.regs[5] = (self.regs[5] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            SP => self.regs[4] = (self.regs[4] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            R8W => self.regs[8] = (self.regs[8] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            R9W => self.regs[9] = (self.regs[9] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            R10W => self.regs[10] = (self.regs[10] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            R11W => self.regs[11] = (self.regs[11] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            R12W => self.regs[12] = (self.regs[12] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            R13W => self.regs[13] = (self.regs[13] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            R14W => self.regs[14] = (self.regs[14] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            R15W => self.regs[15] = (self.regs[15] & 0xFFFFFFFFFFFF0000) | (value & 0xFFFF),
            AL => self.regs[0] = (self.regs[0] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            BL => self.regs[3] = (self.regs[3] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            CL => self.regs[1] = (self.regs[1] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            DL => self.regs[2] = (self.regs[2] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            AH => self.regs[0] = (self.regs[0] & 0xFFFFFFFFFFFF00FF) | ((value & 0xFF) << 8),
            BH => self.regs[3] = (self.regs[3] & 0xFFFFFFFFFFFF00FF) | ((value & 0xFF) << 8),
            CH => self.regs[1] = (self.regs[1] & 0xFFFFFFFFFFFF00FF) | ((value & 0xFF) << 8),
            DH => self.regs[2] = (self.regs[2] & 0xFFFFFFFFFFFF00FF) | ((value & 0xFF) << 8),
            SIL => self.regs[6] = (self.regs[6] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            DIL => self.regs[7] = (self.regs[7] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            BPL => self.regs[5] = (self.regs[5] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            SPL => self.regs[4] = (self.regs[4] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            R8B => self.regs[8] = (self.regs[8] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            R9B => self.regs[9] = (self.regs[9] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            R10B => self.regs[10] = (self.regs[10] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            R11B => self.regs[11] = (self.regs[11] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            R12B => self.regs[12] = (self.regs[12] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            R13B => self.regs[13] = (self.regs[13] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            R14B => self.regs[14] = (self.regs[14] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            R15B => self.regs[15] = (self.regs[15] & 0xFFFFFFFFFFFFFF00) | (value & 0xFF),
            CS => self.segments.cs.selector = value as u16,
            DS => self.segments.ds.selector = value as u16,
            ES => self.segments.es.selector = value as u16,
            FS => self.segments.fs.selector = value as u16,
            GS => self.segments.gs.selector = value as u16,
            SS => self.segments.ss.selector = value as u16,
            XMM0 | XMM1 | XMM2 | XMM3 | XMM4 | XMM5 | XMM6 | XMM7 | XMM8 | XMM9 | XMM10 | XMM11
            | XMM12 | XMM13 | XMM14 | XMM15 | XMM16 | XMM17 | XMM18 | XMM19 | XMM20 | XMM21
            | XMM22 | XMM23 | XMM24 | XMM25 | XMM26 | XMM27 | XMM28 | XMM29 | XMM30 | XMM31 => {
                return Err(wrong_class(reg, "write_xmm"));
            }
            YMM0 | YMM1 | YMM2 | YMM3 | YMM4 | YMM5 | YMM6 | YMM7 | YMM8 | YMM9 | YMM10 | YMM11
            | YMM12 | YMM13 | YMM14 | YMM15 | YMM16 | YMM17 | YMM18 | YMM19 | YMM20 | YMM21
            | YMM22 | YMM23 | YMM24 | YMM25 | YMM26 | YMM27 | YMM28 | YMM29 | YMM30 | YMM31 => {
                return Err(wrong_class(reg, "write_ymm"));
            }
            K0 => self.k_regs[0] = value,
            K1 => self.k_regs[1] = value,
            K2 => self.k_regs[2] = value,
            K3 => self.k_regs[3] = value,
            K4 => self.k_regs[4] = value,
            K5 => self.k_regs[5] = value,
            K6 => self.k_regs[6] = value,
            K7 => self.k_regs[7] = value,
        }
        Ok(())
    }

    /// # Panics
    ///
    /// If `reg` is not an XMM register. Use
    /// [`try_write_xmm`](Self::try_write_xmm) for a decoded operand.
    pub fn write_xmm(&mut self, reg: Register, value: u128) {
        self.try_write_xmm(reg, value)
            .unwrap_or_else(|err| panic!("{}", err))
    }

    /// Writes the low 128 bits of `reg`'s XMM/YMM-aliased register, zeroing
    /// the upper 128 bits. This is the VEX.128 write path: a VEX-encoded
    /// 128-bit instruction architecturally zeroes YMM bits 255:128. Use
    /// [`try_write_xmm_legacy`](Self::try_write_xmm_legacy) for legacy-SSE
    /// instructions, which preserve the upper bits instead.
    pub fn try_write_xmm(&mut self, reg: Register, value: u128) -> Result<()> {
        use Register::*;
        match reg {
            XMM0 => {
                self.ymm_regs[0][0] = value;
                self.ymm_regs[0][1] = 0;
            }
            XMM1 => {
                self.ymm_regs[1][0] = value;
                self.ymm_regs[1][1] = 0;
            }
            XMM2 => {
                self.ymm_regs[2][0] = value;
                self.ymm_regs[2][1] = 0;
            }
            XMM3 => {
                self.ymm_regs[3][0] = value;
                self.ymm_regs[3][1] = 0;
            }
            XMM4 => {
                self.ymm_regs[4][0] = value;
                self.ymm_regs[4][1] = 0;
            }
            XMM5 => {
                self.ymm_regs[5][0] = value;
                self.ymm_regs[5][1] = 0;
            }
            XMM6 => {
                self.ymm_regs[6][0] = value;
                self.ymm_regs[6][1] = 0;
            }
            XMM7 => {
                self.ymm_regs[7][0] = value;
                self.ymm_regs[7][1] = 0;
            }
            XMM8 => {
                self.ymm_regs[8][0] = value;
                self.ymm_regs[8][1] = 0;
            }
            XMM9 => {
                self.ymm_regs[9][0] = value;
                self.ymm_regs[9][1] = 0;
            }
            XMM10 => {
                self.ymm_regs[10][0] = value;
                self.ymm_regs[10][1] = 0;
            }
            XMM11 => {
                self.ymm_regs[11][0] = value;
                self.ymm_regs[11][1] = 0;
            }
            XMM12 => {
                self.ymm_regs[12][0] = value;
                self.ymm_regs[12][1] = 0;
            }
            XMM13 => {
                self.ymm_regs[13][0] = value;
                self.ymm_regs[13][1] = 0;
            }
            XMM14 => {
                self.ymm_regs[14][0] = value;
                self.ymm_regs[14][1] = 0;
            }
            XMM15 => {
                self.ymm_regs[15][0] = value;
                self.ymm_regs[15][1] = 0;
            }
            XMM16 => {
                self.ymm_regs[16][0] = value;
                self.ymm_regs[16][1] = 0;
            }
            XMM17 => {
                self.ymm_regs[17][0] = value;
                self.ymm_regs[17][1] = 0;
            }
            XMM18 => {
                self.ymm_regs[18][0] = value;
                self.ymm_regs[18][1] = 0;
            }
            XMM19 => {
                self.ymm_regs[19][0] = value;
                self.ymm_regs[19][1] = 0;
            }
            XMM20 => {
                self.ymm_regs[20][0] = value;
                self.ymm_regs[20][1] = 0;
            }
            XMM21 => {
                self.ymm_regs[21][0] = value;
                self.ymm_regs[21][1] = 0;
            }
            XMM22 => {
                self.ymm_regs[22][0] = value;
                self.ymm_regs[22][1] = 0;
            }
            XMM23 => {
                self.ymm_regs[23][0] = value;
                self.ymm_regs[23][1] = 0;
            }
            XMM24 => {
                self.ymm_regs[24][0] = value;
                self.ymm_regs[24][1] = 0;
            }
            XMM25 => {
                self.ymm_regs[25][0] = value;
                self.ymm_regs[25][1] = 0;
            }
            XMM26 => {
                self.ymm_regs[26][0] = value;
                self.ymm_regs[26][1] = 0;
            }
            XMM27 => {
                self.ymm_regs[27][0] = value;
                self.ymm_regs[27][1] = 0;
            }
            XMM28 => {
                self.ymm_regs[28][0] = value;
                self.ymm_regs[28][1] = 0;
            }
            XMM29 => {
                self.ymm_regs[29][0] = value;
                self.ymm_regs[29][1] = 0;
            }
            XMM30 => {
                self.ymm_regs[30][0] = value;
                self.ymm_regs[30][1] = 0;
            }
            XMM31 => {
                self.ymm_regs[31][0] = value;
                self.ymm_regs[31][1] = 0;
            }
            _ => return Err(not_in_file(reg, "XMM")),
        }
        Ok(())
    }

    /// # Panics
    ///
    /// If `reg` is not an XMM register. Use
    /// [`try_write_xmm_legacy`](Self::try_write_xmm_legacy) for a decoded
    /// operand.
    pub fn write_xmm_legacy(&mut self, reg: Register, value: u128) {
        self.try_write_xmm_legacy(reg, value)
            .unwrap_or_else(|err| panic!("{}", err))
    }

    /// Writes the low 128 bits of `reg`'s XMM/YMM-aliased register, leaving
    /// the upper 128 bits untouched. This is the legacy-SSE write path: a
    /// legacy SSE instruction that writes an XMM register preserves YMM bits
    /// 255:128. Use [`try_write_xmm`](Self::try_write_xmm) for VEX.128-encoded
    /// instructions, which zero the upper bits instead.
    pub fn try_write_xmm_legacy(&mut self, reg: Register, value: u128) -> Result<()> {
        use Register::*;
        match reg {
            XMM0 => self.ymm_regs[0][0] = value,
            XMM1 => self.ymm_regs[1][0] = value,
            XMM2 => self.ymm_regs[2][0] = value,
            XMM3 => self.ymm_regs[3][0] = value,
            XMM4 => self.ymm_regs[4][0] = value,
            XMM5 => self.ymm_regs[5][0] = value,
            XMM6 => self.ymm_regs[6][0] = value,
            XMM7 => self.ymm_regs[7][0] = value,
            XMM8 => self.ymm_regs[8][0] = value,
            XMM9 => self.ymm_regs[9][0] = value,
            XMM10 => self.ymm_regs[10][0] = value,
            XMM11 => self.ymm_regs[11][0] = value,
            XMM12 => self.ymm_regs[12][0] = value,
            XMM13 => self.ymm_regs[13][0] = value,
            XMM14 => self.ymm_regs[14][0] = value,
            XMM15 => self.ymm_regs[15][0] = value,
            XMM16 => self.ymm_regs[16][0] = value,
            XMM17 => self.ymm_regs[17][0] = value,
            XMM18 => self.ymm_regs[18][0] = value,
            XMM19 => self.ymm_regs[19][0] = value,
            XMM20 => self.ymm_regs[20][0] = value,
            XMM21 => self.ymm_regs[21][0] = value,
            XMM22 => self.ymm_regs[22][0] = value,
            XMM23 => self.ymm_regs[23][0] = value,
            XMM24 => self.ymm_regs[24][0] = value,
            XMM25 => self.ymm_regs[25][0] = value,
            XMM26 => self.ymm_regs[26][0] = value,
            XMM27 => self.ymm_regs[27][0] = value,
            XMM28 => self.ymm_regs[28][0] = value,
            XMM29 => self.ymm_regs[29][0] = value,
            XMM30 => self.ymm_regs[30][0] = value,
            XMM31 => self.ymm_regs[31][0] = value,
            _ => return Err(not_in_file(reg, "XMM")),
        }
        Ok(())
    }

    /// # Panics
    ///
    /// If `reg` is not a YMM register. Use
    /// [`try_write_ymm`](Self::try_write_ymm) for a decoded operand.
    pub fn write_ymm(&mut self, reg: Register, value: [u128; 2]) {
        self.try_write_ymm(reg, value)
            .unwrap_or_else(|err| panic!("{}", err))
    }

    /// Write both halves of a vector register.
    ///
    /// The one accessor with no upper-half question to get wrong, which is why
    /// it is worth preferring where a whole register is meant. Its narrower
    /// siblings each pick a side of the SSE/VEX split —
    /// [`try_write_xmm`](Self::try_write_xmm) zeroes bits 255:128 and
    /// [`try_write_xmm_legacy`](Self::try_write_xmm_legacy) preserves them —
    /// and a handler that reaches for the wrong one is wrong only once AVX
    /// state is live, which is the hardest kind of wrong to notice.
    pub fn try_write_ymm(&mut self, reg: Register, value: [u128; 2]) -> Result<()> {
        use Register::*;
        match reg {
            YMM0 => self.ymm_regs[0] = value,
            YMM1 => self.ymm_regs[1] = value,
            YMM2 => self.ymm_regs[2] = value,
            YMM3 => self.ymm_regs[3] = value,
            YMM4 => self.ymm_regs[4] = value,
            YMM5 => self.ymm_regs[5] = value,
            YMM6 => self.ymm_regs[6] = value,
            YMM7 => self.ymm_regs[7] = value,
            YMM8 => self.ymm_regs[8] = value,
            YMM9 => self.ymm_regs[9] = value,
            YMM10 => self.ymm_regs[10] = value,
            YMM11 => self.ymm_regs[11] = value,
            YMM12 => self.ymm_regs[12] = value,
            YMM13 => self.ymm_regs[13] = value,
            YMM14 => self.ymm_regs[14] = value,
            YMM15 => self.ymm_regs[15] = value,
            YMM16 => self.ymm_regs[16] = value,
            YMM17 => self.ymm_regs[17] = value,
            YMM18 => self.ymm_regs[18] = value,
            YMM19 => self.ymm_regs[19] = value,
            YMM20 => self.ymm_regs[20] = value,
            YMM21 => self.ymm_regs[21] = value,
            YMM22 => self.ymm_regs[22] = value,
            YMM23 => self.ymm_regs[23] = value,
            YMM24 => self.ymm_regs[24] = value,
            YMM25 => self.ymm_regs[25] = value,
            YMM26 => self.ymm_regs[26] = value,
            YMM27 => self.ymm_regs[27] = value,
            YMM28 => self.ymm_regs[28] = value,
            YMM29 => self.ymm_regs[29] = value,
            YMM30 => self.ymm_regs[30] = value,
            YMM31 => self.ymm_regs[31] = value,
            _ => return Err(not_in_file(reg, "YMM")),
        }
        Ok(())
    }
}

impl fmt::Display for CpuState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "CPU State:")?;
        writeln!(
            f,
            "  RAX: {:#018x}  R8:  {:#018x}",
            self.regs[0], self.regs[8]
        )?;
        writeln!(
            f,
            "  RBX: {:#018x}  R9:  {:#018x}",
            self.regs[3], self.regs[9]
        )?;
        writeln!(
            f,
            "  RCX: {:#018x}  R10: {:#018x}",
            self.regs[1], self.regs[10]
        )?;
        writeln!(
            f,
            "  RDX: {:#018x}  R11: {:#018x}",
            self.regs[2], self.regs[11]
        )?;
        writeln!(
            f,
            "  RSI: {:#018x}  R12: {:#018x}",
            self.regs[6], self.regs[12]
        )?;
        writeln!(
            f,
            "  RDI: {:#018x}  R13: {:#018x}",
            self.regs[7], self.regs[13]
        )?;
        writeln!(
            f,
            "  RBP: {:#018x}  R14: {:#018x}",
            self.regs[5], self.regs[14]
        )?;
        writeln!(
            f,
            "  RSP: {:#018x}  R15: {:#018x}",
            self.regs[4], self.regs[15]
        )?;
        writeln!(f, "  RIP: {:#018x}", self.rip)?;
        writeln!(
            f,
            "  RFLAGS: {:#018x} {:?}",
            self.rflags.bits(),
            self.rflags
        )?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "cpu/mmx_tests.rs"]
mod mmx_tests;
