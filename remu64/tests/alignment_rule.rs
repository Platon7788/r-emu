//! The alignment `#GP`, asked of the host once per encoding and compared
//! against remu64's answer for the whole population rather than for a roster.
//!
//! # What this file is for, and why it is not `differential/faults.rs`
//!
//! `differential/faults.rs` runs *cases*: hand-written blobs, drawn state, full
//! register comparison, a floor on how many there are. It is the right shape
//! for semantics and the wrong shape for a question whose answer is one bit per
//! encoding and whose population is a thousand encodings wide. A roster of
//! representatives cannot say **which** of the thousand were checked, and the
//! direction that matters most here is the one a roster is worst at: an
//! over-eager `#GP` on a form the hardware runs happily is invisible until a
//! guest halts on a legal instruction.
//!
//! So this file asks the host, per encoding, at five displacements, and asks
//! remu64 the same question the same way. The comparison is
//!
//! > for every encoding in the population, the set of displacements at which
//! > the host raised an exception is exactly the set at which the guest configured for this reference refused
//! > for alignment
//!
//! and it is an equality, not an implication, which is what makes it see the
//! over-eager direction at all.
//!
//! # The population, and where it comes from
//!
//! Not a list: every `Code` that `tests/isa_surface.expected` records as
//! `CODE64 ... Executes` — the encodings remu64 both *claims and runs* — whose
//! memory shape carries a 128- or 256-bit memory operand, plus the state-save
//! family, whose operand is a region rather than a vector and whose alignment
//! rule is therefore not derivable from a width. There are **1,026** of them,
//! and [`POPULATION_FLOOR`] is what stops that number falling quietly.
//!
//! Measured on the host this file was written on, with everything the
//! population needs (AVX-512VL included, so the plain EVEX forms execute):
//!
//! ```text
//!   legacy, 16-byte operand         173 fault at 4, 8      not at 0, 16, 32
//!   legacy, 16-byte, 14 exceptions   14 fault nowhere
//!   VEX.128 vmova*/vmovnt*           10 fault at 4, 8      not at 0, 16, 32
//!   VEX.256 vmova*/vmovnt*           10 fault at 4, 8, 16  not at 0, 32
//!   EVEX.128 vmova*/vmovnt*           8 fault at 4, 8      not at 0, 16, 32
//!   EVEX.256 vmova*/vmovnt*           8 fault at 4, 8, 16  not at 0, 32
//!   every other VEX/EVEX form       793 fault nowhere
//!   fxsave/fxrstor                    4 fault at 4, 8      not at 0, 16, 32
//!   xsave/xrstor/xsavec               6 fault at 4,8,16,32  not at 0
//!  ---------------------------------------------------------------------
//!                                  1026   219 refuse, 807 do not
//! ```
//!
//! The 807 are the number this file exists for. `NEGATIVE_FLOOR` is a floor on
//! them for the same reason `POSITIVE_FLOOR` is a floor on the other 219: a
//! wave that made the check fire on everything would sail past a positive
//! floor and fail here.
//!
//! # The displacements, and why these five
//!
//! `0, 4, 8, 16, 32` from a 64-byte-aligned base. Every one of them separates
//! a rule from a plausible wrong version of it:
//!
//! * **4 and 8** are refused by a 16-byte requirement and accepted by a
//!   4- or 8-byte one, so a check written `& 7` shows here.
//! * **16** is accepted at 128 bits and refused at 256, so it is the only
//!   displacement that can tell the two vector widths apart.
//! * **32** is accepted by every vector rule and refused by the XSAVE family's
//!   64, which is the only thing separating them from the 256-bit forms.
//! * **0** is the control: an encoding that faults at 0 was not measured at
//!   all, and is counted in the skip bucket rather than classified.
//!
//! # The two ratchets
//!
//! A floor on what was measured — [`POPULATION_FLOOR`], [`POSITIVE_FLOOR`],
//! [`NEGATIVE_FLOOR`] — and a **zero-cap** on the bucket that means "could not
//! measure": [`the_engine_agrees_with_the_host`] counts every encoding the host
//! refused to execute at displacement 0 and, under the `REMU64_REQUIRE_*`
//! variables `cargo xtask gate` sets, requires that count to be zero. A
//! mechanism with only the first half is the shape that ships a population
//! that entirely skipped and stays green because its floor was 0.
//!
//! `POPULATION_FLOOR` is asserted on **every** host, because building and
//! encoding needs no CPU feature; the other two are asserted only where the
//! host could answer, which is what the skip bucket records.
//!
//! # What it costs
//!
//! ~5,100 host calls, of which ~1,100 fault at ~4 microseconds each (Windows'
//! exception dispatch — see `differential/veh.rs`), and the same number of
//! single-instruction engine runs. Two to three seconds in total.

#![cfg(target_arch = "x86_64")]
#![cfg(windows)]

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::path::PathBuf;

use iced_x86::code_asm::*;
use iced_x86::{
    Code, Decoder, DecoderError, DecoderOptions, Encoder, Instruction, Mnemonic, OpCodeOperandKind,
    OpKind, Register as IcedReg,
};
use remu64::memory::MemoryTrait;
use remu64::{EmulatorError, Engine, EngineMode, Permission, Register, ShaMemoryAlignment};

// ---------------------------------------------------------------------------
// The ratchets
// ---------------------------------------------------------------------------

/// How many encodings the population holds. Asserted on every host: building
/// and encoding an instruction needs no CPU feature, so a fall here is a real
/// loss of reach and never a machine's limitation.
///
/// It can only be *raised* by a deliberate change — a new dispatch arm, an
/// iced upgrade that adds encodings — and the number that replaces it has to be
/// read off this test's own report, never guessed.
const POPULATION_FLOOR: usize = 1026;

/// How many of the population the host refuses at a misaligned address.
const POSITIVE_FLOOR: usize = 219;

/// How many of the population the host runs at *every* displacement.
///
/// The floor that catches an over-eager `#GP`, and the reason it is a separate
/// number from [`POSITIVE_FLOOR`] rather than "the rest": a change that made
/// the check fire on a hundred extra encodings would leave the positive floor
/// satisfied and this one broken, which is the correct sign for a defect that
/// halts working code.
const NEGATIVE_FLOOR: usize = 807;

/// The displacements each encoding is asked at. See the module docs.
const DISPLACEMENTS: [u64; 5] = [0, 4, 8, 16, 32];

// ---------------------------------------------------------------------------
// The fault net
// ---------------------------------------------------------------------------

#[link(name = "kernel32")]
unsafe extern "system" {
    fn AddVectoredExceptionHandler(first: u32, handler: *const c_void) -> *mut c_void;
    fn VirtualAlloc(a: *mut c_void, n: usize, t: u32, p: u32) -> *mut c_void;
}

/// Offset of `Rip` inside the x86-64 `CONTEXT`. Same number, same reason, as
/// `tests/differential/veh.rs`'s: one field of a 1,232-byte documented layout.
const CONTEXT_RIP: usize = 0xF8;
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;

#[repr(C)]
struct ExceptionPointers {
    record: *mut ExceptionRecord,
    context: *mut u8,
}

#[repr(C)]
struct ExceptionRecord {
    code: u32,
    _flags: u32,
    _inner: *mut ExceptionRecord,
    address: *mut c_void,
    _n_params: u32,
    _params: [u64; 15],
}

#[derive(Clone, Copy)]
struct Window {
    lo: u64,
    hi: u64,
    landing: u64,
}

thread_local! {
    static ARMED: Cell<Option<Window>> = const { Cell::new(None) };
    static CAUGHT: Cell<Option<u32>> = const { Cell::new(None) };
}

/// Resume past a fault raised inside the armed window, remembering its code.
///
/// Disarms before doing anything else: a second fault inside one window must
/// reach the process rather than spin on the landing pad. Outside the window it
/// puts the arming back and declines, so a genuine crash anywhere else in this
/// binary still dies as loudly as it did before.
unsafe extern "system" fn handler(info: *mut ExceptionPointers) -> i32 {
    let Some(window) = ARMED.with(Cell::get) else {
        return EXCEPTION_CONTINUE_SEARCH;
    };
    ARMED.with(|c| c.set(None));
    unsafe {
        let record = &*(*info).record;
        let address = record.address as u64;
        if !(window.lo..window.hi).contains(&address) {
            ARMED.with(|c| c.set(Some(window)));
            return EXCEPTION_CONTINUE_SEARCH;
        }
        CAUGHT.with(|c| c.set(Some(record.code)));
        ((*info).context.add(CONTEXT_RIP) as *mut u64).write(window.landing);
    }
    EXCEPTION_CONTINUE_EXECUTION
}

fn install_handler() {
    use std::sync::OnceLock;
    static INSTALLED: OnceLock<usize> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let h = unsafe { AddVectoredExceptionHandler(1, handler as *const c_void) };
        assert!(
            !h.is_null(),
            "AddVectoredExceptionHandler refused; without it a faulting stub \
             takes this process down instead of classifying an encoding"
        );
        h as usize
    });
}

fn alloc(len: usize, protect: u32) -> *mut u8 {
    let p = unsafe { VirtualAlloc(std::ptr::null_mut(), len, 0x1000 | 0x2000, protect) };
    assert!(!p.is_null(), "VirtualAlloc({len}) failed");
    p as *mut u8
}

// ---------------------------------------------------------------------------
// Building the population
// ---------------------------------------------------------------------------

/// The register every memory operand is based on.
///
/// **`RBX` and not `RAX`, and the reason is the XSAVE family.** `XSAVE`'s
/// request mask is `EDX:EAX`, so an encoding whose memory base was `RAX` could
/// not be given both a pointer and a mask. Using a base no operand kind below
/// ever names keeps the pointer and every operand independent.
const MEM_BASE: IcedReg = IcedReg::RBX;

/// Build the memory shape of one encoding, or `None` for an operand kind this
/// file cannot express.
///
/// A deliberately partial builder: the population is vector instructions and
/// the state-save family, so it needs the XMM/YMM/opmask slots, an immediate
/// and a bare memory operand, and nothing else. [`POPULATION_FLOOR`] is what
/// makes the partiality safe — a kind this misses drops an encoding out of the
/// population, and the floor fails.
///
/// Every slot takes a *different* register number, for the reason
/// `tests/isa_surface.rs` records: `requires_unique_dest_reg_num` encodings
/// round-trip as `InvalidInstruction` when two slots share one.
fn build_memory_shape(code: Code) -> Option<Instruction> {
    use OpCodeOperandKind as K;

    let op = code.op_code();
    let mut inst = Instruction::default();
    inst.set_code(code);

    let set_mem = |inst: &mut Instruction, i: u32| {
        inst.set_op_kind(i, OpKind::Memory);
        inst.set_memory_base(MEM_BASE);
        inst.set_memory_index(IcedReg::None);
        inst.set_memory_index_scale(1);
        inst.set_memory_displ_size(0);
        inst.set_memory_displacement64(0);
    };

    let mut immediates = 0u32;
    for (index, &kind) in op.op_kinds().iter().enumerate() {
        let i = index as u32;
        let mut reg = |r: IcedReg| {
            inst.set_op_kind(i, OpKind::Register);
            inst.set_op_register(i, r);
        };
        match kind {
            K::None => {}
            K::xmm_reg => reg(IcedReg::XMM0),
            // `xmm_rm` is a register-only `r/m` slot (mod = 11 is required);
            // only the `*_or_mem` kinds admit a memory operand, and mapping the
            // two alike gave `MASKMOVDQU` two memory operands and dropped it.
            K::xmm_rm => reg(IcedReg::XMM1),
            K::xmm_or_mem => set_mem(&mut inst, i),
            K::xmm_vvvv => reg(IcedReg::XMM2),
            K::xmm_is4 | K::xmm_is5 => reg(IcedReg::XMM3),
            K::ymm_reg => reg(IcedReg::YMM0),
            K::ymm_rm => reg(IcedReg::YMM1),
            K::ymm_or_mem => set_mem(&mut inst, i),
            K::ymm_vvvv => reg(IcedReg::YMM2),
            K::ymm_is4 | K::ymm_is5 => reg(IcedReg::YMM3),
            K::k_reg => reg(IcedReg::K2),
            K::k_rm | K::k_or_mem => reg(IcedReg::K3),
            K::k_vvvv => reg(IcedReg::K4),
            K::mem => set_mem(&mut inst, i),
            // `MASKMOVDQU`'s implicit `DS:[RDI]`, which is a 16-byte operand
            // with no `r/m` slot at all — and one of the fourteen legacy forms
            // the host does *not* fault on, so leaving it out would drop the
            // most interesting row of the negative half.
            K::seg_rDI => inst.set_op_kind(i, OpKind::MemorySegRDI),
            K::es_rDI => inst.set_op_kind(i, OpKind::MemoryESRDI),
            K::imm8 if immediates > 0 => {
                inst.set_op_kind(i, OpKind::Immediate8_2nd);
                inst.set_immediate8_2nd(0);
            }
            K::imm8 => {
                inst.set_op_kind(i, OpKind::Immediate8);
                inst.set_immediate8(0);
            }
            _ => return None,
        }
        if matches!(kind, K::imm8) {
            immediates += 1;
        }
    }
    if op.require_op_mask_register() {
        inst.set_op_mask(IcedReg::K1);
    }
    Some(inst)
}

/// The state-save family: a memory operand whose size is a region rather than a
/// vector width, so [`in_population`] cannot recognise it from `memory_size`.
fn is_state_save(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Fxsave
            | Mnemonic::Fxsave64
            | Mnemonic::Fxrstor
            | Mnemonic::Fxrstor64
            | Mnemonic::Xsave
            | Mnemonic::Xsave64
            | Mnemonic::Xrstor
            | Mnemonic::Xrstor64
            | Mnemonic::Xsavec
            | Mnemonic::Xsavec64
    )
}

/// Whether this built encoding belongs to the population.
fn in_population(inst: &Instruction) -> bool {
    let has_memory = (0..inst.op_count()).any(|i| {
        matches!(
            inst.op_kind(i),
            OpKind::Memory | OpKind::MemoryESRDI | OpKind::MemorySegRDI
        )
    });
    has_memory && (matches!(inst.memory_size().size(), 16 | 32) || is_state_save(inst.mnemonic()))
}

/// Encode and round-trip, so a mis-built operand cannot silently probe a
/// different instruction than the row claims. The decoder is configured exactly
/// as `engine.rs`'s is, so a round-trip failure means the engine's own decoder
/// does not produce this `Code` from these bytes.
fn encode(inst: &Instruction, code: Code, rip: u64) -> Option<Vec<u8>> {
    let mut encoder = Encoder::new(64);
    encoder.encode(inst, rip).ok()?;
    let bytes = encoder.take_buffer();
    if bytes.is_empty() || bytes.len() > 0x20 {
        return None;
    }
    let mut decoder = Decoder::with_ip(64, &bytes, rip, DecoderOptions::NONE);
    let decoded = decoder.decode();
    if decoder.last_error() != DecoderError::None
        || decoded.len() != bytes.len()
        || decoded.code() != code
    {
        return None;
    }
    Some(bytes)
}

/// Which `Code`s `tests/isa_surface.expected` records as executing in 64-bit
/// mode. Read rather than recomputed, so the population is tied to the
/// generated authority on what the engine dispatches.
fn executing_codes() -> BTreeSet<String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("isa_surface.expected");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("could not read {}: {e}", path.display()));
    text.lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            (it.next()? == "CODE64").then_some(())?;
            let name = it.next()?;
            (it.next()? == "Executes").then(|| name.to_string())
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The host
// ---------------------------------------------------------------------------

/// Where the host's data window starts inside its scratch allocation:
/// 64-byte aligned, with room either side for `FXSAVE`'s 512 bytes and
/// `XSAVE`'s larger image.
const HOST_WINDOW: usize = 0x10000;

struct HostProbe {
    code: *mut u8,
    data: u64,
    save: u64,
    avx: bool,
}

impl HostProbe {
    fn new() -> Self {
        install_handler();
        let code = alloc(0x1000, 0x40);
        let data = alloc(0x40000, 0x04) as u64 + HOST_WINDOW as u64;
        let save = (alloc(0x1000, 0x04) as u64 + 63) & !63;
        assert_eq!(data % 64, 0, "the data window must start 64-byte aligned");
        HostProbe {
            code,
            data,
            save,
            avx: std::arch::is_x86_feature_detected!("avx"),
        }
    }

    /// The stub: save everything the instruction may disturb, point the base
    /// register at `target`, run one instruction, restore.
    ///
    /// `FXSAVE`/`FXRSTOR` around the subject is not tidiness. The population
    /// contains `FXRSTOR` and `XRSTOR`, which load whatever the scratch page
    /// holds into the x87 control word and MXCSR — an unmasked exception left
    /// behind there would fire inside a later, unrelated encoding and be
    /// reported as that encoding's answer. Restoring the RSP the prologue saved
    /// does the same job for a `PUSH`- or `POP`-shaped operand.
    ///
    /// Returns the assembled bytes and the offset of the landing pad, which is
    /// simply where the epilogue begins: a fault resumes there, and a run that
    /// does not fault falls into it.
    fn stub(&self, inst: &Instruction, target: u64) -> Option<(Vec<u8>, usize)> {
        let mut head = CodeAssembler::new(64).ok()?;
        head.push(rbx).ok()?;
        head.push(rsi).ok()?;
        head.push(rdi).ok()?;
        head.push(rbp).ok()?;
        head.mov(r11, self.save).ok()?;
        head.fxsave(ptr(r11)).ok()?;
        head.mov(qword_ptr(r11 + 512), rsp).ok()?;
        if self.avx {
            // Zero every vector register, so an `is4` or `vvvv` slot cannot
            // carry a value from the previous encoding into this one.
            head.vzeroall().ok()?;
        }
        head.mov(rbx, target).ok()?;
        head.mov(rdi, target).ok()?;
        head.mov(rsi, target).ok()?;
        // `EDX:EAX` is the XSAVE family's request mask: zero asks for no
        // component, so the only thing left that can refuse the instruction is
        // the alignment this file is measuring.
        head.xor(eax, eax).ok()?;
        head.xor(ecx, ecx).ok()?;
        head.xor(edx, edx).ok()?;
        head.xor(ebp, ebp).ok()?;
        head.add_instruction(*inst).ok()?;
        let base = self.code as u64;
        let mut bytes = head.assemble(base).ok()?;

        let landing = bytes.len();
        let mut tail = CodeAssembler::new(64).ok()?;
        tail.mov(r11, self.save).ok()?;
        tail.mov(rsp, qword_ptr(r11 + 512)).ok()?;
        tail.fxrstor(ptr(r11)).ok()?;
        tail.pop(rbp).ok()?;
        tail.pop(rdi).ok()?;
        tail.pop(rsi).ok()?;
        tail.pop(rbx).ok()?;
        tail.ret().ok()?;
        bytes.extend_from_slice(&tail.assemble(base + landing as u64).ok()?);
        Some((bytes, landing))
    }

    /// Run one encoding at one displacement. `Some(code)` is the exception the
    /// host raised.
    fn run(&self, inst: &Instruction, displacement: u64) -> Option<u32> {
        let (bytes, landing) = self
            .stub(inst, self.data + displacement)
            .expect("the stub could not be assembled");
        unsafe {
            // `0xCC` everywhere else, so a run that walked off the end of the
            // stub breaks rather than executing whatever the last one left.
            std::ptr::write_bytes(self.code, 0xCC, 0x1000);
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.code, bytes.len());
        }
        let base = self.code as u64;
        CAUGHT.with(|c| c.set(None));
        ARMED.with(|c| {
            c.set(Some(Window {
                lo: base,
                hi: base + 0x1000,
                landing: base + landing as u64,
            }))
        });
        let stub: extern "C" fn() = unsafe { std::mem::transmute(self.code) };
        stub();
        ARMED.with(|c| c.set(None));
        CAUGHT.with(Cell::take)
    }
}

// ---------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------

const ENGINE_CODE: u64 = 0x1_0000;
const ENGINE_DATA: u64 = 0x10_0000;
const ENGINE_DATA_LEN: usize = 0x2_0000;
const ENGINE_WINDOW: u64 = ENGINE_DATA + 0x1_0000;

struct EngineProbe {
    engine: Engine<remu64::OwnedMemory<0x1000>, 0x1000>,
}

impl EngineProbe {
    fn new() -> Self {
        let mut engine = Engine::new(EngineMode::Mode64);
        engine
            .memory
            .map(ENGINE_CODE, 0x1000, Permission::ALL)
            .unwrap();
        engine
            .memory
            .map(ENGINE_DATA, ENGINE_DATA_LEN, Permission::ALL)
            .unwrap();
        EngineProbe { engine }
    }

    /// Whether remu64 refused this encoding **for alignment** at this
    /// displacement.
    ///
    /// Keyed on the refusal itself and not on "returned an `Err`": a handler
    /// that does not model an operand shape answers `UnsupportedInstruction`,
    /// and counting that as a `#GP` would turn every unimplemented memory form
    /// into a false agreement with a host that faulted for a different reason.
    ///
    /// **Two variants count, and the second is one encoding's.** `CMPXCHG16B`
    /// refused a misaligned operand with `UnalignedMemoryAccess(addr)` long
    /// before this family existed, and `Engine::required_operand_alignment`
    /// leaves it alone on purpose — changing the error variant a published path
    /// returns is not that rule's to make. The question here is *whether* the
    /// encoding refuses for alignment, not which variant it says so with, so
    /// both are accepted. Reading only the first would have recorded remu64 as
    /// executing an encoding it has always refused, which is the opposite of
    /// what happened; this comment exists because that is exactly what this
    /// test reported before the second arm was added.
    fn refuses_for_alignment(&mut self, bytes: &[u8], displacement: u64) -> bool {
        self.engine
            .memory
            .write(ENGINE_CODE, &[0x90u8; 0x40])
            .unwrap();
        self.engine.memory.write(ENGINE_CODE, bytes).unwrap();
        let target = ENGINE_WINDOW + displacement;
        for reg in [Register::RBX, Register::RSI, Register::RDI] {
            self.engine.reg_write(reg, target);
        }
        for reg in [Register::RAX, Register::RCX, Register::RDX, Register::RBP] {
            self.engine.reg_write(reg, 0);
        }
        self.engine
            .reg_write(Register::RSP, ENGINE_DATA + ENGINE_DATA_LEN as u64 - 0x1000);
        match self.engine.emu_start(ENGINE_CODE, 0, 0, 1) {
            Err(EmulatorError::FaultsInUserMode(what)) => what.contains("-byte aligned"),
            Err(EmulatorError::UnalignedMemoryAccess(_)) => true,
            _ => false,
        }
    }
}

// ---------------------------------------------------------------------------
// The comparison
// ---------------------------------------------------------------------------

/// One encoding's answer from one engine: the displacements at which it
/// refused.
type Refusals = BTreeSet<u64>;

/// The features the population needs before every row of it can be measured.
///
/// A host missing one of these cannot execute part of the population, which is
/// a skip and not a failure — but a silent skip is what lets a population
/// vanish and a floor stay green, so each has a `REMU64_REQUIRE_*` name that
/// `cargo xtask gate` sets, and the strict path below turns the skip into a
/// named panic.
const REQUIRED_FEATURES: &[(&str, &str)] = &[
    ("avx", "REMU64_REQUIRE_AVX"),
    ("avx2", "REMU64_REQUIRE_AVX2"),
    ("sse4.2", "REMU64_REQUIRE_SSE42"),
    ("aes", "REMU64_REQUIRE_AES"),
    ("sha", "REMU64_REQUIRE_SHA"),
    ("pclmulqdq", "REMU64_REQUIRE_PCLMULQDQ"),
    ("avx512f", "REMU64_REQUIRE_AVX512F"),
    ("avx512vl", "REMU64_REQUIRE_AVX512VL"),
    ("avx512bw", "REMU64_REQUIRE_AVX512BW"),
    ("avx512dq", "REMU64_REQUIRE_AVX512DQ"),
];

fn host_has(feature: &str) -> bool {
    match feature {
        "avx" => std::arch::is_x86_feature_detected!("avx"),
        "avx2" => std::arch::is_x86_feature_detected!("avx2"),
        "sse4.2" => std::arch::is_x86_feature_detected!("sse4.2"),
        "aes" => std::arch::is_x86_feature_detected!("aes"),
        "sha" => std::arch::is_x86_feature_detected!("sha"),
        "pclmulqdq" => std::arch::is_x86_feature_detected!("pclmulqdq"),
        "avx512f" => std::arch::is_x86_feature_detected!("avx512f"),
        "avx512vl" => std::arch::is_x86_feature_detected!("avx512vl"),
        "avx512bw" => std::arch::is_x86_feature_detected!("avx512bw"),
        "avx512dq" => std::arch::is_x86_feature_detected!("avx512dq"),
        other => panic!("no detection for {other}"),
    }
}

/// Whether this host can be asked the whole population, and what to do if not.
///
/// Returns `false` for a skip; panics instead when the matching
/// `REMU64_REQUIRE_*` is set, naming the feature — which is the zero-cap on
/// the "could not measure" bucket, and the half of a ratchet that is easy to
/// leave out.
fn host_can_answer_everything() -> bool {
    let mut complete = true;
    for (feature, strict_var) in REQUIRED_FEATURES {
        if host_has(feature) {
            continue;
        }
        complete = false;
        if std::env::var(strict_var).as_deref() == Ok("1") {
            panic!(
                "{strict_var}=1 but this host reports no {feature}: part of the \
                 alignment population could not be executed, so this test \
                 measured less than it claims"
            );
        }
        eprintln!("skipping part of the population: this host has no {feature}");
    }
    complete
}

/// Keep the per-encoding comparisons on every host. Coverage floors and the
/// zero-unmeasurable requirement apply only when the host advertises every feature.
fn alignment_failures(
    over_eager: &[String],
    missing: &[String],
    complete: bool,
    unmeasurable: &[String],
    positives: usize,
    negatives: usize,
) -> Vec<String> {
    let mut failures = Vec::new();
    if !over_eager.is_empty() {
        failures.push(format!(
            "remu64 raises #GP where the hardware does not, which halts working \
             code with an error indistinguishable from a real fault:\n    {}",
            over_eager.join("\n    ")
        ));
    }
    if !missing.is_empty() {
        failures.push(format!(
            "remu64 executes an encoding the hardware refuses:\n    {}",
            missing.join("\n    ")
        ));
    }
    if !complete {
        return failures;
    }
    if !unmeasurable.is_empty() {
        failures.push(format!(
            "this host has every feature the population needs, yet {} encodings \
             faulted at displacement 0 and were not classified:\n    {}",
            unmeasurable.len(),
            unmeasurable.join("\n    ")
        ));
    }
    if positives < POSITIVE_FLOOR {
        failures.push(format!(
            "{positives} encodings refuse a misaligned operand, below the floor of \
             {POSITIVE_FLOOR}"
        ));
    }
    if negatives < NEGATIVE_FLOOR {
        failures.push(format!(
            "{negatives} encodings run at every displacement, below the floor of \
             {NEGATIVE_FLOOR}"
        ));
    }
    failures
}

// Bind the measured hardware signature before looking at any result. Do not
// generalise a single sample to all AMD hosts or infer the expected policy
// from the observation under test. Unknown signatures retain the original check.
fn measured_sha_reference() -> ShaMemoryAlignment {
    use std::arch::x86_64::__cpuid;
    let id = __cpuid(0);
    if id.ebx.to_le_bytes() == *b"Auth"
        && id.edx.to_le_bytes() == *b"enti"
        && id.ecx.to_le_bytes() == *b"cAMD"
        && __cpuid(1).eax == 0x00b4_0f40
        && std::is_x86_feature_detected!("sha")
    {
        ShaMemoryAlignment::AllowUnaligned
    } else {
        ShaMemoryAlignment::Require16
    }
}

/// The whole of it: build the population, ask both engines, compare.
#[test]
fn the_engine_agrees_with_the_host() {
    let executes = executing_codes();
    let complete = host_can_answer_everything();

    // ---- build the population. No execution yet, so this half is the same on
    // every host and its floor is asserted unconditionally.
    let mut population: Vec<(String, Code, Instruction, Vec<u8>)> = Vec::new();
    for code in Code::values() {
        let name = format!("{code:?}");
        if !executes.contains(&name) {
            continue;
        }
        let Some(inst) = build_memory_shape(code) else {
            continue;
        };
        if !in_population(&inst) {
            continue;
        }
        let Some(bytes) = encode(&inst, code, ENGINE_CODE) else {
            continue;
        };
        population.push((name, code, inst, bytes));
    }

    // `ALIGN_DUMP=1` lists the population by name and prints each measured pair. It is what turns a failing
    // `POPULATION_FLOOR` from "one encoding went missing" into a diff naming
    // which one, and it is how the numbers in this file's header were read off.
    let dump = std::env::var("ALIGN_DUMP").as_deref() == Ok("1");
    if dump {
        for row in &population {
            println!("POP {}", row.0);
        }
    }
    assert!(
        population.len() >= POPULATION_FLOOR,
        "the alignment population is {} encodings, below the floor of \
         {POPULATION_FLOOR}. Either a dispatch arm went away, or this file's \
         builder stopped expressing an operand kind and silently dropped the \
         encodings that use it — which is the second failure this floor is \
         here for.",
        population.len()
    );

    // ---- ask both engines.
    let host = HostProbe::new();
    let alignment = measured_sha_reference();
    let mut engine = EngineProbe::new();
    engine.engine = engine.engine.with_sha_memory_alignment(alignment);
    let mut default_guest =
        (alignment == ShaMemoryAlignment::AllowUnaligned).then(EngineProbe::new);
    let mut sha_rows = 0;
    let mut default_positive = 0;
    let mut default_negative = 0;

    let mut host_refusals: BTreeMap<String, Refusals> = BTreeMap::new();
    let mut engine_refusals: BTreeMap<String, Refusals> = BTreeMap::new();
    let mut unmeasurable: Vec<String> = Vec::new();

    for (name, _code, inst, bytes) in &population {
        let mut theirs = Refusals::new();
        let mut ours = Refusals::new();
        for &displacement in &DISPLACEMENTS {
            if let Some(exception) = host.run(inst, displacement) {
                theirs.insert(displacement);
                if displacement == 0 {
                    // The control failed: this host cannot execute the encoding
                    // at all (a #UD for a missing feature is the usual reason),
                    // so nothing it says at the other four displacements is
                    // about alignment.
                    unmeasurable.push(format!("{name} (exception {exception:#x} at +0)"));
                    break;
                }
            }
            if engine.refuses_for_alignment(bytes, displacement) {
                ours.insert(displacement);
            }
        }
        if let Some(default) = &mut default_guest {
            // Independent roster (decoded Code, not the production mnemonic rule).
            let sha = matches!(
                inst.code(),
                Code::Sha1msg1_xmm_xmmm128
                    | Code::Sha1msg2_xmm_xmmm128
                    | Code::Sha1nexte_xmm_xmmm128
                    | Code::Sha1rnds4_xmm_xmmm128_imm8
                    | Code::Sha256msg1_xmm_xmmm128
                    | Code::Sha256msg2_xmm_xmmm128
                    | Code::Sha256rnds2_xmm_xmmm128
            );
            if sha || !theirs.contains(&0) {
                let actual: Refusals = DISPLACEMENTS
                    .into_iter()
                    .filter(|&off| default.refuses_for_alignment(bytes, off))
                    .collect();
                if actual.is_empty() {
                    default_negative += 1;
                } else {
                    default_positive += 1;
                }
                if sha {
                    assert!(
                        theirs.is_empty(),
                        "{name}: measured hardware SHA profile changed: {theirs:?}"
                    );
                    assert_eq!(
                        actual,
                        Refusals::from([4, 8]),
                        "{name}: default guest SHA alignment changed"
                    );
                    sha_rows += 1;
                } else {
                    assert_eq!(
                        actual, ours,
                        "{name}: SHA profile changed an unrelated encoding"
                    );
                }
            }
        }
        if theirs.contains(&0) {
            continue;
        }
        host_refusals.insert(name.clone(), theirs);
        engine_refusals.insert(name.clone(), ours);
    }

    if default_guest.is_some() {
        assert_eq!(
            sha_rows, 7,
            "every SHA row needs a hardware and a default-guest verdict"
        );
        println!(
            "SHA reference: {alignment:?}; {sha_rows} SHA rows checked under both guest policies."
        );
    }
    // ---- compare. An equality per encoding, so the report names both
    // directions and says which one it found.
    let mut over_eager: Vec<String> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    for (name, theirs) in &host_refusals {
        let ours = &engine_refusals[name];
        if dump {
            println!("ALIGN {name} host={theirs:?} guest={ours:?}");
        }
        if ours == theirs {
            continue;
        }
        let extra: Vec<u64> = ours.difference(theirs).copied().collect();
        let absent: Vec<u64> = theirs.difference(ours).copied().collect();
        if !extra.is_empty() {
            over_eager.push(format!(
                "{name}: remu64 raised #GP at +{extra:?}, where the host ran it"
            ));
        }
        if !absent.is_empty() {
            missing.push(format!(
                "{name}: the host raised #GP at +{absent:?}, where remu64 ran it"
            ));
        }
    }

    let positives = host_refusals.values().filter(|r| !r.is_empty()).count();
    let negatives = host_refusals.values().filter(|r| r.is_empty()).count();
    println!(
        "Alignment rule: {} encodings in the population, {} measured; \
         {positives} refuse a misaligned operand, {negatives} do not; \
         {} could not be measured on this host.",
        population.len(),
        host_refusals.len(),
        unmeasurable.len()
    );

    // The historic 219/807 thresholds describe the default alignment profile.
    // Keep them on independently executed default-guest rows, and separately
    // enforce the hardware counts measured on the identified Ryzen reference.
    let floor_counts = if default_guest.is_some() {
        assert_eq!(default_positive + default_negative, host_refusals.len());
        if complete {
            assert!(
                positives >= 212 && negatives >= 829,
                "Ryzen hardware coverage regressed: {positives} refusing and {negatives} accepting encodings"
            );
        }
        println!("Default guest: {default_positive} refusing, {default_negative} accepting.");
        (default_positive, default_negative)
    } else {
        (positives, negatives)
    };
    let failures = alignment_failures(
        &over_eager,
        &missing,
        complete,
        &unmeasurable,
        floor_counts.0,
        floor_counts.1,
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The displacements are the measurement, so a change to them is a change to
/// what this file can see. Asserted rather than left in a doc comment.
#[test]
fn the_displacements_can_tell_the_rules_apart() {
    assert!(
        DISPLACEMENTS.contains(&0),
        "without a control at 0, an encoding this host cannot execute reads as \
         an encoding that requires alignment"
    );
    for (what, d, aligned_16, aligned_32, aligned_64) in [
        ("+4", 4u64, false, false, false),
        ("+8", 8, false, false, false),
        ("+16", 16, true, false, false),
        ("+32", 32, true, true, false),
    ] {
        assert!(DISPLACEMENTS.contains(&d), "{what} is not probed");
        assert_eq!(d % 16 == 0, aligned_16, "{what} against a 16-byte rule");
        assert_eq!(d % 32 == 0, aligned_32, "{what} against a 32-byte rule");
        assert_eq!(d % 64 == 0, aligned_64, "{what} against a 64-byte rule");
    }
}

/// The population is built from `isa_surface.expected`, so this file inherits
/// that file's answer about what dispatches — including the four encodings
/// whose names a reader is most likely to expect here and not find.
#[test]
fn the_population_is_taken_from_the_surface_file() {
    let executes = executing_codes();
    assert!(
        executes.len() > 2000,
        "only {} CODE64 rows read as Executes; the expected file's format \
         changed and this population is being taken over almost nothing",
        executes.len()
    );
    assert!(executes.contains("Movaps_xmm_xmmm128"));
    assert!(executes.contains("VEX_Vaddps_xmm_xmm_xmmm128"));
    // Refused by `engine/evex.rs`'s guard rather than executed, which is why
    // `VMOVDQA32`'s arm in `required_operand_alignment` is unreachable today.
    assert!(!executes.contains("EVEX_Vmovdqa32_xmm_k1z_xmmm128"));
}

/// Each cause is reported on the same run; partial coverage is not permission
/// to ignore a disagreement on an encoding that was actually measured.
#[test]
fn alignment_report_preserves_every_independent_failure() {
    let over = ["extra row".to_string()];
    let missing = ["missing row".to_string()];
    let unknown = ["unmeasured row".to_string()];
    for bits in 0_u8..64 {
        let set = |bit: u8| bits & (1 << bit) != 0;
        let complete = set(0);
        let issues = alignment_failures(
            if set(1) { &over } else { &[] },
            if set(2) { &missing } else { &[] },
            complete,
            if set(3) { &unknown } else { &[] },
            POSITIVE_FLOOR - usize::from(set(4)),
            NEGATIVE_FLOOR - usize::from(set(5)),
        );
        let text = issues.join("\n");
        let expected = [
            (set(1), "extra row"),
            (set(2), "missing row"),
            (complete && set(3), "unmeasured row"),
            (complete && set(4), "encodings refuse a misaligned operand"),
            (complete && set(5), "encodings run at every displacement"),
        ];
        assert_eq!(
            issues.len(),
            expected.iter().filter(|(yes, _)| *yes).count()
        );
        for (required, message) in expected {
            assert_eq!(text.contains(message), required, "case {bits}: {text}");
        }
    }
}
