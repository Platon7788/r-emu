//! The exported trace is read back, and compared against the engine itself.
//!
//! An export nobody parses is not verified. It will drift from the truth
//! silently and the first person to trust it debugs the wrong thing, so every
//! assertion here goes **through the file**: the trace is serialized, written to
//! disk, read back with `std::fs::read`, parsed by `Trace::from_bytes`, and only
//! then compared — register by register, flag by flag, access by access —
//! against what the engine actually had.
//!
//! Three things are checked, and the second and third are the ones that make the
//! first mean anything:
//!
//! 1. **The reconstructed state equals the engine's own.** Not at the end only:
//!    at *every* instruction boundary. A witness hook records `engine.cpu` at
//!    each `on_code` and `context_save()` after the run; the parsed trace's
//!    `state_before(i)` must equal witness `i` for every `i`, across all 83
//!    scalar fields of `CpuState`.
//! 2. **There is a floor under the comparison.** An export of an empty trace
//!    would satisfy "everything that round-tripped, round-tripped" perfectly,
//!    because nothing would. So the instruction count, the read count and the
//!    write count each have a minimum, and the number of *fields compared* is
//!    asserted exactly — a field quietly dropped from the comparison is a field
//!    nobody is checking.
//! 3. **A program that touched memory produced a trace containing those
//!    accesses.** Verified by replaying the recorded accesses against a
//!    pristine clone of the engine's memory: every recorded write is applied,
//!    every recorded read must equal what the shadow holds at that moment. A
//!    dropped access, a wrong width, a wrong value or a reordering all break
//!    it.
//!
//! There is no bucket here for "could not compare this field". The field count
//! is asserted, and `Trace::unattributed_accesses` — the recorder's own count of
//! accesses it could not place against an instruction — is asserted to be zero.

use iced_x86::code_asm::*;
use remu64::cpu::{CpuState, DescriptorTableRegister, FpuState, SegmentDescriptor};
use remu64::trace::{
    AccessDirection, DeltaRecorder, InstructionDelta, MemoryAccess, StateWrite, Trace,
};
use remu64::{
    Engine, EngineMode, HookAction, HookManager, OwnedMemory, Permission, memory::MemoryTrait,
};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x8000;
const STACK: u64 = 0x9000;

/// Floors. An export of an empty trace must not pass, and neither must one
/// whose memory accesses all vanished.
const MIN_INSTRUCTIONS: usize = 25;
const MIN_READS: usize = 8;
const MIN_WRITES: usize = 8;

/// Every scalar `CpuState` compares as: 16 GPRs, 32 YMMs, 8 mask registers,
/// MXCSR, RIP, RFLAGS, 6 segment descriptors, 13 x87 fields, GDTR, IDTR, LDTR,
/// CR0, TSC. Asserted rather than merely counted, so a field silently removed
/// from `compare_states` fails the test that is supposed to be checking it.
const CPU_STATE_FIELDS: usize = 83;

// ---------------------------------------------------------------------------
// The program
// ---------------------------------------------------------------------------

/// A program chosen so that the delta has something in every interesting
/// bucket: general registers, flags, a loop (so `RIP` goes backwards), a vector
/// register, the TSC, the x87 stack, MXCSR, and reads and writes of four
/// different widths including the implicit stack accesses of `PUSH`/`POP`.
fn program() -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("64-bit assembler");

    a.mov(rax, 0x1122_3344_5566_7788u64).unwrap();
    a.mov(qword_ptr(rdi), rax).unwrap(); // write 8
    a.mov(rbx, qword_ptr(rdi)).unwrap(); // read 8
    a.add(rbx, 1).unwrap();
    a.xor(rcx, rcx).unwrap();

    let mut top = a.create_label();
    a.set_label(&mut top).unwrap();
    a.mov(rdx, qword_ptr(rdi + 8)).unwrap(); // read 8, x4
    a.add(rdx, rbx).unwrap();
    a.mov(qword_ptr(rdi + 8), rdx).unwrap(); // write 8, x4
    a.inc(rcx).unwrap();
    a.cmp(rcx, 4).unwrap();
    a.jb(top).unwrap();

    a.movdqu(xmm0, xmmword_ptr(rdi)).unwrap(); // read 16
    a.paddq(xmm0, xmm0).unwrap();
    a.movdqu(xmmword_ptr(rdi + 0x20), xmm0).unwrap(); // write 16

    a.rdtsc().unwrap();

    a.fld1().unwrap();
    a.fstp(qword_ptr(rdi + 0x40)).unwrap(); // write 8

    // MXCSR with FTZ set, so the delta has an `Mxcsr` write in it.
    a.mov(dword_ptr(rdi + 0x50), 0x9F80).unwrap(); // write 4
    a.ldmxcsr(dword_ptr(rdi + 0x50)).unwrap(); // read 4

    a.push(rax).unwrap(); // write 8
    a.pop(rsi).unwrap(); // read 8

    a.assemble(CODE).expect("encodes")
}

fn engine_with(code: &[u8]) -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(STACK, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.memory.write(CODE, code).unwrap();
    engine.reg_write(remu64::Register::RDI, DATA);
    engine.reg_write(remu64::Register::RSP, STACK + 0x800);
    engine
}

// ---------------------------------------------------------------------------
// The witness
// ---------------------------------------------------------------------------

/// Runs the recorder and, alongside it and independently, keeps the raw truth
/// the recorder's output is compared against: the engine's own `CpuState` at
/// every instruction boundary, and the memory accesses bucketed per
/// instruction.
///
/// Independent in every way that matters — different storage, no diffing, no
/// serialization — and sampled at the same hook, which is the one thing it must
/// share for the comparison to be about the same instants.
struct Witness {
    pause_rep_at: Option<u64>,
    recorder: DeltaRecorder,
    states: Vec<CpuState>,
    accesses: Vec<Vec<(AccessDirection, u64, Vec<u8>)>>,
}

impl Witness {
    fn new() -> Self {
        Self {
            pause_rep_at: None,
            recorder: DeltaRecorder::new(),
            states: Vec::new(),
            accesses: Vec::new(),
        }
    }
}

impl<M: MemoryTrait> HookManager<M> for Witness {
    fn on_code(
        &mut self,
        engine: &mut Engine<M>,
        address: u64,
        size: usize,
    ) -> remu64::Result<HookAction> {
        self.states.push(engine.cpu.clone());
        self.accesses.push(Vec::new());
        self.recorder.on_code(engine, address, size)
    }

    fn on_rep_iteration(&mut self, engine: &Engine<M>, _: u64) -> remu64::Result<HookAction> {
        Ok(
            if self.pause_rep_at == Some(engine.reg_read(remu64::Register::RCX)) {
                HookAction::Stop
            } else {
                HookAction::Continue
            },
        )
    }

    fn on_mem_post_read(
        &mut self,
        engine: &mut Engine<M>,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        self.accesses
            .last_mut()
            .expect("an access outside any instruction")
            .push((AccessDirection::Read, address, data.to_vec()));
        self.recorder.on_mem_post_read(engine, address, data)
    }

    fn on_mem_write(
        &mut self,
        engine: &mut Engine<M>,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        self.accesses
            .last_mut()
            .expect("an access outside any instruction")
            .push((AccessDirection::Write, address, data.to_vec()));
        self.recorder.on_mem_write(engine, address, data)
    }
}

/// Everything one run produced: the trace as it came back **off disk**, the
/// witness, and the engine afterwards.
struct Run {
    trace: Trace,
    bytes: usize,
    states: Vec<CpuState>,
    accesses: Vec<Vec<(AccessDirection, u64, Vec<u8>)>>,
    pristine: Engine<OwnedMemory>,
    engine: Engine<OwnedMemory>,
}

fn run_and_reparse(name: &str) -> Run {
    let code = program();
    let mut engine = engine_with(&code);
    // `OwnedMemory` is not `Clone`, so the pristine copy is a second engine
    // built the same way rather than a clone of the first. Identical by
    // construction: `engine_with` is deterministic.
    let pristine = engine_with(&code);

    let mut witness = Witness::new();
    engine
        .emu_start_with_hooks(CODE, CODE + code.len() as u64, 0, 0, &mut witness)
        .expect("the program runs to its until-address");

    let Witness {
        recorder,
        mut states,
        accesses,
        ..
    } = witness;
    states.push(engine.context_save());

    let trace = recorder.finish(&engine.context_save());
    let (parsed, bytes) = disk_round_trip(name, trace);
    Run {
        trace: parsed,
        bytes: bytes.len(),
        states,
        accesses,
        pristine,
        engine,
    }
}

fn disk_round_trip(name: &str, trace: Trace) -> (Trace, Vec<u8>) {
    let bytes = trace.to_bytes().expect("serializes");

    // Through an actual file, because "an export" is the deliverable and an
    // in-memory `Vec<u8>` would not catch a writer that depended on something
    // the file system does not preserve.
    let path = std::env::temp_dir().join(format!("remu64-{name}-{}.rtrace", std::process::id()));
    std::fs::write(&path, &bytes).expect("writes the trace file");
    let read_back = std::fs::read(&path).expect("reads the trace file");
    let _ = std::fs::remove_file(&path);
    assert_eq!(read_back, bytes, "the file is not what was written");

    let parsed = Trace::from_bytes(&read_back).expect("parses");

    (parsed, read_back)
}

// ---------------------------------------------------------------------------
// Field-by-field comparison
// ---------------------------------------------------------------------------

fn segments(s: &CpuState) -> [SegmentDescriptor; 6] {
    [
        s.segments.cs,
        s.segments.ds,
        s.segments.es,
        s.segments.fs,
        s.segments.gs,
        s.segments.ss,
    ]
}

fn seg_tuple(s: &SegmentDescriptor) -> (u16, u64, u32, u16) {
    (s.selector, s.base, s.limit, s.attributes)
}

fn dtr_tuple(d: &DescriptorTableRegister) -> (u64, u16) {
    (d.base, d.limit)
}

/// Compare two CPU states field by field and return how many fields were
/// compared. Panics on the first difference, naming it.
fn compare_states(label: &str, got: &CpuState, want: &CpuState) -> usize {
    let mut compared = 0usize;
    macro_rules! cmp {
        ($what:expr, $a:expr, $b:expr) => {{
            compared += 1;
            assert_eq!($a, $b, "{label}: {} differs", $what);
        }};
    }

    for i in 0..16 {
        cmp!(format!("regs[{i}]"), got.regs[i], want.regs[i]);
    }
    for i in 0..32 {
        cmp!(format!("ymm_regs[{i}]"), got.ymm_regs[i], want.ymm_regs[i]);
    }
    for i in 0..8 {
        cmp!(format!("k_regs[{i}]"), got.k_regs[i], want.k_regs[i]);
    }
    cmp!("mxcsr", got.mxcsr, want.mxcsr);
    cmp!("rip", got.rip, want.rip);
    cmp!("rflags", got.rflags.bits(), want.rflags.bits());

    let (got_segs, want_segs) = (segments(got), segments(want));
    for i in 0..6 {
        cmp!(
            format!("segments[{i}]"),
            seg_tuple(&got_segs[i]),
            seg_tuple(&want_segs[i])
        );
    }

    for i in 0..8 {
        cmp!(
            format!("fpu.st_regs[{i}]"),
            got.fpu.st_regs[i],
            want.fpu.st_regs[i]
        );
    }
    cmp!("fpu.top", got.fpu.top, want.fpu.top);
    cmp!(
        "fpu.control_word",
        got.fpu.control_word,
        want.fpu.control_word
    );
    cmp!("fpu.status_word", got.fpu.status_word, want.fpu.status_word);
    cmp!("fpu.tag_word", got.fpu.tag_word, want.fpu.tag_word);
    cmp!(
        "fpu.last_instruction_pointer",
        got.fpu.last_instruction_pointer,
        want.fpu.last_instruction_pointer
    );

    cmp!("gdtr", dtr_tuple(&got.gdtr), dtr_tuple(&want.gdtr));
    cmp!("idtr", dtr_tuple(&got.idtr), dtr_tuple(&want.idtr));
    cmp!("ldtr", got.ldtr, want.ldtr);
    cmp!("cr0", got.cr0, want.cr0);
    cmp!("tsc", got.tsc, want.tsc);

    compared
}

// ---------------------------------------------------------------------------
// 1. The reconstructed state equals the engine's own, at every boundary
// ---------------------------------------------------------------------------

#[test]
fn the_parsed_trace_reconstructs_every_state_the_engine_had() {
    let run = run_and_reparse("states");
    let trace = &run.trace;

    assert_eq!(
        trace.mode,
        EngineMode::Mode64,
        "the trace must record the mode it was taken in"
    );
    assert_eq!(
        trace.deltas.len(),
        run.states.len() - 1,
        "one delta per instruction, and one more witness state than deltas"
    );
    assert!(
        trace.deltas.len() >= MIN_INSTRUCTIONS,
        "floor: {} instructions compared, wanted at least {MIN_INSTRUCTIONS} \
         (an export of an empty trace must not pass this test)",
        trace.deltas.len()
    );

    let mut fields = 0usize;
    for (i, state) in run.states.iter().enumerate() {
        fields += compare_states(
            &format!("state before instruction {i}"),
            &trace.state_before(i),
            state,
        );
    }

    // The end state twice over: once as the last witness, once as `replay()`.
    fields += compare_states(
        "replayed final state",
        &trace.replay(),
        &run.engine.context_save(),
    );

    assert_eq!(
        fields,
        CPU_STATE_FIELDS * (run.states.len() + 1),
        "every state must be compared across all {CPU_STATE_FIELDS} fields — \
         a field dropped from compare_states is a field nobody is checking"
    );

    // Each record must name the address the engine actually fetched from.
    for (i, delta) in trace.deltas.iter().enumerate() {
        assert_eq!(delta.index, i as u64, "instruction indices must be dense");
        assert_eq!(
            delta.rip, run.states[i].rip,
            "delta {i} names rip 0x{:x}, the engine was at 0x{:x}",
            delta.rip, run.states[i].rip
        );
        assert!(
            delta.length > 0 && delta.length <= 15,
            "delta {i} claims a {}-byte instruction",
            delta.length
        );
    }

    eprintln!(
        "trace: {} instructions, {} accesses, {} bytes ({:.1} bytes/instruction)",
        trace.deltas.len(),
        trace.access_count(),
        run.bytes,
        run.bytes as f64 / trace.deltas.len() as f64
    );
}

// ---------------------------------------------------------------------------
// 2. The accesses are there, they are the real ones, and they are counted
// ---------------------------------------------------------------------------

#[test]
fn a_program_that_touched_memory_produced_a_trace_containing_those_accesses() {
    let Run {
        trace,
        mut pristine,
        accesses: witness_accesses,
        engine,
        ..
    } = run_and_reparse("accesses");
    let trace = &trace;

    assert_eq!(
        trace.unattributed_accesses, 0,
        "the recorder saw {} accesses it could not attribute to an instruction",
        trace.unattributed_accesses
    );

    let reads = trace.accesses_in(AccessDirection::Read).count();
    let writes = trace.accesses_in(AccessDirection::Write).count();
    assert!(
        reads >= MIN_READS,
        "floor: {reads} reads recorded, wanted at least {MIN_READS} — \
         a recorder that emitted none would round-trip perfectly"
    );
    assert!(
        writes >= MIN_WRITES,
        "floor: {writes} writes recorded, wanted at least {MIN_WRITES}"
    );

    // Per-instruction, against the witness that saw the same hooks.
    assert_eq!(trace.deltas.len(), witness_accesses.len());
    let mut compared = 0usize;
    for (i, (delta, witness)) in trace.deltas.iter().zip(&witness_accesses).enumerate() {
        assert_eq!(
            delta.accesses.len(),
            witness.len(),
            "instruction {i} recorded {} accesses, the engine performed {}",
            delta.accesses.len(),
            witness.len()
        );
        for (j, (access, (dir, addr, data))) in delta.accesses.iter().zip(witness).enumerate() {
            assert_eq!(
                access.direction, *dir,
                "instruction {i} access {j} direction"
            );
            assert_eq!(access.address, *addr, "instruction {i} access {j} address");
            assert_eq!(&access.data, data, "instruction {i} access {j} bytes");
            compared += 1;
        }
    }
    assert_eq!(
        compared,
        reads + writes,
        "every recorded access must have been compared against the engine"
    );

    // And the accesses must be *the real memory history*: replay them against a
    // pristine clone of the memory the run started with. Every recorded write
    // is applied; every recorded read must equal what the shadow holds at that
    // moment. A dropped access, a wrong width, a wrong value or a reordering
    // all fail here.
    // `OwnedMemory` is not `Clone`; `pristine` is the second, identically built
    // engine, and its memory is the shadow.
    let shadow = &mut pristine.memory;
    let mut replayed = 0usize;
    for delta in &trace.deltas {
        for access in &delta.accesses {
            match access.direction {
                AccessDirection::Read => {
                    let mut buf = vec![0u8; access.data.len()];
                    shadow
                        .read(access.address, &mut buf)
                        .expect("the shadow has the page the engine read");
                    assert_eq!(
                        buf,
                        access.data,
                        "read of {} bytes at 0x{:x} in instruction {} does not match \
                         the memory history the trace itself describes",
                        access.data.len(),
                        access.address,
                        delta.index
                    );
                }
                AccessDirection::Write => {
                    shadow
                        .write(access.address, &access.data)
                        .expect("the shadow has the page the engine wrote");
                }
            }
            replayed += 1;
        }
    }
    assert_eq!(replayed, reads + writes);

    // The shadow, driven only by the trace, must now agree with the engine's
    // own memory everywhere the program wrote.
    for offset in [0u64, 8, 0x20, 0x30, 0x40, 0x50] {
        let mut from_trace = [0u8; 8];
        let mut from_engine = [0u8; 8];
        shadow.read(DATA + offset, &mut from_trace).unwrap();
        engine.memory.read(DATA + offset, &mut from_engine).unwrap();
        assert_eq!(
            from_trace, from_engine,
            "DATA+0x{offset:x}: the trace's writes rebuild {:02x?}, the engine holds {:02x?}",
            from_trace, from_engine
        );
    }

    // Two specific accesses by value, so a trace that recorded the right count
    // of the wrong things still fails.
    let first_write = trace
        .accesses_in(AccessDirection::Write)
        .next()
        .expect("at least one write");
    assert_eq!(first_write.address, DATA);
    assert_eq!(
        first_write.data,
        0x1122_3344_5566_7788u64.to_le_bytes().to_vec(),
        "the first write is the 8-byte store of the program's constant"
    );

    let sixteen_byte = trace
        .accesses_in(AccessDirection::Write)
        .find(|a| a.data.len() == 16)
        .expect("the 16-byte vector store is in the trace");
    assert_eq!(sixteen_byte.address, DATA + 0x20);
    assert_eq!(
        &sixteen_byte.data[..8],
        &(0x1122_3344_5566_7788u64.wrapping_mul(2)).to_le_bytes(),
        "PADDQ doubled the low quadword and the trace must carry the result"
    );
}

// ---------------------------------------------------------------------------
// 3. Every field of the wire format, including the ones no short program hits
// ---------------------------------------------------------------------------

/// The engine-driven test above exercises the arms a realistic program
/// reaches. This one exercises **all thirteen** `StateWrite` arms and both
/// access directions by constructing the record directly, so an encoder or
/// decoder bug in — say — the segment or descriptor-table arm is caught by
/// something, rather than waiting for a trace that happens to contain one.
#[test]
fn every_record_kind_survives_the_round_trip() {
    let mut initial = CpuState::new();
    initial.regs[3] = 0xdead_beef_cafe_f00d;
    initial.fpu.top = 5;

    let writes = vec![
        StateWrite::Gpr {
            index: 15,
            value: u64::MAX,
        },
        StateWrite::Ymm {
            index: 31,
            value: [u128::MAX, 0x0123_4567_89ab_cdef],
        },
        StateWrite::Mask {
            index: 7,
            value: 0xa5a5_a5a5_a5a5_a5a5,
        },
        StateWrite::Mxcsr(0x9f80),
        StateWrite::Rip(0x1_0000_0000_0000),
        StateWrite::Rflags(0x246),
        StateWrite::Segment {
            index: 4,
            value: SegmentDescriptor {
                selector: 0x2b,
                base: 0x7fff_1234_5678,
                limit: 0xfff0_0000,
                attributes: 0x00cf,
            },
        },
        StateWrite::Fpu(FpuState {
            top: 3,
            control_word: 0x027f,
            status_word: 0x3800,
            tag_word: 0x1fff,
            last_instruction_pointer: 0x1234,
            ..FpuState::default()
        }),
        StateWrite::Gdtr(DescriptorTableRegister {
            base: 0xffff_f800_0000_0000,
            limit: 0x57,
        }),
        StateWrite::Idtr(DescriptorTableRegister {
            base: 0xffff_f800_1111_2222,
            limit: 0xfff,
        }),
        StateWrite::Ldtr(0x40),
        StateWrite::Cr0(0x8005_0033),
        StateWrite::Tsc(u64::MAX - 1),
    ];
    assert_eq!(
        writes.len(),
        13,
        "one case per StateWrite arm; add one when an arm is added"
    );

    let trace = Trace {
        mode: EngineMode::Mode32,
        initial,
        deltas: vec![InstructionDelta {
            index: 0,
            rip: 0x401000,
            length: 15,
            writes: writes.clone(),
            accesses: vec![
                MemoryAccess {
                    direction: AccessDirection::Read,
                    address: 0x7fff_0000,
                    data: vec![0xde, 0xad],
                },
                MemoryAccess {
                    direction: AccessDirection::Write,
                    address: 0x7fff_0100,
                    data: (0..32u8).collect(),
                },
                MemoryAccess {
                    direction: AccessDirection::Write,
                    address: 0x7fff_0200,
                    data: Vec::new(),
                },
            ],
        }],
        unattributed_accesses: 7,
    };

    let bytes = trace.to_bytes().expect("serializes");
    let parsed = Trace::from_bytes(&bytes).expect("parses");

    assert_eq!(parsed.mode, EngineMode::Mode32);
    assert_eq!(parsed.unattributed_accesses, 7);
    assert_eq!(parsed.deltas, trace.deltas);
    assert_eq!(parsed.deltas[0].writes, writes);
    assert_eq!(
        CPU_STATE_FIELDS,
        compare_states("initial", &parsed.initial, &trace.initial)
    );
}

// ---------------------------------------------------------------------------
// 4. The reader refuses what it cannot vouch for
// ---------------------------------------------------------------------------

#[test]
fn the_reader_refuses_a_damaged_file() {
    let run = run_and_reparse("damaged");
    let good = run.trace.to_bytes().expect("serializes");

    assert!(
        Trace::from_bytes(&good).is_ok(),
        "the undamaged bytes must parse, or the rest of this test proves nothing"
    );

    // Wrong magic.
    let mut wrong_magic = good.clone();
    wrong_magic[0] ^= 0xff;
    assert!(Trace::from_bytes(&wrong_magic).is_err(), "wrong magic");

    // Unknown version.
    let mut wrong_version = good.clone();
    wrong_version[8] = 0xff;
    assert!(Trace::from_bytes(&wrong_version).is_err(), "wrong version");

    // Truncated: every prefix short of the whole file must be refused, and
    // this is the case a trailer-less format would silently accept — a file
    // cut at a record boundary parses cleanly and reports fewer instructions
    // than the run had.
    for cut in (1..good.len()).step_by(7) {
        assert!(
            Trace::from_bytes(&good[..cut]).is_err(),
            "a {cut}-byte prefix of a {}-byte trace was accepted",
            good.len()
        );
    }

    // A trailer that disagrees with the records in front of it.
    let mut wrong_count = good.clone();
    let n = wrong_count.len();
    wrong_count[n - 8] = wrong_count[n - 8].wrapping_add(1);
    assert!(
        Trace::from_bytes(&wrong_count).is_err(),
        "a trailer count that does not match the records must be refused"
    );

    // An index no engine could have produced.
    let bad_index = Trace {
        mode: EngineMode::Mode64,
        initial: CpuState::new(),
        deltas: vec![InstructionDelta {
            index: 0,
            rip: 0,
            length: 1,
            writes: vec![StateWrite::Gpr {
                index: 200,
                value: 0,
            }],
            accesses: Vec::new(),
        }],
        unattributed_accesses: 0,
    };
    let bytes = bad_index.to_bytes().expect("serializes");
    assert!(
        Trace::from_bytes(&bytes).is_err(),
        "a GPR index of 200 must be refused, not applied"
    );
}

// ---------------------------------------------------------------------------
// 5. What the format costs, measured rather than estimated
// ---------------------------------------------------------------------------

/// The size question the schema decision turns on: including the *bytes* of
/// every memory access rather than only its address and width buys the whole
/// semantic content of the record (see `vm_handler_inference.rs`) — what does
/// it cost?
///
/// Measured on a loop with one 8-byte read and one 8-byte write per six
/// instructions, which is roughly the access density of interpreter-shaped
/// code. The numbers are printed rather than asserted, except for one loose
/// ceiling that exists as a tripwire: a change that made a record several times
/// larger should be noticed by something.
#[test]
fn what_the_format_costs_on_a_longer_run() {
    const ITERATIONS: i32 = 2000;

    let mut a = CodeAssembler::new(64).expect("64-bit assembler");
    a.xor(rcx, rcx).unwrap();
    let mut top = a.create_label();
    a.set_label(&mut top).unwrap();
    a.mov(rax, qword_ptr(rdi)).unwrap();
    a.add(rax, rcx).unwrap();
    a.mov(qword_ptr(rdi), rax).unwrap();
    a.inc(rcx).unwrap();
    a.cmp(rcx, ITERATIONS).unwrap();
    a.jb(top).unwrap();
    let code = a.assemble(CODE).expect("encodes");

    let mut engine = engine_with(&code);
    let mut recorder = DeltaRecorder::new();
    engine
        .emu_start_with_hooks(CODE, CODE + code.len() as u64, 0, 0, &mut recorder)
        .expect("runs");
    let trace = recorder.finish(&engine.context_save());
    let bytes = trace.to_bytes().expect("serializes");

    // Reparsed, because a size claim about a file nobody reads back is the
    // thing this whole suite exists to refuse.
    let parsed = Trace::from_bytes(&bytes).expect("parses");
    assert_eq!(parsed.deltas.len(), trace.deltas.len());
    assert_eq!(parsed.access_count(), trace.access_count());

    let instructions = trace.deltas.len();
    let accesses = trace.access_count();
    assert!(
        instructions > 10_000 && accesses > 3_000,
        "the measurement needs a run worth measuring: {instructions} instructions, {accesses} accesses"
    );

    let payload: usize = trace
        .deltas
        .iter()
        .flat_map(|d| d.accesses.iter())
        .map(|a| a.data.len())
        .sum();
    let per_instruction = bytes.len() as f64 / instructions as f64;

    eprintln!(
        "size: {instructions} instructions, {accesses} accesses, {} bytes total; {per_instruction:.1} bytes/instruction; {payload} bytes of access payload ({:.1}% of the file); an address-and-width record would be {} bytes ({:.1} bytes/instruction) and would not identify the handler",
        bytes.len(),
        100.0 * payload as f64 / bytes.len() as f64,
        bytes.len() - payload,
        (bytes.len() - payload) as f64 / instructions as f64,
    );

    assert!(
        per_instruction < 120.0,
        "tripwire, not a target: {per_instruction:.1} bytes/instruction is several times what this format was measured at"
    );
}

#[test]
fn rep_trace_separates_pause_fault_and_resume_at_the_same_rip() {
    use remu64::{CowMemory, EngineMode, memory::MemoryTrait};
    use std::sync::Arc;

    let mem = || engine_with(&[0xf3, 0xa4]).memory;
    let owned = run_rep_trace(Engine::new_memory(EngineMode::Mode64, mem()), "owned");
    // Match the type-erased, shared base used by the embedding runtime.
    let base: Arc<dyn MemoryTrait + Send + Sync> = Arc::new(mem());
    let cow = run_rep_trace(
        Engine::new_memory(EngineMode::Mode64, CowMemory::new(base.clone())),
        "cow",
    );
    assert_eq!(owned, cow, "serialized traces depend on the memory backing");
    let mut original = [0xff; 2];
    base.read(STACK + 0xffe, &mut original).unwrap();
    assert_eq!(original, [0; 2]);
    assert!(!base.is_mapped(STACK + 0x1000));
}

fn run_rep_trace<M: MemoryTrait>(mut e: Engine<M>, backing: &str) -> Vec<u8> {
    use remu64::Register::{RCX, RDI, RIP, RSI};
    use remu64::RunStop;

    const DST: u64 = STACK + 0xffe;
    const HOLE: u64 = DST + 2;
    e.reg_write(remu64::Register::RSP, STACK + 0x800);
    e.memory.write(DATA, &[11, 22, 33, 44]).unwrap();
    for (reg, value) in [(RIP, CODE), (RCX, 4), (RSI, DATA), (RDI, DST)] {
        e.reg_write(reg, value);
    }
    let initial = e.context_save();
    let mut w = Witness::new();
    w.pause_rep_at = Some(3);
    let run = |e: &mut Engine<M>, w: &mut Witness| {
        e.emu_start_with_reason(e.reg_read(RIP), CODE + 2, 0, 1, w)
    };
    let progress = |e: &Engine<M>| [RIP, RCX, RSI, RDI].map(|r| e.reg_read(r));

    assert_eq!(run(&mut e, &mut w).unwrap(), RunStop::Stopped);
    let paused = e.context_save();
    assert_eq!(progress(&e), [CODE, 3, DATA + 1, DST + 1]);
    let mut prefix = [0; 2];
    e.memory.read(DST, &mut prefix).unwrap();
    assert_eq!(prefix, [11, 0]);

    w.pause_rep_at = None;
    assert!(matches!(
        run(&mut e, &mut w),
        Err(remu64::EmulatorError::UnmappedMemory { address: HOLE, .. })
    ));
    let faulted = e.context_save();
    assert_eq!(progress(&e), [CODE, 2, DATA + 2, HOLE]);
    e.memory.read(DST, &mut prefix).unwrap();
    assert_eq!(prefix, [11, 22]);
    assert!(!e.memory.is_mapped(HOLE));

    e.memory
        .map(HOLE, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    // Distinguish the refused write from the successful retry at the same address.
    e.memory.write(DATA + 2, &[55]).unwrap();
    assert_eq!(run(&mut e, &mut w).unwrap(), RunStop::Until);
    assert_eq!(progress(&e), [CODE + 2, 0, DATA + 4, DST + 4]);
    let mut landed = [0; 4];
    e.memory.read(DST, &mut landed).unwrap();
    assert_eq!(landed, [11, 22, 55, 44]);

    let finished = e.context_save();
    let (trace, wire_bytes) = disk_round_trip(
        &format!("rep-restart-{backing}"),
        w.recorder.finish_for_engine(&e),
    );
    assert_eq!(trace.unattributed_accesses, 0);
    assert_eq!(trace.deltas.len(), 3);
    let access_pair = |i: u64, value: u8| {
        [
            MemoryAccess {
                direction: AccessDirection::Read,
                address: DATA + i,
                data: vec![value],
            },
            MemoryAccess {
                direction: AccessDirection::Write,
                address: DST + i,
                data: vec![value],
            },
        ]
    };
    let expected = [
        access_pair(0, 11).to_vec(),
        [access_pair(1, 22), access_pair(2, 33)].concat(),
        [access_pair(2, 55), access_pair(3, 44)].concat(),
    ];
    for (i, (delta, accesses)) in trace.deltas.iter().zip(expected).enumerate() {
        assert_eq!((delta.index, delta.rip, delta.length), (i as u64, CODE, 2));
        assert_eq!(
            delta.accesses, accesses,
            "access order or attribution in attempt {i}"
        );
    }
    for (i, state) in [&initial, &paused, &faulted, &finished]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            compare_states("restart boundary", &trace.state_before(i), state),
            CPU_STATE_FIELDS
        );
    }
    assert_eq!(
        compare_states("final replay", &trace.replay(), &finished),
        CPU_STATE_FIELDS
    );
    wire_bytes
}

#[path = "common/empty_trace_mode.rs"]
mod empty_trace_mode;

#[test]
fn trace_reader_validates_record_identity_not_rip_uniqueness() {
    fn encoded(records: &[(u64, u8)]) -> Vec<u8> {
        Trace {
            mode: EngineMode::Mode64,
            initial: CpuState::new(),
            deltas: records
                .iter()
                .map(|&(index, length)| InstructionDelta {
                    index,
                    rip: CODE,
                    length,
                    writes: vec![],
                    accesses: vec![],
                })
                .collect(),
            unattributed_accesses: 0,
        }
        .to_bytes()
        .unwrap()
    }
    for records in [&[][..], &[(0, 1), (1, 15)][..]] {
        let trace = Trace::from_bytes(&encoded(records)).unwrap();
        assert_eq!(trace.deltas.len(), records.len());
        for (delta, &(index, length)) in trace.deltas.iter().zip(records) {
            assert_eq!(
                (delta.index, delta.rip, delta.length),
                (index, CODE, length)
            );
        }
    }
    for (records, reason) in [
        (vec![(1, 1)], "ordinal"),
        (vec![(0, 2), (0, 2)], "ordinal"),
        (vec![(0, 2), (2, 2)], "ordinal"),
        (vec![(0, 0)], "length"),
        (vec![(0, 16)], "length"),
    ] {
        let Err(error) = Trace::from_bytes(&encoded(&records)) else {
            panic!("impossible record accepted: {records:?}");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains(reason), "{records:?}: {error}");
    }
}
