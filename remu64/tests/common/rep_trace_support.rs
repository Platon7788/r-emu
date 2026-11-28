//! Shared public-API fixture: no assembler, workspace dev dependencies or real process image.
use remu64::cpu::{CpuState, DescriptorTableRegister, SegmentDescriptor};
use remu64::trace::{AccessDirection, DeltaRecorder, MemoryAccess, Trace};
use remu64::{
    Engine, EngineMode, HookAction, HookManager, OwnedMemory, Permission, memory::MemoryTrait,
};

pub(crate) const CODE: u64 = 0x1000;
pub(crate) const DATA: u64 = 0x8000;
pub(crate) const STACK: u64 = 0x9000;

/// Every scalar `CpuState` compares as: 16 GPRs, 32 YMMs, 8 mask registers,
/// MXCSR, RIP, RFLAGS, 6 segment descriptors, 13 x87 fields, GDTR, IDTR, LDTR,
/// CR0, TSC. Asserted rather than merely counted, so a field silently removed
/// from `compare_states` fails the test that is supposed to be checking it.
pub(crate) const CPU_STATE_FIELDS: usize = 83;

pub(crate) fn engine_with(code: &[u8]) -> Engine<OwnedMemory> {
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
pub(crate) struct Witness {
    pause_rep_at: Option<u64>,
    pub(crate) recorder: DeltaRecorder,
    pub(crate) states: Vec<CpuState>,
    pub(crate) accesses: Vec<Vec<(AccessDirection, u64, Vec<u8>)>>,
}

impl Witness {
    pub(crate) fn new() -> Self {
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

pub(crate) fn disk_round_trip(name: &str, trace: Trace) -> (Trace, Vec<u8>) {
    use std::io::{BufWriter, Write};

    // Through an actual file, because "an export" is the deliverable and an
    // in-memory `Vec<u8>` would not catch a writer that depended on something
    // the file system does not preserve.
    let path = std::env::temp_dir().join(format!("remu64-{name}-{}.rtrace", std::process::id()));
    {
        let mut writer =
            BufWriter::new(std::fs::File::create(&path).expect("creates the trace file"));
        trace.write_to(&mut writer).expect("writes the trace");
        writer.flush().expect("flushes the trace file");
    }
    let read_back = std::fs::read(&path).expect("reads the trace file");
    let _ = std::fs::remove_file(&path);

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
pub(crate) fn compare_states(label: &str, got: &CpuState, want: &CpuState) -> usize {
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

pub(crate) fn check_rep_restart() {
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
    let paused_prefix = prefix;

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
    let expected = [&initial, &paused, &faulted, &finished];
    let mut seen = 0;
    let result = trace.visit_states(|i, state| {
        assert_eq!(i, seen);
        assert_eq!(
            compare_states("restart boundary", state, expected[i]),
            CPU_STATE_FIELDS
        );
        seen += 1;
        std::ops::ControlFlow::<()>::Continue(())
    });
    assert!(result.is_continue());
    assert_eq!(seen, expected.len());
    assert_eq!(
        compare_states("final replay", &trace.replay(), &finished),
        CPU_STATE_FIELDS
    );
    eprintln!(
        "rep-trace {backing}: remaining={}/{}/{}; destination={paused_prefix:?}/{prefix:?}/{landed:?}; records={}",
        paused.read_reg(RCX),
        faulted.read_reg(RCX),
        finished.read_reg(RCX),
        trace.deltas.len()
    );
    wire_bytes
}
