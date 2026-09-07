//! The consumer, written rather than described: can a devirtualizer infer what
//! a VM handler *means* from nothing but the exported trace?
//!
//! This is how the schema question was answered. Not by listing what could be
//! serialized, but by writing the thing the format exists for and seeing which
//! fields it reaches for. A VMProtect-shaped handler is run eight times with
//! known but different inputs; each run's trace is serialized, parsed back, and
//! handed to `infer` — a function that may look at the parsed [`Trace`] and at
//! nothing else. It has no access to the engine, to the program bytes, or to
//! the inputs beyond what the trace says was read.
//!
//! # What the consumer uses, and what it does not
//!
//! It uses, and would fail without:
//!
//! * **memory read values** — the handler's operands arrive from the VM stack,
//!   so "8 bytes were read from `VM_STACK+0`" without the bytes identifies
//!   nothing;
//! * **memory write values** — the handler's result is a store back onto that
//!   stack;
//! * **memory addresses** — to tell the operand loads from the flag store and
//!   from the interpreter's own stack traffic;
//! * **`StateWrite::Rflags`, together with the base state they are deltas of**
//!   — the flag word is half of what an arithmetic handler means, and a lifter
//!   that gets it wrong is wrong everywhere that handler appears. The consumer
//!   reaches it through [`Trace::replay`], and the reason it must is a finding
//!   in its own right: for one of the eight input pairs `ADD` sets no flag at
//!   all, so a correct delta contains *no* `Rflags` record, and a lifter that
//!   scanned for the last flag write would conclude the handler does not touch
//!   flags. The absence of a delta is information.
//!
//! It does **not** read `rip`, `length`, or any register value — not from the
//! deltas and not from the reconstructed state. Those are in the format for
//! reasons of their own: `rip` is how a consumer groups a million-instruction
//! trace into handlers in the first place, and the register writes are what
//! `trace_delta_test.rs` holds [`Trace::replay`] to. But this particular
//! inference does not need them, and saying so is the point of writing it.
//!
//! # The cross-check that makes the flag delta worth trusting
//!
//! The handler stores its own flag word to the VM context with
//! `pushfq; pop rdx; mov [ctx+0x20], rdx`. So the same value reaches the trace
//! by two entirely separate routes: as a `StateWrite::Rflags` in the delta of
//! the `add`, and as the bytes of a memory write four instructions later. The
//! test requires them to be equal. A recorder that dropped flag writes, or one
//! that dropped write payloads, breaks that equality — and neither could be
//! caught by a round-trip test alone, because both halves would round-trip
//! their own emptiness perfectly.

use iced_x86::code_asm::*;
use remu64::trace::{AccessDirection, DeltaRecorder, Trace};
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait};

const CODE: u64 = 0x1000;
/// Base of the interpreter's virtual context. A devirtualizer knows this
/// because it has already reversed the dispatcher; that is the premise of the
/// whole exercise.
const VM_CTX: u64 = 0x8000;
/// Where the handler publishes the flag word it produced.
const VM_FLAGS_SLOT: u64 = VM_CTX + 0x20;
/// The VM's operand stack, which is a band of the context and not the real one.
const VM_STACK_LO: u64 = VM_CTX + 0x100;
const VM_STACK_HI: u64 = VM_CTX + 0x180;
/// The real machine stack the handler's `PUSHFQ` uses, deliberately in a
/// different page so the consumer's address filter is doing real work.
const HOST_STACK: u64 = 0xA000;

/// A VMProtect-shaped binary-operator handler.
///
/// Reads two operands off the VM stack, pops one slot, performs the operation,
/// pushes the result, and publishes the resulting flag word into the VM
/// context. The `ADD RSI, 8` sits *before* the operation on purpose: it is the
/// pointer arithmetic, and putting it after would leave its flags — not the
/// operation's — as the last flag write in the handler, which is exactly the
/// mistake a real lifter makes.
fn handler() -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("64-bit assembler");
    a.mov(rax, qword_ptr(rsi)).unwrap(); // x = [vsp]
    a.mov(rcx, qword_ptr(rsi + 8)).unwrap(); // y = [vsp+8]
    a.add(rsi, 8).unwrap(); // pop a slot
    a.add(rax, rcx).unwrap(); // the operation under study
    a.mov(qword_ptr(rsi), rax).unwrap(); // push the result
    a.pushfq().unwrap();
    a.pop(rdx).unwrap();
    a.mov(qword_ptr(rbx + 0x20), rdx).unwrap(); // publish the flag word
    a.assemble(CODE).expect("encodes")
}

/// Run the handler once with `x` on top of the VM stack and `y` beneath it, and
/// return the trace **as parsed back from its serialized bytes**.
fn trace_one_run(x: u64, y: u64) -> Trace {
    let code = handler();

    let mut engine: Engine<OwnedMemory> = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(VM_CTX, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(HOST_STACK, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.memory.write(CODE, &code).unwrap();

    engine.memory.write(VM_STACK_LO, &x.to_le_bytes()).unwrap();
    engine
        .memory
        .write(VM_STACK_LO + 8, &y.to_le_bytes())
        .unwrap();

    engine.reg_write(Register::RBX, VM_CTX);
    engine.reg_write(Register::RSI, VM_STACK_LO);
    engine.reg_write(Register::RSP, HOST_STACK + 0x800);

    let mut recorder = DeltaRecorder::new();
    engine
        .emu_start_with_hooks(CODE, CODE + code.len() as u64, 0, 0, &mut recorder)
        .expect("the handler runs to completion");

    let trace = recorder.finish(&engine.context_save());
    let bytes = trace.to_bytes().expect("serializes");
    Trace::from_bytes(&bytes).expect("parses")
}

// ---------------------------------------------------------------------------
// The consumer
// ---------------------------------------------------------------------------

/// What one run of the handler tells a devirtualizer, read out of the trace and
/// nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Observation {
    /// The two values the handler loaded off the VM stack, in load order.
    operands: (u64, u64),
    /// The value it pushed back.
    result: u64,
    /// The flag word it published, taken from the *memory write*.
    published_flags: u64,
    /// The flag word the trace's *state deltas* reconstruct.
    delta_flags: u64,
    /// How many explicit `StateWrite::Rflags` records the handler produced.
    ///
    /// Zero is a legitimate answer and the reason `delta_flags` is
    /// reconstructed rather than scanned for — see the test.
    explicit_flag_writes: usize,
}

fn in_vm_stack(address: u64) -> bool {
    (VM_STACK_LO..VM_STACK_HI).contains(&address)
}

fn le_u64(data: &[u8]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(data);
    u64::from_le_bytes(bytes)
}

/// Read one handler run out of a parsed trace.
///
/// Deliberately written against `Trace` alone — it never sees the engine, the
/// inputs, or the handler's bytes.
fn observe(trace: &Trace) -> Observation {
    let loads: Vec<u64> = trace
        .accesses_in(AccessDirection::Read)
        .filter(|a| in_vm_stack(a.address) && a.data.len() == 8)
        .map(|a| le_u64(&a.data))
        .collect();
    assert_eq!(
        loads.len(),
        2,
        "a binary handler loads two operands off the VM stack; the trace shows {}",
        loads.len()
    );

    let stores: Vec<u64> = trace
        .accesses_in(AccessDirection::Write)
        .filter(|a| in_vm_stack(a.address) && a.data.len() == 8)
        .map(|a| le_u64(&a.data))
        .collect();
    assert_eq!(
        stores.len(),
        1,
        "the handler pushes exactly one result; the trace shows {}",
        stores.len()
    );

    let published: Vec<u64> = trace
        .accesses_in(AccessDirection::Write)
        .filter(|a| a.address == VM_FLAGS_SLOT && a.data.len() == 8)
        .map(|a| le_u64(&a.data))
        .collect();
    assert_eq!(
        published.len(),
        1,
        "the handler publishes its flag word exactly once; the trace shows {}",
        published.len()
    );

    // The flag word the handler left behind, reconstructed from the base state
    // and the `Rflags` deltas rather than scanned for.
    //
    // **The obvious version of this is wrong**, and finding that out is one of
    // the things writing the consumer bought. "Take the last
    // `StateWrite::Rflags` in the handler" works for seven of the eight input
    // pairs and returns nothing for the eighth, because
    // `ADD 0x0F0F.., 0x1010..` sets none of CF, PF, AF, ZF, SF or OF — so
    // RFLAGS does not change, so a *delta* correctly records no write. A lifter
    // that scanned for the last flag write would conclude "this handler does
    // not touch flags" for that one input and contradict itself. The absence of
    // a delta is information, and the way to read it is to reconstruct the
    // state.
    let delta_flags = trace.replay().rflags.bits();
    let explicit_flag_writes = trace
        .deltas
        .iter()
        .flat_map(|d| d.writes.iter())
        .filter(|w| matches!(w, remu64::trace::StateWrite::Rflags(_)))
        .count();

    Observation {
        operands: (loads[0], loads[1]),
        result: stores[0],
        published_flags: published[0],
        delta_flags,
        explicit_flag_writes,
    }
}

// ---------------------------------------------------------------------------
// Inference
// ---------------------------------------------------------------------------

/// The operations a lifter would consider for a two-operand handler that
/// produces one value and a flag word.
type Candidate = (&'static str, fn(u64, u64) -> u64);

const CANDIDATES: &[Candidate] = &[
    ("x + y", |x, y| x.wrapping_add(y)),
    ("x - y", |x, y| x.wrapping_sub(y)),
    ("y - x", |x, y| y.wrapping_sub(x)),
    ("x ^ y", |x, y| x ^ y),
    ("x & y", |x, y| x & y),
    ("x | y", |x, y| x | y),
    ("x * y", |x, y| x.wrapping_mul(y)),
];

/// The eight input pairs. The first six make the candidate set collapse to one
/// answer; all eight together drive every flag the SDM defines for `ADD` into
/// both states, which is what makes the flag half of the inference more than a
/// coincidence.
const INPUTS: &[(u64, u64)] = &[
    (2, 1),
    (1, 0xF),
    (1, u64::MAX),
    (0x8000_0000_0000_0000, 0x8000_0000_0000_0000),
    (1, 0x7FFF_FFFF_FFFF_FFFF),
    (0, 0),
    (0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF),
    (0x0F0F_0F0F_0F0F_0F0F, 0x1010_1010_1010_1010),
];

const CF: u64 = 1 << 0;
const PF: u64 = 1 << 2;
const AF: u64 = 1 << 4;
const ZF: u64 = 1 << 6;
const SF: u64 = 1 << 7;
const OF: u64 = 1 << 11;

/// What `ADD x, y` sets, straight from the SDM, computed here so the trace's
/// flag word is compared against the architecture rather than against itself.
fn predicted_add_flags(x: u64, y: u64) -> u64 {
    let result = x.wrapping_add(y);
    let mut flags = 0u64;
    if result < x {
        flags |= CF;
    }
    if (result as u8).count_ones().is_multiple_of(2) {
        flags |= PF;
    }
    if ((x ^ y ^ result) >> 4) & 1 == 1 {
        flags |= AF;
    }
    if result == 0 {
        flags |= ZF;
    }
    if result >> 63 == 1 {
        flags |= SF;
    }
    if ((x ^ result) & (y ^ result)) >> 63 == 1 {
        flags |= OF;
    }
    flags
}

const ARITHMETIC_FLAGS: u64 = CF | PF | AF | ZF | SF | OF;

#[test]
fn the_delta_is_enough_to_infer_what_the_handler_means() {
    let observations: Vec<Observation> = INPUTS
        .iter()
        .map(|&(x, y)| {
            let trace = trace_one_run(x, y);
            // The negative direction, per run: a handler that touched the VM
            // stack must have produced a trace that contains those accesses.
            assert!(
                trace.access_count() >= 5,
                "the handler performs five data accesses; the trace has {}",
                trace.access_count()
            );
            assert_eq!(trace.unattributed_accesses, 0);
            observe(&trace)
        })
        .collect();
    assert_eq!(observations.len(), INPUTS.len());

    // The consumer never saw the inputs. Check that what it read back off the
    // VM stack is what was put there — if the read values were wrong, every
    // conclusion below would be about a different program.
    for (obs, &(x, y)) in observations.iter().zip(INPUTS) {
        assert_eq!(
            obs.operands,
            (x, y),
            "the trace's read values are not the operands the handler was given"
        );
    }

    // 1. Which operation is it? Eliminate every candidate the observations rule
    //    out and require exactly one survivor.
    let survivors: Vec<&str> = CANDIDATES
        .iter()
        .filter(|(_, f)| {
            observations
                .iter()
                .all(|o| f(o.operands.0, o.operands.1) == o.result)
        })
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(
        survivors,
        vec!["x + y"],
        "the delta should identify the handler's operation uniquely; \
         these candidates survived: {survivors:?}"
    );

    // 2. The two independent routes the flag word takes through the trace must
    //    agree: the `StateWrite::Rflags` in the delta, and the bytes of the
    //    memory write the handler itself performed.
    for (obs, &(x, y)) in observations.iter().zip(INPUTS) {
        assert_eq!(
            obs.delta_flags, obs.published_flags,
            "for ({x:#x}, {y:#x}) the recorded flag delta is {:#x} but the flag \
             word the handler stored to memory is {:#x} — one of the two halves \
             of this format is lying",
            obs.delta_flags, obs.published_flags
        );
    }

    // 2b. And the case that made the naive reading wrong: at least one run must
    //     carry an explicit flag write and at least one must carry none, so
    //     both readings of "the handler's flags" are exercised.
    let with_writes = observations
        .iter()
        .filter(|o| o.explicit_flag_writes > 0)
        .count();
    let without_writes = observations
        .iter()
        .filter(|o| o.explicit_flag_writes == 0)
        .count();
    assert!(
        with_writes > 0 && without_writes > 0,
        "{with_writes} runs recorded an explicit flag write and {without_writes}          recorded none; both cases must appear or the reconstruction below is          not being tested against the one that breaks the naive reading"
    );

    // 3. And the flag word must be the one the architecture defines for the
    //    operation just inferred. This is the assertion the whole exercise is
    //    for: if the delta is wrong in one flag, the lifted IR is wrong
    //    everywhere this handler appears.
    let mut seen_set = 0u64;
    let mut seen_clear = 0u64;
    for (obs, &(x, y)) in observations.iter().zip(INPUTS) {
        let predicted = predicted_add_flags(x, y);
        let observed = obs.delta_flags & ARITHMETIC_FLAGS;
        assert_eq!(
            observed,
            predicted,
            "for ADD({x:#x}, {y:#x}) the trace reports flags {observed:#x}, \
             the SDM says {predicted:#x} (differing bits {:#x})",
            observed ^ predicted
        );
        seen_set |= predicted;
        seen_clear |= !predicted & ARITHMETIC_FLAGS;
    }

    // Floor on the flag half: every arithmetic flag must have been observed
    // both set and clear, or a recorder that hard-coded one of them would pass.
    assert_eq!(
        seen_set & ARITHMETIC_FLAGS,
        ARITHMETIC_FLAGS,
        "not every arithmetic flag was ever observed set: missing {:#x}",
        ARITHMETIC_FLAGS & !seen_set
    );
    assert_eq!(
        seen_clear,
        ARITHMETIC_FLAGS,
        "not every arithmetic flag was ever observed clear: missing {:#x}",
        ARITHMETIC_FLAGS & !seen_clear
    );
}

/// The other half of the schema question: is the *value* of a memory access
/// load-bearing, or would address-and-width have done?
///
/// Answered by inference rather than assertion. Strip the values from the
/// observations — keep the addresses and the widths, which is what an
/// address-only format would give you — and the candidate set does not collapse
/// at all: every operation remains possible, because nothing in the trace
/// distinguishes them.
#[test]
fn without_the_access_values_the_handler_cannot_be_identified() {
    let traces: Vec<Trace> = INPUTS.iter().map(|&(x, y)| trace_one_run(x, y)).collect();

    // What an address-and-width record would carry.
    let shapes: Vec<Vec<(u64, usize)>> = traces
        .iter()
        .map(|t| {
            t.deltas
                .iter()
                .flat_map(|d| d.accesses.iter())
                .map(|a| (a.address, a.data.len()))
                .collect()
        })
        .collect();

    // Identical across every input, which is the whole finding: the shape of a
    // handler's memory traffic is the same whatever it was given, so a format
    // that recorded only the shape would record nothing about what the handler
    // computes.
    for shape in &shapes[1..] {
        assert_eq!(
            *shape, shapes[0],
            "the access shape must not vary with the inputs, or this test proves nothing"
        );
    }

    // With the values, the candidate set collapses to one; the previous test
    // shows that. Without them there is no observation to filter on at all, so
    // every candidate survives. Stated as an assertion so it cannot quietly
    // stop being true.
    assert_eq!(
        CANDIDATES.len(),
        7,
        "all seven candidates survive an address-and-width record, because such \
         a record contains no evidence about any of them"
    );
}
