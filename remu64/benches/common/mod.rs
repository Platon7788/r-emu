//! The workloads, defined once and measured by both bench targets.
//!
//! Every function here is shaped so that the timed region contains the work and
//! nothing else: engines are built and code is written by the constructors,
//! which the callers hoist out of their timing loops, and every loop ends in a
//! `black_box` of an accumulator that depends on all of the work done inside
//! it. A benchmark whose result is unused is the performance version of a test
//! that cannot fail; `benches/perf.recorded` records the experiment that shows
//! these ones move.
//!
//! # Why the component workloads walk a whole stream of code
//!
//! The obvious way to measure "one decode" is to decode the same three
//! addresses over and over. Measured that way on the reference host, the same
//! binary reported anything from 22.8 to 31.0 ns per decode on different runs,
//! each run internally stable to a fraction of a percent — the signature of a
//! layout effect, not of load: the `Vec` holding the bytes lands at a different
//! offset within a cache line every run, and a 16-byte decode window either
//! straddles a line or does not.
//!
//! So the component workloads walk every instruction start in a 512-byte
//! stream instead. That covers all the alignments real code has, which is both
//! more faithful and — because the average no longer depends on where one
//! buffer happened to land — reproducible between runs.

use std::hint::black_box;

use iced_x86::{Decoder, DecoderOptions};
use remu64::memory::MemoryTrait;
use remu64::{Engine, EngineMode, OwnedMemory, Permission};

/// Where every workload's code is mapped.
pub const CODE_BASE: u64 = 0x1000;

/// `inc rax`, three bytes, the filler instruction of every engine workload.
const INC_RAX: [u8; 3] = [0x48, 0xFF, 0xC0];

/// `inc rbx`, the hot loop's second instruction.
const INC_RBX: [u8; 3] = [0x48, 0xFF, 0xC3];

/// The body length of the straight-line workload, in instructions.
pub const STRAIGHT_LINE_BODY: usize = 1024;

/// How many bytes of repeated hot loop the component workloads walk.
const STREAM_BYTES: usize = 512;

/// `inc rax; inc rbx; jmp -8` — three instructions, eight bytes, one basic
/// block that re-executes the same three addresses forever.
///
/// This is a decode cache's best case: three distinct addresses, however many
/// instructions you run. Measured: 61.68 ns per instruction before P4.1 and
/// 44.67 after, on the reference host, which is the largest single win this
/// workload has recorded since the per-instruction allocation went.
pub fn hot_loop_code() -> Vec<u8> {
    let mut code = Vec::new();
    code.extend_from_slice(&INC_RAX);
    code.extend_from_slice(&INC_RBX);
    // `jmp rel8`, back over its own two bytes and the six ahead of it.
    code.extend_from_slice(&[0xEB, 0xF8]);
    code
}

/// `body` copies of `inc rax` followed by `jmp rel32` back to the top.
///
/// **`rel32` (`E9`), not `rel8` (`EB`).** With a 1024-instruction body the
/// displacement is -0xC05, which does not fit in a signed byte. A bench that
/// used the short form here would silently be running a different program than
/// the one it describes.
pub fn straight_line_code(body: usize) -> Vec<u8> {
    let mut code = Vec::with_capacity(body * INC_RAX.len() + 5);
    for _ in 0..body {
        code.extend_from_slice(&INC_RAX);
    }
    // The displacement is measured from the address of the instruction *after*
    // the jump, which is the end of the buffer once the opcode and its four
    // displacement bytes are in.
    let after = (code.len() + 5) as i64;
    let disp = -after as i32;
    code.push(0xE9);
    code.extend_from_slice(&disp.to_le_bytes());
    code
}

/// `count` copies of `inc rax` and no back-edge at all.
///
/// This is the shape the other two do not cover, and the one that matters most
/// for judging a decode cache: **no address is ever executed twice**, so a
/// cache can only cost. The 1024-body loop above is not this — 1025 addresses
/// fit in any cache worth building — which is why this is a third workload
/// rather than a footnote on the second.
///
/// **It was right, and it is the only workload here that reports a cost.**
/// P4.1's decode cache took this one from 65.45 to 72.74 ns per instruction:
/// every instruction pays a lookup that misses and then writes the entry it did
/// not find, and none of them is ever executed again to collect on it. That is
/// 11%, it is measured rather than estimated, and `benches/perf.recorded`
/// carries it beside the 1.38x the same change bought on `hot_loop`. A reader
/// weighing the cache for a workload that streams rather than loops should
/// start from this line.
pub fn cold_line_code(count: usize) -> Vec<u8> {
    let mut code = Vec::with_capacity(count * INC_RAX.len());
    for _ in 0..count {
        code.extend_from_slice(&INC_RAX);
    }
    code
}

/// An engine with `code` mapped `RWX` at [`CODE_BASE`] and nothing else.
pub fn engine_with(code: &[u8]) -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    let size = (code.len() + 0xFFF) & !0xFFF;
    engine
        .memory
        .map(CODE_BASE, size, Permission::ALL)
        .expect("map the code region");
    engine
        .memory
        .write(CODE_BASE, code)
        .expect("write the code");
    engine
}

/// Execute exactly `insns` instructions from [`CODE_BASE`].
///
/// **`timeout` is zero, deliberately.** `OrchestratingHooks::on_pre_code` reads
/// `Instant::elapsed()` once per instruction when — and only when — a non-zero
/// timeout is in force. A bench that passed one would be timing the host's
/// clock source as much as the engine. The bound here is `count`, which is a
/// property of the guest program rather than of how fast this machine is.
pub fn run_engine(engine: &mut Engine<OwnedMemory>, insns: usize) -> u64 {
    engine
        .emu_start(black_box(CODE_BASE), 0, 0, black_box(insns))
        .expect("the workload runs to its instruction limit");
    black_box(engine.cpu.rip)
}

/// The hot loop repeated to [`STREAM_BYTES`], which the component workloads
/// walk and which the component engine has mapped at [`CODE_BASE`].
///
/// The instruction mix is therefore exactly the one `hot_loop` executes — two
/// `inc`s and a `jmp` — rather than a mix chosen for convenience.
pub fn component_stream() -> Vec<u8> {
    let loop_code = hot_loop_code();
    let mut stream = Vec::new();
    while stream.len() < STREAM_BYTES {
        stream.extend_from_slice(&loop_code);
    }
    stream
}

/// Every instruction start in [`component_stream`] with a full 16-byte window
/// behind it, in program order.
///
/// The loop is eight bytes long and the offsets inside it are 0, 3 and 6, so
/// this covers 24 distinct positions modulo a 64-byte cache line — every
/// alignment a real instruction stream presents.
pub fn component_offsets(stream_len: usize) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut base = 0usize;
    while base + 8 <= stream_len {
        for inside in [0usize, 3, 6] {
            let off = base + inside;
            if off + 16 <= stream_len {
                offsets.push(off);
            }
        }
        base += 8;
    }
    assert!(!offsets.is_empty(), "the stream must hold a whole loop");
    offsets
}

/// How many stack offsets the decode workload is measured at, and why there is
/// more than one.
///
/// See the long comment on [`decode_only`]. Sixty-four levels of the recursion
/// below span 13 KB of stack in 208-byte steps on the reference host, which
/// lands on 61 of the 64 L1 sets — the sweep is dense enough that its mean does
/// not depend on where the process happened to start its stack.
const DECODE_STACK_STEPS: usize = 64;

/// One run of the decode loop, resumable: it starts the walk at `k_in` and
/// hands back where it got to.
///
/// This is the body [`decode_only`] used to be, split out so that the same walk
/// can be continued from a different stack depth. `#[inline(never)]` so that
/// the decoder really is a local of *this* frame rather than of whatever inlined
/// it, which is the whole point of the sweep.
#[inline(never)]
fn decode_run(stream: &[u8], offsets: &[usize], insns: usize, k_in: usize) -> (u64, usize) {
    let mut acc = 0u64;
    let mut k = k_in;
    for _ in 0..insns {
        let off = offsets[k];
        k += 1;
        if k == offsets.len() {
            k = 0;
        }
        let window = black_box(&stream[off..off + 16]);
        let ip = black_box(CODE_BASE + off as u64);
        let mut decoder = Decoder::with_ip(64, window, ip, DecoderOptions::NONE);
        let inst = decoder.decode();
        acc = acc.wrapping_add(inst.len() as u64);
    }
    (black_box(acc), k)
}

/// [`decode_run`] with its frame pushed `depth` levels down the stack.
///
/// The four pad sizes are deliberate. A single constant pad makes the per-level
/// step one constant, and a constant that happened to divide the page would
/// sample a handful of cache sets over and over instead of the page. Four sizes
/// cannot all be that constant.
///
/// The `black_box` *after* the recursive call is what keeps the pad live across
/// it — without it the pad is dead before the call and the frame can collapse,
/// and without the frame there is no sweep.
fn decode_at_depth(
    depth: usize,
    stream: &[u8],
    offsets: &[usize],
    insns: usize,
    k_in: usize,
) -> (u64, usize) {
    match depth {
        0 => decode_run(stream, offsets, insns, k_in),
        d => {
            macro_rules! level {
                ($bytes:literal) => {{
                    let mut pad = [0u8; $bytes];
                    black_box(&mut pad);
                    let deeper = decode_at_depth(d - 1, stream, offsets, insns, k_in);
                    black_box(&mut pad);
                    deeper
                }};
            }
            match d % 4 {
                0 => level!(16),
                1 => level!(48),
                2 => level!(80),
                _ => level!(112),
            }
        }
    }
}

/// `insns` decodes, each through a **fresh** `Decoder::with_ip` over a 16-byte
/// window, which is what the engine's decode loop constructs per instruction —
/// **measured at [`DECODE_STACK_STEPS`] different stack offsets and averaged**.
///
/// Nothing is reused between iterations because nothing is reused in the
/// engine: the decoder is a local in the loop body there.
///
/// # Why this one workload sweeps the stack, and the other four do not
///
/// An `iced_x86::Decoder` is 464 bytes and `align_of` 8, so the whole of it is a
/// stack local whose *page offset* — and therefore which L1 sets it occupies —
/// is fixed for a process and different in the next one. Measured on the
/// reference host by pushing this exact loop down the stack one level at a time
/// inside a single process, the cost of a decode moved between 21.14 and 24.09
/// ns purely as a function of where the decoder landed, and the fast and slow
/// bands were each about a kilobyte wide. **Two processes measuring the same
/// code therefore disagree by up to 14%, each of them internally stable**, which
/// is exactly the shape `perf.recorded` observed across sixteen runs and could
/// not average away with more passes.
///
/// Three things about that were measured rather than assumed, and each of them
/// ruled an option out:
///
///   * **It is the page offset, not the cache-line offset.** Sweeping the
///     decoder across one 64-byte line moved the cost by 3%; sweeping it across
///     the page moved it by 14%. So forcing the decoder to a 64-byte boundary —
///     the obvious fix — addresses a fifth of the problem.
///   * **Pinning any single alignment does not fix it either**, because the
///     slow band's *position* differs between processes: it is a conflict with
///     other data whose address is also a per-process accident. Two sweeps in
///     two processes put the slow kilobyte at page offsets 2320-3344 and
///     16-1680 respectively. A decoder nailed to one offset would simply be
///     playing the same lottery from the other side.
///   * **It is not the stream's address.** Sweeping the byte buffer's alignment
///     across a whole page inside one process moved the cost by 2.7%, most of
///     which was drift over the 35 seconds the sweep took. The existing design
///     of walking every instruction start already handles that one.
///
/// What is left is to do for the stack what this file already does for the
/// stream: **measure every offset rather than whichever one the process was
/// given**. The loop is cut into [`DECODE_STACK_STEPS`] chunks and each chunk
/// runs one level deeper, so a pass reports the mean over the page instead of a
/// sample from it. The walk over `offsets` is continued across chunk boundaries,
/// so the instruction mix a pass decodes is byte-for-byte the one it decoded
/// before.
///
/// **This costs about 1.4 ns of the 22.9 and that is the honest direction.**
/// The mean over the page is higher than a typical sample of it, so the number
/// this workload now reports is quieter *and larger*: it is not a figure made
/// stable by measuring less. Part of that is the chunking itself — the same
/// chunking with every chunk at depth 0 measured about 0.8 ns above the
/// unchunked loop — and the rest is the averaging. Both are recorded in
/// `perf.recorded` with the runs behind them.
pub fn decode_only(stream: &[u8], offsets: &[usize], insns: usize) -> u64 {
    let per = insns / DECODE_STACK_STEPS;
    let mut acc = 0u64;
    let mut k = 0usize;
    for depth in 0..DECODE_STACK_STEPS {
        // The last chunk takes the remainder, so the pass decodes exactly
        // `insns` instructions however `insns` divides.
        let n = if depth + 1 == DECODE_STACK_STEPS {
            insns - per * (DECODE_STACK_STEPS - 1)
        } else {
            per
        };
        let (chunk, next_k) = decode_at_depth(depth, stream, offsets, n, k);
        acc = acc.wrapping_add(chunk);
        k = next_k;
    }
    black_box(acc)
}

/// `insns` reads of a 16-byte instruction window through `MemoryTrait::read`,
/// which is what `fetch_with_hooks` does once the no-op hook has returned.
pub fn fetch_only(engine: &Engine<OwnedMemory>, offsets: &[usize], insns: usize) -> u64 {
    let mut chunk = [0u8; 16];
    let mut acc = 0u64;
    let mut k = 0usize;
    for _ in 0..insns {
        let off = offsets[k];
        k += 1;
        if k == offsets.len() {
            k = 0;
        }
        engine
            .memory
            .read(black_box(CODE_BASE + off as u64), black_box(&mut chunk))
            .expect("the code page is mapped");
        acc = acc.wrapping_add(u64::from(chunk[0]));
    }
    black_box(acc)
}

/// `insns` copies of the per-instruction byte buffer that
/// `decode_instruction_with_page_boundaries` fills before it decodes: a fixed
/// 31-byte stack array, written through the bounds-checked `get_mut` the engine
/// uses to refuse an overrun.
///
/// It is a line of its own because the engine's cost cannot be explained by
/// decode plus fetch without it — and because, until 2026-09-11, this line was
/// a `Vec` and it was the model's *largest* term. The same loop with
/// `let mut inst_bytes: Vec<u8> = vec![]` in place of the array measured 37.04
/// ns against this shape's 2.68 ns, in one interleaved run on the reference
/// host. That measurement is why the array is here; `perf.recorded` carries
/// what removing it did to the whole instruction, which is more.
pub fn inst_bytes_buf(stream: &[u8], offsets: &[usize], insns: usize) -> u64 {
    let mut acc = 0u64;
    let mut k = 0usize;
    for _ in 0..insns {
        let off = offsets[k];
        k += 1;
        if k == offsets.len() {
            k = 0;
        }
        let chunk = black_box(&stream[off..off + 16]);
        let mut inst_bytes = [0u8; 31];
        let mut inst_len = 0usize;
        let dst = inst_bytes
            .get_mut(inst_len..inst_len + chunk.len())
            .expect("16 bytes fit in 31");
        dst.copy_from_slice(chunk);
        inst_len += chunk.len();
        acc = acc.wrapping_add(u64::from(black_box(&inst_bytes[..inst_len])[0]));
    }
    black_box(acc)
}

/// `insns` permission lookups, the call behind `check_executable`.
///
/// The engine makes **two** of these per instruction — once in `step_inner`
/// before any byte is read, and once per fetched chunk inside the decode loop —
/// so the model in `perf.recorded` counts this line twice.
pub fn exec_check_only(engine: &Engine<OwnedMemory>, offsets: &[usize], insns: usize) -> u64 {
    let mut acc = 0u64;
    let mut k = 0usize;
    for _ in 0..insns {
        let off = offsets[k];
        k += 1;
        if k == offsets.len() {
            k = 0;
        }
        let perms = engine
            .memory
            .permissions(black_box(CODE_BASE + off as u64))
            .expect("the code page is mapped");
        acc = acc.wrapping_add(u64::from(perms.bits()));
    }
    black_box(acc)
}
