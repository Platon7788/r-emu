//! The `frame_facts` target's oracle (task FACADE4, VectRE R19′).
//!
//! # The input
//!
//! The input is an image's bytes, mapped at [`BASE`]; its first twelve bytes
//! name the `RUNTIME_FUNCTION` asked about: `BeginAddress` and
//! `UnwindInfoAddress` taken modulo the input's length (the indirect bit
//! kept from the raw word), `EndAddress` up to 1 KiB past the begin. So
//! most inputs name an `UNWIND_INFO` inside themselves, and a chain, a
//! cycle, an indirect entry or a truncated info is one mutation away.
//!
//! # The oracle ([`frame_facts`])
//!
//! * no panic;
//! * a refusal carries a code the registry knows;
//! * an answer is held to rdex's own unwinder by [`frame_check`]: built
//!   into a frame on a counting-pattern stack, `virtual_unwind` from a body
//!   pc must restore exactly the registers the facts name from the slots
//!   they name and leave `Rsp` at the entry's plus eight — a "could not
//!   compare" (a machine frame, no body pc, an unwinder refusal) is not a
//!   finding;
//! * the chain is at most `MAX_CHAIN_DEPTH + 1` links, each at most 255
//!   codes, and the saves at most the codes;
//! * **memory**: the door's peak at most 64 KiB plus 64 bytes per input
//!   byte (a chain's infos are a few KiB; the epilogue matcher may read the
//!   input's `.pdata`, bounded by the input);
//! * **work**: this thread's CPU time linear in the input.

use rdex::diagnostics::known_code;
use rdex::facts::{
    MAX_CHAIN_DEPTH, MemoryTrait, PeRuntimeFunction, Permission, frame_facts as facts_of,
};
use remu64::memory::OwnedMemory;

#[path = "../frame_check/mod.rs"]
mod frame_check;

use super::alloc::{Usage, measure};
use super::work::Linear;

/// Where the input is mapped.
pub const BASE: u64 = 0x1_8000_0000;
const STACK_LOW: u64 = 0x7_0000_0000;
const STACK_SIZE: usize = 0x4_0000;

/// The work bound: ten times the most measured on the seeds, per input byte
/// and as a base.
const WORK: Linear = Linear {
    per_unit: std::time::Duration::from_micros(2),
    base: std::time::Duration::from_millis(50),
};

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .map_or(0, |b| u32::from_le_bytes(b.try_into().expect("four bytes")))
}

/// The entry the input names.
pub fn entry_of(input: &[u8]) -> PeRuntimeFunction {
    let len = input.len().max(1) as u32;
    let begin = u32_at(input, 0) % len;
    let end = begin + 1 + u32_at(input, 4) % 0x400;
    let raw = u32_at(input, 8);
    PeRuntimeFunction {
        begin,
        end,
        unwind_info: (raw % len) | (raw & 1),
    }
}

/// The input mapped at [`BASE`] (rounded up to the page, the tail zero)
/// beside the pattern stack.
fn memory_of(input: &[u8]) -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    let size = input.len().max(1).next_multiple_of(0x1000);
    memory
        .map(
            BASE,
            size,
            Permission::READ | Permission::WRITE | Permission::EXEC,
        )
        .expect("the image maps");
    memory.write(BASE, input).expect("the image is written");
    memory
        .map(STACK_LOW, STACK_SIZE, Permission::READ | Permission::WRITE)
        .expect("the stack maps");
    memory
        .write(
            STACK_LOW,
            &frame_check::counting_pattern(STACK_LOW, STACK_SIZE),
        )
        .expect("the stack is written");
    memory
}

/// The oracle; `Ok` says what the input reached.
pub fn frame_facts(input: &[u8]) -> Result<(Usage, String), String> {
    super::alloc::assert_installed("frame_facts");
    let memory = memory_of(input);
    let function = entry_of(input);
    let stack = frame_check::Stack {
        low: STACK_LOW,
        high: STACK_LOW + STACK_SIZE as u64,
        entry: STACK_LOW + STACK_SIZE as u64 - 0x1000,
    };
    let ((result, usage), cpu) = super::work::timed(|| {
        measure(|| {
            let facts = facts_of(&memory, BASE, &function);
            let verdict = facts
                .as_ref()
                .ok()
                .map(|facts| frame_check::against_virtual_unwind(&memory, BASE, facts, &stack));
            (facts, verdict)
        })
    });
    let (facts, verdict) = result;
    let n = input.len();
    if usage.peak > 64 * n + (64 << 10) {
        return Err(format!(
            "a {n}-byte input held {} bytes at its peak",
            usage.peak
        ));
    }
    super::work::hold("frame_facts", "input bytes", cpu, n as u64, WORK)?;
    let reached = match (&facts, verdict) {
        (Err(error), _) => {
            if known_code(error.code()).is_none() {
                return Err(format!(
                    "refused with {}, a code the registry does not know: {error}",
                    error.code()
                ));
            }
            format!("refused {}", error.code())
        }
        (Ok(facts), Some(verdict)) => {
            if facts.chain.is_empty() || facts.chain.len() > MAX_CHAIN_DEPTH + 1 {
                return Err(format!("a chain of {} links", facts.chain.len()));
            }
            let codes: usize = facts.chain.iter().map(|link| link.info.codes.len()).sum();
            if facts.saved_integers.len() + facts.saved_xmm.len() > codes {
                return Err(format!(
                    "{} saves from {codes} codes",
                    facts.saved_integers.len() + facts.saved_xmm.len()
                ));
            }
            match verdict {
                frame_check::Verdict::Disagrees(why) => {
                    return Err(format!(
                        "the facts of {function:x?} disagree with virtual_unwind: {why}\n{facts:#?}"
                    ));
                }
                frame_check::Verdict::Agrees => format!(
                    "{} link(s), {} save(s), agreed with virtual_unwind",
                    facts.chain.len(),
                    facts.saved_integers.len() + facts.saved_xmm.len()
                ),
                // Review M3: the facts answering where rdex's own unwinder
                // refuses the same bytes is named, so a replay can cap it.
                frame_check::Verdict::CouldNotCompare(why)
                    if why.starts_with("virtual_unwind refused") =>
                {
                    format!("{} link(s), unwinder refused: {why}", facts.chain.len())
                }
                frame_check::Verdict::CouldNotCompare(why) => {
                    format!("{} link(s), not compared: {why}", facts.chain.len())
                }
            }
        }
        (Ok(_), None) => unreachable!("an answer always has a verdict"),
    };
    Ok((usage, reached))
}

// ---------------------------------------------------------------------------
// The seeds: synthetic, each a shape named
// ---------------------------------------------------------------------------

fn slot(offset: u8, op: u8, info: u8) -> u16 {
    u16::from(offset) | (u16::from(op | (info << 4)) << 8)
}

/// An `UNWIND_INFO`'s bytes.
fn info(
    version: u8,
    flags: u8,
    prolog: u8,
    frame: (u8, u8),
    slots: &[u16],
    trailer: &[u8],
) -> Vec<u8> {
    let mut bytes = vec![
        version | (flags << 3),
        prolog,
        slots.len() as u8,
        frame.0 | (frame.1 << 4),
    ];
    for slot in slots {
        bytes.extend_from_slice(&slot.to_le_bytes());
    }
    if slots.len() % 2 == 1 {
        bytes.extend_from_slice(&[0, 0]);
    }
    bytes.extend_from_slice(trailer);
    bytes
}

fn entry_bytes(begin: u32, end: u32, unwind_info: u32) -> Vec<u8> {
    [begin, end, unwind_info]
        .iter()
        .flat_map(|field| field.to_le_bytes())
        .collect()
}

/// An input of `size` `nop`s naming `(begin, end - begin - 1, unwind_info)`,
/// with `pieces` written at their offsets.
fn input(
    size: usize,
    begin: u32,
    end: u32,
    unwind_info: u32,
    pieces: &[(usize, Vec<u8>)],
) -> Vec<u8> {
    let mut bytes = vec![0x90u8; size];
    bytes[..12].copy_from_slice(&entry_bytes(begin, end - begin - 1, unwind_info));
    for (at, piece) in pieces {
        bytes[*at..*at + piece.len()].copy_from_slice(piece);
    }
    bytes
}

/// The committed seeds, by name.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let chain = 4u8;
    let canonical = info(
        1,
        0,
        21,
        (5, 1),
        &[
            slot(21, 8, 6),
            0,
            slot(16, 4, 6),
            3,
            slot(11, 3, 0),
            slot(6, 2, 3),
            slot(2, 0, 3),
            slot(1, 0, 5),
        ],
        &[],
    );
    let primary = info(
        1,
        1,
        5,
        (0, 0),
        &[slot(5, 2, 4), slot(1, 0, 3)],
        &[0x00, 0x08, 0, 0],
    );
    let fragment = info(
        1,
        chain,
        1,
        (0, 0),
        &[slot(1, 0, 6)],
        &entry_bytes(0x100, 0x140, 0x600),
    );
    let cycle_a = info(1, chain, 0, (0, 0), &[], &entry_bytes(0x100, 0x140, 0x640));
    let cycle_b = info(1, chain, 0, (0, 0), &[], &entry_bytes(0x100, 0x140, 0x600));
    let mut deep = Vec::new();
    for index in 0..(MAX_CHAIN_DEPTH as u32 + 2) {
        deep.push((
            0x600 + 0x20 * index as usize,
            info(
                1,
                chain,
                0,
                (0, 0),
                &[],
                &entry_bytes(0x100, 0x140, 0x620 + 0x20 * index),
            ),
        ));
    }
    let gs_check: Vec<u8> = vec![
        0x48, 0x83, 0xEC, 0x28, 0x4D, 0x8B, 0x41, 0x38, 0x48, 0x8B, 0xCA, 0x49, 0x8B, 0xD1, 0xE8,
        0, 0, 0, 0, 0xB8, 0x01, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    vec![
        (
            "canonical-frame",
            input(0x1000, 0x100, 0x180, 0x600, &[(0x600, canonical)]),
        ),
        (
            "fragment-folded-into-a-gs-primary",
            input(
                0x1000,
                0x200,
                0x240,
                0x680,
                &[(0x600, primary), (0x680, fragment), (0x800, gs_check)],
            ),
        ),
        (
            "chain-cycle",
            input(
                0x1000,
                0x100,
                0x140,
                0x600,
                &[(0x600, cycle_a), (0x640, cycle_b)],
            ),
        ),
        (
            "chain-past-the-depth-cap",
            input(0x1000, 0x100, 0x140, 0x600, &deep),
        ),
        (
            "codes-past-the-count",
            input(
                0x1000,
                0x100,
                0x140,
                0x600,
                &[(0x600, vec![1, 8, 1, 0, 8, 0x44, 0, 0])],
            ),
        ),
        (
            "spare-code",
            input(
                0x1000,
                0x100,
                0x140,
                0x600,
                &[(0x600, info(1, 0, 4, (0, 0), &[slot(4, 7, 0), 0], &[]))],
            ),
        ),
        (
            "epilog-op-in-version-1",
            input(
                0x1000,
                0x100,
                0x140,
                0x600,
                &[(
                    0x600,
                    info(1, 0, 1, (0, 0), &[slot(2, 6, 1), 0, slot(1, 0, 3)], &[]),
                )],
            ),
        ),
        (
            "version-2-epilogues",
            input(
                0x1000,
                0x100,
                0x140,
                0x600,
                &[(
                    0x600,
                    info(
                        2,
                        0,
                        1,
                        (0, 0),
                        &[slot(2, 6, 1), slot(0x20, 6, 0), slot(1, 0, 3)],
                        &[],
                    ),
                )],
            ),
        ),
        (
            "unwind-info-truncated-at-the-end",
            input(0x1000, 0x100, 0x140, 0xffc, &[(0xffc, vec![1, 8, 4, 0])]),
        ),
        (
            "indirect-entry",
            input(
                0x1000,
                0x100,
                0x180,
                0x6c1,
                &[
                    (0x600, canonical_again()),
                    (0x6c0, entry_bytes(0x100, 0x180, 0x600)),
                ],
            ),
        ),
    ]
}

fn canonical_again() -> Vec<u8> {
    info(1, 0, 2, (0, 0), &[slot(2, 0, 3), slot(1, 0, 5)], &[])
}
