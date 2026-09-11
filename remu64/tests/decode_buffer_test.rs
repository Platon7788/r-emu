//! The stack buffer `decode_instruction_with_page_boundaries` accumulates an
//! instruction into, and the two things that have to be true for it to be safe.
//!
//! The decode loop used to accumulate into a `Vec`, which cannot be too small.
//! A fixed buffer can, and the failure mode is the reason this file exists: a
//! decoder handed fewer bytes than the instruction needs reports
//! `DecoderError::NoMoreBytes`, and the decode loop answers `NoMoreBytes` by
//! fetching more. A buffer one byte short is therefore **a hang**, not a wrong
//! answer and not an error — the kind of bug that survives a review because
//! there is nothing to look at.
//!
//! Two claims stand between the buffer and that hang, and both are measured
//! here rather than argued in a comment:
//!
//! 1. **`NoMoreBytes` implies fewer than 16 bytes in hand.** No x86-64
//!    instruction is longer than 15 bytes (SDM Vol. 2 §2.3.11), so a decoder
//!    with 16 either decodes or says `InvalidInstruction`. This is a claim
//!    about *iced*, not about remu64, so it is checked against iced directly —
//!    over a randomised sweep and over the shapes a random sweep will not draw
//!    on its own, which are exactly the long ones: prefix runs, VEX/EVEX leads,
//!    three-byte opcode maps. Given it, a fetch only ever happens with at most
//!    15 bytes accumulated and adds at most 16, so 31 bytes is the bound.
//!
//! 2. **Every split works, not one split.** An instruction laid across a page
//!    boundary is the only thing that makes the loop iterate, and a test that
//!    straddles at a single offset proves the loop works at that offset and
//!    nothing about the others. The tests below place instructions of eight
//!    different lengths at *every* offset that splits them, and compare each
//!    run against the same instruction executed wholly inside one page.
//!
//! The second claim is where a length-tracking bug shows up. `next_addr` is
//! `rip + <bytes accumulated>`; an accumulated length that is off by one reads
//! the wrong memory, and the symptom looks like a decode bug rather than an
//! arithmetic one. Only the split offsets it happens to hit go wrong, which is
//! why every offset is the interesting input.
//!
//! `REMU64_DECODE_BUFFER_ITERS` raises the random sweep's iteration count for a
//! longer run; the default is what the suite pays for on every `cargo test`.

use iced_x86::{Decoder, DecoderError, DecoderOptions};
use remu64::memory::MemoryTrait;
use remu64::{AccessKind, EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register};

/// The first of two adjacent pages every straddling test uses.
const PAGE_A: u64 = 0x1000;
/// The second. An instruction ending after this address has straddled.
const PAGE_B: u64 = 0x2000;
/// The page size the engine is built with here.
const PAGE: u64 = 0x1000;

/// The longest an x86-64 instruction can be, per the SDM.
const MAX_INSTRUCTION_LEN: usize = 15;
/// What one fetch asks for.
const CHUNK: usize = 16;
/// The bound claim 1 buys, and the size of the engine's buffer.
const BUFFER_LEN: usize = MAX_INSTRUCTION_LEN + CHUNK;

/// Random windows per (bitness, length) pair, unless the env var says more.
const DEFAULT_ITERS: usize = 20_000;

// ---------------------------------------------------------------------------
// Claim 1: `NoMoreBytes` never happens with 16 bytes or more
// ---------------------------------------------------------------------------

/// Seeded SplitMix64, the generator the differential oracle uses, so a failing
/// window can be reproduced from the seed printed with it.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let word = self.next().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
}

fn iters() -> usize {
    std::env::var("REMU64_DECODE_BUFFER_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_ITERS)
}

/// The one thing the whole design rests on: with `window.len() >= CHUNK`, iced
/// must reach a verdict rather than ask for more.
#[track_caller]
fn assert_reaches_a_verdict(bitness: u32, window: &[u8], what: &str) {
    assert!(
        window.len() >= CHUNK,
        "{what}: this check is only meaningful for a full window"
    );
    let mut decoder = Decoder::with_ip(bitness, window, PAGE_A, DecoderOptions::NONE);
    let _ = decoder.decode();
    assert_ne!(
        decoder.last_error(),
        DecoderError::NoMoreBytes,
        "{what}: bitness {bitness}, {} bytes {:02X?} left iced asking for more. \
         The decode loop answers that by fetching again, so this is the input \
         that turns the {BUFFER_LEN}-byte buffer into an infinite loop.",
        window.len(),
        window
    );
}

#[test]
fn a_full_window_never_leaves_iced_asking_for_more_bytes() {
    let mut rng = SplitMix64(0x5EED_0084_D0DE_CAFE);
    let iters = iters();
    let mut window = [0u8; BUFFER_LEN];

    for bitness in [16u32, 32, 64] {
        for len in CHUNK..=BUFFER_LEN {
            for i in 0..iters {
                let window = &mut window[..len];
                rng.fill(window);
                assert_reaches_a_verdict(bitness, window, &format!("random window #{i}"));
            }
        }
    }
}

/// The shapes a uniform draw will not produce often enough to count: an
/// instruction only gets long by piling on prefixes, and 15 prefix bytes in a
/// row has probability 2^-100 of being drawn.
#[test]
fn the_long_shapes_never_leave_iced_asking_for_more_bytes_either() {
    // Everything x86-64 accepts before the opcode: the four legacy groups, the
    // sixteen REX bytes, and the three vector escapes. A run of these is the
    // only way to build a 15-byte instruction, so a run of these is the only
    // way to build a 16-byte one — which is what must not exist.
    let mut leads: Vec<u8> = vec![
        0x66, 0x67, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0xF0, 0xF2, 0xF3, 0x9B,
    ];
    leads.extend(0x40u8..=0x4F); // REX
    leads.extend([0xC4, 0xC5, 0x62]); // VEX3, VEX2, EVEX
    leads.extend([0x0F]); // the escape into the two- and three-byte maps

    let mut rng = SplitMix64(0x0084_1049_0000_0001);
    let mut window = [0u8; BUFFER_LEN];

    for bitness in [16u32, 32, 64] {
        for &lead in &leads {
            // Every length of run, up to and past a whole window of nothing but
            // this byte.
            for run in 0..=BUFFER_LEN {
                for len in CHUNK..=BUFFER_LEN {
                    let window = &mut window[..len];
                    rng.fill(window);
                    for byte in window.iter_mut().take(run.min(len)) {
                        *byte = lead;
                    }
                    assert_reaches_a_verdict(
                        bitness,
                        window,
                        &format!("a run of {run} x {lead:#04X}"),
                    );
                }
            }
        }

        // The three-byte opcode maps, reached the only way they can be, with a
        // full complement of ModRM, SIB, displacement and immediate behind them.
        for map in [[0x0Fu8, 0x38], [0x0F, 0x3A]] {
            for len in CHUNK..=BUFFER_LEN {
                for i in 0..256 {
                    let window = &mut window[..len];
                    rng.fill(window);
                    window[0] = 0x66;
                    window[1] = 0x48;
                    window[2] = map[0];
                    window[3] = map[1];
                    window[4] = i as u8; // the opcode
                    window[5] = 0x84; // ModRM: disp32 + SIB
                    window[6] = 0xC8; // SIB: rax + rcx*8
                    assert_reaches_a_verdict(
                        bitness,
                        window,
                        &format!("three-byte map {map:02X?} opcode {i:#04X}"),
                    );
                }
            }
        }

        // The degenerate windows, which a random sweep also never draws.
        for len in CHUNK..=BUFFER_LEN {
            for fill in [0x00u8, 0xFF] {
                let window = &mut window[..len];
                window.fill(fill);
                assert_reaches_a_verdict(bitness, window, &format!("a window of {fill:#04X}"));
            }
        }
    }
}

/// The other side of claim 1, and the reason the buffer is 31 rather than 16:
/// a *short* window really does say `NoMoreBytes`, so the loop really does have
/// something to answer. A test that only checked the full windows above would
/// pass just as well against a decoder that never says `NoMoreBytes` at all.
#[test]
fn a_short_window_is_what_actually_produces_no_more_bytes() {
    // `movabs rax, imm64`: ten bytes, and every prefix of it below ten is
    // incomplete rather than invalid.
    let full = [0x48u8, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8];
    let mut seen = 0;
    for len in 1..full.len() {
        let mut decoder = Decoder::with_ip(64, &full[..len], PAGE_A, DecoderOptions::NONE);
        let _ = decoder.decode();
        if decoder.last_error() == DecoderError::NoMoreBytes {
            seen += 1;
        }
    }
    assert_eq!(
        seen,
        full.len() - 1,
        "every proper prefix of a 10-byte instruction should be `NoMoreBytes`"
    );

    let mut decoder = Decoder::with_ip(64, &full, PAGE_A, DecoderOptions::NONE);
    let inst = decoder.decode();
    assert_eq!(decoder.last_error(), DecoderError::None);
    assert_eq!(inst.len(), full.len());
}

// ---------------------------------------------------------------------------
// Claim 2: every split, not one split
// ---------------------------------------------------------------------------

/// One instruction under test: its bytes, and the RAX it leaves behind.
///
/// Register-only, so nothing here needs a data mapping and the only memory the
/// engine touches is the code it is decoding — which is the point being made.
struct Subject {
    what: &'static str,
    bytes: &'static [u8],
    rax: u64,
}

/// Lengths 2 through 15, because length 1 cannot straddle anything.
///
/// The 15-byte entry is the one that matters most: it is the deepest the
/// accumulator can ever go, and at a split of 14 it puts 30 bytes in a 31-byte
/// buffer.
const SUBJECTS: &[Subject] = &[
    Subject {
        what: "inc eax",
        bytes: &[0xFF, 0xC0],
        rax: 1,
    },
    Subject {
        what: "inc rax",
        bytes: &[0x48, 0xFF, 0xC0],
        rax: 1,
    },
    Subject {
        what: "add rax, 5",
        bytes: &[0x48, 0x83, 0xC0, 0x05],
        rax: 5,
    },
    Subject {
        what: "mov eax, 0x11223344",
        bytes: &[0xB8, 0x44, 0x33, 0x22, 0x11],
        rax: 0x1122_3344,
    },
    Subject {
        what: "add rax, 0x11223344",
        bytes: &[0x48, 0x05, 0x44, 0x33, 0x22, 0x11],
        rax: 0x1122_3344,
    },
    Subject {
        what: "mov rax, 7",
        bytes: &[0x48, 0xC7, 0xC0, 0x07, 0x00, 0x00, 0x00],
        rax: 7,
    },
    Subject {
        what: "movabs rax, 0x0102030405060708",
        bytes: &[0x48, 0xB8, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01],
        rax: 0x0102_0304_0506_0708,
    },
    Subject {
        // Five ignored segment overrides in front of a `movabs`: fifteen bytes,
        // the longest an x86-64 instruction is allowed to be, and the only way
        // to get there is a run of prefixes.
        what: "5 x CS: movabs rax, 0x0102030405060708",
        bytes: &[
            0x2E, 0x2E, 0x2E, 0x2E, 0x2E, 0x48, 0xB8, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02,
            0x01,
        ],
        rax: 0x0102_0304_0506_0708,
    },
];

/// Two adjacent executable pages and nothing else.
fn two_pages() -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(PAGE_A, (PAGE * 2) as usize, Permission::ALL)
        .expect("map both code pages");
    engine.reg_write(Register::RSP, PAGE_A + 0x800);
    engine
}

/// Run `bytes` once from `at`, from a zeroed RAX, and report where RIP landed.
fn run_one(at: u64, bytes: &[u8]) -> (u64, u64) {
    let mut engine = two_pages();
    engine.memory.write(at, bytes).expect("write the code");
    engine.reg_write(Register::RAX, 0);
    engine
        .emu_start(at, 0, 0, 1)
        .unwrap_or_else(|e| panic!("executing {bytes:02X?} at {at:#x}: {e}"));
    (engine.reg_read(Register::RAX), engine.cpu.rip)
}

#[test]
fn the_subjects_are_the_lengths_they_claim_to_be() {
    // If a subject's bytes do not decode to the length written down here, every
    // split below is testing a different split than it says it is.
    for subject in SUBJECTS {
        let mut decoder = Decoder::with_ip(64, subject.bytes, PAGE_A, DecoderOptions::NONE);
        let inst = decoder.decode();
        assert_eq!(
            decoder.last_error(),
            DecoderError::None,
            "{}: does not decode",
            subject.what
        );
        assert_eq!(
            inst.len(),
            subject.bytes.len(),
            "{}: decodes to {} bytes, not the {} written here",
            subject.what,
            inst.len(),
            subject.bytes.len()
        );
    }
    // And the set covers the interesting end of the range.
    let longest = SUBJECTS.iter().map(|s| s.bytes.len()).max().unwrap();
    assert_eq!(
        longest, MAX_INSTRUCTION_LEN,
        "the longest subject must be a maximum-length instruction: it is the \
         only one that reaches the deep end of the buffer"
    );
}

#[test]
fn an_instruction_decodes_and_runs_at_every_offset_that_splits_it() {
    for subject in SUBJECTS {
        let len = subject.bytes.len();

        // The reference: the same bytes, wholly inside one page.
        let (rax, rip) = run_one(PAGE_A + 0x40, subject.bytes);
        assert_eq!(rax, subject.rax, "{}: unsplit run", subject.what);
        assert_eq!(
            rip,
            PAGE_A + 0x40 + len as u64,
            "{}: unsplit run left RIP in the wrong place",
            subject.what
        );

        // Every split there is: `tail` bytes on the first page, the rest on the
        // second. `tail == len` would not straddle and `tail == 0` would put
        // the whole instruction on the second page, so both ends are excluded.
        for tail in 1..len {
            let at = PAGE_B - tail as u64;
            let (rax, rip) = run_one(at, subject.bytes);
            assert_eq!(
                rax, subject.rax,
                "{}: split with {tail} of {len} bytes before the boundary \
                 produced the wrong result",
                subject.what
            );
            assert_eq!(
                rip,
                at + len as u64,
                "{}: split with {tail} of {len} bytes before the boundary left \
                 RIP in the wrong place — the accumulated length drives the \
                 address of the next fetch, so an off-by-one there reads the \
                 wrong memory",
                subject.what
            );
        }
    }
}

/// The deepest the accumulator can go, named on its own because the buffer
/// bound is the reason the file exists.
///
/// A 15-byte instruction with 14 bytes before the boundary: the first fetch is
/// capped at 14 by the page, comes back `NoMoreBytes`, and the second adds a
/// full 16 — thirty bytes, in a buffer of thirty-one. A first chunk of 15
/// cannot happen with a second fetch behind it, because that would need a
/// 16-byte instruction, so 30 is the high-water mark and not 31.
#[test]
fn the_deepest_straddle_puts_thirty_bytes_in_a_thirty_one_byte_buffer() {
    let subject = SUBJECTS
        .iter()
        .find(|s| s.bytes.len() == MAX_INSTRUCTION_LEN)
        .expect("a maximum-length subject");

    let at = PAGE_B - 14;
    let first_chunk = (PAGE_B - at) as usize;
    assert_eq!(first_chunk, 14);
    assert_eq!(
        first_chunk + CHUNK,
        30,
        "the arithmetic this test is named for"
    );
    assert!(first_chunk + CHUNK <= BUFFER_LEN);

    let (rax, rip) = run_one(at, subject.bytes);
    assert_eq!(rax, subject.rax);
    assert_eq!(rip, at + MAX_INSTRUCTION_LEN as u64);
}

/// Straddling must not depend on the pages being contiguous *allocations* —
/// only on the addresses being adjacent. The engine maps regions and the decode
/// loop re-checks executability per fetched chunk, so two separately-mapped
/// adjacent pages are a different path through `permissions` than one mapping
/// of two pages.
#[test]
fn every_split_works_across_two_separately_mapped_pages_too() {
    for subject in SUBJECTS {
        let len = subject.bytes.len();
        for tail in 1..len {
            let mut engine: Engine<OwnedMemory> = Engine::new(EngineMode::Mode64);
            engine
                .memory
                .map(PAGE_A, PAGE as usize, Permission::ALL)
                .unwrap();
            engine
                .memory
                .map(PAGE_B, PAGE as usize, Permission::ALL)
                .unwrap();
            engine.reg_write(Register::RSP, PAGE_A + 0x800);

            let at = PAGE_B - tail as u64;
            engine.memory.write(at, subject.bytes).unwrap();
            engine.reg_write(Register::RAX, 0);
            engine
                .emu_start(at, 0, 0, 1)
                .unwrap_or_else(|e| panic!("{}: split {tail}: {e}", subject.what));

            assert_eq!(engine.reg_read(Register::RAX), subject.rax);
            assert_eq!(engine.cpu.rip, at + len as u64);
        }
    }
}

/// An instruction whose bytes run off the end of the mapped world must still be
/// an error rather than a hang.
///
/// This is the shape the buffer bound protects against arriving by a different
/// road: the decode loop asks for more bytes, and there are none. The answer
/// must be `UnmappedMemory` for the continuation page, promptly.
#[test]
fn a_straddle_into_nothing_at_all_is_an_error_not_a_loop() {
    for subject in SUBJECTS {
        let len = subject.bytes.len();
        for tail in 1..len {
            let mut engine: Engine<OwnedMemory> = Engine::new(EngineMode::Mode64);
            // Only the first page exists.
            engine
                .memory
                .map(PAGE_A, PAGE as usize, Permission::ALL)
                .unwrap();
            engine.reg_write(Register::RSP, PAGE_A + 0x800);

            let at = PAGE_B - tail as u64;
            // Write only the bytes that fit on the mapped page.
            engine.memory.write(at, &subject.bytes[..tail]).unwrap();

            let err = engine
                .emu_start(at, 0, 0, 1)
                .expect_err("there is nothing on the continuation page to fetch");
            match err {
                EmulatorError::UnmappedMemory {
                    address,
                    kind: AccessKind::Fetch,
                    ..
                } => assert_eq!(
                    address, PAGE_B,
                    "{}: split {tail}: the fault must name the continuation page",
                    subject.what
                ),
                other => panic!(
                    "{}: split {tail}: expected an unmapped fetch, got {other:?}",
                    subject.what
                ),
            }
        }
    }
}
