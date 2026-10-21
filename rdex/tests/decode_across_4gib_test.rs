//! An instruction whose bytes cross an address that is a multiple of 4 GiB
//! decodes, in a debug build too (pub-0421, cause 2).
//!
//! iced-x86 1.21.0 measures an instruction's length as the difference of two
//! pointers each truncated to `u32` (`decoder.rs`, `let instr_len =
//! self.data_ptr as u32 - data_ptr as u32;`, once for a decoded instruction
//! and once for an invalid one). When the instruction's first byte is below
//! a multiple of 4 GiB and its last at or above it, the subtrahend is the
//! larger number: a release build wraps to the right length, and a debug
//! build, with overflow checks on, panicked with "attempt to subtract with
//! overflow". Where that happens depends only on where the allocator put
//! the bytes, so it was a one-in-many failure of whichever test decoded the
//! instruction that sat on the line (`cancel_latency`'s
//! `function_map_of_file_is_unchanged_and_never_partial`, on the gate).
//!
//! The workspace `Cargo.toml` turns overflow checks off for iced-x86 alone,
//! and argues there why the wrapped value is the length. This file puts
//! bytes on the line on purpose: memory committed around a 4 GiB multiple
//! inside a reservation the host placed, decoded the way `FunctionMap`'s walk
//! decodes a range (one decoder over the range's bytes, moved by
//! `set_position`), and a whole `FunctionMap` over an image whose copy of
//! the file this binary's allocator places on the line. Each checks the
//! decoded length and fields, not only that nothing panicked: the override
//! is right only if the wrapped arithmetic gives the right answer.

#![cfg(all(windows, target_arch = "x86_64"))]

mod pe_fixture;

use std::alloc::{GlobalAlloc, Layout, System};
use std::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};

use iced_x86::{Decoder, DecoderOptions, Mnemonic};
use pe_fixture::*;
use rdex::PeImage;
use rdex::function_map::FunctionMap;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const PAGE_READWRITE: u32 = 0x04;

unsafe extern "system" {
    fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
}

/// The spacing of the lines: 4 GiB.
const LINE: usize = 1 << 32;

/// How much is committed on each side of the line.
const HALF: usize = 0x10_0000;

/// `movabs rax, 0x1122334455667788`: ten bytes, the longest common
/// encoding that carries a field (its immediate) the decoder must read
/// across the line.
const MOVABS: [u8; 10] = [0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11];

/// How many of `MOVABS`'s bytes lie below the line.
const BELOW: usize = 5;

/// A multiple of 4 GiB with `HALF` committed, read-write, on each side, for
/// this caller alone; never freed.
///
/// No address is chosen in the source, so none can be found taken: the host
/// places one reservation of 4 GiB plus both halves (address space only),
/// which holds a multiple of 4 GiB with `HALF` of itself on each side
/// wherever it lands, and the commit is inside that reservation.
fn reserve_on_a_line(what: &str) -> usize {
    let span = LINE + 2 * HALF;
    // SAFETY: a reservation the host places; nothing is read or written
    // through the pointer until the commit below succeeds.
    let reserved = unsafe { VirtualAlloc(std::ptr::null_mut(), span, MEM_RESERVE, PAGE_READWRITE) };
    assert!(
        !reserved.is_null(),
        "{what}: this process could not reserve {span:#x} bytes of address space: {}",
        std::io::Error::last_os_error()
    );
    let line = (reserved as usize + HALF).next_multiple_of(LINE);
    assert!(line + HALF <= reserved as usize + span);
    // SAFETY: `line - HALF .. line + HALF` lies inside the reservation just
    // made, which nothing else in the process can take; committing part of
    // one's own reservation reads and writes nothing.
    let committed = unsafe {
        VirtualAlloc(
            (line - HALF) as *mut c_void,
            2 * HALF,
            MEM_COMMIT,
            PAGE_READWRITE,
        )
    };
    assert_eq!(
        committed as usize,
        line - HALF,
        "{what}: committing inside the reservation failed: {}",
        std::io::Error::last_os_error()
    );
    println!("{what}: the line used is {line:#x}");
    line
}

// ---------------------------------------------------------------------------
// An allocator that places one allocation where a test asks
// ---------------------------------------------------------------------------

/// Where the next allocation of exactly [`PLACE_SIZE`] bytes goes; zero when
/// nothing is asked.
static PLACE_AT: AtomicUsize = AtomicUsize::new(0);
static PLACE_SIZE: AtomicUsize = AtomicUsize::new(0);
/// The address the placement was made at, once it was.
static PLACED: AtomicUsize = AtomicUsize::new(0);
/// The committed region a placement lies in: frees inside it are ignored.
static REGION: AtomicUsize = AtomicUsize::new(0);

/// `System`, except for the one allocation [`place_next`] names.
struct Placing;

#[global_allocator]
static ALLOCATOR: Placing = Placing;

/// Asks that the next allocation of `size` bytes be at `at`, inside the
/// region reserved around `line`.
fn place_next(line: usize, at: usize, size: usize) {
    assert!(line - HALF <= at && at + size <= line + HALF);
    PLACED.store(0, Ordering::SeqCst);
    REGION.store(line, Ordering::SeqCst);
    PLACE_SIZE.store(size, Ordering::SeqCst);
    PLACE_AT.store(at, Ordering::SeqCst);
}

// SAFETY: every allocation but one is `System`'s, made and freed by it. The
// one placed is inside memory `reserve_on_a_line` committed read-write for
// the life of the process, at an address `place_next` checked lies with its
// whole size inside that memory; its alignment is checked here; it is handed
// out once (`swap` to zero) so no two live allocations share it; and its
// free is ignored, so `System` never sees a pointer it did not make.
unsafe impl GlobalAlloc for Placing {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == PLACE_SIZE.load(Ordering::SeqCst) {
            let at = PLACE_AT.swap(0, Ordering::SeqCst);
            if at != 0 && at.is_multiple_of(layout.align()) {
                PLACED.store(at, Ordering::SeqCst);
                return at as *mut u8;
            }
        }
        // SAFETY: forwarded with the caller's layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let line = REGION.load(Ordering::SeqCst);
        let p = ptr as usize;
        if line != 0 && line - HALF <= p && p < line + HALF {
            return;
        }
        // SAFETY: not in the region, so `System` made it.
        unsafe { System.dealloc(ptr, layout) }
    }
}

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

/// The decoder `FunctionMap`'s walk makes (`function_map/discovery.rs`,
/// `walk_extent` and `decode_in`: one `Decoder::with_ip` over the range's
/// bytes, then `set_position` and `set_ip` per instruction) over a range
/// whose fifth instruction byte is the first above the line; and a decoder
/// whose window ends past the line in the middle of an instruction, the
/// other subtraction (iced's invalid-instruction path).
#[test]
fn an_instruction_across_a_4_gib_line_decodes_to_its_length() {
    let line = reserve_on_a_line("the walk's decoder");
    let start = line - 0x40;
    let mut range = [0x90u8; 0x80];
    let at = 0x40 - BELOW;
    range[at..at + MOVABS.len()].copy_from_slice(&MOVABS);
    range[at + MOVABS.len()] = 0xC3;
    // SAFETY: `start..start + 0x80` is inside the committed read-write
    // region this test alone reserved, and nothing else refers to it.
    let bytes: &[u8] = unsafe {
        std::ptr::copy_nonoverlapping(range.as_ptr(), start as *mut u8, range.len());
        std::slice::from_raw_parts(start as *const u8, range.len())
    };
    let ip = 0x1_8000_1000u64;
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    decoder.set_position(at).unwrap();
    decoder.set_ip(ip + at as u64);
    let instruction = decoder.decode();
    assert!(!instruction.is_invalid(), "{instruction:?}");
    assert_eq!(instruction.mnemonic(), Mnemonic::Mov);
    assert_eq!(
        instruction.len(),
        MOVABS.len(),
        "the length across the line"
    );
    assert_eq!(instruction.next_ip(), ip + (at + MOVABS.len()) as u64);
    assert_eq!(instruction.immediate64(), 0x1122_3344_5566_7788);
    let offsets = decoder.get_constant_offsets(&instruction);
    assert_eq!(
        (offsets.immediate_offset(), offsets.immediate_size()),
        (2, 8)
    );
    assert_eq!(decoder.position(), at + MOVABS.len());
    assert_eq!(decoder.decode().mnemonic(), Mnemonic::Ret);

    // A window cut seven bytes into the instruction, the cut above the
    // line: no more bytes, an invalid instruction of the window's length.
    let cut = 7;
    let window = &bytes[at..at + cut];
    let instruction = Decoder::with_ip(64, window, ip, DecoderOptions::NONE).decode();
    assert!(instruction.is_invalid(), "{instruction:?}");
    assert_eq!(
        instruction.len(),
        cut,
        "an invalid instruction's length across the line"
    );
    assert_eq!(instruction.next_ip(), ip + cut as u64);
}

/// A whole `FunctionMap` over an image whose `.text` sits across the line:
/// the file's one shared copy (`PeImage::load`'s `share`) is placed so that
/// the function's first instruction, `MOVABS`, has [`BELOW`] bytes below
/// it, and the map's walk decodes it there.
#[test]
fn a_function_map_over_an_image_across_a_4_gib_line_is_built() {
    let line = reserve_on_a_line("the function map");
    let mut text = MOVABS.to_vec();
    text.push(0xC3);
    text.resize(0x200, 0xCC);
    let end = TEXT_RVA + MOVABS.len() as u32 + 1;
    let pdata = build_exception_blob(&[(TEXT_RVA, end, RDATA_RVA)]);
    let file = Fixture::x64()
        .section(Section::text(text))
        .section(Section::rdata(vec![0x01, 0, 0, 0]))
        .exception_directory(PDATA_RVA, &pdata)
        .build();
    let offset = file
        .windows(MOVABS.len())
        .position(|w| w == MOVABS)
        .expect("the fixture holds the instruction");
    let at = line - BELOW - offset;
    place_next(line, at, file.len());
    let image = PeImage::load(&file).unwrap();
    assert_eq!(
        PLACED.load(Ordering::SeqCst),
        at,
        "the load made no allocation of the file's {} bytes, so nothing was placed on the line: the test proves nothing until it finds the copy again",
        file.len()
    );
    let view = image.image().view_at(TEXT_RVA as usize).expect(".text");
    assert_eq!(
        view.as_ptr() as usize,
        line - BELOW,
        "the image's .text is not where the test placed it"
    );
    let map = FunctionMap::of(&image, None);
    let function = map
        .function_starting_at(TEXT_RVA)
        .unwrap_or_else(|| panic!("no function at .text: {map:#?}"));
    assert_eq!(function.extent, Some(TEXT_RVA..end));
}
