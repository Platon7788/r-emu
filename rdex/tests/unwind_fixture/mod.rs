//! Hand-built `UNWIND_INFO` blobs and the one canonical function both the
//! host-free fixture tests (`unwind_test.rs`) and the host oracle
//! (`virtual_unwind_host_oracle.rs`) build their cases from.
//!
//! Everything here is the *file layout* of `winnt.h`'s `UNWIND_INFO` and
//! `UNWIND_CODE`, written byte by byte so that a test's expectation is
//! independent of the reader under test: a blob is a `Vec<u8>` a test maps
//! into guest memory (or hands to the host as part of a synthetic image),
//! never a `rdex::UnwindInfo` the reader produced.
//!
//! Some of these helpers are used by only one of the two test binaries, so
//! the module is `allow(dead_code)` as a whole rather than per item.

#![allow(dead_code)]

/// `UNW_FLAG_EHANDLER`.
pub const UNW_FLAG_EHANDLER: u8 = 1;
/// `UNW_FLAG_UHANDLER`.
pub const UNW_FLAG_UHANDLER: u8 = 2;
/// `UNW_FLAG_CHAININFO`.
pub const UNW_FLAG_CHAININFO: u8 = 4;

/// `UWOP_PUSH_NONVOL`.
pub const UWOP_PUSH_NONVOL: u8 = 0;
/// `UWOP_ALLOC_LARGE`.
pub const UWOP_ALLOC_LARGE: u8 = 1;
/// `UWOP_ALLOC_SMALL`.
pub const UWOP_ALLOC_SMALL: u8 = 2;
/// `UWOP_SET_FPREG`.
pub const UWOP_SET_FPREG: u8 = 3;
/// `UWOP_SAVE_NONVOL`.
pub const UWOP_SAVE_NONVOL: u8 = 4;
/// `UWOP_SAVE_NONVOL_FAR`.
pub const UWOP_SAVE_NONVOL_FAR: u8 = 5;
/// `UWOP_EPILOG` (version 2).
pub const UWOP_EPILOG: u8 = 6;
/// `UWOP_SPARE_CODE`.
pub const UWOP_SPARE_CODE: u8 = 7;
/// `UWOP_SAVE_XMM128`.
pub const UWOP_SAVE_XMM128: u8 = 8;
/// `UWOP_SAVE_XMM128_FAR`.
pub const UWOP_SAVE_XMM128_FAR: u8 = 9;
/// `UWOP_PUSH_MACHFRAME`.
pub const UWOP_PUSH_MACHFRAME: u8 = 10;

/// Register numbers in the encoding the unwind codes use (ModRM order).
pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RBX: u8 = 3;
pub const RSP: u8 = 4;
pub const RBP: u8 = 5;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;
pub const R12: u8 = 12;
pub const R13: u8 = 13;
pub const R14: u8 = 14;
pub const R15: u8 = 15;

/// What follows the code array: nothing, a handler RVA (with the
/// language-specific data starting right after it), or a chained
/// `RUNTIME_FUNCTION`.
#[derive(Debug, Clone, Copy)]
pub enum Trailer {
    None,
    /// `ExceptionHandler` RVA, then `language_data` bytes.
    Handler(u32, &'static [u8]),
    /// The chained `RUNTIME_FUNCTION`: `(begin, end, unwind_info)`.
    Chain(u32, u32, u32),
}

/// One `UNWIND_CODE` slot: `CodeOffset`, then `UnwindOp | OpInfo << 4`.
pub fn code(offset: u8, op: u8, info: u8) -> u16 {
    assert!(op < 16 && info < 16);
    u16::from(offset) | (u16::from(op | (info << 4)) << 8)
}

/// A raw 16-bit slot — the operand of `ALLOC_LARGE`, `SAVE_NONVOL`, …
pub fn slot(value: u16) -> u16 {
    value
}

/// An `UNWIND_INFO` blob: header, the code slots, then the trailer at the
/// slot index rounded up to even, as `winnt.h` lays it out.
pub fn unwind_info(
    version: u8,
    flags: u8,
    size_of_prolog: u8,
    frame: Option<(u8, u8)>,
    slots: &[u16],
    trailer: Trailer,
) -> Vec<u8> {
    assert!(version < 8 && flags < 32);
    assert!(slots.len() < 256, "CountOfCodes is a byte");
    let (frame_register, frame_offset) = frame.unwrap_or((0, 0));
    assert!(frame_register < 16 && frame_offset < 16);
    let mut bytes = vec![
        version | (flags << 3),
        size_of_prolog,
        slots.len() as u8,
        frame_register | (frame_offset << 4),
    ];
    for slot in slots {
        bytes.extend_from_slice(&slot.to_le_bytes());
    }
    if slots.len() % 2 == 1 {
        bytes.extend_from_slice(&[0, 0]);
    }
    match trailer {
        Trailer::None => {}
        Trailer::Handler(rva, language_data) => {
            bytes.extend_from_slice(&rva.to_le_bytes());
            bytes.extend_from_slice(language_data);
        }
        Trailer::Chain(begin, end, info) => {
            bytes.extend_from_slice(&begin.to_le_bytes());
            bytes.extend_from_slice(&end.to_le_bytes());
            bytes.extend_from_slice(&info.to_le_bytes());
        }
    }
    bytes
}

/// A `RUNTIME_FUNCTION`'s twelve bytes.
pub fn runtime_function(begin: u32, end: u32, unwind_info: u32) -> [u8; 12] {
    let mut bytes = [0u8; 12];
    bytes[0..4].copy_from_slice(&begin.to_le_bytes());
    bytes[4..8].copy_from_slice(&end.to_le_bytes());
    bytes[8..12].copy_from_slice(&unwind_info.to_le_bytes());
    bytes
}

/// The canonical function: a real prologue that exercises `PUSH_NONVOL`,
/// `ALLOC_SMALL`, `SET_FPREG` and `SAVE_NONVOL`, a two-byte body, and an
/// epilogue the host's own unwinder recognises by its bytes.
///
/// ```text
///  0: 55                push rbp                 ; code offset 1
///  1: 53                push rbx                 ; code offset 2
///  2: 48 83 ec 30       sub  rsp, 0x30           ; code offset 6
///  6: 48 8d 6c 24 20    lea  rbp, [rsp + 0x20]   ; code offset 11 (FrameOffset 2)
/// 11: 48 89 75 08       mov  [rbp + 8], rsi      ; code offset 15 (disp 0x28 = slot 5)
/// 15: 90 90             nop; nop                 ; the body
/// 17: 48 8d 65 10       lea  rsp, [rbp + 0x10]   ; the epilogue
/// 21: 5b                pop  rbx
/// 22: 5d                pop  rbp
/// 23: c3                ret
/// 24:
/// ```
pub mod canonical {
    use super::*;

    /// The instruction bytes.
    pub const CODE: [u8; 24] = [
        0x55, 0x53, 0x48, 0x83, 0xec, 0x30, 0x48, 0x8d, 0x6c, 0x24, 0x20, 0x48, 0x89, 0x75, 0x08,
        0x90, 0x90, 0x48, 0x8d, 0x65, 0x10, 0x5b, 0x5d, 0xc3,
    ];
    /// `SizeOfProlog`.
    pub const SIZE_OF_PROLOG: u8 = 15;
    /// Where the epilogue's first instruction sits.
    pub const EPILOGUE_OFFSET: u32 = 17;
    /// The frame register and its scaled offset: `rbp = rsp + 2 * 16`.
    pub const FRAME: (u8, u8) = (RBP, 2);

    /// The unwind codes, highest offset first as the file stores them.
    pub fn slots() -> Vec<u16> {
        vec![
            code(15, UWOP_SAVE_NONVOL, RSI),
            slot(5),
            code(11, UWOP_SET_FPREG, 0),
            code(6, UWOP_ALLOC_SMALL, 5),
            code(2, UWOP_PUSH_NONVOL, RBX),
            code(1, UWOP_PUSH_NONVOL, RBP),
        ]
    }

    /// The version-1 `UNWIND_INFO` for [`CODE`] with `trailer` after the codes.
    pub fn info(flags: u8, trailer: Trailer) -> Vec<u8> {
        unwind_info(1, flags, SIZE_OF_PROLOG, Some(FRAME), &slots(), trailer)
    }
}
