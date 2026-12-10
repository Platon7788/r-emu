//! The XSAVE area's *shape*, measured against the processor this test runs on,
//! and checked to be the same shape `CPUID` leaf `0x0D` tells a guest to
//! allocate.
//!
//! # Why this file exists
//!
//! `tests/xsave_state_test.rs` next door covers what the components mean —
//! that the x87 stack round-trips, that a component mask is honoured, that a
//! clear `XSTATE_BV` bit initializes rather than skips. This file covers the
//! two questions *underneath* those, both of which used to have a wrong answer
//! that nothing in the tree could see:
//!
//! * **Where does component 2 live, and how big is the area?** Leaf `0x0D` is
//!   the only architecturally sanctioned way for software to ask, and it
//!   answered zeros — so a guest that asked got a 0-byte allocation and had
//!   576 bytes written over it. The emulator's lie became a buffer overflow in
//!   the guest.
//! * **Which bytes do these instructions write?** `XSAVE` and `XSAVEC` write
//!   far less of the header than a reading of the layout suggests, and
//!   `XSAVEC64` here used to zero 48 bytes of a guest's buffer that no such
//!   instruction touches.
//!
//! # The method
//!
//! The same one that settled `MXCSR_MASK`: **execute the instruction on the
//! host and look**. The reference sits outside the implementation, so the
//! numbers below are not a second reading of the manual — `host_cpuid` runs
//! a real `CPUID`, and [`this_hosts_xsave_writes_only_xstate_bv`] runs a real
//! `XSAVE64` over a buffer filled with `0xA5` and reports which bytes moved.
//! On the machine this was written on:
//!
//! ```text
//! CPUID.(0DH,2): EAX = 0x0000_0100 (256 bytes)  EBX = 0x0000_0240 (offset 576)
//! XSAVE64, RFBM = 3, over 0xA5:  XSTATE_BV 0xA5A5_A5A5_A5A5_A5A7   <- merged
//!                                XCOMP_BV  0xA5A5_A5A5_A5A5_A5A5   <- untouched
//!                                reserved  all 48 bytes still 0xA5 <- untouched
//! XSAVEC64, RFBM = 7, over 0xA5: XSTATE_BV 0x0000_0000_0000_0007
//!                                XCOMP_BV  0x8000_0000_0000_0007
//!                                reserved  all 48 bytes still 0xA5 <- untouched
//! ```
//!
//! Component 2's offset and size are architectural rather than
//! model-specific, so the host tests below compare them to remu64's answer
//! directly; the header-writing behaviour is asserted of both independently,
//! so a divergence names which of the two moved.

use iced_x86::code_asm::*;
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x6000;
/// The save area, 64-byte aligned as the family requires, with room after it
/// for a guard region the instructions must not reach.
const AREA: u64 = DATA + 0x200;
/// How much mapped space follows `AREA`. Comfortably more than any size leaf
/// `0x0D` could report here, so an overflow lands in the guard rather than in
/// an unmapped page — a page fault would be a *different* failure, and this
/// file is about the silent one.
const AREA_SPAN: usize = 0x800;

/// The byte the area is filled with before every save. Chosen because it is
/// not a plausible saved value for any field: not zero, not `0xFF`, and not a
/// legal FCW or MXCSR byte pattern.
const FILL: u8 = 0xA5;

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, 0x1_0000);
    engine
}

fn assemble(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("assembler init");
    f(&mut a).expect("assemble");
    a.assemble(CODE).expect("encode")
}

/// remu64's own `CPUID`, read by executing it rather than by importing the
/// constants — the same separation `isa_surface.rs` keeps, and for the same
/// reason: a copy of `execute_cpuid`'s numbers is a copy that drifts.
fn emulated_cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let mut engine = engine();
    engine.memory.write(CODE, &[0x0F, 0xA2]).unwrap();
    engine.reg_write(Register::RAX, leaf as u64);
    engine.reg_write(Register::RCX, subleaf as u64);
    engine.emu_start(CODE, 0, 0, 1).unwrap();
    (
        engine.reg_read(Register::RAX) as u32,
        engine.reg_read(Register::RBX) as u32,
        engine.reg_read(Register::RCX) as u32,
        engine.reg_read(Register::RDX) as u32,
    )
}

/// Fill the area with [`FILL`], put a distinctive value in every component's
/// registers, run one instruction, and hand back the whole span.
fn save_over_fill(code: &[u8], mask: u64) -> Vec<u8> {
    let mut engine = engine();
    let guard = vec![FILL; AREA_SPAN];
    engine.memory.write(AREA, &guard).unwrap();

    // Something in every component, so "nothing was written" cannot pass for
    // "the right thing was written".
    engine.cpu.fpu.control_word = 0x0F7F;
    engine.cpu.mxcsr = 0x9F80;
    engine.xmm_write(Register::XMM3, u128::MAX);
    engine.ymm_write(Register::YMM4, [0, u128::MAX]);

    engine.reg_write(Register::RSI, AREA);
    engine.reg_write(Register::RAX, mask & 0xFFFF_FFFF);
    engine.reg_write(Register::RDX, mask >> 32);
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let mut buf = vec![0u8; AREA_SPAN];
    engine.memory.read(AREA, &mut buf).unwrap();
    buf
}

// ---------------------------------------------------------------------------
// The host measurement.
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[repr(align(64))]
struct HostArea([u8; 1024]);

#[cfg(target_arch = "x86_64")]
fn host_cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let (a, b, c, d): (u32, u32, u32, u32);
    // SAFETY: CPUID reads no memory and writes only EAX/EBX/ECX/EDX. RBX is
    // saved and restored around it because LLVM reserves it on this target.
    unsafe {
        std::arch::asm!(
            "mov {tmp:r}, rbx",
            "cpuid",
            "mov {ebx:e}, ebx",
            "mov rbx, {tmp:r}",
            tmp = out(reg) _,
            ebx = out(reg) b,
            inout("eax") leaf => a,
            inout("ecx") subleaf => c,
            out("edx") d,
            options(nostack),
        );
    }
    (a, b, c, d)
}

/// Is this host one whose XSAVE answers are worth comparing against?
///
/// AVX implies OSXSAVE implies XSAVE, and this project's tests already require
/// an AVX host, so this is very nearly always true; it exists so a build on a
/// machine without it says so rather than executing `#UD`.
#[cfg(target_arch = "x86_64")]
fn host_has_xsave() -> bool {
    std::arch::is_x86_feature_detected!("xsave") && std::arch::is_x86_feature_detected!("avx")
}

/// **The measurement that fixed the offset.** Component 2 begins at byte 576
/// and is 256 bytes long, and this is where that is known from rather than
/// asserted from the comment in `system.rs`.
#[cfg(target_arch = "x86_64")]
#[test]
fn component_two_sits_where_this_host_says_it_does() {
    if !host_has_xsave() {
        eprintln!("skipped: this host has no XSAVE/AVX");
        return;
    }
    let (host_size, host_offset, host_flags, _) = host_cpuid(0x0D, 2);
    let (size, offset, flags, reserved) = emulated_cpuid(0x0D, 2);

    assert_eq!(
        size, host_size,
        "this host reports state component 2 as {host_size} bytes and remu64 reports {size}"
    );
    assert_eq!(
        offset, host_offset,
        "this host puts state component 2 at offset {host_offset} and remu64 puts it at {offset}"
    );
    assert_eq!(
        (size, offset),
        (256, 576),
        "component 2's size and offset are architectural; a host disagreeing with these is a \
         finding to investigate, not an expectation to update"
    );
    // Bit 0: used by XSAVES only (this is user state). Bit 1: must be 64-byte
    // aligned in a compacted area. Both must be clear, and the second is what
    // lets one offset serve the standard and compacted formats alike.
    assert_eq!(host_flags & 0b11, 0, "component 2 is unaligned user state");
    assert_eq!(flags, host_flags, "and remu64 says the same");
    assert_eq!(reserved, 0, "EDX is reserved in leaf 0x0D subleaf n >= 2");
}

/// **The measurement that fixed the header.** A real `XSAVE64` writes
/// `XSTATE_BV` — merged with what was already there — and *nothing else in the
/// header*.
///
/// This is the one that a reading of the layout gets wrong: the header is 64
/// bytes and it is tempting to write all 64. `XSAVEC64` in this engine did
/// zero the last 48 of them, which is 48 bytes of a guest's buffer that no
/// instruction in the family touches.
#[cfg(target_arch = "x86_64")]
#[test]
fn this_hosts_xsave_writes_only_xstate_bv() {
    if !host_has_xsave() {
        eprintln!("skipped: this host has no XSAVE/AVX");
        return;
    }
    let mut area = HostArea([FILL; 1024]);
    // `XSTATE_BV[i]` is `XINUSE[i] AND RFBM[i]`: a component still in its
    // initial configuration may be saved with its bit clear. Windows starts a
    // thread with FCW 0x27F, so x87 is never initial there and both bits read
    // set; Linux starts it at 0x37F, and an AMD Zen 5 then clears bit 0. So
    // the expectation is this thread's own XINUSE, read by `XGETBV(1)` in the
    // same asm block as the save, where the host offers it (CPUID 0Dh.1 EAX
    // bit 2), and "both set" where it does not.
    let has_xinuse = host_cpuid(0x0D, 1).0 & 0b100 != 0;
    let xinuse: u32;
    // SAFETY: XGETBV with ECX=1 is executed only when CPUID says it exists
    // and reads only a register. XSAVE64 writes at most the enumerated area
    // size at the pointer it is given — far inside this 1 KiB, 64-byte-aligned
    // buffer — and reads no other memory. EDX:EAX is the request mask.
    unsafe {
        std::arch::asm!(
            "mov {x:e}, 3",
            "test {has:e}, {has:e}",
            "jz 2f",
            "mov ecx, 1",
            "xgetbv",
            "mov {x:e}, eax",
            "2:",
            "mov eax, 3",
            "xor edx, edx",
            "xsave64 [{p}]",
            p = in(reg) area.0.as_mut_ptr(),
            has = in(reg) u32::from(has_xinuse),
            x = out(reg) xinuse,
            out("eax") _,
            out("ecx") _,
            out("edx") _,
            options(nostack),
        );
    }
    let xstate_bv = u64::from_le_bytes(area.0[512..520].try_into().unwrap());
    let xcomp_bv = u64::from_le_bytes(area.0[520..528].try_into().unwrap());

    assert_eq!(
        xstate_bv & 0x3,
        u64::from(xinuse) & 0x3,
        "the requested components' bits are XINUSE AND RFBM"
    );
    assert_eq!(
        xstate_bv & !0x3u64,
        0xA5A5_A5A5_A5A5_A5A5u64 & !0x3u64,
        "XSTATE_BV is merged with what was there, not overwritten: (OLD AND NOT RFBM) OR \
         (XINUSE AND RFBM)"
    );
    assert_eq!(
        xcomp_bv, 0xA5A5_A5A5_A5A5_A5A5,
        "XSAVE does not write XCOMP_BV"
    );
    assert!(
        area.0[528..576].iter().all(|&b| b == FILL),
        "XSAVE does not write the 48 reserved header bytes"
    );
}

/// And the compacted form: `XSTATE_BV` written outright, `XCOMP_BV` written
/// with bit 63 set — and the same 48 reserved bytes left alone.
#[cfg(target_arch = "x86_64")]
#[test]
fn this_hosts_xsavec_writes_both_bitmaps_and_no_reserved_byte() {
    if !host_has_xsave() || !std::arch::is_x86_feature_detected!("xsavec") {
        eprintln!("skipped: this host has no XSAVEC");
        return;
    }
    let mut area = HostArea([FILL; 1024]);
    // SAFETY: as above; XSAVEC64 writes only inside the area it is given.
    unsafe {
        std::arch::asm!(
            "xsavec64 [{p}]",
            p = in(reg) area.0.as_mut_ptr(),
            in("eax") 3u32,
            in("edx") 0u32,
            options(nostack),
        );
    }
    let xcomp_bv = u64::from_le_bytes(area.0[520..528].try_into().unwrap());
    assert_ne!(
        xcomp_bv, 0xA5A5_A5A5_A5A5_A5A5,
        "XSAVEC does write XCOMP_BV"
    );
    assert_eq!(
        xcomp_bv >> 63,
        1,
        "XSAVEC's XCOMP_BV bit 63 marks the compacted format"
    );
    assert!(
        area.0[528..576].iter().all(|&b| b == FILL),
        "XSAVEC does not write the 48 reserved header bytes either"
    );
}

// ---------------------------------------------------------------------------
// The self-check that matters: the size leaf is the size that gets written.
// ---------------------------------------------------------------------------

/// **A guest that sizes its buffer from leaf `0x0D` and then executes `XSAVE`
/// must not have a single byte written outside it.**
///
/// This is the test the whole leaf exists for. It reads `EBX` out of the
/// emulator the way a guest would — `CPUID` with `EAX = 0x0D`, `ECX = 0` — and
/// then treats every byte past it as a guard. Against the leaf that answered
/// zeros, the guard begins at byte 0 and the first store fails it.
#[test]
fn nothing_is_written_past_the_size_leaf_0d_reports() {
    let (xcr0_low, enabled_size, all_size, xcr0_high) = emulated_cpuid(0x0D, 0);
    let xcr0 = ((xcr0_high as u64) << 32) | xcr0_low as u64;
    assert!(
        enabled_size > 0,
        "a zero size is the defect this file names"
    );
    assert_eq!(
        enabled_size, all_size,
        "XCR0 is fixed here, so the size for the enabled components and the size for every \
         supported component are the same number"
    );
    let size = enabled_size as usize;
    assert!(size < AREA_SPAN, "the guard region has to outlast the area");

    for (label, code) in [
        ("xsave64", assemble(|a| a.xsave64(ptr(rsi)))),
        ("xsavec64", assemble(|a| a.xsavec64(ptr(rsi)))),
        ("xsave", assemble(|a| a.xsave(ptr(rsi)))),
        ("xsavec", assemble(|a| a.xsavec(ptr(rsi)))),
    ] {
        let image = save_over_fill(&code, xcr0);
        assert!(
            image[size..].iter().all(|&b| b == FILL),
            "{label} with RFBM = XCR0 wrote past the {size} bytes CPUID.(0DH,0):EBX told the \
             guest to allocate; first byte moved at offset {}",
            size + image[size..].iter().position(|&b| b != FILL).unwrap_or(0)
        );
        assert_ne!(
            image[..size],
            vec![FILL; size][..],
            "{label} wrote nothing at all, so the guard above proves nothing"
        );
    }
}

/// The complement, and the reason the test above is not satisfied by an
/// instruction that writes nothing: the area really does extend to the last
/// byte the leaf claims. Component 2's final register lands in
/// `[size - 16, size)`.
#[test]
fn the_last_bytes_of_the_reported_size_are_component_twos() {
    let (_, size, _, _) = emulated_cpuid(0x0D, 0);
    let size = size as usize;
    let image = save_over_fill(&assemble(|a| a.xsave64(ptr(rsi))), 0x7);

    assert!(
        image[size - 16..size].iter().any(|&b| b != FILL),
        "the last sixteen bytes of the reported area are YMM15's upper half and must have been \
         written"
    );
    let (component_size, component_offset, _, _) = emulated_cpuid(0x0D, 2);
    assert_eq!(
        component_offset as usize + component_size as usize,
        size,
        "the area ends exactly where the last component does; leaf 0x0D's two answers have to \
         be consistent with each other, not merely non-zero"
    );
}

/// remu64's `XSAVE` writes the same part of the header the host's does: the
/// merge into `XSTATE_BV`, and not one byte more.
#[test]
fn emulated_xsave_leaves_xcomp_bv_and_the_reserved_bytes_alone() {
    let image = save_over_fill(&assemble(|a| a.xsave64(ptr(rsi))), 0x7);
    let xstate_bv = u64::from_le_bytes(image[512..520].try_into().unwrap());

    assert_eq!(xstate_bv & 0x7, 0x7, "the three requested components");
    assert_eq!(
        xstate_bv & !0x7u64,
        0xA5A5_A5A5_A5A5_A5A5u64 & !0x7u64,
        "the bits outside RFBM are left as they were found"
    );
    assert_eq!(
        u64::from_le_bytes(image[520..528].try_into().unwrap()),
        0xA5A5_A5A5_A5A5_A5A5,
        "XSAVE does not write XCOMP_BV"
    );
    assert!(
        image[528..576].iter().all(|&b| b == FILL),
        "XSAVE does not write the reserved header bytes"
    );
}

/// And remu64's `XSAVEC`: both bitmaps written, the reserved bytes not.
///
/// The second half of this is a regression test with a date on it — this
/// handler used to clear bytes 528-575, and nothing noticed until a real
/// `XSAVEC64` was run over a filled buffer.
#[test]
fn emulated_xsavec_writes_both_bitmaps_and_no_reserved_byte() {
    let image = save_over_fill(&assemble(|a| a.xsavec64(ptr(rsi))), 0x7);

    assert_eq!(
        u64::from_le_bytes(image[512..520].try_into().unwrap()),
        0x7,
        "XSAVEC writes XSTATE_BV outright rather than merging"
    );
    assert_eq!(
        u64::from_le_bytes(image[520..528].try_into().unwrap()),
        (1u64 << 63) | 0x7,
        "XCOMP_BV names the compacted format and the components present"
    );
    assert!(
        image[528..576].iter().all(|&b| b == FILL),
        "XSAVEC does not write the reserved header bytes"
    );
}

/// A request for a component `XCR0` does not enable is masked out, not
/// invented and not refused — and the header then says so.
///
/// This is the direction that has to stay honest now that the leaf answers: a
/// guest asking for AVX-512 state gets a truthful "bits 5, 6, 7 not present"
/// rather than 1,600 bytes of made-up register file.
#[test]
fn a_request_for_an_unmodelled_component_is_masked_out_of_the_header() {
    let image = save_over_fill(&assemble(|a| a.xsavec64(ptr(rsi))), 0xFF);
    let xstate_bv = u64::from_le_bytes(image[512..520].try_into().unwrap());
    let (xcr0_low, size, _, _) = emulated_cpuid(0x0D, 0);

    assert_eq!(
        xstate_bv, xcr0_low as u64,
        "the header may claim only what XCR0 enables"
    );
    assert!(
        image[size as usize..].iter().all(|&b| b == FILL),
        "and asking for more must not write more"
    );
}
