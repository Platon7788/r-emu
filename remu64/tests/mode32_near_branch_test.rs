//! The 16-bit near branches in 32-bit mode: `EIP` is truncated to `IP` on the
//! taken path, and on no other.
//!
//! # Why this file is hand-written and cannot be an oracle case
//!
//! These 47 encodings — the `_rel16`, `_rel8_16` and `_rm16` forms of `Jcc`,
//! `JMP`, `CALL`, `RET`, `LOOP`, `JCXZ` and `JECXZ` — are the largest block of
//! the differential oracle's `CODE32` residue, and task 114 measured why they
//! are still in it rather than inheriting the sentence that was already there.
//!
//! The SDM's operation section for each of them says the same thing: with a
//! 16-bit operand size the branch computes `tempEIP` and then
//! `tempEIP AND 0000FFFFH`. So a taken branch lands **below 64 KiB, always**.
//! The oracle's 32-bit side is a compatibility-mode excursion inside this test
//! process, its code page comes from `VirtualAlloc`, and the lowest address
//! Windows gives any user-mode allocation is `0x10000`: the target is an
//! address **no** process on this platform can map, not merely one this harness
//! did not. The instruction fetch faults, the fault is inside the excursion,
//! and `differential/veh.rs`'s net now catches a fetch below 0x10000 inside
//! the excursion (measured: `jmp dword ptr [0]` and `UD2` come back as
//! `HostFault`, not a process death). What this file still is: remu64's half
//! of the truncation rule, pinned against the SDM, until the 47 encodings
//! have Mode32 oracle cases.
//!
//! That leaves the rule checked against the manual and nothing else, which is
//! exactly the single-source-of-truth arrangement CLAUDE.md warns about. This
//! file is not a substitute for a hardware comparison and does not claim to be.
//! What it is: the difference between a block of encodings nothing executes and
//! a block of encodings whose behaviour is written down and pinned, in the mode
//! where task 113 found ten of eleven stack-pointer writers wrong and `EIP`
//! masked at none of five advance sites.
//!
//! # How a wrong answer shows up here
//!
//! Every case maps the low page as well as the code page, so an engine that
//! *failed* to truncate lands on a mapped address and reports a wrong `RIP`
//! rather than an unmapped-fetch error. A fault would be a weaker signal: it is
//! equally consistent with the engine having computed some third thing. This is
//! task 108's decoy-page lesson applied to a branch target.

use remu64::memory::MemoryTrait as _;
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register};

/// Where the blob runs. `0x10000` because that is both the differential
/// harness's `CODE_BASE` and the lowest address this platform maps — so the
/// truncated target is below the code page by exactly the margin the real
/// excursion has.
const CODE: u64 = 0x1_0000;
/// Where the stack sits: high enough that a 16-bit `SP` value could not name it
/// by accident, so a pop that read the wrong width is a wrong address and not a
/// coincidence.
const STACK: u64 = 0x2_0800;

/// An engine with the low page, the code page and the stack page mapped, the
/// blob written, and `ESP` on the stack.
fn engine(blob: &[u8]) -> Engine<OwnedMemory> {
    let mut e: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
    // The low page is where every truncated target lands. Mapped on purpose:
    // see this file's header on why a wrong answer must be a value.
    e.memory.map(0, 0x2000, Permission::ALL).expect("low page");
    e.memory.map(CODE, 0x1000, Permission::ALL).expect("code");
    e.memory
        .map(STACK & !0xFFF, 0x1000, Permission::ALL)
        .expect("stack");
    e.memory.write(CODE, blob).expect("blob");
    e.reg_write(Register::RSP, STACK);
    e
}

/// Run exactly one instruction and report `RIP` and `ESP`.
fn step(e: &mut Engine<OwnedMemory>, blob: &[u8]) -> (u64, u64) {
    e.emu_start(CODE, CODE + blob.len() as u64, 0, 1)
        .expect("one instruction must run");
    (e.reg_read(Register::RIP), e.reg_read(Register::RSP))
}

/// The taken path of every 16-bit relative branch: the target is
/// `(next_ip + rel) & 0xFFFF`, which is below the code page.
///
/// Written as a table rather than a case each for the reason task 113's
/// eleven-writer table records: the rule is one rule, it is reached through
/// four different handlers (`execute_jmp`, `execute_jcc`, `execute_loop` and
/// `execute_jcxz`), and a fix applied to the one somebody reported would not be
/// a fix. The displacement is `+4` throughout so that the expected value is
/// `(0x10000 + len + 4) & 0xFFFF` and a reader can check the arithmetic without
/// running anything.
#[test]
fn a_taken_sixteen_bit_relative_branch_wraps_at_sixty_four_kibibytes() {
    /// One row of the table. The two inputs are named rather than passed as a
    /// setup closure because between them they are the whole of what these nine
    /// encodings read: `Jcc` reads the flags, `LOOP`/`JCXZ` read the counter,
    /// and `JMP`/`CALL` read neither.
    struct Row {
        name: &'static str,
        blob: &'static [u8],
        rflags: u64,
        rcx: u64,
        want: u64,
    }
    // ZF set, so every `je` below takes its branch.
    const ZF_SET: u64 = 0x46;

    let rows = [
        Row {
            name: "jmp rel16",
            blob: &[0x66, 0xe9, 0x04, 0x00],
            rflags: 2,
            rcx: 0,
            want: 0x0008,
        },
        Row {
            name: "jmp rel8_16",
            blob: &[0x66, 0xeb, 0x04],
            rflags: 2,
            rcx: 0,
            want: 0x0007,
        },
        Row {
            name: "call rel16",
            blob: &[0x66, 0xe8, 0x04, 0x00],
            rflags: 2,
            rcx: 0,
            want: 0x0008,
        },
        Row {
            name: "je rel8_16",
            blob: &[0x66, 0x74, 0x04],
            rflags: ZF_SET,
            rcx: 0,
            want: 0x0007,
        },
        Row {
            name: "je rel16",
            blob: &[0x66, 0x0f, 0x84, 0x04, 0x00],
            rflags: ZF_SET,
            rcx: 0,
            want: 0x0009,
        },
        Row {
            name: "loop rel8_16 (ecx)",
            blob: &[0x66, 0xe2, 0x04],
            rflags: 2,
            rcx: 5,
            want: 0x0007,
        },
        Row {
            name: "loop rel8_16 (cx)",
            blob: &[0x66, 0x67, 0xe2, 0x04],
            rflags: 2,
            rcx: 5,
            want: 0x0008,
        },
        Row {
            name: "jecxz rel8_16",
            blob: &[0x66, 0xe3, 0x04],
            rflags: 2,
            rcx: 0,
            want: 0x0007,
        },
        Row {
            name: "jcxz rel8_16",
            blob: &[0x66, 0x67, 0xe3, 0x04],
            rflags: 2,
            rcx: 0,
            want: 0x0008,
        },
    ];

    for Row {
        name,
        blob,
        rflags,
        rcx,
        want,
    } in rows
    {
        let mut e = engine(blob);
        e.reg_write(Register::RFLAGS, rflags);
        e.reg_write(Register::RCX, rcx);
        let (rip, _) = step(&mut e, blob);
        assert_eq!(
            rip,
            want,
            "{name}: a taken 16-bit branch must clear the upper two bytes of EIP; \
             {:#x} is the untruncated target",
            CODE + blob.len() as u64 + 4
        );
    }
}

/// The indirect and return forms, whose target is a 16-bit *value* rather than
/// a displacement — and which move the stack pointer by two, not four.
///
/// The pushed and popped slot width is the other half of the rule and is where
/// an implementation that took the width from the mode rather than from the
/// `66` prefix goes wrong. `CALL` is checked on what it *wrote* as well as
/// where it went: the return address is `IP`, two bytes, and the two bytes
/// above it must still hold the sentinel.
#[test]
fn the_sixteen_bit_indirect_and_return_forms_use_a_two_byte_slot() {
    // `jmp ax` / `call ax`: the target is the low half of EAX.
    for (name, blob, pushes) in [
        ("jmp ax", vec![0x66u8, 0xff, 0xe0], false),
        ("call ax", vec![0x66, 0xff, 0xd0], true),
    ] {
        let mut e = engine(&blob);
        e.reg_write(Register::RAX, 0xdead_1234);
        e.memory
            .write(STACK - 4, &[0xA5, 0xA5, 0xA5, 0xA5])
            .expect("sentinel");
        let (rip, rsp) = step(&mut e, &blob);
        assert_eq!(
            rip, 0x1234,
            "{name}: the target is the 16-bit register, zero-extended \
             (the upper half of EAX is not part of it)"
        );
        if pushes {
            assert_eq!(rsp, STACK - 2, "{name}: a 16-bit CALL pushes two bytes");
            let mut slot = [0u8; 4];
            e.memory.read(STACK - 4, &mut slot).expect("slot");
            assert_eq!(
                slot,
                [0xA5, 0xA5, 0x03, 0x00],
                "{name}: the pushed return address is IP, two bytes, and the two \
                 bytes below the slot are untouched"
            );
        } else {
            assert_eq!(rsp, STACK, "{name}: a JMP pushes nothing");
        }
    }

    // `retw` and `retw imm16`: pop two bytes into IP, then add the immediate.
    for (name, blob, want_rsp) in [
        ("retw", vec![0x66u8, 0xc3], STACK + 2),
        ("retw 4", vec![0x66, 0xc2, 0x04, 0x00], STACK + 6),
    ] {
        let mut e = engine(&blob);
        // A four-byte value whose upper half is not zero: a RET that popped
        // four bytes would land at 0x56781234 instead of 0x1234.
        e.memory
            .write(STACK, &[0x34, 0x12, 0x78, 0x56])
            .expect("return slot");
        let (rip, rsp) = step(&mut e, &blob);
        assert_eq!(rip, 0x1234, "{name}: a 16-bit RET pops two bytes, not four");
        assert_eq!(
            rsp, want_rsp,
            "{name}: ESP moves by the slot plus the immediate"
        );
    }
}

/// The over-correction guards: 32-bit operand size must **not** truncate, and a
/// branch that is not taken must not truncate either.
///
/// Without these an engine that masked every branch target to 16 bits — or that
/// masked `EIP` on the fall-through as well — passes every assertion above.
/// That is the same guard task 113's `ip_width` cases carry for `Mode64`, and
/// it is the one that catches a fix applied one level too high.
#[test]
fn thirty_two_bit_branches_and_untaken_ones_are_not_truncated() {
    // `jmp rel32` at the same displacement: 0x10009, not 0x0009.
    let blob = vec![0xe9u8, 0x04, 0x00, 0x00, 0x00];
    let mut e = engine(&blob);
    let (rip, _) = step(&mut e, &blob);
    assert_eq!(
        rip,
        CODE + 9,
        "a 32-bit relative branch keeps the whole of EIP"
    );

    // `ret` at 32-bit operand size pops four bytes and does not truncate.
    let blob = vec![0xc3u8];
    let mut e = engine(&blob);
    e.memory
        .write(STACK, &[0x40, 0x00, 0x01, 0x00])
        .expect("return slot");
    let (rip, rsp) = step(&mut e, &blob);
    assert_eq!(rip, 0x1_0040, "a 32-bit RET pops a 32-bit EIP");
    assert_eq!(rsp, STACK + 4, "and moves ESP by four");

    // The fall-through of a 16-bit conditional branch: ZF clear, so the
    // truncation in the taken arm must not have been applied to the advance.
    let blob = vec![0x66u8, 0x74, 0x04];
    let mut e = engine(&blob);
    e.reg_write(Register::RFLAGS, 0x02);
    let (rip, _) = step(&mut e, &blob);
    assert_eq!(
        rip,
        CODE + 3,
        "an untaken 16-bit Jcc advances past itself and clears nothing: the SDM \
         puts the AND inside the IF"
    );
}

/// `JCXZ` and `JECXZ` at the same operand size read **different counter
/// registers**, and the one input that separates them is a counter whose low 16
/// bits are zero and whose upper 16 are not.
///
/// Both encodings differ by a single `67` address-size prefix and both truncate
/// the same way, so every assertion above holds for an engine that routed both
/// to `ECX`. This is the case that does not.
#[test]
fn the_counter_width_of_jcxz_comes_from_the_address_size_prefix() {
    for (name, blob, branches) in [
        ("jecxz (ecx nonzero)", vec![0x66u8, 0xe3, 0x04], false),
        ("jcxz (cx zero)", vec![0x66, 0x67, 0xe3, 0x04], true),
    ] {
        let mut e = engine(&blob);
        // CX = 0, ECX = 0x10000: the only shape the two widths disagree on.
        e.reg_write(Register::RCX, 0x1_0000);
        let (rip, _) = step(&mut e, &blob);
        let want = if branches {
            (CODE + blob.len() as u64 + 4) & 0xFFFF
        } else {
            CODE + blob.len() as u64
        };
        assert_eq!(
            rip, want,
            "{name}: the counter the instruction tests comes from the address-size \
             prefix, not from the engine's mode"
        );
    }
}
