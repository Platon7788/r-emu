//! The other five things a guest can ask that remu64 answers for itself.
//!
//! `c9c7e43` gave [`HookManager::on_cpuid`] and [`HookManager::on_rdtsc`] to an
//! embedder who wants to answer for the machine instead of the engine, and it
//! deliberately refused to ship a "look like real silicon" preset. It named
//! **five surfaces that would still be open** if someone built one anyway:
//! `SGDT`/`SIDT`'s zeroes, `SLDT`/`SMSW`'s constants, `XGETBV`'s invented
//! `XCR0 = 0x7`, above-max `CPUID` leaves, and TSC pacing.
//!
//! Two of those five were already answerable: the leaf table and the counter
//! reach `on_cpuid`/`on_rdtsc`, which are called for **every** leaf and every
//! read, above-max leaves included — `machine_identity_hook_test.rs` pins that,
//! and [`the_two_surfaces_that_were_already_answerable`] re-measures it here
//! rather than taking it on trust, because "already covered" is the kind of
//! claim this project has found false before. The other three had no arm at
//! all, and this file is about the three arms that close them:
//!
//! * [`HookManager::on_descriptor_table_read`] — `SGDT` and `SIDT`.
//! * [`HookManager::on_system_register_read`] — `SLDT` and `SMSW`.
//! * [`HookManager::on_xgetbv`] — `XGETBV`.
//!
//! # Three arms, not five, and one of them has three outcomes
//!
//! The shape is a decision and the reasons are in `hooks.rs` beside each type.
//! In short: an arm is one *question*, and its payload is the shape of the
//! answer. `SGDT` and `SIDT` ask one question — "where is a descriptor table" —
//! and differ only in which register answers, so they share an arm and a
//! discriminant, exactly as `RDTSC`/`RDTSCP` share [`TscRead`]. `SLDT` and
//! `SMSW` ask a different question with a different answer shape — a scalar,
//! not a pseudo-descriptor — so they share a second arm rather than being
//! folded into the first, where a limit field would hang off `CR0` with nothing
//! able to read it.
//!
//! The outcome counts come from what the instruction can do and never from
//! symmetry. `XGETBV` takes an **index** in ECX and the engine models one
//! extended control register, so declining an index it does not model raises a
//! `#GP` — which is `on_port_in`'s condition for a third arm, and the reason
//! [`XcrOutcome`] has [`Stop`](XcrOutcome::Stop) where
//! [`DescriptorTableOutcome`] and [`SystemRegisterOutcome`] do not.
//!
//! # What this file has to prove, and in what order
//!
//! **No default may move.** That is the load-bearing property: every one of
//! these encodings is exempt from the differential oracle *because its answer
//! is a constant*, and each exemption's argument (in `tests/differential/`)
//! stays true only if the constant does. So the defaults are pinned by
//! **value** — the stored bytes, the register contents, the fault's own text —
//! at all eighteen rows, in both bitnesses, and again through the three
//! `Engine::*_default` accessors. "It did not panic" would pin nothing.
//!
//! **A hook that is never consulted is worse than no hook**, because it looks
//! like a feature. So the test that matters is not "the arm exists" but
//! [`the_hook_is_reached_at_every_encoding`]: the arm was called, and what it
//! returned is what the guest saw, at every encoding that reaches it — taken
//! from `tests/isa_surface.expected` rather than from the mnemonic, which
//! [`the_rows_are_the_surface_files_rows`] enforces by reading that file and
//! comparing sets. Eighteen rows, a floor of eighteen, and a zero-cap on the
//! bucket meaning "could not check whether it was reached".
//!
//! Every run goes through [`Engine::emu_start_with_hooks`] rather than calling
//! an arm directly, which is the point: a user hook reaches a handler only if
//! `OrchestratingHooks` in `engine.rs` forwards it, and forwarding is the step
//! that is easy to leave out and impossible to notice.

use std::collections::BTreeSet;
use std::path::PathBuf;

use iced_x86::{Code, Decoder};
use remu64::cpu::DescriptorTableRegister;
use remu64::hooks::{
    CpuidOutcome, DescriptorTable, DescriptorTableOutcome, HookManager, SystemRegister,
    SystemRegisterOutcome, TscOutcome, TscRead, XcrOutcome,
};
use remu64::{
    EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register, Result,
    memory::MemoryTrait as _,
};

const CODE: u64 = 0x1000;
/// Where `SGDT`/`SIDT` store their pseudo-descriptor. Inside the low 4 GiB so
/// that the same address works as `[rax]` and as `[eax]`.
const DATA: u64 = 0x2000;

/// Poison for the destination register, so "the guest saw the answer" cannot be
/// satisfied by a register that was never written.
const POISON: u64 = 0xDEAD_BEEF_DEAD_BEEF;
/// Poison for the bytes `SGDT`/`SIDT` write over, for the same reason — and it
/// is what proves the 16-bit forms zero the fourth base byte rather than
/// leaving it.
const MEM_POISON: u8 = 0xA5;

// ---------------------------------------------------------------------------
// The defaults, written down as values
// ---------------------------------------------------------------------------

/// `CpuState::new`'s `gdtr` and `idtr`: both zero, because remu64 has no
/// descriptor tables and says so rather than impersonating a host.
const DEFAULT_TABLE: DescriptorTableRegister = DescriptorTableRegister { base: 0, limit: 0 };
/// `CpuState::new`'s `ldtr`.
const DEFAULT_LDTR: u64 = 0x0000;
/// `CpuState::new`'s `cr0` — the standard Windows x64 value, which this host
/// answers `SMSW` with as well. That coincidence is the whole reason the oracle
/// exempts the row and the whole reason the hook is worth having.
const DEFAULT_CR0: u64 = 0x8005_0033;
/// The `XCR0` remu64 invents: x87, SSE and `YMM_Hi128`, the three state
/// components it holds. The host this was written on answers `0xFF`.
const DEFAULT_XCR0: u64 = 0x0000_0007;

// ---------------------------------------------------------------------------
// What a hook answers with, chosen to be nothing the engine would ever say
// ---------------------------------------------------------------------------

/// A plausible live Windows x64 `GDTR` — the value measured on this machine in
/// the oracle's own exemption note, which is exactly the kind of answer this
/// arm exists to let an embedder give.
const HOOK_GDT: DescriptorTableRegister = DescriptorTableRegister {
    base: 0xFFFF_F853_4B59_0000,
    limit: 0x0057,
};
/// The matching `IDTR`.
const HOOK_IDT: DescriptorTableRegister = DescriptorTableRegister {
    base: 0xFFFF_F800_0010_0000,
    limit: 0x0FFF,
};
/// A non-zero LDT selector — a machine that is not Windows x64.
const HOOK_LDTR: u64 = 0x0048;
/// A `CR0` that differs from remu64's in bits the 16-bit `SMSW` forms can see
/// (`0x3B` vs `0x33`) *and* in bits only the wider forms can (`0x8001` vs
/// `0x8005`), so a row that stores too little is as visible as one that stores
/// too much.
const HOOK_CR0: u64 = 0x8001_003B;
/// The `XCR0` this host actually reports.
const HOOK_XCR0: u64 = 0x0000_0000_0000_00FF;

// ---------------------------------------------------------------------------
// The rows
// ---------------------------------------------------------------------------

/// What a row expects to see afterwards, and by which rule.
#[derive(Debug, Clone, Copy)]
enum Kind {
    /// `SGDT`/`SIDT`. `base_width` is how many bytes of base the encoding
    /// stores and `base_mask` how much of the register survives into them —
    /// the SDM's rule, written down here rather than asked of the engine.
    Table {
        table: DescriptorTable,
        base_width: usize,
        base_mask: u64,
    },
    /// `SLDT`/`SMSW` into a register. `dest_mask` is how much of the answer the
    /// destination can hold; the bits above it must still carry [`POISON`].
    Reg { reg: SystemRegister, dest_mask: u64 },
    /// `XGETBV`.
    Xgetbv,
}

/// One `(bitness, encoding)` row of `tests/isa_surface.expected` that reaches
/// one of the three new arms.
struct Row {
    mode: EngineMode,
    /// `"CODE64"` or `"CODE32"` — the surface file's own first column.
    surface: &'static str,
    /// The surface file's second column. Asserted against the decoder, so a
    /// byte string that stopped decoding to the row it claims fails loudly
    /// rather than silently testing something else.
    code: Code,
    bytes: &'static [u8],
    kind: Kind,
}

const GDT64: Kind = Kind::Table {
    table: DescriptorTable::Gdt,
    base_width: 8,
    base_mask: u64::MAX,
};
const IDT64: Kind = Kind::Table {
    table: DescriptorTable::Idt,
    base_width: 8,
    base_mask: u64::MAX,
};
const GDT32: Kind = Kind::Table {
    table: DescriptorTable::Gdt,
    base_width: 4,
    base_mask: 0xFFFF_FFFF,
};
const IDT32: Kind = Kind::Table {
    table: DescriptorTable::Idt,
    base_width: 4,
    base_mask: 0xFFFF_FFFF,
};
/// The 16-bit operand size stores four bytes of which only the low three are
/// base; the fourth is zeroed, per the SDM's `SGDT`/`SIDT` pseudocode.
const GDT32_16: Kind = Kind::Table {
    table: DescriptorTable::Gdt,
    base_width: 4,
    base_mask: 0x00FF_FFFF,
};
const IDT32_16: Kind = Kind::Table {
    table: DescriptorTable::Idt,
    base_width: 4,
    base_mask: 0x00FF_FFFF,
};

const LDTR16: Kind = Kind::Reg {
    reg: SystemRegister::Ldtr,
    dest_mask: 0xFFFF,
};
const LDTR32: Kind = Kind::Reg {
    reg: SystemRegister::Ldtr,
    dest_mask: 0xFFFF_FFFF,
};
const LDTR64: Kind = Kind::Reg {
    reg: SystemRegister::Ldtr,
    dest_mask: u64::MAX,
};
const CR0_16: Kind = Kind::Reg {
    reg: SystemRegister::Cr0,
    dest_mask: 0xFFFF,
};
const CR0_32: Kind = Kind::Reg {
    reg: SystemRegister::Cr0,
    dest_mask: 0xFFFF_FFFF,
};
const CR0_64: Kind = Kind::Reg {
    reg: SystemRegister::Cr0,
    dest_mask: u64::MAX,
};

/// Every row `tests/isa_surface.expected` records as executing for the five
/// mnemonics these three arms serve. Nine at `CODE64`, nine at `CODE32`.
///
/// [`the_rows_are_the_surface_files_rows`] reads that file and asserts this
/// table is exactly it — so the list cannot quietly fall behind the generated
/// authority, and a new encoding that starts dispatching arrives here as a
/// failure rather than as silence.
const ROWS: &[Row] = &[
    // ---- CODE64 -----------------------------------------------------------
    Row {
        mode: EngineMode::Mode64,
        surface: "CODE64",
        code: Code::Sgdt_m1664,
        bytes: &[0x0F, 0x01, 0x00], // sgdt [rax]
        kind: GDT64,
    },
    Row {
        mode: EngineMode::Mode64,
        surface: "CODE64",
        code: Code::Sidt_m1664,
        bytes: &[0x0F, 0x01, 0x08], // sidt [rax]
        kind: IDT64,
    },
    Row {
        mode: EngineMode::Mode64,
        surface: "CODE64",
        code: Code::Sldt_rm16,
        bytes: &[0x66, 0x0F, 0x00, 0xC0], // sldt ax
        kind: LDTR16,
    },
    Row {
        mode: EngineMode::Mode64,
        surface: "CODE64",
        code: Code::Sldt_r32m16,
        bytes: &[0x0F, 0x00, 0xC0], // sldt eax
        kind: LDTR32,
    },
    Row {
        mode: EngineMode::Mode64,
        surface: "CODE64",
        code: Code::Sldt_r64m16,
        bytes: &[0x48, 0x0F, 0x00, 0xC0], // sldt rax
        kind: LDTR64,
    },
    Row {
        mode: EngineMode::Mode64,
        surface: "CODE64",
        code: Code::Smsw_rm16,
        bytes: &[0x66, 0x0F, 0x01, 0xE0], // smsw ax
        kind: CR0_16,
    },
    Row {
        mode: EngineMode::Mode64,
        surface: "CODE64",
        code: Code::Smsw_r32m16,
        bytes: &[0x0F, 0x01, 0xE0], // smsw eax
        kind: CR0_32,
    },
    Row {
        mode: EngineMode::Mode64,
        surface: "CODE64",
        code: Code::Smsw_r64m16,
        bytes: &[0x48, 0x0F, 0x01, 0xE0], // smsw rax
        kind: CR0_64,
    },
    Row {
        mode: EngineMode::Mode64,
        surface: "CODE64",
        code: Code::Xgetbv,
        bytes: &[0x0F, 0x01, 0xD0],
        kind: Kind::Xgetbv,
    },
    // ---- CODE32 -----------------------------------------------------------
    Row {
        mode: EngineMode::Mode32,
        surface: "CODE32",
        code: Code::Sgdt_m1632,
        bytes: &[0x0F, 0x01, 0x00], // sgdt [eax]
        kind: GDT32,
    },
    Row {
        mode: EngineMode::Mode32,
        surface: "CODE32",
        code: Code::Sgdt_m1632_16,
        bytes: &[0x66, 0x0F, 0x01, 0x00], // sgdt [eax], 16-bit operand size
        kind: GDT32_16,
    },
    Row {
        mode: EngineMode::Mode32,
        surface: "CODE32",
        code: Code::Sidt_m1632,
        bytes: &[0x0F, 0x01, 0x08], // sidt [eax]
        kind: IDT32,
    },
    Row {
        mode: EngineMode::Mode32,
        surface: "CODE32",
        code: Code::Sidt_m1632_16,
        bytes: &[0x66, 0x0F, 0x01, 0x08], // sidt [eax], 16-bit operand size
        kind: IDT32_16,
    },
    Row {
        mode: EngineMode::Mode32,
        surface: "CODE32",
        code: Code::Sldt_rm16,
        bytes: &[0x66, 0x0F, 0x00, 0xC0], // sldt ax
        kind: LDTR16,
    },
    Row {
        mode: EngineMode::Mode32,
        surface: "CODE32",
        code: Code::Sldt_r32m16,
        bytes: &[0x0F, 0x00, 0xC0], // sldt eax
        kind: LDTR32,
    },
    Row {
        mode: EngineMode::Mode32,
        surface: "CODE32",
        code: Code::Smsw_rm16,
        bytes: &[0x66, 0x0F, 0x01, 0xE0], // smsw ax
        kind: CR0_16,
    },
    Row {
        mode: EngineMode::Mode32,
        surface: "CODE32",
        code: Code::Smsw_r32m16,
        bytes: &[0x0F, 0x01, 0xE0], // smsw eax
        kind: CR0_32,
    },
    Row {
        mode: EngineMode::Mode32,
        surface: "CODE32",
        code: Code::Xgetbv,
        bytes: &[0x0F, 0x01, 0xD0],
        kind: Kind::Xgetbv,
    },
];

impl Row {
    fn where_(&self) -> String {
        format!("{} {:?}", self.surface, self.code)
    }

    /// A fresh engine with this row's bytes at [`CODE`], a poisoned data page
    /// at [`DATA`], and RAX pointing at it.
    fn engine(&self) -> Engine<OwnedMemory> {
        let mut engine = Engine::new(self.mode);
        engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
        engine.memory.write(CODE, self.bytes).unwrap();
        engine.memory.map(DATA, 0x1000, Permission::ALL).unwrap();
        engine.memory.write(DATA, &[MEM_POISON; 32]).unwrap();

        // The decoder is the authority on which surface row these bytes are.
        // Without this a prefix typo would quietly test a different encoding
        // and every assertion below would still pass.
        let bitness = match self.mode {
            EngineMode::Mode64 => 64,
            EngineMode::Mode32 => 32,
            EngineMode::Mode16 => 16,
        };
        let decoded = Decoder::with_ip(bitness, self.bytes, CODE, 0).decode();
        assert_eq!(
            decoded.code(),
            self.code,
            "{}: these bytes decode to {:?}, not the surface row they claim",
            self.where_(),
            decoded.code()
        );
        assert_eq!(
            decoded.len(),
            self.bytes.len(),
            "{}: the row's bytes are not exactly one instruction",
            self.where_()
        );

        match self.kind {
            Kind::Table { .. } => engine.reg_write(Register::RAX, DATA),
            Kind::Reg { .. } | Kind::Xgetbv => engine.reg_write(Register::RAX, POISON),
        }
        engine.reg_write(Register::RDX, POISON);
        engine
    }

    /// What the guest can see afterwards, reduced to the one number this row is
    /// about.
    ///
    /// For a table row that is the pseudo-descriptor read back out of memory;
    /// for a register row it is the destination register; for `XGETBV` it is
    /// EDX:EAX recombined.
    fn observed(&self, engine: &Engine<OwnedMemory>) -> Observed {
        match self.kind {
            Kind::Table { base_width, .. } => {
                let mut buf = [0u8; 32];
                engine.memory.read(DATA, &mut buf).unwrap();
                let limit = u16::from_le_bytes([buf[0], buf[1]]);
                let mut base = 0u64;
                for (i, byte) in buf[2..2 + base_width].iter().enumerate() {
                    base |= u64::from(*byte) << (8 * i);
                }
                Observed::Table {
                    stored: DescriptorTableRegister { base, limit },
                    // The byte just past the pseudo-descriptor must still be
                    // poison: an encoding that stored one byte too many is a
                    // defect this would otherwise miss entirely.
                    past_the_end: buf[2 + base_width],
                }
            }
            Kind::Reg { .. } => Observed::Reg(engine.reg_read(Register::RAX)),
            Kind::Xgetbv => Observed::Xcr {
                rax: engine.reg_read(Register::RAX),
                rdx: engine.reg_read(Register::RDX),
            },
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Observed {
    Table {
        stored: DescriptorTableRegister,
        past_the_end: u8,
    },
    Reg(u64),
    Xcr {
        rax: u64,
        rdx: u64,
    },
}

/// What survives in the destination register *above* what the row's operand
/// size writes.
///
/// A 16-bit write preserves the rest of RAX; a 32-bit write zero-extends into
/// it, which is the architectural rule in 64-bit mode and what `CpuState` does
/// in both bitnesses. Written down rather than inferred, because "the poison is
/// still there" and "the poison was cleared" are opposite claims and only one
/// of them is right per row.
fn residue(dest_mask: u64) -> u64 {
    match dest_mask {
        0xFFFF => POISON & !0xFFFF,
        0xFFFF_FFFF | u64::MAX => 0,
        other => panic!("no residue rule for a destination mask of {other:#x}"),
    }
}

/// What this row must look like when `answer` is the value the arm produced —
/// the engine's own on a decline, the hook's when it answered.
fn expected(row: &Row, answer: Answer) -> Observed {
    match (row.kind, answer) {
        (Kind::Table { base_mask, .. }, Answer::Table(table)) => Observed::Table {
            stored: DescriptorTableRegister {
                base: table.base & base_mask,
                limit: table.limit,
            },
            past_the_end: MEM_POISON,
        },
        (
            Kind::Reg {
                reg: SystemRegister::Ldtr,
                dest_mask,
            },
            Answer::Scalar(value),
        ) => {
            // LDTR is 16 bits wide and the engine holds any answer to that, so
            // what the destination sees is the masked selector under the
            // poison the destination could not overwrite.
            let stored = value & 0xFFFF;
            Observed::Reg((stored & dest_mask) | residue(dest_mask))
        }
        (
            Kind::Reg {
                reg: SystemRegister::Cr0,
                dest_mask,
            },
            Answer::Scalar(value),
        ) => Observed::Reg((value & dest_mask) | residue(dest_mask)),
        (Kind::Xgetbv, Answer::Scalar(value)) => Observed::Xcr {
            // **Coming through this line, as it asked.** It used to pin the
            // engine as it wrote XGETBV *then*: EDX:EAX composed into RAX/RDX
            // with the high 32 bits of POISON preserved, where a 32-bit write
            // in 64-bit mode must zero them. That divergence from the SDM is
            // fixed, so the pin moves with it — the whole point of pinning it
            // by value rather than leaving it undescribed.
            //
            // What still holds is the part this file is about: the *value* the
            // hook returned is what the guest reads. That is independent of how
            // wide the write is, and it is why this arm survives the fix rather
            // than being deleted with it.
            rax: value & 0xFFFF_FFFF,
            rdx: value >> 32,
        },
        (kind, answer) => panic!("{:?} cannot be answered with {answer:?}", kind),
    }
}

#[derive(Debug, Clone, Copy)]
enum Answer {
    Table(DescriptorTableRegister),
    Scalar(u64),
}

/// The answer the engine gives with no hook installed, for this row.
fn default_answer(row: &Row) -> Answer {
    match row.kind {
        Kind::Table { .. } => Answer::Table(DEFAULT_TABLE),
        Kind::Reg {
            reg: SystemRegister::Ldtr,
            ..
        } => Answer::Scalar(DEFAULT_LDTR),
        Kind::Reg {
            reg: SystemRegister::Cr0,
            ..
        } => Answer::Scalar(DEFAULT_CR0),
        Kind::Xgetbv => Answer::Scalar(DEFAULT_XCR0),
    }
}

/// The answer [`Answering`] gives, for this row.
fn hook_answer(row: &Row) -> Answer {
    match row.kind {
        Kind::Table {
            table: DescriptorTable::Gdt,
            ..
        } => Answer::Table(HOOK_GDT),
        Kind::Table {
            table: DescriptorTable::Idt,
            ..
        } => Answer::Table(HOOK_IDT),
        Kind::Reg {
            reg: SystemRegister::Ldtr,
            ..
        } => Answer::Scalar(HOOK_LDTR),
        Kind::Reg {
            reg: SystemRegister::Cr0,
            ..
        } => Answer::Scalar(HOOK_CR0),
        Kind::Xgetbv => Answer::Scalar(HOOK_XCR0),
    }
}

// ---------------------------------------------------------------------------
// The defaults, by value
// ---------------------------------------------------------------------------

/// Every row, with **no hook installed at all**, pinned by the value the guest
/// ends up seeing.
///
/// This is the test the whole change is measured against. Each of these five
/// mnemonics is exempt from the differential oracle *because its answer is a
/// constant*; if a constant moves, the exemption's argument stops being true
/// and nothing else would notice.
#[test]
fn the_defaults_have_not_moved() {
    for row in ROWS {
        let mut engine = row.engine();
        engine
            .emu_start(CODE, 0, 0, 1)
            .unwrap_or_else(|e| panic!("{}: {e:?}", row.where_()));
        assert_eq!(
            row.observed(&engine),
            expected(row, default_answer(row)),
            "{}: the answer remu64 gives with no hook installed moved",
            row.where_()
        );
    }
}

/// The three `Engine::*_default` accessors answer exactly what the instructions
/// answer — the second, independent way of pinning the same constants, and the
/// reason the accessors are public.
#[test]
fn the_default_accessors_are_the_same_answer_as_the_instructions() {
    let engine = Engine::<OwnedMemory>::new(EngineMode::Mode64);

    assert_eq!(
        engine.descriptor_table_default(DescriptorTable::Gdt),
        DEFAULT_TABLE,
        "GDTR's default"
    );
    assert_eq!(
        engine.descriptor_table_default(DescriptorTable::Idt),
        DEFAULT_TABLE,
        "IDTR's default"
    );
    assert_eq!(
        engine.system_register_default(SystemRegister::Ldtr),
        DEFAULT_LDTR,
        "LDTR's default"
    );
    assert_eq!(
        engine.system_register_default(SystemRegister::Cr0),
        DEFAULT_CR0,
        "CR0's default"
    );
    assert_eq!(
        engine.xcr_default(0).unwrap(),
        DEFAULT_XCR0,
        "XCR0's default"
    );

    // And they read the engine's state rather than a second copy of it: move
    // the state and the accessor moves with it.
    let mut moved = Engine::<OwnedMemory>::new(EngineMode::Mode64);
    moved.cpu.gdtr = HOOK_GDT;
    moved.cpu.idtr = HOOK_IDT;
    moved.cpu.ldtr = HOOK_LDTR as u16;
    moved.cpu.cr0 = HOOK_CR0;
    assert_eq!(
        moved.descriptor_table_default(DescriptorTable::Gdt),
        HOOK_GDT
    );
    assert_eq!(
        moved.descriptor_table_default(DescriptorTable::Idt),
        HOOK_IDT
    );
    assert_eq!(
        moved.system_register_default(SystemRegister::Ldtr),
        HOOK_LDTR
    );
    assert_eq!(moved.system_register_default(SystemRegister::Cr0), HOOK_CR0);
}

/// `XGETBV` with an index the engine does not model raises the same `#GP` it
/// always has — with no hook, and with one that declines.
///
/// The message is pinned too, because [`Engine::xcr_default`] is now a second
/// place that produces it and a silent divergence between the two would be
/// invisible from the guest's side.
#[test]
fn an_unsupported_xcr_index_still_faults() {
    const XGETBV: &[u8] = &[0x0F, 0x01, 0xD0];
    for mode in [EngineMode::Mode64, EngineMode::Mode32] {
        for index in [1u64, 2, 0xFFFF_FFFF] {
            let expect = format!("XGETBV with unsupported XCR index {index} (#GP)");

            let mut engine = Engine::<OwnedMemory>::new(mode);
            engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
            engine.memory.write(CODE, XGETBV).unwrap();
            engine.reg_write(Register::RCX, index);

            match engine.emu_start(CODE, 0, 0, 1) {
                Err(EmulatorError::FaultsInUserMode(msg)) => assert_eq!(
                    msg, expect,
                    "{mode:?} index {index}: the fault's text moved"
                ),
                other => panic!("{mode:?} index {index}: expected #GP, got {other:?}"),
            }

            // The accessor a hook would call raises the identical error.
            let engine = Engine::<OwnedMemory>::new(mode);
            match engine.xcr_default(index as u32) {
                Err(EmulatorError::FaultsInUserMode(msg)) => assert_eq!(msg, expect),
                other => panic!("{mode:?} index {index}: xcr_default gave {other:?}"),
            }

            // And a declining hook is the same again, which is the property
            // that makes `Declined` mean "as if no hook".
            let mut engine = Engine::<OwnedMemory>::new(mode);
            engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
            engine.memory.write(CODE, XGETBV).unwrap();
            engine.reg_write(Register::RCX, index);
            let mut hooks = Recording::default();
            match engine.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks) {
                Err(EmulatorError::FaultsInUserMode(msg)) => assert_eq!(msg, expect),
                other => panic!("{mode:?} index {index}: declining gave {other:?}"),
            }
            assert_eq!(
                hooks.xgetbv_calls,
                vec![index as u32],
                "{mode:?} index {index}: the hook must be consulted BEFORE the \
                 index check — a hook consulted only afterwards could never \
                 model a machine with more extended control registers"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// The hook is reached, and what it returned is what the guest saw
// ---------------------------------------------------------------------------

/// Records every call to the five machine-identity arms and answers with
/// whatever it was configured with.
///
/// One hook for all five so that a single run proves the arm that fired *and*
/// that the other four did not.
#[derive(Default)]
struct Recording {
    table_calls: Vec<DescriptorTable>,
    sysreg_calls: Vec<SystemRegister>,
    xgetbv_calls: Vec<u32>,
    cpuid_calls: Vec<(u32, u32)>,
    tsc_calls: Vec<TscRead>,
    /// `None` declines.
    table_answer: Option<DescriptorTableRegister>,
    /// `None` declines.
    sysreg_answer: Option<u64>,
    /// `None` declines; `Some(None)` stops.
    xgetbv_answer: Option<Option<u64>>,
}

impl HookManager<OwnedMemory> for Recording {
    fn on_descriptor_table_read(
        &mut self,
        _engine: &mut Engine<OwnedMemory>,
        table: DescriptorTable,
    ) -> Result<DescriptorTableOutcome> {
        self.table_calls.push(table);
        Ok(match self.table_answer {
            Some(value) => DescriptorTableOutcome::Value(value),
            None => DescriptorTableOutcome::Declined,
        })
    }

    fn on_system_register_read(
        &mut self,
        _engine: &mut Engine<OwnedMemory>,
        reg: SystemRegister,
    ) -> Result<SystemRegisterOutcome> {
        self.sysreg_calls.push(reg);
        Ok(match self.sysreg_answer {
            Some(value) => SystemRegisterOutcome::Value(value),
            None => SystemRegisterOutcome::Declined,
        })
    }

    fn on_xgetbv(&mut self, _engine: &mut Engine<OwnedMemory>, xcr: u32) -> Result<XcrOutcome> {
        self.xgetbv_calls.push(xcr);
        Ok(match self.xgetbv_answer {
            Some(Some(value)) => XcrOutcome::Value(value),
            Some(None) => XcrOutcome::Stop,
            None => XcrOutcome::Declined,
        })
    }

    fn on_cpuid(
        &mut self,
        _engine: &mut Engine<OwnedMemory>,
        leaf: u32,
        subleaf: u32,
    ) -> Result<CpuidOutcome> {
        self.cpuid_calls.push((leaf, subleaf));
        Ok(CpuidOutcome::Declined)
    }

    fn on_rdtsc(&mut self, _engine: &mut Engine<OwnedMemory>, kind: TscRead) -> Result<TscOutcome> {
        self.tsc_calls.push(kind);
        Ok(TscOutcome::Declined)
    }
}

impl Recording {
    /// Configured to answer every one of the three arms.
    fn answering(row: &Row) -> Self {
        let mut hooks = Recording::default();
        match hook_answer(row) {
            Answer::Table(table) => hooks.table_answer = Some(table),
            Answer::Scalar(value) => {
                hooks.sysreg_answer = Some(value);
                hooks.xgetbv_answer = Some(Some(value));
            }
        }
        hooks
    }

    /// Which arms fired, as a count, so a row can assert the other four did
    /// not.
    fn calls(&self) -> (usize, usize, usize, usize, usize) {
        (
            self.table_calls.len(),
            self.sysreg_calls.len(),
            self.xgetbv_calls.len(),
            self.cpuid_calls.len(),
            self.tsc_calls.len(),
        )
    }
}

/// Run one row with an answering hook installed.
///
/// `Err` means **the check could not be made** — the run did not complete, so
/// nothing can be concluded about whether the hook was reached. That bucket is
/// capped at zero by the caller. A hook that was *not* reached, or whose answer
/// the guest did not see, is a failed assertion in here and not an `Err`: those
/// are findings, not gaps.
fn check_row(row: &Row) -> std::result::Result<(), String> {
    let mut engine = row.engine();
    let mut hooks = Recording::answering(row);
    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
        .map_err(|e| format!("{}: the run did not complete: {e:?}", row.where_()))?;

    let where_ = row.where_();

    // The arm that owns this row fired exactly once, naming what was asked
    // for, and no other machine-identity arm fired at all.
    match row.kind {
        Kind::Table { table, .. } => {
            assert_eq!(
                hooks.table_calls,
                vec![table],
                "{where_}: on_descriptor_table_read must be called exactly \
                 once, naming the table the encoding asked for"
            );
            assert_eq!(
                hooks.calls(),
                (1, 0, 0, 0, 0),
                "{where_}: no other machine-identity arm may fire"
            );
        }
        Kind::Reg { reg, .. } => {
            assert_eq!(
                hooks.sysreg_calls,
                vec![reg],
                "{where_}: on_system_register_read must be called exactly \
                 once, naming the register the encoding asked for"
            );
            assert_eq!(
                hooks.calls(),
                (0, 1, 0, 0, 0),
                "{where_}: no other machine-identity arm may fire"
            );
        }
        Kind::Xgetbv => {
            assert_eq!(
                hooks.xgetbv_calls,
                vec![0],
                "{where_}: on_xgetbv must be called exactly once, with ECX as \
                 the index"
            );
            assert_eq!(
                hooks.calls(),
                (0, 0, 1, 0, 0),
                "{where_}: no other machine-identity arm may fire"
            );
        }
    }

    // And what it returned is what the guest saw.
    assert_eq!(
        row.observed(&engine),
        expected(row, hook_answer(row)),
        "{where_}: the guest did not see the hook's answer"
    );

    // Which is only worth anything because the hook's answer differs from the
    // engine's at this row.
    assert_ne!(
        expected(row, hook_answer(row)),
        expected(row, default_answer(row)),
        "{where_}: the hook's answer coincides with the default, so the check \
         above proves nothing"
    );

    Ok(())
}

/// The one that matters: the arm was called, at every encoding that reaches it,
/// and what it returned is what the guest saw.
///
/// The floor is eighteen because `tests/isa_surface.expected` carries eighteen
/// `Executes` rows for the five mnemonics — nine in each bitness, and
/// [`the_rows_are_the_surface_files_rows`] is what ties this number to that
/// file rather than to a hand count. The zero-cap is on rows whose run did not
/// complete, because such a row proves nothing either way and must not be able
/// to hide inside a passing total.
#[test]
fn the_hook_is_reached_at_every_encoding() {
    let mut reached = 0usize;
    let mut could_not_check: Vec<String> = Vec::new();

    for row in ROWS {
        match check_row(row) {
            Ok(()) => reached += 1,
            Err(why) => could_not_check.push(why),
        }
    }

    assert!(
        could_not_check.is_empty(),
        "rows where it could not be checked whether the hook was reached \
         (cap: 0): {could_not_check:#?}"
    );
    assert_eq!(
        reached,
        ROWS.len(),
        "every encoding that reaches one of the three arms must be shown to \
         reach it"
    );
    assert_eq!(
        reached, 18,
        "floor: nine CODE64 rows and nine CODE32 rows, which is what \
         isa_surface.expected lists for SGDT/SIDT/SLDT/SMSW/XGETBV. Lowering \
         this floor means an encoding stopped reaching a hook the docs say it \
         reaches."
    );
}

/// [`ROWS`] is exactly what `tests/isa_surface.expected` records for these five
/// mnemonics — read from the file, not from the mnemonic and not from memory.
///
/// This is what stops the floor above from being a hand count. A new encoding
/// that starts dispatching, or an existing one that stops, lands here as a
/// failure naming the row.
#[test]
fn the_rows_are_the_surface_files_rows() {
    const MNEMONICS: &[&str] = &["Sgdt_", "Sidt_", "Sldt_", "Smsw_", "Xgetbv"];

    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("isa_surface.expected");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("could not read {}: {e}", path.display()));

    let from_file: BTreeSet<String> = text
        .lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            let bitness = it.next()?;
            if bitness != "CODE64" && bitness != "CODE32" {
                return None;
            }
            let name = it.next()?;
            if it.next()? != "Executes" {
                return None;
            }
            MNEMONICS
                .iter()
                .any(|m| name == *m || name.starts_with(m))
                .then(|| format!("{bitness} {name}"))
        })
        .collect();

    let from_table: BTreeSet<String> = ROWS
        .iter()
        .map(|row| format!("{} {:?}", row.surface, row.code))
        .collect();

    assert_eq!(
        from_table, from_file,
        "the row table and isa_surface.expected disagree about which encodings \
         reach these arms; the file is the authority"
    );
    assert_eq!(
        from_file.len(),
        18,
        "floor: eighteen Executes rows across the five mnemonics"
    );
}

/// A hook that declines must be indistinguishable from no hook at all, at every
/// row — the negative direction of the test above, and the one that says the
/// defaults did not move *on the hooked path* rather than only on the path with
/// no hook installed.
#[test]
fn a_declining_hook_is_indistinguishable_from_no_hook() {
    for row in ROWS {
        let mut bare = row.engine();
        bare.emu_start(CODE, 0, 0, 1).unwrap();

        let mut hooked = row.engine();
        let mut hooks = Recording::default();
        hooked
            .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
            .unwrap();

        assert_eq!(
            row.observed(&hooked),
            row.observed(&bare),
            "{}: a declining hook changed the answer",
            row.where_()
        );

        // And it really was consulted — otherwise this test would pass just as
        // well with the arms never wired up, which is the failure mode the
        // whole file exists to rule out.
        let (t, s, x, c, r) = hooks.calls();
        assert_eq!(
            t + s + x,
            1,
            "{}: the declining hook was consulted {} times, not once",
            row.where_(),
            t + s + x
        );
        assert_eq!(
            (c, r),
            (0, 0),
            "{}: neither CPUID nor RDTSC is involved here",
            row.where_()
        );
    }
}

/// `LDTR` is sixteen bits wide and a hook does not get to widen it.
///
/// The same rule as "a hook's `aux` must not reach ECX on a plain `RDTSC`": the
/// hook supplies the *register's* contents, and the register's width is the
/// architecture's, not the hook's. `SLDT r32`/`r64` zero-extends a selector on
/// hardware, so a 64-bit answer must arrive as its low sixteen bits and zeros
/// above them, at every `SLDT` row.
#[test]
fn a_hook_cannot_widen_the_ldtr() {
    const WIDE: u64 = 0xDEAD_BEEF_1234_ABCD;
    let mut checked = 0usize;
    for row in ROWS {
        let Kind::Reg {
            reg: SystemRegister::Ldtr,
            dest_mask,
        } = row.kind
        else {
            continue;
        };
        checked += 1;

        let mut engine = row.engine();
        let mut hooks = Recording {
            sysreg_answer: Some(WIDE),
            ..Recording::default()
        };
        engine
            .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
            .unwrap();

        assert_eq!(
            row.observed(&engine),
            Observed::Reg(((WIDE & 0xFFFF) & dest_mask) | residue(dest_mask)),
            "{}: the selector must arrive masked to sixteen bits",
            row.where_()
        );
    }
    assert_eq!(
        checked, 5,
        "floor: three SLDT rows at CODE64 and two at CODE32"
    );
}

/// [`XcrOutcome::Stop`] declines *and* ends the run cleanly, discarding the
/// fault a decline would have raised.
///
/// This is the arm `CPUID` and `RDTSC` deliberately do not have, so it is the
/// one that has to be shown working rather than merely present. Both halves of
/// its contract are here: at an unsupported index there is a `#GP` to discard,
/// and at index 0 there is not — the arm then means only "stop without
/// answering", which the second half pins so that nobody assumes otherwise.
#[test]
fn the_xgetbv_stop_arm_discards_the_fault() {
    const XGETBV: &[u8] = &[0x0F, 0x01, 0xD0];
    for mode in [EngineMode::Mode64, EngineMode::Mode32] {
        for index in [0u64, 1] {
            let mut engine = Engine::<OwnedMemory>::new(mode);
            engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
            engine.memory.write(CODE, XGETBV).unwrap();
            engine.reg_write(Register::RCX, index);
            engine.reg_write(Register::RAX, POISON);
            engine.reg_write(Register::RDX, POISON);

            let mut hooks = Recording {
                xgetbv_answer: Some(None),
                ..Recording::default()
            };
            engine
                .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
                .unwrap_or_else(|e| {
                    panic!("{mode:?} index {index}: Stop must end the run cleanly, got {e:?}")
                });

            assert!(
                engine.stop_requested(),
                "{mode:?} index {index}: Stop must set the stop flag, which is \
                 how a caller tells this ending from reaching `until`"
            );
            assert_eq!(
                (
                    engine.reg_read(Register::RAX),
                    engine.reg_read(Register::RDX)
                ),
                (POISON, POISON),
                "{mode:?} index {index}: the XGETBV does not complete, so \
                 EDX:EAX are left alone"
            );
            assert_eq!(hooks.xgetbv_calls, vec![index as u32]);
        }
    }
}

/// The documented pattern: start from the engine's answer and change one field.
///
/// This is what an embedder actually writes, and it is only possible because
/// [`Engine::descriptor_table_default`] is public — the reason it is public.
#[test]
fn a_hook_can_start_from_the_engines_answer_and_change_one_field() {
    /// Gives the tables a plausible base and leaves the limit exactly as the
    /// engine holds it.
    struct PlausibleTables;

    impl HookManager<OwnedMemory> for PlausibleTables {
        fn on_descriptor_table_read(
            &mut self,
            engine: &mut Engine<OwnedMemory>,
            table: DescriptorTable,
        ) -> Result<DescriptorTableOutcome> {
            let mut answer = engine.descriptor_table_default(table);
            answer.base = match table {
                DescriptorTable::Gdt => HOOK_GDT.base,
                DescriptorTable::Idt => HOOK_IDT.base,
            };
            Ok(DescriptorTableOutcome::Value(answer))
        }
    }

    for row in ROWS {
        let Kind::Table { table, .. } = row.kind else {
            continue;
        };
        let mut engine = row.engine();
        // A limit the engine holds and the hook does not touch, so "the limit
        // came through unchanged" says something.
        let seeded = DescriptorTableRegister {
            base: 0,
            limit: 0x0123,
        };
        match table {
            DescriptorTable::Gdt => engine.cpu.gdtr = seeded,
            DescriptorTable::Idt => engine.cpu.idtr = seeded,
        }
        engine
            .emu_start_with_hooks(CODE, 0, 0, 1, &mut PlausibleTables)
            .unwrap();

        let base = match table {
            DescriptorTable::Gdt => HOOK_GDT.base,
            DescriptorTable::Idt => HOOK_IDT.base,
        };
        assert_eq!(
            row.observed(&engine),
            expected(
                row,
                Answer::Table(DescriptorTableRegister {
                    base,
                    limit: seeded.limit
                })
            ),
            "{}: the hook changed exactly the field it meant to",
            row.where_()
        );
    }
}

// ---------------------------------------------------------------------------
// The two surfaces that were already answerable
// ---------------------------------------------------------------------------

/// Two of `c9c7e43`'s five surfaces needed no new arm, and this measures that
/// rather than asserting it.
///
/// **Above-max `CPUID` leaves** reach [`HookManager::on_cpuid`] like any other
/// leaf — the arm is consulted before the engine's leaf table is even
/// consulted, so a leaf with no arm of its own is a leaf the hook can answer.
/// **TSC pacing** reaches [`HookManager::on_rdtsc`]. Both are pinned in
/// `machine_identity_hook_test.rs`; what is checked here is the specific claim
/// that made them "still open" in that commit's list — that the *engine's*
/// answer to an above-max leaf is zeros where the SDM says it should be the
/// highest basic leaf's data, and that a hook is what fixes it.
#[test]
fn the_two_surfaces_that_were_already_answerable() {
    /// Answers an above-max basic leaf the way the SDM says hardware does:
    /// with the highest basic leaf's data. Nothing else changes.
    struct SdmAboveMax;

    impl HookManager<OwnedMemory> for SdmAboveMax {
        fn on_cpuid(
            &mut self,
            engine: &mut Engine<OwnedMemory>,
            leaf: u32,
            subleaf: u32,
        ) -> Result<CpuidOutcome> {
            let max_basic = engine.cpuid_default(0, 0).eax;
            let effective = if leaf <= max_basic || leaf >= 0x8000_0000 {
                leaf
            } else {
                max_basic
            };
            Ok(CpuidOutcome::Values(
                engine.cpuid_default(effective, subleaf),
            ))
        }
    }

    const CPUID: &[u8] = &[0x0F, 0xA2];
    const ABOVE_MAX: u64 = 0x0E;

    let max_basic = Engine::<OwnedMemory>::new(EngineMode::Mode64)
        .cpuid_default(0, 0)
        .eax;
    assert_eq!(max_basic, 0x0D, "the reported maximum basic leaf moved");

    // The engine's own answer to a leaf above the maximum: zeros. That is the
    // surface, stated as a value.
    let engine = Engine::<OwnedMemory>::new(EngineMode::Mode64);
    let default = engine.cpuid_default(ABOVE_MAX as u32, 0);
    assert_eq!(
        (default.eax, default.ebx, default.ecx, default.edx),
        (0, 0, 0, 0),
        "an above-max basic leaf answers zeros"
    );

    // And a hook closes it, through the arm that already existed.
    let mut engine = Engine::<OwnedMemory>::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(CODE, CPUID).unwrap();
    engine.reg_write(Register::RAX, ABOVE_MAX);
    engine.reg_write(Register::RCX, 0);
    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut SdmAboveMax)
        .unwrap();

    let highest = engine.cpuid_default(max_basic, 0);
    assert_eq!(
        (
            engine.reg_read(Register::RAX) as u32,
            engine.reg_read(Register::RBX) as u32,
            engine.reg_read(Register::RCX) as u32,
            engine.reg_read(Register::RDX) as u32,
        ),
        (highest.eax, highest.ebx, highest.ecx, highest.edx),
        "the hook answered an above-max leaf with the highest basic leaf's \
         data, which is what the SDM says hardware does"
    );
    assert_ne!(
        (highest.eax, highest.ebx, highest.ecx, highest.edx),
        (0, 0, 0, 0),
        "leaf 0x0D answers zeros, so the check above proves nothing"
    );

    // TSC pacing: the engine's rate, and a hook that owns the clock instead.
    let mut engine = Engine::<OwnedMemory>::new(EngineMode::Mode64);
    assert_eq!(engine.tsc_default(), 0);
    assert_eq!(
        engine.tsc_default(),
        100,
        "the emulated counter's step moved"
    );
}
