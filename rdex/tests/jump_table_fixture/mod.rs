//! Blind jump-table fixtures for pointer tables — wave 6, Task 6b, review
//! protocol seat 2.
//!
//! `switch` bodies hand-assembled with `iced_x86::code_asm` into loadable PE
//! images, each dispatch registered with a `RUNTIME_FUNCTION` (x64), each
//! with a [`Switch`] stating the table's address, kind, decoded targets and
//! the verdict the scanner must reach — and an executable path: [`Switch::run`]
//! executes the switch under `remu64::Engine` for an index and reports the
//! address the engine reached through the indirect jump, which must equal
//! [`Switch::decoded_target`]. The engine is the oracle for "this table means
//! these targets"; the implementer's test only calls the runner.
//!
//! # The shapes
//!
//! | fixture | shape | kind |
//! |---|---|---|
//! | `x64_msvc_rva` | `lea rdx,[__ImageBase]; mov eax,[rdx+rcx*4+tbl]; add rax,rdx; jmp rax` | `RvaFromImageBase` |
//! | `x64_absolute64` | `lea rax,[rip+tbl]; jmp qword ptr [rax+rcx*8]` | `Absolute64` |
//! | `x86_absolute32` | `jmp dword ptr [tbl+ecx*4]` | `Absolute32` |
//! | `x64_msvc_byte_indexed` | `movzx eax,byte ptr [rdx+rcx+idx]; mov eax,[rdx+rax*4+tbl]; add rax,rdx; jmp rax` | `ByteIndexed` |
//! | `x86_byte_indexed` | `movzx eax,byte ptr [ecx+idx]; jmp dword ptr [eax*4+tbl]` | `ByteIndexed` (absolute entries) |
//! | `x64_msvc_biased` | `sub ecx,-5; cmp ecx,15; ja; …RVA table` | `RvaFromImageBase`, index range −5..=10 |
//! | `x64_decoy_outside_function` | an RVA table whose entry 2 is in another `RUNTIME_FUNCTION` | **not** a `JumpTable` |
//! | `x64_two_adjacent_tables` | two functions, a 5-entry and a 3-entry RVA table back to back | two `JumpTable`s, the boundary at +20 |
//! | `x64_two_tables_one_function` | a nested switch: two RVA tables back to back, one function | adjudicate |
//! | `x64_split_function_hot_cold` | targets in two `RUNTIME_FUNCTION`s (PGO hot/cold) | adjudicate |
//! | `x64_llvm_table_relative` | `lea rax,[rip+tbl]; movsxd rcx,[rax+rcx*4]; add rcx,rax; jmp rcx` | `RelativeToTable` (adjudicate: no such kind in the brief) |
//! | `x86_table_in_text` | `jmp dword ptr [tbl+ecx*4]` with the table **in `.text`** after the `ret` | `Absolute32` |
//! | `x64_retpoline_stub` | `…; add rax,rdx; jmp stub` where `stub: jmp rax` (a `__guard_retpoline_switchtable_jump_rax`) | `RvaFromImageBase` |
//!
//! Every `Switch` carries the **decoded parameters** the reference site
//! states — [`IndexRule`]: the index register, its width and signedness,
//! the bias (the case value of entry 0), the bound (the `cmp` immediate),
//! the table kind and address, and the dispatch site — because seat 1 rules
//! that jump tables are decoded from code and the data scan may never emit
//! `JumpTable`; the implementer's decoder is pinned on these, not only on
//! the targets.
//!
//! Every arm is `mov eax, tag; ret`, `tag = 0x5000 + case`; the default arm
//! returns `0xDEFA`. The runner does not need the arms to return: it stops at
//! the first instruction executed after the dispatch `jmp`.

#![allow(dead_code)]

use iced_x86::code_asm::*;
use iced_x86::{BlockEncoderOptions, Code, IcedError, Instruction, MemoryOperand};
use rdex::PeImage;
use remu64::memory::MemoryTrait;
use remu64::{Engine, EngineMode, HookAction, HookManager, OwnedMemory, Permission, Register};

use crate::pe_fixture::{
    PDATA_RVA, PREFERRED_BASE_32, PREFERRED_BASE_64, RDATA_RVA, Section, TEXT_RVA,
    build_exception_blob, write32, write64,
};

/// A version-1 `UNWIND_INFO` with no codes.
const EMPTY_UNWIND_INFO: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
/// Where the `UNWIND_INFO` sits in `.rdata`.
const UNWIND_RVA: u32 = RDATA_RVA + 0xF00;
/// `.rdata` length: the tables at `RDATA_RVA + 0x100 * k`, the unwind infos last.
const RDATA_LEN: usize = 0xF20;

/// The table's encoding, as the scanner must report it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpectedKind {
    /// x64 MSVC: `u32` RVAs added to the image base.
    RvaFromImageBase,
    /// x86: absolute `u32` VAs.
    Absolute32,
    /// `u64` absolute VAs.
    Absolute64,
    /// A byte index table of `index_len` entries at `index_table_va` selects
    /// the entry of the jump table (whose own encoding is the width's:
    /// RVAs on x64 MSVC, absolute on x86).
    ByteIndexed { index_table_va: u64, index_len: u32 },
    /// LLVM: `i32` displacements relative to the table's own address
    /// (`RelativeToTable`). ADJUDICATE — `JumpTableKind` has no such
    /// variant; clang and rustc emit it for every Windows x64 `switch`.
    RelativeToTable,
}

/// What the reference site says about the index, decoded from the code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexRule {
    /// The register the index arrives in and the `cmp` tests.
    pub index_register: &'static str,
    /// Bytes of the index compared (`cmp ecx, N` → 4).
    pub index_width: u8,
    /// Whether the source-level index is signed (a bias was applied before
    /// the unsigned bound check).
    pub signed: bool,
    /// The case value of table entry 0 (`sub ecx, -5` → −5; none → 0).
    pub bias: i64,
    /// The `cmp` immediate: entries are `0..=bound`.
    pub bound: u32,
    /// The instruction that jumps through the table (`jmp rax`, `jmp
    /// dword ptr [tbl+ecx*4]`, or the `jmp stub` of a retpoline site).
    pub dispatch_site: u64,
    /// The width of one entry in the jump table.
    pub entry_width: u8,
    /// For a two-level table: the width of one index-table entry.
    pub index_entry_width: Option<u8>,
}

/// The verdict the scanner must reach for a table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// `TableShape::JumpTable { kind, function, targets }`.
    JumpTable,
    /// Not a `JumpTable`, for the reason.
    NotJumpTable(&'static str),
    /// See the two readings.
    Adjudicate {
        subject: &'static str,
        reading_a: &'static str,
        reading_b: &'static str,
    },
}

/// One table in `.rdata`, with its decoded targets.
#[derive(Clone, Debug)]
pub struct TableSpec {
    pub va: u64,
    pub kind: ExpectedKind,
    pub entry_size: usize,
    /// The targets, decoded, in table order.
    pub targets: Vec<u64>,
    /// `ByteIndexed`: the index table's bytes.
    pub index_table: Vec<u8>,
}

impl TableSpec {
    /// The table's byte length.
    pub fn len(&self) -> usize {
        self.entry_size * self.targets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }
}

/// One `switch`: where it starts, where it dispatches, what it reads.
#[derive(Clone, Debug)]
pub struct Switch {
    pub name: &'static str,
    /// The function's first instruction — where the runner starts.
    pub entry: u64,
    /// The indirect `jmp` — the runner records the next instruction executed.
    pub dispatch_jmp: u64,
    /// `(begin_rva, end_rva)` of the `RUNTIME_FUNCTION` holding the dispatch
    /// (x86: the function's range as the fixture laid it; there is no
    /// `.pdata`).
    pub function: (u32, u32),
    pub table: TableSpec,
    /// The decoded parameters of the reference site.
    pub index: IndexRule,
    /// The source-level case range: every index in it goes through the
    /// table; `low - 1` and `high + 1` do not (the `cmp`/`ja` guard).
    pub index_range: (i64, i64),
    pub verdict: Verdict,
}

/// An image with one or more switches.
#[derive(Clone, Debug)]
pub struct SwitchImage {
    pub name: &'static str,
    pub bits: u32,
    pub file: Vec<u8>,
    pub base: u64,
    /// Every `RUNTIME_FUNCTION` (x64), in `.pdata` order.
    pub functions: Vec<(u32, u32)>,
    pub switches: Vec<Switch>,
    pub notes: Vec<&'static str>,
}

impl Switch {
    /// The target the table's bytes name for `index`, or `None` when the
    /// index is outside [`Switch::index_range`].
    pub fn decoded_target(&self, index: i64) -> Option<u64> {
        let (low, high) = self.index_range;
        if index < low || index > high {
            return None;
        }
        let position = (index - low) as usize;
        match &self.table.kind {
            ExpectedKind::ByteIndexed { .. } => {
                let entry = self.table.index_table[position] as usize;
                Some(self.table.targets[entry])
            }
            _ => Some(self.table.targets[position]),
        }
    }
}

/// Records the instruction executed right after the dispatch `jmp`.
struct Reach {
    dispatch: u64,
    previous: Option<u64>,
    reached: Option<u64>,
}

impl HookManager<OwnedMemory> for Reach {
    fn on_code(
        &mut self,
        _engine: &mut Engine<OwnedMemory>,
        address: u64,
        _size: usize,
    ) -> remu64::Result<HookAction> {
        if self.previous == Some(self.dispatch) {
            self.reached = Some(address);
            return Ok(HookAction::Stop);
        }
        self.previous = Some(address);
        Ok(HookAction::Continue)
    }
}

impl SwitchImage {
    /// Execute `switch` for `index` under the emulator: the address reached
    /// through the dispatch `jmp`, or `None` when the dispatch never ran (the
    /// guard sent the index to the default arm, which returned).
    ///
    /// Errors are the engine's: an index the fixture did not lay a target
    /// for lands wherever the table's bytes say, and a fault there is
    /// reported rather than swallowed.
    pub fn run(&self, switch: &Switch, index: i64) -> Result<Option<u64>, String> {
        let image = PeImage::load(&self.file).map_err(|error| format!("{error:#}"))?;
        let mode = if self.bits == 64 {
            EngineMode::Mode64
        } else {
            EngineMode::Mode32
        };
        let mut engine = Engine::new(mode);
        image
            .map_into(&mut engine.memory)
            .map_err(|error| format!("{error:#}"))?;
        let (stack, sentinel) = if self.bits == 64 {
            (0x7000_0000u64, 0x7fff_ffff_0000u64)
        } else {
            (0x0030_0000u64, 0x0040_0000u64)
        };
        engine
            .memory
            .map(stack, 0x1000, Permission::READ | Permission::WRITE)
            .map_err(|error| format!("{error}"))?;
        let stack_top = stack + 0x800;
        let mut return_slot = vec![0u8; if self.bits == 64 { 8 } else { 4 }];
        if self.bits == 64 {
            write64(&mut return_slot, 0, sentinel);
        } else {
            write32(&mut return_slot, 0, sentinel as u32);
        }
        engine
            .memory
            .write(stack_top, &return_slot)
            .map_err(|error| format!("{error}"))?;
        if self.bits == 64 {
            engine.reg_write(Register::RSP, stack_top);
            engine.reg_write(Register::RCX, u64::from(index as i32 as u32));
            // The nested-switch fixture's inner switch takes its index in r8d.
            engine.reg_write(Register::R8, u64::from(index as i32 as u32));
        } else {
            engine.reg_write(Register::ESP, stack_top);
            engine.reg_write(Register::ECX, u64::from(index as i32 as u32));
        }
        let mut reach = Reach {
            dispatch: switch.dispatch_jmp,
            previous: None,
            reached: None,
        };
        engine
            .emu_start_with_hooks(switch.entry, sentinel, 0, 256, &mut reach)
            .map_err(|error| {
                format!(
                    "{}/{} index {index}: the engine stopped with {error} at rip {:#x}",
                    self.name,
                    switch.name,
                    engine.reg_read(Register::RIP)
                )
            })?;
        Ok(reach.reached)
    }
}

// ---------------------------------------------------------------------------
// Assembling
// ---------------------------------------------------------------------------

/// Assemble at `ip`; returns the bytes and every label's address.
fn assemble(
    bits: u32,
    ip: u64,
    build: impl FnOnce(&mut CodeAssembler) -> Result<Vec<CodeLabel>, IcedError>,
) -> (Vec<u8>, Vec<u64>) {
    let mut assembler = CodeAssembler::new(bits).unwrap();
    let labels = build(&mut assembler).unwrap();
    let result = assembler
        .assemble_options(ip, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
        .unwrap();
    let addresses = labels
        .iter()
        .map(|label| result.label_ip(label).unwrap())
        .collect();
    (result.inner.code_buffer, addresses)
}

/// `lea reg, [rip + disp]` resolving to the absolute `target` — what MSVC
/// emits for `lea rdx, [__ImageBase]` and what any compiler emits to take
/// a table's address. iced encodes a RIP-based memory operand whose
/// displacement is the target address.
fn lea_rip(a: &mut CodeAssembler, reg: iced_x86::Register, target: u64) -> Result<(), IcedError> {
    a.add_instruction(Instruction::with2(
        Code::Lea_r64_m,
        reg,
        MemoryOperand::with_base_displ_size(iced_x86::Register::RIP, target as i64, 8),
    )?)
}

/// `mov eax, tag; ret`.
fn arm(a: &mut CodeAssembler, tag: u32) -> Result<(), IcedError> {
    a.mov(eax, tag)?;
    a.ret()
}

const DEFAULT_TAG: u32 = 0xDEFA;

/// An x64 image's `.rdata`: tables at `RDATA_RVA + 0x100 * slot`.
fn table_rva(slot: u32) -> u32 {
    RDATA_RVA + 0x100 * slot
}

/// Where a chained `UNWIND_INFO` sits when a fixture lays one.
const CHAINED_UNWIND_RVA: u32 = RDATA_RVA + 0xF10;

/// A version-1 `UNWIND_INFO` with `UNW_FLAG_CHAININFO` (4) and no codes,
/// followed by the primary function's `RUNTIME_FUNCTION` — what a PGO cold
/// fragment carries (`winnt.h`: the chained entry follows the codes, at a
/// 4-aligned offset).
fn chained_unwind_info(primary: (u32, u32, u32)) -> Vec<u8> {
    let mut bytes = vec![0x01 | (4 << 3), 0x00, 0x00, 0x00];
    bytes.extend_from_slice(&primary.0.to_le_bytes());
    bytes.extend_from_slice(&primary.1.to_le_bytes());
    bytes.extend_from_slice(&primary.2.to_le_bytes());
    bytes
}

fn build_x64(
    name: &'static str,
    code: Vec<u8>,
    rdata: Vec<u8>,
    functions: &[(u32, u32)],
    switches: Vec<Switch>,
    notes: Vec<&'static str>,
) -> SwitchImage {
    build_x64_with_unwind(
        name,
        code,
        rdata,
        &functions
            .iter()
            .map(|&(begin, end)| (begin, end, UNWIND_RVA))
            .collect::<Vec<_>>(),
        switches,
        notes,
    )
}

fn build_x64_with_unwind(
    name: &'static str,
    code: Vec<u8>,
    rdata: Vec<u8>,
    entries: &[(u32, u32, u32)],
    switches: Vec<Switch>,
    notes: Vec<&'static str>,
) -> SwitchImage {
    let functions: Vec<(u32, u32)> = entries.iter().map(|&(b, e, _)| (b, e)).collect();
    let entries = entries.to_vec();
    let file = crate::pe_fixture::Fixture::x64()
        .section(Section::text(code))
        .section(Section::rdata(rdata))
        .exception_directory(PDATA_RVA, &build_exception_blob(&entries))
        .build();
    SwitchImage {
        name,
        bits: 64,
        file,
        base: PREFERRED_BASE_64,
        functions,
        switches,
        notes,
    }
}

/// The MSVC x64 index rule: `ecx`, 4 bytes, `bound` entries − 1, `bias`.
fn msvc_x64_rule(bias: i64, bound: u32, dispatch_site: u64) -> IndexRule {
    IndexRule {
        index_register: "ecx",
        index_width: 4,
        signed: bias != 0,
        bias,
        bound,
        dispatch_site,
        entry_width: 4,
        index_entry_width: None,
    }
}

fn build_x86(
    name: &'static str,
    code: Vec<u8>,
    rdata: Vec<u8>,
    switches: Vec<Switch>,
    notes: Vec<&'static str>,
) -> SwitchImage {
    let file = crate::pe_fixture::Fixture::x86()
        .section(Section::text(code))
        .section(Section::rdata(rdata))
        .build();
    SwitchImage {
        name,
        bits: 32,
        file,
        base: PREFERRED_BASE_32,
        functions: Vec::new(),
        switches,
        notes,
    }
}

fn rdata_with_unwind() -> Vec<u8> {
    let mut rdata = vec![0u8; RDATA_LEN];
    rdata[(UNWIND_RVA - RDATA_RVA) as usize..(UNWIND_RVA - RDATA_RVA) as usize + 4]
        .copy_from_slice(&EMPTY_UNWIND_INFO);
    rdata
}

fn rva_of(base: u64, va: u64) -> u32 {
    u32::try_from(va - base).expect("inside the image")
}

/// Write `targets` as u32 RVAs at `rva`.
fn write_rva_table(rdata: &mut [u8], base: u64, rva: u32, targets: &[u64]) {
    for (i, target) in targets.iter().enumerate() {
        write32(
            rdata,
            (rva - RDATA_RVA) as usize + 4 * i,
            rva_of(base, *target),
        );
    }
}

// ---------------------------------------------------------------------------
// x64 MSVC: the image-base-relative RVA table
// ---------------------------------------------------------------------------

/// The MSVC x64 dense shape, `cases` arms indexed 0..cases, `bias` applied
/// first (`sub ecx, -bias` for a positive bias, the way MSVC writes
/// `add ecx, bias` for a negative low case). Returns the code and the
/// labels: `[entry, dispatch, end, arm_0.., default]`.
fn msvc_rva_switch(
    base: u64,
    ip: u64,
    table_rva: u32,
    cases: u32,
    bias: i32,
) -> (Vec<u8>, Vec<u64>) {
    assemble(64, ip, |a| {
        let mut entry = a.create_label();
        let mut dispatch = a.create_label();
        let mut end = a.create_label();
        let mut default = a.create_label();
        let mut arms: Vec<CodeLabel> = (0..cases).map(|_| a.create_label()).collect();
        a.set_label(&mut entry)?;
        if bias != 0 {
            a.sub(ecx, -bias)?;
        }
        a.cmp(ecx, (cases - 1) as i32)?;
        a.ja(default)?;
        a.mov(ecx, ecx)?;
        lea_rip(a, iced_x86::Register::RDX, base)?;
        a.mov(eax, dword_ptr(rdx + rcx * 4 + table_rva as i32))?;
        a.add(rax, rdx)?;
        a.set_label(&mut dispatch)?;
        a.jmp(rax)?;
        for (i, label) in arms.iter_mut().enumerate() {
            a.set_label(label)?;
            arm(a, 0x5000 + i as u32)?;
        }
        a.set_label(&mut default)?;
        arm(a, DEFAULT_TAG)?;
        a.set_label(&mut end)?;
        a.nop()?;
        let mut labels = vec![entry, dispatch, end];
        labels.extend(arms);
        labels.push(default);
        Ok(labels)
    })
}

pub fn x64_msvc_rva() -> SwitchImage {
    let base = PREFERRED_BASE_64;
    let ip = base + u64::from(TEXT_RVA);
    let table = table_rva(0);
    let (code, labels) = msvc_rva_switch(base, ip, table, 8, 0);
    let targets: Vec<u64> = labels[3..11].to_vec();
    let mut rdata = rdata_with_unwind();
    write_rva_table(&mut rdata, base, table, &targets);
    let function = (rva_of(base, labels[0]), rva_of(base, labels[2]));
    build_x64(
        "x64_msvc_rva",
        code,
        rdata,
        &[function],
        vec![Switch {
            name: "dense_0_7",
            entry: labels[0],
            dispatch_jmp: labels[1],
            function,
            table: TableSpec {
                va: base + u64::from(table),
                kind: ExpectedKind::RvaFromImageBase,
                entry_size: 4,
                targets,
                index_table: vec![],
            },
            index: msvc_x64_rule(0, 7, labels[1]),
            index_range: (0, 7),
            verdict: Verdict::JumpTable,
        }],
        vec![
            "MSVC /O2 for `switch (x) { case 0..7 }`: cmp ecx,7; ja default; mov ecx,ecx; lea rdx,[__ImageBase]; mov eax,[rdx+rcx*4+table]; add rax,rdx; jmp rax",
        ],
    )
}

// ---------------------------------------------------------------------------
// x64: 64-bit absolute entries
// ---------------------------------------------------------------------------

pub fn x64_absolute64() -> SwitchImage {
    let base = PREFERRED_BASE_64;
    let ip = base + u64::from(TEXT_RVA);
    let table = table_rva(0);
    let cases = 6u32;
    let (code, labels) = assemble(64, ip, |a| {
        let mut entry = a.create_label();
        let mut dispatch = a.create_label();
        let mut end = a.create_label();
        let mut default = a.create_label();
        let mut arms: Vec<CodeLabel> = (0..cases).map(|_| a.create_label()).collect();
        a.set_label(&mut entry)?;
        a.cmp(ecx, (cases - 1) as i32)?;
        a.ja(default)?;
        a.mov(ecx, ecx)?;
        lea_rip(a, iced_x86::Register::RAX, base + u64::from(table))?;
        a.set_label(&mut dispatch)?;
        a.jmp(qword_ptr(rax + rcx * 8))?;
        for (i, label) in arms.iter_mut().enumerate() {
            a.set_label(label)?;
            arm(a, 0x5000 + i as u32)?;
        }
        a.set_label(&mut default)?;
        arm(a, DEFAULT_TAG)?;
        a.set_label(&mut end)?;
        a.nop()?;
        let mut labels = vec![entry, dispatch, end];
        labels.extend(arms);
        labels.push(default);
        Ok(labels)
    });
    let targets: Vec<u64> = labels[3..3 + cases as usize].to_vec();
    let mut rdata = rdata_with_unwind();
    for (i, target) in targets.iter().enumerate() {
        write64(&mut rdata, (table - RDATA_RVA) as usize + 8 * i, *target);
    }
    let function = (rva_of(base, labels[0]), rva_of(base, labels[2]));
    build_x64(
        "x64_absolute64",
        code,
        rdata,
        &[function],
        vec![Switch {
            name: "absolute64_0_5",
            entry: labels[0],
            dispatch_jmp: labels[1],
            function,
            table: TableSpec {
                va: base + u64::from(table),
                kind: ExpectedKind::Absolute64,
                entry_size: 8,
                targets,
                index_table: vec![],
            },
            index: IndexRule {
                index_register: "ecx",
                index_width: 4,
                signed: false,
                bias: 0,
                bound: 5,
                dispatch_site: labels[1],
                entry_width: 8,
                index_entry_width: None,
            },
            index_range: (0, 5),
            verdict: Verdict::JumpTable,
        }],
        vec![
            "lea rax,[rip+table]; jmp qword ptr [rax+rcx*8] with 8-byte absolute entries — the shape a non-MSVC compiler (or hand-written code) emits when it does not use image-relative tables",
        ],
    )
}

// ---------------------------------------------------------------------------
// x86: absolute 32-bit entries
// ---------------------------------------------------------------------------

pub fn x86_absolute32() -> SwitchImage {
    let base = PREFERRED_BASE_32;
    let ip = base + u64::from(TEXT_RVA);
    let table = table_rva(0);
    let table_va = (base + u64::from(table)) as u32;
    let cases = 6u32;
    let (code, labels) = assemble(32, ip, |a| {
        let mut entry = a.create_label();
        let mut dispatch = a.create_label();
        let mut end = a.create_label();
        let mut default = a.create_label();
        let mut arms: Vec<CodeLabel> = (0..cases).map(|_| a.create_label()).collect();
        a.set_label(&mut entry)?;
        a.cmp(ecx, (cases - 1) as i32)?;
        a.ja(default)?;
        a.set_label(&mut dispatch)?;
        a.jmp(dword_ptr(ecx * 4 + table_va))?;
        for (i, label) in arms.iter_mut().enumerate() {
            a.set_label(label)?;
            arm(a, 0x5000 + i as u32)?;
        }
        a.set_label(&mut default)?;
        arm(a, DEFAULT_TAG)?;
        a.set_label(&mut end)?;
        a.nop()?;
        let mut labels = vec![entry, dispatch, end];
        labels.extend(arms);
        labels.push(default);
        Ok(labels)
    });
    let targets: Vec<u64> = labels[3..3 + cases as usize].to_vec();
    let mut rdata = vec![0u8; RDATA_LEN];
    for (i, target) in targets.iter().enumerate() {
        write32(
            &mut rdata,
            (table - RDATA_RVA) as usize + 4 * i,
            *target as u32,
        );
    }
    let function = (rva_of(base, labels[0]), rva_of(base, labels[2]));
    build_x86(
        "x86_absolute32",
        code,
        rdata,
        vec![Switch {
            name: "absolute32_0_5",
            entry: labels[0],
            dispatch_jmp: labels[1],
            function,
            table: TableSpec {
                va: base + u64::from(table),
                kind: ExpectedKind::Absolute32,
                entry_size: 4,
                targets,
                index_table: vec![],
            },
            index: IndexRule {
                index_register: "ecx",
                index_width: 4,
                signed: false,
                bias: 0,
                bound: 5,
                dispatch_site: labels[1],
                entry_width: 4,
                index_entry_width: None,
            },
            index_range: (0, 5),
            verdict: Verdict::JumpTable,
        }],
        vec![
            "MSVC x86: cmp ecx,5; ja default; jmp dword ptr [ecx*4+table] with absolute VAs (relocated by .reloc in a real image; this fixture loads at its preferred base)",
            "ADJUDICATE: x86 has no .pdata, so the 'all targets in one RUNTIME_FUNCTION' invariant has no table to consult; `Switch::function` is the range the fixture laid, for a test that hands the scanner a PeRuntimeFunction it made up",
        ],
    )
}

// ---------------------------------------------------------------------------
// Byte-indexed two-level tables
// ---------------------------------------------------------------------------

/// The sparse case set of `switches.c`'s `sw_byte_indexed`, 0..=63.
const SPARSE_CASES: [u8; 16] = [0, 3, 7, 12, 13, 14, 20, 21, 30, 31, 32, 40, 41, 50, 60, 63];

/// The index table: 64 bytes, each the arm number (0..16) or 16 (default).
fn sparse_index_table() -> Vec<u8> {
    let mut table = vec![SPARSE_CASES.len() as u8; 64];
    for (arm, case) in SPARSE_CASES.iter().enumerate() {
        table[*case as usize] = arm as u8;
    }
    table
}

pub fn x64_msvc_byte_indexed() -> SwitchImage {
    let base = PREFERRED_BASE_64;
    let ip = base + u64::from(TEXT_RVA);
    let jump_table = table_rva(0);
    let index_table = table_rva(1);
    let arms_count = SPARSE_CASES.len() as u32;
    let (code, labels) = assemble(64, ip, |a| {
        let mut entry = a.create_label();
        let mut dispatch = a.create_label();
        let mut end = a.create_label();
        let mut default = a.create_label();
        let mut arms: Vec<CodeLabel> = (0..arms_count).map(|_| a.create_label()).collect();
        a.set_label(&mut entry)?;
        a.cmp(ecx, 63)?;
        a.ja(default)?;
        a.mov(ecx, ecx)?;
        lea_rip(a, iced_x86::Register::RDX, base)?;
        a.movzx(eax, byte_ptr(rdx + rcx + index_table as i32))?;
        a.mov(eax, dword_ptr(rdx + rax * 4 + jump_table as i32))?;
        a.add(rax, rdx)?;
        a.set_label(&mut dispatch)?;
        a.jmp(rax)?;
        for (i, label) in arms.iter_mut().enumerate() {
            a.set_label(label)?;
            arm(a, 0x5000 + SPARSE_CASES[i] as u32)?;
        }
        a.set_label(&mut default)?;
        arm(a, DEFAULT_TAG)?;
        a.set_label(&mut end)?;
        a.nop()?;
        let mut labels = vec![entry, dispatch, end];
        labels.extend(arms);
        labels.push(default);
        Ok(labels)
    });
    // The jump table: the 16 arms then the default (entry 16).
    let targets: Vec<u64> = labels[3..3 + arms_count as usize + 1].to_vec();
    let mut rdata = rdata_with_unwind();
    write_rva_table(&mut rdata, base, jump_table, &targets);
    let index_bytes = sparse_index_table();
    rdata[(index_table - RDATA_RVA) as usize..(index_table - RDATA_RVA) as usize + 64]
        .copy_from_slice(&index_bytes);
    let function = (rva_of(base, labels[0]), rva_of(base, labels[2]));
    build_x64(
        "x64_msvc_byte_indexed",
        code,
        rdata,
        &[function],
        vec![Switch {
            name: "sparse_0_63",
            entry: labels[0],
            dispatch_jmp: labels[1],
            function,
            table: TableSpec {
                va: base + u64::from(jump_table),
                kind: ExpectedKind::ByteIndexed {
                    index_table_va: base + u64::from(index_table),
                    index_len: 64,
                },
                entry_size: 4,
                targets,
                index_table: index_bytes,
            },
            index: IndexRule {
                index_register: "ecx",
                index_width: 4,
                signed: false,
                bias: 0,
                bound: 63,
                dispatch_site: labels[1],
                entry_width: 4,
                index_entry_width: Some(1),
            },
            index_range: (0, 63),
            verdict: Verdict::JumpTable,
        }],
        vec![
            "MSVC /O2 for a sparse switch over 0..=63: cmp ecx,63; ja default; lea rdx,[__ImageBase]; movzx eax,byte ptr [rdx+rcx+index]; mov eax,[rdx+rax*4+table]; add rax,rdx; jmp rax",
            "the jump table has 17 entries: 16 arms and the default at entry 16, which the index table names for every hole; the default is a *target* of the table even though the guard also reaches it",
        ],
    )
}

pub fn x86_byte_indexed() -> SwitchImage {
    let base = PREFERRED_BASE_32;
    let ip = base + u64::from(TEXT_RVA);
    let jump_table = table_rva(0);
    let index_table = table_rva(1);
    let jump_va = (base + u64::from(jump_table)) as u32;
    let index_va = (base + u64::from(index_table)) as u32;
    let arms_count = SPARSE_CASES.len() as u32;
    let (code, labels) = assemble(32, ip, |a| {
        let mut entry = a.create_label();
        let mut dispatch = a.create_label();
        let mut end = a.create_label();
        let mut default = a.create_label();
        let mut arms: Vec<CodeLabel> = (0..arms_count).map(|_| a.create_label()).collect();
        a.set_label(&mut entry)?;
        a.cmp(ecx, 63)?;
        a.ja(default)?;
        a.movzx(eax, byte_ptr(ecx + index_va))?;
        a.set_label(&mut dispatch)?;
        a.jmp(dword_ptr(eax * 4 + jump_va))?;
        for (i, label) in arms.iter_mut().enumerate() {
            a.set_label(label)?;
            arm(a, 0x5000 + SPARSE_CASES[i] as u32)?;
        }
        a.set_label(&mut default)?;
        arm(a, DEFAULT_TAG)?;
        a.set_label(&mut end)?;
        a.nop()?;
        let mut labels = vec![entry, dispatch, end];
        labels.extend(arms);
        labels.push(default);
        Ok(labels)
    });
    let targets: Vec<u64> = labels[3..3 + arms_count as usize + 1].to_vec();
    let mut rdata = vec![0u8; RDATA_LEN];
    for (i, target) in targets.iter().enumerate() {
        write32(
            &mut rdata,
            (jump_table - RDATA_RVA) as usize + 4 * i,
            *target as u32,
        );
    }
    let index_bytes = sparse_index_table();
    rdata[(index_table - RDATA_RVA) as usize..(index_table - RDATA_RVA) as usize + 64]
        .copy_from_slice(&index_bytes);
    let function = (rva_of(base, labels[0]), rva_of(base, labels[2]));
    build_x86(
        "x86_byte_indexed",
        code,
        rdata,
        vec![Switch {
            name: "sparse_0_63",
            entry: labels[0],
            dispatch_jmp: labels[1],
            function,
            table: TableSpec {
                va: base + u64::from(jump_table),
                kind: ExpectedKind::ByteIndexed {
                    index_table_va: base + u64::from(index_table),
                    index_len: 64,
                },
                entry_size: 4,
                targets,
                index_table: index_bytes,
            },
            index: IndexRule {
                index_register: "ecx",
                index_width: 4,
                signed: false,
                bias: 0,
                bound: 63,
                dispatch_site: labels[1],
                entry_width: 4,
                index_entry_width: Some(1),
            },
            index_range: (0, 63),
            verdict: Verdict::JumpTable,
        }],
        vec![
            "MSVC x86 /O2 sparse: movzx eax,byte ptr [ecx+index]; jmp dword ptr [eax*4+table] — ByteIndexed with absolute 32-bit entries; `JumpTableKind::ByteIndexed` does not say which encoding its jump table uses (ADJUDICATE: the width's, or a nested kind)",
        ],
    )
}

// ---------------------------------------------------------------------------
// A signed index with a bias
// ---------------------------------------------------------------------------

pub fn x64_msvc_biased() -> SwitchImage {
    let base = PREFERRED_BASE_64;
    let ip = base + u64::from(TEXT_RVA);
    let table = table_rva(0);
    let (code, labels) = msvc_rva_switch(base, ip, table, 16, 5);
    let targets: Vec<u64> = labels[3..19].to_vec();
    let mut rdata = rdata_with_unwind();
    write_rva_table(&mut rdata, base, table, &targets);
    let function = (rva_of(base, labels[0]), rva_of(base, labels[2]));
    build_x64(
        "x64_msvc_biased",
        code,
        rdata,
        &[function],
        vec![Switch {
            name: "biased_minus5_10",
            entry: labels[0],
            dispatch_jmp: labels[1],
            function,
            table: TableSpec {
                va: base + u64::from(table),
                kind: ExpectedKind::RvaFromImageBase,
                entry_size: 4,
                targets,
                index_table: vec![],
            },
            index: msvc_x64_rule(-5, 15, labels[1]),
            index_range: (-5, 10),
            verdict: Verdict::JumpTable,
        }],
        vec![
            "cases -5..=10: sub ecx,-5 (MSVC's spelling of add ecx,5); cmp ecx,15; ja default; then the RVA table of 16 — a signed index is a biased unsigned one, and the table itself is the dense shape",
            "the runner feeds -6 and 11 too: after the bias they are 0xFFFFFFFF and 16, both above 15, and the dispatch must not run",
        ],
    )
}

// ---------------------------------------------------------------------------
// The decoy: an entry outside the function
// ---------------------------------------------------------------------------

pub fn x64_decoy_outside_function() -> SwitchImage {
    let base = PREFERRED_BASE_64;
    let ip = base + u64::from(TEXT_RVA);
    let table = table_rva(0);
    let cases = 4u32;
    let (code, labels) = assemble(64, ip, |a| {
        let mut entry = a.create_label();
        let mut dispatch = a.create_label();
        let mut end = a.create_label();
        let mut default = a.create_label();
        let mut other_end = a.create_label();
        let mut arms: Vec<CodeLabel> = (0..cases).map(|_| a.create_label()).collect();
        a.set_label(&mut entry)?;
        a.cmp(ecx, (cases - 1) as i32)?;
        a.ja(default)?;
        a.mov(ecx, ecx)?;
        lea_rip(a, iced_x86::Register::RDX, base)?;
        a.mov(eax, dword_ptr(rdx + rcx * 4 + table as i32))?;
        a.add(rax, rdx)?;
        a.set_label(&mut dispatch)?;
        a.jmp(rax)?;
        for (i, label) in arms.iter_mut().enumerate() {
            if i == 2 {
                continue;
            }
            a.set_label(label)?;
            arm(a, 0x5000 + i as u32)?;
        }
        a.set_label(&mut default)?;
        arm(a, DEFAULT_TAG)?;
        a.set_label(&mut end)?;
        a.nop()?;
        // Another function, after a separator, holding arm 2.
        for _ in 0..8 {
            a.int3()?;
        }
        a.set_label(&mut arms[2])?;
        arm(a, 0x5002)?;
        a.set_label(&mut other_end)?;
        a.nop()?;
        let other_begin = arms[2];
        let mut labels = vec![entry, dispatch, end, other_begin, other_end];
        labels.extend(arms);
        labels.push(default);
        Ok(labels)
    });
    let targets: Vec<u64> = labels[5..9].to_vec();
    let mut rdata = rdata_with_unwind();
    write_rva_table(&mut rdata, base, table, &targets);
    let function = (rva_of(base, labels[0]), rva_of(base, labels[2]));
    let other = (rva_of(base, labels[3]), rva_of(base, labels[4]));
    build_x64(
        "x64_decoy_outside_function",
        code,
        rdata,
        &[function, other],
        vec![Switch {
            name: "entry_2_in_another_function",
            entry: labels[0],
            dispatch_jmp: labels[1],
            function,
            table: TableSpec {
                va: base + u64::from(table),
                kind: ExpectedKind::RvaFromImageBase,
                entry_size: 4,
                targets,
                index_table: vec![],
            },
            index: msvc_x64_rule(0, 3, labels[1]),
            index_range: (0, 3),
            verdict: Verdict::NotJumpTable(
                "entry 2 is inside the second RUNTIME_FUNCTION: the targets do not all lie in one function, which is the invariant that separates a jump table from anything else",
            ),
        }],
        vec![
            "the bytes still mean what they say: the runner lands in the other function for index 2, and `decoded_target(2)` is that address — the classification is what the decoy is about",
            "a scanner that classifies by shape and ignores .pdata reports this as a JumpTable with four targets",
        ],
    )
}

// ---------------------------------------------------------------------------
// Two adjacent tables, two functions
// ---------------------------------------------------------------------------

pub fn x64_two_adjacent_tables() -> SwitchImage {
    let base = PREFERRED_BASE_64;
    let ip = base + u64::from(TEXT_RVA);
    let table_a = table_rva(0);
    let table_b = table_a + 20;
    let (code_a, labels_a) = msvc_rva_switch(base, ip, table_a, 5, 0);
    let ip_b = ip + (code_a.len() as u64).next_multiple_of(16);
    let (code_b, labels_b) = msvc_rva_switch(base, ip_b, table_b, 3, 0);
    let mut code = code_a;
    code.resize((ip_b - ip) as usize, 0xCC);
    code.extend_from_slice(&code_b);
    let targets_a: Vec<u64> = labels_a[3..8].to_vec();
    let targets_b: Vec<u64> = labels_b[3..6].to_vec();
    let mut rdata = rdata_with_unwind();
    write_rva_table(&mut rdata, base, table_a, &targets_a);
    write_rva_table(&mut rdata, base, table_b, &targets_b);
    let function_a = (rva_of(base, labels_a[0]), rva_of(base, labels_a[2]));
    let function_b = (rva_of(base, labels_b[0]), rva_of(base, labels_b[2]));
    build_x64(
        "x64_two_adjacent_tables",
        code,
        rdata,
        &[function_a, function_b],
        vec![
            Switch {
                name: "first_five",
                entry: labels_a[0],
                dispatch_jmp: labels_a[1],
                function: function_a,
                table: TableSpec {
                    va: base + u64::from(table_a),
                    kind: ExpectedKind::RvaFromImageBase,
                    entry_size: 4,
                    targets: targets_a,
                    index_table: vec![],
                },
                index: msvc_x64_rule(0, 4, labels_a[1]),
                index_range: (0, 4),
                verdict: Verdict::JumpTable,
            },
            Switch {
                name: "second_three",
                entry: labels_b[0],
                dispatch_jmp: labels_b[1],
                function: function_b,
                table: TableSpec {
                    va: base + u64::from(table_b),
                    kind: ExpectedKind::RvaFromImageBase,
                    entry_size: 4,
                    targets: targets_b,
                    index_table: vec![],
                },
                index: msvc_x64_rule(0, 2, labels_b[1]),
                index_range: (0, 2),
                verdict: Verdict::JumpTable,
            },
        ],
        vec![
            "a 5-entry table immediately followed by a 3-entry table, used by two functions: the run of eight RVAs is two tables and the boundary is where the containing function changes — a scanner reporting one JumpTable of eight targets has not applied the invariant, and one reporting equal halves has guessed",
        ],
    )
}

// ---------------------------------------------------------------------------
// Two tables, one function (a nested switch)
// ---------------------------------------------------------------------------

pub fn x64_two_tables_one_function() -> SwitchImage {
    let base = PREFERRED_BASE_64;
    let ip = base + u64::from(TEXT_RVA);
    let table_a = table_rva(0);
    let table_b = table_a + 16;
    let (code, labels) = assemble(64, ip, |a| {
        let mut entry = a.create_label();
        let mut dispatch_a = a.create_label();
        let mut dispatch_b = a.create_label();
        let mut end = a.create_label();
        let mut default = a.create_label();
        let mut arms_a: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
        let mut arms_b: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
        // Outer switch on ecx (0..=3); arm 0 is the inner switch on edx (0..=3).
        a.set_label(&mut entry)?;
        a.cmp(ecx, 3)?;
        a.ja(default)?;
        a.mov(ecx, ecx)?;
        lea_rip(a, iced_x86::Register::RDX, base)?;
        a.mov(eax, dword_ptr(rdx + rcx * 4 + table_a as i32))?;
        a.add(rax, rdx)?;
        a.set_label(&mut dispatch_a)?;
        a.jmp(rax)?;
        a.set_label(&mut arms_a[0])?;
        a.mov(ecx, r8d)?;
        a.cmp(ecx, 3)?;
        a.ja(default)?;
        lea_rip(a, iced_x86::Register::RDX, base)?;
        a.mov(eax, dword_ptr(rdx + rcx * 4 + table_b as i32))?;
        a.add(rax, rdx)?;
        a.set_label(&mut dispatch_b)?;
        a.jmp(rax)?;
        for (i, label) in arms_b.iter_mut().enumerate() {
            a.set_label(label)?;
            arm(a, 0x5100 + i as u32)?;
        }
        for (i, label) in arms_a.iter_mut().enumerate().skip(1) {
            a.set_label(label)?;
            arm(a, 0x5000 + i as u32)?;
        }
        a.set_label(&mut default)?;
        arm(a, DEFAULT_TAG)?;
        a.set_label(&mut end)?;
        a.nop()?;
        let inner = arms_a[0];
        let mut labels = vec![entry, dispatch_a, dispatch_b, end, inner];
        labels.extend(arms_a);
        labels.extend(arms_b);
        labels.push(default);
        Ok(labels)
    });
    let targets_a: Vec<u64> = labels[5..9].to_vec();
    let targets_b: Vec<u64> = labels[9..13].to_vec();
    let mut rdata = rdata_with_unwind();
    write_rva_table(&mut rdata, base, table_a, &targets_a);
    write_rva_table(&mut rdata, base, table_b, &targets_b);
    let function = (rva_of(base, labels[0]), rva_of(base, labels[3]));
    let adjudicate = Verdict::Adjudicate {
        subject: "two RVA tables back to back inside one function (a nested switch): eight RVAs all inside the function",
        reading_a: "one JumpTable of eight targets — the invariant holds for the whole run and nothing in the data separates them",
        reading_b: "two JumpTables of four — the boundary is only in the code (each dispatch's `cmp ecx, 3` and its table address), which is what a decompiler reads per function through `jump_tables_in`",
    };
    build_x64(
        "x64_two_tables_one_function",
        code,
        rdata,
        &[function],
        vec![
            Switch {
                name: "outer",
                entry: labels[0],
                dispatch_jmp: labels[1],
                function,
                table: TableSpec {
                    va: base + u64::from(table_a),
                    kind: ExpectedKind::RvaFromImageBase,
                    entry_size: 4,
                    targets: targets_a,
                    index_table: vec![],
                },
                index: msvc_x64_rule(0, 3, labels[1]),
                index_range: (0, 3),
                verdict: adjudicate.clone(),
            },
            Switch {
                name: "inner",
                entry: labels[4],
                dispatch_jmp: labels[2],
                function,
                table: TableSpec {
                    va: base + u64::from(table_b),
                    kind: ExpectedKind::RvaFromImageBase,
                    entry_size: 4,
                    targets: targets_b,
                    index_table: vec![],
                },
                index: IndexRule {
                    index_register: "r8d",
                    index_width: 4,
                    signed: false,
                    bias: 0,
                    bound: 3,
                    dispatch_site: labels[2],
                    entry_width: 4,
                    index_entry_width: None,
                },
                index_range: (0, 3),
                verdict: adjudicate,
            },
        ],
        vec![
            "the inner switch reads its index from r8d (the second argument of the outer function); the runner sets both rcx and r8 to the index, so starting at the inner entry exercises the inner table",
        ],
    )
}

// ---------------------------------------------------------------------------
// A function split hot/cold across two RUNTIME_FUNCTIONs
// ---------------------------------------------------------------------------

pub fn x64_split_function_hot_cold() -> SwitchImage {
    let base = PREFERRED_BASE_64;
    let ip = base + u64::from(TEXT_RVA);
    let table = table_rva(0);
    let (code, labels) = assemble(64, ip, |a| {
        let mut entry = a.create_label();
        let mut dispatch = a.create_label();
        let mut hot_end = a.create_label();
        let mut cold_end = a.create_label();
        let mut default = a.create_label();
        let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
        a.set_label(&mut entry)?;
        a.cmp(ecx, 3)?;
        a.ja(default)?;
        a.mov(ecx, ecx)?;
        lea_rip(a, iced_x86::Register::RDX, base)?;
        a.mov(eax, dword_ptr(rdx + rcx * 4 + table as i32))?;
        a.add(rax, rdx)?;
        a.set_label(&mut dispatch)?;
        a.jmp(rax)?;
        for (i, label) in arms.iter_mut().enumerate().take(2) {
            a.set_label(label)?;
            arm(a, 0x5000 + i as u32)?;
        }
        a.set_label(&mut default)?;
        arm(a, DEFAULT_TAG)?;
        a.set_label(&mut hot_end)?;
        a.nop()?;
        // The cold part, far away: its own RUNTIME_FUNCTION (in a real PGO
        // image with chained unwind info back to the hot part).
        for _ in 0..64 {
            a.int3()?;
        }
        for (i, label) in arms.iter_mut().enumerate().skip(2) {
            a.set_label(label)?;
            arm(a, 0x5000 + i as u32)?;
        }
        a.set_label(&mut cold_end)?;
        a.nop()?;
        let cold_begin = arms[2];
        let mut labels = vec![entry, dispatch, hot_end, cold_begin, cold_end];
        labels.extend(arms);
        labels.push(default);
        Ok(labels)
    });
    let targets: Vec<u64> = labels[5..9].to_vec();
    let mut rdata = rdata_with_unwind();
    write_rva_table(&mut rdata, base, table, &targets);
    let hot = (rva_of(base, labels[0]), rva_of(base, labels[2]));
    let cold = (rva_of(base, labels[3]), rva_of(base, labels[4]));
    // The cold fragment's UNWIND_INFO chains to the hot function's entry.
    let chained = chained_unwind_info((hot.0, hot.1, UNWIND_RVA));
    let at = (CHAINED_UNWIND_RVA - RDATA_RVA) as usize;
    rdata[at..at + chained.len()].copy_from_slice(&chained);
    build_x64_with_unwind(
        "x64_split_function_hot_cold",
        code,
        rdata,
        &[
            (hot.0, hot.1, UNWIND_RVA),
            (cold.0, cold.1, CHAINED_UNWIND_RVA),
        ],
        vec![Switch {
            name: "hot_cold",
            entry: labels[0],
            dispatch_jmp: labels[1],
            function: hot,
            table: TableSpec {
                va: base + u64::from(table),
                kind: ExpectedKind::RvaFromImageBase,
                entry_size: 4,
                targets,
                index_table: vec![],
            },
            index: msvc_x64_rule(0, 3, labels[1]),
            index_range: (0, 3),
            verdict: Verdict::Adjudicate {
                subject: "a jump table whose targets span a function split into two RUNTIME_FUNCTIONs (PGO hot/cold splitting; the cold part's UNWIND_INFO chains to the hot part's with UNW_FLAG_CHAININFO)",
                reading_a: "the brief's invariant as written — not a JumpTable, because the targets are not all in one RUNTIME_FUNCTION; the decoy fixture and this one are then indistinguishable",
                reading_b: "a JumpTable whose `function` is the hot range plus the chained cold range — the invariant is 'one function', and .pdata describes one function with two entries, the second chained to the first (seat 1, item 36)",
            },
        }],
        vec![
            "the cold fragment's UNWIND_INFO is version 1 with UNW_FLAG_CHAININFO (flags 4), no codes, and the hot function's RUNTIME_FUNCTION after the (empty) code array — what PGO emits; a reader applying reading B follows the chain to the hot entry and takes the union of the two ranges as the function",
            "the runner reaches the cold arms for indices 2 and 3 and the hot arms for 0 and 1; the bytes are a jump table whatever the classification",
        ],
    )
}

// ---------------------------------------------------------------------------
// LLVM's table-relative shape
// ---------------------------------------------------------------------------

pub fn x64_llvm_table_relative() -> SwitchImage {
    let base = PREFERRED_BASE_64;
    let ip = base + u64::from(TEXT_RVA);
    let table = table_rva(0);
    let table_va = base + u64::from(table);
    let cases = 5u32;
    let (code, labels) = assemble(64, ip, |a| {
        let mut entry = a.create_label();
        let mut dispatch = a.create_label();
        let mut end = a.create_label();
        let mut default = a.create_label();
        let mut arms: Vec<CodeLabel> = (0..cases).map(|_| a.create_label()).collect();
        a.set_label(&mut entry)?;
        a.cmp(ecx, (cases - 1) as i32)?;
        a.ja(default)?;
        a.mov(ecx, ecx)?;
        lea_rip(a, iced_x86::Register::RAX, table_va)?;
        a.movsxd(rcx, dword_ptr(rax + rcx * 4))?;
        a.add(rcx, rax)?;
        a.set_label(&mut dispatch)?;
        a.jmp(rcx)?;
        for (i, label) in arms.iter_mut().enumerate() {
            a.set_label(label)?;
            arm(a, 0x5000 + i as u32)?;
        }
        a.set_label(&mut default)?;
        arm(a, DEFAULT_TAG)?;
        a.set_label(&mut end)?;
        a.nop()?;
        let mut labels = vec![entry, dispatch, end];
        labels.extend(arms);
        labels.push(default);
        Ok(labels)
    });
    let targets: Vec<u64> = labels[3..3 + cases as usize].to_vec();
    let mut rdata = rdata_with_unwind();
    for (i, target) in targets.iter().enumerate() {
        let displacement = (*target as i64 - table_va as i64) as i32;
        write32(
            &mut rdata,
            (table - RDATA_RVA) as usize + 4 * i,
            displacement as u32,
        );
    }
    let function = (rva_of(base, labels[0]), rva_of(base, labels[2]));
    build_x64(
        "x64_llvm_table_relative",
        code,
        rdata,
        &[function],
        vec![Switch {
            name: "table_relative_0_4",
            entry: labels[0],
            dispatch_jmp: labels[1],
            function,
            table: TableSpec {
                va: table_va,
                kind: ExpectedKind::RelativeToTable,
                entry_size: 4,
                targets,
                index_table: vec![],
            },
            index: IndexRule {
                index_register: "ecx",
                index_width: 4,
                signed: false,
                bias: 0,
                bound: 4,
                dispatch_site: labels[1],
                entry_width: 4,
                index_entry_width: None,
            },
            index_range: (0, 4),
            verdict: Verdict::Adjudicate {
                subject: "clang/rustc on Windows x64: lea rax,[rip+table]; movsxd rcx,dword ptr [rax+rcx*4]; add rcx,rax; jmp rcx — i32 entries relative to the table's own address",
                reading_a: "not representable: `JumpTableKind` has RvaFromImageBase, Absolute32, Absolute64, ByteIndexed and nothing table-relative; the table is reported as Unknown or not at all, and every Rust binary's switches are missed",
                reading_b: "a new variant (`RelativeToTable`), decoded as table_va + i32; the brief's own instruction sketch (`lea rax,[rip+table]; mov ecx,[rax+rcx*4]; add rcx,rax; jmp rcx`) is this shape, mislabelled as MSVC's",
            },
        }],
        vec![
            "entries are negative here (the code is below the table), which also separates this shape from an RVA table by sign",
        ],
    )
}

// ---------------------------------------------------------------------------
// x86: the table lives in .text, after the function's ret
// ---------------------------------------------------------------------------

/// MSVC x86 puts the jump table (and a byte index table) in the code section
/// right after the function; a scan "over every data section" never sees it.
pub fn x86_table_in_text() -> SwitchImage {
    let base = PREFERRED_BASE_32;
    let ip = base + u64::from(TEXT_RVA);
    let cases = 6u32;
    let body = |table_va: u32| {
        assemble(32, ip, |a| {
            let mut entry = a.create_label();
            let mut dispatch = a.create_label();
            let mut end = a.create_label();
            let mut default = a.create_label();
            let mut arms: Vec<CodeLabel> = (0..cases).map(|_| a.create_label()).collect();
            a.set_label(&mut entry)?;
            a.cmp(ecx, (cases - 1) as i32)?;
            a.ja(default)?;
            a.set_label(&mut dispatch)?;
            a.jmp(dword_ptr(ecx * 4 + table_va))?;
            for (i, label) in arms.iter_mut().enumerate() {
                a.set_label(label)?;
                arm(a, 0x5000 + i as u32)?;
            }
            a.set_label(&mut default)?;
            arm(a, DEFAULT_TAG)?;
            a.set_label(&mut end)?;
            a.nop()?;
            let mut labels = vec![entry, dispatch, end];
            labels.extend(arms);
            labels.push(default);
            Ok(labels)
        })
    };
    // The displacement is a disp32 whatever its value, so the code length
    // is known from a first pass with a placeholder.
    let (probe, _) = body(0x1000_1000);
    let table_rva = (TEXT_RVA + probe.len() as u32).next_multiple_of(4);
    let table_va = (base + u64::from(table_rva)) as u32;
    let (mut code, labels) = body(table_va);
    code.resize((table_rva - TEXT_RVA) as usize, 0xCC);
    let targets: Vec<u64> = labels[3..3 + cases as usize].to_vec();
    for target in &targets {
        code.extend_from_slice(&(*target as u32).to_le_bytes());
    }
    let function = (rva_of(base, labels[0]), rva_of(base, labels[2]));
    build_x86(
        "x86_table_in_text",
        code,
        vec![0u8; 0x10],
        vec![Switch {
            name: "absolute32_in_text",
            entry: labels[0],
            dispatch_jmp: labels[1],
            function,
            table: TableSpec {
                va: u64::from(table_va),
                kind: ExpectedKind::Absolute32,
                entry_size: 4,
                targets,
                index_table: vec![],
            },
            index: IndexRule {
                index_register: "ecx",
                index_width: 4,
                signed: false,
                bias: 0,
                bound: 5,
                dispatch_site: labels[1],
                entry_width: 4,
                index_entry_width: None,
            },
            index_range: (0, 5),
            verdict: Verdict::JumpTable,
        }],
        vec![
            "the table is in .text, 4-aligned after the function's last byte, as MSVC x86 lays it; .rdata holds nothing but zeros",
            "a scanner over data sections finds no table here; the reference site (`jmp dword ptr [ecx*4+table]`) names it",
        ],
    )
}

// ---------------------------------------------------------------------------
// x64: the dispatch goes through a retpoline stub
// ---------------------------------------------------------------------------

/// `/d2guardretpoline`: the `jmp rax` becomes `jmp
/// __guard_retpoline_switchtable_jump_rax`, a stub per register that does the
/// indirect jump. The stub is its own `RUNTIME_FUNCTION`, outside the
/// switch's function; the targets are all inside it.
pub fn x64_retpoline_stub() -> SwitchImage {
    let base = PREFERRED_BASE_64;
    let ip = base + u64::from(TEXT_RVA);
    let table = table_rva(0);
    let cases = 5u32;
    let (code, labels) = assemble(64, ip, |a| {
        let mut entry = a.create_label();
        let mut site = a.create_label();
        let mut end = a.create_label();
        let mut default = a.create_label();
        let mut stub = a.create_label();
        let mut stub_end = a.create_label();
        let mut arms: Vec<CodeLabel> = (0..cases).map(|_| a.create_label()).collect();
        a.set_label(&mut entry)?;
        a.cmp(ecx, (cases - 1) as i32)?;
        a.ja(default)?;
        a.mov(ecx, ecx)?;
        lea_rip(a, iced_x86::Register::RDX, base)?;
        a.mov(eax, dword_ptr(rdx + rcx * 4 + table as i32))?;
        a.add(rax, rdx)?;
        a.set_label(&mut site)?;
        a.jmp(stub)?;
        for (i, label) in arms.iter_mut().enumerate() {
            a.set_label(label)?;
            arm(a, 0x5000 + i as u32)?;
        }
        a.set_label(&mut default)?;
        arm(a, DEFAULT_TAG)?;
        a.set_label(&mut end)?;
        a.nop()?;
        for _ in 0..8 {
            a.int3()?;
        }
        // __guard_retpoline_switchtable_jump_rax
        a.set_label(&mut stub)?;
        a.jmp(rax)?;
        a.set_label(&mut stub_end)?;
        a.nop()?;
        let mut labels = vec![entry, site, end, stub, stub_end];
        labels.extend(arms);
        labels.push(default);
        Ok(labels)
    });
    let targets: Vec<u64> = labels[5..5 + cases as usize].to_vec();
    let mut rdata = rdata_with_unwind();
    write_rva_table(&mut rdata, base, table, &targets);
    let function = (rva_of(base, labels[0]), rva_of(base, labels[2]));
    let stub_function = (rva_of(base, labels[3]), rva_of(base, labels[4]));
    build_x64(
        "x64_retpoline_stub",
        code,
        rdata,
        &[function, stub_function],
        vec![Switch {
            name: "through_retpoline_stub",
            entry: labels[0],
            dispatch_jmp: labels[3],
            function,
            table: TableSpec {
                va: base + u64::from(table),
                kind: ExpectedKind::RvaFromImageBase,
                entry_size: 4,
                targets,
                index_table: vec![],
            },
            index: msvc_x64_rule(0, 4, labels[1]),
            index_range: (0, 4),
            verdict: Verdict::JumpTable,
        }],
        vec![
            "the dispatch site in the function is `jmp stub` (a direct jump to `__guard_retpoline_switchtable_jump_rax`, whose body is `jmp rax`); `IndexRule::dispatch_site` is the direct jump, `Switch::dispatch_jmp` the indirect one inside the stub — the runner records what follows the latter",
            "the stub is its own RUNTIME_FUNCTION and is not a target; the targets are all inside the switch's function, so the invariant holds once the decoder sees through the stub",
        ],
    )
}

/// Every switch image.
pub fn all_images() -> Vec<SwitchImage> {
    vec![
        x64_msvc_rva(),
        x64_absolute64(),
        x86_absolute32(),
        x64_msvc_byte_indexed(),
        x86_byte_indexed(),
        x64_msvc_biased(),
        x64_decoy_outside_function(),
        x64_two_adjacent_tables(),
        x64_two_tables_one_function(),
        x64_split_function_hot_cold(),
        x64_llvm_table_relative(),
        x86_table_in_text(),
        x64_retpoline_stub(),
    ]
}
