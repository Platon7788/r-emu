//! The C++ EH readers on hand-built `FuncInfo`s — wave 6, task 3.
//!
//! Every byte here is laid out from the CRT headers' description
//! (`pe_cxx_eh.rs`'s module doc quotes them), with the v4 varints written
//! by a transcription of `ehdata4_export.h`'s `getNETencoded`, so that the
//! decoder is held to the encoder Microsoft ships rather than to itself.
//! The host oracle (`pe_cxx_eh_host_oracle.rs`) is where real compilers'
//! output is compared; this file is where the shapes a compiler never
//! emits — a negative state written the wrong way, a `catchHigh` swapped
//! with `tryHigh`, a magic one past the last — are refused or decoded as
//! the format says.

use rdex::pe_cxx_eh::{
    ContinuationGap, Continuations, CxxFuncInfo, CxxHandlerKind, EH_MAGIC_NUMBER1,
    EH_MAGIC_NUMBER2, EH_MAGIC_NUMBER3, FI_EHNOEXCEPT_FLAG, HT_IS_REFERENCE, Layout,
    MAX_CXX_EH_HANDLERS, MAX_CXX_EH_HANDLERS_TOTAL, MAX_CXX_EH_IP_ENTRIES,
    MAX_CXX_EH_IP_ENTRIES_TOTAL, MAX_CXX_EH_TRY_BLOCKS, PeCxxEhError, UnwindAction,
    read_cxx_func_info, read_cxx_func_info_typed, read_func_info3, read_func_info3_typed,
    read_func_info4, read_func_info4_typed, x86_eh_thunk,
};
use rdex::pe_exception::{HandlerKind, identify_handler_by_code};
use remu64::memory::{MemoryTrait, OwnedMemory, Permission};

mod pe_fixture;

const BASE: u64 = 0x1_0000_0000;

/// A base a 32-bit absolute pointer can lie above, for the x86 shapes.
const X86_BASE: u64 = 0x1000_0000;

fn memory_with(bytes: &[u8]) -> OwnedMemory {
    memory_at(BASE, bytes)
}

fn memory_at(base: u64, bytes: &[u8]) -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    memory
        .map(base, 0x1_0000, Permission::READ | Permission::WRITE)
        .expect("map");
    memory.write(base, bytes).expect("write");
    memory
}

/// `getNETencoded`, transcribed from `ehdata4_export.h`.
fn varint(value: u32) -> Vec<u8> {
    if value < 128 {
        vec![((value << 1) & 0xFF) as u8]
    } else if value < 128 * 128 {
        vec![
            (((value << 2) + 1) & 0xFF) as u8,
            ((value >> 6) & 0xFF) as u8,
        ]
    } else if value < 128 * 128 * 128 {
        vec![
            (((value << 3) + 3) & 0xFF) as u8,
            ((value >> 5) & 0xFF) as u8,
            ((value >> 13) & 0xFF) as u8,
        ]
    } else if value < 128 * 128 * 128 * 128 {
        vec![
            (((value << 4) + 7) & 0xFF) as u8,
            ((value >> 4) & 0xFF) as u8,
            ((value >> 12) & 0xFF) as u8,
            ((value >> 20) & 0xFF) as u8,
        ]
    } else {
        let mut out = vec![15];
        out.extend_from_slice(&value.to_le_bytes());
        out
    }
}

/// A byte image with a put-at-offset helper.
struct Image(Vec<u8>);

impl Image {
    fn new(size: usize) -> Self {
        Image(vec![0; size])
    }
    fn u32(&mut self, at: usize, value: u32) {
        self.0[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn i32(&mut self, at: usize, value: i32) {
        self.u32(at, value as u32);
    }
    fn bytes(&mut self, at: usize, bytes: &[u8]) -> usize {
        self.0[at..at + bytes.len()].copy_from_slice(bytes);
        at + bytes.len()
    }
}

// ---------------------------------------------------------------------------
// v3
// ---------------------------------------------------------------------------

/// A v3 x64 FuncInfo at 0x100 with two states (state 1 -> 0 running the
/// funclet at 0x2000, state 0 -> -1 with no action), one try block
/// `[0, 0]` with catches up to 1 and two handlers (a by-reference typed one
/// and a `catch(...)`), and a three-entry IP map; the handler data at 0x10
/// names it.
fn v3_image(magic: u32) -> Image {
    let mut image = Image::new(0x400);
    image.u32(0x10, 0x100); // handler data: the FuncInfo RVA
    image.u32(0x100, magic | (1 << 29)); // bbtFlags 1
    image.i32(0x104, 2); // maxState
    image.u32(0x108, 0x140); // dispUnwindMap
    image.u32(0x10C, 1); // nTryBlocks
    image.u32(0x110, 0x160); // dispTryBlockMap
    image.u32(0x114, 3); // nIPMapEntries
    image.u32(0x118, 0x1A0); // dispIPtoStateMap
    image.i32(0x11C, 0x50); // dispUwindHelp
    image.u32(0x120, 0); // dispESTypeList
    image.u32(0x124, FI_EHNOEXCEPT_FLAG | 1); // EHFlags
    // unwind map
    image.i32(0x140, -1);
    image.u32(0x144, 0);
    image.i32(0x148, 0);
    image.u32(0x14C, 0x2000);
    // try block map
    image.i32(0x160, 0); // tryLow
    image.i32(0x164, 0); // tryHigh
    image.i32(0x168, 1); // catchHigh
    image.i32(0x16C, 2); // nCatches
    image.u32(0x170, 0x180); // dispHandlerArray
    // handlers (20 bytes each)
    image.u32(0x180, HT_IS_REFERENCE | 1);
    image.u32(0x184, 0x3000); // dispType
    image.i32(0x188, 0x40); // dispCatchObj
    image.u32(0x18C, 0x2100); // dispOfHandler
    image.i32(0x190, 0x38); // dispFrame
    image.u32(0x194, 0x40); // HT_IsStdDotDot
    image.u32(0x198, 0);
    image.i32(0x19C, 0);
    image.u32(0x1A0, 0x2200);
    image.i32(0x1A4, 0x38);
    // IP map at 0x1A0 collides with the second handler: move it.
    image.u32(0x118, 0x1C0);
    image.u32(0x1C0, 0x1000);
    image.i32(0x1C4, -1);
    image.u32(0x1C8, 0x1008);
    image.i32(0x1CC, 0);
    image.u32(0x1D0, 0x1012);
    image.i32(0x1D4, -1);
    image
}

#[test]
fn a_v3_x64_func_info_decodes_field_for_field() {
    let memory = memory_with(&v3_image(EH_MAGIC_NUMBER3).0);
    let info = read_cxx_func_info(&memory, BASE, 0x10, CxxHandlerKind::Frame3, 0x1000).unwrap();
    let CxxFuncInfo::V3(v3) = &info else {
        panic!("v3 expected")
    };
    assert_eq!(v3.rva, 0x100);
    assert_eq!(v3.magic, EH_MAGIC_NUMBER3);
    assert_eq!(v3.bbt_flags, 1);
    assert_eq!(v3.max_state, 2);
    assert_eq!(v3.unwind_map.len(), 2);
    assert_eq!(v3.unwind_map[0].to_state, -1);
    assert_eq!(v3.unwind_map[0].action, UnwindAction::None);
    assert_eq!(v3.unwind_map[1].to_state, 0);
    assert_eq!(
        v3.unwind_map[1].action,
        UnwindAction::Funclet { action_rva: 0x2000 }
    );
    assert_eq!(v3.try_blocks.len(), 1);
    let t = &v3.try_blocks[0];
    assert_eq!((t.try_low, t.try_high, t.catch_high), (0, 0, 1));
    assert_eq!(t.handlers.len(), 2);
    assert_eq!(t.handlers[0].type_descriptor_rva, 0x3000);
    assert_eq!(t.handlers[0].catch_object_disp, 0x40);
    assert_eq!(t.handlers[0].handler_rva, 0x2100);
    assert_eq!(t.handlers[0].frame_disp, Some(0x38));
    assert!(t.handlers[0].is_by_reference());
    assert!(t.handlers[1].is_catch_all());
    assert_eq!(t.handlers[1].handler_rva, 0x2200);
    assert_eq!(v3.ip_to_state.len(), 3);
    assert_eq!(
        (v3.ip_to_state[1].ip_rva, v3.ip_to_state[1].state),
        (0x1008, 0)
    );
    assert_eq!(v3.unwind_help_disp, Some(0x50));
    assert_eq!(v3.es_type_list_rva, None);
    assert!(v3.is_noexcept());
    assert_eq!(info.max_state(), 2);
    assert_eq!(info.catch_handlers().count(), 2);
}

#[test]
fn a_v3_magic_one_past_the_last_is_refused_and_one_before_the_first_too() {
    for magic in [EH_MAGIC_NUMBER3 + 1, EH_MAGIC_NUMBER1 - 1, 0, 0x1FFF_FFFF] {
        let memory = memory_with(&v3_image(magic).0);
        let error = read_cxx_func_info_typed(&memory, BASE, 0x10, CxxHandlerKind::Frame3, 0x1000)
            .unwrap_err();
        assert!(
            matches!(error, PeCxxEhError::BadMagic { magic: m, .. } if m == magic),
            "{magic:#x}: {error}"
        );
    }
    // Magic 1 has neither dispESTypeList nor EHFlags: both come back empty.
    let memory = memory_with(&v3_image(EH_MAGIC_NUMBER1).0);
    let v3 = read_func_info3(&memory, BASE, 0x100, Layout::X64Relative).unwrap();
    assert_eq!(v3.flags, 0);
    assert_eq!(v3.es_type_list_rva, None);
    assert!(!v3.is_noexcept());
}

#[test]
fn a_v3_try_block_count_above_the_ceiling_is_refused_by_name() {
    let mut image = v3_image(EH_MAGIC_NUMBER3);
    image.u32(0x10C, MAX_CXX_EH_TRY_BLOCKS + 1);
    let memory = memory_with(&image.0);
    let error = read_func_info3_typed(&memory, BASE, 0x100, Layout::X64Relative).unwrap_err();
    assert!(
        matches!(
            error,
            PeCxxEhError::AboveCeiling {
                what: "try blocks",
                ..
            }
        ),
        "{error}"
    );
    assert!(error.to_string().contains("65536"), "{error}");
}

#[test]
fn a_v3_x86_func_info_holds_absolute_pointers_and_no_ip_map() {
    // Nine fields, pointers as VAs above BASE.
    let mut image = Image::new(0x400);
    image.u32(0x100, EH_MAGIC_NUMBER3);
    image.i32(0x104, 1);
    image.u32(0x108, (X86_BASE + 0x140) as u32); // pUnwindMap
    image.u32(0x10C, 1);
    image.u32(0x110, (X86_BASE + 0x160) as u32); // pTryBlockMap
    image.u32(0x114, 0);
    image.u32(0x118, 0); // pIPtoStateMap
    image.u32(0x11C, 0); // pESTypeList
    image.u32(0x120, 1); // EHFlags
    image.i32(0x140, -1);
    image.u32(0x144, (X86_BASE + 0x2000) as u32);
    image.i32(0x160, 0);
    image.i32(0x164, 0);
    image.i32(0x168, 1);
    image.i32(0x16C, 1);
    image.u32(0x170, (X86_BASE + 0x180) as u32);
    image.u32(0x180, 0);
    image.u32(0x184, (X86_BASE + 0x3000) as u32); // pType
    image.i32(0x188, 0x10);
    image.u32(0x18C, (X86_BASE + 0x2100) as u32); // addressOfHandler
    let memory = memory_at(X86_BASE, &image.0);
    let v3 = read_func_info3(&memory, X86_BASE, 0x100, Layout::X86Absolute).unwrap();
    assert_eq!(v3.layout, Layout::X86Absolute);
    assert_eq!(
        v3.unwind_map[0].action,
        UnwindAction::Funclet { action_rva: 0x2000 }
    );
    assert_eq!(v3.try_blocks[0].handlers[0].type_descriptor_rva, 0x3000);
    assert_eq!(v3.try_blocks[0].handlers[0].handler_rva, 0x2100);
    assert_eq!(v3.try_blocks[0].handlers[0].frame_disp, None);
    assert!(v3.ip_to_state.is_empty());
    assert_eq!(v3.unwind_help_disp, None);
    // A pointer below the base is refused by name.
    image.u32(0x108, 0x10);
    let memory = memory_at(X86_BASE, &image.0);
    let error = read_func_info3_typed(&memory, X86_BASE, 0x100, Layout::X86Absolute).unwrap_err();
    assert!(
        matches!(
            error,
            PeCxxEhError::PointerBelowBase {
                what: "pUnwindMap",
                pointer: 0x10,
                ..
            }
        ),
        "{error}"
    );
}

#[test]
fn an_x86_eh_thunk_names_its_func_info_behind_the_gs_check() {
    // `mov edx,[esp+8]; lea eax,[edx+0Ch]; mov ecx,[edx-40h]; xor ecx,eax;
    // call __security_check_cookie; mov eax, FuncInfo; jmp ___CxxFrameHandler3`
    // — hierarchy.dll x86 at 0x3d52, measured.
    let mut image = Image::new(0x400);
    let mut at = image.bytes(
        0x100,
        &[
            0x8B, 0x54, 0x24, 0x08, 0x8D, 0x42, 0x0C, 0x8B, 0x4A, 0xC0, 0x33, 0xC8,
        ],
    );
    at = image.bytes(at, &[0xE8, 0x8D, 0xE7, 0xFF, 0xFF]);
    at = image.bytes(at, &[0xB8]);
    image.u32(at, (X86_BASE + 0x50B8) as u32);
    at += 4;
    at = image.bytes(at, &[0xE9]);
    image.i32(at, -0x10); // -> 0x100 + 0x1A - 0x10 = 0x10A? compute below
    let memory = memory_at(X86_BASE, &image.0);
    let thunk = x86_eh_thunk(&memory, X86_BASE, 0x100).expect("a thunk");
    assert_eq!(thunk.mov_offset, 17);
    assert_eq!(thunk.func_info_va, (X86_BASE + 0x50B8) as u32);
    assert_eq!(thunk.func_info_rva, 0x50B8);
    // jmp at 0x100 + 22, 5 bytes, disp -0x10: target 0x100 + 27 - 16.
    assert_eq!(thunk.jump_target_rva, 0x100 + 27 - 16);
    // Not a thunk: no `mov eax, imm32; jmp rel32` in the first 64 bytes.
    assert!(x86_eh_thunk(&memory, X86_BASE, 0x200).is_none());
    // A `mov` whose immediate is below the base is not the FuncInfo.
    let mut other = Image::new(0x100);
    other.bytes(0, &[0xB8, 0x10, 0x00, 0x00, 0x00, 0xE9, 0, 0, 0, 0]);
    let memory = memory_at(X86_BASE, &other.0);
    assert!(x86_eh_thunk(&memory, X86_BASE, 0).is_none());
}

// ---------------------------------------------------------------------------
// v4
// ---------------------------------------------------------------------------

/// A v4 FuncInfo at 0x100 with three states — 0 -> -1 (NoUW), 1 -> 0
/// (`DtorWithObj` at 0x2000, object 0x28), 2 -> 0 (`RVA` funclet 0x2010) —
/// one try block `[1, 1]` catch 2 with one typed by-reference catch (type
/// 0x3000, object 0x28, funclet 0x2100, one function-relative continuation
/// 0x20) and one `catch(...)`, and an IP map of four entries with a -1.
/// `unwind_map_bytes` and `try_bytes` let a test rewrite one map.
fn v4_image(header: u8) -> Image {
    let mut image = Image::new(0x400);
    image.u32(0x10, 0x100);
    let mut at = image.bytes(0x100, &[header]);
    if header & 0x04 != 0 {
        at = image.bytes(at, &varint(1)); // bbtFlags
    }
    if header & 0x08 != 0 {
        image.u32(at, 0x140);
        at += 4;
    }
    if header & 0x10 != 0 {
        image.u32(at, 0x180);
        at += 4;
    }
    image.u32(at, 0x1C0);
    at += 4;
    if header & 0x01 != 0 {
        image.bytes(at, &varint(0x38)); // dispFrame
    }
    // unwind map: count 3
    let mut at = image.bytes(0x140, &varint(3));
    let start = at;
    // state 0: NoUW, back 1 -> before start -> -1
    at = image.bytes(at, &varint(1 << 2));
    let state1 = at;
    // state 1: DtorWithObj, back to state 0 (state1 - start bytes)
    at = image.bytes(at, &varint((((state1 - start) as u32) << 2) | 1));
    image.u32(at, 0x2000);
    at += 4;
    at = image.bytes(at, &varint(0x28));
    let state2 = at;
    // state 2: RVA, back to state 0
    at = image.bytes(at, &varint((((state2 - start) as u32) << 2) | 3));
    image.u32(at, 0x2010);
    // try block map: count 1; tryLow 1, tryHigh 1, catchHigh 2, handlers 0x1A0
    let mut at = image.bytes(0x180, &varint(1));
    at = image.bytes(at, &varint(1));
    at = image.bytes(at, &varint(1));
    at = image.bytes(at, &varint(2));
    image.u32(at, 0x1A0);
    // handler map: count 2
    let mut at = image.bytes(0x1A0, &varint(2));
    // header: adjectives | dispType | dispCatchObj | contAddr ONE (0x10)
    at = image.bytes(at, &[0x07 | 0x10]);
    at = image.bytes(at, &varint(HT_IS_REFERENCE | 1));
    image.u32(at, 0x3000);
    at += 4;
    at = image.bytes(at, &varint(0x28));
    image.u32(at, 0x2100);
    at += 4;
    at = image.bytes(at, &varint(0x20)); // continuation, function-relative
    // catch(...): adjectives only
    at = image.bytes(at, &[0x01]);
    at = image.bytes(at, &varint(0x40));
    image.u32(at, 0x2200);
    // IP map: count 4; (0,-1) (8,0) (0x10,1) (0x12,-1): deltas 0,8,8,2;
    // states +1: 0,1,2,0
    let mut at = image.bytes(0x1C0, &varint(4));
    for (delta, state_plus_one) in [(0, 0), (8, 1), (8, 2), (2, 0)] {
        at = image.bytes(at, &varint(delta));
        at = image.bytes(at, &varint(state_plus_one));
    }
    image
}

const V4_HEADER: u8 = 0x08 | 0x10 | 0x20; // UnwindMap | TryBlockMap | EHs

#[test]
fn a_v4_func_info_decodes_the_compressed_form_field_for_field() {
    let memory = memory_with(&v4_image(V4_HEADER).0);
    let info = read_cxx_func_info(&memory, BASE, 0x10, CxxHandlerKind::Frame4, 0x1000).unwrap();
    let CxxFuncInfo::V4(v4) = &info else {
        panic!("v4 expected")
    };
    assert_eq!(v4.rva, 0x100);
    assert!(v4.is_ehs() && !v4.is_noexcept() && !v4.is_catch() && !v4.is_separated());
    assert_eq!(v4.bbt_flags, None);
    assert_eq!(v4.frame_disp, None);
    assert_eq!(v4.unwind_map_rva, Some(0x140));
    assert_eq!(v4.try_block_map_rva, Some(0x180));
    assert_eq!(v4.ip_to_state_rva, 0x1C0);
    assert_eq!(v4.max_state(), 3);
    assert_eq!(v4.unwind_map[0].to_state, -1);
    assert_eq!(v4.unwind_map[0].action, UnwindAction::None);
    assert_eq!(v4.unwind_map[1].to_state, 0);
    assert_eq!(
        v4.unwind_map[1].action,
        UnwindAction::DtorWithObj {
            action_rva: 0x2000,
            object: 0x28
        }
    );
    assert_eq!(v4.unwind_map[2].to_state, 0);
    assert_eq!(
        v4.unwind_map[2].action,
        UnwindAction::Funclet { action_rva: 0x2010 }
    );
    let t = &v4.try_blocks[0];
    assert_eq!((t.try_low, t.try_high, t.catch_high), (1, 1, 2));
    assert_eq!(t.handlers.len(), 2);
    assert_eq!(t.handlers[0].adjectives, HT_IS_REFERENCE | 1);
    assert_eq!(t.handlers[0].type_descriptor_rva, 0x3000);
    assert_eq!(t.handlers[0].catch_object_disp, 0x28);
    assert_eq!(t.handlers[0].handler_rva, 0x2100);
    assert_eq!(t.handlers[0].frame_disp, None);
    assert_eq!(
        t.handlers[0].continuations,
        Continuations::Exact(vec![0x1020])
    );
    assert!(t.handlers[1].is_catch_all());
    assert_eq!(t.handlers[1].adjectives, 0x40);
    // No address recorded: the funclet returns it.
    let returned = Continuations::unknown(ContinuationGap::NotRead);
    assert_eq!(t.handlers[1].continuations, returned);
    let ips: Vec<(u32, i32)> = v4.ip_to_state.iter().map(|e| (e.ip_rva, e.state)).collect();
    assert_eq!(ips, [(0x1000, -1), (0x1008, 0), (0x1010, 1), (0x1012, -1)]);
    assert!(v4.separated_segments.is_empty());
}

#[test]
fn a_v4_ip_map_state_is_stored_plus_one_so_that_minus_one_is_zero() {
    // The rule the varint cannot express directly: a state of -1 is a 0.
    // A decoder that forgot the +1 would read (0x1000, 0) here.
    let memory = memory_with(&v4_image(V4_HEADER).0);
    let v4 = read_func_info4(&memory, BASE, 0x100, 0x1000).unwrap();
    assert_eq!(v4.ip_to_state[0].state, -1);
    assert_eq!(v4.ip_to_state[3].state, -1);
    // And -1 is the *only* negative: a try-block state is written raw, so
    // a raw 0 is state 0, not -1.
    assert_eq!(v4.try_blocks[0].try_low, 1);
}

#[test]
fn a_v4_catch_high_is_the_third_state_not_the_second() {
    let memory = memory_with(&v4_image(V4_HEADER).0);
    let v4 = read_func_info4(&memory, BASE, 0x100, 0x1000).unwrap();
    let t = &v4.try_blocks[0];
    assert_eq!(t.try_high, 1);
    assert_eq!(t.catch_high, 2);
    assert!(
        t.catch_high > t.try_high,
        "the catch states are (tryHigh, catchHigh]"
    );
}

#[test]
fn a_v4_header_without_maps_reads_only_the_ip_map() {
    let memory = memory_with(&v4_image(0x20 | 0x40).0);
    let v4 = read_func_info4(&memory, BASE, 0x100, 0x1000).unwrap();
    assert!(v4.unwind_map.is_empty() && v4.try_blocks.is_empty());
    assert!(v4.is_noexcept());
    assert_eq!(v4.ip_to_state.len(), 4);
    assert_eq!(v4.unwind_map_rva, None);
}

#[test]
fn a_v4_catch_funclets_func_info_carries_its_frame_and_a_bbt_word() {
    let memory = memory_with(&v4_image(V4_HEADER | 0x01 | 0x04).0);
    let v4 = read_func_info4(&memory, BASE, 0x100, 0x1000).unwrap();
    assert!(v4.is_catch());
    assert_eq!(v4.frame_disp, Some(0x38));
    assert_eq!(v4.bbt_flags, Some(1));
    assert_eq!(v4.max_state(), 3);
}

#[test]
fn a_v4_separated_function_reads_one_ip_map_per_segment() {
    let mut image = v4_image(V4_HEADER | 0x02);
    // dispIPtoStateMap now names a SepIPtoStateMap at 0x200: two segments,
    // 0x1000 with the map at 0x1C0 and 0x5000 with a map at 0x220.
    image.u32(0x100 + 1 + 4 + 4, 0x200);
    let mut at = image.bytes(0x200, &varint(2));
    image.u32(at, 0x1000);
    image.u32(at + 4, 0x1C0);
    at += 8;
    image.u32(at, 0x5000);
    image.u32(at + 4, 0x220);
    let mut at = image.bytes(0x220, &varint(1));
    at = image.bytes(at, &varint(4));
    image.bytes(at, &varint(3)); // state 2
    let memory = memory_with(&image.0);
    let v4 = read_func_info4(&memory, BASE, 0x100, 0x1000).unwrap();
    assert!(v4.is_separated());
    assert_eq!(v4.separated_segments.len(), 2);
    assert_eq!(v4.separated_segments[0].start_rva, 0x1000);
    assert_eq!(v4.separated_segments[0].ip_entries, 4);
    assert_eq!(v4.separated_segments[1].start_rva, 0x5000);
    assert_eq!(v4.separated_segments[1].ip_entries, 1);
    assert_eq!(v4.ip_to_state.len(), 5);
    assert_eq!(
        (v4.ip_to_state[4].ip_rva, v4.ip_to_state[4].state),
        (0x5004, 2)
    );
    // A separated map RVA of zero is what the CRT fast-fails on: refused.
    image.u32(0x100 + 1 + 4 + 4, 0);
    let memory = memory_with(&image.0);
    let error = read_func_info4_typed(&memory, BASE, 0x100, 0x1000).unwrap_err();
    assert!(
        matches!(error, PeCxxEhError::SeparatedMapZero { .. }),
        "{error}"
    );
}

#[test]
fn a_v4_reserved_continuation_form_is_refused() {
    let mut image = v4_image(V4_HEADER);
    image.0[0x1A1] = 0x07 | 0x30; // contAddr 3
    let memory = memory_with(&image.0);
    let error = read_func_info4_typed(&memory, BASE, 0x100, 0x1000).unwrap_err();
    assert!(
        matches!(error, PeCxxEhError::ReservedContinuation { handler: 0, .. }),
        "{error}"
    );
}

#[test]
fn a_v4_continuation_as_rva_is_taken_verbatim() {
    let mut image = v4_image(V4_HEADER);
    // contIsRVA: the continuation is four bytes, not a varint. Rewrite the
    // first handler with the flag and a 4-byte continuation.
    let mut at = image.bytes(0x1A0, &varint(2));
    at = image.bytes(at, &[0x07 | 0x10 | 0x08]);
    at = image.bytes(at, &varint(HT_IS_REFERENCE | 1));
    image.u32(at, 0x3000);
    at += 4;
    at = image.bytes(at, &varint(0x28));
    image.u32(at, 0x2100);
    at += 4;
    image.u32(at, 0x7000);
    at += 4;
    at = image.bytes(at, &[0x01]);
    at = image.bytes(at, &varint(0x40));
    image.u32(at, 0x2200);
    let memory = memory_with(&image.0);
    let v4 = read_func_info4(&memory, BASE, 0x100, 0x1000).unwrap();
    let exact = Continuations::Exact(vec![0x7000]);
    assert_eq!(v4.try_blocks[0].handlers[0].continuations, exact);
    assert!(v4.try_blocks[0].handlers[1].is_catch_all());
}

#[test]
fn an_unreadable_map_is_refused_naming_what_and_where() {
    let mut image = v4_image(V4_HEADER);
    image.u32(0x100 + 1, 0xF_FF00); // unwind map far outside the mapping
    let memory = memory_with(&image.0);
    let error = read_func_info4_typed(&memory, BASE, 0x100, 0x1000).unwrap_err();
    assert!(
        matches!(
            error,
            PeCxxEhError::Unreadable {
                what: "unwind map",
                ..
            }
        ),
        "{error}"
    );
    let text = error.to_string();
    assert!(
        text.contains("unwind map") && text.contains("0x100"),
        "{text}"
    );
}

#[test]
fn the_kind_comes_from_the_handler_kind_table() {
    assert_eq!(
        CxxHandlerKind::of(&HandlerKind::CxxFrameHandler3),
        Some(CxxHandlerKind::Frame3)
    );
    assert_eq!(
        CxxHandlerKind::of(&HandlerKind::GsHandlerCheckEh),
        Some(CxxHandlerKind::Frame3)
    );
    assert_eq!(
        CxxHandlerKind::of(&HandlerKind::CxxFrameHandler4),
        Some(CxxHandlerKind::Frame4)
    );
    assert_eq!(
        CxxHandlerKind::of(&HandlerKind::GsHandlerCheckEh4),
        Some(CxxHandlerKind::Frame4)
    );
    for other in [
        HandlerKind::CSpecificHandler,
        HandlerKind::GsHandlerCheck,
        HandlerKind::GsHandlerCheckSeh,
        HandlerKind::Other("mine".into()),
    ] {
        assert_eq!(CxxHandlerKind::of(&other), None, "{other}");
    }
}

#[test]
fn an_unknown_code_shape_is_not_identified() {
    // A page of `int 3` is no CRT handler; nor is a jmp into one.
    let mut image = Image::new(0x200);
    image.bytes(0, &[0xCC; 0x100]);
    image.bytes(0x100, &[0xE9, 0xFB, 0xFE, 0xFF, 0xFF]); // jmp back to 0
    let memory = memory_with(&image.0);
    assert_eq!(identify_handler_by_code(&memory, BASE, 0), None);
    assert_eq!(identify_handler_by_code(&memory, BASE, 0x100), None);
    // Unmapped: None, not a panic.
    assert_eq!(identify_handler_by_code(&memory, BASE, 0x8000_0000), None);
}

#[test]
fn the_14_51_cxx_frame_handler_3_shape_is_identified_and_a_byte_off_is_not() {
    // The body of `__CxxFrameHandler3` from `libvcruntime.lib` 14.51 up to
    // its first call (rel32 arbitrary).
    let body = [
        0x40, 0x53, 0x55, 0x56, 0x57, 0x48, 0x83, 0xEC, 0x48, 0x49, 0x8B, 0x59, 0x08, 0x49, 0x8B,
        0xF9, 0x49, 0x8B, 0xF0, 0x48, 0x89, 0x54, 0x24, 0x70, 0x48, 0x8B, 0xE9, 0xE8, 0x11, 0x22,
        0x33, 0x44,
    ];
    let mut image = Image::new(0x200);
    image.bytes(0x40, &body);
    // A `jmp rel32` stub at 0 to it, as `__CxxFrameHandler` is in vcruntime140.dll.
    image.bytes(0, &[0xE9, 0x3B, 0x00, 0x00, 0x00]);
    let memory = memory_with(&image.0);
    assert_eq!(
        identify_handler_by_code(&memory, BASE, 0x40),
        Some(HandlerKind::CxxFrameHandler3)
    );
    assert_eq!(
        identify_handler_by_code(&memory, BASE, 0),
        Some(HandlerKind::CxxFrameHandler3)
    );
    image.0[0x40 + 8] = 0x40; // sub rsp,40h instead of 48h
    let memory = memory_with(&image.0);
    assert_eq!(identify_handler_by_code(&memory, BASE, 0x40), None);
}

#[test]
fn the_anyhow_door_wraps_the_typed_error_and_keeps_its_sentence() {
    let mut image = v3_image(EH_MAGIC_NUMBER3);
    image.u32(0x100, 0x1234_5678);
    let memory = memory_with(&image.0);
    let error =
        read_cxx_func_info(&memory, BASE, 0x10, CxxHandlerKind::Frame3, 0x1000).unwrap_err();
    let typed = error
        .downcast_ref::<PeCxxEhError>()
        .expect("the anyhow error is the typed one");
    assert!(matches!(typed, PeCxxEhError::BadMagic { .. }));
    assert_eq!(error.to_string(), typed.to_string());
}

#[test]
fn the_memory_trait_is_the_only_thing_the_readers_need() {
    // A reader over a `dyn MemoryTrait` — the same one a minidump provides.
    let owned = memory_with(&v4_image(V4_HEADER).0);
    let memory: &dyn MemoryTrait = &owned;
    let v4 = read_func_info4(memory, BASE, 0x100, 0x1000).unwrap();
    assert_eq!(v4.max_state(), 3);
}

// ---------------------------------------------------------------------------
// The varint, and the maps that are read through it (moved here in fix round
// 1, L4: `getNETencoded` is transcribed once, in this file, where it is an
// external check on the decoder rather than a second statement of it)
// ---------------------------------------------------------------------------

/// The decoder inverts the encoder the header ships, at every length the
/// scheme has — 1, 2, 3, 4 and 5 bytes — read through a public door
/// (`bbtFlags`, the one varint `DecompFuncInfo` reads straight out of the
/// header).
#[test]
fn the_varint_decoder_inverts_the_headers_encoder_at_every_length() {
    for value in [
        0u32,
        1,
        127,
        128,
        0x3FFF,
        0x4000,
        0x1F_FFFF,
        0x20_0000,
        0x0FFF_FFFF,
        0x1000_0000,
        0xFFFF_FFFF,
        0x1234_5678,
    ] {
        let encoded = varint(value);
        let mut image = Image::new(0x400);
        // header: BBT only, so the bytes after it are `bbtFlags` and then
        // the always-present `dispIPtoStateMap`.
        let mut at = image.bytes(0x100, &[0x04]);
        at = image.bytes(at, &encoded);
        image.u32(at, 0); // dispIPtoStateMap = 0: no map to read
        let memory = memory_with(&image.0);
        let info = read_func_info4(&memory, BASE, 0x100, 0x1000)
            .unwrap_or_else(|error| panic!("{value:#x} as {encoded:x?}: {error}"));
        assert_eq!(
            info.bbt_flags,
            Some(value),
            "{value:#x} encoded as {encoded:x?}"
        );
    }
}

/// `WalkBack`: an offset that lands on no entry start is refused, and the
/// same map with the offset one byte away decodes to state 0.
#[test]
fn a_v4_unwind_offset_that_lands_between_entries_is_refused() {
    let mut image = Image::new(0x400);
    // FuncInfo4: header UnwindMap, map at 0x140, ip map RVA 0.
    let mut at = image.bytes(0x100, &[0x08]);
    image.u32(at, 0x140);
    at += 4;
    image.u32(at, 0);
    // The map: count 2; entry 0 is a 5-byte RVA entry whose offset 1 lands
    // before the buffer (state -1); entry 1 at +5 claims 3 bytes back,
    // which is *inside* entry 0 and the start of nothing.
    let mut at = image.bytes(0x140, &varint(2));
    at = image.bytes(at, &varint((1 << 2) | 3));
    image.u32(at, 0x2000);
    at += 4;
    image.bytes(at, &varint(3 << 2));
    let memory = memory_with(&image.0);
    let error = read_func_info4_typed(&memory, BASE, 0x100, 0x1000).unwrap_err();
    assert!(
        matches!(
            error,
            PeCxxEhError::UnwindOffsetLandsNowhere {
                state: 1,
                next_offset: 3,
                ..
            }
        ),
        "{error}"
    );
    // 5 bytes back is entry 0's start: state 0.
    image.bytes(at, &varint(5 << 2));
    let memory = memory_with(&image.0);
    let info = read_func_info4(&memory, BASE, 0x100, 0x1000).unwrap();
    assert_eq!(info.unwind_map.len(), 2);
    assert_eq!(info.unwind_map[0].to_state, -1);
    assert_eq!(
        info.unwind_map[0].action,
        UnwindAction::Funclet { action_rva: 0x2000 }
    );
    assert_eq!(info.unwind_map[1].to_state, 0);
}

// ---------------------------------------------------------------------------
// Fix round 1
// ---------------------------------------------------------------------------

/// H3: `UnwindMapEntry4` type 2 is a **different action** from type 1 — one
/// destroys the object at `frame + object`, the other the object whose
/// pointer is there — and the variant, not the fields, is what says which.
/// Before this test the type-2 branch had no coverage at all and swapping
/// the two arms in the decoder was a surviving mutation.
#[test]
fn a_v4_unwind_entry_of_type_two_decodes_as_dtor_with_ptr_to_obj() {
    let mut decoded = Vec::new();
    for (packed_type, name) in [(1u32, "DtorWithObj"), (2, "DtorWithPtrToObj")] {
        let mut image = Image::new(0x400);
        let mut at = image.bytes(0x100, &[0x08]);
        image.u32(at, 0x140);
        at += 4;
        image.u32(at, 0);
        // One entry: offset 1 (state -1), the type under test, an action
        // RVA and an object offset.
        let mut at = image.bytes(0x140, &varint(1));
        at = image.bytes(at, &varint((1 << 2) | packed_type));
        image.u32(at, 0x2000);
        at += 4;
        image.bytes(at, &varint(0x28));
        let memory = memory_with(&image.0);
        let info = read_func_info4(&memory, BASE, 0x100, 0x1000)
            .unwrap_or_else(|error| panic!("type {packed_type} ({name}): {error}"));
        assert_eq!(info.unwind_map.len(), 1);
        decoded.push(info.unwind_map[0].action);
    }
    assert_eq!(
        decoded[0],
        UnwindAction::DtorWithObj {
            action_rva: 0x2000,
            object: 0x28
        },
        "type 1 is DtorWithObj"
    );
    assert_eq!(
        decoded[1],
        UnwindAction::DtorWithPtrToObj {
            action_rva: 0x2000,
            object: 0x28
        },
        "type 2 is DtorWithPtrToObj"
    );
    assert_ne!(
        decoded[0], decoded[1],
        "the two types must not decode to the same action"
    );
}

/// H2: every try block may name the **same** handler array, so the
/// per-block ceiling is not the allocation bound. The running total is —
/// and it refuses by name *before* the oversized array is walked, which is
/// what keeps a ~1.3 MB pair of tables from asking for 4.29 × 10^9
/// `CatchHandler`s.
#[test]
fn v4_try_blocks_sharing_one_handler_array_are_refused_on_the_running_total() {
    // Two try blocks: the first names a one-handler array, the second the
    // array at 0x1C0 that declares the whole per-block ceiling. Each count
    // is legal on its own; their sum is one over the total.
    let mut image = Image::new(0x400);
    let mut at = image.bytes(0x100, &[0x10]); // TryBlockMap only
    image.u32(at, 0x180);
    at += 4;
    image.u32(at, 0); // no IP map
    let mut at = image.bytes(0x180, &varint(2));
    for array in [0x1A0u32, 0x1C0] {
        at = image.bytes(at, &varint(0));
        at = image.bytes(at, &varint(0));
        at = image.bytes(at, &varint(1));
        image.u32(at, array);
        at += 4;
    }
    // The first array: one handler, header 0 (no adjectives, no type, no
    // catch object) and its `dispOfHandler`.
    let mut first = image.bytes(0x1A0, &varint(1));
    first = image.bytes(first, &[0x00]);
    image.u32(first, 0x2100);
    // The second: the per-block ceiling exactly, so only the total refuses.
    image.bytes(0x1C0, &varint(MAX_CXX_EH_HANDLERS));
    let memory = memory_with(&image.0);
    let error = read_func_info4_typed(&memory, BASE, 0x100, 0x1000).unwrap_err();
    assert!(
        matches!(
            error,
            PeCxxEhError::AboveCeiling {
                what: "catch handlers (all try blocks)",
                count,
                cap,
                ..
            } if count == u64::from(MAX_CXX_EH_HANDLERS) + 1 && cap == MAX_CXX_EH_HANDLERS_TOTAL
        ),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("catch handlers (all try blocks)"),
        "{error}"
    );
    // The same image with the second array one handler shorter is under the
    // total and reads — so the refusal above is the budget, not the walk.
    image.bytes(0x1C0, &varint(MAX_CXX_EH_HANDLERS - 1));
    let memory = memory_with(&image.0);
    let error = read_func_info4_typed(&memory, BASE, 0x100, 0x1000).unwrap_err();
    assert!(
        !matches!(
            error,
            PeCxxEhError::AboveCeiling {
                what: "catch handlers (all try blocks)",
                ..
            }
        ),
        "one under the total must not be refused on the total: {error}"
    );
}

/// H2, the v3 half: the same shared-array shape in the uncompressed layout.
#[test]
fn v3_try_blocks_sharing_one_handler_array_are_refused_on_the_running_total() {
    let mut image = Image::new(0x400);
    image.u32(0x100, EH_MAGIC_NUMBER3);
    image.i32(0x104, 0); // maxState 0
    image.u32(0x108, 0); // dispUnwindMap
    image.u32(0x10C, 2); // nTryBlocks
    image.u32(0x110, 0x160); // dispTryBlockMap
    image.u32(0x114, 0); // nIPMapEntries
    image.u32(0x118, 0); // dispIPtoStateMap
    image.i32(0x11C, 0); // dispUwindHelp
    image.u32(0x120, 0); // dispESTypeList
    image.u32(0x124, 1); // EHFlags
    // Block 0: one catch, from the array at 0x1A0. Block 1: the per-block
    // ceiling, from the same array — legal apart, one over the total.
    for (block, n_catches) in [(0usize, 1u32), (1, MAX_CXX_EH_HANDLERS)] {
        let at = 0x160 + block * 20;
        image.i32(at, 0);
        image.i32(at + 4, 0);
        image.i32(at + 8, 1);
        image.u32(at + 12, n_catches);
        image.u32(at + 16, 0x1A0);
    }
    // The one handler block 0 reads: 20 bytes of zeros is a valid entry.
    let memory = memory_with(&image.0);
    let error = read_func_info3_typed(&memory, BASE, 0x100, Layout::X64Relative).unwrap_err();
    assert!(
        matches!(
            error,
            PeCxxEhError::AboveCeiling {
                what: "catch handlers (all try blocks)",
                count,
                ..
            } if count == u64::from(MAX_CXX_EH_HANDLERS) + 1
        ),
        "{error}"
    );
}

/// H2: every separated segment may name the same IP map, and the sum is
/// what is allocated.
#[test]
fn v4_segments_sharing_one_ip_map_are_refused_on_the_running_total() {
    let mut image = Image::new(0x400);
    // header: isSeparated; dispIPtoStateMap names the segment table.
    let at = image.bytes(0x100, &[0x02]);
    image.u32(at, 0x200);
    // Two segments: the first names a one-entry map, the second the map at
    // 0x260 that declares the whole per-map ceiling.
    let mut at = image.bytes(0x200, &varint(2));
    for (start, map) in [(0x1000u32, 0x240u32), (0x5000, 0x260)] {
        image.u32(at, start);
        image.u32(at + 4, map);
        at += 8;
    }
    let mut first = image.bytes(0x240, &varint(1));
    first = image.bytes(first, &varint(0)); // ip delta
    image.bytes(first, &varint(1)); // state + 1 == state 0
    image.bytes(0x260, &varint(MAX_CXX_EH_IP_ENTRIES));
    let memory = memory_with(&image.0);
    let error = read_func_info4_typed(&memory, BASE, 0x100, 0x1000).unwrap_err();
    assert!(
        matches!(
            error,
            PeCxxEhError::AboveCeiling {
                what: "IP-to-state entries (all segments)",
                count,
                cap,
                ..
            } if count == u64::from(MAX_CXX_EH_IP_ENTRIES) + 1 && cap == MAX_CXX_EH_IP_ENTRIES_TOTAL
        ),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("IP-to-state entries (all segments)"),
        "{error}"
    );
}

/// H1: two `__GSHandlerCheck_EH`-shaped bodies whose tail jumps name each
/// other. Before the wrap budget this recursed until the stack died — an
/// abort, from bytes in a section. Now it answers `None`, and the test
/// would hang (not fail) without the fix, which is why it is written with
/// bodies taken from the real table rather than from a sketch.
#[test]
fn two_gs_eh_bodies_naming_each_other_are_not_identified_and_do_not_recurse() {
    // The 14.51/14.52 `__GSHandlerCheck_EH` body, `??` filled in: the
    // `call __GSHandlerCheckCommon` (byte 37) and the tail
    // `jmp <wrapped handler>` (byte 84) are the two rel32s.
    const GS_EH: [u8; 88] = [
        0x40, 0x53, 0x55, 0x56, 0x57, 0x41, 0x56, 0x48, 0x83, 0xEC, 0x20, 0x49, 0x8B, 0x59, 0x38,
        0x48, 0x8B, 0xF2, 0x4D, 0x8B, 0xF0, 0x48, 0x8B, 0xE9, 0x49, 0x8B, 0xD1, 0x48, 0x8B, 0xCE,
        0x49, 0x8B, 0xF9, 0x4C, 0x8D, 0x43, 0x04, 0xE8, 0, 0, 0, 0, 0xF6, 0x45, 0x04, 0x66, 0xB8,
        0x00, 0x00, 0x00, 0x00, 0x0F, 0x95, 0xC0, 0xFF, 0xC0, 0x85, 0x43, 0x04, 0x74, 0x1B, 0x4C,
        0x8B, 0xCF, 0x4D, 0x8B, 0xC6, 0x48, 0x8B, 0xD6, 0x48, 0x8B, 0xCD, 0x48, 0x83, 0xC4, 0x20,
        0x41, 0x5E, 0x5F, 0x5E, 0x5D, 0x5B, 0xE9, 0, 0, 0, 0,
    ];
    const TAIL_REL32: usize = 84;
    let mut image = Image::new(0x400);
    // Body A at 0x100, body B at 0x200; each tail jump names the other.
    image.bytes(0x100, &GS_EH);
    image.bytes(0x200, &GS_EH);
    let jump_from = |at: usize| at + TAIL_REL32 + 4;
    image.i32(0x100 + TAIL_REL32, 0x200 - jump_from(0x100) as i32);
    image.i32(0x200 + TAIL_REL32, 0x100 - jump_from(0x200) as i32);
    let memory = memory_with(&image.0);
    // Both bodies match the shape; neither can say which handler it wraps,
    // because the one it names is itself a wrapper.
    assert_eq!(identify_handler_by_code(&memory, BASE, 0x100), None);
    assert_eq!(identify_handler_by_code(&memory, BASE, 0x200), None);
    // A body that wraps a real `__CxxFrameHandler3` is still identified —
    // the budget bounds the wrapping, it does not forbid it.
    let fh3 = [
        0x40, 0x53, 0x55, 0x56, 0x57, 0x48, 0x83, 0xEC, 0x48, 0x49, 0x8B, 0x59, 0x08, 0x49, 0x8B,
        0xF9, 0x49, 0x8B, 0xF0, 0x48, 0x89, 0x54, 0x24, 0x70, 0x48, 0x8B, 0xE9, 0xE8, 0, 0, 0, 0,
    ];
    image.bytes(0x300, &fh3);
    image.i32(0x100 + TAIL_REL32, 0x300 - jump_from(0x100) as i32);
    let memory = memory_with(&image.0);
    assert_eq!(
        identify_handler_by_code(&memory, BASE, 0x100),
        Some(HandlerKind::GsHandlerCheckEh)
    );
}

/// L1: a v4 `dispCatchObj` above `i32::MAX` is refused by name rather than
/// wrapped into a negative displacement.
#[test]
fn a_v4_catch_object_displacement_above_i32_max_is_refused() {
    let mut image = Image::new(0x400);
    let mut at = image.bytes(0x100, &[0x10]); // TryBlockMap only
    image.u32(at, 0x180);
    at += 4;
    image.u32(at, 0);
    let mut at = image.bytes(0x180, &varint(1));
    at = image.bytes(at, &varint(0));
    at = image.bytes(at, &varint(0));
    at = image.bytes(at, &varint(1));
    image.u32(at, 0x1A0);
    // One handler with `dispCatchObj` present and absurd.
    let mut at = image.bytes(0x1A0, &varint(1));
    at = image.bytes(at, &[0x04]); // dispCatchObj only
    at = image.bytes(at, &varint(0x8000_0000));
    image.u32(at, 0x2100);
    let memory = memory_with(&image.0);
    let error = read_func_info4_typed(&memory, BASE, 0x100, 0x1000).unwrap_err();
    assert!(
        matches!(
            error,
            PeCxxEhError::ValueOutOfRange {
                what: "dispCatchObj",
                ..
            }
        ),
        "{error}"
    );
}

/// L2: `dispESTypeList` is read — and is `Some` — when the magic says the
/// field is valid and the image names one.
#[test]
fn a_v3_es_type_list_is_read_when_the_magic_says_it_is_valid() {
    let mut image = v3_image(EH_MAGIC_NUMBER2);
    image.u32(0x120, 0x4000); // dispESTypeList
    let memory = memory_with(&image.0);
    let v3 = read_func_info3(&memory, BASE, 0x100, Layout::X64Relative).unwrap();
    assert_eq!(v3.magic, EH_MAGIC_NUMBER2);
    assert_eq!(v3.es_type_list_rva, Some(0x4000));
    // Magic 1 has no such field: the same bytes say nothing.
    let mut image = v3_image(EH_MAGIC_NUMBER1);
    image.u32(0x120, 0x4000);
    let memory = memory_with(&image.0);
    let v3 = read_func_info3(&memory, BASE, 0x100, Layout::X64Relative).unwrap();
    assert_eq!(v3.es_type_list_rva, None);
    // And a zero list is `None` rather than `Some(0)`.
    let mut image = v3_image(EH_MAGIC_NUMBER3);
    image.u32(0x120, 0);
    let memory = memory_with(&image.0);
    let v3 = read_func_info3(&memory, BASE, 0x100, Layout::X64Relative).unwrap();
    assert_eq!(v3.es_type_list_rva, None);
}

/// L3: `X86EhThunk` is constructible by a consumer, like its siblings.
#[test]
fn an_x86_thunk_can_be_built_by_a_consumer() {
    let thunk = rdex::pe_cxx_eh::X86EhThunk::new(0x1000_50B8, 0x50B8, 0x3D68, 17);
    assert_eq!(thunk.func_info_rva, 0x50B8);
    assert_eq!(thunk.mov_offset, 17);
}

/// A memory that counts the reads made through it (task X86-SMALLPERF).
struct CountingReads {
    inner: OwnedMemory,
    reads: std::cell::Cell<usize>,
}

impl MemoryTrait for CountingReads {
    fn find_region(&self, addr: u64) -> Option<remu64::memory::MemoryRegionRef<'_>> {
        self.inner.find_region(addr)
    }
    fn find_region_mut(&mut self, addr: u64) -> Option<remu64::memory::MemoryRegionMut<'_>> {
        self.inner.find_region_mut(addr)
    }
    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        self.inner.permissions(addr)
    }
    fn read(&self, addr: u64, buf: &mut [u8]) -> remu64::Result<()> {
        self.reads.set(self.reads.get() + 1);
        self.inner.read(addr, buf)
    }
    fn map(&mut self, addr: u64, size: usize, perms: Permission) -> remu64::Result<()> {
        self.inner.map(addr, size, perms)
    }
    fn unmap(&mut self, addr: u64, size: usize) -> remu64::Result<()> {
        self.inner.unmap(addr, size)
    }
    fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> remu64::Result<()> {
        self.inner.protect(addr, size, perms)
    }
}

/// The thunk reader as it was: the window byte by byte, up to the first
/// unreadable byte. The oracle of the one-read window below.
fn x86_eh_thunk_bytewise(
    memory: &dyn MemoryTrait,
    base: u64,
    rva: u32,
) -> Option<(u32, u32, u32, usize)> {
    let address = base.checked_add(u64::from(rva))?;
    let mut bytes = Vec::new();
    while bytes.len() < rdex::pe_cxx_eh::MAX_X86_EH_THUNK_BYTES {
        match memory.read_u8(address.checked_add(bytes.len() as u64)?) {
            Ok(byte) => bytes.push(byte),
            Err(_) => break,
        }
    }
    for offset in 0..bytes.len().saturating_sub(9) {
        if bytes[offset] != 0xB8 || bytes[offset + 5] != 0xE9 {
            continue;
        }
        let imm = u32::from_le_bytes(bytes[offset + 1..offset + 5].try_into().ok()?);
        let Some(func_info_rva) = u64::from(imm)
            .checked_sub(base)
            .and_then(|r| u32::try_from(r).ok())
        else {
            continue;
        };
        let disp = i32::from_le_bytes(bytes[offset + 6..offset + 10].try_into().ok()?);
        let target = u32::try_from(i64::from(rva) + offset as i64 + 10 + i64::from(disp)).ok()?;
        return Some((imm, func_info_rva, target, offset));
    }
    None
}

#[test]
fn an_x86_eh_thunk_window_is_one_read_where_all_of_it_is_mapped() {
    // X86-SMALLPERF: x86 discovery asks for a thunk at every relocated
    // pointer into code; 64 one-byte reads were 5 % of its time on small
    // console EXEs. A window wholly inside mapped memory takes one read.
    let mut image = Image::new(0x400);
    let at = image.bytes(0x100, &[0x90, 0x90, 0xB8]);
    image.u32(at, (X86_BASE + 0x50B8) as u32);
    image.bytes(at + 4, &[0xE9, 0x10, 0, 0, 0]);
    let memory = CountingReads {
        inner: memory_at(X86_BASE, &image.0),
        reads: std::cell::Cell::new(0),
    };
    let thunk = x86_eh_thunk(&memory, X86_BASE, 0x100).expect("a thunk");
    assert_eq!((thunk.func_info_rva, thunk.mov_offset), (0x50B8, 2));
    assert_eq!(memory.reads.get(), 1, "reads made for one 64-byte window");
}

#[test]
fn an_x86_eh_thunk_window_that_leaves_mapped_memory_reads_what_the_bytes_did() {
    // The window is cut at the first unreadable byte, exactly as a byte-by-byte
    // read cuts it: a thunk whose jump ends at the last mapped byte is found,
    // one a byte further is not, at every offset near the end of the mapping.
    for tail in 0..80usize {
        let mut image = vec![0xCCu8; 0x1_0000];
        let at = 0x1_0000 - tail.min(0x1_0000);
        let shape = [0xB8, 0xB8, 0x50, 0x00, 0x10, 0xE9, 0xF0, 0xFF, 0xFF, 0xFF];
        for (i, &b) in shape.iter().enumerate() {
            if at + i < image.len() {
                image[at + i] = b;
            }
        }
        let memory = memory_at(X86_BASE, &image);
        for rva in [at.saturating_sub(7), at.saturating_sub(1), at] {
            let rva = rva as u32;
            let got = x86_eh_thunk(&memory, X86_BASE, rva).map(|t| {
                (
                    t.func_info_va,
                    t.func_info_rva,
                    t.jump_target_rva,
                    t.mov_offset,
                )
            });
            assert_eq!(
                got,
                x86_eh_thunk_bytewise(&memory, X86_BASE, rva),
                "tail {tail}, rva {rva:#x}"
            );
        }
    }
    // The window whose end passes the top of the address space is
    // `a_window_at_the_top_of_the_address_space_is_read_byte_by_byte`, over
    // memory that is mapped there (task X86-L1B-L3).
}

/// Every `read` asked of `inner`, its address and length, in order, with
/// whether it succeeded: what tells the one-read window from the byte loop.
struct RecordedReads<'a> {
    inner: &'a dyn MemoryTrait,
    reads: std::cell::RefCell<Vec<(u64, usize, bool)>>,
}

impl<'a> RecordedReads<'a> {
    fn new(inner: &'a dyn MemoryTrait) -> Self {
        RecordedReads {
            inner,
            reads: std::cell::RefCell::new(Vec::new()),
        }
    }

    fn take(&self) -> Vec<(u64, usize, bool)> {
        std::mem::take(&mut *self.reads.borrow_mut())
    }
}

impl MemoryTrait for RecordedReads<'_> {
    fn find_region(&self, addr: u64) -> Option<remu64::memory::MemoryRegionRef<'_>> {
        self.inner.find_region(addr)
    }
    fn find_region_mut(&mut self, _addr: u64) -> Option<remu64::memory::MemoryRegionMut<'_>> {
        None
    }
    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        self.inner.permissions(addr)
    }
    fn read(&self, addr: u64, buf: &mut [u8]) -> remu64::Result<()> {
        let result = self.inner.read(addr, buf);
        self.reads
            .borrow_mut()
            .push((addr, buf.len(), result.is_ok()));
        result
    }
    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument(
            "a borrowed view".into(),
        ))
    }
    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument(
            "a borrowed view".into(),
        ))
    }
    fn protect(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument(
            "a borrowed view".into(),
        ))
    }
}

/// The fields [`x86_eh_thunk_bytewise`] answers with.
fn thunk_fields(memory: &dyn MemoryTrait, base: u64, rva: u32) -> Option<(u32, u32, u32, usize)> {
    x86_eh_thunk(memory, base, rva).map(|t| {
        (
            t.func_info_va,
            t.func_info_rva,
            t.jump_target_rva,
            t.mov_offset,
        )
    })
}

/// Where `.text`'s file bytes end and its zero fill starts: `.text` is
/// [`pe_fixture::TEXT_RVA`] with 0x1000 file bytes and a VirtualSize of
/// 0x2000, so its second page is zero fill, in the file and in the memory
/// it is read back from.
const ZERO_FILL_EDGE: u32 = 0x2000;
/// The page of `.data` the memory the image is read back from does not
/// hold: `.data` is 0x3000..0x6000.
const ABSENT_EDGE: u32 = 0x4000;
/// `SizeOfImage`, the end of `.data`.
const SIZE_OF_IMAGE_EDGE: u32 = 0x6000;

/// The memory type x86 discovery reads thunks through, `ImageMemory`, of a
/// PE32 at [`X86_BASE`] with `shape` written at `at` (bytes outside the
/// file bytes dropped): loaded from the file, or, `read_back`, read back
/// out of guest memory that lost the page at [`ABSENT_EDGE`]. Its regions
/// stop at `.text`'s zero fill and at `SizeOfImage`, and, read back, at
/// the page the memory did not hold.
fn image_with_edges(at: u32, shape: &[u8], read_back: bool) -> rdex::PeImage {
    use pe_fixture::*;
    let mut text = vec![0xCCu8; (ZERO_FILL_EDGE - TEXT_RVA) as usize];
    let mut data = vec![0xCCu8; (SIZE_OF_IMAGE_EDGE - DATA_RVA) as usize];
    for (i, &b) in shape.iter().enumerate() {
        let rva = at as usize + i;
        if let Some(slot) = rva
            .checked_sub(TEXT_RVA as usize)
            .and_then(|o| text.get_mut(o))
        {
            *slot = b;
        } else if let Some(slot) = rva
            .checked_sub(DATA_RVA as usize)
            .and_then(|o| data.get_mut(o))
        {
            *slot = b;
        }
    }
    let mut text = Section::text(text);
    text.virtual_size = 0x2000;
    let file = Fixture::x86()
        .section(text)
        .section(Section::data(data))
        .size_of_image(SIZE_OF_IMAGE_EDGE)
        .build();
    let loaded = rdex::PeImage::load(&file).expect("the fixture loads");
    if !read_back {
        return loaded;
    }
    let mut memory = OwnedMemory::new();
    loaded.map_into(&mut memory).expect("map");
    memory
        .unmap(X86_BASE + u64::from(ABSENT_EDGE), 0x1000)
        .expect("unmap");
    rdex::PeImage::from_mapped_memory(&memory, X86_BASE).expect("read back")
}

#[test]
fn an_x86_eh_thunk_window_over_the_image_memory_reads_what_the_bytes_did() {
    // Task X86-L1B-L3 (adversarial review C, LOW-3): the one-read window
    // against the byte loop over the memory production passes,
    // `ImageMemory`, loaded from a file and read back out of guest memory.
    // Its regions stop where `.text`'s file bytes give way to zero fill, at
    // `SizeOfImage`, and, read back, at a page the memory did not hold. The
    // thunk's `jmp rel32` is `+0x10`, so its last three bytes are zeros: at
    // the zero fill they are completed, and from six bytes before it a
    // `jmp +0` is; at a page not held and at `SizeOfImage` a thunk is found
    // exactly when all ten bytes lie before the edge.
    let shape = [0xB8, 0xB8, 0x50, 0x00, 0x10, 0xE9, 0x10, 0x00, 0x00, 0x00];
    for read_back in [false, true] {
        // Edge, the first tail whose thunk is found, and its `rel32`. Loaded
        // from the file, the page at ABSENT_EDGE is held: no edge there.
        let edges = [
            (ZERO_FILL_EDGE, 6, 0),
            (ABSENT_EDGE, if read_back { 10 } else { 0 }, 0x10),
            (SIZE_OF_IMAGE_EDGE, 10, 0x10),
        ];
        for (edge, first_found, disp) in edges {
            let mut found = None;
            for tail in 0..24u32 {
                let at = edge - tail;
                let image = image_with_edges(at, &shape, read_back);
                let memory = image.as_memory();
                let base = image.base();
                assert_eq!(base, X86_BASE);
                // The edges are region edges of this memory.
                let region_end = |rva: u32| {
                    memory
                        .find_region(base + u64::from(rva))
                        .map(|r| r.address + r.data.len() as u64 - base)
                };
                assert_eq!(region_end(ZERO_FILL_EDGE - 1), Some(0x2000));
                assert!(memory.read_u8(base + u64::from(ZERO_FILL_EDGE)).is_ok());
                assert_eq!(
                    memory.read_u8(base + u64::from(ABSENT_EDGE)).is_err(),
                    read_back
                );
                assert!(memory.read_u8(base + u64::from(ABSENT_EDGE) - 1).is_ok());
                assert!(
                    memory
                        .read_u8(base + u64::from(ABSENT_EDGE) + 0x1000)
                        .is_ok()
                );
                assert!(
                    memory
                        .read_u8(base + u64::from(SIZE_OF_IMAGE_EDGE) - 1)
                        .is_ok()
                );
                assert!(
                    memory
                        .read_u8(base + u64::from(SIZE_OF_IMAGE_EDGE))
                        .is_err()
                );
                for rva in [at - 7, at - 1, at] {
                    assert_eq!(
                        thunk_fields(&memory, base, rva),
                        x86_eh_thunk_bytewise(&memory, base, rva),
                        "read back {read_back}, edge {edge:#x}, tail {tail}, rva {rva:#x}"
                    );
                }
                let got = thunk_fields(&memory, base, at);
                if found.is_none() && got.is_some() {
                    assert_eq!(
                        got,
                        Some((0x1000_50B8, 0x50B8, at + 10 + disp, 0)),
                        "read back {read_back}, edge {edge:#x}, tail {tail}"
                    );
                    found = Some(tail);
                }
            }
            assert_eq!(
                found,
                Some(first_found),
                "read back {read_back}, edge {edge:#x}: the first tail whose thunk is found"
            );
        }
        // A window wholly inside the image that crosses into the zero fill
        // is one read of all 64 bytes.
        let rva = ZERO_FILL_EDGE - 10;
        let image = image_with_edges(rva, &shape, read_back);
        let memory = image.as_memory();
        let recorded = RecordedReads::new(&memory);
        assert!(thunk_fields(&recorded, X86_BASE, rva).is_some());
        assert_eq!(
            recorded.take(),
            vec![(X86_BASE + u64::from(rva), 64, true)],
            "read back {read_back}: a window crossing into zero fill"
        );
    }
    // One that crosses into the page that is not held falls back to the
    // byte loop, which stops at that page.
    let rva = ABSENT_EDGE - 10;
    let image = image_with_edges(rva, &shape, true);
    let memory = image.as_memory();
    let recorded = RecordedReads::new(&memory);
    assert!(thunk_fields(&recorded, X86_BASE, rva).is_some());
    let address = X86_BASE + u64::from(rva);
    let mut expected = vec![(address, 64, false)];
    expected.extend((0..=10).map(|i| (address + i, 1, i < 10)));
    assert_eq!(
        recorded.take(),
        expected,
        "a window crossing into an absent page"
    );
}

#[test]
fn a_window_at_the_top_of_the_address_space_is_read_byte_by_byte() {
    // Task X86-L1B-L3 (adversarial review C, LOW-3): the window whose end
    // passes the top of the address space (`pe_cxx_eh.rs`, the
    // `checked_add` guard before the one read) is read byte by byte, as the
    // byte loop reads it, and no read is asked that passes the top. The
    // memory is mapped there: an image at 0xFFFF_FFFF_FFFF_0000 whose
    // SizeOfImage, 0xFFFF, ends at the last address (one that passes it is
    // refused at load), so `ImageMemory` answers up to the last address and
    // not at it. No thunk can be found this high (its
    // `imm32` would have to lie above the base), so what is held to the
    // byte loop is the reads.
    use pe_fixture::*;
    const TOP_BASE: u64 = 0xFFFF_FFFF_FFFF_0000;
    let file = Fixture::x64()
        .image_base(TOP_BASE)
        .section(Section::text(vec![0xB8; 0x200]))
        .section(Section::data(vec![0xB8; 0x2000]))
        .size_of_image(0xFFFF)
        .build();
    let (image, _) = rdex::PeImage::load_lenient(&file).expect("the lenient loader maps it");
    assert_eq!(image.base(), TOP_BASE);
    let memory = image.as_memory();
    let rva = 0xFFF8u32;
    let address = TOP_BASE + u64::from(rva);
    assert_eq!(address, u64::MAX - 7);
    assert!(address.checked_add(64).is_none(), "the overflow branch");
    let recorded = RecordedReads::new(&memory);
    assert_eq!(thunk_fields(&recorded, TOP_BASE, rva), None);
    let reads = recorded.take();
    assert_eq!(x86_eh_thunk_bytewise(&recorded, TOP_BASE, rva), None);
    let bytewise = recorded.take();
    let expected: Vec<_> = (0..8).map(|i| (address + i, 1, i < 7)).collect();
    assert_eq!(bytewise, expected, "the byte loop's reads");
    assert_eq!(reads, bytewise, "the window's reads are the byte loop's");
}
