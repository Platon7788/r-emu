//! X86-NOCF-D2 rules (b) and (c) on images a compiler built, without a
//! Guard CF table (the class those rules exist for). The sources are
//! `tests/cxx_fixture/src/nocf_catch.cpp` (one try/catch, MSVC x86 `/O2 /MD
//! /EHsc`) and `nocf_except.c` (one `__try/__except`, clang-cl x86 `/Od`),
//! built at test time by `cxx_fixture` and cached there. A host without the
//! compiler skips; with `RDEX_REQUIRE_CXX_FIXTURES=1` the skip is a failure.
//!
//! The addresses the assertions name are read from the image's own metadata
//! by rdex's public readers and by plain bytes, never from the map under
//! test:
//! - (b) the catch handler's FuncInfo, read from the registration thunk, and
//!   the `mov eax,imm32; ret` that ends the handler: its immediate is the
//!   parent's continuation. The map has no start and no candidate there.
//! - (c) a scope funclet whose table's first record is the header-less form
//!   (enclosing level -1 at the table's first byte): its handler field is
//!   the refused address, and its filter field names a start.

mod cxx_fixture;

use cxx_fixture::Target;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};
use rdex::function_map::{CandidateReason, FunctionMap};
use rdex::pe_image::PeImage;

const STRICT: &str = "RDEX_REQUIRE_CXX_FIXTURES";

fn build(source: &str, target: Target) -> Option<PeImage> {
    match cxx_fixture::build(source, target) {
        Ok(built) => Some(PeImage::load(&built.bytes()).expect("the fixture loads")),
        Err(skip) => {
            skip.require(STRICT);
            None
        }
    }
}

fn word(image: &PeImage, rva: u32) -> Option<u32> {
    image
        .image()
        .read_array::<4>(rva as usize)
        .map(u32::from_le_bytes)
}

fn rva(image: &PeImage, va: u32) -> Option<u32> {
    u64::from(va)
        .checked_sub(image.base())
        .and_then(|n| u32::try_from(n).ok())
}

/// The continuation each catch handler of `image` returns: the immediate of
/// the first `mov eax,imm32` followed by `ret` within 256 bytes of the
/// handler.
fn continuations(image: &PeImage) -> Vec<(u32, u32)> {
    let memory = image.as_memory();
    let mut out = Vec::new();
    for section in image
        .sections()
        .iter()
        .filter(|s| s.characteristics & 0x2000_0000 != 0)
    {
        for at in section.rva..section.rva + section.virtual_size {
            let Some(thunk) = rdex::pe_cxx_eh::x86_eh_thunk(&memory, image.base(), at) else {
                continue;
            };
            let Ok(info) = rdex::pe_cxx_eh::read_func_info3(
                &memory,
                image.base(),
                thunk.func_info_rva,
                rdex::pe_cxx_eh::Layout::X86Absolute,
            ) else {
                continue;
            };
            for handler in info.try_blocks.iter().flat_map(|t| &t.handlers) {
                let start = handler.handler_rva;
                let Some(bytes) = image.image().get(start as usize..start as usize + 256) else {
                    continue;
                };
                let mut decoder = Decoder::with_ip(
                    32,
                    &bytes,
                    image.base() + u64::from(start),
                    DecoderOptions::NONE,
                );
                let mut previous = None;
                while decoder.can_decode() {
                    let i = decoder.decode();
                    if i.flow_control() == FlowControl::Return
                        && let Some(value) = previous
                    {
                        out.push((start, value));
                        break;
                    }
                    previous = (i.mnemonic() == Mnemonic::Mov
                        && i.op0_kind() == OpKind::Register
                        && i.op0_register() == Register::EAX
                        && i.op1_kind() == OpKind::Immediate32)
                        .then(|| rva(image, i.immediate32()))
                        .flatten();
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The build has no Guard CF table: nothing is refused for its absence
/// from one (`llvm-readobj --coff-load-config` gives a function count of 0
/// for both builds, measured with MSVC 14.51 and LLVM 22.1.8).
fn no_guard_table(map: &FunctionMap) {
    assert!(
        map.candidates()
            .iter()
            .all(|c| c.reason != CandidateReason::NotInGuardTable),
        "the fixture was built with a Guard CF table"
    );
}

#[test]
fn a_catch_continuation_is_no_start_without_a_guard_table() {
    let target = Target::MSVC_X86
        .optimized()
        .with_flags(&["/guard:cf-"], &["/GUARD:NO"]);
    let Some(image) = build("nocf_catch.cpp", target) else {
        return;
    };
    let found = continuations(&image);
    assert!(!found.is_empty(), "no catch handler returns a continuation");
    let map = FunctionMap::of(&image, None);
    no_guard_table(&map);
    for (handler, continuation) in found {
        assert!(
            map.function_starting_at(continuation).is_none(),
            "the continuation {continuation:#x} of the catch at {handler:#x} is a start"
        );
        assert!(
            map.candidates().iter().all(|c| c.start != continuation),
            "the continuation {continuation:#x} of the catch at {handler:#x} was proposed: {:?}",
            map.candidates().iter().find(|c| c.start == continuation)
        );
    }
}

#[test]
fn an_eh3_handler_is_a_scope_funclet_and_its_filter_a_start() {
    let target = Target::CLANG_CL_X86.with_flags(&["/guard:cf-"], &["/GUARD:NO"]);
    let Some(image) = build("nocf_except.c", target) else {
        return;
    };
    let map = FunctionMap::of(&image, None);
    no_guard_table(&map);
    let mut checked = 0;
    for c in map.candidates() {
        let CandidateReason::ScopeFunclet { owner: table } = c.reason else {
            continue;
        };
        if word(&image, table) != Some(u32::MAX)
            || word(&image, table + 8).and_then(|va| rva(&image, va)) != Some(c.start)
        {
            continue;
        }
        assert!(map.function_starting_at(c.start).is_none());
        let filter = word(&image, table + 4).and_then(|va| rva(&image, va));
        let filter = filter.expect("the __except record has a filter");
        assert!(
            map.function_starting_at(filter).is_some(),
            "the filter {filter:#x} of the table at {table:#x} is not a start"
        );
        checked += 1;
    }
    assert!(
        checked > 0,
        "no header-less scope record's handler is a scope funclet: {:?}",
        map.candidates()
    );
}
