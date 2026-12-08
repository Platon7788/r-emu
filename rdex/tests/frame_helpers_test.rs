//! The x86 functions that set up and take down their caller's exception
//! frame, in programs of this host's compiler.
#![cfg(windows)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rdex::crt_helpers::{
    CrtHelperOptions, CxxContext, FrameEffect, FrameHandler, crt_helpers, x64_cxx_func_info_in,
    x86_cxx_frame_in, x86_cxx_frame_with,
};
use rdex::function_map::FunctionMap;
use rdex::parsed_image::ParsedImage;
use rdex::pe_cxx_eh::{
    CaughtType, CaughtTypeGap, Continuations, CxxFuncInfo, EH_MAGIC_NUMBER3, FI_EHS_FLAG,
    FuncletExit, HandlerTargetKind, NoReturnBasis, PrologForm, RecordAt, RecordBase, RecordGap,
    RecordPlace, TargetGap, UnwindAction, UnwindFuncletKind, x86_cxx_frame,
};
use rdex::pe_exception::{chain_parent, read_pe_exception_directory};
use rdex::pe_exports::{PeExportTarget, read_pe_exports};
use rdex::pe_image::PeImage;
use rdex::pe_imports::ImportName;
use rdex::pe_relocations::relocation_blocks_typed;
use rdex::process_trait::ModuleInfo;
use remu64::memory::Permission;

/// The program, and its symbols by name.
fn program(name: &str, options: &[&str], link: &[&str]) -> (PeImage, BTreeMap<String, u32>) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("frame-helpers");
    std::fs::create_dir_all(&dir).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/frame_helpers/frames.cpp");
    let output = cc::windows_registry::find_tool("i686-pc-windows-msvc", "cl.exe")
        .expect("cl.exe")
        .to_command()
        .current_dir(&dir)
        .args(["/nologo", "/W3", "/EHsc", "/MT"])
        .args(options)
        .args([format!("/Fe{name}.exe"), format!("/Fo{name}.obj")])
        .arg(source)
        .args(["/link", &format!("/MAP:{name}.map"), "/INCREMENTAL:NO"])
        .args(link)
        .args(EXPORTED.map(|symbol| format!("/EXPORT:{symbol}")))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    let map = std::fs::read_to_string(dir.join(format!("{name}.map"))).unwrap();
    let symbols = map
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace().skip(1);
            let name = words.next()?.to_string();
            let va = u32::from_str_radix(words.next()?, 16).ok()?;
            Some((name, va.checked_sub(0x40_0000)?))
        })
        .collect();
    let file = std::fs::read(dir.join(format!("{name}.exe"))).unwrap();
    (PeImage::load(&file).unwrap(), symbols)
}

const EXPORTED: [&str; 18] = [
    "_SEH_prolog4",
    "_SEH_prolog4_GS",
    "_SEH_epilog4",
    "_SEH_epilog4_GS",
    "_EH_prolog3",
    "_EH_prolog3_catch",
    "_EH_prolog3_GS",
    "_EH_prolog3_catch_GS",
    "_EH_epilog3",
    "_EH_epilog3_GS",
    "_EH_epilog3_catch_GS",
    "_EH_prolog",
    "_EH_prolog3_align",
    "_EH_prolog3_catch_align",
    "_EH_prolog3_GS_align",
    "_EH_prolog3_catch_GS_align",
    "_EH_epilog3_align",
    "_EH_epilog3_GS_align",
];

#[test]
fn the_frame_helpers_of_a_static_program_are_found_without_names() {
    // Protected modules often have their data, the stack cookie with it, in
    // the section of the code.
    check("small", &[]);
    check("merged", &["/MERGE:.data=.text"]);
}

fn check(name: &str, link: &[&str]) {
    let (image, symbols) = program(name, &["/O1"], link);
    let parsed = ParsedImage::new(&image);
    let map = FunctionMap::of_parsed(&parsed, None);
    let options = CrtHelperOptions::new().ignore_image_names(true);
    let all = crt_helpers(&parsed, &map, &options).unwrap();
    let found: BTreeMap<u32, &FrameEffect> =
        all.frames.iter().map(|h| (h.rva, &h.effect)).collect();
    assert_eq!(found.len(), all.frames.len());

    // ebx, esi and edi, above the stack pointer.
    let registers = vec![(3, 12), (6, 8), (7, 4)];
    let handler = symbols["__except_handler4"];
    for name in EXPORTED {
        let Some(effect) = found.get(&symbols[&format!("_{name}")]) else {
            // The frames aligned beyond the stack's own alignment.
            assert!(name.ends_with("_align"), "{name}");
            continue;
        };
        match effect {
            FrameEffect::Leave { restored, .. } => {
                assert!(name.contains("epilog"), "{name}");
                assert_eq!(*restored, registers, "{name}");
            }
            FrameEffect::Enter(entry) => {
                let is = (
                    entry.ebp,
                    entry.esp,
                    entry.locals,
                    entry.scope_table,
                    entry.record,
                );
                let wanted = match name {
                    "_EH_prolog" => (-4, -16, None, None, -12),
                    _ if name.starts_with("_SEH_prolog4") => (4, -28, Some(1), Some(0), -16),
                    _ => (0, -28, Some(0), None, -12),
                };
                assert_eq!(is, wanted, "{name}");
                if name.starts_with("_SEH_prolog4") {
                    assert_eq!(entry.handler, FrameHandler::Function { rva: handler });
                } else {
                    assert_eq!(entry.handler, FrameHandler::Register(0), "{name}");
                }
                let none = name == "_EH_prolog";
                assert_eq!(entry.saved, if none { vec![] } else { registers.clone() });
            }
            other => panic!("{name}: {other:?}"),
        }
    }
    // Nothing else of the program is taken for one.
    let others: Vec<_> = found
        .keys()
        .filter(|rva| {
            !EXPORTED
                .iter()
                .any(|name| symbols[&format!("_{name}")] == **rva)
        })
        .collect();
    assert!(others.is_empty(), "{others:x?}");
}

/// Whether the function at `rva` stores a state at `[ebp + disp]` within its first
/// instructions: what the record's place says, seen from the code that keeps it.
fn stores_state(image: &PeImage, rva: u32, disp: i32) -> bool {
    use iced_x86::{Code, Decoder, DecoderOptions, Register};
    let at = rva as usize;
    let code = image
        .image()
        .get(at..at + 0x800)
        .expect("the function is in the image");
    let mut decoder = Decoder::with_ip(32, &code, rva.into(), DecoderOptions::NONE);
    decoder.iter().take(200).any(|instruction| {
        matches!(instruction.code(), Code::Mov_rm32_imm32)
            && instruction.memory_base() == Register::EBP
            && instruction.memory_index() == Register::None
            && instruction.memory_displacement32() as i32 == disp
    })
}

/// Where each function's exception record is: read from an inline prologue, or from
/// the helper that builds it as rdex measured that helper, and never guessed.
#[test]
fn a_frame_says_where_its_record_is() {
    let functions = [
        "?catches@@YAHPBD@Z",
        "?destroys@@YAHPBD@Z",
        "?forks@@YAHPBD@Z",
        // These two read `fs:[0]` before the record's pushes at `/O2`.
        "?branch_state@@YAHPBDH@Z",
        "?loops@@YAHPBDH@Z",
    ];
    let mut forms = BTreeSet::new();
    for options in [&["/O1"][..], &["/O2"], &["/Od"], &["/O2", "/GS-", "/Oy-"]] {
        let name = format!("record{}", options.concat().replace('/', ""));
        let (image, symbols) = program(&name, options, &[]);
        let parsed = ParsedImage::new(&image);
        let map = FunctionMap::of_parsed(&parsed, None);
        let helper_options = CrtHelperOptions::new().ignore_image_names(true);
        let helpers = crt_helpers(&parsed, &map, &helper_options).unwrap();
        for function in functions {
            let rva = symbols[function];
            let alone = x86_cxx_frame(&image, rva).unwrap().unwrap();
            let joined = x86_cxx_frame_with(&image, rva, Some(&helpers))
                .unwrap()
                .unwrap();
            let what = format!("{options:?} {function}: {:x?}", joined.prolog);
            let RecordAt::Known(place) = joined.prolog.record else {
                panic!("{what}");
            };
            assert!(stores_state(&image, rva, place.state_disp), "{what}");
            assert_eq!(
                (place.handler_disp, place.state_disp),
                (place.next_disp + 4, place.next_disp + 8)
            );
            match joined.prolog.form {
                PrologForm::Inline => {
                    assert_eq!(alone, joined, "{what}");
                    assert_eq!(
                        place,
                        RecordPlace::starting_at(RecordBase::Ebp, -0xC),
                        "{what}"
                    );
                }
                PrologForm::Helper { rva: helper, .. } => {
                    assert!(helpers.frames.iter().any(|h| h.rva == helper), "{what}");
                    let not_joined = matches!(
                        alone.prolog.record,
                        RecordAt::Unknown {
                            reason: RecordGap::HelperNotJoined,
                            ..
                        }
                    );
                    assert!(not_joined, "{what}");
                    let without = x86_cxx_frame_with(&image, rva, None).unwrap().unwrap();
                    assert_eq!(without, alone);
                }
                other => panic!("{what}: {other:?}"),
            }
            forms.insert(matches!(joined.prolog.form, PrologForm::Inline));
        }
    }
    assert_eq!(forms.len(), 2, "both forms are seen");
}

/// The handler's thunk jumps to the C runtime's frame handler: its forwarder body in a
/// static program, followed through an incremental link's hops, and its import in one
/// that takes the runtime from a library.
/// A function that keeps no frame pointer builds its record with pushes, and says where
/// it is from `ESP` at entry: the shapes of a protected game module's, written over this
/// compiler's `push ebp; mov ebp, esp` prologue.
#[test]
fn a_frame_without_a_frame_pointer_says_where_its_record_is() {
    let catches = "?catches@@YAHPBD@Z";
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("frame-helpers");
    let (image, symbols) = program("fpoO2", &["/O2"], &[]);
    let bytes = std::fs::read(dir.join("fpoO2.exe")).unwrap();
    let rva = symbols[catches];
    let own: Vec<u8> = image
        .image()
        .get(rva as usize..rva as usize + 17)
        .unwrap()
        .to_vec();
    // push ebp; mov ebp, esp; push -1; push handler; mov eax, fs:[0]; push eax
    assert_eq!(own[..5], [0x55, 0x8B, 0xEC, 0x6A, 0xFF], "{own:02x?}");
    assert_eq!(own[10..], [0x64, 0xA1, 0, 0, 0, 0, 0x50], "{own:02x?}");
    let handler = &own[5..10];
    let place = |code: Vec<u8>| {
        assert_eq!(code.len(), own.len());
        let image = patched(&bytes, &own, &code);
        x86_cxx_frame(&image, rva).unwrap().unwrap().prolog
    };
    let entry = RecordAt::Known(RecordPlace::starting_at(RecordBase::EntryEsp, -0xC));

    // push -1; push handler; mov eax, fs:[0]; push eax
    let pushes_first = [&[0x90, 0x90, 0x90, 0x6A, 0xFF][..], handler, &own[10..]].concat();
    let prolog = place(pushes_first);
    assert_eq!(prolog.form, PrologForm::Inline);
    assert_eq!(prolog.record, entry, "{prolog:x?}");

    // mov eax, fs:[0]; push -1; push handler; push eax
    let list_first = [
        &[0x64, 0xA1, 0, 0, 0, 0, 0x6A, 0xFF][..],
        handler,
        &[0x50, 0x90, 0x90, 0x90],
    ]
    .concat();
    assert_eq!(place(list_first).record, entry);

    // A pushed register before the record moves it four bytes down.
    let saved = [&[0x56, 0x90, 0x90, 0x6A, 0xFF][..], handler, &own[10..]].concat();
    let moved = RecordAt::Known(RecordPlace::starting_at(RecordBase::EntryEsp, -0x10));
    assert_eq!(place(saved).record, moved);

    // `and esp, -8` moves `ESP` by what the code cannot tell.
    let aligned = [&[0x83, 0xE4, 0xF8, 0x6A, 0xFF][..], handler, &own[10..]].concat();
    let record = place(aligned).record;
    let unknown = matches!(
        record,
        RecordAt::Unknown {
            reason: RecordGap::Unrecognized,
            ..
        }
    );
    assert!(unknown, "{record:x?}");
}

#[test]
fn a_frame_says_what_its_handler_jumps_to() {
    let catches = "?catches@@YAHPBD@Z";
    let builds: [(&str, &[&str], &[&str]); 5] = [
        ("targetO1", &["/O1"], &[]),
        ("targetO2", &["/O2"], &[]),
        ("targetOd", &["/Od"], &[]),
        ("targetO2GS-Oy-", &["/O2", "/GS-", "/Oy-"], &[]),
        ("targetInc", &["/Od"], &["/INCREMENTAL"]),
    ];
    for (name, options, link) in builds {
        let (image, symbols) = program(name, options, link);
        let context = CxxContext::new(&image, None);
        let frame = x86_cxx_frame_in(&image, symbols[catches], &context)
            .unwrap()
            .unwrap();
        let target = &frame.handler_target;
        let wrapper = symbols
            .iter()
            .find(|(symbol, _)| {
                symbol.starts_with("??$__InternalCxxFrameHandlerWrapper@V__FrameHandler3@@")
            })
            .map(|(_, rva)| *rva);
        let HandlerTargetKind::Forwarder {
            body_rva,
            inner_rva,
            ..
        } = target.via
        else {
            panic!("{name}: {target:x?}");
        };
        assert_eq!(
            body_rva, symbols["___CxxFrameHandler3"],
            "{name}: {target:x?}"
        );
        assert_eq!(Some(inner_rva), wrapper, "{name}: {target:x?}");
        assert!(target.is_cxx_frame_handler());
        // The thunk's own jump is the body, or a hop to it when the link is incremental.
        assert_eq!(
            target.rva == body_rva,
            link.is_empty(),
            "{name}: {target:x?}"
        );
        let alone = x86_cxx_frame(&image, symbols[catches]).unwrap().unwrap();
        assert_eq!(alone.handler_target, *target);
    }

    let (image, symbols) = program("targetMD", &["/O2", "/MD"], &[]);
    let rva = symbols[catches];
    let slot = symbols["__imp____CxxFrameHandler3"];
    let alone = x86_cxx_frame(&image, rva).unwrap().unwrap();
    let not_joined = matches!(
        alone.handler_target.via,
        HandlerTargetKind::Unknown { reason: TargetGap::ImportsNotJoined, iat_rva: Some(at), .. } if at == slot
    );
    assert!(not_joined, "{:x?}", alone.handler_target);
    let frame = x86_cxx_frame_in(&image, rva, &CxxContext::new(&image, None))
        .unwrap()
        .unwrap();
    let target = &frame.handler_target;
    let HandlerTargetKind::Import {
        iat_rva,
        library,
        name,
        ..
    } = &target.via
    else {
        panic!("{target:x?}");
    };
    assert_eq!(*iat_rva, slot);
    assert!(
        library.eq_ignore_ascii_case("VCRUNTIME140.dll"),
        "{library}"
    );
    assert_eq!(*name, ImportName::Named("__CxxFrameHandler3".into()));
    assert!(target.is_cxx_frame_handler());
}

/// `bytes` with the one run equal to `from` changed to `to`.
fn patched(bytes: &[u8], from: &[u8], to: &[u8]) -> PeImage {
    let at: Vec<_> = (0..=bytes.len() - from.len())
        .filter(|&i| &bytes[i..i + from.len()] == from)
        .collect();
    let [at] = at[..] else {
        panic!("{} runs of {from:02x?}", at.len());
    };
    let mut bytes = bytes.to_vec();
    bytes[at..at + to.len()].copy_from_slice(to);
    PeImage::load(&bytes).unwrap()
}

/// A body that is not the forwarder's shape, and a slot no import descriptor owns, are
/// not the frame handler, and say why.
#[test]
fn a_handler_target_that_is_not_measured_says_why() {
    let catches = "?catches@@YAHPBD@Z";
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("frame-helpers");
    let (_, symbols) = program("missO2", &["/O2"], &[]);
    let bytes = std::fs::read(dir.join("missO2.exe")).unwrap();
    // The third zero the forwarder pushes is a one.
    let keep = [
        0x89, 0x45, 0xFC, 0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00, 0xFF, 0x75, 0xFC,
    ];
    let mut one = keep;
    one[8] = 1;
    let image = patched(&bytes, &keep, &one);
    let context = CxxContext::new(&image, None);
    let frame = x86_cxx_frame_in(&image, symbols[catches], &context)
        .unwrap()
        .unwrap();
    let target = &frame.handler_target;
    let refused = matches!(
        target.via,
        HandlerTargetKind::Unknown {
            reason: TargetGap::NotForwarder,
            iat_rva: None,
            ..
        }
    );
    assert!(refused, "{target:x?}");
    assert!(!target.is_cxx_frame_handler());

    let (_, symbols) = program("missMD", &["/O2", "/MD"], &[]);
    let bytes = std::fs::read(dir.join("missMD.exe")).unwrap();
    let slot = symbols["__imp____CxxFrameHandler3"];
    // The stub jumps through the function's own first bytes, which no descriptor owns.
    let elsewhere = symbols[catches];
    let jump = |rva: u32| [&[0xFF, 0x25][..], &(0x40_0000 + rva).to_le_bytes()].concat();
    let image = patched(&bytes, &jump(slot), &jump(elsewhere));
    let context = CxxContext::new(&image, None);
    let frame = x86_cxx_frame_in(&image, symbols[catches], &context)
        .unwrap()
        .unwrap();
    let target = &frame.handler_target;
    let refused = matches!(
        target.via,
        HandlerTargetKind::Unknown { reason: TargetGap::SlotNotOwned, iat_rva: Some(at), .. } if at == elsewhere
    );
    assert!(refused, "{target:x?}");
    assert!(!target.is_cxx_frame_handler());
}

/// An older CRT's `__CxxFrameHandler3` (as statically linked into a protected game
/// module): it keeps `eax` after saving registers, clears it, and pushes it for the
/// three zeros. Written over this compiler's body, calling the same function.
fn older_body(body: u32, inner: u32, third: u8) -> Vec<u8> {
    let mut code = vec![
        0x55, // push ebp
        0x8B, 0xEC, // mov ebp, esp
        0x83, 0xEC, 0x08, // sub esp, 8
        0x53, 0x56, 0x57, // push ebx; push esi; push edi
        0xFC, // cld
        0x89, 0x45, 0xFC, // mov [ebp-4], eax
        0x33, 0xC0, // xor eax, eax
        0x50, 0x50, third, // push eax (x3)
        0xFF, 0x75, 0xFC, // push [ebp-4]
        0xFF, 0x75, 0x14, // push [ebp+14h]
        0xFF, 0x75, 0x10, // push [ebp+10h]
        0xFF, 0x75, 0x0C, // push [ebp+0Ch]
        0xFF, 0x75, 0x08, // push [ebp+8]
        0xE8, // call inner
    ];
    let after = body + code.len() as u32 + 4;
    code.extend_from_slice(&inner.wrapping_sub(after).to_le_bytes());
    code.extend_from_slice(&[
        0x83, 0xC4, 0x20, // add esp, 20h
        0x89, 0x45, 0xF8, // mov [ebp-8], eax
        0x5F, 0x5E, 0x5B, // pop edi; pop esi; pop ebx
        0x8B, 0x45, 0xF8, // mov eax, [ebp-8]
        0x8B, 0xE5, // mov esp, ebp
        0x5D, // pop ebp
        0xC3, // ret
    ]);
    code
}

#[test]
fn an_older_crts_frame_handler_is_a_forwarder_too() {
    let catches = "?catches@@YAHPBD@Z";
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("frame-helpers");
    let (image, symbols) = program("olderO2", &["/O2"], &[]);
    let bytes = std::fs::read(dir.join("olderO2.exe")).unwrap();
    let body = symbols["___CxxFrameHandler3"];
    let HandlerTargetKind::Forwarder { inner_rva, .. } = x86_cxx_frame(&image, symbols[catches])
        .unwrap()
        .unwrap()
        .handler_target
        .via
    else {
        panic!("this compiler's body is a forwarder");
    };
    let length = older_body(body, inner_rva, 0x50).len();
    let own = image
        .image()
        .get(body as usize..body as usize + length)
        .unwrap()
        .to_vec();
    let older = |third| {
        let image = patched(&bytes, &own, &older_body(body, inner_rva, third));
        x86_cxx_frame(&image, symbols[catches])
            .unwrap()
            .unwrap()
            .handler_target
    };

    let target = older(0x50);
    let HandlerTargetKind::Forwarder {
        body_rva,
        inner_rva: called,
        ..
    } = target.via
    else {
        panic!("{target:x?}");
    };
    assert_eq!((body_rva, called), (body, inner_rva), "{target:x?}");
    assert!(target.is_cxx_frame_handler());

    // The third zero is `ecx`, which the body never cleared.
    let target = older(0x51);
    let refused = matches!(
        target.via,
        HandlerTargetKind::Unknown {
            reason: TargetGap::NotForwarder,
            ..
        }
    );
    assert!(refused, "{target:x?}");
}

/// An unwind funclet that destroys an object of the frame says which and with what, and
/// each `catch` clause says what bytes it is and where each path through it ends.
#[test]
fn a_frames_funclets_say_what_they_do() {
    for options in [&["/O1"][..], &["/O2"], &["/Od"], &["/O2", "/GS-", "/Oy-"]] {
        let name = format!("funclet{}", options.concat().replace('/', ""));
        let (image, symbols) = program(&name, options, &[]);
        let context = CxxContext::new(&image, None);
        let of = |function: &str| {
            x86_cxx_frame_in(&image, symbols[function], &context)
                .unwrap()
                .unwrap()
        };

        let frame = of("?destroys@@YAHPBD@Z");
        assert_eq!(frame.unwind_funclets.len(), frame.unwind_map.len());
        let funclet = symbols["__unwindfunclet$?destroys@@YAHPBD@Z$0"];
        let [Some(unwind)] = &frame.unwind_funclets[..] else {
            panic!("{options:?}: {:x?}", frame.unwind_funclets);
        };
        assert_eq!(unwind.action_rva, funclet);
        let UnwindFuncletKind::TailToDtor {
            object_disp,
            dtor_rva,
            ..
        } = unwind.kind
        else {
            panic!("{options:?}: {unwind:x?}");
        };
        assert_eq!(dtor_rva, symbols["??1Name@@QAE@XZ"], "{options:?}");
        assert!(object_disp < 0, "{options:?}: {unwind:x?}");

        let frame = of("?catches@@YAHPBD@Z");
        let [block] = &frame.try_blocks[..] else {
            panic!("{frame:?}");
        };
        let starts: Vec<u32> = block.handlers.iter().map(|h| h.handler_rva).collect();
        for handler in &block.handlers {
            let what = format!(
                "{options:?} {:x}: {:x?}",
                handler.handler_rva, handler.funclet
            );
            let funclet = handler.funclet.as_ref().expect("an x86 clause is walked");
            assert_eq!(funclet.extent[0].0, handler.handler_rva, "{what}");
            assert!(funclet.extent.windows(2).all(|w| w[0].1 < w[1].0), "{what}");
            // No clause's bytes hold another clause's start.
            for start in starts.iter().filter(|&&s| s != handler.handler_rva) {
                assert!(
                    !funclet.extent.iter().any(|&(a, b)| (a..b).contains(start)),
                    "{what}"
                );
            }
            // Each `ret` hands back what the continuations say, and nothing else ends it.
            let returned: Vec<u32> = funclet
                .exits
                .iter()
                .map(|exit| match *exit {
                    FuncletExit::Return {
                        value: Some(go_on), ..
                    } => go_on,
                    _ => panic!("{what}"),
                })
                .collect();
            assert_eq!(handler.continuations.exact(), Some(&returned[..]), "{what}");
        }
    }

    // Through the import, the call that throws ends each path: no `ret` of `/Od`
    // after it is reached, and the clauses never return.
    // At `/MT` the image has its own `_CxxThrowException`, judged by what it does.
    for options in [&["/Od", "/MD"][..], &["/O2", "/MD"], &["/O2"], &["/Od"]] {
        let name = format!("funclet{}", options.concat().replace('/', ""));
        let (image, symbols) = program(&name, options, &[]);
        let rva = symbols["?rethrows@@YAHPBD@Z"];
        let throw = symbols.get("__imp___CxxThrowException@8").copied();
        let own = symbols.get("__CxxThrowException@8").copied();
        let frame = x86_cxx_frame_in(&image, rva, &CxxContext::new(&image, None))
            .unwrap()
            .unwrap();
        for handler in frame.try_blocks.iter().flat_map(|block| &block.handlers) {
            let what = format!("{options:?}: {handler:x?}");
            assert_eq!(handler.continuations, Continuations::NeverReturns, "{what}");
            let exits = &handler.funclet.as_ref().unwrap().exits;
            assert!(!exits.is_empty(), "{what}");
            for exit in exits {
                let ends = match exit {
                    FuncletExit::NoReturnCall {
                        iat_rva: Some(slot),
                        basis: NoReturnBasis::ImportedThrow,
                        ..
                    } => Some(*slot) == throw,
                    FuncletExit::NoReturnCall {
                        iat_rva: None,
                        target,
                        basis:
                            NoReturnBasis::RaisesCxx | NoReturnBasis::RaisesCxxAssumingEspBelowFrame,
                        ..
                    } => throw.is_none() && Some(*target) == own,
                    FuncletExit::Trap { .. } => true,
                    _ => false,
                };
                assert!(ends, "{what}");
            }
        }
    }
}

/// The x64 program, and its symbols by name.
fn program64(name: &str, options: &[&str]) -> (PeImage, BTreeMap<String, u32>) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("frame-helpers");
    std::fs::create_dir_all(&dir).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/frame_helpers/frames.cpp");
    let output = cc::windows_registry::find_tool("x86_64-pc-windows-msvc", "cl.exe")
        .expect("cl.exe")
        .to_command()
        .current_dir(&dir)
        .args(["/nologo", "/W3", "/EHsc"])
        .args(options)
        .args([format!("/Fe{name}.exe"), format!("/Fo{name}.obj")])
        .arg(source)
        .args(["/link", &format!("/MAP:{name}.map"), "/INCREMENTAL:NO"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    let map = std::fs::read_to_string(dir.join(format!("{name}.map"))).unwrap();
    let symbols = map
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace().skip(1);
            let name = words.next()?.to_string();
            let va = u64::from_str_radix(words.next()?, 16).ok()?;
            Some((name, u32::try_from(va.checked_sub(0x1_4000_0000)?).ok()?))
        })
        .collect();
    let file = std::fs::read(dir.join(format!("{name}.exe"))).unwrap();
    (PeImage::load(&file).unwrap(), symbols)
}

/// The first byte of the function whose bytes hold `rva`: its primary
/// `RUNTIME_FUNCTION`'s.
fn function_holding(image: &PeImage, rva: u32) -> Option<u32> {
    let table = read_pe_exception_directory(image).unwrap();
    let index = table.iter().position(|e| e.begin <= rva && rva < e.end)?;
    let memory = image.as_memory();
    let primary = chain_parent(&table, &memory, image.base(), index)
        .unwrap()
        .unwrap_or(index);
    Some(table[primary].begin)
}

#[test]
fn an_x64_frames_catch_clauses_say_where_they_go_on() {
    // FH4 is the default; `/d2FH4-` asks for v3. v3 clauses return the address
    // (`lea rax, [rip+label]`), v4 ones an index into the addresses the metadata
    // records, or the address when it records none.
    let builds: [(&[&str], bool); 5] = [
        (&["/O2", "/MD", "/d2FH4-"], false),
        (&["/Od", "/MD", "/d2FH4-"], false),
        (&["/O2", "/MD"], true),
        (&["/Od", "/MD"], true),
        (&["/O2", "/MT"], true),
    ];
    for (options, v4) in builds {
        let name = format!("x64{}", options.concat().replace(['/', '-'], ""));
        let (image, symbols) = program64(&name, options);
        let context = CxxContext::new(&image, None);
        let of = |function: &str| {
            let rva = symbols[function];
            let info = x64_cxx_func_info_in(&image, rva, &context)
                .unwrap()
                .unwrap();
            assert_eq!(matches!(info, CxxFuncInfo::V4(_)), v4, "{options:?}");
            (rva, info)
        };

        // Every clause goes on in its own function, at what its `ret`s hand back.
        for function in ["?catches@@YAHPEBD@Z", "?forks@@YAHPEBD@Z"] {
            let (rva, info) = of(function);
            for handler in info.catch_handlers() {
                let what = format!("{options:?} {function} {handler:x?}");
                let funclet = handler.funclet.as_ref().expect("an x64 clause is walked");
                assert_eq!(funclet.extent[0].0, handler.handler_rva, "{what}");
                assert!(funclet.unreached.is_empty(), "{what}");
                let Some(go_on) = handler.continuations.exact().filter(|a| !a.is_empty()) else {
                    panic!("{what}");
                };
                for &address in go_on {
                    assert_eq!(function_holding(&image, address), Some(rva), "{what}");
                }
                let returned: Vec<u32> = funclet
                    .exits
                    .iter()
                    .map(|exit| match *exit {
                        FuncletExit::Return {
                            value: Some(value), ..
                        } => match v4 && (value as usize) < go_on.len() {
                            // An index into the recorded addresses (`/O2`); an
                            // address when none are recorded (`/Od`).
                            true => go_on[value as usize],
                            false => value,
                        },
                        _ => panic!("{what}"),
                    })
                    .collect();
                let mut said = go_on.to_vec();
                said.sort_unstable();
                let mut returned = returned;
                returned.sort_unstable();
                returned.dedup();
                assert_eq!(returned, said, "{what}");
            }
        }
        let (_, forks) = of("?forks@@YAHPEBD@Z");
        let [handler] = forks.catch_handlers().collect::<Vec<_>>()[..] else {
            panic!("{options:?}: {forks:x?}");
        };
        assert_eq!(
            handler.continuations.exact().map(<[u32]>::len),
            Some(2),
            "{options:?}"
        );

        // A clause that only throws never returns: the call that throws ends each path,
        // through the import, or at `/MT` into the image's own `_CxxThrowException`.
        let throw = symbols.get("__imp__CxxThrowException").copied();
        let own = symbols.get("_CxxThrowException").copied();
        let (_, rethrows) = of("?rethrows@@YAHPEBD@Z");
        for handler in rethrows.catch_handlers() {
            let what = format!("{options:?}: {handler:x?}");
            assert_eq!(handler.continuations, Continuations::NeverReturns, "{what}");
            let exits = &handler.funclet.as_ref().unwrap().exits;
            assert!(!exits.is_empty(), "{what}");
            for exit in exits {
                let ends = match exit {
                    FuncletExit::NoReturnCall {
                        iat_rva: Some(slot),
                        ..
                    } => Some(*slot) == throw,
                    FuncletExit::NoReturnCall {
                        iat_rva: None,
                        target,
                        basis: NoReturnBasis::RaisesCxx,
                        ..
                    } => throw.is_none() && Some(*target) == own,
                    FuncletExit::Trap { .. } => true,
                    _ => false,
                };
                assert!(ends, "{what}");
            }
        }
    }
}

/// `/EHa` leaves `FI_EHS_FLAG` clear: a structured exception is caught too.
#[test]
fn a_frame_says_how_it_was_compiled() {
    let (image, symbols) = program("data-eha", &["/O2", "/EHa"], &[]);
    let frame = x86_cxx_frame(&image, symbols["?catches@@YAHPBD@Z"])
        .unwrap()
        .unwrap();
    assert_eq!(frame.magic, EH_MAGIC_NUMBER3, "{frame:x?}");
    assert_eq!(frame.flags & FI_EHS_FLAG, 0, "{frame:x?}");
}

#[test]
fn a_functions_exception_data_is_found_from_its_start() {
    for options in [&["/O1"][..], &["/O2"], &["/Od"], &["/O2", "/GS-", "/Oy-"]] {
        let name = format!("data{}", options.concat().replace('/', ""));
        let (image, symbols) = program(&name, options, &[]);
        let of = |function: &str| x86_cxx_frame(&image, symbols[function]).unwrap();

        let frame = of("?catches@@YAHPBD@Z").unwrap();
        assert_eq!(frame.handler_rva, symbols["__ehhandler$?catches@@YAHPBD@Z"]);
        // `/EHsc`: the newest layout, which says so.
        assert_eq!(frame.magic, EH_MAGIC_NUMBER3, "{frame:x?}");
        assert_eq!(frame.flags, FI_EHS_FLAG, "{frame:x?}");
        assert_eq!((frame.bbt_flags, frame.es_type_list_rva), (0, None));
        let [block] = &frame.try_blocks[..] else {
            panic!("{frame:?}");
        };
        assert_eq!(block.handlers.len(), 3, "{block:?}");
        for (i, handler) in block.handlers.iter().enumerate() {
            let clause = symbols[&format!("__catch$?catches@@YAHPBD@Z${i}")];
            assert_eq!(handler.handler_rva, clause);
            assert_eq!(handler.is_catch_all(), i == 2);
            let Continuations::Exact(found) = &handler.continuations else {
                panic!("{options:?}: {block:x?}");
            };
            let [go_on] = found[..] else {
                panic!("{options:?}: {block:x?}");
            };
            // In the function, after the clauses.
            assert!(go_on > clause && go_on < clause + 0x100, "{go_on:#x}");
        }
        let go_on = |i: usize| block.handlers[i].continuations.exact().unwrap()[0];
        assert_ne!(go_on(0), go_on(1), "one of them returns");

        let frame = of("?rethrows@@YAHPBD@Z").unwrap();
        let clauses = frame.try_blocks.iter().flat_map(|block| &block.handlers);
        let all: Vec<_> = clauses.map(|handler| &handler.continuations).collect();
        if options == ["/Od"] {
            // An open gap, for EH-FLOW E.5: unoptimised code goes on to `mov eax, label;
            // ret` after the call that throws, and a call is taken to return, so each
            // clause names a place it never reaches. An upper bound, as documented.
            let named = |found: &&Continuations| found.exact().is_some_and(|at| at.len() == 1);
            assert!(all.iter().all(named), "{frame:x?}");
        } else {
            assert_eq!(
                all,
                [&Continuations::NeverReturns; 2],
                "{options:?}: {frame:x?}"
            );
        }

        let frame = of("?forks@@YAHPBD@Z").unwrap();
        let [block] = &frame.try_blocks[..] else {
            panic!("{frame:?}");
        };
        let [handler] = &block.handlers[..] else {
            panic!("{block:?}");
        };
        let found = handler.continuations.exact().unwrap_or_default();
        assert_eq!(found.len(), 2, "{options:?}: {handler:x?}");

        let frame = of("?destroys@@YAHPBD@Z").unwrap();
        let actions: Vec<_> = frame.unwind_map.iter().map(|e| e.action).collect();
        let action_rva = symbols["__unwindfunclet$?destroys@@YAHPBD@Z$0"];
        assert_eq!(actions, [UnwindAction::Funclet { action_rva }]);
        assert!(frame.try_blocks.is_empty());

        assert_eq!(of("_main"), None);
        assert_eq!(of("?structured@@YAHPBD@Z"), None);
    }
}

/// Every clause says what it catches, by its descriptor's name, and its adjectives one
/// by one: x86, and x64 under both FuncInfo versions.
#[test]
fn a_clause_says_what_it_catches() {
    let mut seen = Vec::new();
    let (image, symbols) = program("kindsO2", &["/O2"], &[]);
    let x86_symbols = symbols.clone();
    let frame = x86_cxx_frame(&image, symbols["?kinds@@YAHPBD@Z"])
        .unwrap()
        .unwrap();
    let handlers: Vec<_> = frame
        .try_blocks
        .iter()
        .flat_map(|b| b.handlers.clone())
        .collect();
    seen.push(("x86", handlers));
    for (tag, options) in [
        ("x64v3", &["/O2", "/MD", "/d2FH4-"][..]),
        ("x64v4", &["/O2", "/MD"]),
    ] {
        let (image, symbols) = program64(&format!("kinds{tag}"), options);
        let context = CxxContext::new(&image, None);
        let info = x64_cxx_func_info_in(&image, symbols["?kinds@@YAHPEBD@Z"], &context)
            .unwrap()
            .unwrap();
        seen.push((tag, info.catch_handlers().cloned().collect()));
    }
    // `kinds`, clause by clause: what it catches, and whether by reference, const, volatile.
    let x86 = [
        ".?AVexception@std@@",
        ".?AUName@@",
        ".PAUName@@",
        ".H",
        ".PAD",
    ];
    let x64 = [
        ".?AVexception@std@@",
        ".?AUName@@",
        ".PEAUName@@",
        ".H",
        ".PEAD",
    ];
    let names = [
        "class std::exception",
        "struct Name",
        "struct Name *",
        "int",
        "char *",
    ];
    let flags = [
        (true, true, false),
        (false, false, false),
        (false, false, false),
        (true, false, true),
        (false, false, false),
    ];
    for (tag, handlers) in seen {
        let raw = if tag == "x86" { x86 } else { x64 };
        assert_eq!(handlers.len(), 6, "{tag}");
        for (index, handler) in handlers.iter().enumerate() {
            let what = format!("{tag} clause {index}: {handler:x?}");
            let adjectives = handler.adjectives_decoded();
            assert_eq!(adjectives.other, 0, "{what}");
            let Some(caught) = &handler.caught else {
                panic!("{what}");
            };
            if index == 5 {
                assert_eq!(*caught, CaughtType::Any, "{what}");
                assert!(
                    adjectives.is_std_dot_dot && !adjectives.is_reference,
                    "{what}"
                );
                continue;
            }
            let CaughtType::Type {
                descriptor_rva,
                raw_name,
                name,
                ..
            } = caught
            else {
                panic!("{what}");
            };
            assert_eq!(*descriptor_rva, handler.type_descriptor_rva, "{what}");
            assert_eq!(raw_name, raw[index], "{what}");
            assert_eq!(name.as_deref(), Some(names[index]), "{what}");
            let (reference, constant, volatile) = flags[index];
            assert_eq!(adjectives.is_reference, reference, "{what}");
            assert_eq!(adjectives.is_reference, handler.is_by_reference(), "{what}");
            assert_eq!(adjectives.is_const, constant, "{what}");
            assert_eq!(adjectives.is_volatile, volatile, "{what}");
            assert!(!adjectives.is_std_dot_dot, "{what}");
        }
    }

    // A descriptor whose name is not one: the `.` of `.?AUName@@` overwritten.
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("frame-helpers");
    let bytes = std::fs::read(dir.join("kindsO2.exe")).unwrap();
    let image = patched(&bytes, b".?AUName@@\0", b"!?AUName@@\0");
    let frame = x86_cxx_frame(&image, x86_symbols["?kinds@@YAHPBD@Z"])
        .unwrap()
        .unwrap();
    let by_value = &frame.try_blocks[0].handlers[1];
    let not_one = matches!(
        by_value.caught,
        Some(CaughtType::Unknown { descriptor_rva, reason: CaughtTypeGap::NotADescriptor, .. })
            if descriptor_rva == by_value.type_descriptor_rva
    );
    assert!(not_one, "{by_value:x?}");
}

/// The `jmp rel32` in the first `limit` bytes at `rva` that goes to `target`.
fn jumps_to(image: &PeImage, rva: u32, limit: u32, target: u32) -> bool {
    let code = image
        .image()
        .get(rva as usize..(rva + limit) as usize)
        .unwrap()
        .to_vec();
    (0..code.len().saturating_sub(4)).any(|at| {
        let rel = i32::from_le_bytes(code[at + 1..at + 5].try_into().unwrap());
        code[at] == 0xE9 && (rva + at as u32 + 5).wrapping_add(rel as u32) == target
    })
}

/// A function that ends in a jump to a frame is not that frame; an incremental
/// linker's hop, a jump as a function's first instruction, is followed to it.
#[test]
fn a_tail_jump_is_not_a_frame_and_an_entry_hop_is() {
    let catches = "?catches@@YAHPBD@Z";
    let (image, symbols) = program("tailO2", &["/O2"], &[]);
    let target = symbols[catches];
    x86_cxx_frame(&image, target)
        .unwrap()
        .expect("catches is a frame");
    for function in ["?tail_bare@@YAHPBD@Z", "?tail_framed@@YAHPBD@Z"] {
        let rva = symbols[function];
        assert!(
            jumps_to(&image, rva, 64, target),
            "{function} tail-calls {catches}"
        );
        let frame = x86_cxx_frame(&image, rva).unwrap();
        assert!(frame.is_none(), "{function}: {frame:x?}");
    }

    // The shape of a protected game module's thunk, written over `tail_framed`:
    // push ebp; mov ebp, esp; mov edx, [ebp+0Ch]; mov ecx, [ebp+8]; pop ebp; jmp catches
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("frame-helpers");
    let bytes = std::fs::read(dir.join("tailO2.exe")).unwrap();
    let rva = symbols["?tail_framed@@YAHPBD@Z"];
    let own: Vec<u8> = image
        .image()
        .get(rva as usize..rva as usize + 40)
        .unwrap()
        .to_vec();
    let rel = target.wrapping_sub(rva + 15).to_le_bytes();
    let mut thunk = vec![
        0x55, 0x8B, 0xEC, 0x8B, 0x55, 0x0C, 0x8B, 0x4D, 0x08, 0x5D, 0xE9,
    ];
    thunk.extend_from_slice(&rel);
    thunk.resize(own.len(), 0xCC);
    let image = patched(&bytes, &own, &thunk);
    assert!(jumps_to(&image, rva, 16, target));
    let frame = x86_cxx_frame(&image, rva).unwrap();
    assert!(frame.is_none(), "pop ebp; jmp: {frame:x?}");

    let (image, symbols) = program("tailILT", &["/O2"], &["/INCREMENTAL"]);
    // The map does not name the hops; the linker lays them as a table of `jmp rel32`
    // at the start of the code, before every function.
    let target = symbols[catches];
    let first = *symbols
        .values()
        .filter(|&&rva| rva >= 0x1000)
        .min()
        .unwrap();
    let hop = (0x1000..first.min(target))
        .find(|&rva| jumps_to(&image, rva, 5, target))
        .expect("an incremental link lays a hop for catches");
    let through = x86_cxx_frame(&image, hop)
        .unwrap()
        .expect("the hop is followed");
    let direct = x86_cxx_frame(&image, symbols[catches]).unwrap().unwrap();
    assert_eq!(through.func_info_rva, direct.func_info_rva);
    assert_eq!(through.try_blocks.len(), direct.try_blocks.len());
}

/// `bytes` with the one run `from` in it replaced by `to`, of the same length.
fn with(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let at: Vec<usize> = (0..=bytes.len() - from.len())
        .filter(|&at| bytes[at..at + from.len()] == *from)
        .collect();
    assert_eq!(at.len(), 1, "{from:02x?} in {bytes:02x?}");
    [&bytes[..at[0]], to, &bytes[at[0] + from.len()..]].concat()
}

/// A statically linked `_CxxThrowException` is known by what it does, and each way of
/// not doing it is refused: the clause that rethrows then reaches no call known not to
/// return.
#[test]
fn a_static_throw_is_known_by_what_it_does() {
    let (image, symbols) = program("staticO2", &["/O2"], &[]);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("frame-helpers");
    let file = std::fs::read(dir.join("staticO2.exe")).unwrap();
    let own = symbols["__CxxThrowException@8"];
    let rethrows = symbols["?rethrows@@YAHPBD@Z"];
    let body: Vec<u8> = image
        .image()
        .get(own as usize..own as usize + 0x70)
        .unwrap()
        .to_vec();
    let end = body
        .windows(8)
        .position(|w| w == [0x5F, 0x5B, 0x8B, 0xE5, 0x5D, 0xC2, 0x08, 0x00]);
    let end = end.expect("the body ends `pop edi; pop ebx; mov esp, ebp; pop ebp; ret 8`");
    let body = body[..end + 8].to_vec();
    let raise = body[end - 6..end].to_vec();
    assert_eq!(
        raise[..2],
        [0xFF, 0x15],
        "the raise is `call [slot]`: {body:02x?}"
    );
    let guard = body
        .windows(8)
        .find(|w| w[..2] == [0xFF, 0x15] && w[6..] == [0xFF, 0xD6]);
    let guard = guard
        .expect("the WinRT path calls through a slot, then `call esi`")
        .to_vec();
    let exits = |body: &[u8]| {
        let image = patched(&file, &image_body(&image, own, body.len()), body);
        let frame = x86_cxx_frame_in(&image, rethrows, &CxxContext::new(&image, None))
            .unwrap()
            .unwrap();
        let exits: Vec<FuncletExit> = frame
            .try_blocks
            .iter()
            .flat_map(|block| &block.handlers)
            .flat_map(|handler| handler.funclet.clone().unwrap().exits)
            .collect();
        exits
    };
    let statically = |exits: &[FuncletExit]| {
        exits
            .iter()
            .filter(|exit| matches!(exit, FuncletExit::NoReturnCall { iat_rva: None, .. }))
            .count()
    };
    assert!(statically(&exits(&body)) > 0, "{:x?}", exits(&body));

    let push = [0x6A, 0x03, 0x6A, 0x01, 0x68, 0x63, 0x73, 0x6D, 0xE0];
    let stores = [0x89, 0x5D, 0xF8, 0x89, 0x7D, 0xFC];
    let number = symbols["?number@@YAHPBD@Z"];
    let call_at = own + (end - 6 - stores.len()) as u32;
    let mut call = vec![0xE8];
    call.extend_from_slice(&number.wrapping_sub(call_at + 5).to_le_bytes());
    call.push(0x90);
    let mut elsewhere = raise.clone();
    elsewhere[2..].copy_from_slice(&guard[2..6]);
    let refused: [(&str, Vec<u8>); 9] = [
        // Not a C++ exception's code.
        (
            "code",
            with(
                &body,
                &push,
                &[0x6A, 0x03, 0x6A, 0x01, 0x68, 0x64, 0x73, 0x6D, 0xE0],
            ),
        ),
        // Continuable.
        (
            "flags 0",
            with(
                &body,
                &push,
                &[0x6A, 0x03, 0x6A, 0x00, 0x68, 0x63, 0x73, 0x6D, 0xE0],
            ),
        ),
        // The flags from an argument: push eax; push [ebp+8]; push code.
        (
            "flags from an argument",
            with(
                &body,
                &push,
                &[0x50, 0xFF, 0x75, 0x08, 0x68, 0x63, 0x73, 0x6D, 0xE0],
            ),
        ),
        // The WinRT path returns after its call.
        (
            "a ret",
            with(&body, &[0xFF, 0xD6, 0x5E], &[0xFF, 0xD6, 0xC3]),
        ),
        // The WinRT path jumps where it cannot be followed.
        (
            "an indirect jmp",
            with(&body, &[0xFF, 0xD6, 0x5E], &[0xFF, 0xE6, 0x5E]),
        ),
        // The raise goes through another import slot.
        ("another slot", with(&body, &raise, &elsewhere)),
        // A call between the pushes and the raise leaves them unknown.
        ("a call after the pushes", with(&body, &stores, &call)),
        // A store through another register may land on them.
        (
            "a store through eax",
            with(&body, &stores, &[0x89, 0x18, 0x90, 0x89, 0x7D, 0xFC]),
        ),
        // `EBP` written: the frame is no longer the prologue's.
        (
            "ebp written",
            with(&body, &stores, &[0x8B, 0xEB, 0x90, 0x89, 0x7D, 0xFC]),
        ),
    ];
    for (what, body) in refused {
        let exits = exits(&body);
        assert_eq!(statically(&exits), 0, "{what}: {exits:x?}");
    }
}

/// The bytes of the image at `rva`.
fn image_body(image: &PeImage, rva: u32, length: usize) -> Vec<u8> {
    image
        .image()
        .get(rva as usize..rva as usize + length)
        .unwrap()
        .to_vec()
}

/// x64: the code and flags are proven in `ecx` and `edx` at the raise, and a call
/// between their writes and the raise, or a flags register not set to 1, refuses.
#[test]
fn an_x64_static_throw_is_known_by_what_it_does() {
    let (image, symbols) = program64("staticx64", &["/O2", "/MT"]);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("frame-helpers");
    let file = std::fs::read(dir.join("staticx64.exe")).unwrap();
    let own = symbols["_CxxThrowException"];
    let rethrows = symbols["?rethrows@@YAHPEBD@Z"];
    let body = image_body(&image, own, 0xB0);
    let exits = |body: &[u8]| {
        let image = patched(&file, &image_body(&image, own, body.len()), body);
        let context = CxxContext::new(&image, None);
        let info = x64_cxx_func_info_in(&image, rethrows, &context)
            .unwrap()
            .unwrap();
        let exits: Vec<FuncletExit> = info
            .catch_handlers()
            .flat_map(|handler| handler.funclet.clone().unwrap().exits)
            .collect();
        exits
    };
    let proven = |exits: &[FuncletExit]| {
        exits
            .iter()
            .filter(|exit| {
                matches!(
                    exit,
                    FuncletExit::NoReturnCall {
                        iat_rva: None,
                        basis: NoReturnBasis::RaisesCxx,
                        ..
                    }
                )
            })
            .count()
    };
    assert!(proven(&exits(&body)) > 0, "{:x?}", exits(&body));

    let flags = [0xBA, 0x01, 0x00, 0x00, 0x00];
    let store = [0x48, 0x89, 0x5C, 0x24, 0x38];
    let at = body
        .windows(5)
        .position(|w| w == store)
        .expect("mov [rsp+38h], rbx") as u32;
    let number = symbols["?number@@YAHPEBD@Z"];
    let mut call = vec![0xE8];
    call.extend_from_slice(&number.wrapping_sub(own + at + 5).to_le_bytes());
    let refused: [(&str, Vec<u8>); 3] = [
        (
            "flags 0",
            with(&body, &flags, &[0xBA, 0x00, 0x00, 0x00, 0x00]),
        ),
        (
            "flags from a register",
            with(&body, &flags, &[0x8B, 0xD7, 0x90, 0x90, 0x90]),
        ),
        ("a call after the arguments", with(&body, &store, &call)),
    ];
    for (what, body) in refused {
        let exits = exits(&body);
        let statically = exits
            .iter()
            .filter(|exit| matches!(exit, FuncletExit::NoReturnCall { iat_rva: None, .. }))
            .count();
        assert_eq!(statically, 0, "{what}: {exits:x?}");
    }
}

/// A static `_CxxThrowException` of the shape an older runtime has, laid out by hand:
/// the instruction sequence VectRE reported for a dumped module on 2026-12-08, with
/// the frame moved down by four bytes, the byte after the raise an `int3`, and every
/// address left for the test to write. It copies an `EXCEPTION_RECORD` template from its code section into its
/// frame, pushes the template's code and flags from there, and calls `RaiseException`
/// directly at its address in the process, as a dump whose import calls were bound has
/// it. `TEMPLATE` is where the `mov esi, imm32` names the template, `HELPER` a call it
/// steps over, `RAISE` the raise; each `rel32` is written by the test.
const BOUND_THROW: [u8; 0x6E] = [
    0x55, // 00 push ebp
    0x8B, 0xEC, // 01 mov ebp, esp
    0x83, 0xEC, 0x24, // 03 sub esp, 24h
    0x53, // 06 push ebx
    0x8B, 0x5D, 0x08, // 07 mov ebx, [ebp+8]
    0x56, // 0A push esi
    0x57, // 0B push edi
    0x6A, 0x08, // 0C push 8
    0x59, // 0E pop ecx
    0xBE, 0, 0, 0, 0, // 0F mov esi, template
    0x8D, 0x7D, 0xDC, // 14 lea edi, [ebp-24h]
    0xF3, 0xA5, // 17 rep movsd
    0x8B, 0x7D, 0x0C, // 19 mov edi, [ebp+0Ch]
    0x85, 0xFF, // 1C test edi, edi
    0x74, 0x1C, // 1E je 3Ch
    0xF6, 0x07, 0x10, // 20 test byte [edi], 10h
    0x74, 0x17, // 23 je 3Ch
    0x8B, 0x0B, // 25 mov ecx, [ebx]
    0x83, 0xE9, 0x04, // 27 sub ecx, 4
    0x51, // 2A push ecx
    0x8B, 0x01, // 2B mov eax, [ecx]
    0x8B, 0x70, 0x20, // 2D mov esi, [eax+20h]
    0x8B, 0xCE, // 30 mov ecx, esi
    0x8B, 0x78, 0x18, // 32 mov edi, [eax+18h]
    0xE8, 0, 0, 0, 0, // 35 call helper
    0xFF, 0xD6, // 3A call esi
    0x89, 0x5D, 0xF4, // 3C mov [ebp-0Ch], ebx
    0x89, 0x7D, 0xF8, // 3F mov [ebp-8], edi
    0x85, 0xFF, // 42 test edi, edi
    0x74, 0x0C, // 44 je 52h
    0xF6, 0x07, 0x08, // 46 test byte [edi], 8
    0x74, 0x07, // 49 je 52h
    0xC7, 0x45, 0xF0, 0x00, 0x40, 0x99, 0x01, // 4B mov [ebp-10h], 1994000h
    0x8D, 0x45, 0xF0, // 52 lea eax, [ebp-10h]
    0x50, // 55 push eax
    0xFF, 0x75, 0xEC, // 56 push [ebp-14h]: the parameter count
    0xFF, 0x75, 0xE0, // 59 push [ebp-20h]: the flags
    0xFF, 0x75, 0xDC, // 5C push [ebp-24h]: the code
    0xE8, 0, 0, 0, 0,    // 5F call RaiseException
    0xCC, // 64 int3
    0x5F, 0x5E, 0x5B, // 65 pop edi, esi, ebx
    0x8B, 0xE5, // 68 mov esp, ebp
    0x5D, // 6A pop ebp
    0xC2, 0x08, 0x00, // 6B ret 8
];
const TEMPLATE: usize = 0x10;
const HELPER: usize = 0x35;
const RAISE: usize = 0x5F;
/// The template: code `0xE06D7363`, flags `EXCEPTION_NONCONTINUABLE`, no record, no
/// address, three parameters, the first the magic `0x19930520`.
const BOUND_RECORD: [u8; 32] = [
    0x63, 0x73, 0x6D, 0xE0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x00, 0x20, 0x05, 0x93, 0x19, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// `bytes` with `to` written at file offset `at`.
fn written(bytes: &[u8], at: usize, to: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes[at..at + to.len()].copy_from_slice(to);
    bytes
}

/// [`BOUND_THROW`], written over this compiler's own in an `/MT` program, with its
/// template in the code section and `RaiseException` at its address in a process whose
/// `kernel32.dll` is this host's: the clause that rethrows ends at it, proven; and each
/// condition the proof rests on, broken, refuses it.
#[test]
fn a_static_throw_with_a_bound_raise_is_known() {
    let (image, symbols) = program("boundO2", &["/O2"], &[]);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("frame-helpers");
    let file = std::fs::read(dir.join("boundO2.exe")).unwrap();
    let base = image.base() as u32;
    let own = symbols["__CxxThrowException@8"];
    let rethrows = symbols["?rethrows@@YAHPBD@Z"];
    let next = *symbols.values().filter(|&&rva| rva > own).min().unwrap();
    assert!(
        (next - own) as usize >= BOUND_THROW.len(),
        "room for the body"
    );
    let offset_of = |rva: u32| {
        let section = image
            .sections()
            .iter()
            .find(|s| s.rva <= rva && rva < s.rva + s.mapped_size)
            .unwrap();
        let headers = std::fs::read(dir.join("boundO2.exe")).unwrap();
        let pe = u32::from_le_bytes(headers[0x3C..0x40].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes(headers[pe + 6..pe + 8].try_into().unwrap()) as usize;
        let optional = u16::from_le_bytes(headers[pe + 20..pe + 22].try_into().unwrap()) as usize;
        let table = pe + 24 + optional;
        let raw = (0..count)
            .map(|i| table + 40 * i)
            .find(|&at| {
                u32::from_le_bytes(headers[at + 12..at + 16].try_into().unwrap()) == section.rva
            })
            .map(|at| u32::from_le_bytes(headers[at + 20..at + 24].try_into().unwrap()))
            .unwrap();
        (rva - section.rva + raw) as usize
    };
    // A window of `kinds`, in the code section, that no relocation touches.
    let kinds = symbols["?kinds@@YAHPBD@Z"];
    // The sites the relocation directory names; the image is loaded at its own base,
    // so the loader records none.
    let (blocks, _) = relocation_blocks_typed(&image).unwrap();
    let sites: Vec<(u16, u32)> = blocks
        .iter()
        .flat_map(|block| {
            let page = block.page_rva;
            block
                .entries
                .iter()
                .map(move |&(kind, offset)| (kind, page + u32::from(offset)))
        })
        .filter(|&(kind, _)| kind != 0)
        .collect();
    let relocated =
        |from: u32, to: u32| sites.iter().any(|&(_, site)| site < to && from < site + 8);
    let clean = (kinds..kinds + 0x80)
        .find(|&at| !relocated(at, at + 32))
        .unwrap();
    let touched = sites
        .iter()
        .filter(|&&(kind, site)| kind == 3 && image.is_code_rva(site))
        .map(|&(_, site)| site - 4)
        .find(|&at| {
            let clear_of = |from: u32, to: u32| at + 40 < from || at > to;
            clear_of(own, next + 8) && clear_of(rethrows, rethrows + 0x100)
        })
        .expect("the code holds an address the loader relocates");
    let writable = image
        .sections()
        .iter()
        .find(|s| s.permission.contains(Permission::WRITE))
        .map(|s| s.rva)
        .unwrap();
    let writable = (writable..writable + 0x100)
        .find(|&at| !relocated(at, at + 32))
        .unwrap();

    // This host's kernel32, at a base of the process's choosing.
    let kernel = std::fs::read(r"C:\Windows\SysWOW64\kernel32.dll").unwrap();
    let kernel = PeImage::load(&kernel).unwrap();
    let exports = read_pe_exports(&kernel).unwrap();
    let raise = exports
        .iter()
        .find_map(|export| match export.target {
            PeExportTarget::Address { rva } if export.is_named("RaiseException") => Some(rva),
            _ => None,
        })
        .expect("kernel32 exports RaiseException");
    let kernel_base = 0x7700_0000u64;
    let module = |name: &str| ModuleInfo {
        name: name.into(),
        base_address: kernel_base,
        size: 0x10_0000,
        path: None,
    };
    let exports_of = move |at: u64| (at == kernel_base).then(|| exports.clone());

    let body = |template: u32, raise_to: u64| {
        let mut body = BOUND_THROW.to_vec();
        body[TEMPLATE..TEMPLATE + 4].copy_from_slice(&(base + template).to_le_bytes());
        let number = symbols["?number@@YAHPBD@Z"];
        let helper = number.wrapping_sub(own + HELPER as u32 + 5);
        body[HELPER + 1..HELPER + 5].copy_from_slice(&helper.to_le_bytes());
        let after = u64::from(base + own) + RAISE as u64 + 5;
        let rel = (raise_to.wrapping_sub(after)) as u32;
        body[RAISE + 1..RAISE + 5].copy_from_slice(&rel.to_le_bytes());
        body
    };
    let raise_at = kernel_base + u64::from(raise);
    let ends = |body: &[u8], template_at: u32, record: &[u8], kernel: &str| {
        let bytes = written(&file, offset_of(own), body);
        let bytes = written(&bytes, offset_of(template_at), record);
        let image = PeImage::load(&bytes).unwrap();
        let modules = [module(kernel)];
        let context = CxxContext::new(&image, None).with_process(&modules, &exports_of);
        let frame = x86_cxx_frame_in(&image, rethrows, &context)
            .unwrap()
            .unwrap();
        let exits: Vec<FuncletExit> = frame
            .try_blocks
            .iter()
            .flat_map(|block| &block.handlers)
            .flat_map(|handler| handler.funclet.clone().unwrap().exits)
            .collect();
        exits
            .iter()
            .filter_map(|exit| match exit {
                FuncletExit::NoReturnCall {
                    iat_rva: None,
                    target,
                    basis,
                    ..
                } if *target == own => Some(*basis),
                _ => None,
            })
            .collect::<BTreeSet<_>>()
    };
    let proven = BTreeSet::from([NoReturnBasis::RaisesCxx]);
    let bound = body(clean, raise_at);
    assert_eq!(ends(&bound, clean, &BOUND_RECORD, "KERNEL32.DLL"), proven);
    assert_eq!(
        ends(
            &bound,
            clean,
            &BOUND_RECORD,
            r"C:\Windows\SysWOW64\kernel32.dll"
        ),
        proven
    );

    let none = BTreeSet::new();
    let mut not_cxx = BOUND_RECORD;
    not_cxx[0] = 0x64;
    let mut continuable = BOUND_RECORD;
    continuable[4] = 0;
    // What is broken, the body, where its template is, the template, kernel32's name.
    type Case<'a> = (&'a str, Vec<u8>, u32, &'a [u8], &'a str);
    let refused: [Case<'_>; 8] = [
        (
            "the raise in another module",
            bound.clone(),
            clean,
            &BOUND_RECORD,
            "evil.dll",
        ),
        (
            "a call elsewhere in kernel32",
            body(clean, raise_at + 0x10),
            clean,
            &BOUND_RECORD,
            "kernel32.dll",
        ),
        (
            "another code in the template",
            bound.clone(),
            clean,
            &not_cxx,
            "kernel32.dll",
        ),
        (
            "flags 0 in the template",
            bound.clone(),
            clean,
            &continuable,
            "kernel32.dll",
        ),
        (
            "the template in a writable section",
            body(writable, raise_at),
            writable,
            &BOUND_RECORD,
            "kernel32.dll",
        ),
        (
            "a relocation in the template",
            body(touched, raise_at),
            touched,
            &BOUND_RECORD,
            "kernel32.dll",
        ),
        // mov ecx, [ebp+8]: a count that is not constant.
        (
            "a count from an argument",
            with(&bound, &[0x6A, 0x08, 0x59], &[0x8B, 0x4D, 0x08]),
            clean,
            &BOUND_RECORD,
            "kernel32.dll",
        ),
        // mov [ebp-20h], ebx: the flags overwritten between the copy and the push.
        (
            "the flags overwritten",
            with(&bound, &[0x89, 0x5D, 0xF4], &[0x89, 0x5D, 0xE0]),
            clean,
            &BOUND_RECORD,
            "kernel32.dll",
        ),
    ];
    for (what, body, template, record, kernel) in refused {
        assert_eq!(ends(&body, template, record, kernel), none, "{what}");
    }
}
