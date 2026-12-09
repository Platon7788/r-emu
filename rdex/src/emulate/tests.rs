//! Small functions with a known answer; the decryptors are in
//! `tests/emulate_pilot.rs`.

use super::*;
use crate::disk_image::{DiskImageOptions, test_hooks::PROBES};
use crate::pe_process::PeProcess;

use crate::parsed_image::pe_fixture::{self as fixture, Fixture, Library, Section, Wanted};

/// `code`, or a call of `kernel32!api` followed by `ret`.
fn process(wide: bool, code: &[u8], api: Option<&'static str>) -> PeProcess {
    process_with(wide, code, api, &[])
}

fn process_with(
    wide: bool,
    code: &[u8],
    api: Option<&'static str>,
    resources: &[fixture::Resource],
) -> PeProcess {
    let mut pe = if wide { Fixture::x64() } else { Fixture::x86() };
    let mut text = code.to_vec();
    if let Some(api) = api {
        let pointer = if wide { 8 } else { 4 };
        let library = Library::new("kernel32.dll", &[Wanted::Name(api)]);
        let blob = fixture::build_import_blob(0x2000, pointer, &[library]);
        let slot = blob.slot_of(api);
        let operand = if wide {
            slot - (0x1000 + text.len() as u32 + 6)
        } else {
            fixture::PREFERRED_BASE_32 as u32 + slot
        };
        text.extend([0xff, 0x25]); // jmp [slot]
        text.extend(operand.to_le_bytes());
        pe = pe.imports(&blob);
    }
    if !resources.is_empty() {
        pe = pe
            .resources(&fixture::build_resource_blob(0x10000, resources))
            .size_of_image(0x20000);
    }
    PeProcess::from_bytes("emulate.dll", &pe.section(Section::text(text)).build()).unwrap()
}

fn call(process: &PeProcess) -> Call {
    let abi = if process.image().is_64_bit() {
        ProbeAbi::Win64
    } else {
        ProbeAbi::Stdcall
    };
    Call::new(process.image().base() + 0x1000, abi)
}

fn run(process: &PeProcess, call: &Call) -> Result<Emulated, ProbeRefusal> {
    let options = EmulateOptions::new();
    EmulationEnvironment::new(process, process.image(), &options)?.call(call, &options)
}

#[test]
fn a_starting_register_goes_on_top_of_the_abi() {
    for wide in [false, true] {
        let process = process(wide, &[0x8D, 0x04, 0x0E, 0xC3], None); // lea eax, [rsi+rcx]; ret
        let call = call(&process).register(6, 40).register(1, 2);
        let answer = run(&process, &call).unwrap();
        assert_eq!(answer.result.unwrap().rax, 42);
        assert_eq!(answer.written, []);
        for register in if wide { [4, 16] } else { [4, 8] } {
            assert_eq!(
                run(&process, &call.clone().register(register, 0)),
                Err(ProbeRefusal::RegisterNotSettable { register })
            );
        }
    }
}

#[test]
fn a_run_leaves_no_movable_memory_to_the_next() {
    let process = process(true, &[], Some("GlobalAlloc"));
    let options = EmulateOptions::new();
    let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
    let call = call(&process).arg(Arg::Int(2)).arg(Arg::Int(16));
    let first = env.call(&call, &options).unwrap();
    assert!(!env.probe.state.win_state().movable.is_empty());
    env.probe.state.restore();
    assert!(env.probe.state.win_state().movable.is_empty());
    assert_eq!(env.call(&call, &options), Ok(first));
}

#[test]
fn a_call_starts_from_the_state_another_left() {
    for wide in [false, true] {
        // add dword ptr [rsi], 2; mov eax, [rsi]; ret
        let process = process(wide, &[0x83, 0x06, 2, 0x8B, 0x06, 0xC3], None);
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        assert_eq!(env.save(), None);
        let first = env
            .call(&call(&process).arg(Arg::buffer([40, 0, 0, 0])), &options)
            .unwrap();
        assert_ne!(first.ending, ProbeEnding::Returned);
        assert_eq!(env.save(), None);

        let stack = env.probe.state.engine().reg_read(remu64::Register::RSP) & !0xFFF;
        let call = call(&process).register(6, stack);
        let mut add = |from: Option<SavedState>, value: Option<u8>| {
            let mut call = call.clone();
            call.start = from;
            call.writes.extend(value.map(|v| (stack, vec![v, 0, 0, 0])));
            let run = env.call(&call, &options).unwrap();
            (run.result.unwrap().rax, env.save().unwrap())
        };
        let (value, one) = add(None, Some(5));
        assert_eq!(value, 7);
        let (value, two) = add(Some(one), None);
        assert_eq!(value, 9);
        assert_eq!(add(Some(two), None).0, 11);
        assert_eq!(add(Some(one), None).0, 9);
        assert_eq!(add(Some(one), Some(30)).0, 32);

        let refuses = |env: &mut EmulationEnvironment<'_>, call: &Call| {
            let answer = env.call(call, &options);
            assert!(matches!(answer, Err(ProbeRefusal::StateNotUsable { .. })));
        };
        refuses(&mut env, &call.clone().resume(one));
        refuses(&mut env, &call.clone().after(one).world(World::default()));
        env.forget(one);
        refuses(&mut env, &call.clone().after(one));
    }
}

#[test]
fn a_run_goes_on_where_it_stopped() {
    for wide in [false, true] {
        // add eax, ecx; dec ecx; jnz -6; ret, the 32-bit `dec` as `FF /1`.
        let process = process(wide, &[0x01, 0xC8, 0xFF, 0xC9, 0x75, 0xFA, 0xC3], None);
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let call = call(&process).register(0, 0).register(1, 10);
        let whole = env.call(&call, &options).unwrap();
        assert_eq!(whole.result.unwrap().rax, 55);
        for steps in 0..whole.steps {
            let mut short = call.clone();
            short.limits.max_steps = steps;
            let first = env.call(&short, &options).unwrap();
            assert_eq!(first.steps, steps);
            let state = env.save().unwrap();
            let mut rest = call.clone();
            rest.registers.clear();
            let rest = rest.resume(state);
            for _ in 0..2 {
                let last = env.call(&rest, &options).unwrap();
                assert_eq!(last.steps, whole.steps - steps);
                assert_eq!(last.result, whole.result);
                assert_eq!(last.sp_delta, whole.sp_delta);
                // Something else in between changes nothing.
                env.call(&call, &options).unwrap();
            }
            if steps == 0 {
                let last = env.call(&rest.register(1, 2), &options).unwrap();
                assert_eq!(last.result.unwrap().rax, 3);
            }
        }
    }
}

#[test]
fn st0_is_given_only_when_it_is_occupied() {
    for wide in [false, true] {
        let answer = |code: &[u8]| {
            let process = process(wide, code, None);
            run(&process, &call(&process)).unwrap()
        };
        let one = answer(&[0xD9, 0xE8, 0xC3]); // fld1; ret
        assert_eq!(one.result.unwrap().st0, Some(F80::from_f64(1.0)));
        // fld1; fstp st(0); ret 12: the value is still there, the slot is empty.
        let empty = answer(&[0xD9, 0xE8, 0xDD, 0xD8, 0xC2, 12, 0]);
        assert_eq!(empty.result.unwrap().st0, None);
        assert_eq!(empty.sp_delta, Some(12));
    }
}

#[test]
fn an_unknown_api_is_named_with_its_arguments_and_no_file_is_looked_for() {
    for wide in [false, true] {
        let process = process(wide, &[], Some("NobodyModelsThis"));
        let mut call = call(&process);
        for value in 1..=6 {
            call = call.arg(Arg::Int(value));
        }
        PROBES.with(|probes| probes.set(0));
        let answer = run(&process, &call).unwrap();
        assert_eq!(PROBES.with(|probes| probes.get()), 0);
        assert!(
            matches!(&answer.ending, ProbeEnding::StoppedAtUnmodelledImport { name, .. } if name == "NobodyModelsThis"),
            "{:?}",
            answer.ending
        );
        assert_eq!(answer.calls.len(), 1);
        assert_eq!(answer.calls[0].args[..6], [1, 2, 3, 4, 5, 6]);
        assert_eq!(answer.calls[0].answered, CallModel::Unmodelled);
        // The control: the probe's own options can ask for the DLL's file.
        let asked = DiskImageOptions::new().library_directory("no such directory");
        let options = ProbeOptions::new().with_disk_images(asked);
        ProbeEnvironment::new_with(&process, process.image(), &options).unwrap();
        assert_eq!(PROBES.with(|probes| probes.get()) > 0, !wide);
    }
}

#[test]
fn a_limit_cuts_what_is_returned_and_says_so() {
    // mov edi, buffer; mov ecx, 0x3000; mov al, 7; rep stosb; ret
    let code = [0xB9, 0, 0x30, 0, 0, 0xB0, 7, 0xF3, 0xAA, 0xC3];
    let process = process(true, &[&[0x48, 0x89, 0xCF][..], &code].concat(), None);
    let mut call = call(&process).arg(Arg::out(0x3000));
    call.limits.max_returned = 0x3000;
    let answer = run(&process, &call).unwrap();
    assert_eq!(answer.buffers, [vec![7; 0x3000]]);
    assert_eq!(answer.written.len(), 1);
    assert_eq!(answer.written[0].bytes.len(), 0x3000 - 64);
    assert_eq!(answer.truncated.written, 64);
    call.limits.max_returned = 0x2fff;
    assert_eq!(
        run(&process, &call),
        Err(ProbeRefusal::LimitAboveCeiling {
            limit: ProbeLimitName::BufferBytes,
            value: 0x3000,
            ceiling: 0x2fff
        })
    );
}

#[test]
fn past_the_commit_limit_virtual_alloc_fails() {
    for wide in [false, true] {
        let process = process(wide, &[], Some("VirtualAlloc"));
        let mut call = call(&process);
        for value in [0, 0x2000, 0x3000, 4] {
            call = call.arg(Arg::Int(value));
        }
        assert_ne!(run(&process, &call).unwrap().result.unwrap().rax, 0);
        call.limits.max_commit = 0x1fff;
        assert_eq!(run(&process, &call).unwrap().result.unwrap().rax, 0);
    }
}

/// The walk of a module's resources is the run's work, so a limit and a cancel
/// reach it: a guest can ask for it in a loop.
#[test]
fn a_resource_search_is_counted() {
    for wide in [false, true] {
        let resources: Vec<_> = (1..=500)
            .map(|id| {
                fixture::Resource::new(fixture::ResName::Id(10), fixture::ResName::Id(id), 0, b"x")
            })
            .collect();
        let process = process_with(wide, &[], Some("FindResourceW"), &resources);
        let mut call = call(&process);
        for value in [0, 500, 10] {
            call = call.arg(Arg::Int(value));
        }
        assert_ne!(run(&process, &call).unwrap().result.unwrap().rax, 0);
        call.limits.max_accesses = 5_000;
        let ending = run(&process, &call).unwrap().ending;
        assert!(
            matches!(ending, ProbeEnding::WorkLimit { .. }),
            "{ending:?}"
        );
    }
}

/// The guest picks every address the door does arithmetic on.
#[test]
fn addresses_at_the_end_of_the_address_space_end_the_run() {
    // mov rcx, -4; mov [rcx], rcx
    let store = [0x48, 0xC7, 0xC1, 0xFC, 0xFF, 0xFF, 0xFF, 0x48, 0x89, 0x09];
    let stored = process(true, &store, None);
    let answer = run(&stored, &call(&stored)).unwrap();
    assert_ne!(answer.ending, ProbeEnding::Returned);
    assert_eq!(answer.written, []);
    // mov rsp, -8; jmp [slot]
    let stack = [0x48, 0xC7, 0xC4, 0xF8, 0xFF, 0xFF, 0xFF];
    let called = process(true, &stack, Some("NobodyModelsThis"));
    let answer = run(&called, &call(&called)).unwrap();
    assert_ne!(answer.ending, ProbeEnding::Returned);
}

fn guest(origin: &TracedOrigin) -> &StepRecord {
    match &origin.written {
        OriginWriter::Guest(record) => record,
        other => panic!("{other:?}"),
    }
}

/// Each byte a REP instruction copies comes from its own source byte.
#[test]
fn a_copied_byte_comes_from_the_byte_it_was_copied_from() {
    // mov rdi, rdx; mov rsi, rcx; mov ecx, 8; rep movsb; ret
    let code = [
        0x48, 0x89, 0xD7, 0x48, 0x89, 0xCE, 0xB9, 8, 0, 0, 0, 0xF3, 0xA4, 0xC3,
    ];
    let process = process(true, &code, None);
    let call = call(&process)
        .arg(Arg::buffer(*b"original"))
        .arg(Arg::out(16));
    let options = EmulateOptions::new();
    let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
    let run = env.call(&call, &options).unwrap();
    let to = run.written[0].va;
    let found = env
        .origin(&call, Place::memory(to + 3, 6), None, &options)
        .unwrap();
    assert_eq!(found.len(), 6);
    let copy = process.image().base() + 0x1000 + 11;
    for (n, origin) in found[..5].iter().enumerate() {
        assert_eq!(origin.place, Place::memory(to + 3 + n as u64, 1));
        assert_eq!(origin.region, Some(WriteRegion::Buffer { index: 1 }));
        let record = guest(origin);
        assert_eq!((record.step, record.va, record.length), (4, copy, 2));
        let bytes: Vec<_> = record.accesses.iter().map(|a| a.data[0]).collect();
        assert_eq!(bytes, [b"original"[3 + n]; 2]);
        // Who wrote that byte before? The run started with it.
        let source = Place::memory(record.accesses[0].address, 1);
        let source = env.origin(&call, source, Some(4), &options).unwrap();
        assert_eq!(source[0].written, OriginWriter::Start);
        assert_eq!(source[0].region, Some(WriteRegion::Buffer { index: 0 }));
    }
    assert_eq!(found[5].place, Place::memory(to + 8, 1));
    assert_eq!(found[5].written, OriginWriter::Start);
    assert_eq!(
        env.origin(
            &call,
            Place::memory(to, EMULATE_MAX_ORIGIN + 1),
            None,
            &options
        ),
        Err(ProbeRefusal::LimitAboveCeiling {
            limit: ProbeLimitName::OriginBytes,
            value: EMULATE_MAX_ORIGIN + 1,
            ceiling: EMULATE_MAX_ORIGIN,
        })
    );
}

#[test]
fn a_register_is_followed_to_the_instruction_that_wrote_it() {
    // mov eax, 5; mov al, 5; xor edx, edx; nop; ret
    let code = [0xB8, 5, 0, 0, 0, 0xB0, 5, 0x31, 0xD2, 0x90, 0xC3];
    let process = process(true, &code, None);
    let call = call(&process);
    let options = EmulateOptions::new();
    let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
    let mut origin = |number, before| {
        let place = Place::Register(Reg::General(number));
        let found = env.origin(&call, place, before, &options).unwrap();
        assert_eq!(found.len(), 1);
        found.into_iter().next().unwrap()
    };
    // The second write changed nothing and is still the last one; the rest of
    // the register came from before it.
    let last = origin(0, None);
    assert_eq!(guest(&last).step, 2);
    assert_eq!(guest(&last).inputs[0].register, Reg::General(0));
    assert_eq!(guest(&last).changed, []);
    let first = origin(0, Some(2));
    assert_eq!(guest(&first).step, 1);
    assert_eq!(guest(&first).changed[0].value, 5);
    assert_eq!(origin(0, Some(1)).written, OriginWriter::Start);
    // Cleared with itself: nothing it held before matters.
    assert_eq!(guest(&origin(2, None)).inputs, []);
    assert_eq!(origin(3, None).written, OriginWriter::Start);
}

#[test]
fn a_trace_lists_chosen_steps_and_counts_the_rest() {
    // mov ecx, 5; again: dec ecx; jnz again; mov eax, [0]; ret
    let code = [
        0xB9, 5, 0, 0, 0, 0xFF, 0xC9, 0x75, 0xFC, 0x8B, 4, 0x25, 0, 0, 0, 0, 0xC3,
    ];
    let process = process(true, &code, None);
    let call = call(&process);
    let start = process.image().base() + 0x1000;
    let options = EmulateOptions::new();
    let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
    let run = env.call(&call, &options).unwrap();
    assert_eq!(
        run.executed,
        [(start, 1), (start + 5, 5), (start + 7, 5), (start + 9, 1)]
    );
    let trace = Trace::of(start + 5..start + 6).skip(1).max(2);
    let traced = env.trace(&call, &trace, &options).unwrap();
    assert_eq!(traced.run, run);
    assert_eq!(traced.cut, 2);
    let counter: Vec<_> = traced
        .steps
        .iter()
        .map(|s| (s.step, s.inputs[0].value, s.changed[0].value))
        .collect();
    assert_eq!(counter, [(4, 4, 3), (6, 3, 2)]);
    let fault = env
        .trace(&call, &Trace::of(start + 9..start + 10), &options)
        .unwrap();
    assert_eq!(fault.steps.len(), 1);
    assert!(!fault.steps[0].completed);
    assert_eq!(fault.steps[0].accesses, []);
}

#[test]
fn x87_registers_are_followed_by_their_place() {
    // fld1; fldpi; faddp; ret
    let code = [0xD9, 0xE8, 0xD9, 0xEB, 0xDE, 0xC1, 0xC3];
    let process = process(true, &code, None);
    let call = call(&process);
    let options = EmulateOptions::new();
    let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
    let found = env
        .origin(&call, Place::Register(Reg::X87(7)), None, &options)
        .unwrap();
    let sum = guest(&found[0]);
    assert_eq!(sum.step, 3);
    let inputs: Vec<_> = sum.inputs.iter().map(|i| i.register).collect();
    assert!(inputs.contains(&Reg::X87(6)), "{inputs:?}");
    assert!(inputs.contains(&Reg::X87(7)), "{inputs:?}");
}

#[test]
fn floating_point_arguments_go_where_the_abi_puts_them() {
    // movsd xmm0, [rsp+28h]; addsd xmm0, xmm1; cvtss2sd xmm2, xmm2; addsd xmm0, xmm2; ret
    let code = [
        0xF2, 0x0F, 0x10, 0x44, 0x24, 0x28, 0xF2, 0x0F, 0x58, 0xC1, 0xF3, 0x0F, 0x5A, 0xD2, 0xF2,
        0x0F, 0x58, 0xC2, 0xC3,
    ];
    let wide = process(true, &code, None);
    let call_wide = call(&wide)
        .arg(Arg::Int(7))
        .arg(Arg::double(1.5))
        .arg(Arg::float(0.25))
        .arg(Arg::Int(7))
        .arg(Arg::double(8.0));
    let result = run(&wide, &call_wide).unwrap().result.unwrap();
    assert_eq!(f64::from_bits(result.xmm0 as u64), 9.75);
    // fld qword [esp+4]; fadd dword [esp+12]; ret 12
    let code = [0xDD, 0x44, 0x24, 4, 0xD8, 0x44, 0x24, 12, 0xC2, 12, 0];
    let narrow = process(false, &code, None);
    let call_narrow = call(&narrow).arg(Arg::double(1.5)).arg(Arg::float(0.25));
    let result = run(&narrow, &call_narrow).unwrap().result.unwrap();
    assert_eq!(result.st0, Some(F80::from_f64(1.75)));
    // mov eax, ecx; ret 4: a float takes no register from the integer after it.
    let fast = process(false, &[0x89, 0xC8, 0xC2, 4, 0], None);
    let mut call_fast = call(&fast).arg(Arg::float(1.0)).arg(Arg::Int(5));
    call_fast.abi = ProbeAbi::Fastcall;
    assert_eq!(run(&fast, &call_fast).unwrap().result.unwrap().rax, 5);
}

#[test]
fn a_damaged_and_patched_image_runs_as_far_as_it_is_there() {
    for wide in [false, true] {
        // mov eax, 1; ret; and at 0x1800 of the section: nop..., into the cut part.
        let mut text = vec![0x90; 0x3000];
        text[..6].copy_from_slice(&[0xB8, 1, 0, 0, 0, 0xC3]);
        let pe = if wide { Fixture::x64() } else { Fixture::x86() };
        let pe = pe.size_of_image(0x10000).section(Section::text(text));
        let mut file = pe.build();
        file.truncate(file.len() - 0x1400);
        assert!(PeProcess::from_bytes("cut.dll", &file).is_err());

        let (mut image, _) = PeImage::load_lenient(&file).unwrap();
        let base = image.base();
        image.patch(base + 0x1001, &[42]).unwrap();
        assert!(image.patch(base + 0x3800, &[42]).is_err(), "never there");
        assert!(image.patch(base - 1, &[42]).is_err());
        assert!(image.patch(base + 0xffff, &[1, 2]).is_err());
        let process = PeProcess::from_image("cut.dll", image).unwrap();
        let mut call = call(&process);
        assert_eq!(run(&process, &call).unwrap().result.unwrap().rax, 42);

        // The last whole page was never there: the run stops on reaching it.
        call.entry_va = base + 0x2800;
        let answer = run(&process, &call).unwrap();
        assert!(
            !matches!(answer.ending, ProbeEnding::Returned),
            "{:?}",
            answer.ending
        );
        let last = answer.executed.last().unwrap().0;
        assert!(last < base + 0x3000, "{last:#x}");
    }
}

#[test]
fn saved_overlays_and_restored_origin_keep_the_installed_payload_in_one_family() {
    use crate::{Budget, BudgetResource, EmulatorError};
    use remu64::{Permission, memory::MemoryTrait};

    // mov eax, 42; ret
    let process = process(false, &[0xb8, 42, 0, 0, 0, 0xc3], None);
    let entry = call(&process);
    let default = EmulateOptions::new();
    let installed = installed_payload(&process);
    let limit = installed + 16 * PAGE;
    let options = default.with_budget(Budget {
        host_bytes: Some(limit),
        ..Budget::default()
    });
    let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
    env.probe.state.restore();
    let usage = |env: &mut EmulationEnvironment<'_>| {
        let engine = env.probe.state.engine();
        assert_eq!(engine.budget().host_bytes, Some(limit));
        engine.budget_spent().unwrap().host_bytes
    };
    assert_eq!(usage(&mut env), installed);
    let first = env.call(&entry, &options).unwrap();
    assert_eq!(first.ending, ProbeEnding::Returned);
    assert_eq!(first.result.unwrap().rax, 42);
    let saved = env.save().unwrap();
    let retained = usage(&mut env);
    assert!(retained >= installed + PAGE);

    env.probe.state.restore();
    assert_eq!(usage(&mut env), retained);
    let bytes = (limit - retained + PAGE) as usize;
    let base = env.probe.state.place(&process, bytes as u64).unwrap();
    let declined = env
        .probe
        .state
        .engine()
        .memory
        .map(base, bytes, Permission::READ);
    assert!(
        matches!(declined, Err(EmulatorError::BudgetExhausted {
        resource: BudgetResource::HostMemory, limit: actual, spent,
    }) if actual == limit && spent == retained),
        "{declined:?}"
    );
    assert_eq!(usage(&mut env), retained);

    env.forget(saved);
    assert_eq!(usage(&mut env), installed);
    env.probe
        .state
        .engine()
        .memory
        .map(base, bytes, Permission::READ)
        .unwrap();
    assert_eq!(usage(&mut env), installed + bytes as u64);
}

fn installed_payload(process: &PeProcess) -> u64 {
    let mut env =
        EmulationEnvironment::new(process, process.image(), &EmulateOptions::new()).unwrap();
    env.probe.state.engine().budget_spent().unwrap().host_bytes
}

fn payload_options(limit: u64) -> EmulateOptions {
    EmulateOptions::new().with_budget(crate::facts::Budget {
        host_bytes: Some(limit),
        ..Default::default()
    })
}

fn refused_before_guest(
    env: &mut EmulationEnvironment<'_>,
    input: &Call,
    options: &EmulateOptions,
    operation: &str,
    ceiling: u64,
) {
    let error = env.call(input, options).unwrap_err();
    assert!(
        matches!(&error, ProbeRefusal::BudgetExhausted {
        operation: where_, resource: crate::facts::BudgetResource::HostMemory,
        limit, spent, ..
    } if *where_ == operation && *limit == ceiling && *spent <= ceiling),
        "{error:?}"
    );
    assert_eq!(
        env.probe
            .state
            .engine()
            .budget_spent()
            .unwrap()
            .instructions,
        0
    );
    assert_eq!(env.save(), None);
}

#[test]
fn frame_budget_refusal_is_distinct_from_install_and_runtime_in_both_guest_widths() {
    let code = [0xB8, 42, 0, 0, 0, 0xC3]; // mov eax, 42; ret
    for (wide, operation) in [
        (false, "laying the 32-bit frame"),
        (true, "laying the Win64 frame"),
    ] {
        let process = process(wide, &code, None);
        let input = call(&process);
        let installed = installed_payload(&process);
        let options = payload_options(installed);
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        refused_before_guest(&mut env, &input, &options, operation, installed);
        drop(env);

        let roomy = payload_options(installed + 16 * PAGE);
        let mut env = EmulationEnvironment::new(&process, process.image(), &roomy).unwrap();
        let run = env.call(&input, &roomy).unwrap();
        assert_eq!(run.ending, ProbeEnding::Returned);
        assert_eq!(run.result.unwrap().rax, 42);
    }
}

#[test]
fn a_buffer_or_state_write_can_be_refused_before_any_guest_instruction() {
    let process = process(false, &[0xB8, 42, 0, 0, 0, 0xC3], None);
    let input = call(&process);
    let limit = installed_payload(&process) + 16 * PAGE;
    let options = payload_options(limit);
    let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
    let stack = env.probe.state.engine().reg_read(remu64::Register::RSP);
    let target = (stack & !(PAGE - 1)) - 64 * PAGE;
    let bytes = (32 * PAGE) as usize;
    let cases = [
        (
            input.clone().arg(Arg::out(bytes)),
            "laying an argument buffer",
        ),
        (
            input.clone().write(target, vec![1; bytes]),
            "writing into the state",
        ),
    ];
    for (test, operation) in cases {
        refused_before_guest(&mut env, &test, &options, operation, limit);
    }
    let run = env.call(&input, &options).unwrap();
    assert_eq!(run.ending, ProbeEnding::Returned);
    assert_eq!(run.result.unwrap().rax, 42);
}

#[test]
fn tls_payload_refusal_is_typed_before_guest_entry() {
    let data_base = fixture::PREFERRED_BASE_32 as u32 + fixture::DATA_RVA;
    let raw = data_base + 0x100;
    let raw_len = 32 * PAGE as u32;
    let index = data_base + 0x40;
    let mut data = vec![0; (raw_len + 0x100) as usize];
    // IMAGE_TLS_DIRECTORY32: raw start/end, index, no callbacks or zero fill.
    for (slot, word) in data
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([raw, raw + raw_len, index])
    {
        *slot = word.to_le_bytes();
    }
    let bytes = Fixture::x86()
        .section(Section::text(vec![0xB8, 42, 0, 0, 0, 0xC3]))
        .section(Section::data(data))
        .size_of_image(0x40000)
        .directory(9, fixture::DATA_RVA, 24)
        .build();
    let process = PeProcess::from_bytes("tls-budget.dll", &bytes).unwrap();
    let tls = process.image().tls_directory().unwrap().unwrap();
    assert_eq!(tls.template_size(), Some(u64::from(raw_len)));
    let input = call(&process);
    let installed = installed_payload(&process);
    let limit = installed + 16 * PAGE;
    let options = payload_options(limit);
    let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
    refused_before_guest(
        &mut env,
        &input,
        &options,
        "laying out thread-local data",
        limit,
    );
    drop(env);

    let roomy = payload_options(installed + 128 * PAGE);
    let mut env = EmulationEnvironment::new(&process, process.image(), &roomy).unwrap();
    let run = env.call(&input, &roomy).unwrap();
    assert_eq!(run.ending, ProbeEnding::Returned);
    assert_eq!(run.result.unwrap().rax, 42);
}

/// `add eax, ecx; dec ecx; jnz -6; ret`: ten turns of three steps, then `ret`.
const LOOP: [u8; 7] = [0x01, 0xC8, 0xFF, 0xC9, 0x75, 0xFA, 0xC3];

#[test]
fn stats_add_up_to_what_the_run_reports() {
    for wide in [false, true] {
        let process = process(wide, &LOOP, None);
        let options = EmulateOptions::new();
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let call = call(&process).register(0, 0).register(1, 10);
        let run = env.call(&call, &options).unwrap();
        let stats = &run.stats;
        assert_eq!(run.ending, ProbeEnding::Returned);
        assert_eq!(stats.steps, Used::of(run.steps, call.limits.max_steps));
        assert_eq!(stats.steps.used, 31);
        assert_eq!(stats.guest_steps + stats.api_steps, stats.steps.used);
        assert_eq!(stats.api_steps, 0);
        let executed: u64 = run.executed.iter().map(|(_, count)| count).sum();
        assert_eq!(executed, stats.guest_steps);
        assert_eq!(stats.accesses.limit, call.limits.max_accesses);
        assert_eq!(stats.bytes_written.limit, call.limits.max_bytes_written);
        assert_eq!(stats.commit, Used::of(0, call.limits.max_commit));
        assert_eq!(
            stats.calls_listed,
            Used::of(0, call.limits.max_calls as u64)
        );
        assert!(stats.imports.is_empty());
        assert_eq!(stats.registers.gpr.len(), if wide { 16 } else { 8 });
        assert_eq!(stats.registers.gpr[0], 55);
        assert_eq!(stats.registers.gpr[1], 0);
        assert_eq!(stats.handler_calls, 0);
        // The same call again, and as a trace, gives the same stats.
        assert_eq!(env.call(&call, &options).unwrap(), run);
        let trace = Trace::of(0..0);
        assert_eq!(env.trace(&call, &trace, &options).unwrap().run, run);
    }
}

#[test]
fn a_step_limit_leaves_the_registers_where_it_stopped() {
    for wide in [false, true] {
        let process = process(wide, &LOOP, None);
        let mut call = call(&process).register(0, 0).register(1, 10);
        call.limits.max_steps = 3;
        let run = run(&process, &call).unwrap();
        assert!(
            matches!(run.ending, ProbeEnding::StepLimit { .. }),
            "{:?}",
            run.ending
        );
        let stats = &run.stats;
        assert_eq!(stats.steps, Used::of(3, 3));
        // add, dec and the taken jnz ran: the add is next.
        assert_eq!(stats.registers.rip, process.image().base() + 0x1000);
        assert_eq!(stats.registers.gpr[0], 10);
        assert_eq!(stats.registers.gpr[1], 9);
    }
}

#[test]
fn every_import_is_counted_whatever_the_call_list_keeps() {
    for wide in [false, true] {
        let process = process(wide, &[], Some("VirtualAlloc"));
        let mut call = call(&process);
        for value in [0, 0x2000, 0x3000, 4] {
            call = call.arg(Arg::Int(value));
        }
        for max_calls in [0, 1] {
            call.limits.max_calls = max_calls;
            let run = run(&process, &call).unwrap();
            let stats = &run.stats;
            assert_eq!(
                stats.calls_listed,
                Used::of(max_calls as u64, max_calls as u64)
            );
            assert_eq!(run.truncated.calls, 1 - max_calls as u64);
            assert_eq!(stats.imports.len(), 1);
            let import = &stats.imports[0];
            assert_eq!(import.name, "VirtualAlloc");
            assert_eq!(import.calls, 1);
            assert_eq!(import.answered.shim, 1);
            assert_eq!(import.first.map(|(_, step)| step), Some(2));
            assert_eq!(stats.api_steps, 1);
            assert_eq!(stats.guest_steps + stats.api_steps, run.steps);
            let total: u64 = stats.imports.iter().map(|import| import.calls).sum();
            assert_eq!(total, stats.calls_listed.used + run.truncated.calls);
            // What VirtualAlloc committed, at its most.
            assert_eq!(stats.commit.used, 0x2000);
        }
        call.limits.max_commit = 0x1fff;
        let refused = run(&process, &call).unwrap();
        assert_eq!(refused.result.unwrap().rax, 0);
        assert_eq!(refused.stats.commit, Used::of(0, 0x1fff));
    }
}

#[test]
fn what_is_returned_is_counted_against_its_limit() {
    // mov edi, buffer; mov ecx, 0x3000; mov al, 7; rep stosb; ret
    let code = [0xB9, 0, 0x30, 0, 0, 0xB0, 7, 0xF3, 0xAA, 0xC3];
    let process = process(true, &[&[0x48, 0x89, 0xCF][..], &code].concat(), None);
    let mut call = call(&process).arg(Arg::out(0x3000));
    call.limits.max_returned = 0x3000;
    let run = run(&process, &call).unwrap();
    assert_eq!(run.stats.returned, Used::of(0x3000, 0x3000));
    assert_eq!(run.stats.bytes_written.used, 0x3000);
    // mov rdi, rcx; mov ecx; mov al; rep stosb; ret: a REP instruction is one step.
    assert_eq!(run.stats.guest_steps, 5);
}

#[test]
fn the_last_run_is_measured_and_an_early_refusal_is_not() {
    let process = process(true, &LOOP, None);
    let options = EmulateOptions::new();
    let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
    assert_eq!(env.last_measured(), None);
    let call = call(&process).register(0, 0).register(1, 10);
    env.call(&call, &options).unwrap();
    let first = env.last_measured().unwrap();
    assert!(first.engine.decodes > 0, "{first:?}");
    assert!(first.engine.decodes <= 31, "{first:?}");
    // The same code again is in the decode cache.
    env.call(&call, &options).unwrap();
    let second = env.last_measured().unwrap();
    assert!(second.engine.decodes < first.engine.decodes, "{second:?}");
    let mut refused = call.clone();
    refused.limits.max_commit = MAX_GUEST_COMMIT + 1;
    assert!(env.call(&refused, &options).is_err());
    assert_eq!(env.last_measured(), None);
}

#[test]
fn a_cancelled_run_is_measured() {
    let process = process(true, &[0xEB, 0xFE], None); // jmp $
    // Not at the entry check: armed after the environment is built (which
    // polls too), the first polls go by and a later one cancels.
    let polls = std::sync::Arc::new(AtomicU64::new(0));
    let armed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (seen, on) = (std::sync::Arc::clone(&polls), std::sync::Arc::clone(&armed));
    let cancel: CancelProbe = std::sync::Arc::new(move || {
        on.load(Ordering::Relaxed) && seen.fetch_add(1, Ordering::Relaxed) > 2
    });
    let options = EmulateOptions::new().with_cancel(cancel);
    let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
    armed.store(true, Ordering::Relaxed);
    assert_eq!(
        env.call(&call(&process), &options),
        Err(ProbeRefusal::Cancelled)
    );
    let measured = env.last_measured().unwrap();
    assert!(measured.engine.decodes > 0, "{measured:?}");
    assert!(polls.load(Ordering::Relaxed) > 3);
}

#[test]
fn a_handler_ending_is_read_by_its_role() {
    use crate::winapi::{HandlerEnd, HandlerRole};
    let run = |role, returned: Option<u64>, resumed, failed| ProbeHandlerRun {
        code: 0xC000_0005,
        flags: 0,
        information: Vec::new(),
        fault: 0x1000,
        handler: 0x2000,
        depth: 1,
        role,
        registration: None,
        returned,
        resumed,
        failed,
    };
    let minus_one = Some(u64::from(u32::MAX));
    for (role, value, end) in [
        (
            HandlerRole::SehHandler,
            Some(0),
            HandlerEnd::ContinueExecution,
        ),
        (
            HandlerRole::LanguageHandler,
            Some(1),
            HandlerEnd::ContinueSearch,
        ),
        (
            HandlerRole::SehHandler,
            Some(2),
            HandlerEnd::NestedException,
        ),
        (HandlerRole::SehHandler, Some(3), HandlerEnd::CollidedUnwind),
        (
            HandlerRole::SehHandler,
            Some(9),
            HandlerEnd::Unknown { value: 9 },
        ),
        (
            HandlerRole::VectoredHandler,
            minus_one,
            HandlerEnd::ContinueExecution,
        ),
        (
            HandlerRole::VectoredHandler,
            Some(0),
            HandlerEnd::ContinueSearch,
        ),
        (
            HandlerRole::VectoredHandler,
            Some(1),
            HandlerEnd::Unknown { value: 1 },
        ),
        (
            HandlerRole::ScopeFilter,
            Some(1),
            HandlerEnd::ExecuteHandler,
        ),
        (
            HandlerRole::UnhandledFilter,
            Some(0),
            HandlerEnd::ContinueSearch,
        ),
        // A 64-bit return with garbage above bit 31 is read as EAX.
        (
            HandlerRole::ScopeFilter,
            Some(0xDEAD_0000_FFFF_FFFF),
            HandlerEnd::ContinueExecution,
        ),
        (HandlerRole::ScopeFinally, Some(7), HandlerEnd::Returned),
        (HandlerRole::SehHandler, None, HandlerEnd::Unfinished),
    ] {
        assert_eq!(
            run(role, value, None, false).ended(),
            end,
            "{role:?} {value:?}"
        );
    }
    let unwound = run(HandlerRole::SehHandler, Some(0), Some(0x3000), false);
    assert_eq!(unwound.ended(), HandlerEnd::Unwound { at: 0x3000 });
    assert_eq!(
        run(HandlerRole::SehHandler, Some(0), Some(0x3000), true).ended(),
        HandlerEnd::Failed
    );
}
