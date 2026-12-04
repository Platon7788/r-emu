//! The 32-bit call boundary, in both directions, with the **guest** as judge.
//!
//! Two halves, and one shared claim: at 32 bits the stack pointer is part of
//! the answer, and it is the part no return value can show.
//!
//! - **Inbound** (Stage 6.6) — a 32-bit guest `call`s an emulated import. The
//!   trampoline has to read a **4-byte** return address, move ESP by four, and
//!   then **pop the callee's arguments**, because a Win32 API is `__stdcall`
//!   and the callee pops. Every test below measures that from inside the guest:
//!   the body records ESP, makes the call, and reports the difference. A
//!   trampoline that pops nothing returns a perfectly good value and leaves the
//!   guest four bytes per argument out.
//! - **Outbound** (Stage 6.5) — this crate calls a 32-bit function. The callee's
//!   own `ret imm16` carries the *compiler's* view of how big the argument area
//!   is, so `esp_after == entry_esp + 4 + expected_callee_pop` is an
//!   independent check on the marshalling rather than a restatement of it. Win64
//!   has no callee-pop convention and can offer nothing like it.
//!
//! The hardware-referenced half of all this is `win32_abi_oracle.rs`, which
//! takes the argument counts and the placement to the host. This file is the
//! part that needs no `i686` toolchain (except the optional embedding fixture):
//! its synthetic tests run both sides inside the emulator.

mod cxx_fixture;

use anyhow::Result;
use iced_x86::IcedError;
use iced_x86::code_asm::*;
use rdex::process_trait::VmMemory;
use rdex::win32_call::{Abi, Win32Argument};
use rdex::winapi::ShimAbi;
use rdex::{ApiCall, FunctionExecutor, ModuleInfo, ProcessArchitecture, ProcessTrait, ReturnKind};
use remu64::Permission;
use remu64::memory::{MemoryTrait as _, OwnedMemory};

/// Where each test's hand-assembled 32-bit body is mapped. Inside the 32-bit
/// address space and clear of every band the layout reserves.
const CODE: u64 = 0x0060_0000;
/// The TEB the fixture process reports, which is where the 32-bit layout puts
/// one.
const TEB: u64 = 0x7020_0000;
const TEB_SIZE: usize = 0x2000;

/// A 32-bit process with no modules and no memory of its own.
///
/// The architecture is the *only* thing that makes this fixture 32-bit:
/// everything downstream — `Mode32`, `set_fs_base`, the address-space bands,
/// the TEB shape, the 4-byte return address — is chosen from it. That is Stage
/// 6.1's whole point, and this file is a test of it as much as of the ABI.
struct Bare32;

impl ProcessTrait for Bare32 {
    fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
        None
    }
    fn get_module_base_address(&self, _name: &str) -> Option<u64> {
        None
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        Vec::new()
    }
    fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
        None
    }
    fn create_memory(&self) -> Result<VmMemory> {
        Ok(std::sync::Arc::new(OwnedMemory::new()))
    }
    fn get_teb_address(&self) -> Result<u64> {
        Ok(TEB)
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        ProcessArchitecture::X86
    }
}

static PROCESS: Bare32 = Bare32;

fn executor() -> FunctionExecutor<'static> {
    let mut executor = FunctionExecutor::new(&PROCESS).unwrap();
    executor.install_windows_environment().unwrap();

    let memory = &mut executor.vm_context.engine.memory;
    memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    memory
        .map(TEB, TEB_SIZE, Permission::READ | Permission::WRITE)
        .unwrap();
    executor
}

/// Assemble at **bitness 32**, which is the bitness the guest decodes at.
fn assemble32(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut assembler = CodeAssembler::new(32).unwrap();
    build(&mut assembler).unwrap();
    assembler.assemble(CODE).unwrap()
}

/// The trampoline address of a registered API, which is what the guest `call`s.
fn trampoline(executor: &mut FunctionExecutor<'_>, name: &str) -> u64 {
    executor
        .windows_environment()
        .unwrap()
        .trampoline(name)
        .unwrap_or_else(|| panic!("`{name}` should be registered"))
}

/// A guest body that pushes `args` right to left, calls `target`, and returns
/// **how far ESP failed to come back** — zero when the call is balanced.
///
/// This is the measurement the whole inbound half rests on, and it is taken
/// from inside the guest on purpose: the alternative is for the test to compute
/// where ESP ought to be, which is the same arithmetic the trampoline does and
/// so no check at all.
fn body_measuring_stack_drift(target: u64, args: &[u32]) -> Vec<u8> {
    assemble32(|a| {
        a.mov(esi, esp)?;
        for &argument in args.iter().rev() {
            a.push(argument as i32)?;
        }
        a.call(target)?;
        // ESI - ESP is what the call cost the stack: 0 when the callee popped
        // exactly its own arguments, positive when it popped too few. ESP is
        // then *restored* from ESI before returning, so a body that measures a
        // wrong pop still returns cleanly and reports the number. Without that
        // the drift eats this function's own return address and the test sees a
        // fetch at some unmapped address instead of the measurement — which is
        // the real failure mode, faithfully, and is exactly the "surfaces far
        // from its cause" this whole item is about. It is just not a readable
        // measurement.
        a.mov(ecx, esp)?;
        a.mov(esp, esi)?;
        a.sub(esi, ecx)?;
        a.mov(eax, esi)?;
        a.ret()
    })
}

/// Replace `name`'s handler with one that does nothing, **keeping the callee
/// stack discipline the crate registered it with**.
///
/// The measurements below push zeroes, and a real handler handed a null
/// `SRWLOCK*` or a null `const char*` fails the run before ESP can be looked
/// at. What is under test is the pop, not the shim, so the shim is replaced —
/// but the [`ShimAbi`] is read back out of the environment rather than written
/// here, so the count being measured is still the one `register_defaults`
/// chose. Writing `ShimAbi::stdcall(1)` at the call site instead would make
/// these tests a comparison of this file with itself.
fn with_trivial_handler(executor: &mut FunctionExecutor<'_>, name: &str) -> ShimAbi {
    let environment = executor.windows_environment().unwrap();
    let abi = environment
        .registered_abis()
        .into_iter()
        .find(|(registered, _)| registered.eq_ignore_ascii_case(name))
        .unwrap_or_else(|| panic!("`{name}` is not registered"))
        .1;
    environment
        .register(name, abi, |_call: &mut ApiCall<'_>| Ok(0))
        .unwrap();
    abi
}

/// Run `body` at [`CODE`] as a zero-argument `__cdecl` function and hand back
/// the whole outcome.
fn run(executor: &mut FunctionExecutor<'_>, body: &[u8]) -> Result<rdex::Win32CallOutcome> {
    executor.vm_context.engine.memory.write(CODE, body)?;
    executor.execute_win32_function(CODE, Abi::Cdecl32, vec![], ReturnKind::InRegister)
}

// ---------------------------------------------------------------------------
// Inbound: the trampoline pops the callee's arguments.
// ---------------------------------------------------------------------------

/// `Sleep(DWORD)` is `__stdcall` with one argument, so the callee pops four
/// bytes. A trampoline that pops nothing leaves ESP four bytes low.
#[test]
fn a_32_bit_trampoline_pops_a_one_argument_stdcall_shim() {
    let mut executor = executor();
    let target = trampoline(&mut executor, "Sleep");
    let body = body_measuring_stack_drift(target, &[0]);

    let outcome = run(&mut executor, &body).unwrap();
    assert_eq!(
        outcome.eax, 0,
        "Sleep is __stdcall(1), so the callee pops its own 4 bytes and the guest's ESP must come \
         back exactly where it was — it is {} bytes short",
        outcome.eax
    );
}

/// The same claim across the whole shape of the shim set: every distinct
/// registered argument count, each name taken from the environment's own
/// registration so the count under test is the one the crate registered.
///
/// The set of counts is asserted rather than assumed: 0 to 9, and `RegQueryInfoKey`'s 12.
/// Seven arrived with `EventWriteTransfer`, whose six declared parameters
/// occupy seven slots — a `REGHANDLE` is `ULONGLONG` and takes two of them at
/// 32 bits — and it is the one a `0..=5` loop would have skipped entirely.
///
/// **Six was missing until the kernel object table**, because no shim took six
/// slots; `CreateSemaphoreExW` does, with six declared parameters and no wide
/// one among them. Pinning the list exactly is what turned that into a red
/// build rather than a silently unexercised arity: the wave that added the
/// object table had to come here and say so.
fn check_pops(of: std::ops::Range<u8>) {
    let mut survey = executor();
    let arities: Vec<(String, u8)> = survey
        .windows_environment()
        .unwrap()
        .registered_abis()
        .into_iter()
        .filter_map(|(name, abi)| abi.argc().map(|argc| (name.to_string(), argc)))
        .collect();

    // A ratchet, not decoration: if this list ever came back empty — a filter
    // that matched nothing, a registration path that stopped recording the ABI
    // — every assertion below would vacuously pass.
    assert!(
        arities.len() >= 128,
        "the environment registers 145 __stdcall shims (measured 2026-09-18, wave 5 task 6); only {} came back with a count",
        arities.len()
    );
    let mut seen: Vec<u8> = arities.iter().map(|(_, argc)| *argc).collect();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(
        seen,
        vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12],
        "every registered arity must be exercised, or the pop is only checked at the widths that \
         happen to be common. Eight is `WideCharToMultiByte`'s, seven is `EventWriteTransfer`'s and six is \
         `CreateSemaphoreExW`'s, and all are ones a `0..=5` sweep would have missed"
    );

    // One name per distinct arity is enough: the pop is `4 * argc` and the
    // handler is irrelevant to it, so running all 130 would repeat the same
    // eight measurements sixteen times over. The loop is over the counts that
    // were just measured, not over a range this file chose.
    for arity in seen.into_iter().filter(|arity| of.contains(arity)) {
        let (name, argc) = arities
            .iter()
            .find(|(_, candidate)| *candidate == arity)
            .expect("every arity was just asserted to be present");
        let mut executor = executor();
        with_trivial_handler(&mut executor, name);
        let target = trampoline(&mut executor, name);
        let args = vec![0u32; *argc as usize];
        let body = body_measuring_stack_drift(target, &args);

        let outcome = run(&mut executor, &body)
            .unwrap_or_else(|error| panic!("calling `{name}` with {argc} arguments: {error}"));
        assert_eq!(
            outcome.eax, 0,
            "`{name}` is __stdcall({argc}), so the guest's ESP must come back where it was; it \
             is {} bytes short",
            outcome.eax
        );
    }
}

#[test]
fn the_pop_matches_the_registered_count_for_every_arity_below_six() {
    check_pops(0..6);
}

#[test]
fn the_pop_matches_the_registered_count_for_every_arity_from_six() {
    check_pops(6..u8::MAX);
}

/// The mutation, injected through the public API rather than by editing the
/// source: register a handler under a name with **one argument too few** and
/// watch the guest's stack come back wrong by exactly four bytes.
///
/// This is what makes the tests above a check rather than a coincidence. If
/// `service_trampoline` popped nothing — or popped a constant — this case would
/// agree with the correct one and both would be green.
#[test]
fn a_count_one_too_small_leaves_the_guest_four_bytes_short() {
    let mut executor = executor();
    executor
        .windows_environment()
        .unwrap()
        // The real `Sleep` is `__stdcall(1)`. Registered as taking none, the
        // trampoline pops none.
        .register("Sleep", ShimAbi::stdcall(0), |_call: &mut ApiCall<'_>| {
            Ok(0)
        })
        .unwrap();

    let target = trampoline(&mut executor, "Sleep");
    let body = body_measuring_stack_drift(target, &[0x1234]);
    let outcome = run(&mut executor, &body).unwrap();

    assert_eq!(
        outcome.eax, 4,
        "a __stdcall shim registered with one argument too few must leave the guest's ESP short \
         by exactly one 4-byte slot — otherwise the pop is not being taken from the registration \
         at all"
    );
}

/// `__cdecl` pops nothing, and the *caller* cleans up. A trampoline that popped
/// `4 * argc` for a CRT function would take the guest's stack with it.
#[test]
fn a_cdecl_shim_pops_nothing_and_the_guest_cleans_up() {
    let mut executor = executor();
    assert_eq!(
        with_trivial_handler(&mut executor, "strlen"),
        ShimAbi::Cdecl,
        "the convention under test is the one `register_defaults` chose for `strlen`, not one \
         this test picked"
    );
    let target = trampoline(&mut executor, "strlen");
    // The guest pushes one argument, calls, and cleans up itself — which is
    // what a `__cdecl` call site compiles to.
    let body = assemble32(|a| {
        a.mov(esi, esp)?;
        a.push(0)?;
        a.call(target)?;
        a.add(esp, 4)?;
        a.sub(esi, esp)?;
        a.mov(eax, esi)?;
        a.ret()
    });

    let outcome = run(&mut executor, &body).unwrap();
    assert_eq!(
        outcome.eax, 0,
        "`strlen` is __cdecl: the trampoline must pop nothing, because the guest's own `add esp, \
         4` is the pop"
    );
}

/// A 64-bit-only export, called from a 32-bit guest, fails the run naming the
/// fact — before any stack arithmetic, so there is no pop to measure and no
/// value to misread.
///
/// `RtlLookupFunctionEntry` is registered [`ShimAbi::X64Only`] because no
/// 32-bit system DLL exports it (x86 has no `.pdata`); a 32-bit guest can only
/// have reached its trampoline through this layer's name-only `GetProcAddress`,
/// where Windows would have answered `NULL`. The refusal is the honest answer
/// and the message says why.
#[test]
fn a_64_bit_only_export_refuses_a_32_bit_caller_by_name() {
    let mut executor = executor();
    let abi = executor
        .windows_environment()
        .unwrap()
        .registered_abis()
        .into_iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("RtlLookupFunctionEntry"))
        .expect("RtlLookupFunctionEntry is registered")
        .1;
    assert_eq!(
        abi,
        ShimAbi::X64Only,
        "the convention under test is the one `register_defaults` chose"
    );
    let target = trampoline(&mut executor, "RtlLookupFunctionEntry");
    let body = body_measuring_stack_drift(target, &[0, 0, 0, 0]);

    let error = run(&mut executor, &body)
        .expect_err("a 32-bit call of a 64-bit-only export must fail the run")
        .to_string();
    for needle in ["RtlLookupFunctionEntry", "32-bit guest", ".pdata", "NULL"] {
        assert!(
            error.contains(needle),
            "the refusal must name the API, the guest width, the missing table and what Windows would have answered; it says: {error}"
        );
    }
}

/// The two context shims that *do* exist on x86 — `RtlCaptureContext`
/// (`_RtlCaptureContext@4`) and `RtlRestoreContext` (`__cdecl`) — carry the
/// x86 callee's convention, and refuse a 32-bit caller for a different
/// reason than the 64-bit-only rows: the record is the 32-bit `CONTEXT`,
/// which this layer does not model. The refusal names that, and the fact
/// that a 32-bit guest's frames live in the `FS:[0]` chain.
#[test]
fn the_two_context_shims_x86_has_refuse_a_32_bit_caller_naming_the_record() {
    for (name, abi, args) in [
        ("RtlCaptureContext", ShimAbi::stdcall(1), &[0u32][..]),
        ("RtlRestoreContext", ShimAbi::Cdecl, &[0u32, 0][..]),
    ] {
        let mut executor = executor();
        let registered = executor
            .windows_environment()
            .unwrap()
            .registered_abis()
            .into_iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .unwrap_or_else(|| panic!("{name} is registered"))
            .1;
        assert_eq!(
            registered, abi,
            "{name}: the convention under test is the one `register_defaults` chose"
        );
        let target = trampoline(&mut executor, name);
        let body = body_measuring_stack_drift(target, args);
        let error = run(&mut executor, &body)
            .expect_err("a 32-bit call of a context shim must fail the run")
            .to_string();
        for needle in [name, "32-bit guest", "32-bit CONTEXT", "FS:[0]"] {
            assert!(
                error.contains(needle),
                "{name}'s refusal must name the API, the guest width, the record and the handler chain; it says: {error}"
            );
        }
    }
}

/// The arguments themselves: a 32-bit shim reads them from 4-byte stack slots
/// starting at `[ESP+4]`, not from ECX/RDX/R8/R9, which a 32-bit caller never
/// wrote.
#[test]
fn a_32_bit_shim_reads_its_arguments_from_the_stack_in_order() {
    let mut executor = executor();
    executor
        .windows_environment()
        .unwrap()
        .register(
            "VirtualAlloc",
            ShimAbi::stdcall(4),
            |call: &mut ApiCall<'_>| {
                // Each argument is mixed by a distinct odd constant, so a
                // permutation of the four is a different answer rather than
                // the same sum.
                let mut mixed = 0u32;
                for index in 0..4 {
                    mixed = mixed.wrapping_add((call.arg_u32(index)?).wrapping_mul(
                        0x9E37_79B1u32.wrapping_add((index as u32).wrapping_mul(0x2545_F491)),
                    ));
                }
                Ok(u64::from(mixed))
            },
        )
        .unwrap();

    let arguments = [0x1111_1111u32, 0x2222_2222, 0x3333_3333, 0x4444_4444];
    let expected = arguments
        .iter()
        .enumerate()
        .fold(0u32, |accumulator, (index, &value)| {
            accumulator.wrapping_add(value.wrapping_mul(
                0x9E37_79B1u32.wrapping_add((index as u32).wrapping_mul(0x2545_F491)),
            ))
        });

    let target = trampoline(&mut executor, "VirtualAlloc");
    let body = body_measuring_stack_drift(target, &arguments);
    executor
        .vm_context
        .engine
        .memory
        .write(CODE, &body)
        .unwrap();

    // The drift body reports ESP drift in EAX, so run a body that reports the
    // API's own answer instead.
    let body = assemble32(|a| {
        for &argument in arguments.iter().rev() {
            a.push(argument as i32)?;
        }
        a.call(target)?;
        a.ret()
    });
    let outcome = run(&mut executor, &body).unwrap();
    assert_eq!(
        outcome.eax, expected,
        "the four arguments must reach the handler in order from [ESP+4] upwards"
    );
}

/// The return address is read as **four** bytes.
///
/// Read as eight, it would be the return address glued to the first argument,
/// and control would go somewhere neither the guest nor this test named. The
/// guest proves it arrived: the instruction after the `call` sets a sentinel
/// that only executes if the trampoline returned to the right place.
#[test]
fn the_trampoline_returns_to_a_four_byte_return_address() {
    let mut executor = executor();
    let target = trampoline(&mut executor, "GetLastError");
    let body = assemble32(|a| {
        // A first argument whose high bits would be unmistakable in a return
        // address if eight bytes were read at [ESP].
        a.push(0x7FFF_FFFFu32 as i32)?;
        a.call(target)?;
        a.add(esp, 4)?;
        a.mov(eax, 0xC0DEu32)?;
        a.ret()
    });

    let outcome = run(&mut executor, &body).unwrap();
    assert_eq!(
        outcome.eax, 0xC0DE,
        "execution must resume at the instruction after the `call`"
    );
}

// ---------------------------------------------------------------------------
// Outbound: the callee's own `ret imm16` is the second opinion.
// ---------------------------------------------------------------------------

/// A `__stdcall` callee that agrees with the marshaller: three arguments, and a
/// `ret 12` in its own bytes.
#[test]
fn a_stdcall_callee_that_pops_its_own_arguments_satisfies_the_esp_check() {
    let mut executor = executor();
    let body = assemble32(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        // Give each byte-sized test value its own position; a sum hides a swap.
        a.shl(eax, 8i32)?;
        a.or(eax, dword_ptr(esp + 8))?;
        a.shl(eax, 8i32)?;
        a.or(eax, dword_ptr(esp + 12))?;
        a.ret_1(12u32)
    });
    executor
        .vm_context
        .engine
        .memory
        .write(CODE, &body)
        .unwrap();

    let outcome = executor
        .execute_win32_function(
            CODE,
            Abi::Stdcall32,
            vec![
                Win32Argument::Integer(1),
                Win32Argument::Integer(2),
                Win32Argument::Integer(4),
            ],
            ReturnKind::InRegister,
        )
        .unwrap();

    assert_eq!(
        outcome.eax, 0x01_02_04,
        "stack slots stay in argument order"
    );
    assert_eq!(outcome.marshalled.expected_callee_pop, 12);
    assert_eq!(
        outcome.esp_after,
        outcome.entry_esp + 4 + 12,
        "the callee's `ret 12` and this call's frame must agree"
    );
}

/// And the disagreement, which is the case the check exists for: the same
/// callee, called as though it took **two** arguments. The return value is
/// still a perfectly plausible number — the callee reads three slots either way
/// — and only ESP shows the fault.
#[test]
fn a_callee_that_pops_more_than_the_frame_holds_is_caught_by_esp_alone() {
    let mut executor = executor();
    let body = assemble32(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret_1(12u32)
    });
    executor
        .vm_context
        .engine
        .memory
        .write(CODE, &body)
        .unwrap();

    let error = executor
        .execute_win32_function(
            CODE,
            Abi::Stdcall32,
            vec![Win32Argument::Integer(1), Win32Argument::Integer(2)],
            ReturnKind::InRegister,
        )
        .expect_err("a callee whose `ret 12` outruns an 8-byte argument area must be refused");
    let mismatch = error.downcast_ref::<rdex::Win32StackMismatch>().unwrap();
    assert_eq!(mismatch.abi, Abi::Stdcall32);
    assert_eq!(mismatch.expected_callee_pop, 8);
    assert_eq!(mismatch.expected_esp, mismatch.entry_esp + 12);
    assert_eq!(mismatch.difference(), 4);
    let error = error.to_string();

    assert!(
        error.contains("difference is 4"),
        "the refusal must say by how much, because the amount is the diagnosis: {error}"
    );
}

/// `__cdecl`: the callee's `ret` carries no immediate, so ESP comes back four
/// bytes up whatever the argument count. Registering the same callee as
/// `Stdcall32` would expect a pop that never happens.
#[test]
fn a_cdecl_callee_pops_nothing_and_the_check_expects_nothing() {
    let mut executor = executor();
    let body = assemble32(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret()
    });
    executor
        .vm_context
        .engine
        .memory
        .write(CODE, &body)
        .unwrap();

    let outcome = executor
        .execute_win32_function(
            CODE,
            Abi::Cdecl32,
            vec![Win32Argument::Integer(0x99), Win32Argument::Integer(0)],
            ReturnKind::InRegister,
        )
        .unwrap();

    assert_eq!(outcome.eax, 0x99);
    assert_eq!(outcome.marshalled.expected_callee_pop, 0);
    assert_eq!(outcome.esp_after, outcome.entry_esp + 4);

    // The same bytes called as `__stdcall` would be a disagreement, and the
    // check has to see it: this is the pair that proves the expectation is
    // taken from the convention rather than from the callee.
    let error = executor
        .execute_win32_function(
            CODE,
            Abi::Stdcall32,
            vec![Win32Argument::Integer(0x99), Win32Argument::Integer(0)],
            ReturnKind::InRegister,
        )
        .expect_err("a `ret` with no immediate cannot satisfy a __stdcall frame");
    let mismatch = error.downcast_ref::<rdex::Win32StackMismatch>().unwrap();
    assert_eq!(mismatch.esp_after, mismatch.entry_esp + 4);
    assert_eq!(mismatch.difference(), -8);
    let error = error.to_string();
    assert!(error.contains("difference is -8"), "{error}");
}

/// The whole point of the pair: a `double` occupies **two** slots, and a callee
/// compiled to pop twelve bytes disagrees with a marshaller that gave it eight.
/// The return value is unaffected either way.
#[test]
fn a_double_given_one_slot_is_caught_by_the_ret_immediate() {
    let mut executor = executor();
    // `f(int, double)` under __stdcall: 4 + 8 = 12 bytes, so `ret 12`.
    let body = assemble32(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret_1(12u32)
    });
    executor
        .vm_context
        .engine
        .memory
        .write(CODE, &body)
        .unwrap();

    let right = executor
        .execute_win32_function(
            CODE,
            Abi::Stdcall32,
            vec![Win32Argument::Integer(3), Win32Argument::Double(1.5)],
            ReturnKind::InRegister,
        )
        .expect("a double takes two slots, which is what the callee's `ret 12` expects");
    assert_eq!(right.marshalled.argument_bytes, 12);

    // The mutation: the same value passed as a single 4-byte slot, which is
    // what treating a `double` as an `f32` — or as one register — would do.
    let error = executor
        .execute_win32_function(
            CODE,
            Abi::Stdcall32,
            vec![Win32Argument::Integer(3), Win32Argument::Float(1.5)],
            ReturnKind::InRegister,
        )
        .expect_err("eight bytes of argument area cannot satisfy a `ret 12`")
        .to_string();
    assert!(error.contains("difference is 4"), "{error}");
}

/// The 32-bit path refuses a 64-bit guest by name rather than building a frame
/// nothing will read correctly.
#[test]
fn the_32_bit_call_path_refuses_a_64_bit_guest() {
    struct Bare64;
    impl ProcessTrait for Bare64 {
        fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
            None
        }
        fn get_module_base_address(&self, _name: &str) -> Option<u64> {
            None
        }
        fn list_modules(&self) -> Vec<ModuleInfo> {
            Vec::new()
        }
        fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
            None
        }
        fn create_memory(&self) -> Result<VmMemory> {
            Ok(std::sync::Arc::new(OwnedMemory::new()))
        }
        fn get_teb_address(&self) -> Result<u64> {
            Ok(0x7fff_0000_0000)
        }
        fn get_architecture(&self) -> ProcessArchitecture {
            ProcessArchitecture::X64
        }
    }

    let process = Bare64;
    let mut executor = FunctionExecutor::new(&process).unwrap();
    let error = executor
        .execute_win32_function(0x1000, Abi::Stdcall32, vec![], ReturnKind::InRegister)
        .expect_err("a 64-bit guest has no callee-pop convention")
        .to_string();
    assert!(error.contains("X64"), "{error}");
}

/// A `ULONGLONG` parameter is **two argument slots** in a 32-bit guest, and
/// this is the case that says so.
///
/// `REGHANDLE` is eight bytes at both widths. Every other parameter in this
/// crate's shim set is pointer-shaped and therefore one slot either way, which
/// is why `ApiCall::arg` was enough until ETW arrived — and why a handler that
/// went on using it would be wrong **only at 32 bits**, silently, with the
/// whole 64-bit suite agreeing with itself.
///
/// The guest does what a 32-bit compiler does: it pushes the high dword and
/// then the low dword, calls `EtwEventRegister` to get a real handle, reads the
/// eight bytes back out of the out-parameter, and hands them to
/// `EtwEventUnregister` as two slots. A shim reading one slot sees the low half
/// alone, does not find it among the live registrations, and answers
/// `ERROR_INVALID_HANDLE` (6) instead of `ERROR_SUCCESS` — which is exactly
/// what makes this a check rather than a restatement. It works because
/// `FIRST_REGISTRATION_HANDLE` deliberately fills **both** halves; a handle
/// that fitted in 32 bits would round-trip through the broken path perfectly.
///
/// The stack is measured at the same time, because the same fact drives the
/// pop: `EventUnregister` takes one parameter and the host decorates it
/// `_EventUnregister@8`, so the callee pops eight bytes and the count
/// registered for it is 2.
#[test]
fn a_reghandle_travels_in_two_slots_and_reaches_the_handler_whole() {
    const DATA: u64 = 0x0070_0000;
    let mut executor = executor();
    executor
        .vm_context
        .engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    // A provider GUID for the registration to read, and a slot for the handle.
    executor
        .vm_context
        .engine
        .memory
        .write(DATA, &[0x33u8; 16])
        .unwrap();

    let register = trampoline(&mut executor, "EtwEventRegister");
    let unregister = trampoline(&mut executor, "EtwEventUnregister");
    let out = DATA + 0x20;

    let body = assemble32(|a| {
        a.mov(esi, esp)?;

        // EtwEventRegister(&guid, NULL, NULL, &out) — four slots, pushed right
        // to left, and __stdcall so the callee takes them back.
        a.push(out as i32)?;
        a.push(0)?;
        a.push(0)?;
        a.push(DATA as i32)?;
        a.call(register)?;

        // EtwEventUnregister(handle) — one parameter, two slots: the high dword
        // is pushed first so the low dword ends up at the lower address, which
        // is the order a 32-bit compiler emits.
        a.mov(ecx, dword_ptr(out as u32 + 4))?;
        a.push(ecx)?;
        a.mov(ecx, dword_ptr(out as u32))?;
        a.push(ecx)?;
        a.call(unregister)?;

        // Stash the status, then report ESP drift so both facts come out of one
        // run. ESP is restored from ESI first, as `body_measuring_stack_drift`
        // does, so a wrong pop still returns a readable measurement.
        a.mov(edi, eax)?;
        a.mov(ecx, esp)?;
        a.mov(esp, esi)?;
        a.sub(esi, ecx)?;
        a.mov(ecx, DATA as u32 + 0x40)?;
        a.mov(dword_ptr(ecx), edi)?;
        a.mov(eax, esi)?;
        a.ret()
    });

    let outcome = run(&mut executor, &body).unwrap();
    assert_eq!(
        outcome.eax, 0,
        "EtwEventRegister is __stdcall(4) and EtwEventUnregister __stdcall(2) — sixteen bytes and \
         eight — so the guest's ESP must come back where it was; it is {} bytes short",
        outcome.eax
    );

    let handle = executor.vm_context.engine.memory.read_u64(out).unwrap();
    assert_ne!(
        handle >> 32,
        0,
        "the fixture only means anything if the handle has a nonzero high half: a handle that fit \
         in one slot would round-trip through a one-slot read perfectly"
    );
    assert_eq!(
        executor
            .vm_context
            .engine
            .memory
            .read_u32(DATA + 0x40)
            .unwrap(),
        0,
        "the handler must see the whole eight-byte REGHANDLE the guest pushed. Reading one slot \
         gives it the low half, which is not a live registration, and the answer becomes \
         ERROR_INVALID_HANDLE (6) instead of ERROR_SUCCESS"
    );
}

/// The other half of the same fact: a parameter *after* a `ULONGLONG` sits one
/// slot later in a 32-bit guest than in a 64-bit one.
///
/// `EventWriteTransfer`'s descriptor is argument index 1 at 64 bits and index 2
/// at 32, and `ApiCall::wide_slots` is what the handler asks rather than
/// writing two numbers down. A handler that indexed it as 1 here would read the
/// **high half of the handle** as the descriptor pointer — nonzero, so the null
/// check would pass, and the call would report success while looking at the
/// wrong thing.
///
/// The check the guest can see is the documented one: a null descriptor on a
/// live handle is `ERROR_INVALID_PARAMETER` (87). Push a real handle and a null
/// descriptor, and only a handler counting slots correctly finds the null.
#[test]
fn a_parameter_after_a_reghandle_is_one_slot_later_at_32_bits() {
    const DATA: u64 = 0x0070_0000;
    let mut executor = executor();
    executor
        .vm_context
        .engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    executor
        .vm_context
        .engine
        .memory
        .write(DATA, &[0x44u8; 16])
        .unwrap();

    let register = trampoline(&mut executor, "EtwEventRegister");
    let write_transfer = trampoline(&mut executor, "EtwEventWriteTransfer");
    let out = DATA + 0x20;

    let body = assemble32(|a| {
        a.mov(esi, esp)?;

        a.push(out as i32)?;
        a.push(0)?;
        a.push(0)?;
        a.push(DATA as i32)?;
        a.call(register)?;

        // EventWriteTransfer(handle, NULL, NULL, NULL, 0, NULL) — seven slots,
        // pushed right to left, with the handle's low dword last.
        a.push(0)?; // UserData
        a.push(0)?; // UserDataCount
        a.push(0)?; // RelatedActivityId
        a.push(0)?; // ActivityId
        a.push(0)?; // EventDescriptor — the null this case turns on
        a.mov(ecx, dword_ptr(out as u32 + 4))?;
        a.push(ecx)?;
        a.mov(ecx, dword_ptr(out as u32))?;
        a.push(ecx)?;
        a.call(write_transfer)?;

        a.mov(edi, eax)?;
        a.mov(ecx, esp)?;
        a.mov(esp, esi)?;
        a.sub(esi, ecx)?;
        a.mov(ecx, DATA as u32 + 0x40)?;
        a.mov(dword_ptr(ecx), edi)?;
        a.mov(eax, esi)?;
        a.ret()
    });

    let outcome = run(&mut executor, &body).unwrap();
    assert_eq!(
        outcome.eax, 0,
        "EventWriteTransfer is __stdcall(7) — `_EventWriteTransfer@28` — so twenty-eight bytes \
         come back; ESP is {} bytes short",
        outcome.eax
    );
    assert_eq!(
        executor
            .vm_context
            .engine
            .memory
            .read_u32(DATA + 0x40)
            .unwrap(),
        87,
        "a null EventDescriptor on a live handle is ERROR_INVALID_PARAMETER. A handler that took \
         the descriptor from slot 1 rather than slot 2 would have read the handle's high half, \
         found it nonzero, and reported success"
    );
}

/// The independent client uses this actual PE32 artifact, not the assembler fixtures above.
#[test]
fn compiled_win32_scores_publish_both_exports() -> Result<()> {
    let target = cxx_fixture::Target::MSVC_X86.optimized();
    let built = match cxx_fixture::build("win32_scores.c", target) {
        Ok(built) => built,
        Err(skip) => {
            skip.require("RDEX_REQUIRE_CXX_FIXTURES");
            return Ok(());
        }
    };
    let pe = rdex::PeProcess::open(&built.dll)?;
    anyhow::ensure!(pe.image().machine() == 0x014c, "expected an i386 DLL");
    let exports = rdex::read_pe_exports(pe.image())?;
    for name in ["cdecl_score", "stdcall_score"] {
        anyhow::ensure!(
            exports.iter().any(|e| e.names().any(|n| n == name)
                && matches!(e.target, rdex::PeExportTarget::Address { .. })),
            "missing local export {name}"
        );
    }
    eprintln!(
        "compiled Win32 fixture: {} ({})",
        built.dll.display(),
        built.compiler
    );
    Ok(())
}
