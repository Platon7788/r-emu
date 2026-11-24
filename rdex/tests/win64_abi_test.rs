//! End-to-end checks of the Microsoft x64 calling convention that
//! `rdex::CallingConvention::setup_fastcall` builds.
//!
//! Every test hand-assembles a tiny callee, hands it to `FunctionExecutor`
//! exactly the way a caller would call a function out of a dump, and then reads
//! the answer back out of the machine. The callee is the judge: it reports what
//! it actually found in RCX/XMM1/`[RSP+0x28]`/… rather than the test inspecting
//! the frame the setup code just wrote, so a frame that is self-consistently
//! wrong still fails.
//!
//! The ABI facts under test, from the Microsoft x64 documentation:
//!
//! - The first four arguments travel in registers chosen by **position**:
//!   argument `i` goes to `[RCX, RDX, R8, R9][i]` or `[XMM0..XMM3][i]`
//!   depending on its own type. There is no separate float counter — a
//!   `(int, double, int, double)` signature uses RCX, XMM1, R8, XMM3.
//! - Argument five onwards live at `[RSP+0x28]`, `[RSP+0x30]`, … on entry,
//!   above the return address at `[RSP]` and the 32-byte shadow space.
//! - RSP is 16-byte aligned *before* the `call`, so the callee sees
//!   `RSP % 16 == 8`.

use anyhow::Result;
use iced_x86::IcedError;
use iced_x86::code_asm::*;
use rdex::process_trait::VmMemory;
use rdex::{
    ArgumentType, FName, FString, FunctionExecutor, ModuleInfo, ProcessArchitecture, ProcessTrait,
};
use remu64::memory::{MemoryTrait as _, OwnedMemory};
use remu64::{Permission, Register};

/// Where the hand-assembled callee is mapped. Well away from the stack the
/// executor maps for itself.
const CODE: u64 = 0x1_4000_0000;

/// A process with no modules and no memory of its own — the callee body is the
/// only thing mapped besides the executor's stack.
struct BareProcess;

impl ProcessTrait for BareProcess {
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

static PROCESS: BareProcess = BareProcess;

/// Assemble a callee body positioned at [`CODE`].
fn assemble(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut assembler = CodeAssembler::new(64).unwrap();
    build(&mut assembler).unwrap();
    assembler.assemble(CODE).unwrap()
}

/// Call `body` with `args` through the real `FunctionExecutor` path and return
/// the executor so the test can read result registers out of it.
fn call_with(body: &[u8], args: Vec<ArgumentType>) -> FunctionExecutor<'static> {
    let mut executor = FunctionExecutor::new(&PROCESS).unwrap();
    executor
        .vm_context
        .engine
        .memory
        .map(CODE, 0x1000, Permission::ALL)
        .unwrap();
    executor.vm_context.engine.memory.write(CODE, body).unwrap();
    executor.execute_function(CODE, args).unwrap();
    executor
}

/// The double sitting in the low half of an XMM register.
fn xmm_low_f64(executor: &FunctionExecutor<'_>, reg: Register) -> f64 {
    f64::from_bits(executor.vm_context.engine.xmm_read(reg) as u64)
}

#[test]
fn a_six_integer_callee_finds_four_arguments_in_registers_and_two_on_the_stack() {
    // rax = rcx + rdx + r8 + r9 + [rsp+0x28] + [rsp+0x30]
    let body = assemble(|a| {
        a.mov(rax, rcx)?;
        a.add(rax, rdx)?;
        a.add(rax, r8)?;
        a.add(rax, r9)?;
        a.add(rax, qword_ptr(rsp + 0x28))?;
        a.add(rax, qword_ptr(rsp + 0x30))?;
        a.ret()
    });

    // Powers of two, so a misplaced or duplicated argument cannot coincidentally
    // add up to the right total.
    let args = vec![
        ArgumentType::Integer(1),
        ArgumentType::Integer(2),
        ArgumentType::Integer(4),
        ArgumentType::Integer(8),
        ArgumentType::Integer(16),
        ArgumentType::Integer(32),
    ];

    let executor = call_with(&body, args);
    assert_eq!(
        executor.get_return_value(),
        63,
        "the ABI passes arguments 1-4 in RCX/RDX/R8/R9 and arguments 5 and 6 at [RSP+0x28] and \
         [RSP+0x30]"
    );
}

#[test]
fn a_seven_integer_callee_reads_an_odd_stack_argument_count_at_an_8_byte_stride() {
    // An odd number of stack arguments is where a frame that pads its slots to
    // 16 bytes, or that pads the frame at the wrong end, comes apart.
    let body = assemble(|a| {
        a.mov(rax, qword_ptr(rsp + 0x28))?;
        a.add(rax, qword_ptr(rsp + 0x30))?;
        a.add(rax, qword_ptr(rsp + 0x38))?;
        a.ret()
    });

    let args = (0..7).map(|i| ArgumentType::Integer(1 << i)).collect();

    let executor = call_with(&body, args);
    assert_eq!(
        executor.get_return_value(),
        16 + 32 + 64,
        "each stack argument occupies exactly 8 bytes, so arguments 5, 6 and 7 sit at [RSP+0x28], \
         [RSP+0x30] and [RSP+0x38]"
    );
}

#[test]
fn a_six_double_callee_finds_two_of_its_arguments_in_stack_slots() {
    // The float path *into a stack slot*. Arguments 5 and 6 get no register at
    // all, so `setup_fastcall` writes `slot.to_bits()` into `[RSP+0x28]` and
    // `[RSP+0x30]` — the same 8-byte slot an integer argument would get, holding
    // the IEEE-754 bit pattern rather than the value converted to an integer.
    // A path that wrote `value as u64` instead would put 16 and 32 there and
    // this callee would read denormals.
    //
    // Powers of two again, and exactly representable, so a slot read from the
    // wrong offset cannot sum to the right answer.
    let body = assemble(|a| {
        a.addsd(xmm0, xmm1)?;
        a.addsd(xmm0, xmm2)?;
        a.addsd(xmm0, xmm3)?;
        a.addsd(xmm0, qword_ptr(rsp + 0x28))?;
        a.addsd(xmm0, qword_ptr(rsp + 0x30))?;
        a.ret()
    });

    let args = vec![
        ArgumentType::Float(1.0),
        ArgumentType::Float(2.0),
        ArgumentType::Float(4.0),
        ArgumentType::Float(8.0),
        ArgumentType::Float(16.0),
        ArgumentType::Float(32.0),
    ];

    let executor = call_with(&body, args);
    assert_eq!(
        xmm_low_f64(&executor, Register::XMM0),
        63.0,
        "a `double` past the fourth argument goes into its 8-byte stack slot as its bit pattern, \
         which is what `movsd xmm, [rsp+0x28]` expects to find"
    );
}

#[test]
fn a_two_double_callee_finds_its_arguments_in_xmm0_and_xmm1() {
    // addsd xmm0, xmm1
    let body = assemble(|a| {
        a.addsd(xmm0, xmm1)?;
        a.ret()
    });

    let executor = call_with(
        &body,
        vec![ArgumentType::Float(1.5), ArgumentType::Float(2.25)],
    );

    assert_eq!(
        xmm_low_f64(&executor, Register::XMM0),
        3.75,
        "the ABI passes floating-point arguments in XMM0-XMM3, not in the integer registers"
    );
}

#[test]
fn a_mixed_callee_picks_its_registers_by_position_not_by_a_running_float_count() {
    // Signature (int, double, int, double): the ABI says RCX, XMM1, R8, XMM3.
    // An implementation that walks a separate float counter would put the two
    // doubles in XMM0/XMM1 and the two integers in RCX/RDX, leaving R8 and XMM3
    // untouched — so this callee would return 1 and 0.5 instead of 3 and 0.75.
    // The sum lands in XMM1 rather than XMM0 only to keep the body to the three
    // instructions that matter.
    let body = assemble(|a| {
        a.mov(rax, rcx)?;
        a.add(rax, r8)?;
        a.addsd(xmm1, xmm3)?;
        a.ret()
    });

    let executor = call_with(
        &body,
        vec![
            ArgumentType::Integer(1),
            ArgumentType::Float(0.5),
            ArgumentType::Integer(2),
            ArgumentType::Float(0.25),
        ],
    );

    assert_eq!(
        executor.get_return_value(),
        3,
        "the third argument is at position 2, so it belongs in R8 even though position 1 was a \
         double"
    );
    assert_eq!(
        xmm_low_f64(&executor, Register::XMM1),
        0.75,
        "the second and fourth arguments belong in XMM1 and XMM3 — the register index is the \
         argument's position, not a count of the floats seen so far"
    );
}

#[test]
fn a_callee_finds_its_return_address_at_rsp_on_entry() {
    // mov rax, [rsp] — and then `ret` consumes that very slot, which is the
    // other half of the claim: the frame the setup code built is one a real
    // `ret` can unwind.
    //
    // Five arguments, not one. With a single argument there are no stack slots,
    // so [RSP] holds the return address no matter which end of the frame the
    // setup code writes from — the test passes against a frame laid out
    // backwards. The fifth argument puts a slot above the shadow space and
    // makes the return address's position load-bearing: get the layout wrong
    // and [RSP] holds an argument, `ret` jumps into one, and this fails twice
    // over.
    let body = assemble(|a| {
        a.mov(rax, qword_ptr(rsp))?;
        a.ret()
    });

    let args = (0..5).map(|i| ArgumentType::Integer(1 << i)).collect();
    let executor = call_with(&body, args);
    assert_eq!(
        executor.get_return_value(),
        0xFFFF_8000_0000_0000,
        "the ABI puts the return address at [RSP] on entry — below the shadow space and the \
         stack arguments, not above them — and `ret` must find it there"
    );
}

#[test]
fn a_callee_sees_rsp_congruent_to_8_modulo_16_on_entry() {
    // mov rax, rsp; and rax, 15
    let body = assemble(|a| {
        a.mov(rax, rsp)?;
        a.and(rax, 15)?;
        a.ret()
    });

    for argc in 0..=7usize {
        let args = (0..argc).map(|i| ArgumentType::Integer(i as u64)).collect();
        let executor = call_with(&body, args);
        assert_eq!(
            executor.get_return_value(),
            8,
            "the ABI aligns RSP to 16 before the `call`, so with the return address pushed the \
             callee must see RSP % 16 == 8 — it did not with {} arguments",
            argc
        );
    }
}

#[test]
fn the_shadow_space_above_the_return_address_is_writable_home_space() {
    // The callee spills all four register arguments into its home space and
    // reads two of them back, which faults if [RSP+8 .. RSP+0x27] is not mapped
    // and writable.
    let body = assemble(|a| {
        a.mov(qword_ptr(rsp + 8), rcx)?;
        a.mov(qword_ptr(rsp + 0x10), rdx)?;
        a.mov(qword_ptr(rsp + 0x18), r8)?;
        a.mov(qword_ptr(rsp + 0x20), r9)?;
        a.mov(rax, qword_ptr(rsp + 8))?;
        a.add(rax, qword_ptr(rsp + 0x20))?;
        a.ret()
    });

    let executor = call_with(
        &body,
        vec![
            ArgumentType::Integer(0x1000),
            ArgumentType::Integer(0x2000),
            ArgumentType::Integer(0x4000),
            ArgumentType::Integer(0x8000),
        ],
    );

    assert_eq!(
        executor.get_return_value(),
        0x9000,
        "the caller owes the callee 32 bytes of writable home space for RCX/RDX/R8/R9 at \
         [RSP+8 .. RSP+0x27]"
    );
}

// ---------------------------------------------------------------------------
// By-reference arguments: `FName` and `FString`.
//
// These two are the only argument kinds `setup_fastcall` marshals itself — it
// pushes the struct into the stack data area and passes its *address* in the
// argument register. `rdex`'s own CLI (`src/main.rs`) builds both from the
// command line, and until these tests nothing exercised that marshalling: the
// nearest thing was a `push_bytes_to_stack` plus an `ArgumentType::Pointer`,
// which is the caller doing by hand what these arguments exist to do, and so
// covers a different path.
//
// The struct layouts are Unreal Engine's, and `setup_fastcall` writes them
// little-endian:
//
// ```text
//   FName   { i32 comparison_index @ 0; i32 value @ 4 }              // 8 bytes
//   FString { wchar_t* data @ 0; i32 num @ 8; i32 max @ 12 }         // 16 bytes
// ```
// ---------------------------------------------------------------------------

/// The wide characters behind an `FString`, as the guest would see them.
fn utf16(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

#[test]
fn an_fname_argument_arrives_as_a_pointer_to_its_two_int32_fields() {
    // The callee is handed a pointer, not a value: it dereferences RCX, so a
    // pointer to nothing faults the run rather than returning a wrong answer.
    //
    // rax = (u32)[rcx] << 32 | (u32)[rcx+4] — the two fields kept apart in the
    // return value, so swapping them fails rather than summing to the same
    // total. `mov eax, m32` and `mov edx, m32` zero the upper halves for us.
    let body = assemble(|a| {
        a.mov(eax, dword_ptr(rcx))?; // comparison_index
        a.shl(rax, 32)?;
        a.mov(edx, dword_ptr(rcx + 4))?; // value
        a.or(rax, rdx)?;
        a.ret()
    });

    // A negative `value`: `FName::value` is an `i32`, and a marshaller that
    // wrote it as anything other than its two's-complement little-endian bytes
    // would show up here and nowhere in a test that only uses small positives.
    let executor = call_with(
        &body,
        vec![ArgumentType::FName(FName {
            comparison_index: 0x1234_5678,
            value: -2,
        })],
    );

    assert_eq!(
        executor.get_return_value(),
        0x1234_5678_ffff_fffe,
        "an FName argument is passed by reference: RCX must hold the address of an 8-byte struct \
         whose first i32 is comparison_index and whose second is value"
    );
}

#[test]
fn an_fstring_argument_reaches_the_callee_and_its_edits_come_back_out() {
    // The full round trip the CLI depends on: `setup_fastcall` marshals the
    // wide-character buffer and the 16-byte header, the callee edits the buffer
    // in place through the header's data pointer, and `read_fstring_outputs`
    // reads the result back from the address the marshaller recorded.
    //
    // The edit is `-= 0x20` per wide character, i.e. lowercase to uppercase, so
    // the output depends on the *input*: a header whose data pointer went
    // somewhere else, or a buffer that arrived zeroed, cannot produce "REMU".
    let body = assemble(|a| {
        a.mov(rdx, qword_ptr(rcx))?; // FString::data
        a.mov(eax, dword_ptr(rcx + 8))?; // FString::num, returned as the witness
        a.sub(word_ptr(rdx), 0x20)?;
        a.sub(word_ptr(rdx + 2), 0x20)?;
        a.sub(word_ptr(rdx + 4), 0x20)?;
        a.sub(word_ptr(rdx + 6), 0x20)?;
        a.ret()
    });

    let mut executor = call_with(
        &body,
        vec![ArgumentType::FString(FString {
            data: Some(utf16("remu")),
            num: 4,
            // Deliberately not equal to `num`: a marshaller that wrote the same
            // value into both fields, or read `max` where `num` lives, would
            // pass with max == num and fails here.
            max: 16,
        })],
    );

    assert_eq!(
        executor.get_return_value(),
        4,
        "FString::num sits at offset 8 of the struct RCX points at"
    );

    let outputs = executor.read_fstring_outputs().unwrap();
    assert_eq!(
        outputs.len(),
        1,
        "one FString argument means one recorded address to read back"
    );
    assert_eq!(
        outputs[0].data.as_deref(),
        Some(utf16("REMU").as_slice()),
        "the callee edited the wide-character buffer the marshaller pushed, and read_fstring_outputs \
         must follow the same data pointer to see it"
    );
    assert_eq!(outputs[0].num, 4, "the callee left num alone");
    assert_eq!(
        outputs[0].max, 16,
        "max sits at offset 12, above num, and is not the same field"
    );
}

#[test]
fn an_fname_and_an_fstring_in_one_call_get_storage_neither_the_other_nor_the_frame_touches() {
    // Two by-reference arguments and a call frame, all carved out of the same
    // stack. Each blob must land somewhere the next push and the frame setup
    // both leave alone — the property the old `push_bytes_to_stack` +
    // `Pointer` test stood in for, now checked against the marshalling the CLI
    // actually uses.
    //
    // rax = comparison_index + value + data[0] + max, four distinct powers of
    // two, so an overlap that replaces one contribution with another cannot
    // still add up to 15.
    let body = assemble(|a| {
        a.mov(eax, dword_ptr(rcx))?; // FName::comparison_index  = 1
        a.add(eax, dword_ptr(rcx + 4))?; // FName::value          = 2
        a.mov(r9, qword_ptr(rdx))?; // FString::data
        a.movzx(r8d, word_ptr(r9))?; // data[0]                  = 4
        a.add(eax, r8d)?;
        a.add(eax, dword_ptr(rdx + 12))?; // FString::max         = 8
        a.ret()
    });

    let mut executor = call_with(
        &body,
        vec![
            ArgumentType::FName(FName {
                comparison_index: 1,
                value: 2,
            }),
            ArgumentType::FString(FString {
                data: Some(vec![4u16]),
                num: 1,
                max: 8,
            }),
        ],
    );

    assert_eq!(
        executor.get_return_value(),
        15,
        "both by-reference arguments must survive intact: RCX points at the FName, RDX at the \
         FString, and neither blob overlaps the other or the call frame"
    );

    let outputs = executor.read_fstring_outputs().unwrap();
    assert_eq!(
        outputs[0].data.as_deref(),
        Some([4u16].as_slice()),
        "the FString's buffer must still hold what was marshalled into it after the call frame \
         was carved out below it"
    );
}

// ---------------------------------------------------------------------------
// The frame must actually *reserve* the space it hands out.
// ---------------------------------------------------------------------------

/// A callee that uses its home space does not destroy a by-reference argument
/// of the same call.
///
/// `the_shadow_space_above_the_return_address_is_writable_home_space` proves
/// the home space is *writable*, and
/// `an_fname_argument_arrives_as_a_pointer_to_its_two_int32_fields` proves an
/// `FName` arrives by reference. Neither is a test where both are true at once,
/// and a mutation run found the gap: `setup_fastcall` computes its frame as
/// `FIRST_STACK_ARG_OFFSET + 8 * stack_arg_count`, and with `+` mutated to `*`
/// and four or fewer arguments the frame becomes **zero bytes** — every offset
/// the marshaller writes is relative to the entry RSP `reserve_call_frame`
/// returns, so the frame being the wrong size is invisible until something
/// lands on top of something else. With a zero-byte frame the callee's home
/// space starts exactly where the marshalled `FName` was pushed, and the first
/// register spill overwrites it.
///
/// So the callee here does both: it spills RCX into its home space the way a
/// real prologue does, and *then* dereferences RCX. The value it reads back is
/// the assertion.
#[test]
fn a_callee_that_uses_its_home_space_does_not_destroy_its_own_fname_argument() {
    // mov [rsp+8], rcx   — the ordinary "spill my first argument home" prologue
    // rax = (u32)[rcx] << 32 | (u32)[rcx+4]
    let body = assemble(|a| {
        a.mov(qword_ptr(rsp + 8), rcx)?;
        a.mov(eax, dword_ptr(rcx))?;
        a.shl(rax, 32)?;
        a.mov(edx, dword_ptr(rcx + 4))?;
        a.or(rax, rdx)?;
        a.ret()
    });

    let executor = call_with(
        &body,
        vec![ArgumentType::FName(FName {
            comparison_index: 0x1234_5678,
            value: -2,
        })],
    );

    assert_eq!(
        executor.get_return_value(),
        0x1234_5678_ffff_fffe,
        "the 32 bytes of home space the caller owes the callee must be *reserved* below the \
         marshalled arguments, not overlaid on them: spilling RCX home must not overwrite the \
         FName that RCX points at"
    );
}

/// A frame with five stack arguments still leaves the by-reference data above
/// it alone.
///
/// The sibling test above kills the `+` → `*` mutation of
/// `FIRST_STACK_ARG_OFFSET + 8 * stack_arg_count`, where four or fewer
/// arguments make the frame zero bytes. The `*` → `+` mutation survived it, and
/// survived the whole Stage 2 mutation run: `48 + n` and `40 + 8n` agree
/// closely enough at small `n` that nothing lands on anything, and they only
/// diverge enough to matter once there are several stack arguments *and*
/// something marshalled directly above the frame to be landed on.
///
/// Nine slots — an `FName` plus eight integers — is that shape. The correct
/// frame is 80 bytes and the stack arguments end just below the marshalled
/// `FName`; the mutant's frame is 53, which slides the same five slots 27 bytes
/// up and writes argument six straight through the `FName`'s two `int32`s. So
/// the assertion is simply that the callee, reading through RCX, still sees the
/// value the caller marshalled.
#[test]
fn five_stack_arguments_do_not_overwrite_the_fname_marshalled_above_the_frame() {
    // rax = (u32)[rcx] << 32 | (u32)[rcx+4] — the FName, read back through the
    // pointer the ABI put in RCX.
    let body = assemble(|a| {
        a.mov(eax, dword_ptr(rcx))?;
        a.shl(rax, 32)?;
        a.mov(edx, dword_ptr(rcx + 4))?;
        a.or(rax, rdx)?;
        a.ret()
    });

    let mut args = vec![ArgumentType::FName(FName {
        comparison_index: 0x1234_5678,
        value: -2,
    })];
    // Eight more, so the frame carries five stack slots. The values are
    // recognisable on sight: if one of them lands on the FName, the failure
    // message shows which.
    args.extend((1..=8u64).map(|i| ArgumentType::Integer(0x1111_1111_1111_1111 * i)));

    let executor = call_with(&body, args);

    assert_eq!(
        executor.get_return_value(),
        0x1234_5678_ffff_fffe,
        "with five stack arguments the frame must reach far enough below the marshalled data \
         that the last slot still ends beneath it; a frame computed as 48 + n rather than \
         40 + 8n is 27 bytes short and writes an argument through the FName"
    );
}

/// An `FString` with no characters comes back as no characters.
///
/// `read_fstring_output` reads the buffer only `if data_ptr != 0 && num > 0`.
/// Weakening either half — `&&` to `||`, or `num > 0` to `num >= 0` — turns an
/// empty string from `data: None` into `data: Some(vec![])`, and no test round
/// tripped an `FString` whose `num` was zero, so nothing noticed. An empty
/// `FString` is the ordinary result of a function that returned nothing, so
/// the distinction is one a caller reads.
#[test]
fn an_fstring_with_no_characters_comes_back_with_no_buffer() {
    // The callee only reports num, so the assertion is about the marshalling
    // and the read-back, not about anything the guest did.
    let body = assemble(|a| {
        a.mov(eax, dword_ptr(rcx + 8))?; // FString::num
        a.ret()
    });

    let mut executor = call_with(
        &body,
        vec![ArgumentType::FString(FString {
            // A real buffer, so `data_ptr` is non-zero: this is the case that
            // tells the two halves of the guard apart. `num` is what says the
            // string is empty.
            data: Some(utf16("x")),
            num: 0,
            max: 16,
        })],
    );

    assert_eq!(executor.get_return_value(), 0, "num arrived as zero");

    let outputs = executor.read_fstring_outputs().unwrap();
    assert_eq!(outputs.len(), 1);
    assert!(
        outputs[0].data.is_none(),
        "an FString of length zero has no characters to read, and `None` is not the same answer \
         as an empty buffer: got {:?}",
        outputs[0].data
    );
    assert_eq!(outputs[0].num, 0);
}

#[test]
fn bounded_outputs_share_a_unit_budget_and_preserve_raw_units() {
    let arg = |data: Vec<u16>, num| {
        ArgumentType::FString(FString {
            data: Some(data),
            num,
            max: 4096,
        })
    };
    let mut first: Vec<u16> = (0..257).collect();
    first[256] = 0xd800;
    let second = vec![0xde42, 0, 0x42];
    let args = vec![
        arg(first.clone(), 257),
        arg(vec![42], 0),
        arg(second.clone(), 3),
    ];
    let executor = call_with(&[0xc3], args);
    assert!(
        executor
            .read_fstring_outputs_bounded(259)
            .unwrap_err()
            .to_string()
            .contains("limit")
    );
    let outputs = executor.read_fstring_outputs_bounded(260).unwrap();
    assert_eq!(outputs.len(), 3);
    assert_eq!(outputs[0].data.as_ref(), Some(&first));
    assert_eq!((outputs[1].num, outputs[1].max), (0, 4096));
    assert!(outputs[1].data.is_none());
    assert_eq!(outputs[2].data.as_ref(), Some(&second));
}

#[test]
fn bounded_header_rejects_invalid_ranges_before_payload_access() {
    let mut memory = OwnedMemory::new();
    memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    let mut check = |ptr: u64, num: i32, max: i32, limit| {
        memory
            .write(
                CODE,
                &[
                    &ptr.to_le_bytes()[..],
                    &num.to_le_bytes(),
                    &max.to_le_bytes(),
                ]
                .concat(),
            )
            .unwrap();
        FString::read_bounded(&memory, CODE, limit)
    };
    for (ptr, num, max, msg) in [
        (1, -1, 0, "counts"),
        (1, 2, 1, "counts"),
        (0, 0, 1, "null"),
        (u64::MAX, 1, 1, "overflow"),
    ] {
        assert!(
            check(ptr, num, max, 2)
                .unwrap_err()
                .to_string()
                .contains(msg)
        );
    }
    assert!(check(1, 2, 2, 1).unwrap_err().to_string().contains("limit"));
    assert!(
        check(1, 2, 2, 2)
            .unwrap_err()
            .downcast_ref::<remu64::EmulatorError>()
            .is_some()
    );
    assert!(check(0, 0, 0, 0).unwrap().data.is_none());
    assert!(
        FString::read_bounded(&memory, u64::MAX, 0)
            .unwrap_err()
            .to_string()
            .contains("overflow")
    );
}
