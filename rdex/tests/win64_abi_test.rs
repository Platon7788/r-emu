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
use rdex::{ArgumentType, FunctionExecutor, ModuleInfo, ProcessArchitecture, ProcessTrait};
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

    fn find_module_for_address(&self, _address: u64) -> Option<(String, u64, u64)> {
        None
    }

    fn create_memory(&self) -> Result<VmMemory> {
        Ok(std::rc::Rc::new(OwnedMemory::new()))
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
