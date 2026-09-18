//! Outbound marshalling for the four 32-bit Windows calling conventions.
//!
//! # Why this is a sibling of [`setup_fastcall`] and not a generalisation of it
//!
//! [`CallingConvention::setup_fastcall`] is the only marshaller in this crate
//! with a hardware oracle behind it (`rdex/tests/win64_abi_oracle.rs`), and its
//! header records why that matters: it once shipped four independent bugs, and
//! the suite written to prove the fix contained a test that checked the
//! *call-site* stack slot rather than the *callee-entry* one and passed anyway.
//! Rewriting it into a table-driven marshaller that also serves an unproven
//! 32-bit path would put the proven half at risk to save duplicating three
//! dozen lines. So this file duplicates them, and the two are checked
//! separately.
//!
//! What the two do share is [`ReturnKind`] — deliberately, because the sharing
//! is what makes Win64 **reject** [`ReturnKind::InRegisterPair`] and
//! [`ReturnKind::OnFpuStack`] rather than silently mishandle them.
//!
//! # What is different at 32 bits, item by item
//!
//! Each of these is a live bug if it is carried over from the Win64 path:
//!
//! - **4-byte slots, and no shadow space.** A 32-bit callee's first argument is
//!   at `[ESP+4]`, immediately above the return address. There is no home area.
//! - **A `double` is always on the stack.** 32-bit MSVC has no SSE argument
//!   register at all: `__fastcall`'s ECX/EDX take integers and pointers only,
//!   and a `float` or a `double` is spilled as its own bit pattern into one or
//!   two 4-byte slots. Placing a `double` in XMM0 — the Win64 rule — leaves the
//!   callee reading whatever was on the stack.
//! - **The register bank is a cursor, not an index.** Under
//!   [`Abi::Fastcall32`] ECX and EDX are consumed by the first two *eligible*
//!   arguments in left-to-right order, not by arguments zero and one. So
//!   `f(double, int, int)` passes the two integers in ECX and EDX and the
//!   `double` on the stack, and indexing the bank by position would put the
//!   first integer in EDX and hand ECX to nobody.
//! - **Aggregates travel by value, copied inline.** A 32-bit convention pushes
//!   a struct's bytes into the argument area, padded up to a multiple of 4.
//!   [`FName`](crate::FName) and [`FString`](crate::FString) are *by-reference*
//!   marshallings — a Win64 rule that this crate's UE-specific callers rely on
//!   — so they are **refused** here rather than auto-converted into something
//!   the callee does not read. See [`Win32Argument::try_from`].
//! - **The hidden return pointer is the first stack slot** — in all four, which
//!   is not what this file expected before it was measured. See the block
//!   comment in [`setup_win32_call`] for what the two toolchains actually do.
//! - **The callee may pop.** Three of the four conventions are callee-pop, and
//!   [`MarshalledWin32Call::expected_callee_pop`] is what the caller checks the
//!   callee's own `ret imm16` against — see that field for why it is a free
//!   independent check rather than another hand-written expectation.

use anyhow::{Result, bail};

use crate::fastcall::{ArgumentType, ReturnKind};
use crate::vm_context::VMContext;
use remu64::Register;
use remu64::memory::MemoryTrait as _;

/// One 32-bit argument slot. Every stack argument is a whole number of these.
pub const SLOT: u64 = 4;

/// Which 32-bit calling convention a callee was compiled with.
///
/// The four MSVC supports on x86. They differ in two independent ways — which
/// registers carry arguments, and who pops the argument area — and the
/// combination is why this is an enum rather than two booleans. (A third
/// difference was expected and turned out not to exist; see the hidden-return-
/// pointer block in [`setup_win32_call`].)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Abi {
    /// `__cdecl`. Every argument on the stack, right to left; the **caller**
    /// pops. The only one of the four whose `ret` carries no immediate, and
    /// the convention every variadic function must use.
    Cdecl32,
    /// `__stdcall`. Every argument on the stack; the **callee** pops with
    /// `ret imm16`. What the whole Win32 API is.
    Stdcall32,
    /// `__thiscall`. `this` in ECX, every declared argument on the stack; the
    /// callee pops the stack part. MSVC's default for a non-variadic C++
    /// member function.
    Thiscall32,
    /// `__fastcall`. The first two register-eligible arguments in ECX and EDX,
    /// the rest on the stack; the callee pops the stack part.
    Fastcall32,
}

impl Abi {
    /// The integer registers this convention hands arguments in, in the order
    /// they are consumed.
    ///
    /// Empty for the two stack-only conventions. This is a **bank walked by a
    /// cursor**, not a table indexed by argument position; see
    /// [`setup_win32_call`].
    pub fn register_bank(self) -> &'static [Register] {
        match self {
            Abi::Cdecl32 | Abi::Stdcall32 => &[],
            Abi::Thiscall32 => &[Register::ECX],
            Abi::Fastcall32 => &[Register::ECX, Register::EDX],
        }
    }

    /// Whether the callee pops the argument area before returning.
    ///
    /// `__cdecl` is the one that does not, and it is the difference between a
    /// `ret` and a `ret imm16` in the callee's own bytes.
    pub fn callee_pops(self) -> bool {
        match self {
            Abi::Cdecl32 => false,
            Abi::Stdcall32 | Abi::Thiscall32 | Abi::Fastcall32 => true,
        }
    }

    /// Whether `this` — or any argument — may take a register only when it is
    /// the *first* argument.
    ///
    /// `__thiscall`'s ECX is `this`, which is positional: if the first argument
    /// is not register-eligible the call is malformed rather than the pointer
    /// sliding to the second argument. `__fastcall`'s bank really is a cursor.
    fn bank_is_positional(self) -> bool {
        matches!(self, Abi::Thiscall32)
    }
}

/// An argument to a 32-bit call.
///
/// Separate from [`ArgumentType`] because the two ABIs disagree about what an
/// argument *is*: Win64 has an SSE bank and passes a wide aggregate by
/// reference, while a 32-bit convention has neither and copies aggregate bytes
/// inline. Converting between them is [`TryFrom`], which is where the
/// by-reference shapes are refused.
#[derive(Debug, Clone, PartialEq)]
pub enum Win32Argument {
    /// A 32-bit integer or pointer: one slot, and the only shape that is
    /// eligible for ECX/EDX.
    Integer(u32),
    /// A 64-bit integer: two slots, low half first. Never in a register — an
    /// `__int64` does not fit one, and MSVC does not split it across ECX:EDX.
    Integer64(u64),
    /// A 32-bit `float`: one slot holding its own four-byte IEEE-754 pattern.
    /// Never in a register.
    Float(f32),
    /// A `double`: two slots. Never in a register — 32-bit MSVC has no SSE
    /// argument register, which is the single most load-bearing difference
    /// between this file and the Win64 one.
    Double(f64),
    /// An aggregate passed **by value**: these bytes, copied into the argument
    /// area and padded up to a multiple of [`SLOT`].
    Aggregate(Vec<u8>),
}

impl Win32Argument {
    /// The bytes this argument occupies in the stack argument area.
    fn stack_bytes(&self) -> Vec<u8> {
        let mut bytes = match self {
            Win32Argument::Integer(value) => value.to_le_bytes().to_vec(),
            Win32Argument::Integer64(value) => value.to_le_bytes().to_vec(),
            Win32Argument::Float(value) => value.to_bits().to_le_bytes().to_vec(),
            Win32Argument::Double(value) => value.to_bits().to_le_bytes().to_vec(),
            Win32Argument::Aggregate(bytes) => bytes.clone(),
        };
        // The argument area is a run of 4-byte slots, so an aggregate whose
        // size is not a multiple of four is padded. The padding is written as
        // zero rather than left as whatever the stack held: the callee never
        // reads it, and a deterministic slot is one a differential oracle can
        // compare.
        while !bytes.len().is_multiple_of(SLOT as usize) {
            bytes.push(0);
        }
        bytes
    }

    /// Whether this argument may travel in ECX or EDX.
    ///
    /// Integers and pointers of at most four bytes, and nothing else: not a
    /// `float`, not a `double`, not an `__int64`, not an aggregate — each of
    /// which MSVC spills to the stack even when a register is free. This is
    /// the predicate the cursor advances on.
    fn is_register_eligible(&self) -> bool {
        matches!(self, Win32Argument::Integer(_))
    }
}

/// The by-reference argument shapes, refused rather than converted.
impl TryFrom<ArgumentType> for Win32Argument {
    type Error = anyhow::Error;

    /// # Why `FName` and `FString` are refused
    ///
    /// Both are *by-reference* marshallings: [`setup_fastcall`] writes the
    /// struct into the stack data area and passes its address, because that is
    /// what the 64-bit Unreal Engine callers this crate was built for expect. A
    /// 32-bit convention passes an aggregate **by value**, so the same
    /// `ArgumentType` means a different thing here — and the two differ by a
    /// level of indirection, which is exactly the class of mistake that
    /// produces a run that completes and answers wrongly. Auto-converting
    /// either way would be inventing the caller's intent.
    ///
    /// A caller that really wants a 32-bit `FName` by value builds
    /// [`Win32Argument::Aggregate`] from its eight bytes and says so;
    /// one that wants it by reference passes the pointer as
    /// [`Win32Argument::Integer`].
    ///
    /// [`setup_fastcall`]: crate::CallingConvention::setup_fastcall
    fn try_from(argument: ArgumentType) -> Result<Self> {
        Ok(match argument {
            ArgumentType::Integer(value) | ArgumentType::Pointer(value) => {
                Win32Argument::Integer(narrow(value)?)
            }
            ArgumentType::Float(value) => Win32Argument::Double(value),
            ArgumentType::Float32(value) => Win32Argument::Float(value),
            ArgumentType::FName(_) => bail!(
                "an FName cannot be marshalled for a 32-bit call: ArgumentType::FName is a \
                 by-reference marshalling built for the Win64 path, and a 32-bit convention \
                 passes an aggregate by value. Pass Win32Argument::Aggregate with the struct's \
                 own bytes, or Win32Argument::Integer with a pointer to it, so the indirection \
                 is the caller's decision rather than this crate's guess"
            ),
            ArgumentType::FString(_) => bail!(
                "an FString cannot be marshalled for a 32-bit call: it is a by-reference \
                 marshalling whose pointer field is 8 bytes wide, which is not the shape a \
                 32-bit callee reads. Build the 12-byte 32-bit layout yourself and pass it as \
                 Win32Argument::Aggregate, or pass a pointer as Win32Argument::Integer"
            ),
        })
    }
}

/// Reject a value that does not fit a 32-bit guest's pointer width.
///
/// Truncating silently is the failure this whole stage exists to remove: a
/// 64-bit address handed to a 32-bit callee loses its top half and names some
/// other byte, and nothing downstream can tell.
fn narrow(value: u64) -> Result<u32> {
    u32::try_from(value).map_err(|_| {
        anyhow::anyhow!(
            "{value:#x} does not fit a 32-bit argument slot: passing it would silently drop the \
             top half and hand the callee an address it never received"
        )
    })
}

/// How the callee of a 32-bit call hands an aggregate of `size` bytes back.
///
/// MSVC's rule on x86, which is **not** Win64's: 1, 2 and 4 bytes come back in
/// EAX, exactly 8 bytes in the EDX:EAX pair, and every other size — 3, 5, 6, 7
/// and anything above 8 — through a caller-allocated block whose address
/// travels as a hidden argument. Win64 returns an 8-byte aggregate in the
/// single register RAX and has no pair to use, which is why this is its own
/// function rather than a call to [`ReturnKind::for_aggregate`].
pub fn return_kind_for_aggregate(size: usize) -> ReturnKind {
    match size {
        1 | 2 | 4 => ReturnKind::InRegister,
        8 => ReturnKind::InRegisterPair,
        other => ReturnKind::ViaHiddenPointer { size: other },
    }
}

/// What [`setup_win32_call`] built, and what the caller checks afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarshalledWin32Call {
    /// ESP as the callee sees it on entry: `[entry_esp]` is the return address
    /// and `[entry_esp + 4]` the first stack argument.
    pub entry_esp: u64,
    /// Bytes of stack argument area above the return address. Zero for a call
    /// whose arguments all fit in the register bank.
    pub argument_bytes: u64,
    /// What this call expects the callee's own `ret imm16` to carry, and what
    /// ESP must have moved by once the callee returns:
    /// `esp_after == entry_esp + 4 + expected_callee_pop`.
    ///
    /// # Why this is worth returning rather than recomputing
    ///
    /// It is a **free independent check that Win64 cannot offer.** Under a
    /// callee-pop convention the immediate on the callee's `ret` is the
    /// *compiler's* statement of how big it thinks the argument area is,
    /// compiled into the callee months before this marshaller ran. Comparing it
    /// against the area this marshaller actually built catches a
    /// caller/callee disagreement — a slot too many, a `double` given four
    /// bytes instead of eight, an aggregate not padded — by machine rather than
    /// by a hand-written expectation that shares the marshaller's misreadings.
    /// Win64 has no callee-pop convention and therefore no such second opinion.
    ///
    /// Zero under [`Abi::Cdecl32`], where the caller pops and the callee's
    /// `ret` carries no immediate at all.
    pub expected_callee_pop: u64,
    /// The caller-allocated return block, for
    /// [`ReturnKind::ViaHiddenPointer`] only.
    pub return_slot: Option<u64>,
}

/// Build a 32-bit call frame for `args` under `abi` and leave the machine as it
/// would be on the callee's first instruction.
///
/// The frame that follows is, from the callee's entry ESP upwards:
///
/// ```text
///   [ESP]        return address (4 bytes)
///   [ESP+0x04]   the first stack argument
///   [ESP+0x08]   the second, and so on at a 4-byte stride
/// ```
///
/// with no shadow space anywhere and `(entry_esp + 4) % 16 == 0`: the argument
/// area is left 16-byte aligned, which is what a compiler-generated caller that
/// keeps the stack aligned for SSE produces, and which is legal wherever only
/// the 4-byte minimum is required.
///
/// Register arguments are taken from [`Abi::register_bank`] by a **cursor**:
/// each argument that [`Win32Argument::is_register_eligible`] accepts consumes
/// the next register, and one that does not goes to the stack without consuming
/// anything. Under [`Abi::Thiscall32`] the bank is positional instead — ECX is
/// `this`, so an ineligible first argument is a refusal rather than a slide.
///
/// A [`ReturnKind::ViaHiddenPointer`] return allocates its block in the stack
/// data area and puts the address where [`Abi::hidden_return_pointer_place`]
/// says, ahead of every declared argument.
pub fn setup_win32_call(
    vm_context: &mut VMContext,
    abi: Abi,
    args: Vec<Win32Argument>,
    return_address: u64,
    return_kind: ReturnKind,
) -> Result<MarshalledWin32Call> {
    let return_address = narrow(return_address)?;

    // The return block is allocated first, while ESP is still above the frame
    // about to be carved out, exactly as the Win64 path does.
    let return_slot = match return_kind {
        ReturnKind::ViaHiddenPointer { size } => {
            let address = vm_context.push_bytes_to_stack(&vec![0u8; size])?;
            Some(narrow(address)?)
        }
        ReturnKind::InRegister | ReturnKind::InRegisterPair | ReturnKind::OnFpuStack => None,
    };

    // Two output lists: what goes in registers, and the byte image of the
    // stack argument area. Both are built before anything is written, so the
    // frame size is known exactly and nothing has to be patched afterwards.
    let mut register_values: Vec<(Register, u32)> = Vec::new();
    let mut stack_image: Vec<u8> = Vec::new();
    let mut bank = abi.register_bank().iter();

    for (index, argument) in args.iter().enumerate() {
        let eligible = argument.is_register_eligible();
        if abi.bank_is_positional() {
            // `__thiscall`: ECX is `this`, and only the first argument may
            // claim it. An ineligible first argument is a malformed call, not
            // a reason to hand ECX to the second.
            if index == 0 && !bank.as_slice().is_empty() {
                let Win32Argument::Integer(value) = argument else {
                    bail!(
                        "a __thiscall's first argument is `this`, which travels in ECX and must \
                         therefore be a 32-bit pointer, but it was {argument:?}"
                    );
                };
                let register = *bank
                    .next()
                    .expect("the bank was just checked to be non-empty");
                register_values.push((register, *value));
                continue;
            }
        } else if eligible && let Some(&register) = bank.next() {
            let Win32Argument::Integer(value) = argument else {
                unreachable!("only Win32Argument::Integer is register-eligible");
            };
            register_values.push((register, *value));
            continue;
        }
        stack_image.extend_from_slice(&argument.stack_bytes());
    }

    // # The hidden return pointer is the first stack slot, in all four
    //
    // This is the one thing in this file that was **measured rather than
    // reasoned about**, and the measurement contradicted the expectation it
    // started from. `docs/plans/dual-architecture.md` says at 6.5 that "the
    // hidden return pointer sits in a different place in each of the four
    // conventions", and the plausible reading of that — `__fastcall` passes it
    // in ECX and pushes every declared argument one register right, as Win64
    // does with RCX — is **wrong**. Both toolchains agree:
    //
    // - `rustc` for `i686-pc-windows-msvc`, in `fastcall_returns_wide` of
    //   `rdex/tests/win32_fixture/callee32.rs`: the callee reads its return
    //   pointer from the first stack slot and takes its two declared arguments
    //   from ECX and EDX, and returns with `ret 4` — popping the pointer's
    //   slot alone.
    // - `cl.exe` 14.52 for x86, on the same shape in C: identical, and
    //   `__thiscall` likewise keeps `this` in ECX and puts the pointer in the
    //   first stack slot (`ret 12` for a two-argument member function
    //   returning a 16-byte struct).
    //
    // So the pointer is always the first stack slot, ahead of every declared
    // stack argument and behind `this`. What *does* differ between the four is
    // who pops that slot, and `expected_callee_pop` covers it: `__stdcall`,
    // `__thiscall` and `__fastcall` all pop the whole stack area including the
    // pointer, and `__cdecl` pops nothing.
    if let Some(slot) = return_slot {
        let mut with_pointer = slot.to_le_bytes().to_vec();
        with_pointer.extend_from_slice(&stack_image);
        stack_image = with_pointer;
    }

    let argument_bytes = stack_image.len() as u64;
    let entry_esp = vm_context.reserve_call_frame32(SLOT + argument_bytes);

    vm_context.write_u32_at(entry_esp, return_address)?;
    vm_context
        .engine
        .memory
        .write(entry_esp + SLOT, &stack_image)?;

    for (register, value) in register_values {
        // The register came out of this file's own `register_bank` table, never
        // out of decoded or caller-supplied input, so the panicking accessor is
        // the right one here — the same argument `setup_fastcall` makes.
        vm_context.engine.reg_write(register, value as u64);
    }

    Ok(MarshalledWin32Call {
        entry_esp,
        argument_bytes,
        expected_callee_pop: if abi.callee_pops() { argument_bytes } else { 0 },
        return_slot: return_slot.map(u64::from),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_trait::{ProcessArchitecture, ProcessTrait, VmMemory};
    use remu64::memory::OwnedMemory;

    /// A 32-bit process with nothing in it, so `VMContext` builds a `Mode32`
    /// engine over the 32-bit address-space layout.
    struct Bare32;

    impl ProcessTrait for Bare32 {
        fn get_module_by_name(&self, _name: &str) -> Option<crate::ModuleInfo> {
            None
        }
        fn get_module_base_address(&self, _name: &str) -> Option<u64> {
            None
        }
        fn list_modules(&self) -> Vec<crate::ModuleInfo> {
            Vec::new()
        }
        fn find_module_for_address(
            &self,
            _address: u64,
        ) -> Option<crate::process_trait::ModuleHit> {
            None
        }
        fn create_memory(&self) -> Result<VmMemory> {
            Ok(std::sync::Arc::new(OwnedMemory::new()))
        }
        fn get_teb_address(&self) -> Result<u64> {
            Ok(0x7020_0000)
        }
        fn get_architecture(&self) -> ProcessArchitecture {
            ProcessArchitecture::X86
        }
    }

    const RETURN_ADDRESS: u64 = 0xFFFF_F000;

    fn context() -> VMContext {
        let mut context = VMContext::new(&Bare32).unwrap();
        let stack = context.layout.stack();
        context.setup_stack(stack.end(), stack.size).unwrap();
        context
            .engine
            .reg_write(Register::ESP, (stack.end() - 0x1000) & !0xf);
        context
    }

    fn read_u32(context: &mut VMContext, address: u64) -> u32 {
        context.engine.memory.read_u32(address).unwrap()
    }

    /// The layout every 32-bit convention shares: a 4-byte return address and
    /// the first argument immediately above it. No shadow space — the Win64
    /// rule would put the first stack argument 0x28 bytes up, over three slots
    /// the callee never wrote.
    #[test]
    fn the_first_stack_argument_sits_immediately_above_the_return_address() {
        let mut context = context();
        let call = setup_win32_call(
            &mut context,
            Abi::Stdcall32,
            vec![Win32Argument::Integer(0x1111_1111)],
            RETURN_ADDRESS,
            ReturnKind::InRegister,
        )
        .unwrap();

        assert_eq!(
            read_u32(&mut context, call.entry_esp),
            RETURN_ADDRESS as u32
        );
        assert_eq!(read_u32(&mut context, call.entry_esp + 4), 0x1111_1111);
        assert_eq!(call.argument_bytes, 4);
    }

    /// Slots are four bytes, not eight. An 8-byte stride would leave every
    /// odd-numbered argument reading the zero padding of its predecessor.
    #[test]
    fn stack_arguments_are_four_bytes_apart() {
        let mut context = context();
        let call = setup_win32_call(
            &mut context,
            Abi::Cdecl32,
            (0..6).map(|i| Win32Argument::Integer(i + 1)).collect(),
            RETURN_ADDRESS,
            ReturnKind::InRegister,
        )
        .unwrap();

        for index in 0..6u32 {
            assert_eq!(
                read_u32(&mut context, call.entry_esp + 4 + 4 * index as u64),
                index + 1,
                "argument {index} must be at a 4-byte stride from the return address"
            );
        }
        assert_eq!(call.argument_bytes, 24);
    }

    /// A `double` is on the stack in **every** one of the four conventions,
    /// including the two with a register bank: 32-bit MSVC has no SSE argument
    /// register, so a `double` in XMM0 is a value the callee never reads.
    #[test]
    fn a_double_is_always_on_the_stack_and_takes_two_slots() {
        for abi in [
            Abi::Cdecl32,
            Abi::Stdcall32,
            Abi::Thiscall32,
            Abi::Fastcall32,
        ] {
            let mut context = context();
            let mut args = vec![Win32Argument::Double(1.5f64)];
            if abi == Abi::Thiscall32 {
                // `this` is positional and must come first.
                args.insert(0, Win32Argument::Integer(0x0040_0000));
            }
            let call = setup_win32_call(
                &mut context,
                abi,
                args,
                RETURN_ADDRESS,
                ReturnKind::InRegister,
            )
            .unwrap();

            assert_eq!(
                call.argument_bytes, 8,
                "{abi:?}: a double occupies two 4-byte slots on the stack"
            );
            let bits = read_u32(&mut context, call.entry_esp + 4) as u64
                | (read_u32(&mut context, call.entry_esp + 8) as u64) << 32;
            assert_eq!(
                f64::from_bits(bits),
                1.5f64,
                "{abi:?}: the double's own bit pattern belongs in those two slots"
            );
            assert_eq!(
                context.engine.xmm_read(Register::XMM0),
                0,
                "{abi:?}: nothing may be written to an SSE register a 32-bit callee cannot read"
            );
        }
    }

    /// The cursor, which is the whole difference between this and an indexed
    /// bank: the `double` consumes no register, so the two integers behind it
    /// take ECX and EDX in order.
    #[test]
    fn the_fastcall_bank_is_a_cursor_and_not_an_index() {
        let mut context = context();
        let call = setup_win32_call(
            &mut context,
            Abi::Fastcall32,
            vec![
                Win32Argument::Double(2.5),
                Win32Argument::Integer(0xAAAA_AAAA),
                Win32Argument::Integer(0xBBBB_BBBB),
                Win32Argument::Integer(0xCCCC_CCCC),
            ],
            RETURN_ADDRESS,
            ReturnKind::InRegister,
        )
        .unwrap();

        assert_eq!(
            context.engine.reg_read(Register::ECX),
            0xAAAA_AAAA,
            "the first *eligible* argument takes ECX, even though it is argument one"
        );
        assert_eq!(
            context.engine.reg_read(Register::EDX),
            0xBBBB_BBBB,
            "the second eligible argument takes EDX; indexing by position would put it in ECX"
        );
        // The double's two slots, then the third integer.
        assert_eq!(call.argument_bytes, 12);
        assert_eq!(read_u32(&mut context, call.entry_esp + 12), 0xCCCC_CCCC);
    }

    /// An `__int64` and a `float` are both ineligible, so neither consumes a
    /// register — a bank that advanced on every argument would hand ECX to the
    /// `__int64` and lose its top half.
    #[test]
    fn only_integers_and_pointers_consume_the_register_bank() {
        let mut context = context();
        setup_win32_call(
            &mut context,
            Abi::Fastcall32,
            vec![
                Win32Argument::Integer64(0x1122_3344_5566_7788),
                Win32Argument::Float(1.0),
                Win32Argument::Integer(0x0000_0007),
            ],
            RETURN_ADDRESS,
            ReturnKind::InRegister,
        )
        .unwrap();

        assert_eq!(context.engine.reg_read(Register::ECX), 7);
    }

    /// Who pops, per convention — and the number the callee's own `ret imm16`
    /// has to agree with.
    #[test]
    fn the_expected_pop_is_the_stack_area_under_a_callee_pop_convention() {
        let cases = [
            (Abi::Cdecl32, 0u64),
            (Abi::Stdcall32, 12),
            (Abi::Fastcall32, 4),
        ];
        for (abi, expected) in cases {
            let mut context = context();
            let call = setup_win32_call(
                &mut context,
                abi,
                (0..3).map(Win32Argument::Integer).collect(),
                RETURN_ADDRESS,
                ReturnKind::InRegister,
            )
            .unwrap();
            assert_eq!(
                call.expected_callee_pop, expected,
                "{abi:?} must expect the callee to pop {expected} bytes"
            );
            assert_eq!(
                call.expected_callee_pop,
                if abi.callee_pops() {
                    call.argument_bytes
                } else {
                    0
                }
            );
        }
    }

    /// The hidden return pointer is in a different place in each convention,
    /// and each one moves the declared arguments differently.
    #[test]
    fn the_hidden_return_pointer_sits_where_the_convention_puts_it() {
        // Fastcall: the pointer does **not** take ECX. Both declared arguments
        // keep their registers and the pointer is the first stack slot — which
        // is what both `rustc` and `cl.exe` emit, and is the one expectation
        // this file started with that the measurement overturned. The callee
        // then pops that one slot and nothing else.
        {
            let mut context = context();
            let call = setup_win32_call(
                &mut context,
                Abi::Fastcall32,
                vec![
                    Win32Argument::Integer(0x1234),
                    Win32Argument::Integer(0x5678),
                ],
                RETURN_ADDRESS,
                ReturnKind::ViaHiddenPointer { size: 24 },
            )
            .unwrap();
            let slot = call.return_slot.unwrap();
            assert_eq!(context.engine.reg_read(Register::ECX), 0x1234);
            assert_eq!(context.engine.reg_read(Register::EDX), 0x5678);
            assert_eq!(read_u32(&mut context, call.entry_esp + 4), slot as u32);
            assert_eq!(call.expected_callee_pop, 4);
        }

        // Stdcall: the pointer is the first stack slot, and the callee pops it
        // along with everything else.
        {
            let mut context = context();
            let call = setup_win32_call(
                &mut context,
                Abi::Stdcall32,
                vec![Win32Argument::Integer(0x1234)],
                RETURN_ADDRESS,
                ReturnKind::ViaHiddenPointer { size: 24 },
            )
            .unwrap();
            let slot = call.return_slot.unwrap();
            assert_eq!(read_u32(&mut context, call.entry_esp + 4), slot as u32);
            assert_eq!(read_u32(&mut context, call.entry_esp + 8), 0x1234);
            assert_eq!(call.expected_callee_pop, 8);
        }

        // Thiscall: `this` keeps ECX, so the pointer takes the first stack
        // slot — ahead of every declared argument but behind `this`.
        {
            let mut context = context();
            let call = setup_win32_call(
                &mut context,
                Abi::Thiscall32,
                vec![
                    Win32Argument::Integer(0x0040_0000),
                    Win32Argument::Integer(0x5678),
                ],
                RETURN_ADDRESS,
                ReturnKind::ViaHiddenPointer { size: 24 },
            )
            .unwrap();
            let slot = call.return_slot.unwrap();
            assert_eq!(context.engine.reg_read(Register::ECX), 0x0040_0000);
            assert_eq!(read_u32(&mut context, call.entry_esp + 4), slot as u32);
            assert_eq!(read_u32(&mut context, call.entry_esp + 8), 0x5678);
        }
    }

    /// An aggregate is copied into the argument area by value, and padded up
    /// to a whole number of slots.
    #[test]
    fn an_aggregate_is_copied_inline_and_padded_to_a_slot() {
        let mut context = context();
        let call = setup_win32_call(
            &mut context,
            Abi::Stdcall32,
            vec![
                Win32Argument::Aggregate(vec![1, 2, 3, 4, 5]),
                Win32Argument::Integer(0x9999_9999),
            ],
            RETURN_ADDRESS,
            ReturnKind::InRegister,
        )
        .unwrap();

        assert_eq!(call.argument_bytes, 12, "five bytes take two 4-byte slots");
        let mut bytes = [0u8; 8];
        context
            .engine
            .memory
            .read(call.entry_esp + 4, &mut bytes)
            .unwrap();
        assert_eq!(&bytes[..5], &[1, 2, 3, 4, 5]);
        assert_eq!(&bytes[5..], &[0, 0, 0], "the tail padding is zeroed");
        assert_eq!(read_u32(&mut context, call.entry_esp + 12), 0x9999_9999);
    }

    /// The by-reference shapes are refused, naming what to do instead.
    #[test]
    fn fname_and_fstring_are_refused_rather_than_converted() {
        let fname = Win32Argument::try_from(ArgumentType::FName(crate::FName {
            comparison_index: 1,
            value: 2,
        }))
        .expect_err("an FName is a by-reference marshalling and has no 32-bit meaning")
        .to_string();
        assert!(fname.contains("FName"), "the refusal must name it: {fname}");
        assert!(
            fname.contains("Aggregate"),
            "and say what to pass instead: {fname}"
        );

        let fstring = Win32Argument::try_from(ArgumentType::FString(crate::FString {
            data: None,
            num: 0,
            max: 0,
        }))
        .expect_err("an FString's pointer field is the wrong width for a 32-bit callee")
        .to_string();
        assert!(fstring.contains("FString"), "{fstring}");
    }

    /// A 64-bit value cannot become a 32-bit argument by losing its top half.
    #[test]
    fn a_value_that_does_not_fit_a_32_bit_slot_is_refused() {
        let error = Win32Argument::try_from(ArgumentType::Pointer(0x0000_7FFF_F000_0000))
            .expect_err("a 64-bit address has no 32-bit slot to fit in")
            .to_string();
        assert!(error.contains("top half"), "{error}");
    }

    /// The argument area is left 16-byte aligned for every argument count, so
    /// a callee that spills an aligned SSE value finds the stack where MSVC's
    /// own caller would have left it.
    #[test]
    fn the_argument_area_is_16_byte_aligned_for_every_argument_count() {
        for argc in 0..=10u32 {
            let mut context = context();
            let call = setup_win32_call(
                &mut context,
                Abi::Stdcall32,
                (0..argc).map(Win32Argument::Integer).collect(),
                RETURN_ADDRESS,
                ReturnKind::InRegister,
            )
            .unwrap();
            assert_eq!(
                (call.entry_esp + 4) % 16,
                0,
                "with {argc} arguments the argument area starts at {:#x}",
                call.entry_esp + 4
            );
            assert_eq!(context.engine.reg_read(Register::ESP), call.entry_esp);
        }
    }

    /// MSVC's aggregate-return rule at 32 bits, which is not Win64's: eight
    /// bytes come back in the EDX:EAX **pair**, where Win64 uses the single
    /// register RAX.
    #[test]
    fn the_32_bit_aggregate_return_rule_uses_the_register_pair_at_eight_bytes() {
        assert_eq!(return_kind_for_aggregate(1), ReturnKind::InRegister);
        assert_eq!(return_kind_for_aggregate(4), ReturnKind::InRegister);
        assert_eq!(return_kind_for_aggregate(8), ReturnKind::InRegisterPair);
        for size in [3usize, 5, 6, 7, 9, 16, 24] {
            assert_eq!(
                return_kind_for_aggregate(size),
                ReturnKind::ViaHiddenPointer { size },
                "{size} bytes must be returned through the hidden pointer"
            );
        }
        // Win64's own rule differs at exactly one size, and that difference is
        // the reason this function exists.
        assert_eq!(ReturnKind::for_aggregate(8), ReturnKind::InRegister);
    }
}
