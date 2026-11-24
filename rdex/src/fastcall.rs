//! The Microsoft x64 calling convention, as a marshaller.
//!
//! This module answers one question — *what does memory and the register file
//! have to look like on the callee's first instruction?* — and it answers it
//! for a caller who has a list of values rather than a C prototype. That
//! shortfall is why [`ArgumentType`] and [`ReturnKind`] exist at all: Win64
//! decides several things from the argument's *type* that a value cannot carry
//! by itself, and each of those is a variant here rather than a guess. A
//! `float` is not a narrow `double` ([`ArgumentType::Float32`]), and an
//! aggregate return moves every declared argument one position right
//! ([`ReturnKind::ViaHiddenPointer`]).
//!
//! The 32-bit conventions live in [`crate::win32_call`], not here. They differ
//! in more than register assignment — who pops the argument area, and the fact
//! that a floating-point return comes back on the x87 stack — so they are a
//! separate marshaller rather than a parameter on this one.

use crate::vm_context::VMContext;
use anyhow::{Result, bail};
use remu64::{Engine, Register, memory::MemoryTrait};

/// Unreal Engine's `FName`: a pair of `int32` indices into the engine's global
/// name table, passed by reference.
///
/// rdex carries it as a named type rather than as eight opaque bytes because
/// it is passed *by address* — [`CallingConvention::setup_fastcall`] writes the
/// pair into the guest's stack data area and hands the callee a pointer — and
/// a caller building that block by hand has to get the field order right.
#[derive(Debug, Clone, Copy)]
pub struct FName {
    /// The case-insensitive comparison index, at offset 0.
    pub comparison_index: i32,
    /// The instance number, at offset 4.
    pub value: i32,
}

/// Unreal Engine's `FString`: a UTF-16 buffer with a length and a capacity,
/// passed by reference.
///
/// The guest-side layout is a `wchar_t*` at offset 0, `num` at 8 and `max` at
/// 12 — a 16-byte header at 64 bits, with the characters somewhere else. Both
/// halves are marshalled: [`CallingConvention::setup_fastcall`] writes the
/// characters into the stack data area first and then a header pointing at
/// them, which is what makes an in-place edit by the callee readable
/// afterwards through [`CallingConvention::read_fstring_output`].
#[derive(Debug, Clone)]
pub struct FString {
    /// The UTF-16 code units, or `None` for a null buffer pointer.
    ///
    /// `None` and `Some(vec![])` are different guest states: the first
    /// marshals a null `wchar_t*`, the second a pointer to zero characters.
    /// Reading back preserves the distinction only in one direction — see
    /// [`CallingConvention::read_fstring_output`], which reports `None` for a
    /// header whose `num` is zero whatever the pointer holds.
    pub data: Option<Vec<u16>>, // wchar_t* as Vec<u16>
    /// Characters in use, at offset 8 — the count the callee reads, not the
    /// buffer's size.
    pub num: i32,
    /// Characters the buffer can hold, at offset 12.
    ///
    /// Written to the header verbatim and **not checked against `data`**: the
    /// buffer the marshaller allocates is exactly `data.len()` code units, so a
    /// `max` larger than that is a callee's licence to write past the end of
    /// it. Setting `max` for headroom the caller did not supply is how a guest
    /// is made to overrun.
    pub max: i32,
}

impl FString {
    /// Read a Win64 header and at most `max_units` initialized UTF-16 code units.
    ///
    /// Rejects negative counts, `num > max`, a null pointer with nonzero
    /// capacity, and wrapping address ranges. Capacity is not an allocation
    /// request. Empty strings yield `data: None`, even with reserved capacity.
    /// Nonempty strings are returned verbatim, including NULs and unpaired
    /// surrogates; decoding and terminator handling belong to the caller.
    pub fn read_bounded(memory: &impl MemoryTrait, address: u64, max_units: usize) -> Result<Self> {
        let mut header = [0; 16];
        anyhow::ensure!(
            address.checked_add(15).is_some(),
            "FString header address overflow"
        );
        memory.read(address, &mut header)?;
        let ptr = u64::from_le_bytes(header[..8].try_into()?);
        let num = i32::from_le_bytes(header[8..12].try_into()?);
        let max = i32::from_le_bytes(header[12..].try_into()?);
        anyhow::ensure!(
            num >= 0 && num <= max,
            "invalid FString counts: Num={num}, Max={max}"
        );
        anyhow::ensure!(ptr != 0 || max == 0, "null FString data with Max={max}");
        let units = num as usize;
        anyhow::ensure!(
            units <= max_units,
            "FString length {units} exceeds limit {max_units}"
        );
        if units == 0 {
            return Ok(Self {
                data: None,
                num,
                max,
            });
        }
        anyhow::ensure!(
            ptr.checked_add(num as u64 * 2 - 1).is_some(),
            "FString payload address overflow"
        );
        // Read before growing the result: an unmapped first chunk should not
        // make the host reserve space for the whole claimed string.
        let mut data = Vec::new();
        let mut scratch = [0; 512];
        while data.len() < units {
            let count = (units - data.len()).min(scratch.len() / 2);
            let bytes = &mut scratch[..2 * count];
            memory.read(ptr + data.len() as u64 * 2, bytes)?;
            data.try_reserve(count)?;
            data.extend(
                bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|b| u16::from_le_bytes(*b)),
            );
        }
        Ok(Self {
            data: Some(data),
            num,
            max,
        })
    }
}

/// One argument, tagged with the fact about it that the ABI needs and the
/// value alone cannot carry.
///
/// Three of the six variants exist purely because Win64 routes on the C type:
/// [`Float32`](Self::Float32) travels differently from [`Float`](Self::Float),
/// and [`FName`](Self::FName)/[`FString`](Self::FString) are marshalled into
/// guest memory and passed as pointers rather than by value.
/// [`Integer`](Self::Integer) and [`Pointer`](Self::Pointer) are marshalled
/// identically and are two names for the same slot, kept apart so a call site
/// reads as what it means.
#[derive(Debug, Clone)]
pub enum ArgumentType {
    /// An integer of any width up to 64 bits, already zero- or sign-extended
    /// by the caller to the 64 bits the slot holds.
    Integer(u64),
    /// A `double`: eight bytes in an SSE register, or spilled whole to a stack
    /// slot.
    Float(f64),
    /// A 32-bit `float`, which is a different argument from a `double` and not
    /// a convenience wrapper around one.
    ///
    /// Win64 hands a `float` to the callee as its own 4-byte IEEE-754 pattern
    /// in the low half of the SSE register, and the callee reads it with
    /// `movss`. Widening the value and passing it as [`Float`](Self::Float)
    /// therefore does not deliver a slightly-less-precise number: it puts the
    /// low half of an `f64` mantissa where the number should be, which is
    /// garbage. Before this variant existed there was no correct way to call
    /// such a function.
    Float32(f32),
    /// A guest address. Marshalled exactly as [`Integer`](Self::Integer) — the
    /// ABI has one integer bank and does not distinguish them — and kept
    /// separate so a call site says which it meant.
    Pointer(u64),
    /// An [`FName`] to marshal into guest memory and pass by address. The
    /// address it landed at comes back in
    /// [`MarshalledCall::struct_addresses`].
    FName(FName),
    /// An [`FString`] to marshal into guest memory and pass by address. The
    /// header's address comes back in [`MarshalledCall::fstring_addresses`],
    /// which is what makes the callee's edits readable afterwards.
    FString(FString),
}

/// How the callee hands its return value back — which Win64 makes a property of
/// the **call**, not just of the read-back afterwards.
///
/// An aggregate too wide for a register is returned through memory the *caller*
/// allocates: its address travels as a hidden first argument in RCX, and every
/// declared argument therefore moves one position to the right. A marshaller
/// that does not know the return type cannot know whether to make room for that
/// pointer, which is why this is an input to
/// [`setup_fastcall`](CallingConvention::setup_fastcall) rather than something
/// the caller sorts out on the way out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnKind {
    /// The value comes back in RAX (or XMM0 for a `float`/`double`). Every
    /// declared argument keeps its own position.
    InRegister,
    /// The value is returned through a caller-allocated block of `size` bytes
    /// whose address is passed in RCX ahead of every declared argument. The
    /// callee returns that same address in RAX.
    ViaHiddenPointer {
        /// Bytes the caller must allocate for the callee to return into. The
        /// callee writes exactly this many and no fewer, so it has to be the
        /// aggregate's real `sizeof` rather than the part the caller cares
        /// about.
        size: usize,
    },
    /// The value comes back in the **EDX:EAX** pair — the low half in EAX and
    /// the high half in EDX.
    ///
    /// A 32-bit-only shape: it is how every one of the four 32-bit conventions
    /// returns an `__int64`, and how MSVC returns an 8-byte aggregate at 32
    /// bits. **Win64 rejects it** — see
    /// [`setup_fastcall`](CallingConvention::setup_fastcall) — because there
    /// the same value comes back whole in RAX, and quietly accepting the
    /// variant would mean reading a high half out of a register the callee
    /// never wrote.
    InRegisterPair,
    /// The value comes back on the **x87 stack**, in ST(0).
    ///
    /// The other 32-bit-only shape: 32-bit MSVC returns every `float` and
    /// `double` in ST(0), because it has no SSE return register. **Win64
    /// rejects it** for the mirror-image reason: there a floating-point return
    /// is in XMM0 and the x87 stack is empty, so a caller told to read ST(0)
    /// would read an unused register whose tag word says it holds nothing.
    OnFpuStack,
}

impl ReturnKind {
    /// Classify a plain aggregate return by size, the way Win64 does.
    ///
    /// The rule is size alone: exactly 1, 2, 4 or 8 bytes comes back in RAX,
    /// and **every other size** — 3, 5, 6, 7, and anything above 8 — through
    /// the hidden pointer. The odd sizes are not an afterthought; a 3-byte
    /// struct really is returned indirectly.
    ///
    /// Two shapes this does not decide, because they are type questions rather
    /// than size ones, and a value list carries no types: a struct holding a
    /// single `float` or `double` comes back in XMM0, and a `__m128` comes back
    /// in XMM0 as well. A caller with such a return type passes
    /// [`InRegister`](Self::InRegister) itself and reads XMM0.
    pub fn for_aggregate(size: usize) -> Self {
        match size {
            1 | 2 | 4 | 8 => Self::InRegister,
            other => Self::ViaHiddenPointer { size: other },
        }
    }
}

/// What [`setup_fastcall`](CallingConvention::setup_fastcall) marshalled into
/// guest memory, so the caller can read the results back out again.
#[derive(Debug, Clone, Default)]
pub struct MarshalledCall {
    /// Addresses of the by-reference [`FName`] arguments, in argument order.
    pub struct_addresses: Vec<u64>,
    /// Addresses of the by-reference [`FString`] arguments, in argument order.
    pub fstring_addresses: Vec<u64>,
    /// The caller-allocated return block, for
    /// [`ReturnKind::ViaHiddenPointer`] only — `None` for a call that returns
    /// in a register.
    pub return_slot: Option<u64>,
}

/// An argument reduced to the only two things the ABI cares about: which
/// register bank it travels in, and the 64 bits that travel. By-reference
/// arguments have already become pointers by the time one of these is built.
#[derive(Debug, Clone, Copy)]
enum ArgumentSlot {
    Int(u64),
    Float(f64),
    Float32(f32),
}

impl ArgumentSlot {
    /// The 8 bytes this argument occupies in a stack slot — Win64 spills a
    /// floating-point stack argument as its raw bit pattern.
    ///
    /// A `float` fills only the low 4 of those 8 bytes. The upper 4 are the
    /// caller's to define and the callee never reads them, so they are zeroed
    /// rather than left as whatever the stack happened to hold: a slot with a
    /// deterministic value is one a test can compare.
    fn to_bits(self) -> u64 {
        match self {
            ArgumentSlot::Int(value) => value,
            ArgumentSlot::Float(value) => value.to_bits(),
            ArgumentSlot::Float32(value) => value.to_bits() as u64,
        }
    }
}

/// The caller supplies the prototype; value types alone do not identify an ellipsis.
pub(crate) enum Win64Arguments {
    Fixed(Vec<ArgumentType>),
    Variadic {
        named: Vec<ArgumentType>,
        tail: Vec<ArgumentType>,
    },
}

/// Namespace for the Microsoft x64 convention: its register tables, its frame
/// constants, and the two functions that build and unpick a call.
///
/// A unit struct rather than a module because the constants below are the
/// convention's *definition* and are read from elsewhere as such —
/// [`crate::syscall`] indexes [`INTEGER_REGISTERS`](Self::INTEGER_REGISTERS)
/// and [`FIRST_STACK_ARG_OFFSET`](Self::FIRST_STACK_ARG_OFFSET) to read a
/// syscall's arguments without re-deriving where Win64 puts them.
pub struct CallingConvention;

impl CallingConvention {
    /// The Microsoft x64 integer/pointer argument registers, indexed by the
    /// argument's *position*.
    pub const INTEGER_REGISTERS: [Register; 4] =
        [Register::RCX, Register::RDX, Register::R8, Register::R9];

    /// The Microsoft x64 floating-point argument registers, indexed by the
    /// argument's *position* — XMM`i` pairs with the integer register at the
    /// same index. Variadic calls write floating arguments to both.
    pub const SSE_REGISTERS: [Register; 4] = [
        Register::XMM0,
        Register::XMM1,
        Register::XMM2,
        Register::XMM3,
    ];

    /// Bytes of home space the caller owes the callee: room to spill
    /// RCX/RDX/R8/R9, sitting directly above the return address.
    pub const SHADOW_SPACE_SIZE: u64 = 32;

    /// Offset from the callee's entry RSP to the fifth argument — 8 bytes of
    /// return address plus the 32-byte shadow space.
    pub const FIRST_STACK_ARG_OFFSET: u64 = 8 + Self::SHADOW_SPACE_SIZE;

    /// Lay an [`FName`]'s two `int32`s down in the guest's stack data area and
    /// hand back the address the callee is given.
    fn push_fname_to_stack(vm_context: &mut VMContext, fname: &FName) -> Result<u64> {
        let fname_bytes = [
            fname.comparison_index.to_le_bytes(),
            fname.value.to_le_bytes(),
        ]
        .concat();
        vm_context.push_bytes_to_stack(&fname_bytes)
    }

    /// Lay an [`FString`]'s characters down, then a 16-byte header pointing at
    /// them, and hand back the header's address.
    ///
    /// Characters first, so the header can hold their real address; a `data`
    /// of `None` writes a null pointer and no characters at all.
    fn push_fstring_to_stack(vm_context: &mut VMContext, fstring: &FString) -> Result<u64> {
        let data_ptr = if let Some(ref data) = fstring.data {
            let mut data_bytes = Vec::with_capacity(data.len() * 2);
            for &wchar in data {
                data_bytes.extend_from_slice(&wchar.to_le_bytes());
            }
            vm_context.push_bytes_to_stack(&data_bytes)?
        } else {
            0u64
        };

        let mut fstring_bytes = Vec::with_capacity(16);
        fstring_bytes.extend_from_slice(&data_ptr.to_le_bytes()); // 8 bytes
        fstring_bytes.extend_from_slice(&fstring.num.to_le_bytes()); // 4 bytes
        fstring_bytes.extend_from_slice(&fstring.max.to_le_bytes()); // 4 bytes
        vm_context.push_bytes_to_stack(&fstring_bytes)
    }

    /// Build a Microsoft x64 call frame for `args` and leave the machine as it
    /// would be on the first instruction of the callee.
    ///
    /// By-reference arguments (`FName`, `FString`) are marshalled into the
    /// stack data area first and passed as pointers; their addresses come back
    /// in the returned [`MarshalledCall`] so the caller can read results out
    /// again.
    ///
    /// `return_kind` is not bookkeeping for afterwards — it changes the frame.
    /// A [`ReturnKind::ViaHiddenPointer`] return allocates its block in the
    /// same data area and makes its address **argument zero**, so every
    /// declared argument moves one position right: the first goes to RDX
    /// rather than RCX, the fourth is pushed onto the stack, and the frame
    /// gains a slot. That is why a value list alone is not enough to build a
    /// correct call, and why omitting the return type used to mean calling
    /// every struct-returning function wrongly.
    ///
    /// The frame that follows is, from the callee's entry RSP upwards:
    ///
    /// ```text
    ///   [RSP]              return address
    ///   [RSP+0x08 .. 0x27] 32-byte shadow space (home for RCX/RDX/R8/R9)
    ///   [RSP+0x28]         argument 5
    ///   [RSP+0x30]         argument 6, and so on at an 8-byte stride
    /// ```
    ///
    /// with `RSP % 16 == 8` on entry — the ABI aligns RSP to 16 at the call
    /// site, and the pushed return address accounts for the remaining 8.
    ///
    /// The first four arguments go in registers chosen by **position**, not by
    /// a running count of how many floats have been seen: argument `i` goes to
    /// `INTEGER_REGISTERS[i]` or `SSE_REGISTERS[i]` according to its own type,
    /// and the register of the other class at that index is left alone. So
    /// `(int, double, int, double)` uses RCX, XMM1, R8, XMM3.
    ///
    /// Width is the argument's own, not the bank's:
    /// [`Float`](ArgumentType::Float) delivers eight bytes and
    /// [`Float32`](ArgumentType::Float32) four, in a register or in a stack
    /// slot alike. Passing a `float` as a widened `Float` is not a rounding
    /// compromise — it writes the low half of an `f64` mantissa where the
    /// callee's `movss` reads.
    ///
    /// This is the fixed-prototype path. For a Win64 ellipsis use
    /// [`crate::FunctionExecutor::execute_win64_variadic_function`].
    pub fn setup_fastcall(
        vm_context: &mut VMContext,
        args: Vec<ArgumentType>,
        return_address: u64,
        return_kind: ReturnKind,
    ) -> Result<MarshalledCall> {
        Self::setup_win64_frame(
            vm_context,
            Win64Arguments::Fixed(args),
            return_address,
            return_kind,
        )
    }

    pub(crate) fn setup_win64_frame(
        vm_context: &mut VMContext,
        args: Win64Arguments,
        return_address: u64,
        return_kind: ReturnKind,
    ) -> Result<MarshalledCall> {
        let (named, tail, variadic) = match args {
            Win64Arguments::Fixed(args) => (args, Vec::new(), false),
            Win64Arguments::Variadic { named, tail } => (named, tail, true),
        };
        let mut struct_addresses = Vec::new();
        let mut fstring_addresses = Vec::new();

        // Marshal the by-reference arguments into the data area first, while
        // RSP is still above the frame we are about to carve out.
        let mut slots = Vec::with_capacity(named.len() + tail.len() + 1);

        // A return block, when there is one, is allocated in that same data
        // area and becomes argument zero. Prepending it here rather than
        // special-casing RCX below is what keeps the rest of this function
        // honest: the register/stack split, the frame size and every offset
        // are computed from `slots`, so the shift the ABI requires falls out
        // of the list being one longer instead of being applied by hand in
        // three places.
        let return_slot = match return_kind {
            ReturnKind::InRegister => None,
            ReturnKind::ViaHiddenPointer { size } => {
                let addr = vm_context.push_bytes_to_stack(&vec![0u8; size])?;
                slots.push(ArgumentSlot::Int(addr));
                Some(addr)
            }
            // The two 32-bit-only return shapes are **refused here**, not
            // mapped onto the nearest Win64 one. Both have a Win64 spelling
            // that looks close enough to accept — an `__int64` does come back
            // in RAX, and a `double` does come back — and accepting either
            // would leave the caller reading a high half or an x87 register
            // the callee never wrote. See `crate::win32_call`, which is where
            // a call with one of these belongs.
            ReturnKind::InRegisterPair | ReturnKind::OnFpuStack => bail!(
                "{:?} is a 32-bit return convention and has no Win64 meaning: Win64 returns an \
                 __int64 whole in RAX and a floating-point value in XMM0, with the x87 stack \
                 empty. Marshal this call with rdex::win32_call::setup_win32_call, which is the \
                 32-bit path, rather than through setup_fastcall",
                return_kind
            ),
        };

        // The C default promotion applies after the ellipsis boundary only.
        let promoted = tail.into_iter().map(|arg| match arg {
            ArgumentType::Float32(v) => ArgumentType::Float(f64::from(v)),
            other => other,
        });
        for arg in named.into_iter().chain(promoted) {
            slots.push(match arg {
                ArgumentType::Integer(val) | ArgumentType::Pointer(val) => ArgumentSlot::Int(val),
                ArgumentType::Float(val) => ArgumentSlot::Float(val),
                ArgumentType::Float32(val) => ArgumentSlot::Float32(val),
                ArgumentType::FName(fname) => {
                    let addr = Self::push_fname_to_stack(vm_context, &fname)?;
                    struct_addresses.push(addr);
                    ArgumentSlot::Int(addr)
                }
                ArgumentType::FString(fstring) => {
                    let addr = Self::push_fstring_to_stack(vm_context, &fstring)?;
                    fstring_addresses.push(addr);
                    ArgumentSlot::Int(addr)
                }
            });
        }

        // Everything past the fourth argument gets an 8-byte slot above the
        // shadow space; the first four are register-only and own no stack slot.
        let stack_arg_count = slots.len().saturating_sub(Self::INTEGER_REGISTERS.len()) as u64;
        let frame_size = Self::FIRST_STACK_ARG_OFFSET + 8 * stack_arg_count;
        let entry_rsp = vm_context.reserve_call_frame(frame_size);

        vm_context.write_u64_at(entry_rsp, return_address)?;
        // The shadow space is left uninitialised on purpose: a real `call`
        // leaves it undefined, and the callee owns it.

        for (index, slot) in slots.iter().enumerate() {
            match Self::INTEGER_REGISTERS.get(index) {
                // Register argument: the index picks the register, the slot's
                // own type picks which bank it comes from. Both registers are
                // read out of this file's own constant tables — never out of
                // decoded or caller-supplied input — so the panicking
                // accessors are the right ones here.
                Some(&integer_register) => match *slot {
                    ArgumentSlot::Int(value) => {
                        vm_context.engine.reg_write(integer_register, value)
                    }
                    ArgumentSlot::Float(_) | ArgumentSlot::Float32(_) => {
                        let bits = slot.to_bits();
                        vm_context
                            .engine
                            .xmm_write(Self::SSE_REGISTERS[index], u128::from(bits));
                        if variadic {
                            vm_context.engine.reg_write(integer_register, bits);
                        }
                    }
                },
                // Stack argument: 8 bytes at [RSP + 0x28 + 8*(i-4)].
                None => {
                    let offset = Self::FIRST_STACK_ARG_OFFSET
                        + 8 * (index - Self::INTEGER_REGISTERS.len()) as u64;
                    vm_context.write_u64_at(entry_rsp + offset, slot.to_bits())?;
                }
            }
        }

        Ok(MarshalledCall {
            struct_addresses,
            fstring_addresses,
            return_slot,
        })
    }

    /// Read an [`FString`] back out of the guest, after the callee has had a
    /// chance to edit it.
    ///
    /// The point is the *round trip*: a callee that fills a caller-provided
    /// `FString` writes through the header's data pointer, so reading the
    /// marshalled `FString` value back from Rust would show the caller its own
    /// input. This re-reads the header and then the characters it now points
    /// at.
    ///
    /// A header whose `num` is zero, or whose pointer is null, yields
    /// `data: None` — the two cases are not distinguished on the way back,
    /// because a callee that emptied the string and one that never wrote a
    /// pointer are the same "no characters to read". `num` and `max` are
    /// reported as the callee left them either way, which is where a caller
    /// that needs to tell them apart should look.
    ///
    /// For a guest-controlled header, prefer [`FString::read_bounded`].
    pub fn read_fstring_output<M: MemoryTrait>(
        engine: &mut Engine<M>,
        fstring_addr: u64,
    ) -> Result<FString> {
        // Read FString struct from memory
        let mut data_ptr_bytes = [0u8; 8];
        engine.memory.read(fstring_addr, &mut data_ptr_bytes)?;
        let data_ptr = u64::from_le_bytes(data_ptr_bytes);

        let mut num_bytes = [0u8; 4];
        engine.memory.read(fstring_addr + 8, &mut num_bytes)?;
        let num = i32::from_le_bytes(num_bytes);

        let mut max_bytes = [0u8; 4];
        engine.memory.read(fstring_addr + 12, &mut max_bytes)?;
        let max = i32::from_le_bytes(max_bytes);

        // Read wide character data if pointer is valid and num > 0
        let data = if data_ptr != 0 && num > 0 {
            let mut wide_chars = Vec::new();
            for i in 0..num {
                let mut wchar_bytes = [0u8; 2];
                engine
                    .memory
                    .read(data_ptr + (i * 2) as u64, &mut wchar_bytes)?;
                wide_chars.push(u16::from_le_bytes(wchar_bytes));
            }
            Some(wide_chars)
        } else {
            None
        };

        Ok(FString { data, num, max })
    }
}
