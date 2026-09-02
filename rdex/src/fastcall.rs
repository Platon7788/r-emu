use crate::vm_context::VMContext;
use anyhow::Result;
use remu64::{Engine, Register, memory::MemoryTrait};

#[derive(Debug, Clone, Copy)]
pub struct FName {
    pub comparison_index: i32,
    pub value: i32,
}

#[derive(Debug, Clone)]
pub struct FString {
    pub data: Option<Vec<u16>>, // wchar_t* as Vec<u16>
    pub num: i32,
    pub max: i32,
}

#[derive(Debug, Clone)]
pub enum ArgumentType {
    Integer(u64),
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
    Pointer(u64),
    FName(FName),
    FString(FString),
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

pub struct CallingConvention;

impl CallingConvention {
    /// The Microsoft x64 integer/pointer argument registers, indexed by the
    /// argument's *position*.
    pub const INTEGER_REGISTERS: [Register; 4] =
        [Register::RCX, Register::RDX, Register::R8, Register::R9];

    /// The Microsoft x64 floating-point argument registers, indexed by the
    /// argument's *position* — XMM`i` pairs with the integer register at the
    /// same index, and the pair is never both used.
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

    pub fn push_fname_to_stack(vm_context: &mut VMContext, fname: &FName) -> Result<u64> {
        let fname_bytes = [
            fname.comparison_index.to_le_bytes(),
            fname.value.to_le_bytes(),
        ]
        .concat();
        vm_context.push_bytes_to_stack(&fname_bytes)
    }

    pub fn push_fstring_to_stack(vm_context: &mut VMContext, fstring: &FString) -> Result<u64> {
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
    /// in the two returned vectors so the caller can read results out again.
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
    /// **Varargs limitation.** When the callee is variadic the ABI also
    /// requires each floating-point argument to be duplicated into the integer
    /// register at the same position, because the callee cannot know the caller
    /// passed a `double`. We are handed a value list, not the callee's
    /// signature, so we cannot tell a variadic callee from a fixed one and do
    /// not duplicate. Calling a variadic function with a `Float` argument will
    /// therefore see garbage in the corresponding integer register; pass the
    /// bit pattern as an `Integer` if you need that.
    pub fn setup_fastcall(
        vm_context: &mut VMContext,
        args: Vec<ArgumentType>,
        return_address: u64,
    ) -> Result<(Vec<u64>, Vec<u64>)> {
        let mut struct_addresses = Vec::new();
        let mut fstring_addresses = Vec::new();

        // Marshal the by-reference arguments into the data area first, while
        // RSP is still above the frame we are about to carve out.
        let mut slots = Vec::with_capacity(args.len());
        for arg in args.into_iter() {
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
                    ArgumentSlot::Float(value) => vm_context
                        .engine
                        .xmm_write(Self::SSE_REGISTERS[index], value.to_bits() as u128),
                    // A `float` defines only the low 4 bytes of the register.
                    // The rest is written as zero rather than left alone: the
                    // ABI leaves it undefined, so no callee may read it, and a
                    // deterministic register is one a differential oracle can
                    // compare.
                    ArgumentSlot::Float32(value) => vm_context
                        .engine
                        .xmm_write(Self::SSE_REGISTERS[index], value.to_bits() as u128),
                },
                // Stack argument: 8 bytes at [RSP + 0x28 + 8*(i-4)].
                None => {
                    let offset = Self::FIRST_STACK_ARG_OFFSET
                        + 8 * (index - Self::INTEGER_REGISTERS.len()) as u64;
                    vm_context.write_u64_at(entry_rsp + offset, slot.to_bits())?;
                }
            }
        }

        Ok((struct_addresses, fstring_addresses))
    }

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
