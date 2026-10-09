//! The 32-bit register file of a WOW64 thread out of a **64-bit** writer's
//! dump (task WOW64-CTX).
//!
//! # The defect this module removes
//!
//! A 64-bit writer (`dbghelp` under `System32`, `cdb` x64, Task Manager)
//! records each thread of a WOW64 process with its `CONTEXT_AMD64`: the 64-bit
//! frame inside `wow64cpu.dll` or `ntdll`, not the 32-bit program's
//! registers. Nothing in the thread list holds `EIP`/`ESP`/`EBP`, so until
//! this task rdex had no 32-bit context for such a thread at all.
//!
//! # Where Windows keeps it — measured, not taken from a header
//!
//! A WOW64 thread's **CPU area** is named by its TEB64's
//! `TlsSlots[1]` (`WOW64_TLS_CPURESERVED`, `TEB64 + 0x1480 + 8`). It starts
//! with a 4-byte header, `USHORT Flags; USHORT Machine;`, and the x86
//! `CONTEXT` (`WOW64_CONTEXT`, 716 bytes) follows at `+4`. `wow64cpu`
//! saves the 32-bit registers there every time the thread leaves 32-bit
//! code, and `Wow64GetThreadContext` of a thread that is not executing
//! 32-bit code answers that copy. Measured on Windows 11 build 26200:
//!
//! - `rdex/tests/wow64_host_oracle.rs` reads it out of a full-memory dump a
//!   64-bit `MiniDumpWriteDump` wrote of a WOW64 child and compares it with
//!   the child's `Wow64GetThreadContext`, register for register;
//! - the dump corpus's x86 witness legs (`D:\rdex-corpus\witness\x86*`) hold
//!   one frozen process written by 32-bit and 64-bit writers; every thread's
//!   area in a 64-bit cell equals the `CONTEXT_X86` the 32-bit writers
//!   recorded for the same thread (`examples/wow64_context_corpus.rs`).
//!
//! On every thread of both, `Machine` is `0x14C` (`IMAGE_FILE_MACHINE_I386`),
//! the area sits at the TEB64's `NtTib.StackBase` (just above the 64-bit
//! stack), and the context's `ContextFlags` is `0x1007F`.
//!
//! # Which copy is current — the code segment decides
//!
//! The area is written when the thread **leaves** 32-bit code. A thread that
//! was stopped **while executing** 32-bit code (suspended in a loop, say) has
//! its live registers in its kernel trap frame, and the area holds whatever
//! the last transition saved. The 64-bit context the writer recorded tells
//! the two apart by its code segment: `0x33` (the 64-bit user selector) means
//! the thread was in 64-bit code and the area is the 32-bit state; `0x23`
//! (the 32-bit compatibility-mode selector) means the recorded 64-bit context
//! **is** the 32-bit trap frame, and the 32-bit registers are its low halves.
//! Both are measured against `Wow64GetThreadContext` by the host oracle.
//! Any other selector is refused.
//!
//! # The flags
//!
//! `Flags` bit 0 is `WOW64_CPURESERVED_FLAG_RESET_STATE`: `wow64cpu` returns
//! to 32-bit code through a full reload (`iret`) of the area rather than its
//! fast path, and `Wow64SetThreadContext` sets it. It says the area is
//! authoritative, not that it is stale. Bit 1 is set on every thread this
//! task measured (host and corpus; `Flags = 3`) and has no public name; it is
//! accepted because both oracles agree with the area while it is set. Any
//! other bit is refused ([`Wow64ContextRefusal::AreaFlagsUnknown`]): a
//! meaning nobody measured is not one this reader will assume.
//!
//! # The rule
//!
//! A 32-bit context only when the dump proves it: the thread's TEB64 is
//! proven by its own self-pointer, its TEB32 sibling too (so the thread is
//! WOW64 and `TlsSlots[1]` is the CPU area rather than somebody's TLS
//! value), the recorded code segment says which copy is current, and every
//! byte read is captured. Otherwise a [`Wow64ContextRefusal`] naming why.

use std::fmt;

use remu64::memory::MemoryTrait;

use crate::teb_worlds::{TebRefusal, TebWidth};
use crate::thread_context::ThreadContext;
use crate::winapi::TebLayout;

/// `WOW64_TLS_CPURESERVED`: the TEB64 TLS slot that names the CPU area.
pub const WOW64_TLS_CPURESERVED: u64 = 1;

/// Where the x86 `CONTEXT` starts inside the CPU area: after the 4-byte
/// `WOW64_CPURESERVED` header (`Flags`, `Machine`). Measured.
pub const CPU_AREA_CONTEXT_OFFSET: u64 = 4;

/// `sizeof(WOW64_CONTEXT)`: 716 bytes, the extended registers last.
pub const WOW64_CONTEXT_SIZE: usize = 716;

/// `IMAGE_FILE_MACHINE_I386`, the only `Machine` an x64 host's area holds
/// for a 32-bit x86 guest.
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x14C;

/// `WOW64_CPURESERVED_FLAG_RESET_STATE`.
pub const CPU_AREA_FLAG_RESET_STATE: u16 = 0x1;

/// Every `Flags` bit this reader has measured: `RESET_STATE` and bit 1.
pub const CPU_AREA_FLAGS_MEASURED: u16 = 0x3;

/// `CONTEXT_i386 | CONTEXT_CONTROL | CONTEXT_INTEGER |
/// CONTEXT_EXTENDED_REGISTERS`: what the area's context must carry for every
/// register a [`ThreadContext`] holds to be in it.
pub const CONTEXT_FLAGS_REQUIRED: u32 = 0x0001_0023;

/// The user-mode 64-bit code selector (`KGDT64_R3_CODE | 3`).
pub const CODE_SELECTOR_64: u16 = 0x33;

/// The user-mode compatibility-mode code selector (`KGDT64_R3_CMCODE | 3`).
pub const CODE_SELECTOR_32: u16 = 0x23;

/// Byte offsets inside `WOW64_CONTEXT` (`CONTEXT_X86`).
mod offset {
    pub const CONTEXT_FLAGS: usize = 0x00;
    pub const EDI: usize = 0x9C;
    pub const ESI: usize = 0xA0;
    pub const EBX: usize = 0xA4;
    pub const EDX: usize = 0xA8;
    pub const ECX: usize = 0xAC;
    pub const EAX: usize = 0xB0;
    pub const EBP: usize = 0xB4;
    pub const EIP: usize = 0xB8;
    pub const EFLAGS: usize = 0xC0;
    pub const ESP: usize = 0xC4;
    pub const EXTENDED_REGISTERS: usize = 0xCC;
}

/// Where a thread's context of a width came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ContextSource {
    /// The dump's own record of the thread at the presented width (the
    /// exception stream's copy for the thread it names, else the thread
    /// list's) — what `get_thread_context` reads.
    ///
    /// # The moment this is of, and why it is not the other one's
    ///
    /// **This is fault time for the faulting thread and write time for every
    /// other**, because the exception stream's copy is the one the writer took
    /// at the fault. [`CpuArea`](Self::CpuArea) and
    /// [`CompatibilityModeFrame`](Self::CompatibilityModeFrame) are **write
    /// time**: the thread list's 64-bit record decides which of them answers,
    /// and the CPU area holds what `wow64cpu` last spilled. So a WOW64 thread
    /// asked for both of its worlds can answer from two different instants,
    /// and the one that differs is the faulting thread's.
    ///
    /// Stated rather than evened out (task K2 stage GREEN part 2, the
    /// review's follow-up 10). Making both write time would throw away the
    /// register file an analyst opening a crash dump wants first — the state
    /// at the fault — and it is also what `get_thread_context` has always
    /// answered, so changing it here would make two doors of rdex disagree
    /// about one thread. Making both fault time is not available: no writer
    /// records a 32-bit `CONTEXT` for a WOW64 thread at all, so there is
    /// nothing of that world to take from the exception stream. The object
    /// census reads only the stack pointer and the registers out of either,
    /// and a stack pointer from the fault is the better root for the thread
    /// that faulted; where the two worlds of one thread disagree about an
    /// object, the census says `object.lifecycle.unknown` rather than pick
    /// one.
    Recorded,
    /// The WOW64 CPU area named by the thread's proven TEB64.
    CpuArea {
        /// The TEB64 the slot was read out of.
        teb64: u64,
        /// The CPU area (`TlsSlots[1]`).
        area: u64,
        /// The area's `Flags`.
        flags: u16,
    },
    /// The recorded 64-bit context's code segment is the compatibility-mode
    /// selector: the thread was executing 32-bit code, the recorded frame is
    /// its 32-bit trap frame, and the registers are its low halves.
    CompatibilityModeFrame,
}

/// A thread's register file at one width, and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContextOfWidth {
    /// The registers. `teb` is `0` (unset): the TEB of a width is
    /// `MinidumpLoader::thread_teb` / `process_environment_blocks`'s answer,
    /// with its own proof.
    pub context: ThreadContext,
    /// Where they came from.
    pub source: ContextSource,
}

/// Why a thread's context of a width is not given. Each variant has its own
/// registry code (`PE0200`..`PE0212`, [`code`](Self::code)), which its
/// `Display` leads with.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Wow64ContextRefusal {
    /// The dump's own record of the thread could not be read (no
    /// system-info stream, no usable context, ...). `reason` is the reader's
    /// sentence.
    RecordedUnreadable {
        /// The thread.
        thread_id: u32,
        /// Why.
        reason: String,
    },
    /// The thread list has no thread of that id.
    NoSuchThread {
        /// The thread asked for.
        thread_id: u32,
    },
    /// The dump is of a process with no x86 world (ARM64).
    UnsupportedArchitecture,
    /// The dump presents the 32-bit world and the 64-bit context was asked
    /// for: a 32-bit writer records no 64-bit context, and rdex reads none
    /// out of memory.
    NotRecorded {
        /// The thread.
        thread_id: u32,
        /// The width asked for.
        width: TebWidth,
    },
    /// The thread's TEB64 is not proven, so its `TlsSlots[1]` cannot be read.
    Teb64NotProven {
        /// The thread.
        thread_id: u32,
        /// Why.
        refusal: TebRefusal,
    },
    /// The thread's TEB32 sibling is not proven, so the thread is not shown
    /// to be a WOW64 thread and its `TlsSlots[1]` is not shown to be a CPU
    /// area (a native thread's slot 1 is an ordinary TLS value).
    NotShownWow64 {
        /// The thread.
        thread_id: u32,
        /// Why.
        refusal: TebRefusal,
    },
    /// The recorded 64-bit context's code segment is neither the 64-bit
    /// (`0x33`) nor the compatibility-mode (`0x23`) user selector, so which
    /// copy of the 32-bit registers is current is not decided.
    UnknownCodeSegment {
        /// The thread.
        thread_id: u32,
        /// The selector recorded.
        cs: u16,
    },
    /// The TEB64's `TlsSlots[1]` word is not in the dump.
    SlotNotCaptured {
        /// The thread.
        thread_id: u32,
        /// The TEB64.
        teb64: u64,
        /// Where the word is.
        at: u64,
    },
    /// The TEB64's `TlsSlots[1]` is zero: no CPU area.
    SlotZero {
        /// The thread.
        thread_id: u32,
        /// The TEB64.
        teb64: u64,
    },
    /// Some byte of the CPU area's header or context is not in the dump.
    AreaNotCaptured {
        /// The thread.
        thread_id: u32,
        /// The area.
        area: u64,
        /// How many bytes from `area` were needed.
        len: u64,
    },
    /// The area's `Machine` is not `IMAGE_FILE_MACHINE_I386`.
    AreaNotI386 {
        /// The thread.
        thread_id: u32,
        /// The area.
        area: u64,
        /// The `Machine` found.
        machine: u16,
    },
    /// The area's `Flags` carry a bit nobody measured.
    AreaFlagsUnknown {
        /// The thread.
        thread_id: u32,
        /// The area.
        area: u64,
        /// The `Flags` found.
        flags: u16,
    },
    /// The area's context does not carry `CONTEXT_i386 | CONTROL | INTEGER |
    /// EXTENDED_REGISTERS`, so some register a context holds is not in it.
    AreaContextFlagsIncomplete {
        /// The thread.
        thread_id: u32,
        /// The area.
        area: u64,
        /// The `ContextFlags` found.
        context_flags: u32,
    },
}

impl Wow64ContextRefusal {
    /// The refusal's registry code, one per variant, never renumbered.
    #[must_use]
    pub fn code(&self) -> &'static str {
        use crate::diagnostics as d;
        match self {
            Self::RecordedUnreadable { .. } => d::CONTEXT_RECORDED_UNREADABLE,
            Self::NoSuchThread { .. } => d::CONTEXT_NO_SUCH_THREAD,
            Self::UnsupportedArchitecture => d::CONTEXT_UNSUPPORTED_ARCHITECTURE,
            Self::NotRecorded { .. } => d::CONTEXT_NOT_RECORDED,
            Self::Teb64NotProven { .. } => d::CONTEXT_TEB64_NOT_PROVEN,
            Self::NotShownWow64 { .. } => d::CONTEXT_NOT_SHOWN_WOW64,
            Self::UnknownCodeSegment { .. } => d::CONTEXT_UNKNOWN_CODE_SEGMENT,
            Self::SlotNotCaptured { .. } => d::CONTEXT_CPU_SLOT_NOT_CAPTURED,
            Self::SlotZero { .. } => d::CONTEXT_CPU_SLOT_ZERO,
            Self::AreaNotCaptured { .. } => d::CONTEXT_CPU_AREA_NOT_CAPTURED,
            Self::AreaNotI386 { .. } => d::CONTEXT_CPU_AREA_NOT_I386,
            Self::AreaFlagsUnknown { .. } => d::CONTEXT_CPU_AREA_FLAGS_UNKNOWN,
            Self::AreaContextFlagsIncomplete { .. } => d::CONTEXT_CPU_AREA_CONTEXT_INCOMPLETE,
        }
    }
}

impl fmt::Display for Wow64ContextRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.code())?;
        match self {
            Self::RecordedUnreadable { thread_id, reason } => write!(
                f,
                "thread {thread_id}'s recorded context could not be read: {reason}"
            ),
            Self::NoSuchThread { thread_id } => {
                write!(f, "the dump's thread list has no thread {thread_id}")
            }
            Self::UnsupportedArchitecture => write!(
                f,
                "the dump is of an ARM64 process, which has neither an x86 nor an x86-64 register file"
            ),
            Self::NotRecorded { thread_id, width } => write!(
                f,
                "the dump presents the {}-bit world and thread {thread_id}'s {}-bit context was asked for: a {}-bit writer records none, and rdex does not read one out of memory",
                width.other().bits(),
                width.bits(),
                width.other().bits()
            ),
            Self::Teb64NotProven { thread_id, refusal } => write!(
                f,
                "thread {thread_id}'s 64-bit TEB is not proven, so its WOW64 CPU area slot cannot be read ({refusal})"
            ),
            Self::NotShownWow64 { thread_id, refusal } => write!(
                f,
                "thread {thread_id}'s 32-bit TEB is not proven, so the thread is not shown to be WOW64 and TlsSlots[1] is not shown to name a CPU area ({refusal})"
            ),
            Self::UnknownCodeSegment { thread_id, cs } => write!(
                f,
                "thread {thread_id}'s recorded 64-bit context has code segment {cs:#x}, neither the 64-bit user selector 0x33 (the 32-bit state is in the CPU area) nor the compatibility-mode selector 0x23 (the recorded frame is the 32-bit state), so which copy is current is not decided"
            ),
            Self::SlotNotCaptured {
                thread_id,
                teb64,
                at,
            } => write!(
                f,
                "thread {thread_id}'s 64-bit TEB at {teb64:#x} is proven, and its TlsSlots[1] (WOW64_TLS_CPURESERVED) at {at:#x} is not captured in the dump"
            ),
            Self::SlotZero { thread_id, teb64 } => write!(
                f,
                "thread {thread_id}'s 64-bit TEB at {teb64:#x} has TlsSlots[1] (WOW64_TLS_CPURESERVED) zero: no WOW64 CPU area"
            ),
            Self::AreaNotCaptured {
                thread_id,
                area,
                len,
            } => write!(
                f,
                "thread {thread_id}'s WOW64 CPU area at {area:#x} is not captured in the dump (its {len:#x} bytes of header and x86 CONTEXT are not all present)"
            ),
            Self::AreaNotI386 {
                thread_id,
                area,
                machine,
            } => write!(
                f,
                "thread {thread_id}'s WOW64 CPU area at {area:#x} names machine {machine:#x}, not IMAGE_FILE_MACHINE_I386 (0x14c)"
            ),
            Self::AreaFlagsUnknown {
                thread_id,
                area,
                flags,
            } => write!(
                f,
                "thread {thread_id}'s WOW64 CPU area at {area:#x} has Flags {flags:#x}, with a bit outside the measured {CPU_AREA_FLAGS_MEASURED:#x} whose meaning nobody measured"
            ),
            Self::AreaContextFlagsIncomplete {
                thread_id,
                area,
                context_flags,
            } => write!(
                f,
                "thread {thread_id}'s WOW64 CPU area at {area:#x} holds a context with ContextFlags {context_flags:#x}, without all of CONTEXT_i386 | CONTROL | INTEGER | EXTENDED_REGISTERS ({CONTEXT_FLAGS_REQUIRED:#x})"
            ),
        }
    }
}

impl std::error::Error for Wow64ContextRefusal {}

/// The 32-bit context of a WOW64 thread from a 64-bit record: `native` is
/// the thread's recorded 64-bit registers (the thread list's copy) and `cs`
/// their code segment; `teb64` is the thread's TEB64, already proven, and
/// the caller has proven its TEB32 sibling.
pub(crate) fn thirty_two_bit_context<M: MemoryTrait + ?Sized>(
    memory: &M,
    native: &ThreadContext,
    cs: u16,
    teb64: u64,
) -> Result<ContextOfWidth, Wow64ContextRefusal> {
    let thread_id = native.thread_id;
    match cs {
        CODE_SELECTOR_32 => Ok(ContextOfWidth {
            context: compatibility_mode_context(native),
            source: ContextSource::CompatibilityModeFrame,
        }),
        CODE_SELECTOR_64 => cpu_area_context(memory, thread_id, teb64),
        cs => Err(Wow64ContextRefusal::UnknownCodeSegment { thread_id, cs }),
    }
}

/// The 32-bit registers of a thread stopped in compatibility mode: the low
/// halves of its recorded frame.
fn compatibility_mode_context(native: &ThreadContext) -> ThreadContext {
    let low = |value: u64| value as u32;
    let mut extended = [0u8; 512];
    // Only XMM0..7 and MXCSR are read back out of the image.
    extended[24..28].copy_from_slice(&native.mxcsr.to_le_bytes());
    for (i, xmm) in native.xmm.iter().take(8).enumerate() {
        let at = 160 + i * 16;
        extended[at..at + 16].copy_from_slice(&xmm.to_le_bytes());
    }
    let g = &native.gpr;
    ThreadContext::from_x86_registers(
        native.thread_id,
        0,
        low(native.rip),
        [
            low(g[0]),
            low(g[1]),
            low(g[2]),
            low(g[3]),
            low(g[4]),
            low(g[5]),
            low(g[6]),
            low(g[7]),
        ],
        low(native.rflags),
        &extended,
    )
}

/// The context the CPU area named by `teb64`'s `TlsSlots[1]` holds.
fn cpu_area_context<M: MemoryTrait + ?Sized>(
    memory: &M,
    thread_id: u32,
    teb64: u64,
) -> Result<ContextOfWidth, Wow64ContextRefusal> {
    let at = TebLayout::X64
        .tls_slots(teb64)
        .checked_add(WOW64_TLS_CPURESERVED * 8)
        .ok_or(Wow64ContextRefusal::SlotNotCaptured {
            thread_id,
            teb64,
            at: teb64,
        })?;
    let area = memory
        .read_u64(at)
        .map_err(|_| Wow64ContextRefusal::SlotNotCaptured {
            thread_id,
            teb64,
            at,
        })?;
    if area == 0 {
        return Err(Wow64ContextRefusal::SlotZero { thread_id, teb64 });
    }
    // The header and the context: a compile-time size, never one the dump
    // declares.
    const LEN: usize = CPU_AREA_CONTEXT_OFFSET as usize + WOW64_CONTEXT_SIZE;
    let mut bytes = [0u8; LEN];
    let not_captured = Wow64ContextRefusal::AreaNotCaptured {
        thread_id,
        area,
        len: LEN as u64,
    };
    if area.checked_add(LEN as u64).is_none() || memory.read(area, &mut bytes).is_err() {
        return Err(not_captured);
    }
    let flags = u16::from_le_bytes([bytes[0], bytes[1]]);
    let machine = u16::from_le_bytes([bytes[2], bytes[3]]);
    if machine != IMAGE_FILE_MACHINE_I386 {
        return Err(Wow64ContextRefusal::AreaNotI386 {
            thread_id,
            area,
            machine,
        });
    }
    if flags & !CPU_AREA_FLAGS_MEASURED != 0 {
        return Err(Wow64ContextRefusal::AreaFlagsUnknown {
            thread_id,
            area,
            flags,
        });
    }
    let context = &bytes[CPU_AREA_CONTEXT_OFFSET as usize..];
    let u32_at = |o: usize| u32::from_le_bytes(context[o..o + 4].try_into().expect("4 bytes"));
    let context_flags = u32_at(offset::CONTEXT_FLAGS);
    if context_flags & CONTEXT_FLAGS_REQUIRED != CONTEXT_FLAGS_REQUIRED {
        return Err(Wow64ContextRefusal::AreaContextFlagsIncomplete {
            thread_id,
            area,
            context_flags,
        });
    }
    let extended: &[u8; 512] = context
        [offset::EXTENDED_REGISTERS..offset::EXTENDED_REGISTERS + 512]
        .try_into()
        .expect("512 bytes");
    let registers = ThreadContext::from_x86_registers(
        thread_id,
        0,
        u32_at(offset::EIP),
        [
            u32_at(offset::EAX),
            u32_at(offset::ECX),
            u32_at(offset::EDX),
            u32_at(offset::EBX),
            u32_at(offset::ESP),
            u32_at(offset::EBP),
            u32_at(offset::ESI),
            u32_at(offset::EDI),
        ],
        u32_at(offset::EFLAGS),
        extended,
    );
    Ok(ContextOfWidth {
        context: registers,
        source: ContextSource::CpuArea { teb64, area, flags },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_trait::ProcessArchitecture;
    use remu64::Permission;
    use remu64::memory::OwnedMemory;

    const TEB64: u64 = 0x0037_4000;
    const AREA: u64 = 0x0060_f4c0;
    const SLOT: u64 = TEB64 + 0x1488;

    /// A TEB64 whose slot 1 names an area holding a measured-shape header
    /// and a context with distinct registers.
    fn memory() -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        memory
            .map(TEB64, 0x2000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory
            .map(0x0060_f000, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory.write_u64(SLOT, AREA).unwrap();
        memory.write_u16(AREA, 3).unwrap();
        memory.write_u16(AREA + 2, 0x14C).unwrap();
        let c = AREA + 4;
        memory.write_u32(c, 0x0001_007F).unwrap();
        for (o, v) in [
            (offset::EDI, 0xd1u32),
            (offset::ESI, 0xd2),
            (offset::EBX, 0xd3),
            (offset::EDX, 0xd4),
            (offset::ECX, 0xd5),
            (offset::EAX, 0xd6),
            (offset::EBP, 0xd7),
            (offset::EIP, 0x7700_1234),
            (offset::EFLAGS, 0x246),
            (offset::ESP, 0xd9),
        ] {
            memory.write_u32(c + o as u64, v).unwrap();
        }
        let x = c + offset::EXTENDED_REGISTERS as u64;
        memory.write_u32(x + 24, 0x1f80).unwrap();
        memory.write_u64(x + 160, 0x1111).unwrap();
        memory.write_u64(x + 160 + 7 * 16, 0x7777).unwrap();
        memory
    }

    fn native(cs_rip: u64) -> ThreadContext {
        let mut native = ThreadContext::new_x64(9, 0);
        native.rip = cs_rip;
        native
    }

    #[test]
    fn the_area_named_by_slot_one_gives_every_register_at_its_measured_offset() {
        let memory = memory();
        let got = thirty_two_bit_context(&memory, &native(0x7ffe_0000_0000), 0x33, TEB64).unwrap();
        assert_eq!(
            got.source,
            ContextSource::CpuArea {
                teb64: TEB64,
                area: AREA,
                flags: 3
            }
        );
        let c = got.context;
        assert_eq!(c.architecture(), ProcessArchitecture::X86);
        assert_eq!(c.thread_id, 9);
        assert_eq!(c.rip, 0x7700_1234);
        // Encoding order: EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI.
        assert_eq!(c.gprs(), &[0xd6, 0xd5, 0xd4, 0xd3, 0xd9, 0xd7, 0xd2, 0xd1]);
        assert_eq!(c.rflags, 0x246);
        assert_eq!(c.mxcsr, 0x1f80);
        assert_eq!(c.xmms()[0], 0x1111);
        assert_eq!(c.xmms()[7], 0x7777);
        assert_eq!(c.teb, 0);
    }

    #[test]
    fn a_thread_stopped_in_compatibility_mode_is_its_recorded_frames_low_halves() {
        let memory = memory();
        let mut frame = native(0x7700_5555);
        frame.gpr = [
            0xffff_ffff_0000_0001,
            2,
            3,
            4,
            0x0090_0000,
            6,
            7,
            8,
            9,
            10,
            11,
            12,
            13,
            14,
            15,
            16,
        ];
        frame.rflags = 0x203;
        frame.mxcsr = 0x9fc0;
        frame.xmm[3] = 0x33;
        frame.xmm[9] = 0x99;
        let got = thirty_two_bit_context(&memory, &frame, 0x23, TEB64).unwrap();
        assert_eq!(got.source, ContextSource::CompatibilityModeFrame);
        let c = got.context;
        assert_eq!(c.architecture(), ProcessArchitecture::X86);
        assert_eq!(c.rip, 0x7700_5555);
        assert_eq!(c.gprs(), &[1, 2, 3, 4, 0x0090_0000, 6, 7, 8]);
        assert_eq!(c.rflags, 0x203);
        assert_eq!(c.mxcsr, 0x9fc0);
        assert_eq!(c.xmms().len(), 8);
        assert_eq!(c.xmms()[3], 0x33);
    }

    #[test]
    fn any_other_code_segment_is_refused() {
        let memory = memory();
        assert_eq!(
            thirty_two_bit_context(&memory, &native(0), 0x10, TEB64),
            Err(Wow64ContextRefusal::UnknownCodeSegment {
                thread_id: 9,
                cs: 0x10
            })
        );
    }

    #[test]
    fn each_broken_link_is_refused_by_name() {
        let n = native(0);
        // Slot not captured: a TEB64 whose page is not there.
        let memory = memory();
        assert_eq!(
            thirty_two_bit_context(&memory, &n, 0x33, 0x0090_0000),
            Err(Wow64ContextRefusal::SlotNotCaptured {
                thread_id: 9,
                teb64: 0x0090_0000,
                at: 0x0090_1488
            })
        );
        // Slot zero.
        let mut memory = self::memory();
        memory.write_u64(SLOT, 0).unwrap();
        assert_eq!(
            thirty_two_bit_context(&memory, &n, 0x33, TEB64),
            Err(Wow64ContextRefusal::SlotZero {
                thread_id: 9,
                teb64: TEB64
            })
        );
        // Area not captured: the slot names a page the dump does not hold,
        // and an area whose context runs past the captured page.
        let mut memory = self::memory();
        memory.write_u64(SLOT, 0x0800_0000).unwrap();
        assert_eq!(
            thirty_two_bit_context(&memory, &n, 0x33, TEB64),
            Err(Wow64ContextRefusal::AreaNotCaptured {
                thread_id: 9,
                area: 0x0800_0000,
                len: 720
            })
        );
        let mut memory = self::memory();
        memory.write_u64(SLOT, 0x0060_fd40).unwrap();
        assert!(matches!(
            thirty_two_bit_context(&memory, &n, 0x33, TEB64),
            Err(Wow64ContextRefusal::AreaNotCaptured { .. })
        ));
        // Not i386.
        let mut memory = self::memory();
        memory.write_u16(AREA + 2, 0xAA64).unwrap();
        assert_eq!(
            thirty_two_bit_context(&memory, &n, 0x33, TEB64),
            Err(Wow64ContextRefusal::AreaNotI386 {
                thread_id: 9,
                area: AREA,
                machine: 0xAA64
            })
        );
        // A flag bit nobody measured; the two measured ones pass alone.
        let mut memory = self::memory();
        memory.write_u16(AREA, 0x7).unwrap();
        assert_eq!(
            thirty_two_bit_context(&memory, &n, 0x33, TEB64),
            Err(Wow64ContextRefusal::AreaFlagsUnknown {
                thread_id: 9,
                area: AREA,
                flags: 7
            })
        );
        for flags in [0u16, 1, 2, 3] {
            memory.write_u16(AREA, flags).unwrap();
            assert!(thirty_two_bit_context(&memory, &n, 0x33, TEB64).is_ok());
        }
        // A context without the extended registers.
        let mut memory = self::memory();
        memory.write_u32(AREA + 4, 0x0001_0003).unwrap();
        assert_eq!(
            thirty_two_bit_context(&memory, &n, 0x33, TEB64),
            Err(Wow64ContextRefusal::AreaContextFlagsIncomplete {
                thread_id: 9,
                area: AREA,
                context_flags: 0x0001_0003
            })
        );
        // Not an i386 context at all (CONTEXT_AMD64's flag).
        memory.write_u32(AREA + 4, 0x0010_0023).unwrap();
        assert!(matches!(
            thirty_two_bit_context(&memory, &n, 0x33, TEB64),
            Err(Wow64ContextRefusal::AreaContextFlagsIncomplete { .. })
        ));
    }

    /// Every variant has its own registered code, `PE0200`.. in order, and
    /// its sentence leads with it.
    #[test]
    fn every_refusal_has_its_own_registered_code() {
        let teb = TebRefusal::NoThreads;
        let all = [
            Wow64ContextRefusal::RecordedUnreadable {
                thread_id: 1,
                reason: "x".into(),
            },
            Wow64ContextRefusal::NoSuchThread { thread_id: 1 },
            Wow64ContextRefusal::UnsupportedArchitecture,
            Wow64ContextRefusal::NotRecorded {
                thread_id: 1,
                width: TebWidth::Bits64,
            },
            Wow64ContextRefusal::Teb64NotProven {
                thread_id: 1,
                refusal: teb,
            },
            Wow64ContextRefusal::NotShownWow64 {
                thread_id: 1,
                refusal: teb,
            },
            Wow64ContextRefusal::UnknownCodeSegment {
                thread_id: 1,
                cs: 0,
            },
            Wow64ContextRefusal::SlotNotCaptured {
                thread_id: 1,
                teb64: 0,
                at: 0,
            },
            Wow64ContextRefusal::SlotZero {
                thread_id: 1,
                teb64: 0,
            },
            Wow64ContextRefusal::AreaNotCaptured {
                thread_id: 1,
                area: 0,
                len: 0,
            },
            Wow64ContextRefusal::AreaNotI386 {
                thread_id: 1,
                area: 0,
                machine: 0,
            },
            Wow64ContextRefusal::AreaFlagsUnknown {
                thread_id: 1,
                area: 0,
                flags: 0,
            },
            Wow64ContextRefusal::AreaContextFlagsIncomplete {
                thread_id: 1,
                area: 0,
                context_flags: 0,
            },
        ];
        let codes: Vec<&str> = all.iter().map(Wow64ContextRefusal::code).collect();
        let expected: Vec<String> = (200..213).map(|n| format!("PE{n:04}")).collect();
        assert_eq!(codes, expected);
        for refusal in &all {
            let code = refusal.code();
            assert_eq!(crate::diagnostics::known_code(code), Some(code));
            assert!(refusal.to_string().starts_with(&format!("{code}: ")));
        }
        assert!(
            all[3]
                .to_string()
                .contains("presents the 32-bit world and thread 1's 64-bit context")
        );
    }
}
