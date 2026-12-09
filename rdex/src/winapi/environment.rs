//! Identity and feature probes: who am I, and what can this processor do.
//!
//! `remu64-coverage --imports` turned up a cluster the first cut of the shim
//! backlog had not named, and two of its members are reached by more entry
//! points than `GetProcAddress` is: `GetCurrentProcess` (88 binaries, 2,505 of
//! 43,371 entry points within three calls), `IsThreadAFiber` (**6** binaries
//! but 2,097 by depth, because it gates the UCRT's FLS path),
//! `IsProcessorFeaturePresent` (56 / 1,902), `GetCurrentThreadId` (86 /
//! 1,103), `IsDebuggerPresent` (75 / 630), `GetCurrentThread` (57 / 576),
//! `GetCurrentProcessId` (89 / 483) and `GetSystemInfo` (51 / 187). Every one
//! is a constant, a TEB/PEB field, or a CPUID bit.
//!
//! # The identifiers come out of the TEB, not out of a counter
//!
//! `GetCurrentThreadId` reads `TEB.ClientId.UniqueThread` and
//! `GetCurrentProcessId` reads `TEB.ClientId.UniqueProcess`, for exactly the
//! reason [`tls`](super::tls) keeps its values in the TEB: optimised code
//! inlines `mov eax, gs:[0x48]` instead of calling, and if the call answered
//! from a host-side counter the two paths would disagree. Reading the TEB also
//! means a dump-backed run reports the **dumped thread's** id, which is what
//! every structure in that dump was written by — including any critical
//! section it captured held.
//!
//! Both offsets were located by searching a live host's own TEB for the values
//! its `GetCurrentThreadId` and `GetCurrentProcessId` returned, the same way
//! the oracle located `LastErrorValue` and `TlsSlots` — and, on x86, by doing
//! that inside a real 32-bit process (`rdex/tests/wow64_host_oracle.rs`). They
//! are not written down here any more: they live in [`TebLayout`], because
//! `ClientId` is at `+0x40`/`+0x48` in a 64-bit TEB and at `+0x20`/`+0x24` in a
//! 32-bit one, and both of those hold *something* at the other's offset.
//!
//! # The pseudo-handles are constants, and they are the real ones
//!
//! `GetCurrentProcess()` is `-1` and `GetCurrentThread()` is `-2` on the host,
//! measured. They are not handles to anything; they are sentinels every API
//! that takes a handle special-cases, so returning the same two values is
//! exactly right rather than a stand-in.
//!
//! # `IsThreadAFiber` is `FALSE`, and that is a fact rather than a stub
//!
//! This environment has no fibre support — no `ConvertThreadToFiber`, no
//! `CreateFiber`, no fibre switch — so no thread in it can be a fibre, and
//! `FALSE` is the true answer, not a plausible one. If fibre APIs are ever
//! added this has to move with them, which is why it is written here and not
//! as a bare `Ok(0)` in the handler table.
//!
//! # `IsDebuggerPresent` answers from the PEB
//!
//! It reads `PEB.BeingDebugged`, which is what the real function does and what
//! anti-analysis code inlines. A dump taken under a debugger therefore reports
//! `TRUE` here, and it *should*: the guest's own inline read of the same byte
//! would. With no PEB pointer in the TEB — a fixture, or a dump that did not
//! capture one — the answer is `FALSE`, because there is then nothing
//! debugging this. A PEB pointer that is set but unmapped is a *failure*, not
//! a `FALSE`: "the dump did not capture the PEB" and "no debugger" are
//! different findings, the same distinction [`tls::get`](super::tls::get)
//! makes.

use remu64::Result;
use remu64::memory::MemoryTrait;

use super::teb::TebLayout;
use super::virtual_memory::{
    ALLOCATION_GRANULARITY, MAXIMUM_APPLICATION_ADDRESS, MINIMUM_APPLICATION_ADDRESS,
};
use crate::syscall::GuestEngine;

/// `PEB.BeingDebugged`, one byte after `InheritedAddressSpace` and
/// `ReadImageFileExecOptions`.
pub const PEB_BEING_DEBUGGED_OFFSET: u64 = 0x02;

/// `GetCurrentProcess()`'s pseudo-handle. Measured.
pub const CURRENT_PROCESS_HANDLE: u64 = u64::MAX;

/// `GetCurrentThread()`'s pseudo-handle. Measured.
pub const CURRENT_THREAD_HANDLE: u64 = u64::MAX - 1;

/// `sizeof(SYSTEM_INFO)` on x64.
///
/// A 32-bit program's is `0x24` bytes.
pub const SYSTEM_INFO_SIZE: u64 = 0x30;

/// `PROCESSOR_ARCHITECTURE_AMD64`.
pub const PROCESSOR_ARCHITECTURE_AMD64: u16 = 9;

/// `PROCESSOR_AMD_X8664`, the value `GetSystemInfo` puts in `dwProcessorType`
/// on an x64 host. Measured.
pub const PROCESSOR_AMD_X8664: u32 = 8664;

/// What a 32-bit program gets there, on any processor.
const PROCESSOR_INTEL_PENTIUM: u32 = 586;

// Defined in `peb`, which sits below `winapi` and fills in `PEB.NumberOfProcessors`
// (task ARCH-AUDIT-1).
pub use crate::peb::NUMBER_OF_PROCESSORS;

/// The `TEB.ClientId.UniqueThread` this run's thread reports.
///
/// `ClientId` and `ProcessEnvironmentBlock` are `HANDLE`/`PVOID`-shaped: eight
/// bytes in a 64-bit TEB and four in a 32-bit one, so they go through
/// [`teb::read_pointer`](super::teb::read_pointer). Reading eight where there
/// are four does not fault — it returns this field with the next one in its
/// high half, which for `ClientId.UniqueProcess` on x86 means the process id
/// with the thread id above it.
pub fn current_thread_id(engine: &GuestEngine, layout: &TebLayout, teb: u64) -> Result<u64> {
    super::teb::read_pointer(engine, layout, layout.client_id_thread(teb))
}

/// The `TEB.ClientId.UniqueProcess` this run's process reports.
pub fn current_process_id(engine: &GuestEngine, layout: &TebLayout, teb: u64) -> Result<u64> {
    super::teb::read_pointer(engine, layout, layout.client_id_process(teb))
}

/// `PEB.BeingDebugged`, or `false` when the TEB names no PEB.
pub fn being_debugged(engine: &GuestEngine, layout: &TebLayout, teb: u64) -> Result<bool> {
    let peb = super::teb::read_pointer(engine, layout, layout.peb(teb))?;
    if peb == 0 {
        return Ok(false);
    }
    Ok(engine.memory.read_u8(peb + PEB_BEING_DEBUGGED_OFFSET)? != 0)
}

/// Fill a 64-bit program's `SYSTEM_INFO` at `address`.
///
/// `dwNumberOfProcessors` is [`NUMBER_OF_PROCESSORS`] and
/// `dwActiveProcessorMask` is **1**, which is the one field here that
/// deliberately disagrees with any modern host. See that constant for why one,
/// and for the two other places that now answer the same question out of it.
pub fn write_system_info(engine: &mut GuestEngine, address: u64) -> Result<()> {
    let write_u16 = |engine: &mut GuestEngine, at: u64, v: u16| engine.memory.write_u16(at, v);
    write_u16(engine, address, PROCESSOR_ARCHITECTURE_AMD64)?;
    write_u16(engine, address + 0x02, 0)?;
    engine
        .memory
        .write_u32(address + 0x04, remu64::DEFAULT_PAGE_SIZE as u32)?;
    engine
        .memory
        .write_u64(address + 0x08, MINIMUM_APPLICATION_ADDRESS)?;
    engine
        .memory
        .write_u64(address + 0x10, MAXIMUM_APPLICATION_ADDRESS)?;
    engine.memory.write_u64(address + 0x18, 1)?;
    engine
        .memory
        .write_u32(address + 0x20, NUMBER_OF_PROCESSORS)?;
    engine
        .memory
        .write_u32(address + 0x24, PROCESSOR_AMD_X8664)?;
    engine
        .memory
        .write_u32(address + 0x28, ALLOCATION_GRANULARITY as u32)?;
    engine.memory.write_u16(address + 0x2c, PROCESSOR_LEVEL)?;
    engine
        .memory
        .write_u16(address + 0x2e, PROCESSOR_REVISION)?;
    Ok(())
}

/// `wProcessorLevel` — the family field of `CPUID.1:EAX`, which remu64 answers
/// as `0x000906EA`: family 6.
pub const PROCESSOR_LEVEL: u16 = 6;

/// `wProcessorRevision` — `(model << 8) | stepping` from the same
/// `CPUID.1:EAX`: model `0x9E`, stepping `0xA`.
///
/// Taken from the emulated processor rather than the host's, for the same
/// reason [`feature_present`] is: a guest that reads both and finds them
/// describing different processors has been told something untrue by one of
/// them.
pub const PROCESSOR_REVISION: u16 = 0x9E0A;

/// One `IsProcessorFeaturePresent` answer and where it comes from.
pub struct Feature {
    /// The `PF_*` number.
    pub id: u32,
    /// Its name, for the roster the oracle prints.
    pub name: &'static str,
    /// What remu64's own `CPUID` says, and so what this answers.
    pub present: bool,
    /// The CPUID bit this row *is*, so the two cannot drift apart silently:
    /// `(leaf, subleaf, register index 0=EAX 1=EBX 2=ECX 3=EDX, bit)`.
    /// `None` for the rows that are not a CPUID bit at all.
    pub cpuid: Option<(u32, u32, usize, u32)>,
}

/// Every `PF_*` this environment has an opinion about.
///
/// **The answers come from the emulated processor, never from the host's.**
/// That is the same argument `remu64/src/cpu.rs` makes for the TSC and
/// `engine/instructions/system.rs` makes for `CPUID` itself: a feature bit
/// that promises an instruction has to stay clear until the engine dispatches
/// it, because detection-based code believes the bit and then dies on the
/// instruction. `IsProcessorFeaturePresent` is that same promise wearing a
/// different name — the UCRT's `__isa_available_init` reaches for both — so it
/// answers out of the same table, and the oracle executes `CPUID` *inside the
/// emulator* and requires every row here to match the bit it names.
///
/// Four rows say `false` where this project's Windows host says `true`:
/// `RDWRFSGSBASE`, `RDRAND`, `RDPID` and `AVX-512F`. Every one is the *safe*
/// direction — the guest takes a slower path it also has — and the oracle
/// asserts that direction one-way, so a row that ever over-claims relative to
/// the host fails the run. It also prints the list, so the four stay a
/// measurement rather than a sentence that ages. MMX was a fifth until remu64
/// computed it and set `CPUID.1:EDX[23]` (task MMX).
///
/// The host reports one number above this roster's range as well; a `PF_*`
/// with no row here is `FALSE`, which is what [`feature_present`] answers for
/// any number nothing here has heard of.
pub const FEATURES: &[Feature] = &[
    Feature {
        id: 0,
        name: "PF_FLOATING_POINT_PRECISION_ERRATA",
        present: false,
        cpuid: None,
    },
    Feature {
        id: 1,
        name: "PF_FLOATING_POINT_EMULATED",
        present: false,
        cpuid: None,
    },
    Feature {
        id: 2,
        name: "PF_COMPARE_EXCHANGE_DOUBLE",
        present: true,
        cpuid: Some((1, 0, 3, 8)),
    },
    Feature {
        id: 3,
        name: "PF_MMX_INSTRUCTIONS_AVAILABLE",
        present: true,
        cpuid: Some((1, 0, 3, 23)),
    },
    Feature {
        id: 6,
        name: "PF_XMMI_INSTRUCTIONS_AVAILABLE",
        present: true,
        cpuid: Some((1, 0, 3, 25)),
    },
    Feature {
        id: 7,
        name: "PF_3DNOW_INSTRUCTIONS_AVAILABLE",
        present: false,
        cpuid: Some((0x8000_0001, 0, 3, 31)),
    },
    Feature {
        id: 8,
        name: "PF_RDTSC_INSTRUCTION_AVAILABLE",
        present: true,
        cpuid: Some((1, 0, 3, 4)),
    },
    Feature {
        id: 9,
        name: "PF_PAE_ENABLED",
        present: true,
        cpuid: Some((1, 0, 3, 6)),
    },
    Feature {
        id: 10,
        name: "PF_XMMI64_INSTRUCTIONS_AVAILABLE",
        present: true,
        cpuid: Some((1, 0, 3, 26)),
    },
    Feature {
        id: 11,
        name: "PF_SSE_DAZ_MODE_AVAILABLE",
        present: false,
        cpuid: None,
    },
    Feature {
        id: 12,
        name: "PF_NX_ENABLED",
        present: true,
        cpuid: Some((0x8000_0001, 0, 3, 20)),
    },
    Feature {
        id: 13,
        name: "PF_SSE3_INSTRUCTIONS_AVAILABLE",
        present: true,
        cpuid: Some((1, 0, 2, 0)),
    },
    Feature {
        id: 14,
        name: "PF_COMPARE_EXCHANGE128",
        present: true,
        cpuid: Some((1, 0, 2, 13)),
    },
    Feature {
        id: 17,
        name: "PF_XSAVE_ENABLED",
        present: true,
        cpuid: Some((1, 0, 2, 26)),
    },
    Feature {
        id: 22,
        name: "PF_RDWRFSGSBASE_AVAILABLE",
        present: false,
        cpuid: Some((7, 0, 1, 0)),
    },
    Feature {
        id: 23,
        name: "PF_FASTFAIL_AVAILABLE",
        present: true,
        cpuid: None,
    },
    Feature {
        id: 28,
        name: "PF_RDRAND_INSTRUCTION_AVAILABLE",
        present: false,
        cpuid: Some((1, 0, 2, 30)),
    },
    Feature {
        id: 32,
        name: "PF_RDTSCP_INSTRUCTION_AVAILABLE",
        present: true,
        cpuid: Some((0x8000_0001, 0, 3, 27)),
    },
    Feature {
        id: 33,
        name: "PF_RDPID_INSTRUCTION_AVAILABLE",
        present: false,
        cpuid: Some((7, 0, 2, 22)),
    },
    Feature {
        id: 36,
        name: "PF_SSSE3_INSTRUCTIONS_AVAILABLE",
        present: true,
        cpuid: Some((1, 0, 2, 9)),
    },
    Feature {
        id: 37,
        name: "PF_SSE4_1_INSTRUCTIONS_AVAILABLE",
        present: true,
        cpuid: Some((1, 0, 2, 19)),
    },
    Feature {
        id: 38,
        name: "PF_SSE4_2_INSTRUCTIONS_AVAILABLE",
        present: true,
        cpuid: Some((1, 0, 2, 20)),
    },
    Feature {
        id: 39,
        name: "PF_AVX_INSTRUCTIONS_AVAILABLE",
        present: true,
        cpuid: Some((1, 0, 2, 28)),
    },
    Feature {
        id: 40,
        name: "PF_AVX2_INSTRUCTIONS_AVAILABLE",
        present: true,
        cpuid: Some((7, 0, 1, 5)),
    },
    Feature {
        id: 41,
        name: "PF_AVX512F_INSTRUCTIONS_AVAILABLE",
        present: false,
        cpuid: Some((7, 0, 1, 16)),
    },
    Feature {
        id: 42,
        name: "PF_ERMS_AVAILABLE",
        present: true,
        cpuid: Some((7, 0, 1, 9)),
    },
];

/// `BOOL IsProcessorFeaturePresent(DWORD)`.
///
/// A `PF_*` number with no row is `FALSE`, which is both what the host does
/// for an unknown number (measured with `0xFFFF`) and the only safe default: a
/// feature nothing here has heard of is a feature nothing here implements.
pub fn feature_present(id: u32) -> bool {
    FEATURES
        .iter()
        .find(|feature| feature.id == id)
        .is_some_and(|feature| feature.present)
}

// ---------------------------------------------------------------------------
// The handlers.
// ---------------------------------------------------------------------------

use super::{ApiCall, probe_work, record::Record, virtual_memory};

/// `HANDLE GetCurrentProcess(void)`.
pub fn get_current_process(_call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(CURRENT_PROCESS_HANDLE)
}

/// `HANDLE GetCurrentThread(void)`.
pub fn get_current_thread(_call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(CURRENT_THREAD_HANDLE)
}

/// `DWORD GetCurrentProcessId(void)`.
pub fn get_current_process_id(call: &mut ApiCall<'_>) -> Result<u64> {
    let teb = call.teb();
    let layout = call.teb_layout();
    Ok(current_process_id(call.engine_ref(), &layout, teb)? & 0xFFFF_FFFF)
}

/// `DWORD GetCurrentThreadId(void)`.
pub fn get_current_thread_id(call: &mut ApiCall<'_>) -> Result<u64> {
    let teb = call.teb();
    let layout = call.teb_layout();
    Ok(current_thread_id(call.engine_ref(), &layout, teb)? & 0xFFFF_FFFF)
}

/// `BOOL IsThreadAFiber(void)` — see the module docs for why `FALSE` is a fact
/// here rather than a stub.
pub fn is_thread_a_fiber(_call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(0)
}

/// `BOOL IsDebuggerPresent(void)`.
pub fn is_debugger_present(call: &mut ApiCall<'_>) -> Result<u64> {
    let teb = call.teb();
    let layout = call.teb_layout();
    Ok(being_debugged(call.engine_ref(), &layout, teb)? as u64)
}

/// `BOOL IsProcessorFeaturePresent(DWORD ProcessorFeature)`.
pub fn is_processor_feature_present(call: &mut ApiCall<'_>) -> Result<u64> {
    let id = call.arg_u32(0)?;
    Ok(feature_present(id) as u64)
}

/// `void GetSystemInfo(LPSYSTEM_INFO lpSystemInfo)`.
pub fn get_system_info(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    if call.teb_layout().pointer_bytes() == 8 {
        write_system_info(call.engine(), address)?;
        return Ok(0);
    }
    let mut record = Record::new(&call.teb_layout());
    record.numbers(&[0, remu64::DEFAULT_PAGE_SIZE as u32]);
    let highest = virtual_memory::highest_address(call);
    record.pointers(&[MINIMUM_APPLICATION_ADDRESS, highest, 1]);
    let model = u32::from(PROCESSOR_LEVEL) | u32::from(PROCESSOR_REVISION) << 16;
    let granularity = ALLOCATION_GRANULARITY as u32;
    record.numbers(&[
        NUMBER_OF_PROCESSORS,
        PROCESSOR_INTEL_PENTIUM,
        granularity,
        model,
    ]);
    probe_work::write(call.engine(), address, &record.bytes)?;
    Ok(0)
}

/// What encoded pointers are mixed with. A process's own value is random, so no
/// program can expect one.
const POINTER_COOKIE: u32 = 0x5C3A_96E1;

fn change_pointer(call: &mut ApiCall<'_>, encode: bool) -> Result<u64> {
    let value = call.arg(0)?;
    let turn = POINTER_COOKIE & 31;
    if call.teb_layout().pointer_bytes() == 4 {
        let value = value as u32;
        return Ok(u64::from(if encode {
            (value ^ POINTER_COOKIE).rotate_right(turn)
        } else {
            value.rotate_left(turn) ^ POINTER_COOKIE
        }));
    }
    Ok(if encode {
        (value ^ u64::from(POINTER_COOKIE)).rotate_right(turn)
    } else {
        value.rotate_left(turn) ^ u64::from(POINTER_COOKIE)
    })
}

/// `PVOID EncodePointer(PVOID)`.
pub(super) fn encode_pointer(call: &mut ApiCall<'_>) -> Result<u64> {
    change_pointer(call, true)
}

/// `PVOID DecodePointer(PVOID)`.
pub(super) fn decode_pointer(call: &mut ApiCall<'_>) -> Result<u64> {
    change_pointer(call, false)
}

/// `void OutputDebugStringA(LPCSTR)` and `void OutputDebugStringW(LPCWSTR)`.
///
/// Nothing, and that is the *answer* rather than a stub.
///
/// `OutputDebugString` raises `DBG_PRINTEXCEPTION_C` for a debugger to catch.
/// With no debugger attached the exception is handled by the kernel and
/// discarded, and the observable effect on the calling process is exactly
/// none — no return value, no output, and (measured on this host, twice)
/// **`GetLastError` is not touched**, which matters because a guest may call it
/// for tracing between a failing call and its own error check.
///
/// This emulator's [`is_debugger_present`] answers from `PEB.BeingDebugged`,
/// which is zero unless a dump recorded otherwise, so "no debugger is attached"
/// is not an assumption here — it is the state being modelled, and doing
/// nothing is the behaviour that state produces.
///
/// The string is deliberately **not read**. Reading it could only invent a
/// failure the host does not have: `OutputDebugStringA` with a pointer that is
/// not a string does not fault the caller, and an emulator that halted the run
/// there would stop a trace over a call whose whole contract is that it does
/// not matter. Nothing observable depends on the bytes, so nothing observable
/// depends on their being readable.
///
/// It is 1,424 entry points deep in the ranking, from 20 binaries, which is why
/// a call with no observable effect is still worth registering: the alternative
/// is a run that stops at an import whose only job is to be ignored.
pub fn output_debug_string(_call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_roster_has_no_duplicate_numbers() {
        let mut ids: Vec<u32> = FEATURES.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len(), "two rows claim the same PF_ number");
    }

    #[test]
    fn an_unknown_feature_number_is_false() {
        assert!(!feature_present(0xFFFF));
        assert!(!feature_present(u32::MAX));
        assert!(!feature_present(60));
    }

    #[test]
    fn the_instruction_set_rows_say_what_remu64_dispatches() {
        // The four this crate's own workloads reach, spelled out so a table
        // edit that flips one has something to fail on besides the oracle.
        assert!(feature_present(10)); // SSE2
        assert!(feature_present(14)); // CMPXCHG16B
        assert!(feature_present(39)); // AVX
        assert!(feature_present(3)); // MMX: computed, and CPUID.1:EDX[23] is set
    }

    #[test]
    fn the_pseudo_handles_are_the_hosts_two_sentinels() {
        assert_eq!(CURRENT_PROCESS_HANDLE as i64, -1);
        assert_eq!(CURRENT_THREAD_HANDLE as i64, -2);
    }
}
