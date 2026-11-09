//! Hardening wave 5, task 1: `rdex::unwind::virtual_unwind` — the x64
//! unwinder — against the host's own `RtlVirtualUnwind`, frame for frame, on
//! a synthetic stack both of them read.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! The reference on the other side of this comparison is the host machine
//! layer — Windows' unwinder in `ntdll` — and what is being compared is
//! `rdex`'s reading of `UNWIND_INFO` and its replay of the unwind codes. A
//! red case in this file is an **unwinder** defect; `docs/CLAIMS.md` draws
//! the line, and nothing here executes a guest instruction.
//!
//! # What is compared, and against what
//!
//! For each of the four `System32` DLLs the PE oracles compare, loaded on the
//! host with `LoadLibraryW` and opened as a [`PeProcess`] for the guest:
//! every 32nd `RUNTIME_FUNCTION`, plus **every** one whose `UNWIND_INFO`
//! carries flags (a handler or a chain) or is version 2, is probed at three program counters
//! — `begin`, `begin + 1` and `begin + SizeOfProlog` — and at each the host's
//! `RtlVirtualUnwind` and ours are given the same starting frame:
//!
//! - `Rsp` inside a 16 MiB buffer filled with a **counting pattern** — every
//!   8-byte slot holds its own address — mapped at the same address on both
//!   sides, so a register restored from the wrong slot reads back as the
//!   wrong address rather than as a plausible zero;
//! - the nonvolatile GPRs set to distinct addresses inside that buffer (any
//!   of them may be the frame register, and a frame-relative restore has to
//!   land somewhere readable on the host), the volatile ones and all sixteen
//!   XMM registers to recognisable non-address values;
//! - `Rip` = the probe, in each side's own image.
//!
//! Compared: `Rip`, all sixteen GPRs (`Rsp` and the eight nonvolatiles
//! among them), all sixteen XMMs, `EstablisherFrame`, and — for each of the
//! three `HandlerType`s the host accepts — whether a handler was returned,
//! its RVA, and the RVA of the language-specific data. The two images sit at
//! different bases (the host's is wherever the loader put it; the guest's is
//! the preferred base), so the probe is an RVA and every image address that
//! comes back is compared as one; stack addresses are equal by construction.
//!
//! # What the host overruled, measured here
//!
//! The brief for this task described the unwinder from the documentation.
//! Where the host's behaviour is not in the documentation, the fixture cases
//! below — a synthetic image the host and the guest share byte for byte —
//! measure it and pin it: what happens at `begin` (nothing is replayed, and
//! `[Rsp]` is the return address), at `begin + 1`, at `begin + SizeOfProlog`
//! when the next instruction is an epilogue (the host recognises the
//! epilogue by its **bytes**, not by any unwind code, and emulates it
//! forward), for `PUSH_MACHFRAME` with and without an error code, and for a
//! version-2 `UNWIND_INFO` carrying `UWOP_EPILOG` codes.
//!
//! # Coverage of the op table is measured, not assumed
//!
//! The printout counts, over the probed functions and their chained
//! parents, how many unwind codes of each kind were replayed — read from the
//! file's own bytes with the slot table, not through the reader under test —
//! and the floors at the end of the DLL case pin the number of functions
//! compared and the number of distinct op kinds reached.
//!
//! # Host requirements
//!
//! **Windows on x86-64**, plus clang/lld for the owned native BND fixture.
//! `RDEX_REQUIRE_VIRTUAL_UNWIND_ORACLE=1` turns the
//! skip into a failure, and `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` and this changes nothing about that.
//! `tests/` is a separate crate and is deliberately exempt: asking the host's
//! own unwinder to unwind a frame is the entire point.

mod host_files;
mod unwind_fixture;

#[cfg(all(windows, target_arch = "x86_64"))]
#[path = "cxx_fixture/bnd_epilogue.rs"]
mod bnd_epilogue;
#[cfg(all(windows, target_arch = "x86_64"))]
#[path = "cxx_fixture/mod.rs"]
mod cxx_fixture;

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var("RDEX_REQUIRE_VIRTUAL_UNWIND_ORACLE").as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised on a host that genuinely
/// is Windows. Same shape as `RDEX_REQUIRE_UNWIND_ORACLE`'s.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_VIRTUAL_UNWIND_ORACLE=1 but this host is not Windows on x86-64: the RtlVirtualUnwind comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so its own RtlVirtualUnwind cannot be the reference for rdex::unwind::virtual_unwind"
    );
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(
        ORACLE_SKIPPED.load(Ordering::Relaxed) > before,
        "a strict-mode skip must still be counted before it panics"
    );
}

#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false));
}

#[test]
fn a_windows_host_short_circuits_before_the_strict_check() {
    assert!(oracle_check(true, true));
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_virtual_unwind_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !host_can_run_the_oracle(),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Nothing reads this. It is what ties this module's `#[cfg]` to the
    /// gate that claims these comparisons are running: the `const _` at the
    /// end of the file names this path under the gate's own condition, so a
    /// host the gate says can run the oracle whose comparisons are nonetheless
    /// not compiled is a named build error rather than a binary that reports
    /// `ok` having compared nothing.
    pub(super) const COMPILED: () = ();

    use std::collections::{BTreeMap, BTreeSet};

    use rdex::process_trait::ProcessTrait as _;
    use rdex::{
        Epilogue, HandlerType, PeImage, PeProcess, PeRuntimeFunction, StackAdjust, Terminator,
        ThreadContext, epilogue_at, read_pe_exception_directory, read_unwind_info, virtual_unwind,
    };
    use remu64::Permission;
    use remu64::memory::{CowMemory, MemoryTrait, OwnedMemory};

    use crate::unwind_fixture::{self as fx, Trailer, canonical};

    /// The modules compared, as `(path, module name)`.
    ///
    /// Mirrors `pe_exception_host_oracle.rs::REFERENCE_MODULES` entry for
    /// entry — the same four images whose tables that oracle proved are the
    /// host's — so that `structure_census.rs::PE_SAMPLE`, the union of every
    /// PE oracle's list, does not change when this oracle is added. Loaded
    /// with plain `LoadLibraryW` and never freed, as that file does.
    const REFERENCE_MODULES: &[(&str, &str)] = &[
        ("C:\\Windows\\System32\\wintrust.dll", "wintrust.dll"),
        ("C:\\Windows\\System32\\netapi32.dll", "netapi32.dll"),
        ("C:\\Windows\\System32\\winhttp.dll", "winhttp.dll"),
        ("C:\\Windows\\System32\\esent.dll", "esent.dll"),
    ];

    /// Every `PROBE_STRIDE`th entry is probed, plus every one with flags.
    const PROBE_STRIDE: usize = 32;

    /// The pattern buffer both sides read their frames out of.
    const STACK_SIZE: usize = 16 << 20;
    /// Where `Rsp` starts inside it: room below for a machine frame's reads
    /// and 12 MiB above for allocations, pops and frame-relative restores.
    const RSP_OFFSET: u64 = 4 << 20;
    /// The nonvolatile registers are spaced this far apart above `Rsp`.
    const REGISTER_SPACING: u64 = 0x1_0000;
    /// How far above `Rsp` a probed function may reach before it is skipped
    /// rather than risk the host reading past the buffer (which would be an
    /// access violation in this process, not a red assertion).
    const REACH_ROOM: u64 = 8 << 20;

    /// `sizeof(CONTEXT)` on AMD64.
    const CONTEXT_SIZE: usize = 0x4d0;
    /// `CONTEXT.ContextFlags`.
    const CONTEXT_FLAGS: usize = 0x30;
    /// `CONTEXT_ALL` for AMD64.
    const CONTEXT_ALL: u32 = 0x0010_001f;
    /// `CONTEXT.Rax`; the sixteen GPRs follow in encoding order.
    const CONTEXT_RAX: usize = 0x78;
    /// `CONTEXT.Rip`.
    const CONTEXT_RIP: usize = 0xf8;
    /// `CONTEXT.Xmm0` inside `FltSave` (`0x100 + 0xa0`).
    const CONTEXT_XMM0: usize = 0x1a0;

    /// A value the host cannot return as `HandlerData`, so that "written" and
    /// "left alone" are distinguishable.
    const HANDLER_DATA_SENTINEL: u64 = 0xD00D_D00D_D00D_D00D;

    /// `UNW_FLAG_NHANDLER`, `UNW_FLAG_EHANDLER`, `UNW_FLAG_UHANDLER` — the
    /// `HandlerType` argument, and the [`HandlerType`] each maps to.
    const HANDLER_TYPES: [(u32, HandlerType, &str); 3] = [
        (0, HandlerType::None, "NHANDLER"),
        (1, HandlerType::Exception, "EHANDLER"),
        (2, HandlerType::Unwind, "UHANDLER"),
    ];

    #[allow(non_snake_case)]
    mod win32 {
        use core::ffi::c_void;

        pub type Handle = *mut c_void;

        pub const MEM_COMMIT: u32 = 0x1000;
        pub const MEM_RESERVE: u32 = 0x2000;
        pub const PAGE_READWRITE: u32 = 0x04;

        unsafe extern "system" {
            pub fn LoadLibraryW(name: *const u16) -> Handle;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
            pub fn GetLastError() -> u32;
            pub fn VirtualAlloc(
                address: *mut c_void,
                size: usize,
                allocation_type: u32,
                protect: u32,
            ) -> *mut c_void;
            /// `BOOLEAN RtlAddFunctionTable(PRUNTIME_FUNCTION FunctionTable, DWORD EntryCount, DWORD64 BaseAddress)`:
            /// registers a dynamic function table, so that the host's
            /// `RtlLookupFunctionEntry` — and through it the `jmp rel`
            /// branch of its epilogue matcher — finds entries in a
            /// synthetic image.
            pub fn RtlAddFunctionTable(table: *const u8, count: u32, base: u64) -> u8;
        }

        /// `PEXCEPTION_ROUTINE RtlVirtualUnwind(DWORD HandlerType, DWORD64 ImageBase, DWORD64 ControlPc, PRUNTIME_FUNCTION FunctionEntry, PCONTEXT ContextRecord, PVOID *HandlerData, PDWORD64 EstablisherFrame, PKNONVOLATILE_CONTEXT_POINTERS ContextPointers)`.
        pub type RtlVirtualUnwind = unsafe extern "system" fn(
            u32,
            u64,
            u64,
            *const u8,
            *mut u8,
            *mut u64,
            *mut u64,
            *mut c_void,
        ) -> *const c_void;
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// `LoadLibraryW(name)`: the host's really-mapped module. Never freed —
    /// see [`REFERENCE_MODULES`].
    fn host_module(name: &str) -> u64 {
        // SAFETY: `wide` NUL-terminates; the handle is a module handle that
        // this file deliberately never releases.
        let handle = unsafe { win32::LoadLibraryW(wide(name).as_ptr()) };
        assert!(
            !handle.is_null(),
            "this host cannot load `{name}` (GetLastError = {}), so it cannot be a reference module",
            // SAFETY: reading the calling thread's last error.
            unsafe { win32::GetLastError() }
        );
        handle as u64
    }

    /// The genuine function, out of `ntdll` — `kernel32`'s export is a
    /// forwarder to it.
    fn rtl_virtual_unwind() -> win32::RtlVirtualUnwind {
        let module = host_module("ntdll.dll");
        // SAFETY: the module handle is live and the name is NUL-terminated.
        let address = unsafe {
            win32::GetProcAddress(
                module as win32::Handle,
                c"RtlVirtualUnwind".as_ptr() as *const u8,
            )
        };
        assert!(
            !address.is_null(),
            "this host's ntdll does not export RtlVirtualUnwind, which every x64 Windows does"
        );
        // SAFETY: the export has the documented signature the type spells.
        unsafe { std::mem::transmute::<*const core::ffi::c_void, win32::RtlVirtualUnwind>(address) }
    }

    /// A page-aligned, committed, read-write host buffer of `size` bytes.
    /// Never freed: one per test, in a test binary.
    fn host_buffer(size: usize) -> u64 {
        // SAFETY: a fresh anonymous allocation; the address is chosen by the
        // host and checked against null.
        let address = unsafe {
            win32::VirtualAlloc(
                core::ptr::null_mut(),
                size,
                win32::MEM_COMMIT | win32::MEM_RESERVE,
                win32::PAGE_READWRITE,
            )
        };
        assert!(
            !address.is_null(),
            "VirtualAlloc of {size:#x} bytes failed (GetLastError = {})",
            // SAFETY: reading the calling thread's last error.
            unsafe { win32::GetLastError() }
        );
        address as u64
    }

    /// The counting pattern: every 8-byte slot at address `a` holds `a`.
    fn counting_pattern(address: u64, size: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; size];
        for (index, chunk) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            *chunk = (address + index as u64 * 8).to_le_bytes();
        }
        bytes
    }

    /// A host `CONTEXT`, built by offset from the documented AMD64 layout.
    #[repr(C, align(16))]
    struct HostContext([u8; CONTEXT_SIZE]);

    impl HostContext {
        fn from_thread_context(context: &ThreadContext) -> Self {
            let mut host = HostContext([0u8; CONTEXT_SIZE]);
            host.0[CONTEXT_FLAGS..CONTEXT_FLAGS + 4].copy_from_slice(&CONTEXT_ALL.to_le_bytes());
            for (index, value) in context.gpr.iter().enumerate() {
                let at = CONTEXT_RAX + index * 8;
                host.0[at..at + 8].copy_from_slice(&value.to_le_bytes());
            }
            host.0[CONTEXT_RIP..CONTEXT_RIP + 8].copy_from_slice(&context.rip.to_le_bytes());
            for (index, value) in context.xmm.iter().enumerate() {
                let at = CONTEXT_XMM0 + index * 16;
                host.0[at..at + 16].copy_from_slice(&value.to_le_bytes());
            }
            host
        }

        fn u64_at(&self, at: usize) -> u64 {
            u64::from_le_bytes(self.0[at..at + 8].try_into().unwrap())
        }

        fn gpr(&self) -> [u64; 16] {
            std::array::from_fn(|index| self.u64_at(CONTEXT_RAX + index * 8))
        }

        fn rip(&self) -> u64 {
            self.u64_at(CONTEXT_RIP)
        }

        fn xmm(&self) -> [u128; 16] {
            std::array::from_fn(|index| {
                let at = CONTEXT_XMM0 + index * 16;
                u128::from_le_bytes(self.0[at..at + 16].try_into().unwrap())
            })
        }
    }

    /// What one side answered for a probe, with every image address as an
    /// RVA of that side's image.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Frame {
        rip: u64,
        gpr: [u64; 16],
        xmm: [u128; 16],
        establisher_frame: u64,
        /// The handler's RVA, if one was returned for the requested type.
        handler: Option<u32>,
        /// The language-specific data's RVA, if `HandlerData` was written.
        language_data: Option<u32>,
    }

    /// The starting frame both sides are handed: `Rsp` inside the pattern
    /// buffer, the nonvolatiles spaced above it, everything else
    /// recognisable.
    fn starting_context(base: u64, rva: u32, rsp: u64) -> ThreadContext {
        let mut context = ThreadContext::new_x64(0x1234, 0);
        context.rip = base + u64::from(rva);
        context.gpr = [
            0xA0A0_A0A0_A0A0_A0A0,
            0xC1C1_C1C1_C1C1_C1C1,
            0xD2D2_D2D2_D2D2_D2D2,
            rsp + REGISTER_SPACING,
            rsp,
            rsp + 2 * REGISTER_SPACING,
            rsp + 3 * REGISTER_SPACING,
            rsp + 4 * REGISTER_SPACING,
            0x0808_0808_0808_0808,
            0x0909_0909_0909_0909,
            0x0A0A_0A0A_0A0A_0A0A,
            0x0B0B_0B0B_0B0B_0B0B,
            rsp + 5 * REGISTER_SPACING,
            rsp + 6 * REGISTER_SPACING,
            rsp + 7 * REGISTER_SPACING,
            rsp + 8 * REGISTER_SPACING,
        ];
        context.xmm = std::array::from_fn(|index| {
            (0xF0u128 + index as u128) << 120
                | 0x0F0F_0F0F_0F0F_0F0F_0F0F_0F0F_0F0F_0000
                | index as u128
        });
        context.rflags = 0x202;
        context.mxcsr = 0x1f80;
        context
    }

    /// The host's answer for `context` at `base + rva`, with `entry` the
    /// `RUNTIME_FUNCTION` at `entry_address` in the host's image.
    fn host_unwind(
        unwind: win32::RtlVirtualUnwind,
        handler_type: u32,
        base: u64,
        entry_address: u64,
        context: &ThreadContext,
    ) -> Frame {
        let mut host = HostContext::from_thread_context(context);
        let mut handler_data = HANDLER_DATA_SENTINEL;
        let mut establisher_frame = 0u64;
        // SAFETY: `entry_address` is a RUNTIME_FUNCTION in an image mapped
        // for the life of this process (or in a buffer that is never freed),
        // the context is a full-size aligned CONTEXT, the out-pointers are
        // live locals, and a null ContextPointers is the documented "none".
        // The stack the context points into is a committed buffer the
        // caller sized so that no replay reaches past it.
        let handler = unsafe {
            unwind(
                handler_type,
                base,
                context.rip,
                entry_address as *const u8,
                host.0.as_mut_ptr(),
                &mut handler_data,
                &mut establisher_frame,
                core::ptr::null_mut(),
            )
        };
        let rva = |address: u64, what: &str| -> u32 {
            assert!(
                address >= base,
                "the host's {what} {address:#x} is below its image base {base:#x}"
            );
            u32::try_from(address - base).unwrap_or_else(|_| {
                panic!("the host's {what} {address:#x} is more than 4 GiB above its image base {base:#x}")
            })
        };
        Frame {
            rip: host.rip(),
            gpr: host.gpr(),
            xmm: host.xmm(),
            establisher_frame,
            handler: (!handler.is_null()).then(|| rva(handler as u64, "handler")),
            language_data: (handler_data != HANDLER_DATA_SENTINEL)
                .then(|| rva(handler_data, "HandlerData")),
        }
    }

    /// Our answer for the same frame, over `memory`.
    fn guest_unwind(
        memory: &dyn MemoryTrait,
        handler_type: HandlerType,
        base: u64,
        entry: &PeRuntimeFunction,
        context: &ThreadContext,
    ) -> Result<Frame, anyhow::Error> {
        let unwound = virtual_unwind(memory, base, context.rip, entry, context, handler_type)?;
        let rva = |address: u64, what: &str| -> u32 {
            assert!(
                address >= base,
                "our {what} {address:#x} is below the guest image base {base:#x}"
            );
            u32::try_from(address - base).unwrap_or_else(|_| {
                panic!("our {what} {address:#x} is more than 4 GiB above the guest image base {base:#x}")
            })
        };
        Ok(Frame {
            rip: unwound.context.rip,
            gpr: unwound.context.gpr,
            xmm: unwound.context.xmm,
            establisher_frame: unwound.establisher_frame,
            handler: unwound.handler.map(|va| rva(va, "handler")),
            language_data: unwound.language_data.map(|va| rva(va, "language data")),
        })
    }

    // -----------------------------------------------------------------------
    // The op census, read from the file's bytes with the slot table
    // -----------------------------------------------------------------------

    /// The op kinds by number, as `winnt.h` names them.
    const OP_NAMES: [&str; 11] = [
        "UWOP_PUSH_NONVOL",
        "UWOP_ALLOC_LARGE",
        "UWOP_ALLOC_SMALL",
        "UWOP_SET_FPREG",
        "UWOP_SAVE_NONVOL",
        "UWOP_SAVE_NONVOL_FAR",
        "UWOP_EPILOG",
        "UWOP_SPARE_CODE",
        "UWOP_SAVE_XMM128",
        "UWOP_SAVE_XMM128_FAR",
        "UWOP_PUSH_MACHFRAME",
    ];

    /// How many 16-bit slots each op occupies (`ALLOC_LARGE` with `OpInfo`
    /// set takes one more).
    const SLOTS: [usize; 11] = [1, 2, 1, 1, 2, 3, 2, 2, 2, 3, 1];

    /// One `UNWIND_INFO`'s header and ops, as the file's bytes say.
    struct RawInfo {
        version: u8,
        flags: u8,
        size_of_prolog: u8,
        frame_register: u8,
        /// `(op, op_info, operand)` — the operand is the following slot(s)
        /// as the op reads them, for the reach estimate.
        ops: Vec<(u8, u8, u32)>,
        chained: Option<PeRuntimeFunction>,
    }

    fn raw_info(image: &[u8], rva: u32) -> RawInfo {
        let at = rva as usize;
        let header = &image[at..at + 4];
        let count = header[2] as usize;
        let slots: Vec<u16> = (0..count)
            .map(|index| {
                let slot = at + 4 + index * 2;
                u16::from_le_bytes([image[slot], image[slot + 1]])
            })
            .collect();
        let mut ops = Vec::new();
        let mut index = 0;
        while index < slots.len() {
            let op = ((slots[index] >> 8) & 0xf) as u8;
            let info = (slots[index] >> 12) as u8;
            let mut width = SLOTS.get(op as usize).copied().unwrap_or_else(|| {
                panic!(
                    "UNWIND_INFO at RVA {rva:#x}: op {op} at slot {index} is not in the op table"
                )
            });
            if op == fx::UWOP_ALLOC_LARGE && info != 0 {
                width += 1;
            }
            let operand = match width {
                1 => 0,
                2 => u32::from(slots[index + 1]),
                _ => u32::from(slots[index + 1]) | (u32::from(slots[index + 2]) << 16),
            };
            ops.push((op, info, operand));
            index += width;
        }
        let flags = header[0] >> 3;
        let chained = (flags & fx::UNW_FLAG_CHAININFO != 0).then(|| {
            let trailer = at + 4 + count.next_multiple_of(2) * 2;
            let field = |offset: usize| {
                u32::from_le_bytes(
                    image[trailer + offset..trailer + offset + 4]
                        .try_into()
                        .unwrap(),
                )
            };
            PeRuntimeFunction {
                begin: field(0),
                end: field(4),
                unwind_info: field(8),
            }
        });
        RawInfo {
            version: header[0] & 7,
            flags,
            size_of_prolog: header[1],
            frame_register: header[3] & 0xf,
            ops,
            chained,
        }
    }

    /// How far above `Rsp` replaying `info` and its chain can read: the sum
    /// of everything that moves `Rsp` up plus the largest frame-relative
    /// displacement, generously. A function whose reach exceeds
    /// [`REACH_ROOM`] is skipped, because the host would read past the
    /// buffer.
    fn reach(image: &[u8], info: &RawInfo) -> u64 {
        let mut total = 0u64;
        let mut current = info;
        let mut owned;
        for _ in 0..40 {
            for &(op, info, operand) in &current.ops {
                total += match op {
                    fx::UWOP_PUSH_NONVOL => 8,
                    fx::UWOP_ALLOC_LARGE => {
                        if info == 0 {
                            u64::from(operand) * 8
                        } else {
                            u64::from(operand)
                        }
                    }
                    fx::UWOP_ALLOC_SMALL => u64::from(info) * 8 + 8,
                    fx::UWOP_SAVE_NONVOL => u64::from(operand) * 8 + 8,
                    fx::UWOP_SAVE_NONVOL_FAR => u64::from(operand) + 8,
                    fx::UWOP_SAVE_XMM128 => u64::from(operand) * 16 + 16,
                    fx::UWOP_SAVE_XMM128_FAR => u64::from(operand) + 16,
                    fx::UWOP_PUSH_MACHFRAME => 48,
                    _ => 0,
                };
            }
            match current.chained {
                Some(parent) => {
                    owned = raw_info(image, parent.unwind_info);
                    current = &owned;
                }
                None => break,
            }
        }
        // A frame register other than RBP sits further up the buffer, and a
        // frame-relative read adds the displacement to it.
        total + 9 * REGISTER_SPACING
    }

    /// The census over one probed function: every op of its info and of its
    /// chained parents, counted by kind.
    fn count_ops(image: &[u8], info: &RawInfo, census: &mut BTreeMap<&'static str, usize>) {
        let mut current = info;
        let mut owned;
        for _ in 0..40 {
            for &(op, _, _) in &current.ops {
                *census.entry(OP_NAMES[op as usize]).or_default() += 1;
            }
            match current.chained {
                Some(parent) => {
                    owned = raw_info(image, parent.unwind_info);
                    current = &owned;
                }
                None => break,
            }
        }
    }

    // -----------------------------------------------------------------------
    // The DLL case
    // -----------------------------------------------------------------------

    fn file_image(path: &str) -> (PeImage, Vec<PeRuntimeFunction>) {
        let file = crate::host_files::read_or_panic(path);
        let image = PeImage::load(&file).unwrap_or_else(|error| {
            panic!("`{path}` is a shipped system DLL and this loader refused it: {error:#}")
        });
        let table = read_pe_exception_directory(&image).unwrap_or_else(|error| {
            panic!("`{path}` is a shipped x64 system DLL and its exception directory was refused: {error:#}")
        });
        (image, table)
    }

    /// The guest side of one module: the file opened as a process at its
    /// preferred base, its memory under a copy-on-write overlay so the
    /// pattern buffer can be mapped beside it.
    fn guest_memory(path: &str, module: &str) -> (CowMemory<rdex::process_trait::VmMemory>, u64) {
        let process = PeProcess::open(path).unwrap_or_else(|error| {
            panic!("`{path}` is a shipped system DLL and PeProcess::open refused it: {error:#}")
        });
        let base = process.base();
        let memory = process
            .create_memory()
            .unwrap_or_else(|error| panic!("`{module}`: create_memory: {error:#}"));
        (CowMemory::new(memory), base)
    }

    /// The pattern buffer on the host, and the same bytes mapped at the same
    /// address in `memory`.
    fn shared_stack(memory: &mut dyn MemoryTrait, image_base: u64, image_size: u64) -> u64 {
        let stack = host_buffer(STACK_SIZE);
        assert!(
            stack >= image_base + image_size || stack + STACK_SIZE as u64 <= image_base,
            "the host placed the pattern buffer at {stack:#x}, inside the guest image at {image_base:#x}"
        );
        let pattern = counting_pattern(stack, STACK_SIZE);
        // SAFETY: `stack` is a committed read-write buffer of STACK_SIZE bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(pattern.as_ptr(), stack as *mut u8, STACK_SIZE);
        }
        memory
            .map(stack, STACK_SIZE, Permission::READ | Permission::WRITE)
            .unwrap_or_else(|error| {
                panic!("mapping the pattern buffer at {stack:#x} in the guest: {error}")
            });
        memory.write(stack, &pattern).unwrap();
        stack
    }

    /// The three probes of one function, as `(rva, what)`; a probe at or past
    /// `end` is dropped and counted by the caller.
    fn probes(entry: &PeRuntimeFunction, size_of_prolog: u8) -> Vec<(u32, &'static str)> {
        let mut out = vec![(entry.begin, "begin")];
        if entry.begin + 1 < entry.end {
            out.push((entry.begin + 1, "begin + 1"));
        }
        let after_prolog = entry.begin + u32::from(size_of_prolog);
        if size_of_prolog > 1 && after_prolog < entry.end {
            out.push((after_prolog, "begin + SizeOfProlog"));
        }
        out
    }

    /// Every byte of a function at which the unwinder recognises an epilogue,
    /// with the epilogue it recognised — the scan behind the per-form census:
    /// each such pc is then compared with the host, so a form the matcher
    /// accepts that the host does not is red at that pc, and the count per
    /// form says which branches of the matcher the shipped sample reaches.
    fn recognised_epilogues(
        memory: &dyn MemoryTrait,
        base: u64,
        module: &str,
        index: usize,
        entry: &PeRuntimeFunction,
    ) -> Vec<(u32, Epilogue)> {
        let info = read_unwind_info(memory, base, entry.unwind_info).unwrap_or_else(|error| {
            panic!("`{module}` RUNTIME_FUNCTION {index} {entry:?}: the reader refused a shipped UNWIND_INFO: {error:#}")
        });
        (entry.begin..entry.end)
            .filter_map(|rva| {
                epilogue_at(memory, base, base + u64::from(rva), entry, &info)
                    .unwrap_or_else(|error| {
                        panic!("`{module}` RUNTIME_FUNCTION {index} {entry:?} at RVA {rva:#x}: epilogue_at refused a shipped function: {error:#}")
                    })
                    .map(|epilogue| (rva, epilogue))
            })
            .collect()
    }

    /// The oracle proper: every probed frame of the four modules unwinds,
    /// under every handler type, to the frame the host unwinds it to.
    #[test]
    fn every_probed_frame_unwinds_as_the_host_unwinds_it() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let mut functions = 0usize;
        let mut probes_compared = 0usize;
        let mut flagged = 0usize;
        let mut chained = 0usize;
        let mut version_2 = 0usize;
        let mut frame_registers = 0usize;
        let mut too_far = 0usize;
        let mut handlers_returned = 0usize;
        let mut census: BTreeMap<&'static str, usize> = BTreeMap::new();
        // The per-form census of the version-1 epilogue matcher: how many
        // scanned functions have an epilogue recognised with each
        // adjustment form and each terminator form, and how many recognised
        // epilogue pcs were compared with the host.
        let mut adjust_forms: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut terminator_forms: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut scanned = 0usize;
        let mut epilogue_pcs = 0usize;
        let mut rex_pops = 0usize;
        // The version-2 entries, probed at every byte: how many pcs fell in
        // a described region.
        let mut version_2_pcs = 0usize;
        let mut version_2_in_region = 0usize;

        for (path, module) in REFERENCE_MODULES {
            let (image, table) = file_image(path);
            let host_base = host_module(module);
            let (directory_rva, _) = image
                .data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION)
                .unwrap_or_else(|| panic!("`{path}` declares no exception directory"));
            let (mut memory, guest_base) = guest_memory(path, module);
            let stack = shared_stack(&mut memory, guest_base, image.image().len() as u64);
            let rsp = stack + RSP_OFFSET;

            let flat = image.image().to_flat();
            for (index, entry) in table.iter().enumerate() {
                let info = raw_info(&flat, entry.unwind_info);
                let has_flags = info.flags != 0;
                // Every 32nd, plus every one with flags (a handler or a
                // chain), plus every version-2 one — seven in the sample,
                // all in wintrust.dll, and the only shipped evidence for
                // the UWOP_EPILOG encoding.
                if index % PROBE_STRIDE != 0 && !has_flags && info.version != 2 {
                    continue;
                }
                if reach(&flat, &info) > REACH_ROOM {
                    too_far += 1;
                    continue;
                }
                functions += 1;
                if has_flags {
                    flagged += 1;
                }
                if info.chained.is_some() {
                    chained += 1;
                }
                if info.version == 2 {
                    version_2 += 1;
                }
                if info.frame_register != 0 {
                    frame_registers += 1;
                }
                count_ops(&flat, &info, &mut census);
                let entry_address = host_base + u64::from(directory_rva) + index as u64 * 12;

                // The probe list: the three prologue pcs for every selected
                // function; every byte of a version-2 one (its UWOP_EPILOG
                // reading is then a measurement on the shipped sample, not
                // only on fixtures); and, for the stride-sampled ones, every
                // byte at which the matcher recognises an epilogue, so that
                // every form it accepts on shipped code is compared with the
                // host at a pc where it matters.
                let mut function_probes: Vec<(u32, String)> = probes(entry, info.size_of_prolog)
                    .into_iter()
                    .map(|(rva, what)| (rva, what.to_string()))
                    .collect();
                if info.version == 2 {
                    function_probes = (entry.begin..entry.end)
                        .map(|rva| (rva, format!("byte {}", rva - entry.begin)))
                        .collect();
                    let decoded = read_unwind_info(&memory, guest_base, entry.unwind_info)
                        .unwrap_or_else(|error| {
                            panic!("`{module}` RUNTIME_FUNCTION {index}: {error:#}")
                        });
                    for rva in entry.begin..entry.end {
                        version_2_pcs += 1;
                        if let Some(Epilogue::Described { .. }) = epilogue_at(
                            &memory,
                            guest_base,
                            guest_base + u64::from(rva),
                            entry,
                            &decoded,
                        )
                        .unwrap_or_else(|error| {
                            panic!("`{module}` RUNTIME_FUNCTION {index} at RVA {rva:#x}: {error:#}")
                        }) {
                            version_2_in_region += 1;
                        }
                    }
                } else if index % PROBE_STRIDE == 0 {
                    scanned += 1;
                    let mut forms_here: BTreeSet<(&'static str, &'static str)> = BTreeSet::new();
                    for (rva, epilogue) in
                        recognised_epilogues(&memory, guest_base, module, index, entry)
                    {
                        let Epilogue::Bytes {
                            adjust,
                            pops,
                            terminator,
                        } = &epilogue
                        else {
                            unreachable!("a version-1 info yields the bytes form");
                        };
                        forms_here.insert((adjust.form(), terminator.form()));
                        if pops.iter().any(|&register| register >= 8) {
                            rex_pops += 1;
                        }
                        epilogue_pcs += 1;
                        if !function_probes.iter().any(|(probe, _)| *probe == rva) {
                            function_probes.push((
                                rva,
                                format!("epilogue ({}; {})", adjust.form(), terminator.form()),
                            ));
                        }
                    }
                    let mut adjusts: BTreeSet<&'static str> = BTreeSet::new();
                    let mut terminators: BTreeSet<&'static str> = BTreeSet::new();
                    for (adjust, terminator) in forms_here {
                        adjusts.insert(adjust);
                        terminators.insert(terminator);
                    }
                    for adjust in adjusts {
                        *adjust_forms.entry(adjust).or_default() += 1;
                    }
                    for terminator in terminators {
                        *terminator_forms.entry(terminator).or_default() += 1;
                    }
                }

                for (rva, what) in function_probes {
                    for (host_type, guest_type, type_name) in HANDLER_TYPES {
                        let theirs = host_unwind(
                            unwind,
                            host_type,
                            host_base,
                            entry_address,
                            &starting_context(host_base, rva, rsp),
                        );
                        let ours = guest_unwind(
                            &memory,
                            guest_type,
                            guest_base,
                            entry,
                            &starting_context(guest_base, rva, rsp),
                        )
                        .unwrap_or_else(|error| {
                            panic!(
                                "`{module}` RUNTIME_FUNCTION {index} {entry:?} at {what} (RVA {rva:#x}, {type_name}): the host unwound it and ours refused: {error:#}"
                            )
                        });
                        assert_eq!(
                            ours, theirs,
                            "`{module}` RUNTIME_FUNCTION {index} {entry:?} (version {}, flags {:#x}, SizeOfProlog {}) at {what} (RVA {rva:#x}), {type_name}: ours (left) and the host's (right) disagree",
                            info.version, info.flags, info.size_of_prolog
                        );
                        if theirs.handler.is_some() {
                            handlers_returned += 1;
                        }
                        probes_compared += 1;
                    }
                }
            }
        }

        let op_kinds = census.len();
        let census_lines: Vec<String> = census
            .iter()
            .map(|(name, count)| format!("  {name}: {count}"))
            .collect();
        let form_lines = |forms: &BTreeMap<&'static str, usize>| -> String {
            forms
                .iter()
                .map(|(name, count)| format!("  {name}: {count}"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        eprintln!(
            "virtual_unwind oracle: {functions} functions ({flagged} with flags, {chained} chained, {version_2} version 2, {frame_registers} with a frame register; {too_far} skipped for reaching past the pattern buffer) across {} modules, {probes_compared} probe comparisons (3 prologue pcs, every byte of the version-2 functions, every recognised epilogue pc of the stride-sampled ones; x 3 handler types), {handlers_returned} of which returned a handler on both sides; {op_kinds} op kinds reached:\n{}",
            REFERENCE_MODULES.len(),
            census_lines.join("\n")
        );
        eprintln!(
            "virtual_unwind oracle (epilogue matcher): {scanned} stride-sampled functions scanned at every byte, {epilogue_pcs} recognised epilogue pcs compared with the host ({rex_pops} popping a REX register); functions per adjustment form:\n{}\nfunctions per terminator form:\n{}",
            form_lines(&adjust_forms),
            form_lines(&terminator_forms)
        );
        eprintln!(
            "virtual_unwind oracle (version 2 on the shipped sample): {version_2} functions probed at every byte, {version_2_pcs} pcs of which {version_2_in_region} inside a described epilogue region, each compared with the host under 3 handler types"
        );
        // Floors, measured 2026-09-18 on this host (Windows 11 26200) over the
        // four System32 images: 6,417 functions (6,111 with flags, 3,020
        // chained, 7 version 2, 71 with a frame register), 49,911 probe
        // comparisons, and 7 op kinds — PUSH_NONVOL 21,791, SAVE_NONVOL
        // 9,517, ALLOC_SMALL 3,550, ALLOC_LARGE 2,834, SAVE_XMM128 160,
        // SET_FPREG 71, EPILOG 7. The function floor sits at half the
        // measurement so that a Windows update that ships smaller images
        // does not fail the gate by itself. The op-kind floor sits AT the
        // measurement: the seven are what the shipped sample reaches, and a
        // sample that stopped reaching one of them is a coverage loss to
        // notice by name, not to absorb. The four this sample does not reach
        // — SAVE_NONVOL_FAR, SAVE_XMM128_FAR and PUSH_MACHFRAME, which these
        // four images do not emit, and SPARE_CODE, which nothing emits — are
        // covered against the host by the fixture cases below (the first
        // three) or refused by the reader by name (the last). SAVE_NONVOL_FAR
        // does ship: three records of `nvcpl.dll`, the only ones in System32
        // (2026-11-06), which `frame_facts_host_oracle.rs` compares by name.
        assert!(
            functions >= 3_200,
            "only {functions} functions were compared; the sample is meant to carry over six thousand"
        );
        assert!(
            op_kinds >= 7,
            "only {op_kinds} op kinds were reached, not the seven the sample is measured to reach: {}",
            census_lines.join("\n")
        );
        // The matcher's per-form floors, measured 2026-09-18 on this host
        // (Windows 11 26200) over the 487 stride-sampled functions, every
        // byte of each: 2,893 recognised epilogue pcs, all agreeing with the
        // host (785 of them popping a REX register). Functions per
        // adjustment form: no adjustment 429, `add rsp, imm8` 311,
        // `add rsp, imm32` 55, `lea rsp, [fp + disp8]` 2. Per terminator:
        // `ret` 391, `jmp rel32` out 128, `ret imm16` 119, `jmp rel8` out 4,
        // `jmp [rip + disp32]` 1, `rex jmp r/m64` 1. (Many of the recognised
        // pcs are not instruction boundaries — a `c3` inside an immediate
        // is a `ret` to the matcher and to the host alike — which is the
        // point: the two are compared at exactly the pcs where the matcher
        // says yes.) Floors at half the measurement rounded down to a round
        // number (so 119 → 50, 128 → 60), or at one where the measurement is
        // one or two. The forms the sample does not reach —
        // `lea rsp, [fp + disp32]`, a `lea` off an r8–r15 frame register
        // (REX.B), and `f2`/`f3` before a return — are fixture-only:
        // measured against the host at every byte in
        // `terminator_fixtures_unwind_as_the_host_unwinds_them`, and named
        // there rather than floored here.
        let floors: &[(&BTreeMap<&'static str, usize>, &str, usize)] = &[
            (&adjust_forms, "no adjustment", 200),
            (&adjust_forms, "add rsp, imm8", 150),
            (&adjust_forms, "add rsp, imm32", 25),
            (&adjust_forms, "lea rsp, [fp + disp8]", 1),
            (&terminator_forms, "ret", 190),
            (&terminator_forms, "ret imm16", 50),
            (&terminator_forms, "jmp rel32 out of the function", 60),
            (&terminator_forms, "jmp rel8 out of the function", 2),
            (&terminator_forms, "jmp [rip + disp32]", 1),
            (&terminator_forms, "rex jmp r/m64", 1),
        ];
        for (forms, name, floor) in floors {
            let measured = forms.get(name).copied().unwrap_or(0);
            assert!(
                measured >= *floor,
                "the epilogue matcher recognised the form `{name}` in {measured} functions, below its floor of {floor}: either the sample changed (say so and re-measure) or the matcher stopped accepting a form the host accepts"
            );
        }
        // Version 2 on the shipped sample, measured 2026-09-18: the seven
        // wintrust.dll functions (46 to 672 bytes) are 1,813 pcs, 35 of them
        // inside a described epilogue region, all agreeing with the host
        // under all three handler types (5,439 comparisons). The floors are
        // the review's: seven entries and five thousand comparisons, and
        // twenty in-region pcs — the number that makes the UWOP_EPILOG
        // reading a measurement on shipped code rather than on fixtures
        // written to the reader's own understanding.
        assert!(
            version_2 >= 7 && version_2_pcs * 3 >= 5_000,
            "{version_2} version-2 functions and {version_2_pcs} pcs (x 3 handler types) were compared; the sample is measured to carry 7 and 1,813 pcs (5,439 comparisons)"
        );
        assert!(
            version_2_in_region >= 20,
            "only {version_2_in_region} version-2 pcs fell inside a described epilogue region; the sample is measured to carry 35"
        );
    }

    // -----------------------------------------------------------------------
    // The fixture cases: a synthetic image the host and the guest share
    // -----------------------------------------------------------------------

    /// A synthetic image: 16 KiB of host buffer that is also mapped at the
    /// same address in the guest, holding the code at [`Synthetic::CODE`],
    /// the `UNWIND_INFO`s from [`Synthetic::INFO`] up, and the
    /// `RUNTIME_FUNCTION`s from [`Synthetic::ENTRIES`] up.
    struct Synthetic {
        base: u64,
        memory: OwnedMemory,
        next_info: u32,
        next_entry: u32,
        stack: u64,
    }

    impl Synthetic {
        const SIZE: usize = 0x4000;
        const CODE: u32 = 0x1000;
        const INFO: u32 = 0x2000;
        const ENTRIES: u32 = 0x3000;

        fn new() -> Self {
            let base = host_buffer(Self::SIZE);
            let mut memory = OwnedMemory::new();
            memory.map(base, Self::SIZE, Permission::ALL).unwrap();
            let stack = shared_stack(&mut memory, base, Self::SIZE as u64);
            Synthetic {
                base,
                memory,
                next_info: Self::INFO,
                next_entry: Self::ENTRIES,
                stack,
            }
        }

        /// Write `bytes` at `rva` on both sides.
        fn put(&mut self, rva: u32, bytes: &[u8]) {
            let address = self.base + u64::from(rva);
            // SAFETY: the synthetic image is a committed buffer of SIZE
            // bytes and every rva here is inside it.
            unsafe {
                assert!(rva as usize + bytes.len() <= Self::SIZE);
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
            }
            self.memory.write(address, bytes).unwrap();
        }

        /// Place an `UNWIND_INFO`, returning its RVA (4-aligned).
        fn info(&mut self, bytes: &[u8]) -> u32 {
            let rva = self.next_info;
            self.put(rva, bytes);
            self.next_info += (bytes.len() as u32).next_multiple_of(4);
            rva
        }

        /// Place a `RUNTIME_FUNCTION`, returning it and its RVA.
        fn entry(&mut self, begin: u32, end: u32, unwind_info: u32) -> (PeRuntimeFunction, u32) {
            let rva = self.next_entry;
            self.put(rva, &fx::runtime_function(begin, end, unwind_info));
            self.next_entry += 12;
            (
                PeRuntimeFunction {
                    begin,
                    end,
                    unwind_info,
                },
                rva,
            )
        }

        fn rsp(&self) -> u64 {
            self.stack + RSP_OFFSET
        }

        /// Make the image a PE32+ module to both sides: a minimal header
        /// at RVA 0 whose exception directory names the entries placed so
        /// far (they must have been placed in `begin` order), and the same
        /// entries registered with the host as a dynamic function table.
        /// After this, a `jmp rel` in an epilogue is decided by a table
        /// lookup on both sides rather than by "no entry".
        fn make_module(&mut self) {
            let count = (self.next_entry - Self::ENTRIES) / 12;
            let mut header = vec![0u8; 0x200];
            header[0..2].copy_from_slice(&0x5a4du16.to_le_bytes());
            header[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
            header[0x40..0x44].copy_from_slice(&0x0000_4550u32.to_le_bytes());
            // IMAGE_FILE_HEADER.Machine: AMD64, as a loaded x64 image carries
            // it — the exception readers read `.pdata` for no other machine.
            header[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
            let optional = 0x58;
            header[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
            header[optional + 0x38..optional + 0x3c]
                .copy_from_slice(&(Self::SIZE as u32).to_le_bytes());
            // SizeOfHeaders: the header page, which mapped_headers holds the
            // optional header and its directory slots inside (task-7 fix round, L3).
            header[optional + 0x3c..optional + 0x40].copy_from_slice(&0x200u32.to_le_bytes());
            header[optional + 0x6c..optional + 0x70].copy_from_slice(&16u32.to_le_bytes());
            let slot = optional + 0x70 + 3 * 8;
            header[slot..slot + 4].copy_from_slice(&Self::ENTRIES.to_le_bytes());
            header[slot + 4..slot + 8].copy_from_slice(&(count * 12).to_le_bytes());
            self.put(0, &header);
            // SAFETY: the table lives in a buffer that is never freed, holds
            // `count` twelve-byte entries in begin order, and the base is the
            // buffer's address.
            let registered = unsafe {
                win32::RtlAddFunctionTable(
                    (self.base + u64::from(Self::ENTRIES)) as *const u8,
                    count,
                    self.base,
                )
            };
            assert!(
                registered != 0,
                "RtlAddFunctionTable refused the synthetic image's {count} entries"
            );
        }

        /// Both sides on one probe, for one handler type.
        fn compare(
            &self,
            unwind: win32::RtlVirtualUnwind,
            (entry, entry_rva): (PeRuntimeFunction, u32),
            rva: u32,
            (host_type, guest_type, type_name): (u32, HandlerType, &str),
        ) -> Frame {
            let theirs = host_unwind(
                unwind,
                host_type,
                self.base,
                self.base + u64::from(entry_rva),
                &starting_context(self.base, rva, self.rsp()),
            );
            let ours = guest_unwind(
                &self.memory,
                guest_type,
                self.base,
                &entry,
                &starting_context(self.base, rva, self.rsp()),
            )
            .unwrap_or_else(|error| {
                panic!("fixture {entry:?} at RVA {rva:#x} ({type_name}): the host unwound it and ours refused: {error:#}")
            });
            assert_eq!(
                ours, theirs,
                "fixture {entry:?} at RVA {rva:#x} ({type_name}): ours (left) and the host's (right) disagree"
            );
            theirs
        }
    }

    /// What the pattern buffer holds at `address`: its own address.
    fn slot_at(address: u64) -> u64 {
        address
    }

    /// The canonical function at every offset of its prologue, its body and
    /// its epilogue, against the host — the measurement behind "nothing is
    /// replayed at `begin`", "only the codes the pc has passed at `begin + 1`",
    /// and "an epilogue is recognised by its bytes and emulated forward".
    #[test]
    fn the_canonical_function_unwinds_as_the_host_does_at_every_offset() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let mut image = Synthetic::new();
        image.put(Synthetic::CODE, &canonical::CODE);
        let info = image.info(&canonical::info(0, Trailer::None));
        let entry = image.entry(
            Synthetic::CODE,
            Synthetic::CODE + canonical::CODE.len() as u32,
            info,
        );
        let rsp = image.rsp();
        let start = starting_context(image.base, Synthetic::CODE, rsp);
        let rbp = start.gpr[5];

        for offset in 0..canonical::CODE.len() as u32 {
            for handler_type in HANDLER_TYPES {
                let frame = image.compare(unwind, entry, Synthetic::CODE + offset, handler_type);
                assert_eq!(frame.handler, None, "the fixture declares no handler");
                assert_eq!(frame.language_data, None);
                // Pinned by hand for the three offsets the controller asked
                // about, so that a host that changed would be reported here
                // by name rather than as a silent agreement with a changed
                // unwinder.
                match offset {
                    0 => {
                        // At `begin`: nothing replayed. [Rsp] is the return address.
                        assert_eq!(frame.rip, slot_at(rsp));
                        assert_eq!(frame.gpr[4], rsp + 8);
                        assert_eq!(frame.gpr[5], rbp, "rbp untouched at begin");
                        assert_eq!(frame.establisher_frame, rsp);
                    }
                    1 => {
                        // After `push rbp`: rbp popped, then the return address.
                        assert_eq!(frame.gpr[5], slot_at(rsp));
                        assert_eq!(frame.rip, slot_at(rsp + 8));
                        assert_eq!(frame.gpr[4], rsp + 16);
                        assert_eq!(frame.establisher_frame, rsp);
                    }
                    15 | 16 => {
                        // The prologue is complete (15) and the body (16):
                        // the frame register is established, so the frame
                        // base is rbp - 0x20, rsi is restored from it, and
                        // rsp is rebased there before the pops.
                        let frame_base = rbp - 0x20;
                        assert_eq!(frame.establisher_frame, frame_base);
                        assert_eq!(
                            frame.gpr[6],
                            slot_at(frame_base + 0x28),
                            "rsi from [frame + 0x28]"
                        );
                        assert_eq!(frame.gpr[3], slot_at(frame_base + 0x30), "rbx");
                        assert_eq!(frame.gpr[5], slot_at(frame_base + 0x38), "rbp");
                        assert_eq!(frame.rip, slot_at(frame_base + 0x40));
                        assert_eq!(frame.gpr[4], frame_base + 0x48);
                    }
                    17 => {
                        // The epilogue's first byte: `lea rsp, [rbp + 0x10]`,
                        // two pops, `ret`. The host emulates the bytes
                        // forward — rsi is NOT restored (the prologue codes
                        // are not replayed), rsp comes from rbp, and the
                        // establisher frame is the rsp at the `ret` — the
                        // return address's slot — not rbp - 0x20 (measured
                        // 2026-09-18; the brief had the frame-register base
                        // here, and the host overruled it).
                        let rebased = rbp + 0x10;
                        assert_eq!(
                            frame.gpr[6], start.gpr[6],
                            "rsi untouched in the epilogue path"
                        );
                        assert_eq!(frame.gpr[3], slot_at(rebased), "rbx");
                        assert_eq!(frame.gpr[5], slot_at(rebased + 8), "rbp");
                        assert_eq!(frame.rip, slot_at(rebased + 16));
                        assert_eq!(frame.gpr[4], rebased + 24);
                        assert_eq!(frame.establisher_frame, rebased + 16);
                    }
                    21 => {
                        // `pop rbx; pop rbp; ret` from the current rsp.
                        assert_eq!(frame.gpr[3], slot_at(rsp));
                        assert_eq!(frame.gpr[5], slot_at(rsp + 8));
                        assert_eq!(frame.rip, slot_at(rsp + 16));
                        assert_eq!(frame.gpr[4], rsp + 24);
                        assert_eq!(frame.establisher_frame, rsp + 16);
                    }
                    18..=20 => {
                        // Inside the `lea`: the bytes are not an epilogue,
                        // so the prologue is replayed and the frame is the
                        // frame register's.
                        assert_eq!(frame.establisher_frame, rbp - 0x20);
                        assert_eq!(frame.gpr[6], slot_at(rbp - 0x20 + 0x28));
                    }
                    23 => {
                        // `ret` alone.
                        assert_eq!(frame.rip, slot_at(rsp));
                        assert_eq!(frame.gpr[4], rsp + 8);
                        assert_eq!(frame.establisher_frame, rsp);
                    }
                    _ => {}
                }
            }
        }
        eprintln!(
            "virtual_unwind oracle (canonical fixture): {} program counters x 3 handler types agreed with the host, the epilogue at offset {} among them",
            canonical::CODE.len(),
            canonical::EPILOGUE_OFFSET
        );
    }

    /// A handler and its language-specific data come back for the requested
    /// type only, and the chained fragment answers with the primary's
    /// handler while replaying the primary's prologue over its own frame.
    #[test]
    fn handlers_and_chains_are_answered_as_the_host_answers_them() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let mut image = Synthetic::new();
        image.put(Synthetic::CODE, &canonical::CODE);
        // A second fragment: two nops at 0x1100, chained to the primary.
        let fragment = Synthetic::CODE + 0x100;
        image.put(fragment, &[0x90, 0x90]);
        const LANGUAGE_DATA: &[u8] = &[0x11, 0x22, 0x33, 0x44];

        for flags in [
            fx::UNW_FLAG_EHANDLER,
            fx::UNW_FLAG_UHANDLER,
            fx::UNW_FLAG_EHANDLER | fx::UNW_FLAG_UHANDLER,
        ] {
            let handler_rva = 0x1f00;
            let info = image.info(&canonical::info(
                flags,
                Trailer::Handler(handler_rva, LANGUAGE_DATA),
            ));
            let end = Synthetic::CODE + canonical::CODE.len() as u32;
            let primary = image.entry(Synthetic::CODE, end, info);
            let chain_info = image.info(&fx::unwind_info(
                1,
                fx::UNW_FLAG_CHAININFO,
                0,
                None,
                &[],
                Trailer::Chain(Synthetic::CODE, end, info),
            ));
            let chained = image.entry(fragment, fragment + 2, chain_info);
            let language_data_rva = info + 4 + 6 * 2 + 4;

            for handler_type in HANDLER_TYPES {
                let (host_type, _, type_name) = handler_type;
                let expected = (flags & host_type as u8 != 0).then_some(handler_rva);
                // Every byte of the function: inside the prologue (before
                // SizeOfProlog = 15) the host returns no handler for either
                // type — measured 2026-09-18, the brief did not say so —
                // and on the epilogue path (17 and 21..) none either.
                for offset in 0..canonical::CODE.len() as u32 {
                    let frame =
                        image.compare(unwind, primary, Synthetic::CODE + offset, handler_type);
                    let answered = match offset {
                        0..=14 => None,
                        17 | 21 | 22 | 23 => None,
                        _ => expected,
                    };
                    assert_eq!(
                        frame.handler, answered,
                        "flags {flags:#x}, {type_name}, offset {offset}: the handler is returned only for a requested type the info carries, only past the prologue, and never in an epilogue"
                    );
                    assert_eq!(
                        frame.language_data,
                        answered.map(|_| language_data_rva),
                        "flags {flags:#x}, {type_name}, offset {offset}: HandlerData points just past the handler RVA"
                    );
                }

                // The chained fragment: the parent's whole prologue is
                // replayed. Measured 2026-09-18: the frame base for the
                // parent's SAVE_NONVOL is the *fragment's* establisher
                // frame — rsp, since the fragment's info has no frame
                // register — not the parent's rbp - 0x20 (the first draft
                // of this expectation had the latter and was red against a
                // host that agreed with the unwinder); SET_FPREG then
                // rebases rsp on the parent's frame register for the pops.
                let frame = image.compare(unwind, chained, fragment + 1, handler_type);
                let rsp = image.rsp();
                let rbp = starting_context(image.base, fragment, rsp).gpr[5];
                let rebased = rbp - 0x20;
                assert_eq!(frame.establisher_frame, rsp);
                assert_eq!(
                    frame.gpr[6],
                    slot_at(rsp + 0x28),
                    "rsi from the fragment's frame"
                );
                assert_eq!(
                    frame.gpr[3],
                    slot_at(rebased + 0x30),
                    "rbx from the rebased rsp"
                );
                assert_eq!(frame.rip, slot_at(rebased + 0x40));
                assert_eq!(frame.gpr[4], rebased + 0x48);
                // Measured 2026-09-18: the fragment's own info has no
                // handler flags, and the host answers with the *primary's*
                // handler and language data for the requested type. The
                // brief had the entry's own flags; the host overruled it.
                assert_eq!(
                    frame.handler, expected,
                    "flags {flags:#x}, {type_name}: the chained fragment answers with the primary's handler"
                );
                assert_eq!(frame.language_data, expected.map(|_| language_data_rva));
            }
        }
    }

    /// `PUSH_MACHFRAME` with and without an error code, and the two `_FAR`
    /// save forms, none of which the four shipped images carry at user level:
    /// hand-built, against the host.
    #[test]
    fn machine_frames_and_far_saves_unwind_as_the_host_unwinds_them() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let mut image = Synthetic::new();
        // Four nops: a "handler" whose prologue is nothing but the machine
        // frame the CPU pushed. SizeOfProlog 0, the MACHFRAME code at offset 0.
        image.put(Synthetic::CODE, &[0x90, 0x90, 0x90, 0x90]);
        let rsp = image.rsp();

        for error_code in [false, true] {
            let info = image.info(&fx::unwind_info(
                1,
                0,
                0,
                None,
                &[fx::code(0, fx::UWOP_PUSH_MACHFRAME, u8::from(error_code))],
                Trailer::None,
            ));
            let entry = image.entry(Synthetic::CODE, Synthetic::CODE + 4, info);
            for handler_type in HANDLER_TYPES {
                let frame = image.compare(unwind, entry, Synthetic::CODE + 1, handler_type);
                let skip = if error_code { 8 } else { 0 };
                assert_eq!(frame.rip, slot_at(rsp + skip), "RIP from the frame");
                assert_eq!(frame.gpr[4], slot_at(rsp + skip + 24), "RSP from the frame");
                assert_eq!(frame.establisher_frame, rsp);
            }
        }

        // SAVE_NONVOL_FAR r12 at 0x12340 and SAVE_XMM128_FAR xmm9 at 0x23450
        // above the frame, after a push of rbx at offset 1: `push rbx` is
        // one byte and the saves are pretended at offsets 2 and 3.
        let info = image.info(&fx::unwind_info(
            1,
            0,
            3,
            None,
            &[
                fx::code(3, fx::UWOP_SAVE_XMM128_FAR, 9),
                fx::slot(0x3450),
                fx::slot(0x0002),
                fx::code(2, fx::UWOP_SAVE_NONVOL_FAR, fx::R12),
                fx::slot(0x2340),
                fx::slot(0x0001),
                fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBX),
            ],
            Trailer::None,
        ));
        let entry = image.entry(Synthetic::CODE, Synthetic::CODE + 4, info);
        for handler_type in HANDLER_TYPES {
            let frame = image.compare(unwind, entry, Synthetic::CODE + 3, handler_type);
            assert_eq!(
                frame.gpr[12],
                slot_at(rsp + 0x12340),
                "r12 from the far slot"
            );
            let xmm_at = rsp + 0x23450;
            let expected = u128::from(slot_at(xmm_at)) | (u128::from(slot_at(xmm_at + 8)) << 64);
            assert_eq!(frame.xmm[9], expected, "xmm9 from the far slot");
            assert_eq!(frame.gpr[3], slot_at(rsp));
            assert_eq!(frame.rip, slot_at(rsp + 8));
        }
    }

    /// `RtlVirtualUnwind`'s `ContextPointers` for one frame, the address of
    /// each slot it wrote: `FloatingContext[16]`, then `IntegerContext[16]`.
    /// Everything else of the frame is the host's answer as [`host_unwind`]
    /// gives it with the argument null.
    fn host_context_pointers(
        unwind: win32::RtlVirtualUnwind,
        base: u64,
        entry_address: u64,
        context: &ThreadContext,
    ) -> [u64; 32] {
        let mut host = HostContext::from_thread_context(context);
        let mut handler_data = HANDLER_DATA_SENTINEL;
        let mut establisher_frame = 0u64;
        let mut pointers = [0u64; 32];
        // SAFETY: as in `host_unwind`, and `pointers` is the
        // KNONVOLATILE_CONTEXT_POINTERS the call fills: 32 pointers.
        unsafe {
            unwind(
                0,
                base,
                context.rip,
                entry_address as *const u8,
                host.0.as_mut_ptr(),
                &mut handler_data,
                &mut establisher_frame,
                pointers.as_mut_ptr().cast(),
            );
        }
        pointers
    }

    /// What `frame_facts_host_oracle.rs` rests its value comparison on: the
    /// host restores a `UWOP_SAVE_NONVOL_FAR` register from its slot and
    /// writes no pointer for it, while every other save gets one. If a Windows
    /// update changes this, `frame_check::far_saves_by_value` no longer has a
    /// reason to exist, and this goes red first. `Unwound::restored_from` names
    /// the slot (`ContextPointers`' docs), so the two differ here and nowhere
    /// else; a guest's `ContextPointers` does not (`unwind_host_oracle.rs`).
    #[test]
    fn the_host_writes_no_pointer_for_a_far_integer_save() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let mut image = Synthetic::new();
        let rsp = image.rsp();
        image.put(Synthetic::CODE, &[0x90; 0x20]);
        let info = image.info(&fx::unwind_info(
            1,
            0,
            6,
            None,
            &[
                fx::code(6, fx::UWOP_SAVE_XMM128_FAR, 9),
                fx::slot(0x3450),
                fx::slot(0x0002),
                fx::code(5, fx::UWOP_SAVE_NONVOL_FAR, fx::R12),
                fx::slot(0x2340),
                fx::slot(0x0001),
                fx::code(4, fx::UWOP_SAVE_NONVOL, fx::R13),
                fx::slot(0x10),
                fx::code(3, fx::UWOP_SAVE_XMM128, 8),
                fx::slot(0x10),
                fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBX),
            ],
            Trailer::None,
        ));
        let entry = image.entry(Synthetic::CODE, Synthetic::CODE + 0x20, info);
        let pc = Synthetic::CODE + 8;
        let frame = image.compare(unwind, entry, pc, HANDLER_TYPES[0]);
        assert_eq!(frame.gpr[12], slot_at(rsp + 0x12340), "r12 by value");

        let start = starting_context(image.base, pc, rsp);
        let pointers =
            host_context_pointers(unwind, image.base, image.base + u64::from(entry.1), &start);
        let mut expected = [0u64; 32];
        expected[8] = rsp + 0x100;
        expected[9] = rsp + 0x23450;
        expected[16 + 3] = rsp;
        expected[16 + 13] = rsp + 0x80;
        assert_eq!(
            pointers, expected,
            "the host's pointers: r12 alone, the far integer save, has none"
        );

        let ours = virtual_unwind(
            &image.memory,
            image.base,
            start.rip,
            &entry.0,
            &start,
            HandlerType::None,
        )
        .unwrap();
        assert_eq!(ours.restored_from.integer[12], Some(rsp + 0x12340));
        for (index, pointer) in expected.iter().enumerate().skip(16) {
            if index != 16 + 12 {
                assert_eq!(
                    ours.restored_from.integer[index - 16].unwrap_or(0),
                    *pointer,
                    "integer {}",
                    index - 16
                );
            }
        }
        for (index, pointer) in expected.iter().enumerate().take(16) {
            assert_eq!(
                ours.restored_from.xmm[index].unwrap_or(0),
                *pointer,
                "xmm{index}"
            );
        }
    }

    /// `UWOP_SET_FPREG` in an info whose `FrameRegister` is zero, which a
    /// hand-written `.setframe rax, 0` assembles to (`quartz.dll`,
    /// `mfperfhelper.dll`). Past the code's offset the host takes `Rsp` from
    /// `Rax` less `16 * FrameOffset`, and the establisher frame stays the
    /// incoming `Rsp`, so a `SAVE_NONVOL` reads relative to that.
    #[test]
    fn set_fpreg_with_frame_register_zero_rebases_on_rax_as_the_host_does() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let mut image = Synthetic::new();
        let rsp = image.rsp();
        for (index, frame_offset) in [0u8, 3, 15].into_iter().enumerate() {
            let code = Synthetic::CODE + 0x40 * index as u32;
            image.put(code, &[0x90; 0x20]);
            let mut info = fx::unwind_info(
                1,
                0,
                4,
                None,
                &[
                    fx::code(4, fx::UWOP_SET_FPREG, 0),
                    fx::code(3, fx::UWOP_SAVE_NONVOL, fx::R13),
                    fx::slot(2),
                    fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBX),
                ],
                Trailer::None,
            );
            // `FrameRegister` stays zero; `FrameOffset` is the high nibble.
            info[3] = frame_offset << 4;
            let info = image.info(&info);
            let entry = image.entry(code, code + 0x20, info);
            for pc in code..code + 0x20 {
                for rax in [rsp, rsp + 0x1000, rsp - 0x1000] {
                    let mut start = starting_context(image.base, pc, rsp);
                    start.gpr[0] = rax;
                    let theirs = host_unwind(
                        unwind,
                        0,
                        image.base,
                        image.base + u64::from(entry.1),
                        &start,
                    );
                    let ours = guest_unwind(
                        &image.memory,
                        HandlerType::None,
                        image.base,
                        &entry.0,
                        &start,
                    )
                    .unwrap_or_else(|error| {
                        panic!("offset {frame_offset}, pc {pc:#x}: ours refused: {error:#}")
                    });
                    assert_eq!(ours, theirs, "offset {frame_offset}, pc {pc:#x}");
                    assert_eq!(theirs.establisher_frame, rsp, "the incoming Rsp");
                    if pc >= code + 4 {
                        let base = rax - 16 * u64::from(frame_offset);
                        assert_eq!(theirs.gpr[3], slot_at(base), "rbx off the rebased Rsp");
                        assert_eq!(theirs.gpr[13], slot_at(rsp + 16), "r13 off the frame");
                        assert_eq!(theirs.rip, slot_at(base + 8));
                    }
                }
            }
        }
    }

    /// One function of a `push rbx` prologue with the bytes under test at
    /// `begin + 0x10`, and a second function right after it, so a jump can
    /// land on each kind of target.
    fn matcher_image(next: u32) -> (Synthetic, (PeRuntimeFunction, u32), u32) {
        let mut image = Synthetic::new();
        let function = Synthetic::CODE;
        image.put(function, &[0x53]);
        image.put(next, &[0xc3]);
        let info = image.info(&fx::unwind_info(
            1,
            0,
            1,
            None,
            &[fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBX)],
            Trailer::None,
        ));
        let next_info = image.info(&fx::unwind_info(1, 0, 0, None, &[], Trailer::None));
        let entry = image.entry(function, function + 0x40, info);
        image.entry(next, next + 0x10, next_info);
        image.make_module();
        (image, entry, function + 0x10)
    }

    /// The `f2` before a jump, on its own, with its decision and its target
    /// pinned. An older PlayReady build exposed this case; on the current
    /// host the owned native fixture below carries it instead. The prefix counts in the
    /// instruction's length, so at each distance around the function's edges
    /// `f2 eb` and `f2 e9` decide one byte earlier than the bare jump does.
    #[test]
    fn a_bnd_jump_is_an_epilogue_where_the_bare_jump_is() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let (mut image, entry, pc) = matcher_image(Synthetic::CODE + 0x40);
        let rsp = image.rsp();
        let mut left = [0usize; 2];
        for rel in -0x50i32..0x60 {
            let forms: [(usize, Vec<u8>); 4] = [
                (0, vec![0xf2, 0xeb, rel as i8 as u8]),
                (1, [&[0xf2, 0xe9], &rel.to_le_bytes()[..]].concat()),
                (0, vec![0x5b, 0xf2, 0xeb, rel as i8 as u8]),
                (1, [&[0x5b, 0xf2, 0xe9], &rel.to_le_bytes()[..]].concat()),
            ];
            for (index, (wide, form)) in forms.into_iter().enumerate() {
                let mut bytes = form.clone();
                bytes.resize(12, 0xcc);
                image.put(pc, &bytes);
                let frame = image.compare(unwind, entry, pc, HANDLER_TYPES[0]);
                let length = if wide == 1 { 6 } else { 3 };
                let at = i64::from(pc) + i64::from(index >= 2) + length + i64::from(rel);
                let inside = (i64::from(Synthetic::CODE) + 1..i64::from(Synthetic::CODE) + 0x40)
                    .contains(&at);
                if index < 2 {
                    assert_eq!(
                        frame.rip == slot_at(rsp),
                        !inside,
                        "{form:02x?}: an epilogue exactly when the target leaves the function"
                    );
                    left[wide] += usize::from(!inside);
                } else {
                    // After a `pop rbx`, either path reads rbx from [rsp];
                    // the frames are compared above, by `compare`.
                    assert_eq!(frame.gpr[3], slot_at(rsp), "{form:02x?}");
                }
            }
        }
        assert!(left[0] > 0 && left[1] > 0, "{left:?}");
    }

    /// Unlike the byte-level matcher matrix above, this witness uses an
    /// owned DLL assembled and linked at test time with real .pdata/.xdata.
    /// Body and explicit epilogue instruction PCs are never matcher-filtered.
    /// Their starting states follow the owned push/sub/add/pop by hand; the
    /// end state always restores RBX from entry-8 and returns through entry.
    #[test]
    fn owned_native_bnd_epilogue_unwinds_as_the_host_does() {
        let Some(built) = super::bnd_epilogue::build("RDEX_REQUIRE_VIRTUAL_UNWIND_ORACLE") else {
            return;
        };
        let image = PeImage::load(&built.bytes()).expect("owned BND image");
        let (index, entry) = super::bnd_epilogue::entry(&image);
        let path = built.dll.to_string_lossy();
        let host_base = host_module(&path);
        let (mut memory, guest_base) = guest_memory(&path, "owned BND fixture");
        super::bnd_epilogue::check_layout(&memory, guest_base, &entry);
        let stack = shared_stack(&mut memory, guest_base, image.size_of_image());
        let entry_rsp = stack + (STACK_SIZE / 2) as u64;
        let pdata = image.data_directory_rva(3).expect("owned .pdata");
        let entry_address = host_base + u64::from(pdata) + index as u64 * 12;
        let unwind = rtl_virtual_unwind();
        for &(offset, remaining, popped) in super::bnd_epilogue::PCS {
            let mut context =
                starting_context(guest_base, entry.begin + offset, entry_rsp - remaining);
            if popped {
                context.gpr[3] = slot_at(entry_rsp - 8);
            }
            let mut expected = context.gpr;
            expected[3] = slot_at(entry_rsp - 8);
            expected[4] = entry_rsp + 8;
            for (host_type, kind, name) in HANDLER_TYPES {
                let mut host_context = context.clone();
                host_context.rip = host_base + u64::from(entry.begin + offset);
                let theirs =
                    host_unwind(unwind, host_type, host_base, entry_address, &host_context);
                let ours = guest_unwind(&memory, kind, guest_base, &entry, &context)
                    .expect("owned BND virtual_unwind");
                assert_eq!(
                    theirs.gpr, expected,
                    "owned BND host registers at +{offset} ({name})"
                );
                assert_eq!(
                    theirs.rip,
                    slot_at(entry_rsp),
                    "owned BND host return address at +{offset}"
                );
                assert_eq!(theirs.xmm, context.xmm);
                // No FrameRegister: the host reports incoming RSP, not the
                // eventual return slot (that epilogue rule needs a frame
                // register). The starting state above was stepped by hand.
                assert_eq!(
                    theirs.establisher_frame,
                    entry_rsp - remaining,
                    "owned BND host establisher at +{offset}"
                );
                assert_eq!(theirs.handler, None);
                assert_eq!(theirs.language_data, None);
                assert_eq!(
                    ours, theirs,
                    "owned native BND at +{offset} ({name}): rdex and host disagree"
                );
            }
        }
        eprintln!(
            "owned native BND virtual_unwind witness: body PCs +5,+6 and epilogue PCs +7,+11,+12 (f2 e9), each x3 handler types agreed with RtlVirtualUnwind; RSP=entry+8, RIP=[entry], RBX=[entry-8]"
        );
    }

    /// Whether the host took the bytes at `pc` as an epilogue, told by the
    /// frame it answered and held to ours. An epilogue returns from
    /// `epilogue_rip`'s slot, and a prologue replay from `replay_rip`'s: the
    /// two are different slots, so the outcome cannot read as both.
    fn taken_as_epilogue(
        image: &mut Synthetic,
        unwind: win32::RtlVirtualUnwind,
        entry: (PeRuntimeFunction, u32),
        pc: u32,
        bytes: &[u8],
        (epilogue_rip, replay_rip): (u64, u64),
    ) -> bool {
        let mut code = bytes.to_vec();
        code.resize(32, 0xcc);
        image.put(pc, &code);
        let frame = image.compare(unwind, entry, pc, HANDLER_TYPES[0]);
        assert!(
            frame.rip == slot_at(epilogue_rip) || frame.rip == slot_at(replay_rip),
            "{bytes:02x?}: the host returned from neither slot: {:#x}",
            frame.rip
        );
        frame.rip == slot_at(epilogue_rip)
    }

    /// `f2` and the terminators after it, each with its verdict, built for an
    /// instruction at `at`: `next` is another function, `inside` this one.
    fn bnd_terminators(at: u32, next: u32, inside: u32) -> Vec<(Vec<u8>, bool)> {
        let rel8 = |length: u32, to: u32| (i64::from(to) - i64::from(at + length)) as i8 as u8;
        let rel32 =
            |length: u32, to: u32| ((i64::from(to) - i64::from(at + length)) as i32).to_le_bytes();
        vec![
            (vec![0xc3], true),
            (vec![0xf2, 0xc3], true),
            (vec![0xf2, 0xc2, 8, 0], true),
            (vec![0xf2, 0xf3, 0xc3], true),
            (vec![0xf2, 0xeb, rel8(3, next)], true),
            ([&[0xf2, 0xe9], &rel32(6, next)[..]].concat(), true),
            (vec![0xf2, 0xff, 0x25, 0, 0, 0, 0], true),
            (vec![0xf2, 0x48, 0xff, 0xe0], true),
            (vec![0xf2, 0x4f, 0xff, 0xe3], true),
            (vec![0xf2, 0xf2, 0xc3], false),
            (vec![0xf2, 0xf3, 0xc2, 8, 0], false),
            (vec![0xf2, 0xeb, rel8(3, inside)], false),
            ([&[0xf2, 0xe9], &rel32(6, inside)[..]].concat(), false),
            (vec![0xf2, 0x41, 0xff, 0xe3], false),
            (vec![0xf2, 0xff, 0xe0], false),
            (vec![0xf3, 0xeb, rel8(3, next)], false),
            (vec![0xf3, 0xff, 0x25, 0, 0, 0, 0], false),
        ]
    }

    /// The stack adjustment the sweep leaves out, before the terminators task
    /// FRAME-FACTS-OUTSIDE added: `add rsp, imm32` with an immediate that
    /// stays on the buffer, with and without a `pop`, and `add rsp, imm8` and
    /// no adjustment beside them. An epilogue returns from above the
    /// adjustment; a replay pops `rbx` and returns from `rsp + 8`.
    #[test]
    fn a_wide_add_rsp_before_a_bnd_terminator_is_judged_as_the_host_judges_it() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let next = Synthetic::CODE + 0x40;
        let (mut image, entry, pc) = matcher_image(next);
        let rsp = image.rsp();
        let wide: u32 = 0x1230;
        let add_imm32 = [&[0x48, 0x81, 0xc4], &wide.to_le_bytes()[..]].concat();
        let heads: [(Vec<u8>, u64); 4] = [
            (add_imm32.clone(), u64::from(wide)),
            ([&add_imm32[..], &[0x5d]].concat(), u64::from(wide) + 8),
            (vec![0x48, 0x83, 0xc4, 0x28], 0x28),
            (vec![], 0),
        ];
        let mut compared = 0usize;
        for (head, adjust) in heads {
            let at = pc + head.len() as u32;
            for (tail, epilogue) in bnd_terminators(at, next, Synthetic::CODE + 0x30) {
                let bytes = [&head[..], &tail[..]].concat();
                let taken = taken_as_epilogue(
                    &mut image,
                    unwind,
                    entry,
                    pc,
                    &bytes,
                    (rsp + adjust, rsp + 8),
                );
                assert_eq!(taken, epilogue, "{bytes:02x?}");
                compared += 1;
            }
        }
        assert_eq!(compared, 68);
    }

    /// The same terminators after `lea rsp, [rbp + disp32]`, the other wide
    /// adjustment, in a function whose frame register is `rbp`.
    #[test]
    fn a_wide_lea_rsp_before_a_bnd_terminator_is_judged_as_the_host_judges_it() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let mut image = Synthetic::new();
        let function = Synthetic::CODE;
        let next = function + 0x40;
        // push rbp (1); mov rbp, rsp (4).
        image.put(function, &[0x55, 0x48, 0x8b, 0xec]);
        image.put(next, &[0xc3]);
        let info = image.info(&fx::unwind_info(
            1,
            0,
            4,
            Some((fx::RBP, 0)),
            &[
                fx::code(4, fx::UWOP_SET_FPREG, 0),
                fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBP),
            ],
            Trailer::None,
        ));
        let next_info = image.info(&fx::unwind_info(1, 0, 0, None, &[], Trailer::None));
        let entry = image.entry(function, next, info);
        image.entry(next, next + 0x10, next_info);
        image.make_module();
        let pc = function + 0x10;
        let rbp = image.rsp() + 2 * REGISTER_SPACING;
        let disp: u32 = 0x1230;
        let lea = [&[0x48, 0x8d, 0xa5], &disp.to_le_bytes()[..]].concat();
        let at = pc + lea.len() as u32;
        for (tail, epilogue) in bnd_terminators(at, next, function + 0x30) {
            let bytes = [&lea[..], &tail[..]].concat();
            let taken = taken_as_epilogue(
                &mut image,
                unwind,
                entry,
                pc,
                &bytes,
                (rbp + u64::from(disp), rbp + 8),
            );
            assert_eq!(taken, epilogue, "{bytes:02x?}");
        }
    }

    /// The sweep leaves out every `REX 81 c4`, so what the host takes as the
    /// wide form's prefix is measured here, with a safe immediate.
    #[test]
    fn only_rex_w_alone_opens_a_wide_add_rsp_as_on_the_host() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let (mut image, entry, pc) = matcher_image(Synthetic::CODE + 0x40);
        let rsp = image.rsp();
        for rex in 0x40u8..=0x4f {
            let bytes = [rex, 0x81, 0xc4, 0x30, 0x12, 0, 0, 0xc3];
            let taken = taken_as_epilogue(
                &mut image,
                unwind,
                entry,
                pc,
                &bytes,
                (rsp + 0x1230, rsp + 8),
            );
            assert_eq!(taken, rex == 0x48, "{bytes:02x?}");
        }
    }

    /// The forms the sweep's default stride steps over, in every normal run:
    /// `f2 ff 25`, `f2 4x ff` under each REX and across the `ff` group, and
    /// the double prefixes.
    #[test]
    fn the_new_indirect_and_double_prefix_forms_are_measured_on_every_run() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let (mut image, entry, pc) = matcher_image(Synthetic::CODE + 0x40);
        let rsp = image.rsp();
        let slots = (rsp, rsp + 8);
        for (bytes, epilogue) in [
            (vec![0xf2, 0xff, 0x25, 0, 0, 0, 0], true),
            (vec![0xf2, 0xff, 0x15, 0, 0, 0, 0], false),
            (vec![0xf2, 0xf3, 0xc3], true),
            (vec![0xf2, 0xf2, 0xc3], false),
            (vec![0xf2, 0xf2, 0xc2, 8, 0], false),
            (vec![0xf2, 0xf2, 0xff, 0x25, 0, 0, 0, 0], false),
            (vec![0xf2, 0xf2, 0xf3, 0xc3], false),
            (vec![0xf3, 0xf2, 0xc3], false),
            (vec![0xf3, 0xf3, 0xc3], false),
        ] {
            let taken = taken_as_epilogue(&mut image, unwind, entry, pc, &bytes, slots);
            assert_eq!(taken, epilogue, "{bytes:02x?}");
        }
        for rex in 0x40u8..=0x4f {
            for modrm in [0xe0u8, 0xe3, 0x20, 0x25, 0x60, 0xa0, 0xd0, 0x28, 0xe8] {
                let bytes = [0xf2, rex, 0xff, modrm, 0, 0, 0, 0];
                let taken = taken_as_epilogue(&mut image, unwind, entry, pc, &bytes, slots);
                let epilogue = rex & 0xf8 == 0x48 && modrm & 0x38 == 0x20;
                assert_eq!(taken, epilogue, "{bytes:02x?}");
            }
        }
    }

    /// The ceiling on the pop scan is where this stops being the host: at 64
    /// `pop`s the frames are one frame, at 65 the host goes on and ours refuses
    /// by name (`MAX_EPILOGUE_POPS`).
    #[test]
    fn a_run_of_pops_is_the_hosts_to_the_ceiling_and_refused_past_it() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let (mut image, entry, pc) = matcher_image(Synthetic::CODE + 0x200);
        let rsp = image.rsp();
        let run = |pops: usize| [vec![0x5bu8; pops], vec![0xc3]].concat();
        image.put(pc, &run(64));
        let frame = image.compare(unwind, entry, pc, HANDLER_TYPES[0]);
        assert_eq!(frame.rip, slot_at(rsp + 64 * 8));

        image.put(pc, &run(65));
        let context = starting_context(image.base, pc, rsp);
        let theirs = host_unwind(
            unwind,
            HANDLER_TYPES[0].0,
            image.base,
            image.base + u64::from(entry.1),
            &context,
        );
        assert_eq!(theirs.rip, slot_at(rsp + 65 * 8), "the host goes on");
        let ours = guest_unwind(
            &image.memory,
            HANDLER_TYPES[0].1,
            image.base,
            &entry.0,
            &context,
        )
        .expect_err("ours refuses");
        assert!(
            format!("{ours:#}").contains("MAX_EPILOGUE_POPS"),
            "{ours:#}"
        );
    }

    /// Every two-byte start of a pc, and every [`MATCHER_SWEEP_STRIDE`]th
    /// three-byte one, against the host under five tails: a sample of what
    /// `epilogue_at` can be asked. All 2^24 three-byte starts agreed on
    /// 2026-11-06; `RDEX_MATCHER_SWEEP_STRIDE=1` runs them again. A wide
    /// `add rsp` is left out, as it walks the host off its stack: the fixtures
    /// above measure that form with a safe immediate, and the forms this stride
    /// steps over, every run.
    #[test]
    fn the_bytes_at_a_pc_decide_an_epilogue_as_the_host_decides() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let (mut image, entry, pc) = matcher_image(Synthetic::CODE + 0x200);
        let rsp = image.rsp();
        let stride: usize = std::env::var("RDEX_MATCHER_SWEEP_STRIDE")
            .ok()
            .and_then(|text| text.parse().ok())
            .unwrap_or(MATCHER_SWEEP_STRIDE);
        let mut compared = 0u64;
        let mut wrong: Vec<String> = Vec::new();
        let starts = (0..1u32 << 16)
            .map(|two| two << 8)
            .chain((0..1u32 << 24).step_by(stride));
        for start in starts {
            let head = [(start >> 16) as u8, (start >> 8) as u8, start as u8];
            for tail in [0x7f, 0x00, 0xc3, 0x25, 0xe0] {
                let mut code = [tail; 16];
                code[..3].copy_from_slice(&head);
                if code
                    .windows(3)
                    .any(|w| w[0] & 0xf0 == 0x40 && w[1] == 0x81 && w[2] == 0xc4)
                {
                    continue;
                }
                image.put(pc, &code);
                let context = starting_context(image.base, pc, rsp);
                let theirs = host_unwind(
                    unwind,
                    HANDLER_TYPES[0].0,
                    image.base,
                    image.base + u64::from(entry.1),
                    &context,
                );
                let ours = guest_unwind(
                    &image.memory,
                    HANDLER_TYPES[0].1,
                    image.base,
                    &entry.0,
                    &context,
                );
                compared += 1;
                if ours.as_ref().ok() != Some(&theirs) {
                    wrong.push(format!("{code:02x?}"));
                }
            }
        }
        eprintln!(
            "virtual_unwind oracle (matcher sweep): {compared} byte sequences at a pc against the host, {} wrong",
            wrong.len()
        );
        assert!(
            wrong.is_empty(),
            "{} byte sequences where ours and the host's differ, the first:\n{}",
            wrong.len(),
            wrong[..wrong.len().min(40)].join("\n")
        );
    }

    /// One three-byte start in this many.
    const MATCHER_SWEEP_STRIDE: usize = 257;

    /// Every branch of the version-1 epilogue matcher, on fixtures the host
    /// and the guest share byte for byte, probed at every byte: the two
    /// adjustment encodings the shipped sample does not reach (`add rsp,
    /// imm32` it does; `lea` with disp32 and `lea` off an r8–r15 frame
    /// register it does not), every terminator (`ret`, `ret imm16`, the
    /// four prefix cells, `jmp rel8`/`rel32` to each kind of target,
    /// `jmp [rip + disp32]`, `rex jmp r/m64`), and the forms the matcher
    /// must **not** accept: a `lea rsp` off a register that is not the
    /// frame register, a `jmp` that stays inside the function or lands in
    /// a fragment of the same function, a chained fragment's `jmp` to its
    /// own beginning, and an indirect `jmp` with a REX that is not REX.W.
    /// The pops of a register the codes never named, the host accepts —
    /// measured here — and so does the matcher.
    ///
    /// The `jmp rel` cases need a function table on both sides: the
    /// synthetic image gets PE headers and its entries are registered
    /// with the host (`Synthetic::make_module`).
    #[test]
    fn terminator_fixtures_unwind_as_the_host_unwinds_them() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let mut image = Synthetic::new();
        let rsp = image.rsp();

        // F1 at 0x1000 (64 bytes): `push rbx`, then a run of `pop rbx` +
        // terminator pairs. Offsets in the comments; `->` is the expected
        // decision.
        //
        // ```text
        // 00: 53                push rbx (code offset 1)
        // 01: 90 90 90
        // 04: 5b                pop rbx
        // 05: e9 rel32          jmp F2 (0x1200)              -> epilogue: another function
        // 0a: 5b
        // 0b: eb rel8           jmp 0x1000 (F1's begin)      -> epilogue: back to begin, not chained
        // 0d: 5b
        // 0e: eb rel8           jmp 0x1001 (inside F1)       -> not an epilogue
        // 10: 5b
        // 11: e9 rel32          jmp F3 (0x1100, F1's fragment) -> not: same primary, not its begin
        // 16: 5b
        // 17: e9 rel32          jmp 0x1300 (no entry)        -> epilogue
        // 1c: 5b
        // 1d: ff 25 disp32      jmp [rip + disp32]           -> epilogue
        // 23: 5b
        // 24: 48 ff e0          rex.w jmp rax                -> epilogue
        // 27: 5b
        // 28: 41 ff e3          jmp r11 (REX.B, not REX.W)   -> not: the host wants 48..4f
        // 2b: 5b
        // 2c: f2 c3             bnd ret                      -> epilogue
        // 2e: 5b
        // 2f: f3 c2 08 00       rep ret 8                    -> NOT an epilogue (f3 only before c3)
        // 33: 5b
        // 34: f2 c2 08 00                                    -> epilogue
        // 38: 5b
        // 39: c2 08 00          ret 8                        -> epilogue
        // 3c: cc cc cc cc
        // ```
        let f1: u32 = Synthetic::CODE;
        let f3: u32 = Synthetic::CODE + 0x100;
        let f2: u32 = Synthetic::CODE + 0x200;
        let rel32 = |from: u32, to: u32| -> [u8; 4] {
            (to as i64 - (from + 5) as i64).to_le_bytes()[..4]
                .try_into()
                .unwrap()
        };
        let rel8 = |from: u32, to: u32| -> u8 { (to as i64 - (from + 2) as i64) as i8 as u8 };
        let mut f1_code: Vec<u8> = vec![0x53, 0x90, 0x90, 0x90, 0x5b, 0xe9];
        f1_code.extend_from_slice(&rel32(f1 + 0x05, f2));
        f1_code.extend_from_slice(&[0x5b, 0xeb, rel8(f1 + 0x0b, f1)]);
        f1_code.extend_from_slice(&[0x5b, 0xeb, rel8(f1 + 0x0e, f1 + 1)]);
        f1_code.extend_from_slice(&[0x5b, 0xe9]);
        f1_code.extend_from_slice(&rel32(f1 + 0x11, f3));
        f1_code.extend_from_slice(&[0x5b, 0xe9]);
        f1_code.extend_from_slice(&rel32(f1 + 0x17, Synthetic::CODE + 0x300));
        f1_code.extend_from_slice(&[0x5b, 0xff, 0x25, 0x10, 0x00, 0x00, 0x00]);
        f1_code.extend_from_slice(&[0x5b, 0x48, 0xff, 0xe0]);
        f1_code.extend_from_slice(&[0x5b, 0x41, 0xff, 0xe3]);
        f1_code.extend_from_slice(&[0x5b, 0xf2, 0xc3]);
        f1_code.extend_from_slice(&[0x5b, 0xf3, 0xc2, 0x08, 0x00]);
        f1_code.extend_from_slice(&[0x5b, 0xf2, 0xc2, 0x08, 0x00]);
        f1_code.extend_from_slice(&[0x5b, 0xc2, 0x08, 0x00]);
        f1_code.extend_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
        assert_eq!(f1_code.len(), 0x40);
        image.put(f1, &f1_code);
        let f1_info = image.info(&fx::unwind_info(
            1,
            0,
            1,
            None,
            &[fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBX)],
            Trailer::None,
        ));

        // F3 at 0x1100 (16 bytes), chained to F1:
        //   00: 90; 01: 5b; 02: eb fc -> its own begin (chained: not an epilogue)
        //   04: 5b; 05: e9 rel32 -> F1's begin (the primary's: an epilogue)
        //   0a: cc ...
        let mut f3_code: Vec<u8> = vec![0x90, 0x5b, 0xeb, rel8(f3 + 2, f3), 0x5b, 0xe9];
        f3_code.extend_from_slice(&rel32(f3 + 5, f1));
        f3_code.extend_from_slice(&[0xcc; 6]);
        image.put(f3, &f3_code);
        let f3_info = image.info(&fx::unwind_info(
            1,
            fx::UNW_FLAG_CHAININFO,
            0,
            None,
            &[],
            Trailer::Chain(f1, f1 + 0x40, f1_info),
        ));
        // F2 at 0x1200: `ret`.
        image.put(f2, &[0xc3]);
        let f2_info = image.info(&fx::unwind_info(1, 0, 0, None, &[], Trailer::None));

        // T1 at 0x1400: `add rsp, imm32` + `ret imm16`.
        //   00: 53 (push rbx, 1); 01: 48 81 ec 28 01 00 00 (sub rsp, 0x128; 8)
        //   08: 90; 09: 48 81 c4 28 01 00 00 (add rsp, 0x128); 10: 5b; 11: c2 08 00; 14: cc ...
        let t1 = Synthetic::CODE + 0x400;
        image.put(
            t1,
            &[
                0x53, 0x48, 0x81, 0xec, 0x28, 0x01, 0x00, 0x00, 0x90, 0x48, 0x81, 0xc4, 0x28, 0x01,
                0x00, 0x00, 0x5b, 0xc2, 0x08, 0x00, 0xcc, 0xcc, 0xcc, 0xcc,
            ],
        );
        let t1_info = image.info(&fx::unwind_info(
            1,
            0,
            8,
            None,
            &[
                fx::code(8, fx::UWOP_ALLOC_LARGE, 0),
                fx::slot(0x128 / 8),
                fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBX),
            ],
            Trailer::None,
        ));

        // T2 at 0x1480: an r13 frame register, `lea rsp, [r13 + disp32]`
        // (REX.B) + `f3 c3`.
        //   00: 41 55 (push r13, 2); 02: 48 81 ec 30 01 00 00 (sub rsp, 0x130; 9)
        //   09: 4c 8d 6c 24 20 (lea r13, [rsp + 0x20]; 14); 0e: 90
        //   0f: 49 8d a5 10 01 00 00 (lea rsp, [r13 + 0x110]); 16: 41 5d (pop r13); 18: f3 c3; 1a: cc cc
        let t2 = Synthetic::CODE + 0x480;
        image.put(
            t2,
            &[
                0x41, 0x55, 0x48, 0x81, 0xec, 0x30, 0x01, 0x00, 0x00, 0x4c, 0x8d, 0x6c, 0x24, 0x20,
                0x90, 0x49, 0x8d, 0xa5, 0x10, 0x01, 0x00, 0x00, 0x41, 0x5d, 0xf3, 0xc3, 0xcc, 0xcc,
            ],
        );
        let t2_info = image.info(&fx::unwind_info(
            1,
            0,
            14,
            Some((fx::R13, 2)),
            &[
                fx::code(14, fx::UWOP_SET_FPREG, 0),
                fx::code(9, fx::UWOP_ALLOC_LARGE, 0),
                fx::slot(0x130 / 8),
                fx::code(2, fx::UWOP_PUSH_NONVOL, fx::R13),
            ],
            Trailer::None,
        ));

        // T3 at 0x1500: an rbp frame register, and `lea rsp, [rbx + 8]` —
        // the wrong register — before `pop rbp; ret`.
        //   00: 55 (push rbp, 1); 01: 48 8b ec (mov rbp, rsp; 4); 04: 90
        //   05: 48 8d 63 08 (lea rsp, [rbx + 8]); 09: 5d; 0a: c3; 0b: cc
        let t3 = Synthetic::CODE + 0x500;
        image.put(
            t3,
            &[
                0x55, 0x48, 0x8b, 0xec, 0x90, 0x48, 0x8d, 0x63, 0x08, 0x5d, 0xc3, 0xcc,
            ],
        );
        let t3_info = image.info(&fx::unwind_info(
            1,
            0,
            4,
            Some((fx::RBP, 0)),
            &[
                fx::code(4, fx::UWOP_SET_FPREG, 0),
                fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBP),
            ],
            Trailer::None,
        ));

        // T4 at 0x1580: `pop rcx; ret` where the codes name only rbx.
        //   00: 53 (push rbx, 1); 01: 90; 02: 59 (pop rcx); 03: c3; 04: cc
        let t4 = Synthetic::CODE + 0x580;
        image.put(t4, &[0x53, 0x90, 0x59, 0xc3, 0xcc]);
        let t4_info = image.info(&fx::unwind_info(
            1,
            0,
            1,
            None,
            &[fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBX)],
            Trailer::None,
        ));

        // T5 at 0x1600: an rbp frame register and `lea rsp, [rbp + disp32]`.
        //   00: 53 (push rbx, 1); 01: 55 (push rbp, 2); 02: 48 81 ec 30 01 00 00 (sub rsp, 0x130; 9)
        //   09: 48 8d 6c 24 20 (lea rbp, [rsp + 0x20]; 14); 0e: 90
        //   0f: 48 8d a5 10 01 00 00 (lea rsp, [rbp + 0x110]); 16: 5d; 17: 5b; 18: c3; 19: cc
        let t5 = Synthetic::CODE + 0x600;
        image.put(
            t5,
            &[
                0x53, 0x55, 0x48, 0x81, 0xec, 0x30, 0x01, 0x00, 0x00, 0x48, 0x8d, 0x6c, 0x24, 0x20,
                0x90, 0x48, 0x8d, 0xa5, 0x10, 0x01, 0x00, 0x00, 0x5d, 0x5b, 0xc3, 0xcc,
            ],
        );
        let t5_info = image.info(&fx::unwind_info(
            1,
            0,
            14,
            Some((fx::RBP, 2)),
            &[
                fx::code(14, fx::UWOP_SET_FPREG, 0),
                fx::code(9, fx::UWOP_ALLOC_LARGE, 0),
                fx::slot(0x130 / 8),
                fx::code(2, fx::UWOP_PUSH_NONVOL, fx::RBP),
                fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBX),
            ],
            Trailer::None,
        ));

        // The entries, in begin order, then the headers and the host's table.
        let entry_f1 = image.entry(f1, f1 + 0x40, f1_info);
        let entry_f3 = image.entry(f3, f3 + 0x10, f3_info);
        let entry_f2 = image.entry(f2, f2 + 1, f2_info);
        let entry_t1 = image.entry(t1, t1 + 0x18, t1_info);
        let entry_t2 = image.entry(t2, t2 + 0x1c, t2_info);
        let entry_t3 = image.entry(t3, t3 + 0x0c, t3_info);
        let entry_t4 = image.entry(t4, t4 + 0x05, t4_info);
        let entry_t5 = image.entry(t5, t5 + 0x1a, t5_info);
        image.make_module();

        // What the matcher says at each pc — the decision the host is then
        // compared against at every byte of every fixture.
        let decision = |entry: &PeRuntimeFunction, offset: u32| -> Option<Epilogue> {
            let info = read_unwind_info(&image.memory, image.base, entry.unwind_info).unwrap();
            let pc = image.base + u64::from(entry.begin) + u64::from(offset);
            epilogue_at(&image.memory, image.base, pc, entry, &info).unwrap()
        };
        let terminator_at = |entry: &PeRuntimeFunction, offset: u32| -> Option<Terminator> {
            match decision(entry, offset) {
                Some(Epilogue::Bytes { terminator, .. }) => Some(terminator),
                _ => None,
            }
        };
        let f2_prefixed = Terminator::PrefixedRet {
            prefix: 0xf2,
            imm16: false,
        };
        // F1's terminator decisions, by the pop that precedes each.
        let expected_f1: [(u32, Option<Terminator>); 12] = [
            (0x04, Some(Terminator::JmpRel32)),
            (0x0a, Some(Terminator::JmpRel8)),
            (0x0d, None),
            (0x10, None),
            (0x16, Some(Terminator::JmpRel32)),
            (0x1c, Some(Terminator::JmpRipRelative)),
            (0x23, Some(Terminator::JmpIndirectRex)),
            (0x27, None),
            (0x2b, Some(f2_prefixed)),
            // `f3 c2`: not a return to the host (measured; the first
            // draft expected the prefix matrix to be symmetric).
            (0x2e, None),
            (
                0x33,
                Some(Terminator::PrefixedRet {
                    prefix: 0xf2,
                    imm16: true,
                }),
            ),
            (0x38, Some(Terminator::RetImm16)),
        ];
        for (offset, expected) in expected_f1 {
            assert_eq!(
                terminator_at(&entry_f1.0, offset),
                expected,
                "F1 at {offset:#x}: the matcher's decision"
            );
        }
        assert_eq!(
            terminator_at(&entry_f3.0, 1),
            None,
            "F3: a chained fragment's jump to its own begin"
        );
        assert_eq!(
            terminator_at(&entry_f3.0, 4),
            Some(Terminator::JmpRel32),
            "F3: a jump to the primary's begin"
        );
        assert_eq!(
            decision(&entry_t1.0, 9),
            Some(Epilogue::Bytes {
                adjust: StackAdjust::Add {
                    imm: 0x128,
                    wide: true
                },
                pops: vec![fx::RBX],
                terminator: Terminator::RetImm16,
            })
        );
        assert_eq!(
            decision(&entry_t2.0, 0x0f),
            Some(Epilogue::Bytes {
                adjust: StackAdjust::Lea {
                    register: fx::R13,
                    disp: 0x110,
                    wide: true
                },
                pops: vec![fx::R13],
                terminator: Terminator::PrefixedRet {
                    prefix: 0xf3,
                    imm16: false
                },
            })
        );
        assert_eq!(
            decision(&entry_t3.0, 5),
            None,
            "T3: a lea off rbx is not an epilogue when rbp is the frame register"
        );
        assert_eq!(terminator_at(&entry_t3.0, 9), Some(Terminator::Ret));
        assert_eq!(
            decision(&entry_t4.0, 2),
            Some(Epilogue::Bytes {
                adjust: StackAdjust::None,
                pops: vec![fx::RCX],
                terminator: Terminator::Ret,
            }),
            "T4: a pop of a register the codes never named"
        );
        assert_eq!(
            decision(&entry_t5.0, 0x0f),
            Some(Epilogue::Bytes {
                adjust: StackAdjust::Lea {
                    register: fx::RBP,
                    disp: 0x110,
                    wide: true
                },
                pops: vec![fx::RBP, fx::RBX],
                terminator: Terminator::Ret,
            })
        );

        // Every byte of every fixture, against the host, under all three
        // handler types — the decisions above are what the host is being
        // asked to confirm, and the hand pins below say what each decision
        // means in registers.
        let mut compared = 0usize;
        for (name, entry) in [
            ("F1", entry_f1),
            ("F3", entry_f3),
            ("F2", entry_f2),
            ("T1", entry_t1),
            ("T2", entry_t2),
            ("T3", entry_t3),
            ("T4", entry_t4),
            ("T5", entry_t5),
        ] {
            for offset in 0..entry.0.end - entry.0.begin {
                for handler_type in HANDLER_TYPES {
                    let frame = image.compare(unwind, entry, entry.0.begin + offset, handler_type);
                    compared += 1;
                    match (name, offset) {
                        // Every epilogue of F1 pops rbx from [rsp] and returns to [rsp + 8].
                        ("F1", 0x04 | 0x0a | 0x16 | 0x1c | 0x23 | 0x2b | 0x33 | 0x38) => {
                            assert_eq!(frame.gpr[3], slot_at(rsp), "{name} at {offset:#x}: rbx");
                            assert_eq!(frame.rip, slot_at(rsp + 8), "{name} at {offset:#x}");
                        }
                        // The four F1 pcs that are not epilogues: the prologue replays,
                        // which for a one-push prologue lands the same registers — so
                        // the terminator byte itself is where the two paths differ.
                        ("F1", 0x0d | 0x10 | 0x27 | 0x2e) => {
                            assert_eq!(
                                frame.gpr[3],
                                slot_at(rsp),
                                "{name} at {offset:#x}: rbx by replay"
                            );
                            assert_eq!(frame.rip, slot_at(rsp + 8), "{name} at {offset:#x}");
                        }
                        // At the terminators themselves: an accepted one returns to [rsp]
                        // with rbx untouched; a rejected one replays the prologue.
                        ("F1", 0x05 | 0x0b | 0x17 | 0x1d | 0x24 | 0x2c | 0x34 | 0x39) => {
                            assert_eq!(
                                frame.rip,
                                slot_at(rsp),
                                "{name} at {offset:#x}: an accepted terminator"
                            );
                            assert_eq!(
                                frame.gpr[3],
                                rsp + REGISTER_SPACING,
                                "{name} at {offset:#x}: rbx untouched"
                            );
                        }
                        ("F1", 0x0e | 0x11 | 0x28 | 0x2f) => {
                            assert_eq!(
                                frame.gpr[3],
                                slot_at(rsp),
                                "{name} at {offset:#x}: a rejected terminator, the prologue replayed"
                            );
                            assert_eq!(frame.rip, slot_at(rsp + 8), "{name} at {offset:#x}");
                        }
                        // T1: `add rsp, 0x128; pop rbx; ret 8` from 9.
                        ("T1", 9) => {
                            assert_eq!(frame.gpr[3], slot_at(rsp + 0x128));
                            assert_eq!(frame.rip, slot_at(rsp + 0x130));
                            assert_eq!(
                                frame.gpr[4],
                                rsp + 0x138,
                                "ret imm16 does not add the immediate"
                            );
                        }
                        // T2: rsp from r13 + 0x110, then pop r13, then `rep ret`.
                        ("T2", 0x0f) => {
                            let r13 = starting_context(image.base, t2, rsp).gpr[13];
                            assert_eq!(frame.gpr[13], slot_at(r13 + 0x110));
                            assert_eq!(frame.rip, slot_at(r13 + 0x118));
                            assert_eq!(
                                frame.establisher_frame,
                                r13 + 0x118,
                                "frame register: the return slot"
                            );
                        }
                        // T3 at 5: NOT an epilogue — the prologue replays from rbp.
                        ("T3", 5) => {
                            let rbp = starting_context(image.base, t3, rsp).gpr[5];
                            assert_eq!(
                                frame.gpr[5],
                                slot_at(rbp),
                                "rbp popped from the rebased rsp"
                            );
                            assert_eq!(frame.rip, slot_at(rbp + 8));
                            assert_eq!(frame.establisher_frame, rbp);
                        }
                        // T4 at 2: the host pops rcx — a register no code named.
                        ("T4", 2) => {
                            assert_eq!(
                                frame.gpr[1],
                                slot_at(rsp),
                                "rcx popped by the epilogue path"
                            );
                            assert_eq!(frame.rip, slot_at(rsp + 8));
                        }
                        // T5: rsp from rbp + 0x110, then rbp, rbx, ret.
                        ("T5", 0x0f) => {
                            let rbp = starting_context(image.base, t5, rsp).gpr[5];
                            assert_eq!(frame.gpr[5], slot_at(rbp + 0x110));
                            assert_eq!(frame.gpr[3], slot_at(rbp + 0x118));
                            assert_eq!(frame.rip, slot_at(rbp + 0x120));
                        }
                        _ => {}
                    }
                }
            }
        }
        eprintln!(
            "virtual_unwind oracle (terminator fixtures): {compared} comparisons over eight fixtures at every byte agreed with the host: add imm32, lea disp32, lea REX.B, ret imm16, the four prefix cells, jmp rel8/rel32 to another function, to no entry, back to begin, into the same function, into a fragment of it and from a fragment to the primary, jmp [rip+disp32], rex.w jmp rax, and the rejected REX.B-only jmp r11, lea off a non-frame register, and the accepted pop of an unnamed register"
        );
    }

    /// Fixture C: three pushes (one of them REX), an allocation, an
    /// epilogue of `add rsp; pop r12; pop rbx; pop rbp; ret`.
    ///
    /// ```text
    ///  0: 55             push rbp          ; code offset 1
    ///  1: 53             push rbx          ; code offset 2
    ///  2: 41 54          push r12          ; code offset 4
    ///  4: 48 83 ec 20    sub  rsp, 0x20    ; code offset 8
    ///  8: 90 90          nop; nop
    /// 10: 48 83 c4 20    add  rsp, 0x20    ; the epilogue: 9 bytes to the end
    /// 14: 41 5c          pop  r12
    /// 16: 5b             pop  rbx
    /// 17: 5d             pop  rbp
    /// 18: c3             ret
    /// 19:
    /// ```
    const FIXTURE_C: [u8; 19] = [
        0x55, 0x53, 0x41, 0x54, 0x48, 0x83, 0xec, 0x20, 0x90, 0x90, 0x48, 0x83, 0xc4, 0x20, 0x41,
        0x5c, 0x5b, 0x5d, 0xc3,
    ];

    fn fixture_c_slots() -> Vec<u16> {
        vec![
            fx::code(8, fx::UWOP_ALLOC_SMALL, 3),
            fx::code(4, fx::UWOP_PUSH_NONVOL, fx::R12),
            fx::code(2, fx::UWOP_PUSH_NONVOL, fx::RBX),
            fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBP),
        ]
    }

    /// A version-2 `UNWIND_INFO` with `UWOP_EPILOG` codes: what the host
    /// does with them, measured at every byte of four fixtures and pinned.
    /// The reading is in the module docs of `rdex::unwind` ("Version 2");
    /// the brief did not have it. `wintrust.dll` ships seven version-2
    /// infos, which is where the encoding was read from; the DLL case
    /// probes them at `begin`, `begin + 1` and `begin + SizeOfProlog`, none
    /// of which is inside an epilogue, so the in-epilogue rule rests on the
    /// fixtures here.
    #[test]
    fn version_two_epilog_codes_are_treated_as_the_host_treats_them() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let mut image = Synthetic::new();
        let rsp = image.rsp();

        // (1) The canonical code with an at-end EPILOG code of size 7 (its
        // epilogue is [17, 24)), over the canonical prologue codes.
        image.put(Synthetic::CODE, &canonical::CODE);
        let mut slots = vec![fx::code(7, fx::UWOP_EPILOG, 1), fx::slot(0)];
        slots.extend(canonical::slots());
        let info = image.info(&fx::unwind_info(
            2,
            0,
            canonical::SIZE_OF_PROLOG,
            Some(canonical::FRAME),
            &slots,
            Trailer::None,
        ));
        let end = Synthetic::CODE + canonical::CODE.len() as u32;
        let entry = image.entry(Synthetic::CODE, end, info);
        let rbp = starting_context(image.base, Synthetic::CODE, rsp).gpr[5];
        for offset in 0..canonical::CODE.len() as u32 {
            for handler_type in HANDLER_TYPES {
                let frame = image.compare(unwind, entry, Synthetic::CODE + offset, handler_type);
                match offset {
                    // Outside the region the prologue replays, exactly as
                    // for version 1 — including at 17 - 1.
                    16 => {
                        assert_eq!(frame.establisher_frame, rbp - 0x20);
                        assert_eq!(frame.gpr[6], slot_at(rbp - 0x20 + 0x28), "rsi restored");
                    }
                    // e = 0: both pops (rbx first, then rbp), from the
                    // incoming rsp — the `lea rsp` at 17 is NOT emulated,
                    // nor is SET_FPREG or the allocation replayed.
                    17 => {
                        assert_eq!(frame.gpr[3], slot_at(rsp), "rbx");
                        assert_eq!(frame.gpr[5], slot_at(rsp + 8), "rbp");
                        assert_eq!(frame.rip, slot_at(rsp + 16));
                        assert_eq!(frame.gpr[4], rsp + 24);
                        assert_eq!(frame.gpr[6], rsp + 3 * REGISTER_SPACING, "rsi untouched");
                        // A frame register: the establisher frame is the
                        // return address's slot.
                        assert_eq!(frame.establisher_frame, rsp + 16);
                    }
                    // e = 1: rbx's pop counts as done; rbp's remains.
                    18 => {
                        assert_eq!(frame.gpr[3], rsp + REGISTER_SPACING, "rbx untouched");
                        assert_eq!(frame.gpr[5], slot_at(rsp), "rbp");
                        assert_eq!(frame.rip, slot_at(rsp + 8));
                        assert_eq!(frame.establisher_frame, rsp + 8);
                    }
                    // e >= 2: only the return address.
                    19..=23 => {
                        assert_eq!(frame.rip, slot_at(rsp));
                        assert_eq!(frame.gpr[4], rsp + 8);
                        assert_eq!(frame.gpr[5], rsp + 2 * REGISTER_SPACING, "rbp untouched");
                        assert_eq!(frame.establisher_frame, rsp);
                    }
                    _ => {}
                }
            }
        }

        // (2) The same info over 24 nops: the bytes are not consulted, so
        // the region is an epilogue by the code alone.
        let nops = [0x90u8; 24];
        let code = Synthetic::CODE + 0x200;
        image.put(code, &nops);
        let entry = image.entry(code, code + 24, info);
        for offset in 0..24u32 {
            for handler_type in HANDLER_TYPES {
                let frame = image.compare(unwind, entry, code + offset, handler_type);
                if offset == 17 {
                    assert_eq!(frame.gpr[3], slot_at(rsp), "rbx popped over nops");
                }
            }
        }

        // (3) Fixture C, with a handler, EPILOG size 9 at the end
        // ([10, 19)): a REX pop counts as two bytes, the handler is not
        // returned inside the region, and without a frame register the
        // establisher frame stays the incoming rsp.
        let code = Synthetic::CODE + 0x400;
        image.put(code, &FIXTURE_C);
        let mut slots = vec![fx::code(9, fx::UWOP_EPILOG, 1), fx::slot(0)];
        slots.extend(fixture_c_slots());
        let info = image.info(&fx::unwind_info(
            2,
            fx::UNW_FLAG_EHANDLER,
            8,
            None,
            &slots,
            Trailer::Handler(0x1f00, &[1, 2, 3, 4]),
        ));
        let entry = image.entry(code, code + 19, info);
        for offset in 0..19u32 {
            for handler_type in HANDLER_TYPES {
                let frame = image.compare(unwind, entry, code + offset, handler_type);
                let (_, guest_type, _) = handler_type;
                let outside = (guest_type == HandlerType::Exception).then_some(0x1f00);
                match offset {
                    8 | 9 => {
                        assert_eq!(frame.handler, outside, "the handler outside the region");
                        assert_eq!(frame.rip, slot_at(rsp + 0x38), "the prologue replayed");
                    }
                    // e = 0: r12, rbx, rbp; the `add rsp` is not emulated.
                    10 => {
                        assert_eq!(frame.handler, None, "no handler inside the region");
                        assert_eq!(frame.gpr[12], slot_at(rsp));
                        assert_eq!(frame.gpr[3], slot_at(rsp + 8));
                        assert_eq!(frame.gpr[5], slot_at(rsp + 16));
                        assert_eq!(frame.rip, slot_at(rsp + 24));
                        assert_eq!(
                            frame.establisher_frame, rsp,
                            "no frame register: incoming rsp"
                        );
                    }
                    // e = 1 and 2: `pop r12` is two bytes, so it is the
                    // one pop counted as done at both.
                    11 | 12 => {
                        assert_eq!(frame.gpr[12], rsp + 5 * REGISTER_SPACING, "r12 untouched");
                        assert_eq!(frame.gpr[3], slot_at(rsp));
                        assert_eq!(frame.gpr[5], slot_at(rsp + 8));
                        assert_eq!(frame.rip, slot_at(rsp + 16));
                    }
                    13 => {
                        assert_eq!(frame.gpr[5], slot_at(rsp));
                        assert_eq!(frame.rip, slot_at(rsp + 8));
                    }
                    14..=18 => {
                        assert_eq!(frame.rip, slot_at(rsp));
                        assert_eq!(frame.establisher_frame, rsp);
                    }
                    _ => {}
                }
            }
        }

        // (4) Fixture C as version 2 with NO EPILOG code: no byte
        // recognition either — `pop r12; pop rbx; pop rbp; ret` at 14 is
        // replayed from the prologue codes.
        let info = image.info(&fx::unwind_info(
            2,
            0,
            8,
            None,
            &fixture_c_slots(),
            Trailer::None,
        ));
        let entry = image.entry(code, code + 19, info);
        for offset in 0..19u32 {
            for handler_type in HANDLER_TYPES {
                let frame = image.compare(unwind, entry, code + offset, handler_type);
                if offset >= 8 {
                    assert_eq!(
                        frame.rip,
                        slot_at(rsp + 0x38),
                        "prologue replayed at {offset}"
                    );
                }
            }
        }

        // (5) Fixture C as version 1 WITH an EPILOG code: a two-slot no-op,
        // and the bytes decide as they always did.
        let mut slots = vec![fx::code(9, fx::UWOP_EPILOG, 1), fx::slot(0)];
        slots.extend(fixture_c_slots());
        let info = image.info(&fx::unwind_info(1, 0, 8, None, &slots, Trailer::None));
        let entry = image.entry(code, code + 19, info);
        for offset in 0..19u32 {
            for handler_type in HANDLER_TYPES {
                let frame = image.compare(unwind, entry, code + offset, handler_type);
                if offset == 14 {
                    assert_eq!(frame.gpr[12], slot_at(rsp), "the byte epilogue at 14");
                    assert_eq!(frame.rip, slot_at(rsp + 0x18));
                }
            }
        }

        // (6) Fixture E: two epilogues, in the encoding wintrust.dll's
        // seven version-2 infos use — one ends the function (the first
        // slot's at-end bit), the other is named by its distance from the
        // end in a following slot — written five ways. Each carries what
        // the host was measured to make of it, as the region every byte
        // falls in (`None` = the prologue replays), and every byte is
        // compared with the host under all three handler types.
        //
        // ```text
        //  0: 55            push rbp        ; code offset 1
        //  1: 53            push rbx        ; code offset 2
        //  2: 48 83 ec 20   sub rsp, 0x20   ; code offset 6
        //  6: 90 90
        //  8: 48 83 c4 20   add rsp, 0x20
        // 12: 5b            pop rbx         ; epilogue 1: [12, 15), size 3
        // 13: 5d            pop rbp
        // 14: c3            ret
        // 15: 90 90 90
        // 18: 48 83 c4 20   add rsp, 0x20
        // 22: 5b            pop rbx         ; epilogue 2: [22, 25), size 3, at the end
        // 23: 5d            pop rbp
        // 24: c3            ret
        // 25: (cc)          int 3, in the padded variant only
        // ```
        const FIXTURE_E: [u8; 25] = [
            0x55, 0x53, 0x48, 0x83, 0xec, 0x20, 0x90, 0x90, 0x48, 0x83, 0xc4, 0x20, 0x5b, 0x5d,
            0xc3, 0x90, 0x90, 0x90, 0x48, 0x83, 0xc4, 0x20, 0x5b, 0x5d, 0xc3,
        ];
        let prologue = [
            fx::code(6, fx::UWOP_ALLOC_SMALL, 3),
            fx::code(2, fx::UWOP_PUSH_NONVOL, fx::RBX),
            fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBP),
        ];
        // A distance slot: op nibble 6, `OpInfo << 8 | CodeOffset`.
        let distance = |bytes: u16| -> u16 { ((bytes >> 8) << 12) | (6 << 8) | (bytes & 0xff) };
        let code = Synthetic::CODE + 0x600;
        for (label, padded, epilog_slots, starts) in [
            (
                "at-end bit, then one distance",
                false,
                vec![fx::code(3, fx::UWOP_EPILOG, 1), fx::slot(distance(13))],
                vec![22, 12],
            ),
            (
                // The second code's at-end bit means nothing, and its
                // size-and-flag slot reads as a distance of 0x103, past
                // the beginning: no second region. Measured.
                "one distance, then a second code with the at-end bit",
                false,
                vec![
                    fx::code(3, fx::UWOP_EPILOG, 0),
                    fx::slot(distance(13)),
                    fx::code(3, fx::UWOP_EPILOG, 1),
                    fx::slot(0),
                ],
                vec![12],
            ),
            (
                // The second code's first slot is a distance of 3 (its
                // CodeOffset), so [22, 25) is described twice.
                "two distances across two codes",
                false,
                vec![
                    fx::code(3, fx::UWOP_EPILOG, 0),
                    fx::slot(distance(13)),
                    fx::code(3, fx::UWOP_EPILOG, 0),
                    fx::slot(distance(3)),
                ],
                vec![12, 22, 22],
            ),
            (
                // wintrust.dll's shape: an int 3 pad, so nothing is at
                // the end and both epilogues are distances. The second
                // code's first slot is a distance of 3 here too — [23, 26)
                // — and it precedes the [22, 25) its operand names, so at
                // 23 the host is at the start of that region, not one byte
                // into the other. Measured.
                "two distances past an int 3 pad",
                true,
                vec![
                    fx::code(3, fx::UWOP_EPILOG, 0),
                    fx::slot(distance(14)),
                    fx::code(3, fx::UWOP_EPILOG, 0),
                    fx::slot(distance(4)),
                ],
                vec![12, 23, 22],
            ),
            (
                // A slot whose op nibble is not 6 ends the list: the
                // distance after it is never read.
                "a distance, a stop slot, another distance",
                false,
                vec![
                    fx::code(3, fx::UWOP_EPILOG, 0),
                    fx::slot(distance(13)),
                    fx::code(3, fx::UWOP_EPILOG, 0),
                    fx::slot(0),
                    fx::code(3, fx::UWOP_EPILOG, 0),
                    fx::slot(distance(3)),
                ],
                vec![12, 22],
            ),
        ] {
            let mut bytes = FIXTURE_E.to_vec();
            if padded {
                bytes.push(0xcc);
            }
            image.put(code, &bytes);
            let mut slots = epilog_slots;
            slots.extend(prologue);
            let info = image.info(&fx::unwind_info(2, 0, 6, None, &slots, Trailer::None));
            let entry = image.entry(code, code + bytes.len() as u32, info);
            let region_at = |offset: u32| -> Option<u32> {
                starts
                    .iter()
                    .find(|&&start| offset >= start && offset - start < 3)
                    .map(|start| offset - start)
            };
            for offset in 0..bytes.len() as u32 {
                for handler_type in HANDLER_TYPES {
                    let frame = image.compare(unwind, entry, code + offset, handler_type);
                    match region_at(offset) {
                        Some(0) => {
                            assert_eq!(frame.gpr[3], slot_at(rsp), "{label}: rbx at {offset}");
                            assert_eq!(frame.gpr[5], slot_at(rsp + 8), "{label}: rbp at {offset}");
                            assert_eq!(frame.rip, slot_at(rsp + 16), "{label}: at {offset}");
                        }
                        Some(1) => {
                            assert_eq!(frame.gpr[5], slot_at(rsp), "{label}: rbp at {offset}");
                            assert_eq!(frame.rip, slot_at(rsp + 8), "{label}: at {offset}");
                        }
                        Some(_) => {
                            assert_eq!(frame.rip, slot_at(rsp), "{label}: at {offset}");
                        }
                        None if offset >= 6 => {
                            assert_eq!(
                                frame.rip,
                                slot_at(rsp + 0x30),
                                "{label}: the prologue replayed at {offset}"
                            );
                        }
                        None => {}
                    }
                }
            }
        }
        // (7) A version-2 CHAINED fragment whose pc is inside its own
        // described region: does the host pop only the fragment's own
        // PUSH_NONVOL codes, or the primary's too? The fragment pushes r12
        // and chains to the canonical primary (rbp, rbx); its epilogue is
        // `pop r12; pop rbx; pop rbp; ret`, 6 bytes at the end.
        //   00: 41 54 (push r12, code offset 2); 02: 90
        //   03: 41 5c (pop r12); 05: 5b; 06: 5d; 07: c3; end 8
        let primary = Synthetic::CODE + 0x800;
        image.put(primary, &canonical::CODE);
        let primary_info = image.info(&canonical::info(0, Trailer::None));
        let fragment = Synthetic::CODE + 0x900;
        image.put(fragment, &[0x41, 0x54, 0x90, 0x41, 0x5c, 0x5b, 0x5d, 0xc3]);
        let fragment_info = image.info(&fx::unwind_info(
            2,
            fx::UNW_FLAG_CHAININFO,
            2,
            None,
            &[
                fx::code(5, fx::UWOP_EPILOG, 1),
                fx::slot(0),
                fx::code(2, fx::UWOP_PUSH_NONVOL, fx::R12),
            ],
            Trailer::Chain(
                primary,
                primary + canonical::CODE.len() as u32,
                primary_info,
            ),
        ));
        let entry = image.entry(fragment, fragment + 8, fragment_info);
        for offset in 0..8u32 {
            for handler_type in HANDLER_TYPES {
                let frame = image.compare(unwind, entry, fragment + offset, handler_type);
                match offset {
                    // Outside the region: the fragment's push, then the
                    // whole primary prologue, replay.
                    2 => {
                        assert_eq!(frame.gpr[12], slot_at(rsp));
                        let rbp = starting_context(image.base, fragment, rsp).gpr[5];
                        assert_eq!(frame.rip, slot_at(rbp - 0x20 + 0x40), "through the chain");
                    }
                    // Inside the region (e = 0): measured 2026-09-18 — the
                    // host pops ONLY the fragment's own code (r12) and
                    // returns; the primary's pushes are not walked.
                    3 => {
                        assert_eq!(frame.gpr[12], slot_at(rsp), "r12, the fragment's own push");
                        assert_eq!(
                            frame.gpr[3],
                            rsp + REGISTER_SPACING,
                            "rbx untouched: the chain is not walked"
                        );
                        assert_eq!(frame.rip, slot_at(rsp + 8));
                    }
                    5..=7 => {
                        assert_eq!(frame.rip, slot_at(rsp), "e >= 2: only the return address");
                    }
                    _ => {}
                }
            }
        }

        eprintln!(
            "virtual_unwind oracle (version-2 fixtures): the canonical code, the same info over nops, fixture C in three infos, fixture E in five, and a chained version-2 fragment agreed with the host at every offset x 3 handler types"
        );
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
