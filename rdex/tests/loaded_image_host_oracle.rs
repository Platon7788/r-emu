//! Which bytes of a loaded module differ from its file mapped at the same
//! base with relocations applied — the host decides (task ARCH-AUDIT-2a0).
//!
//! # The question
//!
//! A dump view that serves an uncaptured module byte from the module's file
//! (task 2a1) is right only where the file and the memory are byte-equal.
//! They are not equal everywhere, because the loader writes into a module
//! after it maps it — and some of those writes land in sections the file
//! calls read-only. Which ranges those are is not argued from memory here:
//! **the host is the oracle.** Every module loaded in a process is compared,
//! byte for byte and section by section, with its own file mapped by
//! [`PeImage::load_at`] at the module's live base, and every difference in a
//! read-only section must fall inside a range that
//! `loader_written_ranges` (`rdex/src/loader_written.rs`) derives from the
//! image's own tables. A difference no range explains fails the test with
//! the module, the section, the RVA and both sides' bytes.
//!
//! # The three processes
//!
//! * **x64: this test process**, widened first so the sample carries every
//!   kind: the oracle's own DLL (`cxx_fixture/src/loaded_image.c`: an IAT, a
//!   delay import resolved by calling through it, static TLS, `/GS`,
//!   `/guard:cf`), its tail copy (below), `mshtml.dll`, `dbghelp.dll`,
//!   `winhttp.dll`, `d3d11.dll`. (`msedge.dll` is not on this host.) This
//!   binary is not built with `/guard:cf`, and in it the loader leaves every
//!   Guard CF pointer as the file has it.
//! * **x64 with Control Flow Guard: a `System32\rundll32.exe` child** whose
//!   `rdex_hold` export (the same DLL) resolves the delay import and loads
//!   the tail copy and the same four DLLs, then waits; read from here.
//! * **x86: a `SysWOW64\rundll32.exe` child**, the same source built by the
//!   x86 `cl.exe`, the four DLLs from `SysWOW64`. Its modules are listed with
//!   `K32EnumProcessModulesEx(LIST_MODULES_ALL)`, so its 64-bit modules
//!   (`ntdll`, `wow64*.dll`) are compared too.
//!
//! # What is read, and how a hole is never zeros
//!
//! The live bytes are read with the module's **own** section table, read
//! out of its live header page, through `ReadProcessMemory` a page at a
//! time: an unreadable page is an error naming the page and the OS error,
//! never zeros. A module whose file cannot be read (the path and the OS
//! error), which `PeImage` will not load at its base, whose live header page
//! cannot be read, whose file is not the one loaded (`SizeOfImage` and
//! `TimeDateStamp` against the live header) or whose section table differs
//! from the file's is **named** with its reason; the test requires that list
//! to be empty.
//!
//! # The tail past the last section, and the slack inside a section
//!
//! No module this host loads has address space between its last section's
//! mapped end and `SizeOfImage`, so the oracle builds one: a copy of its own
//! DLL with `SizeOfImage` raised by two pages, loaded under its own name.
//! A `SectionAlignment` above a page leaves the same kind of range inside a
//! section's extent (`SysWOW64\kernel32.dll`, 64 KiB). What the host maps in
//! both is pinned ([`TAIL_ANSWER`]): reserved, unreadable.
//!
//! # What the host showed (2026-10-13), and what the oracle holds since
//!
//! The first run found read-only bytes no loader table explains — the
//! falsifier the task pre-registered. The controller's ruling: a file byte
//! is never *current*, only inferred, so a dump view's Current purpose takes
//! captured bytes alone; and a captured byte that differs from the
//! relocated file is classified (`classify_differences`): **Explained** by a
//! declared kind, **Data** in a writable section, or **Modified**. This
//! oracle holds the classifier to its own byte comparison over every
//! section, and every `Modified` run to a row of [`EXPECTED_MODIFIED`]
//! (module, section, evidence, writer). A run no row names fails, by name; a
//! row no run matches is printed, not failed.
//!
//! * `.mrdata` sections — `dbghelp` x64 (93 `kernel32` pointers, file
//!   zeros) and x86, `imagehlp` x86, the 64-bit `wow64.dll` of a WoW64
//!   process, all marked read-only (`0x40000040`) in the file, and `ntdll`'s,
//!   marked writable — are a declared kind since fix round 1,
//!   `MutableReadOnly`, by the section's name (see `loader_written.rs`).
//! * The two rows left: `SysWOW64\msvcrt.dll`'s `.idata` slot at
//!   `0xC02B8`, which msvcrt's own code fills with `GuardCheckLongJumpTarget`
//!   between two `VirtualProtect` calls, and `SysWOW64\user32.dll`'s four
//!   forwarder entries in its export address table (in `.text`), which hold
//!   RVAs into the 32-bit `ntdll` live, writer not identified (the shim
//!   engine `AcLayers.dll` is loaded in that child).
//! * A positive control that needs no host behaviour: this test inverts
//!   sixteen bytes of its own fixture's `.rdata` behind `VirtualProtect`,
//!   and the classifier must report exactly that range `Modified`.
//!
//! Gate: `RDEX_REQUIRE_LOADED_IMAGE_ORACLE=1` turns every skip here — not
//! Windows on x86-64, no `cl.exe` for a width — into a failure; `cargo xtask
//! gate` sets it.

mod cxx_fixture;
/// For `skip_unless_windows_x64` only; its dump writer is unused here.
#[allow(unused_imports)]
mod dump_fixture;

/// The strict-mode variable; `cargo xtask gate` sets it.
const STRICT: &str = "RDEX_REQUIRE_LOADED_IMAGE_ORACLE";

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_loaded_image_oracle_needs_a_windows_x86_64_host() {
    assert!(dump_fixture::skip_unless_windows_x64(STRICT));
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod host {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::c_void;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, MutexGuard};

    use rdex::PeImage;
    use rdex::byte_source::{ByteSource as _, Chunk};

    use super::STRICT;
    use crate::cxx_fixture::{self, Target};
    use crate::dump_fixture;

    type Handle = *mut c_void;

    #[allow(non_snake_case)]
    mod ffi {
        use super::Handle;
        use std::ffi::c_void;
        unsafe extern "system" {
            pub fn GetCurrentProcess() -> Handle;
            pub fn GetLastError() -> u32;
            pub fn LoadLibraryW(name: *const u16) -> Handle;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
            pub fn K32EnumProcessModulesEx(
                process: Handle,
                modules: *mut Handle,
                bytes: u32,
                needed: *mut u32,
                filter: u32,
            ) -> i32;
            pub fn K32GetModuleFileNameExW(
                process: Handle,
                module: Handle,
                name: *mut u16,
                len: u32,
            ) -> u32;
            pub fn ReadProcessMemory(
                process: Handle,
                address: *const c_void,
                buffer: *mut u8,
                len: usize,
                read: *mut usize,
            ) -> i32;
            pub fn VirtualQueryEx(
                process: Handle,
                address: *const c_void,
                info: *mut MemoryBasicInformation,
                len: usize,
            ) -> usize;
            pub fn CreateEventW(
                attributes: *mut c_void,
                manual_reset: i32,
                initial: i32,
                name: *const u16,
            ) -> Handle;
            pub fn SetEvent(event: Handle) -> i32;
            pub fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
            pub fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
            pub fn CloseHandle(handle: Handle) -> i32;
            pub fn VirtualProtect(
                address: *const c_void,
                size: usize,
                protect: u32,
                old: *mut u32,
            ) -> i32;
        }

        /// `MEMORY_BASIC_INFORMATION` on x64.
        #[repr(C)]
        #[derive(Default, Debug, Clone, Copy)]
        pub struct MemoryBasicInformation {
            pub base_address: u64,
            pub allocation_base: u64,
            pub allocation_protect: u32,
            pub partition_id: u16,
            pub _pad: u16,
            pub region_size: u64,
            pub state: u32,
            pub protect: u32,
            pub kind: u32,
            pub _pad2: u32,
        }
    }

    /// `LIST_MODULES_ALL`: a WoW64 process's 32-bit and 64-bit modules.
    const LIST_MODULES_ALL: u32 = 3;
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const PROCESS_VM_READ: u32 = 0x0010;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const PAGE_READWRITE: u32 = 0x04;
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_FREE: u32 = 0x1_0000;
    const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

    /// The four system DLLs both processes load to widen the sample.
    const WIDENING: [&str; 4] = ["mshtml.dll", "dbghelp.dll", "winhttp.dll", "d3d11.dll"];

    /// What the host maps between a module's last section and its
    /// `SizeOfImage`, and in a section's extent past its page-rounded size
    /// (the slack a `SectionAlignment` above a page leaves): **reserved inside
    /// the image allocation, not committed, unreadable** (`MEM_RESERVE`,
    /// protection 0, `MEM_IMAGE`; `ReadProcessMemory` fails with 299). Measured
    /// 2026-10-13 on the built tail module in all three processes and on the
    /// six slack ranges of `SysWOW64\kernel32.dll` (64 KiB alignment); no
    /// other module on this host has either.
    const TAIL_ANSWER: TailAnswer = TailAnswer::Reserved;

    /// The loader, the child and this file's own `LoadLibraryW` calls never
    /// run beside each other's measurements.
    static HOST_SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> MutexGuard<'static, ()> {
        HOST_SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn last_error() -> u32 {
        // SAFETY: no arguments.
        unsafe { ffi::GetLastError() }
    }

    // =======================================================================
    // A process, read from outside
    // =======================================================================

    /// A process this test reads: itself, or the WoW64 child.
    struct Process {
        handle: Handle,
        label: &'static str,
    }

    impl Process {
        fn this() -> Process {
            Process {
                // SAFETY: no arguments; the pseudo-handle needs no closing.
                handle: unsafe { ffi::GetCurrentProcess() },
                label: "x64 (this process)",
            }
        }

        /// `len` bytes at `address`, a page at a time, so an unreadable page
        /// is an error naming it and never zeros.
        fn read(&self, address: u64, len: usize) -> Result<Vec<u8>, String> {
            let mut out = vec![0u8; len];
            let mut done = 0usize;
            while done < len {
                let at = address + done as u64;
                let page_end = (at | 0xfff) + 1;
                let n = ((page_end - at) as usize).min(len - done);
                let mut read = 0usize;
                // SAFETY: a host call into a buffer of at least `n` bytes;
                // a failure is reported, never a fault.
                let ok = unsafe {
                    ffi::ReadProcessMemory(
                        self.handle,
                        at as usize as *const c_void,
                        out[done..].as_mut_ptr(),
                        n,
                        &mut read,
                    )
                };
                if ok == 0 || read != n {
                    return Err(format!(
                        "ReadProcessMemory refused {n:#x} bytes at {at:#x} (OS error {})",
                        last_error()
                    ));
                }
                done += n;
            }
            Ok(out)
        }

        fn query(&self, address: u64) -> ffi::MemoryBasicInformation {
            let mut info = ffi::MemoryBasicInformation::default();
            // SAFETY: `VirtualQueryEx` reads page tables into a buffer of
            // the stated size.
            let written = unsafe {
                ffi::VirtualQueryEx(
                    self.handle,
                    address as usize as *const c_void,
                    &mut info,
                    size_of::<ffi::MemoryBasicInformation>(),
                )
            };
            assert!(
                written > 0,
                "VirtualQueryEx refused {address:#x} in {} (OS error {})",
                self.label,
                last_error()
            );
            info
        }

        /// Every module, `(base, path)`.
        fn modules(&self) -> Vec<(u64, String)> {
            let mut handles = vec![std::ptr::null_mut::<c_void>(); 4096];
            let mut needed = 0u32;
            // SAFETY: a host call with a buffer of the stated size.
            let ok = unsafe {
                ffi::K32EnumProcessModulesEx(
                    self.handle,
                    handles.as_mut_ptr(),
                    (handles.len() * size_of::<Handle>()) as u32,
                    &mut needed,
                    LIST_MODULES_ALL,
                )
            };
            assert!(
                ok != 0,
                "K32EnumProcessModulesEx over {} (OS error {})",
                self.label,
                last_error()
            );
            let count = needed as usize / size_of::<Handle>();
            assert!(count <= handles.len(), "more than 4096 modules");
            handles[..count]
                .iter()
                .map(|&module| {
                    let mut buffer = vec![0u16; 4096];
                    // SAFETY: a host call with a buffer of the stated length.
                    let len = unsafe {
                        ffi::K32GetModuleFileNameExW(
                            self.handle,
                            module,
                            buffer.as_mut_ptr(),
                            buffer.len() as u32,
                        )
                    };
                    assert!(
                        len > 0 && (len as usize) < buffer.len(),
                        "K32GetModuleFileNameExW({module:?}) in {} (OS error {})",
                        self.label,
                        last_error()
                    );
                    (
                        module as u64,
                        String::from_utf16_lossy(&buffer[..len as usize]),
                    )
                })
                .collect()
        }
    }

    // =======================================================================
    // The live header, by the module's own section table
    // =======================================================================

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Section {
        name: String,
        rva: u32,
        virtual_size: u32,
        raw_size: u32,
        characteristics: u32,
    }

    struct LiveHeaders {
        /// The optional header is PE32 (`0x10b`).
        is_pe32: bool,
        size_of_image: u32,
        time_date_stamp: u32,
        section_alignment: u32,
        sections: Vec<Section>,
    }

    fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
        Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
    }
    fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
    }

    fn live_headers(process: &Process, base: u64) -> Result<LiveHeaders, String> {
        let page = process.read(base, 0x1000)?;
        let bad = || format!("the header page at {base:#x} is not a PE header");
        let e_lfanew = u32_at(&page, 0x3c).ok_or_else(bad)? as usize;
        let count = u16_at(&page, e_lfanew + 6).ok_or_else(bad)? as usize;
        let time_date_stamp = u32_at(&page, e_lfanew + 8).ok_or_else(bad)?;
        let optional_size = u16_at(&page, e_lfanew + 20).ok_or_else(bad)? as usize;
        let optional = e_lfanew + 24;
        let is_pe32 = u16_at(&page, optional).ok_or_else(bad)? == 0x10b;
        let section_alignment = u32_at(&page, optional + 32).ok_or_else(bad)?;
        let size_of_image = u32_at(&page, optional + 56).ok_or_else(bad)?;
        let table = process.read(base + (optional + optional_size) as u64, count * 40)?;
        let sections = table
            .chunks(40)
            .map(|h| {
                let name_end = h[..8].iter().position(|&b| b == 0).unwrap_or(8);
                Section {
                    name: String::from_utf8_lossy(&h[..name_end]).into_owned(),
                    virtual_size: u32_at(h, 8).unwrap(),
                    rva: u32_at(h, 12).unwrap(),
                    raw_size: u32_at(h, 16).unwrap(),
                    characteristics: u32_at(h, 36).unwrap(),
                }
            })
            .collect();
        Ok(LiveHeaders {
            is_pe32,
            size_of_image,
            time_date_stamp,
            section_alignment,
            sections,
        })
    }

    /// The extent the loader maps for a section (`module_source::loader_extent`).
    fn extent(section: &Section, alignment: u32, size_of_image: u32) -> u32 {
        let declared = if section.virtual_size == 0 {
            section.raw_size
        } else {
            section.virtual_size
        };
        declared
            .checked_next_multiple_of(alignment.max(1))
            .unwrap_or(u32::MAX)
            .min(size_of_image.saturating_sub(section.rva))
    }

    // =======================================================================
    // The comparison
    // =======================================================================

    /// What one kind of loader-written range came to over a process.
    #[derive(Default, Debug)]
    struct KindTally {
        /// Modules declaring at least one range of the kind.
        modules_declaring: BTreeSet<String>,
        /// Modules where at least one of its ranges differed live.
        modules_differing: BTreeSet<String>,
        ranges: usize,
        declared_bytes: u64,
        /// Bytes inside the kind's ranges that differed live.
        differing_bytes: u64,
        /// Ranges whose live bytes all equal the file (an IAT slot never
        /// bound, a delay import never called) — the converse, counted.
        ranges_equal: usize,
    }

    /// What the host maps in a range of the image no section's page-rounded
    /// size covers.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TailAnswer {
        /// Committed, readable, every byte zero.
        CommittedZeros,
        /// Reserved inside the image allocation, not committed: unreadable.
        Reserved,
        /// Free: the image allocation stops at the last section.
        Free,
        /// Anything else, with the state and protection.
        Other { state: u32, protect: u32 },
    }

    struct Tail {
        module: String,
        rva: u32,
        len: u32,
        answer: TailAnswer,
        /// What `PeImage`'s `ByteSource` answers at the range's first byte.
        rdex_chunk: String,
        detail: String,
    }

    #[derive(Default)]
    struct Measured {
        modules: usize,
        sections: usize,
        bytes_compared: u64,
        read_only_bytes: u64,
        writable_bytes: u64,
        writable_differing: u64,
        writable_differing_outside_declared: u64,
        kinds: BTreeMap<&'static str, KindTally>,
        /// `Modified` runs no row of [`EXPECTED_MODIFIED`] names.
        unexplained: Vec<String>,
        /// Runs per row of [`EXPECTED_MODIFIED`] this measurement saw.
        expected_hits: Vec<usize>,
        /// Where the classifier and this oracle's own comparison disagree.
        disagreements: Vec<String>,
        /// Modules, sections or pages not compared, each with its reason.
        omitted: Vec<String>,
        tails: Vec<Tail>,
        /// Section extents past the page-rounded size, inside the image.
        slacks: Vec<Tail>,
        names: BTreeSet<String>,
        /// The header page (task ARCH-AUDIT-2a1, item (d)).
        header: HeaderPage,
    }

    /// What the header page of every compared module held live against its
    /// file (task ARCH-AUDIT-2a1, item (d)): the bytes below `SizeOfHeaders`
    /// that differ, by field, and the bytes past it to the page's end.
    #[derive(Default)]
    struct HeaderPage {
        /// Modules whose header page was read.
        modules: usize,
        /// Of them, mapped at a base other than the file's `ImageBase`.
        relocated: usize,
        /// Runs below `SizeOfHeaders` that differ live from the file:
        /// `(module, relocated, rva, len, field, file bytes, live bytes)`.
        runs: Vec<String>,
        /// Differing header bytes by field name.
        by_field: BTreeMap<String, u64>,
        /// Modules with bytes past `SizeOfHeaders` on the header page.
        past_modules: usize,
        /// Bytes past `SizeOfHeaders` read live, and how many were non-zero.
        past_bytes: u64,
        past_non_zero: u64,
        /// Of the non-zero ones, how many equal the file's byte at the same
        /// file offset (the start of the first section's raw data, often).
        past_equal_file: u64,
        /// Modules whose header page past `SizeOfHeaders` could not be read.
        past_unreadable: Vec<String>,
        /// Bytes of the header page that differ live from `PeImage`'s
        /// mapping of the file at the module's base (which rewrites
        /// `ImageBase` and zeroes empty sections' raw pointers as the host
        /// does), each run named.
        mapped_differing: Vec<String>,
    }

    /// The header field an RVA of the header page lies in, by the optional
    /// header's layout, or `other`.
    fn header_field(rva: usize, e_lfanew: usize, is_pe32: bool) -> String {
        let optional = e_lfanew + 24;
        let named: &[(usize, usize, &str)] = if is_pe32 {
            &[
                (28, 4, "ImageBase"),
                (64, 4, "CheckSum"),
                (16, 4, "AddressOfEntryPoint"),
                (56, 4, "SizeOfImage"),
            ]
        } else {
            &[
                (24, 8, "ImageBase"),
                (64, 4, "CheckSum"),
                (16, 4, "AddressOfEntryPoint"),
                (56, 4, "SizeOfImage"),
            ]
        };
        for &(offset, len, name) in named {
            if optional + offset <= rva && rva < optional + offset + len {
                return name.to_string();
            }
        }
        if rva < e_lfanew {
            "DOS header and stub".to_string()
        } else if rva < optional {
            "file header".to_string()
        } else {
            format!("header byte at {rva:#x}")
        }
    }

    /// Item (d): the module's header page live against its file's first
    /// page. Below `SizeOfHeaders` the loader maps the file's bytes; does it
    /// write any (the relocated module's `ImageBase`)? Past it, to the page's
    /// end: readable, and what does it hold?
    fn measure_header_page(
        process: &Process,
        base: u64,
        file: &[u8],
        image: &PeImage,
        who: &str,
        header: &mut HeaderPage,
    ) {
        let size_of_headers = image.size_of_headers() as usize;
        let page_end = size_of_headers.next_multiple_of(0x1000);
        let live = match process.read(base, page_end) {
            Ok(live) => live,
            Err(error) => {
                header
                    .past_unreadable
                    .push(format!("{who}: the header page: {error}"));
                return;
            }
        };
        header.modules += 1;
        let e_lfanew = u32_at(file, 0x3c).unwrap_or(0) as usize;
        let is_pe32 = u16_at(file, e_lfanew + 24) == Some(0x10b);
        let preferred = if is_pe32 {
            u32_at(file, e_lfanew + 24 + 28).map(u64::from)
        } else {
            file.get(e_lfanew + 48..e_lfanew + 56)
                .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        };
        let relocated = preferred != Some(base);
        if relocated {
            header.relocated += 1;
        }
        let mut at = 0;
        while at < size_of_headers.min(file.len()) {
            if live[at] == file[at] {
                at += 1;
                continue;
            }
            let start = at;
            while at < size_of_headers.min(file.len()) && live[at] != file[at] {
                at += 1;
            }
            let field = header_field(start, e_lfanew, is_pe32);
            *header.by_field.entry(field.clone()).or_default() += (at - start) as u64;
            header.runs.push(format!(
                "{who}: header RVA {start:#x}..{at:#x} ({field}), {}: file {:02x?} live {:02x?}",
                if relocated {
                    "relocated"
                } else {
                    "at its preferred base"
                },
                &file[start..at.min(start + 16)],
                &live[start..at.min(start + 16)]
            ));
        }
        // Against the file as rdex maps it at this base: what a snapshot
        // serves for an uncaptured header page.
        let mapped: Vec<u8> = image
            .image()
            .get(0..page_end)
            .map(|bytes| bytes.into_owned())
            .unwrap_or_default();
        if mapped.len() != page_end {
            header.past_unreadable.push(format!(
                "{who}: PeImage's mapping does not span the header page ({page_end:#x} bytes)"
            ));
            return;
        }
        let mut at = 0;
        while at < page_end {
            if live[at] == mapped[at] {
                at += 1;
                continue;
            }
            let start = at;
            while at < page_end && live[at] != mapped[at] {
                at += 1;
            }
            header.mapped_differing.push(format!(
                "{who}: header page RVA {start:#x}..{at:#x} ({}): mapped file {:02x?} live {:02x?}",
                header_field(start, e_lfanew, is_pe32),
                &mapped[start..at.min(start + 16)],
                &live[start..at.min(start + 16)]
            ));
        }
        if page_end > size_of_headers {
            header.past_modules += 1;
            for (offset, &byte) in live[size_of_headers..].iter().enumerate() {
                header.past_bytes += 1;
                if byte != 0 {
                    header.past_non_zero += 1;
                    if file.get(size_of_headers + offset) == Some(&byte) {
                        header.past_equal_file += 1;
                    }
                }
            }
        }
    }

    // =======================================================================
    // The modifications this host is known to carry
    // =======================================================================

    /// Where in its section an expected modification lies.
    #[derive(Debug, Clone, Copy)]
    enum Within {
        /// Anywhere in the section.
        Section,
        /// Inside the export address table (`AddressOfFunctions`, four bytes
        /// per `NumberOfFunctions`).
        ExportAddressTable,
    }

    /// A read-only range a module's own code, or another component, writes
    /// and no table of the image explains: the classifier must call it
    /// `Modified`, and this row says why that is the truth and not a defect.
    struct ExpectedModified {
        is_64_bit: bool,
        /// The module's file name, lowercase.
        module: &'static str,
        section: &'static str,
        within: Within,
        /// What kind of evidence the row rests on.
        evidence: &'static str,
        /// Who writes it.
        written_by: &'static str,
    }

    /// Every `Modified` run must match a row here, or the oracle fails and
    /// names it. A row no run matches is counted and printed, not failed: a
    /// Windows update or a shim that is not applied removes it (task
    /// ARCH-AUDIT-2a0 fix round 1, the controller's ruling of 2026-10-13).
    const EXPECTED_MODIFIED: &[ExpectedModified] = &[
        ExpectedModified {
            is_64_bit: false,
            module: "msvcrt.dll",
            section: ".idata",
            within: Within::Section,
            evidence: "the file's code (dumpbin /disasm and /rawdata, SysWOW64\\msvcrt.dll at 0x1005EB07): GetModuleHandleW(\"api-ms-win-core-guard-l1-1-0.dll\"), GetProcAddress(\"GuardCheckLongJumpTarget\"), VirtualProtect(0x100C02B8, 4, PAGE_READWRITE), the store, VirtualProtect back; the slot follows the load config's GuardCFCheckFunctionPointer and CastGuard slots and no field names it; measured 2026-10-13: file 00 00 00 00, live KERNELBASE+0x24bcc0",
            written_by: "msvcrt's own initialisation, behind VirtualProtect",
        },
        ExpectedModified {
            is_64_bit: false,
            module: "user32.dll",
            section: ".text",
            within: Within::ExportAddressTable,
            evidence: "the export address table entries of user32's four forwarders (ordinals 1669, 1670, 1676, 1677: DefDlgProcA/W and DefWindowProcA/W, forwarded to NTDLL) hold RVAs into the 32-bit ntdll live instead of the forwarder strings' RVAs; seen in the SysWOW64 rundll32 child, where the shim engine AcLayers.DLL is loaded; the x64 user32 of both x64 processes is not rewritten",
            written_by: "not identified: in a WoW64 process with AcLayers.DLL loaded",
        },
    ];

    /// The export address table's RVA range, from the image's export
    /// directory, or `None` for an image without one.
    fn export_address_table(image: &PeImage) -> Option<std::ops::Range<usize>> {
        let (directory, _) = image.data_directory(0)?;
        let directory = directory as usize;
        let count = image.image().read_u32(directory + 0x14)? as usize;
        let functions = image.image().read_u32(directory + 0x1C)? as usize;
        Some(functions..functions + 4 * count)
    }

    fn base_name(path: &str) -> String {
        path.rsplit('\\')
            .next()
            .unwrap_or(path)
            .to_ascii_lowercase()
    }

    /// The module's file bytes, or the reason they could not be read.
    fn read_file(path: &str) -> Result<Vec<u8>, String> {
        std::fs::read(path).map_err(|error| {
            format!(
                "{path}: {:?}, OS error {:?}: {error}",
                error.kind(),
                error.raw_os_error()
            )
        })
    }

    fn measure(process: &Process) -> Measured {
        let mut measured = Measured {
            expected_hits: vec![0; EXPECTED_MODIFIED.len()],
            ..Measured::default()
        };
        for (base, path) in process.modules() {
            measure_module(process, base, &path, &mut measured);
        }
        measured
    }

    /// The file a module was mapped from. `K32GetModuleFileNameExW` names a
    /// WoW64 process's 32-bit system modules under `System32` (measured: all
    /// 44 of the child's, `C:\WINDOWS\System32\KERNEL32.DLL` among them),
    /// which is the path the 32-bit loader asked for before the file-system
    /// redirector sent it to `SysWOW64`; this process is 64-bit and is not
    /// redirected, so it applies the redirector's rule itself. The identity
    /// check after the load (`SizeOfImage` and `TimeDateStamp` against the
    /// live header) is what says the rule found the right file.
    fn mapped_file(path: &str, is_pe32: bool) -> String {
        let system = r"c:\windows\system32\";
        if is_pe32 && path.len() > system.len() && path[..system.len()].eq_ignore_ascii_case(system)
        {
            format!(r"C:\Windows\SysWOW64\{}", &path[system.len()..])
        } else {
            path.to_string()
        }
    }

    fn measure_module(process: &Process, base: u64, path: &str, measured: &mut Measured) {
        let name = base_name(path);
        let who = format!("{name} at {base:#x} in {}", process.label);
        let live = match live_headers(process, base) {
            Ok(live) => live,
            Err(error) => {
                measured
                    .omitted
                    .push(format!("{who}: the live header was not read: {error}"));
                return;
            }
        };
        let path = &mapped_file(path, live.is_pe32);
        let file = match read_file(path) {
            Ok(file) => file,
            Err(error) => {
                measured
                    .omitted
                    .push(format!("{who}: the file was not read: {error}"));
                return;
            }
        };
        let image = match PeImage::load_at(&file, base) {
            Ok(image) => image,
            Err(error) => {
                measured
                    .omitted
                    .push(format!("{who}: PeImage::load_at refused {path}: {error:#}"));
                return;
            }
        };
        if u64::from(live.size_of_image) != image.size_of_image()
            || live.time_date_stamp != image.time_date_stamp()
        {
            measured.omitted.push(format!(
                "{who}: {path} is not the file that is loaded (SizeOfImage {:#x} vs {:#x}, TimeDateStamp {:#x} vs {:#x})",
                live.size_of_image,
                image.size_of_image(),
                live.time_date_stamp,
                image.time_date_stamp()
            ));
            return;
        }
        let file_sections: Vec<Section> = image
            .sections()
            .iter()
            .map(|s| Section {
                name: s.name.clone(),
                rva: s.rva,
                virtual_size: s.virtual_size,
                raw_size: s.raw_size,
                characteristics: s.characteristics,
            })
            .collect();
        if file_sections != live.sections {
            measured.omitted.push(format!(
                "{who}: the live section table differs from the file's: {:?} vs {:?}",
                live.sections, file_sections
            ));
            return;
        }
        measure_header_page(process, base, &file, &image, &who, &mut measured.header);
        let declared = match rdex::loader_written_ranges_for_oracle(&image) {
            Ok(declared) => declared,
            Err(error) => {
                measured.omitted.push(format!(
                    "{who}: loader_written_ranges refused it: {error:#}"
                ));
                return;
            }
        };
        measured.modules += 1;
        measured.names.insert(name.clone());

        // Live bytes of every section, by the live section table.
        let size = live.size_of_image as usize;
        let mut last_end = 0u32;
        let mut read_sections: Vec<(usize, Vec<u8>)> = Vec::new();
        for (index, section) in live.sections.iter().enumerate() {
            let extent = extent(section, live.section_alignment, live.size_of_image);
            last_end = last_end.max(section.rva.saturating_add(extent));
            // The host commits a section's declared size rounded to a page,
            // not to `SectionAlignment`: with an alignment above a page (the
            // 64 KiB of `SysWOW64\kernel32.dll`) the rest of the extent is
            // slack, measured like the tail.
            let declared = if section.virtual_size == 0 {
                section.raw_size
            } else {
                section.virtual_size
            };
            let len = declared.next_multiple_of(0x1000).min(extent);
            if len < extent {
                measured.slacks.push(unmapped_range(
                    process,
                    &image,
                    base,
                    section.rva + len,
                    extent - len,
                    &who,
                    &format!("section {} past its page-rounded size", section.name),
                ));
            }
            match process.read(base + u64::from(section.rva), len as usize) {
                Ok(bytes) => {
                    measured.sections += 1;
                    read_sections.push((index, bytes));
                }
                Err(error) => measured.omitted.push(format!(
                    "{who}: section {} at RVA {:#x}: {error}",
                    section.name, section.rva
                )),
            }
        }
        // The headers' page past `SizeOfHeaders`, up to the first section,
        // under an alignment above a page.
        let first = live.sections.iter().map(|s| s.rva).min().unwrap_or(0);
        let headers = image.size_of_headers().next_multiple_of(0x1000).min(first);
        if headers < first {
            measured.slacks.push(unmapped_range(
                process,
                &image,
                base,
                headers,
                first - headers,
                &who,
                "the headers past their page-rounded size",
            ));
        }
        let file_bytes = image
            .image()
            .get(0..size)
            .expect("a loaded file holds every byte");

        // The declared ranges: each byte marked with the kinds that cover
        // it, each kind tallied against the oracle's own comparison.
        let mut kind_index: Vec<&'static str> = Vec::new();
        let mut covered = vec![0u64; size];
        let mut live_at: Vec<Option<u8>> = vec![None; size];
        for (index, bytes) in &read_sections {
            let rva = live.sections[*index].rva as usize;
            for (i, &byte) in bytes.iter().enumerate() {
                live_at[rva + i] = Some(byte);
            }
        }
        let differs = |rva: usize| live_at[rva].is_some_and(|live| live != file_bytes[rva]);
        for &(kind, rva, len) in &declared {
            let bit = match kind_index.iter().position(|&k| k == kind) {
                Some(bit) => bit,
                None => {
                    kind_index.push(kind);
                    kind_index.len() - 1
                }
            };
            let tally = measured.kinds.entry(kind).or_default();
            tally.modules_declaring.insert(name.clone());
            tally.ranges += 1;
            tally.declared_bytes += u64::from(len);
            let range = rva as usize..(rva + len) as usize;
            let differing = range.clone().filter(|&b| differs(b)).count() as u64;
            tally.differing_bytes += differing;
            if differing == 0 {
                tally.ranges_equal += 1;
            } else {
                tally.modules_differing.insert(name.clone());
            }
            for byte in range {
                covered[byte] |= 1 << bit;
            }
        }
        let export_address_table = export_address_table(&image);

        // Every section through the classifier, held to this oracle's own
        // byte comparison.
        for (index, bytes) in &read_sections {
            let section = &live.sections[*index];
            let start = section.rva as usize;
            let writable = section.characteristics & IMAGE_SCN_MEM_WRITE != 0;
            let mut own = BTreeSet::new();
            for (i, &byte) in bytes.iter().enumerate() {
                measured.bytes_compared += 1;
                if writable {
                    measured.writable_bytes += 1;
                } else {
                    measured.read_only_bytes += 1;
                }
                if byte != file_bytes[start + i] {
                    own.insert(start + i);
                    if writable {
                        measured.writable_differing += 1;
                        if covered[start + i] == 0 {
                            measured.writable_differing_outside_declared += 1;
                        }
                    }
                }
            }
            let runs = match rdex::classify_differences_for_oracle(&image, base, section.rva, bytes)
            {
                Ok(runs) => runs,
                Err(error) => {
                    measured.omitted.push(format!(
                        "{who}: the classifier refused section {}: {error:#}",
                        section.name
                    ));
                    continue;
                }
            };
            let mut classified = BTreeSet::new();
            for (rva, len, verdict) in runs {
                let range = rva as usize..(rva + len) as usize;
                classified.extend(range.clone());
                let shown = (len as usize).min(32);
                let evidence = format!(
                    "{who}: section {} (characteristics {:#x}) RVA {rva:#x}..{:#x} ({len} bytes): file {:02x?} live {:02x?}",
                    section.name,
                    section.characteristics,
                    rva + len,
                    &file_bytes[range.start..range.start + shown],
                    &bytes[range.start - start..range.start - start + shown]
                );
                let consistent = if let Some(kind) = verdict.strip_prefix("explained: ") {
                    kind_index
                        .iter()
                        .position(|&k| k == kind)
                        .is_some_and(|bit| range.clone().all(|b| covered[b] & (1 << bit) != 0))
                } else {
                    let undeclared = range.clone().all(|b| covered[b] == 0);
                    match verdict.as_str() {
                        "data" => undeclared && writable,
                        "modified" => undeclared && !writable,
                        _ => false,
                    }
                };
                if !consistent {
                    measured.disagreements.push(format!(
                        "the classifier says `{verdict}` where the declared ranges and the section's rights say otherwise: {evidence}"
                    ));
                    continue;
                }
                if verdict != "modified" {
                    continue;
                }
                let row = EXPECTED_MODIFIED.iter().position(|row| {
                    row.is_64_bit == image.is_64_bit()
                        && row.module == name
                        && row.section == section.name
                        && match row.within {
                            Within::Section => true,
                            Within::ExportAddressTable => {
                                export_address_table.as_ref().is_some_and(|eat| {
                                    eat.start <= range.start && range.end <= eat.end
                                })
                            }
                        }
                });
                match row {
                    Some(row) => measured.expected_hits[row] += 1,
                    None => measured.unexplained.push(evidence),
                }
            }
            if classified != own {
                let missed: Vec<_> = own.difference(&classified).take(8).collect();
                let extra: Vec<_> = classified.difference(&own).take(8).collect();
                measured.disagreements.push(format!(
                    "{who}: section {}: the classifier's runs are not the bytes that differ; differing and not reported {missed:#x?}, reported and not differing {extra:#x?}",
                    section.name
                ));
            }
        }

        // The tail past the last section, inside `SizeOfImage`.
        if last_end < live.size_of_image {
            let tail = unmapped_range(
                process,
                &image,
                base,
                last_end,
                live.size_of_image - last_end,
                &who,
                "past the last section",
            );
            measured.tails.push(tail);
        }
    }

    /// What the host maps at `len` bytes at `rva` that no section's
    /// page-rounded size covers.
    fn unmapped_range(
        process: &Process,
        image: &PeImage,
        base: u64,
        rva: u32,
        len: u32,
        who: &str,
        what: &str,
    ) -> Tail {
        let at = base + u64::from(rva);
        let info = process.query(at);
        let read = process.read(at, len as usize);
        let answer = match (info.state, &read) {
            (MEM_COMMIT, Ok(bytes)) if bytes.iter().all(|&b| b == 0) => TailAnswer::CommittedZeros,
            (MEM_RESERVE, Err(_)) => TailAnswer::Reserved,
            (MEM_FREE, Err(_)) => TailAnswer::Free,
            (state, _) => TailAnswer::Other {
                state,
                protect: info.protect,
            },
        };
        Tail {
            module: format!("{who} ({what})"),
            rva,
            len,
            answer,
            rdex_chunk: match image.chunk_at(u64::from(rva), u64::from(len)) {
                Chunk::Unmapped(n) if n == u64::from(len) => "Unmapped".to_string(),
                other => format!("{other:?}"),
            },
            detail: format!(
                "VirtualQueryEx: base {:#x} allocation base {:#x} region {:#x} state {:#x} protect {:#x} type {:#x}; read: {}",
                info.base_address,
                info.allocation_base,
                info.region_size,
                info.state,
                info.protect,
                info.kind,
                match &read {
                    Ok(bytes) => format!(
                        "{} bytes, {} non-zero",
                        bytes.len(),
                        bytes.iter().filter(|&&b| b != 0).count()
                    ),
                    Err(error) => error.clone(),
                }
            ),
        }
    }

    fn print(measured: &Measured, label: &str) {
        eprintln!(
            "{label}: {} modules, {} sections, {} bytes compared ({} read-only, {} writable)",
            measured.modules,
            measured.sections,
            measured.bytes_compared,
            measured.read_only_bytes,
            measured.writable_bytes
        );
        eprintln!(
            "{label}: writable-section bytes differing live: {} of {} ({} outside every declared range)",
            measured.writable_differing,
            measured.writable_bytes,
            measured.writable_differing_outside_declared
        );
        eprintln!(
            "{label}: kind | modules declaring | modules differing | ranges | declared bytes | differing bytes | ranges equal live"
        );
        for (kind, tally) in &measured.kinds {
            eprintln!(
                "{label}: {kind} | {} | {} | {} | {} | {} | {}",
                tally.modules_declaring.len(),
                tally.modules_differing.len(),
                tally.ranges,
                tally.declared_bytes,
                tally.differing_bytes,
                tally.ranges_equal
            );
        }
        for tail in measured.tails.iter().chain(&measured.slacks) {
            eprintln!(
                "{label}: tail of {} RVA {:#x}+{:#x}: {:?} — {}",
                tail.module, tail.rva, tail.len, tail.answer, tail.detail
            );
        }
        let header = &measured.header;
        eprintln!(
            "{label}: header pages: {} read, {} relocated; differing header bytes by field: {:?}; past SizeOfHeaders: {} modules, {} bytes, {} non-zero ({} equal to the file's byte at that offset); unreadable: {:?}",
            header.modules,
            header.relocated,
            header.by_field,
            header.past_modules,
            header.past_bytes,
            header.past_non_zero,
            header.past_equal_file,
            header.past_unreadable
        );
        for run in &header.runs {
            eprintln!("{label}: HEADER {run}");
        }
        for run in &header.mapped_differing {
            eprintln!("{label}: HEADER DIFFERS FROM THE MAPPED FILE {run}");
        }
        for line in &measured.omitted {
            eprintln!("{label}: OMITTED {line}");
        }
        for (row, &hits) in EXPECTED_MODIFIED.iter().zip(&measured.expected_hits) {
            eprintln!(
                "{label}: expected Modified {} {} {}: {hits} runs seen{} (written by: {}; evidence: {})",
                if row.is_64_bit { "x64" } else { "x86" },
                row.module,
                row.section,
                if hits == 0 {
                    ", NOT SEEN on this run"
                } else {
                    ""
                },
                row.written_by,
                row.evidence
            );
        }
        for line in &measured.disagreements {
            eprintln!("{label}: DISAGREEMENT {line}");
        }
        for line in &measured.unexplained {
            eprintln!("{label}: UNEXPLAINED {line}");
        }
    }

    /// The assertions both processes are held to.
    fn hold(measured: &Measured, label: &str, floors: &Floors) {
        print(measured, label);
        assert!(
            measured.omitted.is_empty(),
            "{label}: {} modules, sections or pages were not compared, each named above with its reason:\n{}",
            measured.omitted.len(),
            measured.omitted.join("\n")
        );
        assert!(
            measured.modules >= floors.modules,
            "{label}: {} modules compared, below the floor of {}",
            measured.modules,
            floors.modules
        );
        assert!(
            measured.sections >= floors.sections,
            "{label}: {} sections compared, below the floor of {}",
            measured.sections,
            floors.sections
        );
        assert!(
            measured.bytes_compared >= floors.bytes,
            "{label}: {} bytes compared, below the floor of {}",
            measured.bytes_compared,
            floors.bytes
        );
        for &kind in floors.kinds_seen_differing {
            let differing = measured
                .kinds
                .get(kind)
                .map_or(0, |tally| tally.modules_differing.len());
            assert!(
                differing > 0,
                "{label}: no module's `{kind}` range differed live: the oracle no longer sees that kind written"
            );
        }
        assert!(
            measured.writable_differing > 0,
            "{label}: no writable-section byte differed live, which a running process cannot do"
        );
        for module in floors.modules_required {
            assert!(
                measured.names.contains(*module),
                "{label}: {module} was not among the modules compared"
            );
        }
        assert!(
            !measured.tails.is_empty(),
            "{label}: no module had a tail past its last section — the built tail module was not compared"
        );
        for tail in measured.tails.iter().chain(&measured.slacks) {
            assert_eq!(
                tail.answer, TAIL_ANSWER,
                "{label}: what the host maps in the tail of {} at RVA {:#x}+{:#x} — {}",
                tail.module, tail.rva, tail.len, tail.detail
            );
            assert_eq!(
                tail.rdex_chunk, "Unmapped",
                "{label}: PeImage's ByteSource at the tail of {} at RVA {:#x}+{:#x}, which the host does not map (task ARCH-AUDIT-2a0 fix round 1)",
                tail.module, tail.rva, tail.len
            );
        }
        // Item (d) of task ARCH-AUDIT-2a1, measured 2026-10-16 on this host
        // (144 header pages over the three processes, every module
        // relocated): the loader writes `OptionalHeader.ImageBase` and no
        // other header field, and `PeImage`'s mapping at the module's base
        // already holds the value it writes (`rewrite_mapped_image_base`),
        // so the header is `FileInferred` with no loader-written kind; the
        // page past `SizeOfHeaders` is readable and zero, `ZeroFill`.
        let header = &measured.header;
        assert!(
            header.past_unreadable.is_empty(),
            "{label}: header pages not measured (cap 0): {:?}",
            header.past_unreadable
        );
        assert!(
            header.modules >= floors.modules,
            "{label}: {} header pages measured, below the module floor {}",
            header.modules,
            floors.modules
        );
        assert!(
            header.mapped_differing.is_empty(),
            "{label}: a live header page differs from the file as PeImage maps it at the module's base, so the origin table's FileInferred header is wrong there:\n{}",
            header.mapped_differing.join("\n")
        );
        assert!(
            header.by_field.keys().all(|field| field == "ImageBase"),
            "{label}: the loader wrote a header field other than ImageBase: {:?}",
            header.by_field
        );
        assert!(
            header.relocated == 0 || header.by_field.contains_key("ImageBase"),
            "{label}: {} relocated modules and no ImageBase written: the measurement no longer sees the loader's write",
            header.relocated
        );
        assert_eq!(
            header.past_non_zero, 0,
            "{label}: bytes past SizeOfHeaders on the header page are not zero, which ZeroFill says they are"
        );
        assert!(
            measured.disagreements.is_empty(),
            "{label}: the classifier and this oracle's own comparison disagree in {} places:\n{}",
            measured.disagreements.len(),
            measured.disagreements.join("\n")
        );
        assert!(
            measured.unexplained.is_empty(),
            "{label}: {} runs the classifier calls Modified match no row of EXPECTED_MODIFIED (a read-only range no loader table explains and no known writer accounts for):\n{}",
            measured.unexplained.len(),
            measured.unexplained.join("\n")
        );
    }

    struct Floors {
        modules: usize,
        sections: usize,
        bytes: u64,
        kinds_seen_differing: &'static [&'static str],
        modules_required: &'static [&'static str],
    }

    // =======================================================================
    // The oracle's own DLL, and its tail copy
    // =======================================================================

    /// The loader-written kinds the oracle's own DLL is built to carry.
    const FIXTURE_LINK: &[&str] = &["/DELAYLOAD:version.dll", "version.lib", "delayimp.lib"];

    /// Build the fixture for `target`, or skip (strict: fail).
    fn fixture(target: Target) -> Option<PathBuf> {
        match cxx_fixture::build("loaded_image.c", target.with_flags(&[], FIXTURE_LINK)) {
            Ok(built) => Some(built.dll),
            Err(skip) => {
                skip.require(STRICT);
                None
            }
        }
    }

    /// A copy of `dll` with `SizeOfImage` raised by two pages, under its own
    /// name so the loader maps it beside the original.
    fn tail_copy(dll: &Path, label: &str) -> PathBuf {
        let mut bytes =
            std::fs::read(dll).unwrap_or_else(|error| panic!("reading {}: {error}", dll.display()));
        let e_lfanew = u32_at(&bytes, 0x3c).unwrap() as usize;
        let field = e_lfanew + 24 + 56;
        let size = u32_at(&bytes, field).unwrap();
        bytes[field..field + 4].copy_from_slice(&(size + 0x2000).to_le_bytes());
        let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("loaded_image_oracle");
        std::fs::create_dir_all(&directory)
            .unwrap_or_else(|error| panic!("creating {}: {error}", directory.display()));
        // One name per process, written once: a copy a running process (this
        // one, or a child it started) holds cannot be rewritten, and two legs
        // of this binary share it.
        let path = directory.join(format!(
            "loaded_image_tail_{label}_{}.dll",
            std::process::id()
        ));
        static WRITTEN: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());
        let mut written = WRITTEN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !written.contains(&path) {
            std::fs::write(&path, &bytes)
                .unwrap_or_else(|error| panic!("writing {}: {error}", path.display()));
            written.insert(path.clone());
        }
        path
    }

    fn load(path: &str) -> Handle {
        let name = wide(path);
        // SAFETY: a NUL-terminated wide path.
        let handle = unsafe { ffi::LoadLibraryW(name.as_ptr()) };
        assert!(
            !handle.is_null(),
            "LoadLibraryW({path}) failed: OS error {}",
            last_error()
        );
        handle
    }

    // =======================================================================
    // x64: this process
    // =======================================================================

    #[test]
    fn every_module_of_this_process_differs_from_its_relocated_file_only_where_the_loader_writes() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let Some(dll) = fixture(Target::MSVC_X64) else {
            return;
        };
        let module = load(&dll.display().to_string());
        // SAFETY: a module this process holds and a C string.
        let call = unsafe { ffi::GetProcAddress(module, c"rdex_call_delay".as_ptr().cast()) };
        assert!(!call.is_null(), "the fixture exports rdex_call_delay");
        type Call = unsafe extern "C" fn() -> u32;
        // SAFETY: the fixture's `DWORD rdex_call_delay(void)`.
        let call: Call = unsafe { std::mem::transmute::<*const c_void, Call>(call) };
        // SAFETY: as above.
        assert!(
            unsafe { call() } > 0,
            "GetFileVersionInfoSizeW through the delay import"
        );
        load(&tail_copy(&dll, "x64").display().to_string());
        for name in WIDENING {
            load(&format!(r"C:\Windows\System32\{name}"));
        }
        let measured = measure(&Process::this());
        hold(
            &measured,
            "x64",
            &Floors {
                modules: 40,
                sections: 200,
                bytes: 40_000_000,
                kinds_seen_differing: &[
                    "IAT",
                    "delay IAT",
                    "delay module handle",
                    "SecurityCookie",
                    "TLS index",
                    "DVRT function override rel32",
                    "MutableReadOnly (.mrdata)",
                ],
                modules_required: &[
                    "ntdll.dll",
                    "kernel32.dll",
                    "mshtml.dll",
                    "loaded_image.dll",
                ],
            },
        );
    }

    // =======================================================================
    // The positive control that does not depend on the host
    // =======================================================================

    /// Writes `bytes` at `address` behind `VirtualProtect`, as a patcher
    /// would, and restores the page's protection.
    fn patch(address: u64, bytes: &[u8]) {
        let mut old = 0u32;
        // SAFETY: a page of a module this process holds, made writable for
        // the length written; the protection is restored below.
        let ok = unsafe {
            ffi::VirtualProtect(
                address as usize as *const c_void,
                bytes.len(),
                PAGE_READWRITE,
                &mut old,
            )
        };
        assert!(ok != 0, "VirtualProtect: OS error {}", last_error());
        // SAFETY: the range was just made writable and lies in the module.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), address as usize as *mut u8, bytes.len());
        }
        let mut was = 0u32;
        // SAFETY: as above, back to what it was.
        let ok = unsafe {
            ffi::VirtualProtect(
                address as usize as *const c_void,
                bytes.len(),
                old,
                &mut was,
            )
        };
        assert!(ok != 0, "VirtualProtect back: OS error {}", last_error());
    }

    /// Puts the original bytes back on drop, so a failing assertion leaves
    /// the module as the loader left it for the other legs of this binary.
    struct Restore {
        address: u64,
        original: Vec<u8>,
    }

    impl Drop for Restore {
        fn drop(&mut self) {
            patch(self.address, &self.original);
        }
    }

    /// Sixteen bytes of the fixture's `.rdata`, outside every declared
    /// range, are inverted in this process behind `VirtualProtect`: the
    /// classifier must report exactly that range `Modified`, and nothing
    /// else in the section `Modified`.
    #[test]
    fn a_patch_this_test_makes_to_a_read_only_page_is_reported_modified_exactly() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let Some(dll) = fixture(Target::MSVC_X64) else {
            return;
        };
        let base = load(&dll.display().to_string()) as u64;
        let this = Process::this();
        let file = read_file(&dll.display().to_string()).unwrap();
        let image = PeImage::load_at(&file, base).unwrap();
        let declared = rdex::loader_written_ranges_for_oracle(&image).unwrap();
        let live = live_headers(&this, base).unwrap();
        let rdata = live
            .sections
            .iter()
            .find(|s| s.name == ".rdata")
            .expect("the fixture has .rdata")
            .clone();
        assert_eq!(
            rdata.characteristics & IMAGE_SCN_MEM_WRITE,
            0,
            "the fixture's .rdata is read-only"
        );
        let len = rdata.virtual_size.next_multiple_of(0x1000) as usize;
        let at = (rdata.rva as usize..rdata.rva as usize + len - 16)
            .step_by(16)
            .find(|&at| {
                declared
                    .iter()
                    .all(|&(_, rva, n)| at + 16 <= rva as usize || (rva + n) as usize <= at)
            })
            .expect("sixteen bytes of .rdata no range declares") as u32;
        let address = base + u64::from(at);
        let original = this.read(address, 16).unwrap();
        let inverted: Vec<u8> = original.iter().map(|b| !b).collect();
        patch(address, &inverted);
        let _restore = Restore { address, original };
        let bytes = this.read(base + u64::from(rdata.rva), len).unwrap();
        let runs = rdex::classify_differences_for_oracle(&image, base, rdata.rva, &bytes).unwrap();
        let modified: Vec<_> = runs.iter().filter(|(_, _, v)| v == "modified").collect();
        assert_eq!(
            modified,
            [&(at, 16, "modified".to_string())],
            "the classifier over the fixture's .rdata with RVA {at:#x}+16 inverted; every run: {runs:x?}"
        );
    }

    // =======================================================================
    // x86: a WoW64 child
    // =======================================================================

    /// The child, killed on drop so a failing test leaves nothing behind.
    struct Child {
        child: std::process::Child,
        process: Handle,
        done: Handle,
    }

    impl Drop for Child {
        fn drop(&mut self) {
            // SAFETY: handles this test created.
            unsafe {
                ffi::SetEvent(self.done);
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
            // SAFETY: as above, closed once.
            unsafe {
                ffi::CloseHandle(self.process);
                ffi::CloseHandle(self.done);
            }
        }
    }

    /// One `rundll32.exe` child of `target`'s width, from `system`
    /// (`System32` or `SysWOW64`), held at `rdex_hold` with the oracle's own
    /// DLL, its tail copy and [`WIDENING`] loaded; measured, then released.
    /// `None` when the fixture cannot be built here (strict: a failure).
    fn measure_child(
        target: Target,
        system: &str,
        short: &str,
        label: &'static str,
    ) -> Option<Measured> {
        let dll = fixture(target)?;
        let tail = tail_copy(&dll, short);
        let tag = format!("rdex-loaded-image-{short}-{}", std::process::id());
        let ready_name = format!("{tag}-ready");
        let done_name = format!("{tag}-done");
        let make = |name: &str| {
            let name = wide(name);
            // SAFETY: a NUL-terminated name; manual reset, not signalled.
            let event = unsafe { ffi::CreateEventW(std::ptr::null_mut(), 1, 0, name.as_ptr()) };
            assert!(!event.is_null(), "CreateEventW: OS error {}", last_error());
            event
        };
        let ready = make(&ready_name);
        let done = make(&done_name);
        let mut arguments = vec![ready_name, done_name, tail.display().to_string()];
        arguments.extend(WIDENING.iter().map(|name| format!(r"{system}\{name}")));
        for argument in &arguments {
            assert!(
                !argument.contains(' '),
                "the child splits its line on spaces: {argument}"
            );
        }
        let rundll32 = format!(r"{system}\rundll32.exe");
        let child = std::process::Command::new(&rundll32)
            .arg(format!("{},rdex_hold", dll.display()))
            .args(&arguments)
            .spawn()
            .unwrap_or_else(|error| panic!("starting {rundll32}: {error}"));
        let pid = child.id();
        // SAFETY: a pid this test just started.
        let process = unsafe {
            ffi::OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE,
                0,
                pid,
            )
        };
        assert!(
            !process.is_null(),
            "OpenProcess({pid}): OS error {}",
            last_error()
        );
        let mut child = Child {
            child,
            process,
            done,
        };
        // SAFETY: an event this test created.
        let waited = unsafe { ffi::WaitForSingleObject(ready, 120_000) };
        // SAFETY: as above, closed once.
        unsafe { ffi::CloseHandle(ready) };
        if waited != 0 {
            let status = child.child.try_wait();
            panic!(
                "the {label} child {rundll32} never signalled ready (wait {waited:#x}, child status {status:?}; exit 2..5 is rdex_hold's own refusal)"
            );
        }
        let measured = measure(&Process {
            handle: child.process,
            label,
        });
        drop(child);
        Some(measured)
    }

    #[test]
    fn every_module_of_a_wow64_process_differs_from_its_relocated_file_only_where_the_loader_writes()
     {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let Some(measured) = measure_child(
            Target::MSVC_X86,
            r"C:\Windows\SysWOW64",
            "x86",
            "x86 (WoW64 rundll32 child)",
        ) else {
            return;
        };
        hold(
            &measured,
            "x86",
            &Floors {
                modules: 40,
                sections: 250,
                bytes: 50_000_000,
                kinds_seen_differing: &[
                    "IAT",
                    "delay IAT",
                    "delay module handle",
                    "SecurityCookie",
                    "GuardCFCheckFunctionPointer",
                    "TLS index",
                    "DVRT function override rel32",
                    "MutableReadOnly (.mrdata)",
                ],
                modules_required: &[
                    "ntdll.dll",
                    "wow64.dll",
                    "kernel32.dll",
                    "mshtml.dll",
                    "loaded_image.dll",
                ],
            },
        );
    }

    /// The x64 leg again in a process that enforces Control Flow Guard:
    /// this test binary is not built with `/guard:cf`, so in it the loader
    /// leaves every Guard CF pointer as the file has it (measured: 47 of 47
    /// equal), and `rundll32.exe` is.
    #[test]
    fn every_module_of_a_cfg_process_differs_from_its_relocated_file_only_where_the_loader_writes()
    {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let Some(measured) = measure_child(
            Target::MSVC_X64,
            r"C:\Windows\System32",
            "x64",
            "x64 (rundll32 child)",
        ) else {
            return;
        };
        hold(
            &measured,
            "x64-cfg",
            &Floors {
                modules: 40,
                sections: 250,
                bytes: 50_000_000,
                kinds_seen_differing: &[
                    "IAT",
                    "delay IAT",
                    "delay module handle",
                    "SecurityCookie",
                    "GuardCFCheckFunctionPointer",
                    "GuardCFDispatchFunctionPointer",
                    "TLS index",
                    "DVRT function override rel32",
                    "MutableReadOnly (.mrdata)",
                ],
                modules_required: &[
                    "ntdll.dll",
                    "kernel32.dll",
                    "mshtml.dll",
                    "loaded_image.dll",
                ],
            },
        );
    }
}
