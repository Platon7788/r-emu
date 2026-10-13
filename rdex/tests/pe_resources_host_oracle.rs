//! Hardening wave 4, task 6: `rdex::pe_resources` and the `FindResource` /
//! `LoadResource` / `SizeofResource` / `LockResource` / `FreeResource` shims
//! against the host's **own** resource loader — the `HRSRC` `FindResourceW`
//! returns for a really mapped module, the bytes `LockResource` hands out,
//! and the language it picks when the one asked for is not there.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! The reference on the other side of this comparison is the host machine
//! layer — Windows' loader — and what is being compared is `rdex`'s reading
//! of a PE structure and the shims that answer from it. A red case in this
//! file is a **PE reader or shim** defect; `docs/CLAIMS.md` draws the line,
//! and the only instructions executed here are the forwarding thunk's five.
//!
//! # What is compared, and against what
//!
//! Three things, on the same four `System32` DLLs the other PE oracles use
//! and on fixtures built to carry what those DLLs do not:
//!
//! 1. **The reader.** `read_pe_resources` on the *file* bytes, then
//!    `lookup_resource` for `RT_VERSION` id 1 — which every shipped DLL has —
//!    against `FindResourceW` on the *same module really mapped* by
//!    `LoadLibraryW`. The host's `HRSRC` is the address of the
//!    `IMAGE_RESOURCE_DATA_ENTRY`; it must be `base + entry_rva`, the sixteen
//!    bytes there must be the entry we read, `SizeofResource` must be its
//!    `size`, and the bytes `LockResource(LoadResource(…))` returns must be
//!    the file's bytes at `data_rva`. `RT_MANIFEST` ids 1 and 2 and
//!    `RT_STRING` blocks 1 to 64 are then asked of both sides, and the answer
//!    — found, or `NULL` with which error — must agree **in both directions**;
//!    the printout counts which DLL had which, because that was measured
//!    rather than assumed.
//!
//!    One thing the host does that the file cannot show: on a MUI-split DLL
//!    the loader serves a localisable type from the language-specific
//!    `.mui` companion, and the `HRSRC` lands **outside** the module. That is
//!    not the main file's tree, so a type the host served from outside the
//!    module is counted and printed rather than compared. On this host it is
//!    `winhttp.dll`'s `RT_STRING`, block 7, and nothing else.
//!
//! 2. **The shims.** Each DLL loaded as a [`PeProcess`] and the same eight
//!    calls made through the trampolines, exactly as guest code would. The
//!    `HRSRC` must sit at the same RVA as the host's, the sixteen bytes at it
//!    in guest memory must be the host's sixteen, `LoadResource` must land at
//!    the host's RVA, `LockResource` must return it, the bytes there must be
//!    the host's bytes, and every `NULL` must carry the host's error code.
//!
//! 3. **The language fallback**, which the documentation does not fully
//!    state and this file **measures**. A fixture is built for every set of
//!    languages that can tell two orders apart, mapped by the host with
//!    `LoadLibraryExW`, and asked for every request that matters through
//!    `FindResourceExW` and `FindResourceW`, with the thread's UI language set
//!    to `en-US`, `de-DE` and `ru-RU` in turn; the reader's `lookup_resource`
//!    with the host's `(thread, user)` pair must pick the same entry, and so
//!    must the shim with that pair set on its environment. The order that
//!    came out is on `rdex::pe_resources::language_fallback`; what is worth
//!    knowing is that an explicit language **fails** rather than falling to
//!    the first entry, and that a neutral request consults the thread's
//!    **UI** language and not its locale.
//!
//!    The same fixtures pin string names (found in the wrong case, and
//!    `"#16"` read as the id 16) and the failure codes of every call, both
//!    sides after a `SetLastError(0)`.
//!
//! 4. **The string tables** (wave 6 task 5, item 16). `RT_STRING` blocks
//!    decoded by `rdex::pe_resources::string_table_with` against
//!    `LoadStringW` — every id of every block of every `.mui` under
//!    `System32\en-US`, `ru-RU` and `de-DE` mapped as an image resource
//!    (the strings of an inbox DLL live there since 19H1), unit for unit,
//!    and the four reference modules really loaded, where every block the
//!    host serves from its MUI companion — outside the module — is counted
//!    and named by the rule above rather than compared.
//!
//! # Host requirements
//!
//! **Windows on x86-64.** `RDEX_REQUIRE_PE_RESOURCES_ORACLE=1` turns the skip
//! into a failure, and `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` and this changes nothing about that.
//! `tests/` is a separate crate and is deliberately exempt: asking the host's
//! own loader for its `HRSRC`s is the entire point.

mod host_files;

use std::sync::atomic::{AtomicUsize, Ordering};

mod pe_fixture;

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var("RDEX_REQUIRE_PE_RESOURCES_ORACLE").as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised on a host that
/// genuinely is Windows. Same shape as `RDEX_REQUIRE_PE_EXCEPTION_ORACLE`'s.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_PE_RESOURCES_ORACLE=1 but this host is not Windows on x86-64: the resource comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so its loader cannot be asked for the reference HRSRCs and language picks for rdex::pe_resources"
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
fn the_pe_resources_oracle_needs_a_windows_x86_64_host() {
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

    use std::path::{Path, PathBuf};

    use anyhow::Result;
    use iced_x86::IcedError;
    use iced_x86::code_asm::*;
    use rdex::pe_resources::{
        LANG_ENGLISH_US, RT_MANIFEST, RT_STRING, RT_VERSION, read_pe_resources,
    };
    use rdex::winapi::resources::{
        ERROR_RESOURCE_DATA_NOT_FOUND, ERROR_RESOURCE_NAME_NOT_FOUND, ERROR_RESOURCE_TYPE_NOT_FOUND,
    };
    use rdex::{
        ArgumentType, FunctionExecutor, PeImage, PeProcess, ProcessTrait as _, ResourceId,
        ResourceLanguages, ResourceMiss, lookup_resource,
    };
    use remu64::Permission;
    use remu64::memory::MemoryTrait as _;

    use super::pe_fixture::*;

    /// The modules compared, as `(path, module name)`.
    ///
    /// Mirrors `pe_process_host_oracle.rs::REFERENCE_MODULES` entry for entry,
    /// as `pe_exception_host_oracle.rs` does and for the same reason: so that
    /// `structure_census.rs::PE_SAMPLE` — the union of every PE oracle's list
    /// — does not change when this oracle is added. Loaded with plain
    /// `LoadLibraryW` and never freed: a module handle another test thread
    /// may be probing is not one to release.
    const REFERENCE_MODULES: &[(&str, &str)] = &[
        ("C:\\Windows\\System32\\wintrust.dll", "wintrust.dll"),
        ("C:\\Windows\\System32\\netapi32.dll", "netapi32.dll"),
        ("C:\\Windows\\System32\\winhttp.dll", "winhttp.dll"),
        ("C:\\Windows\\System32\\esent.dll", "esent.dll"),
    ];

    /// The 32-bit modules compared, as `(path, module name)`: the `SysWOW64`
    /// images of `pe_process_host_oracle.rs::WOW64_MODULES`, entry for entry,
    /// and like that list deliberately **not** one `structure_census.rs`
    /// samples — the census samples `System32`. Mapped by the host as image
    /// resources (a 64-bit process cannot `LoadLibraryW` them) and loaded as
    /// 32-bit `PeProcess`es, so the shims' PE32 header path — the optional
    /// header's directories sit sixteen bytes earlier than in PE32+ — is
    /// compared with the host on a real image, not only on a fixture.
    const WOW64_MODULES: &[(&str, &str)] = &[
        ("C:\\Windows\\SysWOW64\\wintrust.dll", "wintrust.dll"),
        ("C:\\Windows\\SysWOW64\\netapi32.dll", "netapi32.dll"),
        ("C:\\Windows\\SysWOW64\\winhttp.dll", "winhttp.dll"),
    ];

    /// Where a 32-bit `PeProcess` of a `SysWOW64` DLL is mapped: below every
    /// band the 32-bit layout reserves above `0x7000_0000`, and above the
    /// 32-bit guest's code page.
    const WOW64_IMAGE_BASE: u64 = 0x1000_0000;

    /// `RT_STRING` blocks are asked for from 1 to this, inclusive.
    const STRING_BLOCKS: u16 = 64;

    /// `de-DE` and `ru-RU`: with `en-US`, the three thread UI languages the
    /// fallback is measured under. `ru-RU` is this host's user UI language;
    /// `de-DE` is neither, which is what shows the user's language being
    /// consulted after the thread's.
    const LANG_GERMAN: u16 = 0x0407;
    const LANG_RUSSIAN: u16 = 0x0419;

    /// `ERROR_INVALID_PARAMETER`, what a null `HRSRC` earns.
    const ERROR_INVALID_PARAMETER: u32 = 87;

    /// A last-error value neither side has any reason to produce, written
    /// before every call whose contract is to leave it alone.
    const LAST_ERROR_SENTINEL: u32 = 0x0000_D00D;

    #[allow(non_snake_case)]
    mod win32 {
        pub type Handle = *mut core::ffi::c_void;

        unsafe extern "system" {
            pub fn LoadLibraryW(name: *const u16) -> Handle;
            pub fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
            pub fn FreeLibrary(module: Handle) -> i32;
            pub fn GetLastError() -> u32;
            pub fn SetLastError(code: u32);
            pub fn FindResourceW(module: Handle, name: *const u16, kind: *const u16) -> Handle;
            pub fn FindResourceExW(
                module: Handle,
                kind: *const u16,
                name: *const u16,
                language: u16,
            ) -> Handle;
            pub fn LoadResource(module: Handle, info: Handle) -> Handle;
            pub fn SizeofResource(module: Handle, info: Handle) -> u32;
            pub fn LockResource(data: Handle) -> *const u8;
            pub fn FreeResource(data: Handle) -> i32;
            pub fn GetThreadUILanguage() -> u16;
            pub fn SetThreadUILanguage(language: u16) -> u16;
            pub fn GetUserDefaultUILanguage() -> u16;
            pub fn LCIDToLocaleName(locale: u32, name: *mut u16, name_len: i32, flags: u32) -> i32;
        }

        #[link(name = "user32")]
        unsafe extern "system" {
            pub fn LoadStringW(module: Handle, id: u32, buffer: *mut u16, max: i32) -> i32;
        }
    }

    const LOAD_LIBRARY_AS_DATAFILE: u32 = 0x0000_0002;
    const LOAD_LIBRARY_AS_IMAGE_RESOURCE: u32 = 0x0000_0020;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// `MAKEINTRESOURCEW(id)`.
    fn int_resource(id: u16) -> *const u16 {
        id as usize as *const u16
    }

    /// The host's `(thread, user)` UI languages, as `lookup_resource` and the
    /// shim's environment are handed them.
    fn host_languages() -> ResourceLanguages {
        // SAFETY: both read process and thread state and take nothing.
        unsafe {
            ResourceLanguages {
                thread: win32::GetThreadUILanguage(),
                user: win32::GetUserDefaultUILanguage(),
            }
        }
    }

    /// `LoadLibraryW(name)`: the host's really-mapped module. Never freed —
    /// see [`REFERENCE_MODULES`].
    fn host_module(name: &str) -> win32::Handle {
        // SAFETY: `wide` NUL-terminates; the handle is deliberately never
        // released.
        let handle = unsafe { win32::LoadLibraryW(wide(name).as_ptr()) };
        assert!(
            !handle.is_null(),
            "this host cannot load `{name}` (GetLastError = {}), so it cannot be a reference module",
            // SAFETY: reading the calling thread's last error.
            unsafe { win32::GetLastError() }
        );
        handle
    }

    /// What one side answered for one `FindResource`: the entry, or a `NULL`
    /// with its error code.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Answer {
        /// The `HRSRC` as an RVA, when it is inside the module.
        Entry(u32),
        /// The `HRSRC` was outside the module: a MUI redirect. The host only.
        Outside(u64),
        /// `NULL`, with `GetLastError`.
        Missing(u32),
    }

    /// `FindResourceExW` on the host, as an [`Answer`] relative to `base`
    /// with `size` bytes of image.
    fn host_find(
        module: win32::Handle,
        base: u64,
        size: u64,
        kind: *const u16,
        name: *const u16,
        language: Option<u16>,
    ) -> Answer {
        // SAFETY: the module is mapped for the life of the process, and the
        // id pointers are `MAKEINTRESOURCE` values or NUL-terminated strings.
        unsafe {
            win32::SetLastError(0);
            let found = match language {
                Some(language) => win32::FindResourceExW(module, kind, name, language),
                None => win32::FindResourceW(module, name, kind),
            };
            if found.is_null() {
                return Answer::Missing(win32::GetLastError());
            }
            let at = found as u64;
            if at >= base && at < base + size {
                Answer::Entry((at - base) as u32)
            } else {
                Answer::Outside(at)
            }
        }
    }

    /// `n` bytes at `address` in this process.
    fn host_bytes(address: u64, n: usize) -> Vec<u8> {
        // SAFETY: every caller passes an address the host's own loader
        // handed out for a module mapped for the life of the process, and a
        // length the same loader reported.
        unsafe { std::slice::from_raw_parts(address as *const u8, n).to_vec() }
    }

    /// The `IMAGE_RESOURCE_DATA_ENTRY` bytes the reader's entry would have.
    fn entry_bytes(resource: &rdex::PeResource) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(16);
        bytes.extend_from_slice(&resource.data_rva.to_le_bytes());
        bytes.extend_from_slice(&resource.size.to_le_bytes());
        bytes.extend_from_slice(&resource.code_page.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes
    }

    fn file_resources(path: &str) -> (PeImage, Vec<rdex::PeResource>) {
        let file = crate::host_files::read_or_panic(path);
        let image = PeImage::load(&file).unwrap_or_else(|error| {
            panic!("`{path}` is a shipped system DLL and this loader refused it: {error:#}")
        });
        let resources = read_pe_resources(&image).unwrap_or_else(|error| {
            panic!(
                "`{path}` is a shipped system DLL and its resource directory was refused: {error:#}"
            )
        });
        (image, resources)
    }

    /// The miss the reader reports, as the host's error code, or the entry.
    fn our_answer(
        resources: &[rdex::PeResource],
        kind: u16,
        name: u16,
        language: Option<u16>,
        languages: ResourceLanguages,
    ) -> Answer {
        match lookup_resource(
            resources,
            &ResourceId::Id(kind),
            &ResourceId::Id(name),
            language,
            languages,
        ) {
            Ok(found) => Answer::Entry(found.entry_rva),
            Err(miss) => Answer::Missing(miss.last_error()),
        }
    }

    /// Every `(type, name)` asked of both sides on a system DLL, beyond the
    /// version block.
    fn probes() -> Vec<(u16, u16)> {
        let mut probes = vec![(RT_MANIFEST, 1), (RT_MANIFEST, 2)];
        probes.extend((1..=STRING_BLOCKS).map(|block| (RT_STRING, block)));
        probes
    }

    // -----------------------------------------------------------------------
    // 1. The reader against the host
    // -----------------------------------------------------------------------

    /// The reader's oracle: the version block we read from the file is the
    /// one the host's `FindResourceW` returns for the mapped module — same
    /// entry address, same sixteen bytes, same size, same data — and every
    /// other probe agrees in both directions.
    #[test]
    fn every_version_block_we_read_is_the_one_the_host_hands_out_and_every_miss_agrees() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let languages = host_languages();
        let mut modules = 0usize;
        let mut version_bytes = 0usize;
        let mut agreed_found = 0usize;
        let mut agreed_missing = 0usize;
        let mut mui: Vec<String> = Vec::new();
        let mut per_module: Vec<String> = Vec::new();

        for (path, name) in REFERENCE_MODULES {
            let (image, resources) = file_resources(path);
            let module = host_module(name);
            let base = module as u64;
            let size = image.size_of_image();

            // The version block, in full.
            let ours = lookup_resource(
                &resources,
                &ResourceId::Id(RT_VERSION),
                &ResourceId::Id(1),
                None,
                languages,
            )
            .unwrap_or_else(|miss| {
                panic!("`{name}` has no RT_VERSION id 1 in the file's tree ({miss:?}); every shipped system DLL carries one")
            });
            let host = host_find(
                module,
                base,
                size,
                int_resource(RT_VERSION),
                int_resource(1),
                None,
            );
            assert_eq!(
                host,
                Answer::Entry(ours.entry_rva),
                "`{name}`: the host's HRSRC for RT_VERSION id 1 is not at the RVA of the IMAGE_RESOURCE_DATA_ENTRY we read ({:#x})",
                ours.entry_rva
            );
            let host_entry = base + u64::from(ours.entry_rva);
            assert_eq!(
                host_bytes(host_entry, 16),
                entry_bytes(ours),
                "`{name}`: the sixteen bytes at the host's HRSRC are not the entry we read"
            );
            // SAFETY: the module and the HRSRC are the host's own.
            let (host_size, host_data) = unsafe {
                let size = win32::SizeofResource(module, host_entry as win32::Handle);
                let loaded = win32::LoadResource(module, host_entry as win32::Handle);
                assert!(
                    !loaded.is_null(),
                    "`{name}`: LoadResource failed on the host's own HRSRC (GetLastError = {})",
                    win32::GetLastError()
                );
                let locked = win32::LockResource(loaded);
                assert_eq!(
                    locked as u64, loaded as u64,
                    "`{name}`: the host's LockResource did not return its argument"
                );
                assert_eq!(
                    loaded as u64,
                    base + u64::from(ours.data_rva),
                    "`{name}`: the host's LoadResource is not at base + data_rva"
                );
                assert_eq!(
                    win32::FreeResource(loaded),
                    0,
                    "`{name}`: the host's FreeResource did not return 0"
                );
                (size, host_bytes(locked as u64, size as usize))
            };
            assert_eq!(
                host_size, ours.size,
                "`{name}`: SizeofResource disagrees with the entry's size"
            );
            let file_data = &image
                .image()
                .get(ours.data_rva as usize..(ours.data_rva + ours.size) as usize)
                .unwrap()[..];
            assert_eq!(
                host_data, file_data,
                "`{name}`: the bytes LockResource hands out are not the file's bytes at data_rva"
            );
            version_bytes += host_data.len();

            // Every other probe, both directions — unless the host served
            // the type from outside the module, which is the MUI companion
            // and not this file.
            let mut found_here = Vec::new();
            let mut mui_types = std::collections::BTreeSet::new();
            let mut answers = Vec::new();
            for (kind, id) in probes() {
                let host = host_find(
                    module,
                    base,
                    size,
                    int_resource(kind),
                    int_resource(id),
                    None,
                );
                if let Answer::Outside(at) = host {
                    mui_types.insert(kind);
                    mui.push(format!("{name} type {kind} id {id} served from {at:#x}, outside [{base:#x}, {:#x})", base + size));
                }
                answers.push((kind, id, host));
            }
            for (kind, id, host) in answers {
                if mui_types.contains(&kind) {
                    continue;
                }
                let ours = our_answer(&resources, kind, id, None, languages);
                assert_eq!(
                    ours, host,
                    "`{name}` type {kind} id {id}: we answer {ours:?}, the host answers {host:?}"
                );
                match host {
                    Answer::Entry(rva) => {
                        agreed_found += 1;
                        found_here.push(format!("{kind}/{id}@{rva:#x}"));
                    }
                    Answer::Missing(_) => agreed_missing += 1,
                    Answer::Outside(_) => unreachable!("filtered above"),
                }
            }
            per_module.push(format!(
                "{name}: RT_VERSION/1 at RVA {:#x} ({} bytes); found besides it: [{}]; MUI-served types: {:?}",
                ours.entry_rva,
                ours.size,
                found_here.join(", "),
                mui_types
            ));
            modules += 1;
        }

        assert_eq!(modules, REFERENCE_MODULES.len());
        assert!(
            version_bytes >= 4 * 0x100,
            "only {version_bytes} bytes of version blocks were compared across {modules} modules"
        );
        eprintln!(
            "pe_resources oracle (reader): {modules} modules' RT_VERSION blocks matched the host's HRSRC, entry bytes, size and data ({version_bytes} data bytes); {agreed_found} other probes found on both sides and {agreed_missing} missing on both with the same error code; {} MUI redirects counted and not compared:\n  {}\n  {}",
            mui.len(),
            per_module.join("\n  "),
            mui.join("\n  ")
        );
    }

    // -----------------------------------------------------------------------
    // The emulated side
    // -----------------------------------------------------------------------

    /// A page for the forwarding thunk and one for strings, above any image
    /// this file loads: `esent.dll` is 4 MiB at `0x1_8000_0000`.
    const CODE: u64 = 0x2_0000_0000;
    const DATA: u64 = CODE + 0x1000;

    struct Guest {
        executor: FunctionExecutor<'static>,
        base: u64,
    }

    fn assemble(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
        let mut assembler = CodeAssembler::new(64).unwrap();
        build(&mut assembler).unwrap();
        assembler.assemble(CODE).unwrap()
    }

    impl Guest {
        /// The process as the emulator sees it, with the host's languages
        /// on its environment so the fallback is compared on the same pair.
        fn of(process: PeProcess, languages: ResourceLanguages) -> Guest {
            let process: &'static PeProcess = Box::leak(Box::new(process));
            let mut executor = FunctionExecutor::new(process).unwrap();
            executor.install_windows_environment().unwrap();
            executor
                .windows_environment()
                .unwrap()
                .state_mut()
                .resource_languages = languages;
            let memory = &mut executor.vm_context.engine.memory;
            memory.map(CODE, 0x1000, Permission::ALL).unwrap();
            memory
                .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
                .unwrap();
            Guest {
                executor,
                base: process.base(),
            }
        }

        fn call(&mut self, api: &str, args: &[u64]) -> Result<u64> {
            let target = self
                .executor
                .windows_environment()
                .unwrap()
                .trampoline(api)
                .unwrap_or_else(|| panic!("`{api}` should be registered by default"));
            let body = assemble(|a| {
                a.sub(rsp, 0x28)?;
                a.mov(rax, target)?;
                a.call(rax)?;
                a.add(rsp, 0x28)?;
                a.ret()
            });
            self.executor.vm_context.engine.memory.write(CODE, &body)?;
            self.executor.execute_function(
                CODE,
                args.iter()
                    .map(|value| ArgumentType::Pointer(*value))
                    .collect(),
            )?;
            Ok(self.executor.get_return_value())
        }

        fn write_wide(&mut self, address: u64, text: &str) {
            let mut bytes = Vec::new();
            for unit in wide(text) {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            self.executor
                .vm_context
                .engine
                .memory
                .write(address, &bytes)
                .unwrap();
        }

        fn bytes(&self, address: u64, n: usize) -> Vec<u8> {
            let mut bytes = vec![0u8; n];
            self.executor
                .vm_context
                .engine
                .memory
                .read(address, &mut bytes)
                .unwrap();
            bytes
        }

        fn last_error(&mut self) -> u32 {
            let state = self.executor.windows_environment().unwrap().state();
            let at = state.teb_layout.last_error(state.teb);
            self.executor.vm_context.engine.memory.read_u32(at).unwrap()
        }

        fn set_last_error(&mut self, code: u32) {
            let state = self.executor.windows_environment().unwrap().state();
            let at = state.teb_layout.last_error(state.teb);
            self.executor
                .vm_context
                .engine
                .memory
                .write_u32(at, code)
                .unwrap();
        }

        /// `FindResourceExW` / `FindResourceW` through the trampoline, as an
        /// [`Answer`] relative to the guest base.
        fn find(&mut self, size: u64, kind: u64, name: u64, language: Option<u16>) -> Answer {
            self.set_last_error(0);
            let found = match language {
                Some(language) => self
                    .call("FindResourceExW", &[0, kind, name, u64::from(language)])
                    .unwrap(),
                None => self.call("FindResourceW", &[0, name, kind]).unwrap(),
            };
            if found == 0 {
                return Answer::Missing(self.last_error());
            }
            if found >= self.base && found < self.base + size {
                Answer::Entry((found - self.base) as u32)
            } else {
                Answer::Outside(found)
            }
        }
    }

    // -----------------------------------------------------------------------
    // 2. The shims against the host
    // -----------------------------------------------------------------------

    /// The shims' oracle: on each DLL loaded as a `PeProcess`, the eight
    /// calls through their trampolines answer what the host's own answer.
    #[test]
    fn the_shims_under_the_emulator_answer_what_the_host_answers_on_the_same_dlls() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let languages = host_languages();
        let mut modules = 0usize;
        let mut data_bytes = 0usize;
        let mut agreed = 0usize;
        let mut skipped = 0usize;
        let mut mui: Vec<String> = Vec::new();

        for (path, name) in REFERENCE_MODULES {
            let module = host_module(name);
            let host_base = module as u64;
            let process = PeProcess::open(path).unwrap_or_else(|error| {
                panic!("`{path}` is a shipped system DLL and PeProcess refused it: {error:#}")
            });
            let size = process.image().size_of_image();
            let mut guest = Guest::of(process, languages);
            let guest_base = guest.base;

            let host = host_find(
                module,
                host_base,
                size,
                int_resource(RT_VERSION),
                int_resource(1),
                None,
            );
            let Answer::Entry(rva) = host else {
                panic!("`{name}`: the host has no RT_VERSION id 1 inside the module: {host:?}")
            };
            let ours = guest.find(size, u64::from(RT_VERSION), 1, None);
            assert_eq!(
                ours, host,
                "`{name}`: the shim's HRSRC for RT_VERSION id 1 is not at the host's RVA"
            );
            let host_entry = host_base + u64::from(rva);
            let guest_entry = guest_base + u64::from(rva);
            assert_eq!(
                guest.bytes(guest_entry, 16),
                host_bytes(host_entry, 16),
                "`{name}`: the sixteen bytes at the guest's HRSRC are not the host's"
            );

            // SAFETY: the module and the HRSRC are the host's own.
            let (host_size, host_loaded) = unsafe {
                (
                    win32::SizeofResource(module, host_entry as win32::Handle),
                    win32::LoadResource(module, host_entry as win32::Handle) as u64,
                )
            };
            let guest_size = guest
                .call("SizeofResource", &[guest_base, guest_entry])
                .unwrap();
            assert_eq!(
                guest_size,
                u64::from(host_size),
                "`{name}`: SizeofResource disagrees"
            );
            let guest_loaded = guest
                .call("LoadResource", &[guest_base, guest_entry])
                .unwrap();
            assert_eq!(
                guest_loaded - guest_base,
                host_loaded - host_base,
                "`{name}`: LoadResource lands at another RVA than the host's"
            );
            let guest_locked = guest.call("LockResource", &[guest_loaded]).unwrap();
            assert_eq!(
                guest_locked, guest_loaded,
                "`{name}`: LockResource did not return its argument"
            );
            // SAFETY: as above.
            let host_locked = unsafe { win32::LockResource(host_loaded as win32::Handle) as u64 };
            assert_eq!(
                guest.bytes(guest_locked, host_size as usize),
                host_bytes(host_locked, host_size as usize),
                "`{name}`: the bytes at LockResource's answer are not the host's"
            );
            // SAFETY: as above.
            let host_freed = unsafe { win32::FreeResource(host_loaded as win32::Handle) };
            assert_eq!(
                guest.call("FreeResource", &[guest_loaded]).unwrap(),
                u64::from(host_freed as u32)
            );
            data_bytes += host_size as usize;

            // The other probes, where the host answered from the module or
            // not at all — a type it served from outside the module is the
            // MUI companion, counted and named as the reader's test counts it.
            let mut mui_types = std::collections::BTreeSet::new();
            let mut answers = Vec::new();
            for (kind, id) in probes() {
                let host = host_find(
                    module,
                    host_base,
                    size,
                    int_resource(kind),
                    int_resource(id),
                    None,
                );
                if let Answer::Outside(at) = host {
                    mui_types.insert(kind);
                    mui.push(format!(
                        "{name} type {kind} id {id} served from {at:#x}, outside [{host_base:#x}, {:#x})",
                        host_base + size
                    ));
                }
                answers.push((kind, id, host));
            }
            for (kind, id, host) in answers {
                if mui_types.contains(&kind) {
                    skipped += 1;
                    continue;
                }
                let ours = guest.find(size, u64::from(kind), u64::from(id), None);
                assert_eq!(
                    ours, host,
                    "`{name}` type {kind} id {id}: the shim answers {ours:?}, the host answers {host:?}"
                );
                agreed += 1;
            }
            modules += 1;
        }

        assert_eq!(modules, REFERENCE_MODULES.len());
        eprintln!(
            "pe_resources oracle (shims): {modules} modules' RT_VERSION blocks answered through FindResourceW/SizeofResource/LoadResource/LockResource/FreeResource at the host's RVAs with the host's bytes ({data_bytes} data bytes); {agreed} other probes agreed; {skipped} probes of {} MUI-served type(s) skipped:\n  {}",
            mui.len(),
            mui.join("\n  ")
        );
    }

    // -----------------------------------------------------------------------
    // 2b. The shims on 32-bit images, against the host's wow64 view
    // -----------------------------------------------------------------------

    /// Where the 32-bit guest's body is mapped: inside the 32-bit address
    /// space, below [`WOW64_IMAGE_BASE`].
    const CODE32: u64 = 0x0060_0000;

    /// A 32-bit `PeProcess` and the executor that calls into it through the
    /// 32-bit path — a 4-byte return address and a callee pop.
    struct Guest32 {
        executor: FunctionExecutor<'static>,
        base: u64,
    }

    impl Guest32 {
        fn of(process: PeProcess, languages: ResourceLanguages) -> Guest32 {
            assert_eq!(
                process.get_architecture(),
                rdex::ProcessArchitecture::X86,
                "a machine 0x14c image is a 32-bit process"
            );
            let process: &'static PeProcess = Box::leak(Box::new(process));
            let mut executor = FunctionExecutor::new(process).unwrap();
            executor.install_windows_environment().unwrap();
            executor
                .windows_environment()
                .unwrap()
                .state_mut()
                .resource_languages = languages;
            executor
                .vm_context
                .engine
                .memory
                .map(CODE32, 0x1000, Permission::ALL)
                .unwrap();
            Guest32 {
                executor,
                base: process.base(),
            }
        }

        /// Push `args` right to left as a 32-bit caller does, `call` the
        /// API's trampoline, and hand back EAX.
        fn call(&mut self, api: &str, args: &[u32]) -> Result<u32> {
            let target = self
                .executor
                .windows_environment()
                .unwrap()
                .trampoline(api)
                .unwrap_or_else(|| panic!("`{api}` should be registered by default"));
            let mut assembler = CodeAssembler::new(32).unwrap();
            for &argument in args.iter().rev() {
                assembler.push(argument as i32).unwrap();
            }
            assembler.call(target).unwrap();
            assembler.ret().unwrap();
            let body = assembler.assemble(CODE32).unwrap();
            self.executor
                .vm_context
                .engine
                .memory
                .write(CODE32, &body)?;
            let outcome = self.executor.execute_win32_function(
                CODE32,
                rdex::win32_call::Abi::Cdecl32,
                vec![],
                rdex::ReturnKind::InRegister,
            )?;
            Ok(outcome.eax)
        }

        fn bytes(&self, address: u64, n: usize) -> Vec<u8> {
            let mut bytes = vec![0u8; n];
            self.executor
                .vm_context
                .engine
                .memory
                .read(address, &mut bytes)
                .unwrap();
            bytes
        }
    }

    /// The PE32 path's oracle: on each `SysWOW64` DLL, mapped by the host as
    /// an image resource and loaded here as a 32-bit process, the reader and
    /// the shims through the 32-bit call path find `RT_VERSION` id 1 at the
    /// host's RVA, with the host's entry bytes, size and data.
    #[test]
    fn the_shims_walk_a_32_bit_image_to_the_version_block_the_hosts_wow64_view_holds() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let languages = host_languages();
        let mut modules = 0usize;
        let mut data_bytes = 0usize;

        for (path, name) in WOW64_MODULES {
            let file = crate::host_files::read_or_panic(path);
            let host = HostFile::map(Path::new(path), &file);
            assert!(
                host.by_rva,
                "`{path}`: the host mapped a shipped 32-bit DLL as a plain data file rather than an image resource, so its HRSRCs are not RVAs"
            );
            let (image, resources) = file_resources(path);
            assert!(!image.is_64_bit(), "`{path}` is meant to be a PE32 image");

            let host_rva = host
                .find(int_resource(RT_VERSION), int_resource(1), None)
                .unwrap_or_else(|| {
                    panic!(
                        "`{name}` (SysWOW64): the host finds no RT_VERSION id 1 (GetLastError = {})",
                        host.last_error()
                    )
                });
            let ours = lookup_resource(
                &resources,
                &ResourceId::Id(RT_VERSION),
                &ResourceId::Id(1),
                None,
                languages,
            )
            .unwrap_or_else(|miss| {
                panic!("`{name}` (SysWOW64): the reader finds no RT_VERSION id 1 ({miss:?})")
            });
            assert_eq!(
                ours.entry_rva, host_rva,
                "`{name}` (SysWOW64): the reader's entry RVA is not the host's HRSRC RVA"
            );
            let host_entry = host.view + u64::from(host_rva);
            assert_eq!(host_bytes(host_entry, 16), entry_bytes(ours));
            // SAFETY: the handle is this test's own mapping and the HRSRC is
            // the host's own.
            let (host_size, host_locked) = unsafe {
                let size = win32::SizeofResource(host.handle, host_entry as win32::Handle);
                let loaded = win32::LoadResource(host.handle, host_entry as win32::Handle);
                assert!(
                    !loaded.is_null(),
                    "`{name}` (SysWOW64): LoadResource failed on the host's own HRSRC (GetLastError = {})",
                    win32::GetLastError()
                );
                (size, win32::LockResource(loaded) as u64)
            };
            assert_eq!(host_size, ours.size);
            let host_data = host_bytes(host_locked, host_size as usize);
            assert_eq!(
                host_data,
                &image
                    .image()
                    .get(ours.data_rva as usize..(ours.data_rva + ours.size) as usize)
                    .unwrap()[..],
                "`{name}` (SysWOW64): the host's bytes are not the file's at data_rva"
            );

            // The shims, through the 32-bit call path.
            let process = PeProcess::from_bytes_at(name, &file, WOW64_IMAGE_BASE)
                .unwrap_or_else(|error| {
                    panic!("`{path}` is a shipped 32-bit DLL and PeProcess refused it at {WOW64_IMAGE_BASE:#x}: {error:#}")
                });
            let mut guest = Guest32::of(process, languages);
            let base = u32::try_from(guest.base).expect("a 32-bit image base fits in 32 bits");
            let hrsrc = guest
                .call("FindResourceW", &[0, 1, u32::from(RT_VERSION)])
                .unwrap();
            assert_eq!(
                hrsrc.wrapping_sub(base),
                host_rva,
                "`{name}` (SysWOW64): the shim's HRSRC {hrsrc:#x} is not at the host's RVA {host_rva:#x} from base {base:#x}"
            );
            assert_eq!(
                guest.bytes(u64::from(hrsrc), 16),
                host_bytes(host_entry, 16),
                "`{name}` (SysWOW64): the sixteen bytes at the guest's HRSRC are not the host's"
            );
            assert_eq!(
                guest.call("SizeofResource", &[base, hrsrc]).unwrap(),
                host_size
            );
            let hglobal = guest.call("LoadResource", &[base, hrsrc]).unwrap();
            assert_eq!(hglobal.wrapping_sub(base), ours.data_rva);
            assert_eq!(guest.call("LockResource", &[hglobal]).unwrap(), hglobal);
            assert_eq!(
                guest.bytes(u64::from(hglobal), host_size as usize),
                host_data,
                "`{name}` (SysWOW64): the bytes at the guest's HGLOBAL are not the host's"
            );
            assert_eq!(guest.call("FreeResource", &[hglobal]).unwrap(), 0);
            data_bytes += host_size as usize;
            modules += 1;
        }

        assert_eq!(modules, WOW64_MODULES.len());
        eprintln!(
            "pe_resources oracle (PE32): {modules} SysWOW64 modules' RT_VERSION blocks found by the reader and by the shims through the 32-bit call path at the host's RVAs with the host's bytes ({data_bytes} data bytes)"
        );
    }

    // -----------------------------------------------------------------------
    // 3. The language fallback, and the fixture-only shapes
    // -----------------------------------------------------------------------

    /// A module the host has mapped from a file this test wrote, unmapped
    /// when dropped.
    struct HostFile {
        handle: win32::Handle,
        /// The mapping's first byte.
        view: u64,
        /// Whether the mapping is laid out by RVA (an image-resource
        /// mapping) or by file offset (a plain datafile mapping — what the
        /// host falls back to for the fixture, measured).
        by_rva: bool,
        /// `(rva, raw pointer, raw size)` of each section, for the file-offset
        /// case.
        sections: Vec<(u32, u32, u32)>,
    }

    impl Drop for HostFile {
        fn drop(&mut self) {
            // SAFETY: released once, here.
            unsafe {
                win32::FreeLibrary(self.handle);
            }
        }
    }

    impl HostFile {
        fn map(path: &Path, file: &[u8]) -> HostFile {
            // SAFETY: `wide` NUL-terminates and the flags are documented.
            let handle = unsafe {
                win32::LoadLibraryExW(
                    wide(&path.display().to_string()).as_ptr(),
                    core::ptr::null_mut(),
                    LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
                )
            };
            assert!(
                !handle.is_null(),
                "the host refused to map the fixture at `{}` (GetLastError = {})",
                path.display(),
                // SAFETY: reading the calling thread's last error.
                unsafe { win32::GetLastError() }
            );
            let raw = handle as u64;
            let tag = raw & 0xf;
            assert!(
                tag == 1 || tag == 2,
                "the fixture came back as an untagged module handle ({raw:#x}); a datafile mapping is tagged 1 and an image-resource mapping 2"
            );
            // The section table, for translating a file offset back to an RVA.
            let e_lfanew = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
            let sections_count =
                u16::from_le_bytes(file[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
            let optional_size =
                u16::from_le_bytes(file[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
            let table = e_lfanew + 24 + optional_size;
            let sections = (0..sections_count)
                .map(|index| {
                    let header = table + index * 40;
                    let field = |at: usize| {
                        u32::from_le_bytes(file[header + at..header + at + 4].try_into().unwrap())
                    };
                    (field(12), field(20), field(16))
                })
                .collect();
            HostFile {
                handle,
                view: raw & !0xf,
                by_rva: tag == 2,
                sections,
            }
        }

        /// The host's `FindResource` answer as an RVA, `None` for `NULL`.
        fn find(&self, kind: *const u16, name: *const u16, language: Option<u16>) -> Option<u32> {
            // SAFETY: the handle is this test's own mapping and the id
            // pointers are `MAKEINTRESOURCE` values or NUL-terminated strings.
            let found = unsafe {
                win32::SetLastError(0);
                match language {
                    Some(language) => win32::FindResourceExW(self.handle, kind, name, language),
                    None => win32::FindResourceW(self.handle, name, kind),
                }
            };
            if found.is_null() {
                return None;
            }
            let offset = (found as u64 - self.view) as u32;
            if self.by_rva {
                return Some(offset);
            }
            let (rva, raw, _) = self
                .sections
                .iter()
                .copied()
                .find(|(_, raw, raw_size)| offset >= *raw && offset < raw + raw_size)
                .unwrap_or_else(|| panic!("the host's HRSRC at file offset {offset:#x} is in no section of the fixture"));
            Some(offset - raw + rva)
        }

        fn last_error(&self) -> u32 {
            // SAFETY: reading the calling thread's last error.
            unsafe { win32::GetLastError() }
        }
    }

    /// A fixture of `RT_VERSION` id 1 in each of `languages`, its bytes the
    /// language id itself.
    fn language_fixture(languages: &[u16]) -> (Vec<u8>, ResourceBlob) {
        let resources: Vec<Resource> = languages
            .iter()
            .map(|language| {
                Resource::new(
                    ResName::Id(RT_VERSION),
                    ResName::Id(1),
                    *language,
                    &language.to_le_bytes(),
                )
            })
            .collect();
        fixture_of(&resources)
    }

    fn fixture_of(resources: &[Resource]) -> (Vec<u8>, ResourceBlob) {
        let blob = build_resource_blob(RSRC_RVA, resources);
        let mut code = Asm::at(TEXT_RVA);
        code.zero_eax().ret();
        let file = Fixture::x64()
            .section(Section::text(code.finish()))
            .resources(&blob)
            .build();
        (file, blob)
    }

    /// The fixture directory for this run, named for this process so two
    /// binaries cannot map each other's files.
    fn fixture_directory() -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rdex-pe-resources-oracle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Every set of languages that can tell two fallback orders apart,
    /// measured: each was chosen because two candidate orders disagreed on
    /// it, and the printout of the first draft of this test is where the
    /// order on `language_fallback` came from.
    const LANGUAGE_SETS: &[&[u16]] = &[
        &[
            0x0409, 0x0809, 0x0407, 0x0000, 0x0400, 0x0c0a, 0x0009, 0x0007, 0x0422, 0x0419,
        ],
        &[
            0x0809, 0x0407, 0x0000, 0x0400, 0x0c0a, 0x0009, 0x0007, 0x0422,
        ],
        &[0x0809, 0x0407, 0x0400, 0x0c0a, 0x0009, 0x0007, 0x0422],
        &[0x0809, 0x0407, 0x0c0a, 0x0007, 0x0422],
        &[0x0407, 0x0c0a, 0x0422],
        &[0x0c0a, 0x0422],
        &[0x0c0a, 0x0422, 0x0000],
        &[0x0c0a, 0x0422, 0x0400],
        &[0x0c0a, 0x0422, 0x0400, 0x0000, 0x0009],
        &[0x0c0a, 0x0422, 0x0400, 0x0000, 0x0409, 0x0809],
        &[0x0419, 0x0409, 0x0009, 0x0407],
        &[0x0019, 0x0409, 0x0407],
        &[0x0409, 0x0009, 0x0407],
        &[0x0400, 0x0409, 0x0407],
        &[0x0400, 0x0009],
        &[0x0007, 0x0400],
        &[0x0419, 0x0400],
        &[0x0409, 0x0407],
        &[0x0409, 0x0000, 0x0407],
        &[0x0419, 0x0000],
        &[0x0019, 0x0000],
        &[0x0019, 0x0409],
        &[0x0019, 0x0009],
        &[0x0419, 0x0009],
        &[0x0407, 0x0807],
        &[0x0c07, 0x0807],
        &[0x0007, 0x0807],
        &[0x0409, 0x0809],
        &[0x0809, 0x0c09],
        &[0x0000, 0x0c0a],
        &[0x0007, 0x0009],
        &[0x0807, 0x0c0a, 0x0409],
        &[0x0400],
        &[0x0419, 0x0007, 0x0c0a],
    ];

    /// Every request asked of each set: `None` is `FindResourceW`; the rest
    /// go through `FindResourceExW`.
    const REQUESTS: &[Option<u16>] = &[
        None,
        Some(0x0000),
        Some(0x0400),
        Some(0x0800),
        Some(0x0c00),
        Some(0x0409),
        Some(0x0809),
        Some(0x0c09),
        Some(0x0009),
        Some(0x0407),
        Some(0x0807),
        Some(0x0007),
        Some(0x0419),
        Some(0x0019),
        Some(0x0410),
        Some(0x0c0a),
        Some(0x0422),
    ];

    /// Restores the thread's UI language when dropped, so a failing
    /// assertion does not leave the thread speaking German for the next
    /// test on it.
    struct ThreadLanguage(u16);

    impl ThreadLanguage {
        fn set(language: u16) -> ThreadLanguage {
            // SAFETY: sets state of the calling thread only.
            let previous = unsafe { win32::GetThreadUILanguage() };
            // SAFETY: as above.
            let now = unsafe { win32::SetThreadUILanguage(language) };
            assert_eq!(
                now, language,
                "this host would not set the thread's UI language to {language:#06x} (it answered {now:#06x}), so the fallback cannot be measured under it"
            );
            ThreadLanguage(previous)
        }
    }

    impl Drop for ThreadLanguage {
        fn drop(&mut self) {
            // SAFETY: restoring the calling thread's own state.
            unsafe {
                win32::SetThreadUILanguage(self.0);
            }
        }
    }

    /// The fallback's oracle: on every set and every request, under three
    /// thread UI languages, the entry the host picks is the entry the reader
    /// picks with the host's `(thread, user)` pair — and the entry the shim
    /// picks with that pair on its environment.
    #[test]
    fn the_language_the_host_falls_back_to_is_the_one_we_fall_back_to_on_every_telling_set() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let dir = fixture_directory();
        let mut comparisons = 0usize;
        let mut picks = 0usize;
        let mut misses = 0usize;
        let user = host_languages().user;

        for thread in [LANG_ENGLISH_US, LANG_GERMAN, LANG_RUSSIAN] {
            let _restore = ThreadLanguage::set(thread);
            let languages = host_languages();
            assert_eq!(languages.thread, thread);
            for (index, set) in LANGUAGE_SETS.iter().enumerate() {
                let (file, blob) = language_fixture(set);
                let path = dir.join(format!("languages-{thread:04x}-{index}.dll"));
                std::fs::write(&path, &file).unwrap();
                let host = HostFile::map(&path, &file);
                let image = PeImage::load(&file).unwrap();
                let resources = read_pe_resources(&image).unwrap();
                let mut guest = Guest::of(
                    PeProcess::from_bytes("languages.dll", &file).unwrap(),
                    languages,
                );
                let size = image.size_of_image();
                for request in REQUESTS {
                    let host_pick = host.find(int_resource(RT_VERSION), int_resource(1), *request);
                    let host_answer = match host_pick {
                        Some(rva) => Answer::Entry(rva),
                        None => Answer::Missing(host.last_error()),
                    };
                    let ours = our_answer(&resources, RT_VERSION, 1, *request, languages);
                    let language_of = |answer: Answer| match answer {
                        Answer::Entry(rva) => blob
                            .placed
                            .iter()
                            .position(|(entry, _)| *entry == rva)
                            .map(|i| format!("{:#06x}", set[i]))
                            .unwrap_or_else(|| {
                                format!("entry at RVA {rva:#x}, which is no leaf of the fixture")
                            }),
                        other => format!("{other:?}"),
                    };
                    assert_eq!(
                        ours,
                        host_answer,
                        "thread {thread:#06x}, user {user:#06x}, languages {set:#06x?}, request {request:?}: the reader picks {}, the host picks {}",
                        language_of(ours),
                        language_of(host_answer)
                    );
                    let shim = guest.find(size, u64::from(RT_VERSION), 1, *request);
                    assert_eq!(
                        shim,
                        host_answer,
                        "thread {thread:#06x}, user {user:#06x}, languages {set:#06x?}, request {request:?}: the shim picks {}, the host picks {}",
                        language_of(shim),
                        language_of(host_answer)
                    );
                    comparisons += 1;
                    match host_answer {
                        Answer::Entry(_) => picks += 1,
                        _ => misses += 1,
                    }
                }
                drop(host);
            }
        }
        // A sanity floor, not a measurement.
        assert!(
            picks >= 100 && misses >= 100,
            "{picks} picks and {misses} misses across {comparisons} comparisons is too few to have measured an order"
        );
        eprintln!(
            "pe_resources oracle (fallback): {comparisons} (thread language, set, request) triples agreed with the host on the reader and on the shim — {picks} picked the same entry, {misses} failed with the same error code; the host's user UI language is {user:#06x}"
        );
    }

    /// The shapes the system DLLs do not carry: a string-named type and
    /// name, found in the wrong case and by `"#id"` — and a mixed-case
    /// stored name found under no spelling, which is how the host's rule
    /// was measured — and every failure code, both sides after a
    /// `SetLastError`.
    #[test]
    fn string_names_and_every_failure_code_agree_with_the_host() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let dir = fixture_directory();
        let languages = host_languages();
        let resources = vec![
            Resource::new(
                ResName::Name("CUSTOM"),
                ResName::Name("HELLO"),
                LANG_ENGLISH_US,
                b"named",
            ),
            Resource::new(
                ResName::Name("CUSTOM"),
                ResName::Id(5),
                LANG_ENGLISH_US,
                b"numbered",
            ),
            Resource::new(
                ResName::Name("Mixed"),
                ResName::Id(1),
                LANG_ENGLISH_US,
                b"unreachable",
            ),
            Resource::new(
                ResName::Id(RT_VERSION),
                ResName::Id(1),
                LANG_ENGLISH_US,
                b"version",
            ),
        ];
        let (file, blob) = fixture_of(&resources);
        let path = dir.join("names.dll");
        std::fs::write(&path, &file).unwrap();
        let host = HostFile::map(&path, &file);
        let image = PeImage::load(&file).unwrap();
        let read = read_pe_resources(&image).unwrap();
        let mut guest = Guest::of(
            PeProcess::from_bytes("names.dll", &file).unwrap(),
            languages,
        );
        let size = image.size_of_image();
        let mut agreed = 0usize;

        // (type, name) as the guest spells them, and what the reader is asked.
        let named_probes: Vec<(&str, &str, ResourceId, ResourceId)> = vec![
            (
                "CUSTOM",
                "HELLO",
                ResourceId::Name("CUSTOM".into()),
                ResourceId::Name("HELLO".into()),
            ),
            (
                "Custom",
                "hello",
                ResourceId::Name("Custom".into()),
                ResourceId::Name("hello".into()),
            ),
            (
                "cUsToM",
                "HeLLo",
                ResourceId::Name("cUsToM".into()),
                ResourceId::Name("HeLLo".into()),
            ),
            (
                "custom",
                "#5",
                ResourceId::Name("custom".into()),
                ResourceId::from_guest_string("#5"),
            ),
            (
                "#16",
                "#1",
                ResourceId::from_guest_string("#16"),
                ResourceId::from_guest_string("#1"),
            ),
            (
                "Custom",
                "Hello2",
                ResourceId::Name("Custom".into()),
                ResourceId::Name("Hello2".into()),
            ),
            (
                "Other",
                "Hello",
                ResourceId::Name("Other".into()),
                ResourceId::Name("Hello".into()),
            ),
            (
                "#17",
                "#1",
                ResourceId::from_guest_string("#17"),
                ResourceId::from_guest_string("#1"),
            ),
            // The mixed-case stored type, under every spelling.
            (
                "Mixed",
                "#1",
                ResourceId::Name("Mixed".into()),
                ResourceId::from_guest_string("#1"),
            ),
            (
                "MIXED",
                "#1",
                ResourceId::Name("MIXED".into()),
                ResourceId::from_guest_string("#1"),
            ),
            (
                "mixed",
                "#1",
                ResourceId::Name("mixed".into()),
                ResourceId::from_guest_string("#1"),
            ),
        ];
        let mut found_named = 0usize;
        for (kind_text, name_text, kind, name) in named_probes {
            let kind_wide = wide(kind_text);
            let name_wide = wide(name_text);
            let host_answer = match host.find(kind_wide.as_ptr(), name_wide.as_ptr(), None) {
                Some(rva) => Answer::Entry(rva),
                None => Answer::Missing(host.last_error()),
            };
            let ours = match lookup_resource(&read, &kind, &name, None, languages) {
                Ok(found) => Answer::Entry(found.entry_rva),
                Err(miss) => Answer::Missing(miss.last_error()),
            };
            assert_eq!(
                ours, host_answer,
                "type {kind_text:?} name {name_text:?}: the reader answers {ours:?}, the host {host_answer:?}"
            );
            guest.write_wide(DATA, kind_text);
            guest.write_wide(DATA + 0x800, name_text);
            let shim = guest.find(size, DATA, DATA + 0x800, None);
            assert_eq!(
                shim, host_answer,
                "type {kind_text:?} name {name_text:?}: the shim answers {shim:?}, the host {host_answer:?}"
            );
            if matches!(host_answer, Answer::Entry(_)) {
                found_named += 1;
            }
            agreed += 1;
        }
        // The agreement above would be a claim about nothing if the host
        // found none of them, or found the mixed-case one.
        assert_eq!(
            found_named, 5,
            "the host finds the upper-case stored names under every spelling of the request and the id forms, and the mixed-case stored name under none"
        );
        assert_eq!(
            host.find(wide("cUsToM").as_ptr(), wide("hello").as_ptr(), None),
            Some(blob.placed[0].0)
        );
        assert_eq!(
            host.find(wide("Mixed").as_ptr(), int_resource(1), None),
            None
        );

        // The null-handle calls: return value and last error, both sides,
        // after a sentinel so "left alone" is visible.
        // SAFETY: the handle is this test's own mapping; a null HRSRC is the
        // input under test.
        let host_null = unsafe {
            let mut answers = Vec::new();
            win32::SetLastError(LAST_ERROR_SENTINEL);
            answers.push((
                "SizeofResource",
                u64::from(win32::SizeofResource(host.handle, core::ptr::null_mut())),
                win32::GetLastError(),
            ));
            win32::SetLastError(LAST_ERROR_SENTINEL);
            answers.push((
                "LoadResource",
                win32::LoadResource(host.handle, core::ptr::null_mut()) as u64,
                win32::GetLastError(),
            ));
            win32::SetLastError(LAST_ERROR_SENTINEL);
            answers.push((
                "LockResource",
                win32::LockResource(core::ptr::null_mut()) as u64,
                win32::GetLastError(),
            ));
            win32::SetLastError(LAST_ERROR_SENTINEL);
            answers.push((
                "FreeResource",
                win32::FreeResource(core::ptr::null_mut()) as u32 as u64,
                win32::GetLastError(),
            ));
            answers
        };
        // The table on `rdex::winapi::resources` says what these are; the
        // host is asked so the table cannot drift from it.
        assert_eq!(
            host_null
                .iter()
                .map(|(_, value, error)| (*value, *error))
                .collect::<Vec<_>>(),
            vec![
                (0, ERROR_INVALID_PARAMETER),
                (0, ERROR_INVALID_PARAMETER),
                (0, LAST_ERROR_SENTINEL),
                (0, LAST_ERROR_SENTINEL)
            ],
            "the host's answers for SizeofResource(NULL), LoadResource(NULL), LockResource(NULL), FreeResource(NULL) are not the documented ones"
        );
        for (api, host_value, host_error) in host_null {
            guest.set_last_error(LAST_ERROR_SENTINEL);
            let args: &[u64] = match api {
                "SizeofResource" | "LoadResource" => &[0, 0],
                _ => &[0],
            };
            let value = guest.call(api, args).unwrap();
            let error = guest.last_error();
            assert_eq!(
                (value, error),
                (host_value, host_error),
                "{api}(NULL): the shim returns {value:#x} with last error {error}, the host {host_value:#x} with {host_error}"
            );
            agreed += 1;
        }
        // No resource directory at all.
        let mut code = Asm::at(TEXT_RVA);
        code.zero_eax().ret();
        let bare = Fixture::x64().section(Section::text(code.finish())).build();
        let path = dir.join("bare.dll");
        std::fs::write(&path, &bare).unwrap();
        let host_bare = HostFile::map(&path, &bare);
        let host_answer = match host_bare.find(int_resource(RT_VERSION), int_resource(1), None) {
            Some(rva) => Answer::Entry(rva),
            None => Answer::Missing(host_bare.last_error()),
        };
        assert_eq!(host_answer, Answer::Missing(ERROR_RESOURCE_DATA_NOT_FOUND));
        let mut bare_guest =
            Guest::of(PeProcess::from_bytes("bare.dll", &bare).unwrap(), languages);
        let shim = bare_guest.find(
            PeImage::load(&bare).unwrap().size_of_image(),
            u64::from(RT_VERSION),
            1,
            None,
        );
        assert_eq!(shim, host_answer, "a module with no resource directory");
        agreed += 1;
        // And the two codes the reader reports by level, against the host's
        // constants, so a renumbering cannot hide behind an agreeing pair.
        assert_eq!(
            ResourceMiss::Type.last_error(),
            ERROR_RESOURCE_TYPE_NOT_FOUND
        );
        assert_eq!(
            ResourceMiss::Name.last_error(),
            ERROR_RESOURCE_NAME_NOT_FOUND
        );

        eprintln!(
            "pe_resources oracle (names and codes): {agreed} string-name lookups, null-handle calls and directory-less lookups agreed with the host on the reader and the shim"
        );
    }
    // -----------------------------------------------------------------------
    // 4. `RT_STRING` against `LoadStringW` — wave 6 task 5 (item 16)
    // -----------------------------------------------------------------------

    /// `LoadStringW(module, id, &mut pointer, 0)`: the pointer form, which
    /// hands back the string's address inside the mapped resource and its
    /// length in UTF-16 units — the string itself, not a copy, so what is
    /// compared is the host's bytes. `None` when the host returns 0, which
    /// it does both for an id no block has and for an empty slot (the
    /// reason the reader omits empty slots).
    fn host_load_string(module: win32::Handle, id: u16) -> Option<(u64, String)> {
        let mut pointer: *const u16 = core::ptr::null();
        // SAFETY: the pointer form is documented (`cchBufferMax == 0`); the
        // module is mapped for the life of the handle; the length the host
        // returns is the length of the units it points at.
        let length = unsafe {
            win32::LoadStringW(
                module,
                u32::from(id),
                (&mut pointer as *mut *const u16).cast::<u16>(),
                0,
            )
        };
        if length <= 0 || pointer.is_null() {
            return None;
        }
        // SAFETY: `length` units at `pointer`, inside the host's mapping.
        let units = unsafe { std::slice::from_raw_parts(pointer, length as usize) };
        Some((pointer as u64, String::from_utf16_lossy(units)))
    }

    /// Every `.mui` under `System32\<language>` for the languages this
    /// host may carry, sorted — the string tables the inbox DLLs' strings
    /// actually live in. Every file, no bound: the whole leg is ten
    /// seconds on 1,811 files (fix round 1, L4 — the bound went).
    fn mui_files() -> Vec<PathBuf> {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let mut paths = Vec::new();
        for language in ["en-US", "ru-RU", "de-DE"] {
            let Ok(entries) = std::fs::read_dir(Path::new(&root).join("System32").join(language))
            else {
                continue;
            };
            let mut here: Vec<PathBuf> = entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| {
                    path.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("mui"))
                })
                .collect();
            here.sort();
            paths.extend(here);
        }
        paths
    }

    /// The locale name (`ru-RU`) of a `LANGID`, through the host's own
    /// `LCIDToLocaleName`, or `None` when the host has no name for it.
    fn locale_name(language: u16) -> Option<String> {
        let mut buffer = [0u16; 85];
        // SAFETY: the buffer is 85 units, `LOCALE_NAME_MAX_LENGTH`, and its
        // length is passed.
        let written =
            unsafe { win32::LCIDToLocaleName(u32::from(language), buffer.as_mut_ptr(), 85, 0) };
        if written <= 1 {
            return None;
        }
        Some(String::from_utf16_lossy(&buffer[..(written as usize) - 1]))
    }

    /// The `.mui` companions the host may serve `name`'s strings from,
    /// under the thread's and the user's UI language, decoded with the
    /// host's language pair — `(path, id -> text)` for each that exists.
    fn companion_tables(
        name: &str,
        languages: ResourceLanguages,
    ) -> Vec<(PathBuf, std::collections::BTreeMap<u16, String>)> {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let mut out = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for language in [languages.thread, languages.user] {
            let Some(locale) = locale_name(language) else {
                continue;
            };
            if !seen.insert(locale.clone()) {
                continue;
            }
            let path = Path::new(&root)
                .join("System32")
                .join(&locale)
                .join(format!("{name}.mui"));
            let file = match crate::host_files::read(&path) {
                Ok(file) => file,
                Err(failure) if failure.is_absent() => continue,
                Err(failure) => panic!("this host cannot read {failure}"),
            };
            let image = PeImage::load(&file)
                .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
            let resources = read_pe_resources(&image)
                .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
            let table = rdex::pe_resources::string_table_with(&resources, &image, languages)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            out.push((path, table.into_iter().collect()));
        }
        out
    }

    /// **The string tables against `LoadStringW`.** Two legs:
    ///
    /// 1. Every `.mui` under `System32\en-US`, `ru-RU` and `de-DE` (the
    ///    languages this host carries; 1,811 files mapped, 19,830 blocks,
    ///    163,433 strings measured 2026-09-19), mapped by the host as an
    ///    image resource. For every
    ///    block the reader decodes, all sixteen ids are asked of
    ///    `LoadStringW` on that mapping: a decoded string must be the
    ///    host's, unit for unit, and an omitted slot must be a 0 from the
    ///    host. For blocks 1 to 64 the reader does not have, the host must
    ///    return 0 for every id. The reader is handed the host's own
    ///    `(thread, user)` language pair so a block present in two
    ///    languages resolves to the leaf the host resolves to.
    /// 2. The four reference modules **really loaded**: `LoadStringW` on
    ///    the loaded module for the ids of blocks 1 to 64. Since 19H1 an
    ///    inbox DLL's strings live in its `.mui` companion, so the host
    ///    serves them from **outside** the module and the file's own tree
    ///    has none — the wave-4 rule: a block the host serves from outside
    ///    the module is counted and named, not compared; a block served
    ///    from inside must equal the reader's. Measured: every string the
    ///    host returns on this leg is a MUI redirect — and since fix round
    ///    1 (L5) each redirected block is held to rdex's decode of the
    ///    companion `.mui` under the thread's or the user's UI locale
    ///    (`LCIDToLocaleName`), which is the guest's whole `LoadStringW`
    ///    path on an inbox DLL; a block no companion carries is a named
    ///    skip.
    ///
    /// Rule 3 for the id arithmetic: an id computed as `block * 16 + slot`
    /// (one block off) is red on the first block of the first file —
    /// `LoadStringW` returns another block's string, or nothing.
    #[test]
    fn every_string_of_every_block_is_what_load_string_returns() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let languages = host_languages();

        // Leg 1: the MUI files.
        let mut files = 0usize;
        let mut blocks = 0usize;
        let mut strings = 0usize;
        let mut empties = 0usize;
        let mut absent_blocks = 0usize;
        let mut refused: Vec<String> = Vec::new();
        let mut unread = crate::host_files::HostFiles::new();
        for path in mui_files() {
            let Some(file) = unread.read(&path) else {
                continue;
            };
            let Ok(image) = PeImage::load(&file) else {
                continue;
            };
            let resources = match read_pe_resources(&image) {
                Ok(resources) => resources,
                Err(error) => {
                    refused.push(format!("{}: {error:#}", path.display()));
                    continue;
                }
            };
            let tables = match rdex::pe_resources::string_tables(&resources, &image) {
                Ok(tables) => tables,
                Err(error) => {
                    refused.push(format!("{}: {error}", path.display()));
                    continue;
                }
            };
            let table = rdex::pe_resources::string_table_with(&resources, &image, languages)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            let ours: std::collections::BTreeMap<u16, String> = table.into_iter().collect();
            let present: std::collections::BTreeSet<u16> = tables.iter().map(|t| t.block).collect();
            let host = HostFile::map(&path, &file);
            let name = path.display();
            for &block in &present {
                let first = (block - 1) * 16;
                for slot in 0..16u16 {
                    let id = first + slot;
                    let theirs = host_load_string(host.handle, id);
                    match (ours.get(&id), theirs) {
                        (Some(text), Some((at, host_text))) => {
                            assert_eq!(
                                text, &host_text,
                                "{name}: string {id} (block {block}, slot {slot}) differs from LoadStringW"
                            );
                            assert!(
                                at >= host.view,
                                "{name}: LoadStringW pointed outside the mapping for id {id}"
                            );
                            strings += 1;
                        }
                        (None, None) => empties += 1,
                        (Some(text), None) => panic!(
                            "{name}: the reader decodes string {id} (block {block}, slot {slot}) as {text:?}, LoadStringW returns nothing"
                        ),
                        (None, Some((_, host_text))) => panic!(
                            "{name}: LoadStringW returns {host_text:?} for id {id} (block {block}, slot {slot}), the reader has no string there"
                        ),
                    }
                }
                blocks += 1;
            }
            for block in 1..=STRING_BLOCKS {
                if present.contains(&block) {
                    continue;
                }
                let first = (block - 1) * 16;
                for slot in 0..16u16 {
                    let id = first + slot;
                    assert!(
                        host_load_string(host.handle, id).is_none(),
                        "{name}: LoadStringW returns a string for id {id} of block {block}, which the reader's tree does not have"
                    );
                }
                absent_blocks += 1;
            }
            files += 1;
        }
        assert!(
            refused.is_empty(),
            "the reader refused a shipped .mui (full result or named refusal, and a shipped file is the former):\n  {}",
            refused.join("\n  ")
        );

        // Leg 2: the loaded reference modules and the MUI redirect rule —
        // and, since fix round 1 (L5), the redirected strings held to
        // rdex's decode of the companion `.mui` the host serves them
        // from: `LoadStringW(module, id)` on the really loaded module
        // against `string_table_with(host languages)` over
        // `System32\<thread or user UI locale>\<name>.mui`. That is the
        // whole path a guest's `LoadStringW` on an inbox DLL takes, end to
        // end. A block no companion carries is a named skip.
        let mut redirected: Vec<String> = Vec::new();
        let mut redirected_compared = 0usize;
        let mut redirected_unmatched: Vec<String> = Vec::new();
        let mut compared_inside = 0usize;
        let mut modules = 0usize;
        for (path, name) in REFERENCE_MODULES {
            let (image, resources) = file_resources(path);
            let module = host_module(name);
            let base = module as u64;
            let size = image.size_of_image();
            let table = rdex::pe_resources::string_table_with(&resources, &image, languages)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            let companions = companion_tables(name, languages);
            let ours: std::collections::BTreeMap<u16, String> = table.into_iter().collect();
            let mut own_blocks = 0usize;
            for block in 1..=STRING_BLOCKS {
                let where_from = host_find(
                    module,
                    base,
                    size,
                    int_resource(RT_STRING),
                    int_resource(block),
                    None,
                );
                let first = (block - 1) * 16;
                match where_from {
                    Answer::Outside(at) => {
                        let served: Vec<(u16, String)> = (0..16u16)
                            .filter_map(|slot| {
                                host_load_string(module, first + slot)
                                    .map(|(_, text)| (first + slot, text))
                            })
                            .collect();
                        // The companion that carries this block, if any.
                        let companion = companions.iter().find(|(_, table)| {
                            (0..16u16).any(|slot| table.contains_key(&(first + slot)))
                        });
                        match companion {
                            Some((companion_path, ours)) => {
                                for slot in 0..16u16 {
                                    let id = first + slot;
                                    let theirs =
                                        served.iter().find(|(i, _)| *i == id).map(|(_, t)| t);
                                    assert_eq!(
                                        ours.get(&id),
                                        theirs,
                                        "{name}: string {id} (block {block}) served from the MUI differs from rdex's decode of {}",
                                        companion_path.display()
                                    );
                                    redirected_compared += 1;
                                }
                                redirected.push(format!(
                                    "{name} RT_STRING block {block} served from {at:#x}, outside [{base:#x}, {:#x}): {} strings equal to rdex's decode of {}",
                                    base + size,
                                    served.len(),
                                    companion_path.display()
                                ));
                            }
                            None => {
                                redirected_unmatched.push(format!(
                                    "{name} RT_STRING block {block} served from {at:#x}: {} strings, and no companion under the thread's or the user's UI locale carries block {block} — not compared",
                                    served.len()
                                ));
                            }
                        }
                    }
                    Answer::Entry(_) => {
                        own_blocks += 1;
                        for slot in 0..16u16 {
                            let id = first + slot;
                            let theirs = host_load_string(module, id).map(|(_, text)| text);
                            assert_eq!(
                                ours.get(&id),
                                theirs.as_ref(),
                                "{name}: string {id} differs from LoadStringW on the loaded module"
                            );
                            compared_inside += 1;
                        }
                    }
                    Answer::Missing(_) => {
                        for slot in 0..16u16 {
                            let id = first + slot;
                            assert!(
                                !ours.contains_key(&id),
                                "{name}: the reader has string {id}, the host has no block {block}"
                            );
                            assert!(
                                host_load_string(module, id).is_none(),
                                "{name}: LoadStringW returns a string for id {id} with no block {block} anywhere"
                            );
                        }
                    }
                }
            }
            // The file's own tree and the host agree on how many blocks
            // the module itself carries.
            let file_blocks = rdex::pe_resources::string_tables(&resources, &image)
                .unwrap()
                .iter()
                .map(|t| t.block)
                .collect::<std::collections::BTreeSet<_>>()
                .len();
            assert_eq!(
                file_blocks, own_blocks,
                "{name}: the file's tree has {file_blocks} string blocks, the host finds {own_blocks} inside the module"
            );
            modules += 1;
        }

        assert_eq!(modules, REFERENCE_MODULES.len());
        // Measured 2026-09-19 on this host (en-US 287 files, ru-RU 1,524):
        // 1,811 files, 19,830 blocks, 163,433 strings. The floor is what
        // `en-US` alone carries (287 files, 4,336 blocks, 41,652 strings),
        // so a host with one language directory still meets it and one
        // with none is red.
        assert!(
            files >= 250 && strings >= 40_000,
            "only {files} .mui files and {strings} strings were compared with LoadStringW; {}",
            unread.report()
        );
        eprintln!(
            "pe_resources oracle (LoadStringW): {files} .mui files ({}), {blocks} RT_STRING blocks, {strings} strings equal to LoadStringW's unit for unit, {empties} empty slots 0 on both sides, {absent_blocks} absent blocks 0 on the host for every id; {modules} loaded reference modules, {compared_inside} ids compared inside the module, {} MUI-redirected blocks compared end to end through the companion ({redirected_compared} ids), {} redirected blocks with no companion (named, not compared):\n  {}\n  {}",
            unread.summary(),
            redirected.len(),
            redirected_unmatched.len(),
            redirected.join("\n  "),
            redirected_unmatched.join("\n  ")
        );
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
