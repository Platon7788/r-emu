//! Wave 6, task 4: the provenance and identity readers against the
//! **host** — `imagehlp`'s checksum, `dbghelp`'s directory lookup on a
//! managed image the loader mapped, the signer's own digest inside every
//! Authenticode signature (with `WinVerifyTrust` accepting the file),
//! `pefile`'s import hash and Rich header, `dumpbin`'s dynamic value
//! relocation listing, and `link.exe`'s answer to each mitigation switch on
//! the D2 fixtures.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! Every reference is the host machine layer or a tool that ships with it,
//! and what is being compared is `rdex`'s reading of a PE structure or a
//! hash over one. A red case is a **PE reader** defect (`docs/CLAIMS.md`
//! draws the line); nothing here executes an instruction.
//!
//! # What is compared, and against what
//!
//! | reader | reference | population |
//! |---|---|---|
//! | `checksum`, `checksum_matches` | `imagehlp!CheckSumMappedFile` on the same bytes | the nine `REFERENCE_MODULES`, a fixture, an odd-length fixture; `pefile.generate_checksum()` as a third statement |
//! | `read_clr_header` | `dbghelp!ImageDirectoryEntryToDataEx(COM_DESCRIPTOR)` on the image the host mapped with `LOAD_LIBRARY_AS_IMAGE_RESOURCE` | the first of `MANAGED_CANDIDATES` present (`mscorlib.dll`; a `dotnet` shared `System.Private.CoreLib.dll`); named skip without one |
//! | `read_rich_header`, `rich_hash` | `object`'s independent `RichHeaderInfo` decoder, `pefile`'s `parse_rich_header` / `get_rich_header_hash`, and the checksum rule stated in `pe_provenance_test.rs` | the nine; `checksum_ok` required on every one (all Microsoft-linked) |
//! | `overlay` | the certificate table `imagehlp`-walked by `read_pe_certificates` (already held to `ImageEnumerateCertificates` by its own oracle) lies inside the overlay | the eight signed samples |
//! | `authentihash` | the `SpcIndirectDataContent` digest `CryptQueryObject` + `CryptMsgGetParam(CMSG_CONTENT_PARAM)` extract from the signature, **and** `WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2)` returning 0 for the file | the eight signed samples |
//! | `imphash` | `pefile.get_imphash()` — VirusTotal's convention is defined as pefile's — beside an independent walk over `object`'s import table | the nine (`ntdll.dll` imports nothing: `None` on both sides) |
//! | `security_features` | `link.exe`'s own output for `seh.c` built with and without `/DYNAMICBASE`, `/HIGHENTROPYVA`, `/NXCOMPAT`, `/guard:cf`, `/CETCOMPAT`, `/SAFESEH` (x86), `/GS` | nine D2 builds |
//! | `read_dynamic_relocation_table` | `dumpbin /loadconfig`'s listing, fixup for fixup | `kernel32.dll` (function overrides), `ntoskrnl.exe` (the retpoline trio and absolute symbols) |
//!
//! # Host requirements
//!
//! **Windows on x86-64.** `RDEX_REQUIRE_PE_PROVENANCE_ORACLE=1` turns every
//! skip in this file — host, `pefile`, `dumpbin`, the compilers, a managed
//! image — into a failure naming what was missing, and `cargo xtask gate`
//! sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` and this changes nothing about
//! that. `tests/` is a separate crate and is deliberately exempt: asking
//! `imagehlp`, `crypt32` and `wintrust` is the entire point.

use std::sync::atomic::{AtomicUsize, Ordering};

mod cxx_fixture;
mod pe_fixture;

/// The strict-mode variable. `cargo xtask gate` sets it; `xtask` has a test
/// that derives `ORACLE_STRICT_ENV` from the sources.
const REQUIRE_PE_PROVENANCE_ORACLE: &str = "RDEX_REQUIRE_PE_PROVENANCE_ORACLE";

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var(REQUIRE_PE_PROVENANCE_ORACLE).as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], with both inputs as
/// arguments so the strict-mode panic can be exercised on a Windows host.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_PE_PROVENANCE_ORACLE=1 but this host is not Windows on x86-64: the provenance and identity comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so imagehlp, crypt32 and wintrust cannot be asked for the references rdex's provenance readers are held to"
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
fn the_pe_provenance_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !host_can_run_the_oracle(),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Nothing reads this. The `const _` at the end of the file names it
    /// under the gate's own condition, so a host the gate says can run the
    /// oracle whose comparisons are not compiled is a build error by name.
    pub(super) const COMPILED: () = ();

    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use md5::{Digest as _, Md5};
    use object::LittleEndian as LE;
    use object::read::pe::{ImageNtHeaders, RichHeaderInfo};

    use rdex::pe_clr::DIRECTORY_COM_DESCRIPTOR;
    use rdex::pe_dvrt::{DvrtFixup, DvrtKind};
    use rdex::pe_image::{checksum, checksum_matches, overlay};
    use rdex::pe_rich::{read_rich_header, rich_hash};
    use rdex::{
        DigestAlgorithm, PeImage, PeInspect, authentihash, imphash, read_clr_header,
        read_dynamic_relocation_table, read_pe_certificates, security_features,
    };

    use super::REQUIRE_PE_PROVENANCE_ORACLE;
    use super::cxx_fixture::{self, Target};
    use super::pe_fixture::{Fixture, Section};

    /// The images compared, as `(path, module name)`: the nine of
    /// `structure_census.rs::PE_SAMPLE`, so this file adds no image to the
    /// census's denominator. `esent.dll` is the unsigned one (catalog-signed
    /// on this host, no embedded signature) and is the named skip of the
    /// Authenticode leg; `ntdll.dll` imports nothing and is the `None` case
    /// of the import-hash leg.
    const REFERENCE_MODULES: &[(&str, &str)] = &[
        ("C:\\Windows\\System32\\wintrust.dll", "wintrust.dll"),
        ("C:\\Windows\\System32\\netapi32.dll", "netapi32.dll"),
        ("C:\\Windows\\System32\\dbghelp.dll", "dbghelp.dll"),
        ("C:\\Windows\\System32\\winhttp.dll", "winhttp.dll"),
        ("C:\\Windows\\System32\\esent.dll", "esent.dll"),
        ("C:\\Windows\\System32\\kernel32.dll", "kernel32.dll"),
        ("C:\\Windows\\System32\\ntdll.dll", "ntdll.dll"),
        ("C:\\Windows\\System32\\advapi32.dll", "advapi32.dll"),
        ("C:\\Windows\\System32\\shlwapi.dll", "shlwapi.dll"),
    ];

    /// The images the DVRT leg compares with `dumpbin`. `kernel32.dll`
    /// carries a `FUNCTION_OVERRIDE` table; `ntoskrnl.exe` — not a DLL and
    /// not in the census sample, listed here for what it alone has — the
    /// import-, indirect- and switch-table retpoline relocations and a dozen
    /// absolute-symbol tables (measured 2026-09-19).
    const DVRT_MODULES: &[&str] = &[
        "C:\\Windows\\System32\\kernel32.dll",
        "C:\\Windows\\System32\\ntoskrnl.exe",
    ];

    /// Where a managed image may be on this host, first found wins:
    /// the .NET Framework's `mscorlib.dll`, then any `dotnet` shared
    /// runtime's `System.Private.CoreLib.dll`.
    fn managed_candidates() -> Vec<PathBuf> {
        let mut candidates = vec![PathBuf::from(
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll",
        )];
        let shared = Path::new(r"C:\Program Files\dotnet\shared\Microsoft.NETCore.App");
        if let Ok(versions) = std::fs::read_dir(shared) {
            let mut versions: Vec<PathBuf> = versions
                .flatten()
                .map(|entry| entry.path().join("System.Private.CoreLib.dll"))
                .collect();
            versions.sort();
            candidates.extend(versions);
        }
        candidates
    }

    /// A skip that the strict variable turns into a failure.
    fn skip(reason: &str) {
        if std::env::var(REQUIRE_PE_PROVENANCE_ORACLE).as_deref() == Ok("1") {
            panic!(
                "RDEX_REQUIRE_PE_PROVENANCE_ORACLE=1 but {reason}; the comparisons that need it did not run, so this test verified nothing"
            );
        }
        eprintln!("skipping: {reason}");
    }

    #[allow(non_snake_case)]
    mod win32 {
        use core::ffi::c_void;

        pub type Handle = *mut c_void;

        pub const LOAD_LIBRARY_AS_DATAFILE: u32 = 0x0000_0002;
        pub const LOAD_LIBRARY_AS_IMAGE_RESOURCE: u32 = 0x0000_0020;

        unsafe extern "system" {
            pub fn LoadLibraryW(name: *const u16) -> Handle;
            pub fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
            pub fn FreeLibrary(module: Handle) -> i32;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
            pub fn GetLastError() -> u32;
        }

        /// `PIMAGE_NT_HEADERS CheckSumMappedFile(PVOID BaseAddress, DWORD FileLength, PDWORD HeaderSum, PDWORD CheckSum)`.
        pub type CheckSumMappedFile =
            unsafe extern "system" fn(*const u8, u32, *mut u32, *mut u32) -> *const c_void;

        /// `PVOID ImageDirectoryEntryToDataEx(PVOID Base, BOOLEAN MappedAsImage, USHORT DirectoryEntry, PULONG Size, PIMAGE_SECTION_HEADER *FoundHeader)`.
        pub type ImageDirectoryEntryToDataEx = unsafe extern "system" fn(
            *const c_void,
            u8,
            u16,
            *mut u32,
            *mut *mut c_void,
        ) -> *const c_void;

        /// `BOOL CryptQueryObject(DWORD dwObjectType, const void *pvObject, DWORD dwExpectedContentTypeFlags, DWORD dwExpectedFormatTypeFlags, DWORD dwFlags, DWORD *pdwMsgAndCertEncodingType, DWORD *pdwContentType, DWORD *pdwFormatType, HCERTSTORE *phCertStore, HCRYPTMSG *phMsg, const void **ppvContext)`.
        pub type CryptQueryObject = unsafe extern "system" fn(
            u32,
            *const c_void,
            u32,
            u32,
            u32,
            *mut u32,
            *mut u32,
            *mut u32,
            *mut Handle,
            *mut Handle,
            *mut *const c_void,
        ) -> i32;
        /// `BOOL CryptMsgGetParam(HCRYPTMSG hCryptMsg, DWORD dwParamType, DWORD dwIndex, void *pvData, DWORD *pcbData)`.
        pub type CryptMsgGetParam =
            unsafe extern "system" fn(Handle, u32, u32, *mut u8, *mut u32) -> i32;
        /// `BOOL CryptMsgClose(HCRYPTMSG)`.
        pub type CryptMsgClose = unsafe extern "system" fn(Handle) -> i32;
        /// `BOOL CertCloseStore(HCERTSTORE, DWORD)`.
        pub type CertCloseStore = unsafe extern "system" fn(Handle, u32) -> i32;

        pub const CERT_QUERY_OBJECT_FILE: u32 = 1;
        pub const CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED: u32 = 1 << 10;
        pub const CERT_QUERY_FORMAT_FLAG_BINARY: u32 = 1 << 1;
        pub const CMSG_CONTENT_PARAM: u32 = 2;

        /// `LONG WinVerifyTrust(HWND hwnd, GUID *pgActionID, LPVOID pWVTData)`.
        pub type WinVerifyTrust =
            unsafe extern "system" fn(Handle, *const Guid, *mut c_void) -> i32;

        #[repr(C)]
        pub struct Guid {
            pub d1: u32,
            pub d2: u16,
            pub d3: u16,
            pub d4: [u8; 8],
        }

        /// `WINTRUST_ACTION_GENERIC_VERIFY_V2`.
        pub const WINTRUST_ACTION_GENERIC_VERIFY_V2: Guid = Guid {
            d1: 0x00AA_C56B,
            d2: 0xCD44,
            d3: 0x11d0,
            d4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
        };

        #[repr(C)]
        pub struct WintrustFileInfo {
            pub cb_struct: u32,
            pub path: *const u16,
            pub file: Handle,
            pub known_subject: *const Guid,
        }

        #[repr(C)]
        pub struct WintrustData {
            pub cb_struct: u32,
            pub policy_callback_data: *mut c_void,
            pub sip_client_data: *mut c_void,
            pub ui_choice: u32,
            pub revocation_checks: u32,
            pub union_choice: u32,
            pub file: *mut WintrustFileInfo,
            pub state_action: u32,
            pub state_data: Handle,
            pub url_reference: *const u16,
            pub prov_flags: u32,
            pub ui_context: u32,
            pub signature_settings: *mut c_void,
        }

        pub const WTD_UI_NONE: u32 = 2;
        pub const WTD_REVOKE_NONE: u32 = 0;
        pub const WTD_CHOICE_FILE: u32 = 1;
        pub const WTD_STATEACTION_VERIFY: u32 = 1;
        pub const WTD_STATEACTION_CLOSE: u32 = 2;
        pub const WTD_REVOCATION_CHECK_NONE: u32 = 0x10;
        pub const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x1000;
        pub const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn last_error() -> u32 {
        // SAFETY: reading the calling thread's last error.
        unsafe { win32::GetLastError() }
    }

    /// `GetProcAddress(LoadLibraryW(dll), name)`, asserting both.
    fn system_export(dll: &str, name: &std::ffi::CStr) -> *const core::ffi::c_void {
        // SAFETY: `wide` NUL-terminates; the module handle is never released.
        let module = unsafe { win32::LoadLibraryW(wide(dll).as_ptr()) };
        assert!(
            !module.is_null(),
            "this host cannot load `{dll}` (GetLastError = {}), so it cannot be the reference",
            last_error()
        );
        // SAFETY: the module is live and `name` is NUL-terminated.
        let address = unsafe { win32::GetProcAddress(module, name.as_ptr() as *const u8) };
        assert!(
            !address.is_null(),
            "this host's {dll} does not export {name:?}"
        );
        address
    }

    macro_rules! resolve {
        ($dll:literal, $name:literal, $ty:ty) => {{
            let address = system_export($dll, $name);
            // SAFETY: the export has the documented signature its type spells.
            unsafe { std::mem::transmute::<*const core::ffi::c_void, $ty>(address) }
        }};
    }

    fn read(path: &str) -> Vec<u8> {
        std::fs::read(path).unwrap_or_else(|error| panic!("reading `{path}`: {error}"))
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // =======================================================================
    // Checksum vs imagehlp
    // =======================================================================

    /// `(HeaderSum, CheckSum)` from `CheckSumMappedFile` over `file`'s
    /// bytes. The function reads `(FileLength + 1) / 2` words, one byte past
    /// an odd-length buffer, so the buffer is given a zero guard byte.
    fn host_checksum(api: win32::CheckSumMappedFile, file: &[u8]) -> (u32, u32) {
        let mut buffer = Vec::with_capacity(file.len() + 1);
        buffer.extend_from_slice(file);
        buffer.push(0);
        let mut header_sum = 0u32;
        let mut check_sum = 0u32;
        // SAFETY: the buffer holds `file.len()` bytes plus a guard; both
        // out-pointers are live locals.
        let nt = unsafe {
            api(
                buffer.as_ptr(),
                file.len() as u32,
                &mut header_sum,
                &mut check_sum,
            )
        };
        assert!(
            !nt.is_null(),
            "CheckSumMappedFile refused a {}-byte image (GetLastError = {})",
            file.len(),
            last_error()
        );
        (header_sum, check_sum)
    }

    #[test]
    fn the_checksum_equals_imagehlps_on_every_sample_and_on_fixtures() {
        let api = resolve!(
            "imagehlp.dll",
            c"CheckSumMappedFile",
            win32::CheckSumMappedFile
        );
        let mut compared = 0usize;
        let mut matching = 0usize;
        let mut lines = Vec::new();

        let fixture = Fixture::x64()
            .section(Section::text(vec![0x90; 0x40]))
            .section(Section::data((0..=255u8).cycle().take(0x300).collect()))
            .build();
        let mut odd = fixture.clone();
        odd.push(0x7F);
        let mut with_field = fixture.clone();
        let computed = checksum(&fixture).unwrap();
        let field = u32::from_le_bytes(fixture[0x3c..0x40].try_into().unwrap()) as usize + 24 + 64;
        with_field[field..field + 4].copy_from_slice(&computed.to_le_bytes());

        let mut population: Vec<(String, Vec<u8>)> = REFERENCE_MODULES
            .iter()
            .map(|&(path, name)| (name.to_string(), read(path)))
            .collect();
        population.push(("fixture".into(), fixture));
        population.push(("fixture+1 byte".into(), odd));
        population.push(("fixture with its checksum written".into(), with_field));

        for (name, file) in &population {
            let (header_sum, check_sum) = host_checksum(api, file);
            let ours = checksum(file).unwrap_or_else(|error| panic!("{name}: {error:#}"));
            assert_eq!(
                ours, check_sum,
                "{name}: rdex computes checksum {ours:#x}, CheckSumMappedFile {check_sum:#x} (header says {header_sum:#x})"
            );
            let inspect = PeInspect::from_bytes(file).unwrap();
            assert_eq!(inspect.checksum(file).unwrap(), check_sum);
            let matches = checksum_matches(file).unwrap();
            let expected = (header_sum != 0).then_some(header_sum == check_sum);
            assert_eq!(matches, expected, "{name}: checksum_matches");
            compared += 1;
            if matches == Some(true) {
                matching += 1;
            }
            lines.push(format!(
                "  {name}: CheckSum {check_sum:#010x}, header {header_sum:#010x}, {}",
                match matches {
                    Some(true) => "matches",
                    Some(false) => "does not match",
                    None => "field is zero",
                }
            ));
        }
        eprintln!(
            "pe-provenance oracle (checksum): {compared} files equal CheckSumMappedFile's CheckSum ({matching} with a matching header field):\n{}",
            lines.join("\n")
        );
        assert_eq!(compared, REFERENCE_MODULES.len() + 3);
        assert!(
            matching >= REFERENCE_MODULES.len(),
            "every shipped System32 image carries a checksum that verifies (measured 2026-09-19: all nine); {matching} did"
        );
    }

    // =======================================================================
    // CLR header vs ImageDirectoryEntryToDataEx
    // =======================================================================

    /// An `IMAGE_COR20_HEADER` as read from the host's mapped bytes here,
    /// field by field — the second statement of the layout.
    fn host_clr_fields(bytes: &[u8]) -> Vec<(&'static str, u64)> {
        let u32_at =
            |at: usize| u64::from(u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()));
        let u16_at =
            |at: usize| u64::from(u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()));
        vec![
            ("cb", u32_at(0)),
            ("MajorRuntimeVersion", u16_at(4)),
            ("MinorRuntimeVersion", u16_at(6)),
            ("MetaData.rva", u32_at(8)),
            ("MetaData.size", u32_at(12)),
            ("Flags", u32_at(0x10)),
            ("EntryPoint", u32_at(0x14)),
            ("Resources.rva", u32_at(0x18)),
            ("Resources.size", u32_at(0x1c)),
            ("StrongNameSignature.rva", u32_at(0x20)),
            ("StrongNameSignature.size", u32_at(0x24)),
            ("CodeManagerTable.rva", u32_at(0x28)),
            ("CodeManagerTable.size", u32_at(0x2c)),
            ("VTableFixups.rva", u32_at(0x30)),
            ("VTableFixups.size", u32_at(0x34)),
            ("ExportAddressTableJumps.rva", u32_at(0x38)),
            ("ExportAddressTableJumps.size", u32_at(0x3c)),
            ("ManagedNativeHeader.rva", u32_at(0x40)),
            ("ManagedNativeHeader.size", u32_at(0x44)),
        ]
    }

    #[test]
    fn the_clr_header_equals_image_directory_entry_to_data_ex_on_a_managed_image() {
        let Some(path) = managed_candidates().into_iter().find(|p| p.is_file()) else {
            skip(
                "no managed image is installed at any of the candidate paths (the .NET Framework's mscorlib.dll, a dotnet shared System.Private.CoreLib.dll), so ImageDirectoryEntryToDataEx cannot be asked for a COM descriptor",
            );
            return;
        };
        let path_text = path.display().to_string();
        let file = read(&path_text);
        let to_data = resolve!(
            "dbghelp.dll",
            c"ImageDirectoryEntryToDataEx",
            win32::ImageDirectoryEntryToDataEx
        );

        // SAFETY: `wide` NUL-terminates; the flags are a documented
        // combination; the handle is freed below.
        let handle = unsafe {
            win32::LoadLibraryExW(
                wide(&path_text).as_ptr(),
                core::ptr::null_mut(),
                win32::LOAD_LIBRARY_AS_DATAFILE | win32::LOAD_LIBRARY_AS_IMAGE_RESOURCE,
            )
        };
        assert!(
            !handle.is_null(),
            "the host would not map `{path_text}` as an image resource (GetLastError = {})",
            last_error()
        );
        let raw = handle as u64;
        assert_eq!(
            raw & 0xf,
            2,
            "`{path_text}`: expected an image-resource handle, got tag {:#x}",
            raw & 0xf
        );
        let base = (raw & !0xf) as *const core::ffi::c_void;
        let mut size = 0u32;
        // SAFETY: the mapping is live until `FreeLibrary`; `size` is a live
        // local; a null FoundHeader is "not wanted".
        let data = unsafe {
            to_data(
                base,
                1,
                DIRECTORY_COM_DESCRIPTOR as u16,
                &mut size,
                core::ptr::null_mut(),
            )
        };
        assert!(
            !data.is_null(),
            "`{path_text}`: the host finds no COM descriptor directory in a managed image"
        );
        assert!(
            size >= 72,
            "`{path_text}`: the host's COM descriptor directory is {size} bytes"
        );
        // SAFETY: `data` points at `size` mapped bytes of the image.
        let host_bytes = unsafe { std::slice::from_raw_parts(data as *const u8, 72) }.to_vec();
        let host_rva = (data as u64).wrapping_sub(raw & !0xf) as u32;
        // SAFETY: released once.
        unsafe {
            win32::FreeLibrary(handle);
        }

        let ours = read_clr_header(&file)
            .unwrap_or_else(|error| panic!("`{path_text}`: {error:#}"))
            .expect("a managed image has a CLR header");
        let our_fields = vec![
            ("cb", u64::from(ours.cb)),
            ("MajorRuntimeVersion", u64::from(ours.runtime_version.0)),
            ("MinorRuntimeVersion", u64::from(ours.runtime_version.1)),
            ("MetaData.rva", u64::from(ours.metadata.0)),
            ("MetaData.size", u64::from(ours.metadata.1)),
            ("Flags", u64::from(ours.flags)),
            ("EntryPoint", u64::from(ours.entry_point_token_or_rva)),
            ("Resources.rva", u64::from(ours.resources.0)),
            ("Resources.size", u64::from(ours.resources.1)),
            (
                "StrongNameSignature.rva",
                u64::from(ours.strong_name_signature.0),
            ),
            (
                "StrongNameSignature.size",
                u64::from(ours.strong_name_signature.1),
            ),
            ("CodeManagerTable.rva", u64::from(ours.code_manager_table.0)),
            (
                "CodeManagerTable.size",
                u64::from(ours.code_manager_table.1),
            ),
            ("VTableFixups.rva", u64::from(ours.vtable_fixups.0)),
            ("VTableFixups.size", u64::from(ours.vtable_fixups.1)),
            (
                "ExportAddressTableJumps.rva",
                u64::from(ours.export_address_table_jumps.0),
            ),
            (
                "ExportAddressTableJumps.size",
                u64::from(ours.export_address_table_jumps.1),
            ),
            (
                "ManagedNativeHeader.rva",
                u64::from(ours.managed_native_header.0),
            ),
            (
                "ManagedNativeHeader.size",
                u64::from(ours.managed_native_header.1),
            ),
        ];
        let host_fields = host_clr_fields(&host_bytes);
        assert_eq!(
            our_fields, host_fields,
            "`{path_text}`: the CLR header differs from the host's bytes"
        );

        // The directory itself: the host's RVA is the slot's.
        let inspect = PeInspect::from_bytes(&file).unwrap_or_else(|error| {
            panic!("`{path_text}`: PeInspect refuses a managed image: {error:#}")
        });
        assert_eq!(inspect.clr_header(&file).unwrap(), Some(ours));
        let slot = super::pe_fixture_free_directory(&file, DIRECTORY_COM_DESCRIPTOR);
        assert_eq!(
            slot,
            Some((host_rva, size)),
            "`{path_text}`: the directory slot vs the host's data pointer"
        );
        let refusal = PeImage::load(&file)
            .err()
            .map(|e| format!("{e:#}"))
            .expect("load refuses a managed image");
        assert!(refusal.contains(".NET"), "{refusal}");

        eprintln!(
            "pe-provenance oracle (CLR): `{path_text}` — {} fields equal ImageDirectoryEntryToDataEx's bytes; runtime {}.{}, flags {:#x} (IL-only: {}), metadata at RVA {:#x} ({:#x} bytes)",
            our_fields.len(),
            ours.runtime_version.0,
            ours.runtime_version.1,
            ours.flags,
            ours.is_il_only(),
            ours.metadata.0,
            ours.metadata.1
        );
    }

    // =======================================================================
    // Rich header vs object's decoder, the checksum rule, and pefile
    // =======================================================================

    #[test]
    fn the_rich_header_agrees_with_objects_decoder_and_verifies_on_every_sample() {
        let mut compared = 0usize;
        let mut entries_compared = 0usize;
        let mut lines = Vec::new();
        for &(path, name) in REFERENCE_MODULES {
            let file = read(path);
            let e_lfanew = u64::from(u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()));
            let theirs = RichHeaderInfo::parse(&*file, e_lfanew).unwrap_or_else(|| {
                panic!("{name}: object finds no Rich header in a Microsoft-linked image")
            });
            let ours = read_rich_header(&file)
                .unwrap_or_else(|| panic!("{name}: rdex finds no Rich header where object does"));
            assert_eq!(ours.offset, theirs.offset as u64, "{name}: DanS offset");
            assert_eq!(ours.length, theirs.length as u64, "{name}: block length");
            assert_eq!(ours.xor_key, theirs.xor_key, "{name}: key");
            let their_entries: Vec<(u32, u32)> = theirs
                .unmasked_entries()
                .map(|entry| (entry.comp_id, entry.count))
                .collect();
            let our_entries: Vec<(u32, u32)> = ours
                .entries
                .iter()
                .map(|entry| (entry.comp_id(), entry.count))
                .collect();
            assert_eq!(our_entries, their_entries, "{name}: entries");
            assert!(
                ours.checksum_ok,
                "{name}: a Microsoft-linked image's Rich key {:#x} does not equal the checksum {:#x}",
                ours.xor_key, ours.expected_key
            );
            // The hash: MD5 of DanS, three zero DWORDs and the pairs in the
            // clear, computed here from object's entries.
            let mut clear = b"DanS".to_vec();
            clear.extend_from_slice(&[0u8; 12]);
            for (comp_id, count) in &their_entries {
                clear.extend_from_slice(&comp_id.to_le_bytes());
                clear.extend_from_slice(&count.to_le_bytes());
            }
            let expected: [u8; 16] = Md5::digest(&clear).into();
            assert_eq!(rich_hash(&file), Some(expected), "{name}: rich hash");
            let inspect = PeInspect::from_bytes(&file).unwrap();
            assert_eq!(inspect.rich_header(&file), Some(ours.clone()));
            assert_eq!(inspect.rich_hash(&file), Some(expected));
            compared += 1;
            entries_compared += our_entries.len();
            lines.push(format!(
                "  {name}: DanS at {:#x}, {} entries, key {:#010x} verifies, rich hash {}",
                ours.offset,
                ours.entries.len(),
                ours.xor_key,
                hex(&expected)
            ));
        }
        eprintln!(
            "pe-provenance oracle (Rich): {compared} images, {entries_compared} entries equal object's RichHeaderInfo, every key verifies:\n{}",
            lines.join("\n")
        );
        assert_eq!(compared, REFERENCE_MODULES.len());
        assert!(
            entries_compared >= 100,
            "nine System32 images carry well over a hundred entries between them (measured 2026-09-19); {entries_compared}"
        );
    }

    // =======================================================================
    // Overlay vs the certificate table
    // =======================================================================

    #[test]
    fn the_certificate_table_of_every_signed_sample_lies_inside_its_overlay() {
        let mut signed = 0usize;
        let mut exact = 0usize;
        let mut unsigned = Vec::new();
        let mut lines = Vec::new();
        for &(path, name) in REFERENCE_MODULES {
            let file = read(path);
            let certificates = read_pe_certificates(&file).unwrap();
            let overlay = overlay(&file).unwrap_or_else(|error| panic!("{name}: {error:#}"));
            if certificates.is_empty() {
                unsigned.push(name);
                lines.push(format!("  {name}: unsigned, overlay {overlay:?}"));
                continue;
            }
            let (offset, length) = overlay.unwrap_or_else(|| {
                panic!("{name}: a signed image has an overlay — its certificate table")
            });
            let table_start = certificates[0].offset;
            let table_end = certificates
                .iter()
                .map(|c| c.offset + u64::from(c.length))
                .max()
                .unwrap();
            assert!(
                table_start >= offset && table_end <= offset + length,
                "{name}: the certificate table {table_start:#x}..{table_end:#x} is not inside the overlay {offset:#x}..{:#x}",
                offset + length
            );
            // The directory's own (offset, size) — the whole table, its
            // padding included — is compared with the overlay exactly.
            let directory = super::pe_fixture_free_directory(&file, 4).unwrap();
            let directory_exact =
                u64::from(directory.0) == offset && u64::from(directory.1) == length;
            if directory_exact {
                exact += 1;
            }
            signed += 1;
            lines.push(format!(
                "  {name}: overlay {offset:#x}+{length:#x}, certificate directory {:#x}+{:#x}{}",
                directory.0,
                directory.1,
                if directory_exact {
                    " — exactly the overlay"
                } else {
                    ""
                }
            ));
        }
        eprintln!(
            "pe-provenance oracle (overlay): {signed} signed images have their certificate table inside the overlay, {exact} exactly equal to it; unsigned: {unsigned:?}\n{}",
            lines.join("\n")
        );
        assert!(
            signed >= 8,
            "eight of the nine samples are signed (measured 2026-09-18); {signed}"
        );
        assert_eq!(
            exact, signed,
            "on every signed System32 image the certificate directory is exactly the overlay (measured 2026-09-19)"
        );
    }

    // =======================================================================
    // Authentihash vs the signature's own digest, and WinVerifyTrust
    // =======================================================================

    /// A minimal DER walk: `(tag, content, rest)` of the TLV at the start of
    /// `bytes`.
    fn der(bytes: &[u8]) -> (u8, &[u8], &[u8]) {
        let tag = bytes[0];
        let (length, header) = if bytes[1] & 0x80 == 0 {
            (bytes[1] as usize, 2)
        } else {
            let n = (bytes[1] & 0x7f) as usize;
            let mut length = 0usize;
            for &b in &bytes[2..2 + n] {
                length = (length << 8) | b as usize;
            }
            (length, 2 + n)
        };
        (
            tag,
            &bytes[header..header + length],
            &bytes[header + length..],
        )
    }

    const OID_SHA1: &[u8] = &[0x2B, 0x0E, 0x03, 0x02, 0x1A];
    const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

    /// The `SpcIndirectDataContent` of `path`'s embedded signature as
    /// `(algorithm, digest)`, from `CryptQueryObject` + `CryptMsgGetParam`;
    /// `None` when the file carries no embedded PKCS#7 signature.
    fn signed_digest(path: &str) -> Option<(DigestAlgorithm, Vec<u8>)> {
        let query = resolve!("crypt32.dll", c"CryptQueryObject", win32::CryptQueryObject);
        let get_param = resolve!("crypt32.dll", c"CryptMsgGetParam", win32::CryptMsgGetParam);
        let msg_close = resolve!("crypt32.dll", c"CryptMsgClose", win32::CryptMsgClose);
        let store_close = resolve!("crypt32.dll", c"CertCloseStore", win32::CertCloseStore);

        let mut encoding = 0u32;
        let mut content_type = 0u32;
        let mut format_type = 0u32;
        let mut store: win32::Handle = core::ptr::null_mut();
        let mut msg: win32::Handle = core::ptr::null_mut();
        let path_w = wide(path);
        // SAFETY: the path is NUL-terminated; every out-pointer is a live
        // local; the store and message are closed below.
        let ok = unsafe {
            query(
                win32::CERT_QUERY_OBJECT_FILE,
                path_w.as_ptr() as *const core::ffi::c_void,
                win32::CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                win32::CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                &mut encoding,
                &mut content_type,
                &mut format_type,
                &mut store,
                &mut msg,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return None;
        }
        let mut len = 0u32;
        // SAFETY: a size query with a live out-length.
        let ok = unsafe {
            get_param(
                msg,
                win32::CMSG_CONTENT_PARAM,
                0,
                core::ptr::null_mut(),
                &mut len,
            )
        };
        assert!(
            ok != 0,
            "`{path}`: CryptMsgGetParam(CMSG_CONTENT_PARAM) size query failed (GetLastError = {})",
            last_error()
        );
        let mut content = vec![0u8; len as usize];
        // SAFETY: the buffer is exactly the length the API asked for.
        let ok = unsafe {
            get_param(
                msg,
                win32::CMSG_CONTENT_PARAM,
                0,
                content.as_mut_ptr(),
                &mut len,
            )
        };
        assert!(
            ok != 0,
            "`{path}`: CryptMsgGetParam(CMSG_CONTENT_PARAM) failed (GetLastError = {})",
            last_error()
        );
        content.truncate(len as usize);
        // SAFETY: both handles came from the query above and are closed once.
        unsafe {
            msg_close(msg);
            store_close(store, 0);
        }

        // SpcIndirectDataContent ::= SEQUENCE { data SpcAttributeTypeAndOptionalValue,
        //   messageDigest DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier, digest OCTET STRING } }
        let (tag, outer, _) = der(&content);
        assert_eq!(tag, 0x30, "`{path}`: SpcIndirectDataContent is a SEQUENCE");
        let (tag, _data, rest) = der(outer);
        assert_eq!(tag, 0x30, "`{path}`: data is a SEQUENCE");
        let (tag, digest_info, _) = der(rest);
        assert_eq!(tag, 0x30, "`{path}`: DigestInfo is a SEQUENCE");
        let (tag, algorithm, rest) = der(digest_info);
        assert_eq!(tag, 0x30, "`{path}`: AlgorithmIdentifier is a SEQUENCE");
        let (tag, oid, _) = der(algorithm);
        assert_eq!(tag, 0x06, "`{path}`: the algorithm is an OID");
        let (tag, digest, _) = der(rest);
        assert_eq!(tag, 0x04, "`{path}`: the digest is an OCTET STRING");
        let algorithm = if oid == OID_SHA256 {
            DigestAlgorithm::Sha256
        } else if oid == OID_SHA1 {
            DigestAlgorithm::Sha1
        } else {
            panic!(
                "`{path}`: the signature's digest algorithm OID {} is neither SHA-1 nor SHA-256",
                hex(oid)
            );
        };
        Some((algorithm, digest.to_vec()))
    }

    /// `WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2)` on `path` with no
    /// UI, no revocation checking and no network: the result code.
    fn win_verify_trust(path: &str) -> i32 {
        let verify = resolve!("wintrust.dll", c"WinVerifyTrust", win32::WinVerifyTrust);
        let path_w = wide(path);
        let mut file_info = win32::WintrustFileInfo {
            cb_struct: std::mem::size_of::<win32::WintrustFileInfo>() as u32,
            path: path_w.as_ptr(),
            file: core::ptr::null_mut(),
            known_subject: core::ptr::null(),
        };
        let mut data = win32::WintrustData {
            cb_struct: std::mem::size_of::<win32::WintrustData>() as u32,
            policy_callback_data: core::ptr::null_mut(),
            sip_client_data: core::ptr::null_mut(),
            ui_choice: win32::WTD_UI_NONE,
            revocation_checks: win32::WTD_REVOKE_NONE,
            union_choice: win32::WTD_CHOICE_FILE,
            file: &mut file_info,
            state_action: win32::WTD_STATEACTION_VERIFY,
            state_data: core::ptr::null_mut(),
            url_reference: core::ptr::null(),
            prov_flags: win32::WTD_REVOCATION_CHECK_NONE | win32::WTD_CACHE_ONLY_URL_RETRIEVAL,
            ui_context: 0,
            signature_settings: core::ptr::null_mut(),
        };
        // SAFETY: every structure is a live local laid out as wintrust.h
        // declares it, and the state is closed by the second call.
        let result = unsafe {
            verify(
                win32::INVALID_HANDLE_VALUE,
                &win32::WINTRUST_ACTION_GENERIC_VERIFY_V2,
                (&mut data as *mut win32::WintrustData).cast(),
            )
        };
        data.state_action = win32::WTD_STATEACTION_CLOSE;
        // SAFETY: as above.
        unsafe {
            verify(
                win32::INVALID_HANDLE_VALUE,
                &win32::WINTRUST_ACTION_GENERIC_VERIFY_V2,
                (&mut data as *mut win32::WintrustData).cast(),
            );
        }
        result
    }

    #[test]
    fn the_authentihash_equals_the_signers_digest_and_winverifytrust_accepts_the_file() {
        let mut compared = 0usize;
        let mut unsigned = Vec::new();
        let mut algorithms = BTreeMap::new();
        let mut lines = Vec::new();
        for &(path, name) in REFERENCE_MODULES {
            let file = read(path);
            let Some((algorithm, signed)) = signed_digest(path) else {
                assert!(
                    read_pe_certificates(&file).unwrap().is_empty(),
                    "{name}: a certificate table the reader walks, but CryptQueryObject finds no embedded signature"
                );
                unsigned.push(name);
                continue;
            };
            let ours =
                authentihash(&file, algorithm).unwrap_or_else(|error| panic!("{name}: {error:#}"));
            assert_eq!(
                hex(&ours),
                hex(&signed),
                "{name}: rdex's {algorithm:?} Authenticode digest differs from the one inside the signature"
            );
            let inspect = PeInspect::from_bytes(&file).unwrap();
            assert_eq!(inspect.authentihash(&file, algorithm).unwrap(), ours);
            let verdict = win_verify_trust(path);
            assert_eq!(
                verdict, 0,
                "{name}: WinVerifyTrust returned {verdict:#x}, so the host does not accept the signature whose digest we matched"
            );
            compared += 1;
            *algorithms.entry(format!("{algorithm:?}")).or_insert(0usize) += 1;
            lines.push(format!(
                "  {name}: {algorithm:?} {} — signature valid",
                hex(&ours)
            ));
        }
        eprintln!(
            "pe-provenance oracle (Authenticode): {compared} signed images — rdex's digest equals the SpcIndirectDataContent digest and WinVerifyTrust returns 0 for each; algorithms {algorithms:?}; unsigned: {unsigned:?}\n{}",
            lines.join("\n")
        );
        assert!(
            compared >= 8,
            "eight of the nine samples carry an embedded signature (measured 2026-09-18); {compared}"
        );
        assert_eq!(
            unsigned,
            vec!["esent.dll"],
            "the one unsigned sample is esent.dll (measured 2026-09-18)"
        );
    }

    // =======================================================================
    // imphash vs pefile and an independent walk
    // =======================================================================

    /// What `pefile_probe.py` printed for one file.
    struct PefileRecord {
        imphash: String,
        rich_key: Option<u32>,
        rich_values: Option<Vec<u32>>,
        rich_hash: Option<String>,
        checksum: u32,
        checksum_field: u32,
        version: String,
    }

    /// Run the checked-in `pefile_probe.py` on `paths` with the first
    /// `python` on `PATH`; `None`, with the reason, when there is no Python
    /// or no `pefile`.
    fn pefile(paths: &[&str]) -> Result<BTreeMap<String, PefileRecord>, String> {
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("pe_provenance_oracle")
            .join("pefile_probe.py");
        let mut last_error = String::new();
        for python in ["python", "python3", "py"] {
            let mut command = Command::new(python);
            if python == "py" {
                command.arg("-3");
            }
            let output = match command.arg(&script).args(paths).output() {
                Ok(output) => output,
                Err(error) => {
                    last_error = format!("{python}: {error}");
                    continue;
                }
            };
            if !output.status.success() {
                last_error = format!(
                    "{python} {}: exit {}: {}",
                    script.display(),
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
                continue;
            }
            let text = String::from_utf8_lossy(&output.stdout);
            let mut records = BTreeMap::new();
            for line in text.lines() {
                let fields: Vec<&str> = line.split('\t').collect();
                assert_eq!(fields.len(), 8, "pefile_probe.py printed {line:?}");
                let opt = |f: &str| (f != "-").then(|| f.to_string());
                records.insert(
                    fields[0].to_string(),
                    PefileRecord {
                        imphash: fields[1].to_string(),
                        rich_key: opt(fields[2]).map(|k| k.parse().unwrap()),
                        rich_values: opt(fields[3])
                            .map(|v| v.split(',').map(|n| n.parse().unwrap()).collect()),
                        rich_hash: opt(fields[4]),
                        checksum: fields[5].parse().unwrap(),
                        checksum_field: fields[6].parse().unwrap(),
                        version: fields[7].to_string(),
                    },
                );
            }
            return Ok(records);
        }
        Err(last_error)
    }

    /// The import-hash string by an independent walk: `object`'s import
    /// table over the **file**, with `pefile`'s normalisation restated.
    /// An ordinal import from `ws2_32.dll`, `wsock32.dll` or `oleaut32.dll`
    /// — the three the convention names — is resolved here through the
    /// **host's own copy** of that DLL (`read_pe_exports` on its System32
    /// file), not through the reader's table, so the table is held to the
    /// real export names: `dbghelp.dll` imports `oleaut32.dll` ordinal 6,
    /// which System32's `oleaut32.dll` exports as `SysFreeString`
    /// (measured 2026-09-19), and pefile's table says the same.
    fn independent_imphash_string(file: &[u8]) -> Option<String> {
        use object::pe::ImageNtHeaders64;
        let dos = object::pe::ImageDosHeader::parse(file).ok()?;
        let mut offset = u64::from(dos.nt_headers_offset());
        let (nt, directories) = ImageNtHeaders64::parse(file, &mut offset).ok()?;
        let sections = nt.sections(file, offset).ok()?;
        let table = directories.import_table(file, &sections).ok()??;
        let mut descriptors = table.descriptors().ok()?;
        let mut parts = Vec::new();
        while let Ok(Some(descriptor)) = descriptors.next() {
            let library = String::from_utf8_lossy(table.name(descriptor.name.get(LE)).ok()?)
                .to_ascii_lowercase();
            let library = match library.rsplit_once('.') {
                Some((stem, "dll" | "ocx" | "sys")) => stem.to_string(),
                _ => library.clone(),
            };
            let first = descriptor.original_first_thunk.get(LE);
            let thunks_at = if first != 0 {
                first
            } else {
                descriptor.first_thunk.get(LE)
            };
            let mut thunks = table.thunks(thunks_at).ok()?;
            while let Ok(Some(thunk)) = thunks.next::<ImageNtHeaders64>() {
                let function = match table.import::<ImageNtHeaders64>(thunk).ok()? {
                    object::read::pe::Import::Ordinal(ordinal) => {
                        host_export_name(&library, ordinal)
                            .map(|name| name.to_ascii_lowercase())
                            .unwrap_or_else(|| format!("ord{ordinal}"))
                    }
                    object::read::pe::Import::Name(_, name) => {
                        String::from_utf8_lossy(name).to_ascii_lowercase()
                    }
                };
                parts.push(format!("{library}.{function}"));
            }
        }
        Some(parts.join(","))
    }

    /// The export name System32's copy of `library` (`ws2_32`, `wsock32`,
    /// `oleaut32` — the stems the convention resolves) gives `ordinal`, or
    /// `None` for any other library or an ordinal it does not export.
    fn host_export_name(library_stem: &str, ordinal: u16) -> Option<String> {
        if !matches!(library_stem, "ws2_32" | "wsock32" | "oleaut32") {
            return None;
        }
        let path = format!(r"C:\Windows\System32\{library_stem}.dll");
        let file = read(&path);
        let image = PeImage::load(&file).unwrap_or_else(|error| panic!("{path}: {error:#}"));
        rdex::read_pe_exports(&image)
            .unwrap_or_else(|error| panic!("{path}: {error:#}"))
            .into_iter()
            .find(|export| export.ordinal == ordinal)
            .and_then(|export| export.name)
    }

    #[test]
    fn the_imphash_equals_pefiles_and_an_independent_walk_on_every_sample() {
        let paths: Vec<&str> = REFERENCE_MODULES.iter().map(|&(path, _)| path).collect();
        let records = match pefile(&paths) {
            Ok(records) => records,
            Err(reason) => {
                skip(&format!(
                    "pefile is not runnable on this host ({reason}), so the import-hash and Rich-header conventions cannot be compared with their reference implementation. Install it with `pip install pefile==2024.8.26` (the version these comparisons were measured against); `cargo xtask gate` refuses at `[1/6]` without it"
                ));
                return;
            }
        };
        let mut compared = 0usize;
        let mut none = Vec::new();
        let mut hashes_compared = 0usize;
        let mut lines = Vec::new();
        let mut version = String::new();
        for &(path, name) in REFERENCE_MODULES {
            let record = records
                .get(path)
                .unwrap_or_else(|| panic!("pefile printed nothing for {path}"));
            version = record.version.clone();
            let file = read(path);
            let image = PeImage::load(&file).unwrap_or_else(|error| panic!("{name}: {error:#}"));
            let ours = imphash(&image).unwrap_or_else(|error| panic!("{name}: {error:#}"));
            let theirs = &record.imphash;
            match ours {
                None => {
                    assert_eq!(
                        theirs, "",
                        "{name}: rdex says no import directory, pefile says {theirs}"
                    );
                    assert_eq!(independent_imphash_string(&file), None);
                    none.push(name);
                }
                Some(digest) => {
                    assert_eq!(hex(&digest), *theirs, "{name}: imphash");
                    let independent = independent_imphash_string(&file).expect("object walks it");
                    let imports = rdex::read_pe_imports(&image).unwrap();
                    assert_eq!(
                        rdex::imphash_string(&imports),
                        independent,
                        "{name}: the import-hash string vs object's walk"
                    );
                    assert_eq!(hex(&Md5::digest(independent.as_bytes())), *theirs);
                    assert_eq!(
                        PeInspect::from_bytes(&file)
                            .unwrap()
                            .imphash(&image)
                            .unwrap(),
                        Some(digest)
                    );
                    compared += 1;
                    lines.push(format!(
                        "  {name}: imphash {theirs} ({} imports)",
                        imports.len()
                    ));
                }
            }
            // The extra legs pefile gives for free: the Rich key, entries
            // and hash, and its own checksum rule.
            let rich = read_rich_header(&file).expect("every sample has one");
            assert_eq!(
                Some(rich.xor_key),
                record.rich_key,
                "{name}: Rich key vs pefile"
            );
            let values: Vec<u32> = rich
                .entries
                .iter()
                .flat_map(|e| [e.comp_id(), e.count])
                .collect();
            assert_eq!(
                Some(values),
                record.rich_values,
                "{name}: Rich entries vs pefile"
            );
            if rich.offset == 0x80 {
                assert_eq!(
                    rich_hash(&file).map(|h| hex(&h)),
                    record.rich_hash,
                    "{name}: rich hash vs pefile"
                );
                hashes_compared += 1;
            } else {
                lines.push(format!(
                    "  {name}: DanS at {:#x}, not 0x80 — pefile's from-0x80 hash is not comparable",
                    rich.offset
                ));
            }
            assert_eq!(
                checksum(&file).unwrap(),
                record.checksum,
                "{name}: checksum vs pefile.generate_checksum"
            );
            let header =
                u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize + 24 + 64;
            assert_eq!(
                u32::from_le_bytes(file[header..header + 4].try_into().unwrap()),
                record.checksum_field
            );
        }
        eprintln!(
            "pe-provenance oracle (imphash): {compared} images equal pefile {version}'s get_imphash and an independent walk over object's import table; no import directory: {none:?}; Rich key and entries and the checksum equal pefile's on all {}, the Rich hash on {hashes_compared}\n{}",
            REFERENCE_MODULES.len(),
            lines.join("\n")
        );
        assert!(
            compared >= 8,
            "eight of the nine samples import something (ntdll.dll does not); {compared}"
        );
        assert_eq!(none, vec!["ntdll.dll"]);
        assert!(
            hashes_compared >= 8,
            "the Rich hash was compared with pefile on {hashes_compared} images; every sample has DanS at 0x80 (nine, measured 2026-09-19) and a leg that compares nothing is not a pass (fix round 1, L3)"
        );
    }

    // =======================================================================
    // Security features vs the D2 fixtures built with and without each switch
    // =======================================================================

    #[test]
    fn security_features_agree_with_the_fixtures_built_with_and_without_each_switch() {
        // Each variant: a target, and what the summary must say for the
        // field the switch controls.
        struct Variant {
            label: &'static str,
            target: Target,
            /// The check, given this build's summary and the default x64
            /// build's, for the switches whose effect is a difference.
            check: fn(&rdex::SecurityFeatures, &rdex::SecurityFeatures) -> Result<(), String>,
        }
        fn expect(name: &str, got: bool, want: bool) -> Result<(), String> {
            if got == want {
                Ok(())
            } else {
                Err(format!("{name} is {got}, expected {want}"))
            }
        }
        let variants = [
            Variant {
                label: "x64 default (/GS /guard:cf, link /guard:cf)",
                target: Target::MSVC_X64,
                check: |f, _| {
                    expect("dynamic_base", f.dynamic_base, true)?;
                    expect("aslr", f.aslr, true)?;
                    expect("high_entropy_va", f.high_entropy_va, true)?;
                    expect("dep", f.dep, true)?;
                    expect("cfg", f.cfg, true)?;
                    expect("gs_cookie", f.gs_cookie, true)?;
                    expect("safe_seh is None", f.safe_seh.is_none(), true)?;
                    expect("authenticode_present", f.authenticode_present, false)?;
                    expect("gs_objects > 0", f.gs_objects.is_some_and(|n| n > 0), true)
                },
            },
            Variant {
                label: "x64 /DYNAMICBASE:NO",
                target: Target::MSVC_X64.with_flags(&[], &["/DYNAMICBASE:NO"]),
                check: |f, _| {
                    expect("dynamic_base", f.dynamic_base, false)?;
                    expect("aslr", f.aslr, false)?;
                    expect("dep", f.dep, true)
                },
            },
            Variant {
                label: "x64 /HIGHENTROPYVA:NO",
                target: Target::MSVC_X64.with_flags(&[], &["/HIGHENTROPYVA:NO"]),
                check: |f, _| {
                    expect("high_entropy_va", f.high_entropy_va, false)?;
                    expect("dynamic_base", f.dynamic_base, true)
                },
            },
            Variant {
                label: "x64 /NXCOMPAT:NO",
                target: Target::MSVC_X64.with_flags(&[], &["/NXCOMPAT:NO"]),
                check: |f, _| {
                    expect("dep", f.dep, false)?;
                    expect("dynamic_base", f.dynamic_base, true)
                },
            },
            Variant {
                label: "x64 /guard:cf- and link /guard:NO",
                target: Target::MSVC_X64.with_flags(&["/guard:cf-"], &["/guard:NO"]),
                check: |f, _| {
                    expect("cfg", f.cfg, false)?;
                    expect("dep", f.dep, true)
                },
            },
            Variant {
                label: "x64 /CETCOMPAT",
                target: Target::MSVC_X64.with_flags(&[], &["/CETCOMPAT"]),
                check: |f, _| expect("cet_compat", f.cet_compat, true),
            },
            Variant {
                label: "x64 /CETCOMPAT:NO",
                target: Target::MSVC_X64.with_flags(&[], &["/CETCOMPAT:NO"]),
                check: |f, _| expect("cet_compat", f.cet_compat, false),
            },
            Variant {
                label: "x64 /GS-",
                target: Target::MSVC_X64.with_flags(&["/GS-"], &[]),
                check: |f, d| {
                    // The CRT's load config still names a cookie; what
                    // /GS- changes is the VC_FEATURE count of /GS objects.
                    // Measured 2026-09-19 (MSVC 14.51, /MD): the default
                    // build counts 21 /GS objects of 21 C/C++ objects and
                    // this one 17 of 18 — seh.c's own object stops counting
                    // and the three CRT cookie-support objects (gs_report,
                    // gs_support, gs_cookie) are no longer linked at all. So
                    // the field is "objects compiled with /GS, libraries
                    // included", never zero with a CRT, and the evidence for
                    // the switch is the drop, not a zero.
                    expect("gs_cookie", f.gs_cookie, true)?;
                    expect(
                        "gs_objects is below the default build's",
                        matches!((f.gs_objects, d.gs_objects), (Some(ours), Some(theirs)) if ours < theirs),
                        true,
                    )
                },
            },
            Variant {
                label: "x86 default (/SAFESEH on by default)",
                target: Target::MSVC_X86,
                check: |f, _| {
                    expect("safe_seh == Some(true)", f.safe_seh == Some(true), true)?;
                    expect("high_entropy_va", f.high_entropy_va, false)?;
                    expect("cfg", f.cfg, true)
                },
            },
            Variant {
                label: "x86 /SAFESEH:NO",
                target: Target::MSVC_X86.with_flags(&[], &["/SAFESEH:NO"]),
                check: |f, _| expect("safe_seh == Some(false)", f.safe_seh == Some(false), true),
            },
        ];
        let mut built = 0usize;
        let mut lines = Vec::new();
        let mut default_x64: Option<rdex::SecurityFeatures> = None;
        for variant in &variants {
            let dll = match cxx_fixture::build("seh.c", variant.target) {
                Ok(built) => built,
                Err(skip) => {
                    skip.require(REQUIRE_PE_PROVENANCE_ORACLE);
                    return;
                }
            };
            let file = dll.bytes();
            let features = security_features(&file)
                .unwrap_or_else(|error| panic!("{}: {error:#}", variant.label));
            let default = default_x64.unwrap_or(features);
            if let Err(what) = (variant.check)(&features, &default) {
                panic!(
                    "{}: {what}\nsummary: {features:?}\ncommand: {}",
                    variant.label, dll.command
                );
            }
            // The summary is also what the header bits say, restated here.
            let e_lfanew = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
            let dll_characteristics = u16::from_le_bytes(
                file[e_lfanew + 24 + 70..e_lfanew + 24 + 72]
                    .try_into()
                    .unwrap(),
            );
            assert_eq!(features.dynamic_base, dll_characteristics & 0x40 != 0);
            assert_eq!(features.high_entropy_va, dll_characteristics & 0x20 != 0);
            assert_eq!(features.dep, dll_characteristics & 0x100 != 0);
            assert_eq!(
                features.cfg,
                dll_characteristics & 0x4000 != 0
                    && features.guard_flags.is_some_and(|g| g & 0x100 != 0)
            );
            if default_x64.is_none() {
                default_x64 = Some(features);
            }
            built += 1;
            lines.push(format!(
                "  {}: aslr {} hev {} dep {} cfg {} xfg {} cet {} ehcont {} safeseh {:?} gs_cookie {} gs_objects {:?} dvrt {} guard_flags {:?}",
                variant.label,
                features.aslr,
                features.high_entropy_va,
                features.dep,
                features.cfg,
                features.xfg,
                features.cet_compat,
                features.eh_continuation,
                features.safe_seh,
                features.gs_cookie,
                features.gs_objects,
                features.dvrt,
                features.guard_flags.map(|g| format!("{g:#x}"))
            ));
        }
        eprintln!(
            "pe-provenance oracle (security features): {built} builds of seh.c, each field the switch controls as link.exe wrote it:\n{}",
            lines.join("\n")
        );
        assert_eq!(built, variants.len());
    }

    // =======================================================================
    // DVRT vs dumpbin
    // =======================================================================

    /// One fixup as `dumpbin /loadconfig` lists it: `(page, rva, detail)`
    /// where `detail` is `call NNNNN` / `branch NNNNN` for symbol 3,
    /// `register <name>` for symbol 5 (see [`SWITCHTABLE_SYMBOL`]) and
    /// `type N` otherwise.
    type DumpbinFixup = (u32, u32, String);

    /// `IMAGE_DYNAMIC_RELOCATION_GUARD_SWITCHTABLE_BRANCH`.
    ///
    /// Its fixup's 4-bit field is the register the switch table's branch
    /// goes through, and dumpbin prints it in one of two forms, by version
    /// (measured 2026-10-12 on this host's `ntoskrnl.exe` of 2026-03-07,
    /// page `0x204000` rva `0x2044FE`):
    ///
    /// | dumpbin | prints |
    /// |---|---|
    /// | 14.44.35229 (toolset dir 14.44.35207) | `type 1` |
    /// | 14.51.36260 (toolset dir 14.51.36231, the default since the Visual Studio update of 2026-10-11) | `register rcx` |
    /// | 14.52.36725 (preview) | `register rcx` |
    ///
    /// Both are read as `register <name>` through [`X64_REGISTERS`], so the
    /// newer dumpbin is an external witness for rdex's register numbering
    /// and an older one still compares.
    const SWITCHTABLE_SYMBOL: u64 = 5;

    /// The x64 register numbering of a switch-table fixup: 0 rax, 1 rcx, …,
    /// 8..15 r8..r15.
    const X64_REGISTERS: [&str; 16] = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];

    /// `dumpbin /loadconfig`'s Dynamic Value Relocation Table listing:
    /// `(symbol, kind name, fixups)` in order. Function-override tables
    /// (symbol 7) are listed with no fixups, as this reader carries them
    /// undecoded.
    fn dumpbin_dvrt(path: &str) -> Result<Vec<(u64, String, Vec<DumpbinFixup>)>, String> {
        let tool = cc::windows_registry::find_tool("x86_64-pc-windows-msvc", "dumpbin.exe")
            .ok_or_else(|| {
                "cc::windows_registry::find_tool found no dumpbin.exe beside cl.exe".to_string()
            })?;
        let output = tool
            .to_command()
            .arg("/nologo")
            .arg("/loadconfig")
            .arg(path)
            .output()
            .map_err(|error| format!("running dumpbin: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "dumpbin exited {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let mut relocations: Vec<(u64, String, Vec<DumpbinFixup>)> = Vec::new();
        let mut in_table = false;
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with("Dynamic Value Relocation Table (version") {
                in_table = true;
                continue;
            }
            if !in_table {
                continue;
            }
            if line == "Summary" {
                break;
            }
            if let Some(rest) = line.strip_prefix("Symbol VA: ") {
                let mut parts = rest.split_whitespace();
                let symbol = u64::from_str_radix(parts.next().unwrap(), 16).unwrap();
                let kind = parts.next().unwrap_or("").to_string();
                relocations.push((symbol, kind, Vec::new()));
                continue;
            }
            if let Some(rest) = line.strip_prefix('[') {
                // `[00000000] = page 0034C000 rva 0034C182 call   import index 000E7`
                // `[00000000] = page 003AF000 rva 003AF776 type 1`
                let Some((_, rest)) = rest.split_once("] = page ") else {
                    continue;
                };
                let mut parts = rest.split_whitespace();
                let page = u32::from_str_radix(parts.next().unwrap(), 16).unwrap();
                assert_eq!(parts.next(), Some("rva"));
                let rva = u32::from_str_radix(parts.next().unwrap(), 16).unwrap();
                let detail: Vec<&str> = parts.collect();
                let current = relocations.last_mut().expect("a fixup before any symbol");
                if current.0 == 7 {
                    continue;
                }
                let switchtable = current.0 == SWITCHTABLE_SYMBOL;
                let detail = match detail.as_slice() {
                    // `[00000000] = page 00204000 rva 002044FE register rcx`
                    // (dumpbin 14.51 and later), or `type 1` (14.44).
                    ["register", name] if switchtable => format!("register {name}"),
                    ["type", n] if switchtable => {
                        match u8::from_str_radix(n, 16)
                            .ok()
                            .and_then(|n| X64_REGISTERS.get(usize::from(n)))
                        {
                            Some(name) => format!("register {name}"),
                            None => format!("type {n}"),
                        }
                    }
                    ["type", n] => format!("type {n}"),
                    [kind, "import", "index", n] => format!("{kind} {n}"),
                    other => other.join(" "),
                };
                current.2.push((page, rva, detail));
            }
        }
        Ok(relocations)
    }

    fn our_detail(fixup: &DvrtFixup) -> String {
        match *fixup {
            DvrtFixup::ImportControlTransfer {
                indirect_call,
                iat_index,
                ..
            } => {
                format!(
                    "{} {iat_index:05X}",
                    if indirect_call { "call" } else { "branch" }
                )
            }
            DvrtFixup::IndirControlTransfer {
                indirect_call,
                rex_w_prefix,
                cfg_check,
                ..
            } => {
                format!(
                    "type {:X}",
                    u8::from(indirect_call)
                        | (u8::from(rex_w_prefix) << 1)
                        | (u8::from(cfg_check) << 2)
                )
            }
            DvrtFixup::SwitchtableBranch { register, .. } => {
                match X64_REGISTERS.get(usize::from(register)) {
                    Some(name) => format!("register {name}"),
                    None => format!("register number {register}"),
                }
            }
            DvrtFixup::Absolute { kind, .. } => format!("type {kind:X}"),
            other => panic!("a fixup kind this oracle does not print: {other:?}"),
        }
    }

    fn kind_name(kind: DvrtKind) -> &'static str {
        match kind {
            DvrtKind::GuardRfPrologue => "IMAGE_DYNAMIC_RELOCATION_GUARD_RF_PROLOGUE",
            DvrtKind::GuardRfEpilogue => "IMAGE_DYNAMIC_RELOCATION_GUARD_RF_EPILOGUE",
            DvrtKind::GuardImportControlTransfer => {
                "IMAGE_DYNAMIC_RELOCATION_GUARD_IMPORT_CONTROL_TRANSFER"
            }
            DvrtKind::GuardIndirControlTransfer => {
                "IMAGE_DYNAMIC_RELOCATION_GUARD_INDIR_CONTROL_TRANSFER"
            }
            DvrtKind::GuardSwitchtableBranch => "IMAGE_DYNAMIC_RELOCATION_GUARD_SWITCHTABLE_BRANCH",
            DvrtKind::Arm64X => "IMAGE_DYNAMIC_RELOCATION_ARM64X",
            DvrtKind::FunctionOverride => "IMAGE_DYNAMIC_RELOCATION_FUNCTION_OVERRIDE",
            DvrtKind::Arm64KernelImportCallTransfer => {
                "IMAGE_DYNAMIC_RELOCATION_ARM64_KERNEL_IMPORT_CALL_TRANSFER"
            }
            _ => "",
        }
    }

    #[test]
    fn the_dvrt_equals_dumpbins_listing_fixup_for_fixup() {
        let mut fixups_compared = 0usize;
        let mut kinds = BTreeMap::new();
        let mut lines = Vec::new();
        for &path in DVRT_MODULES {
            if !Path::new(path).is_file() {
                skip(&format!("`{path}` is not on this host"));
                return;
            }
            let theirs = match dumpbin_dvrt(path) {
                Ok(theirs) => theirs,
                Err(reason) => {
                    skip(&format!(
                        "dumpbin is not runnable on this host ({reason}), so the DVRT listing cannot be compared"
                    ));
                    return;
                }
            };
            let file = read(path);
            let ours = read_dynamic_relocation_table(&file)
                .unwrap_or_else(|error| panic!("`{path}`: {error:#}"))
                .unwrap_or_else(|| panic!("`{path}`: rdex finds no DVRT where dumpbin lists one"));
            assert_eq!(ours.version, 1);
            assert_eq!(
                ours.relocations.len(),
                theirs.len(),
                "`{path}`: rdex reads {} dynamic relocations, dumpbin lists {}",
                ours.relocations.len(),
                theirs.len()
            );
            for (index, (our, their)) in ours.relocations.iter().zip(&theirs).enumerate() {
                assert_eq!(our.symbol, their.0, "`{path}` relocation {index}: symbol");
                assert_eq!(
                    kind_name(our.kind),
                    their.1,
                    "`{path}` relocation {index}: kind"
                );
                let our_fixups: Vec<DumpbinFixup> = our
                    .pages
                    .iter()
                    .flat_map(|page| {
                        page.fixups
                            .iter()
                            .map(move |f| (page.page_rva, f.rva(), our_detail(f)))
                    })
                    .collect();
                assert_eq!(
                    our_fixups, their.2,
                    "`{path}` relocation {index} (symbol {:#x}): the fixups differ from dumpbin's listing",
                    our.symbol
                );
                if our.kind == DvrtKind::FunctionOverride {
                    assert!(our.undecoded.is_some() && our.pages.is_empty());
                }
                fixups_compared += our_fixups.len();
                *kinds.entry(format!("{:?}", our.kind)).or_insert(0usize) += our_fixups.len();
            }
            assert_eq!(
                PeInspect::from_bytes(&file).unwrap().dvrt(&file).unwrap(),
                Some(ours.clone())
            );
            lines.push(format!(
                "  {path}: {} relocations, {} fixups, table {:#x} bytes at file offset {:#x}",
                ours.relocations.len(),
                ours.relocations
                    .iter()
                    .map(|r| r.fixups().count())
                    .sum::<usize>(),
                ours.size,
                ours.file_offset
            ));
        }
        eprintln!(
            "pe-provenance oracle (DVRT): {fixups_compared} fixups equal dumpbin /loadconfig's listing across {} images, by kind {kinds:?}\n{}",
            DVRT_MODULES.len(),
            lines.join("\n")
        );
        assert!(
            fixups_compared >= 3000,
            "ntoskrnl.exe alone lists thousands of decoded fixups (3,900 measured 2026-09-19, on Windows 11 10.0.26200; the floor has slack because the kernel changes with every update); {fixups_compared}"
        );
        for kind in [
            "GuardImportControlTransfer",
            "GuardIndirControlTransfer",
            "GuardSwitchtableBranch",
            "Absolute",
        ] {
            assert!(
                kinds.contains_key(kind),
                "no {kind} fixup was compared: {kinds:?}"
            );
        }
    }

    /// The optional header width, for the directory helper below.
    pub(super) fn is_pe32_plus(file: &[u8]) -> bool {
        let e_lfanew = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
        u16::from_le_bytes(file[e_lfanew + 24..e_lfanew + 26].try_into().unwrap()) == 0x20b
    }
}

/// Data directory `index` of `file` as `(rva, size)` read here from the
/// optional header, `None` when both are zero — a helper the oracle module
/// uses to read slots without the crate.
#[cfg(all(windows, target_arch = "x86_64"))]
fn pe_fixture_free_directory(file: &[u8], index: usize) -> Option<(u32, u32)> {
    let e_lfanew = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let optional = e_lfanew + 24;
    let first = optional + if oracle::is_pe32_plus(file) { 112 } else { 96 };
    let at = first + index * 8;
    let rva = u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
    let size = u32::from_le_bytes(file[at + 4..at + 8].try_into().unwrap());
    (rva != 0 || size != 0).then_some((rva, size))
}

// The comparisons this file's gate claims are running must be compiled;
// the condition is the gate's own.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
