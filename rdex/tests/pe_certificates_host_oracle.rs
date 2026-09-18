//! Hardening wave 4, task 4: `rdex::pe_certificates` against the host's **own
//! certificate-table walker** — `imagehlp`'s `ImageEnumerateCertificates`,
//! `ImageGetCertificateHeader` and `ImageGetCertificateData` on the same file
//! handle, entry for entry.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! The reference is the host machine layer — the library Windows' own signing
//! and verification tools use to walk `IMAGE_DIRECTORY_ENTRY_SECURITY` — and
//! what is being compared is `rdex`'s reading of a PE structure. A red case in
//! this file is a **PE reader** defect; `docs/CLAIMS.md` draws the line, and
//! nothing here executes an instruction.
//!
//! # What is compared, and against what
//!
//! For every file: the certificate **count** from `ImageEnumerateCertificates`
//! against `read_pe_certificates(file).len()`; then for every index, the
//! `dwLength`, `wRevision` and `wCertificateType` that
//! `ImageGetCertificateHeader` fills against the entry we read; and the whole
//! entry `ImageGetCertificateData` copies out against
//! `file[offset..offset + length]`, which is the one comparison that checks
//! the **offset** — the host never reports where an entry sits, only what it
//! contains, so its bytes are matched to the bytes at the place we said.
//!
//! **The count is taken one type at a time.** The documented way to ask for
//! every entry, `TypeFilter = CERT_SECTION_TYPE_ANY` (`0xFFFF`), is refused
//! by this host's `imagehlp` with `ERROR_INVALID_PARAMETER` — measured
//! 2026-09-18 on Windows 11 10.0.26200, on a signed file and an unsigned one
//! alike, with and without an index array. A concrete `WIN_CERT_TYPE_*` is
//! accepted and returns the table-wide **indices** of the entries of that
//! type, so the oracle asks for each of the four documented types in turn
//! and requires the union of what comes back to be exactly `0..count`. A
//! table with an entry of a type none of the four names is red either way,
//! never counted short: when it is not the last entry it leaves a gap in the
//! numbering and fails here by name; when it is the last, the union is still
//! `0..n` and it is the count comparison in `compare()` that fails, because
//! the reader reads every entry whatever its type.
//!
//! Two populations:
//!
//! 1. **Shipped System32 images.** The four `pe_image_host_oracle.rs` compares,
//!    plus `esent.dll` from `pe_process_host_oracle.rs`, which is **unsigned**
//!    — the `8/9` in the structure census's `SECURITY` row — and is the zero
//!    case on both sides. The signed four each carry exactly one
//!    `WIN_CERT_TYPE_PKCS_SIGNED_DATA` entry at revision `0x200`, of a length
//!    that is a multiple of 8, measured 2026-09-18; so this population proves
//!    the count, the three header fields and the offset, and cannot say a word
//!    about what happens *between* entries.
//! 2. **The two-entry fixture** from `pe_fixture::two_entry_certificate_blob`,
//!    written to disk and handed to the same `imagehlp` calls. Its first entry
//!    is 17 bytes long, so the second starts at 24 and not 17 (nor 18 or 20,
//!    the 2- and 4-byte answers): the 8-byte alignment rule is observable on
//!    this file and on no sample image, and **the host's answer for it is the
//!    pin**. A reader that advanced by `dwLength` alone disagrees with
//!    `imagehlp` about the second entry here and nowhere in System32 —
//!    measured, by injecting exactly that on 2026-09-18: the System32 half
//!    stayed green and this half went red.
//!
//! Neither side verifies a signature. `imagehlp`'s enumeration is a walk of
//! the table, which is exactly what `read_pe_certificates` claims to be; the
//! PKCS#7 inside the entries is bytes to both.
//!
//! # Host requirements
//!
//! **Windows on x86-64.** `RDEX_REQUIRE_PE_CERTIFICATES_ORACLE=1` turns the
//! skip into a failure, and `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` and this changes nothing about that.
//! `tests/` is a separate crate and is deliberately exempt: opening a file and
//! asking `imagehlp` to walk its certificate table is the entire point.

use std::sync::atomic::{AtomicUsize, Ordering};

mod pe_fixture;

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var("RDEX_REQUIRE_PE_CERTIFICATES_ORACLE").as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised on a host that genuinely
/// is Windows. Same shape as `RDEX_REQUIRE_PE_EXCEPTION_ORACLE`'s.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_PE_CERTIFICATES_ORACLE=1 but this host is not Windows on x86-64: the certificate-table comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so imagehlp cannot be asked to enumerate the reference certificate tables for rdex::pe_certificates"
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
fn the_pe_certificates_oracle_needs_a_windows_x86_64_host() {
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

    use std::path::PathBuf;

    use rdex::{PeCertificate, read_pe_certificates};

    use super::pe_fixture::{
        Asm, CERT_REVISION_1_0, CERT_REVISION_2_0, CERT_TYPE_PKCS_SIGNED_DATA, CERT_TYPE_X509,
        Fixture, Section, TEXT_RVA, two_entry_certificate_blob,
    };

    /// The images compared, as `(path, module name)`.
    ///
    /// The four `pe_image_host_oracle.rs` compares, plus `esent.dll` from
    /// `pe_process_host_oracle.rs`. Every one is already in
    /// `structure_census.rs::PE_SAMPLE`, so listing this file among the
    /// census's `PE_ORACLES` adds no image to the sample; `esent.dll` is the
    /// one unsigned image there and is here as the zero case — a reader that
    /// reported *something* for a file with no security directory would
    /// disagree with `imagehlp`'s count of none.
    const REFERENCE_MODULES: &[(&str, &str)] = &[
        ("C:\\Windows\\System32\\wintrust.dll", "wintrust.dll"),
        ("C:\\Windows\\System32\\netapi32.dll", "netapi32.dll"),
        ("C:\\Windows\\System32\\dbghelp.dll", "dbghelp.dll"),
        ("C:\\Windows\\System32\\winhttp.dll", "winhttp.dll"),
        ("C:\\Windows\\System32\\esent.dll", "esent.dll"),
    ];

    /// The documented `WIN_CERT_TYPE_*` values, asked for one at a time —
    /// the module header says why `CERT_SECTION_TYPE_ANY` is not used.
    /// `X509`, `PKCS_SIGNED_DATA`, `RESERVED_1`, `TS_STACK_SIGNED`.
    const CERT_TYPES: [u16; 4] = [1, 2, 3, 4];

    #[allow(non_snake_case)]
    mod win32 {
        pub type Handle = *mut core::ffi::c_void;

        pub const GENERIC_READ: u32 = 0x8000_0000;
        pub const FILE_SHARE_READ: u32 = 0x1;
        pub const FILE_SHARE_DELETE: u32 = 0x4;
        pub const OPEN_EXISTING: u32 = 3;
        pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
        pub const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
        pub const ERROR_INVALID_PARAMETER: u32 = 87;
        pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

        unsafe extern "system" {
            pub fn LoadLibraryW(name: *const u16) -> Handle;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *const core::ffi::c_void;
            pub fn GetLastError() -> u32;
            pub fn CreateFileW(
                name: *const u16,
                access: u32,
                share: u32,
                security: *mut core::ffi::c_void,
                disposition: u32,
                flags: u32,
                template: Handle,
            ) -> Handle;
            pub fn CloseHandle(handle: Handle) -> i32;
        }

        /// `BOOL ImageEnumerateCertificates(HANDLE FileHandle, WORD TypeFilter, PDWORD CertificateCount, PDWORD Indices, DWORD IndexCount)`.
        pub type ImageEnumerateCertificates =
            unsafe extern "system" fn(Handle, u16, *mut u32, *mut u32, u32) -> i32;
        /// `BOOL ImageGetCertificateHeader(HANDLE FileHandle, DWORD CertificateIndex, LPWIN_CERTIFICATE Certificateheader)`.
        pub type ImageGetCertificateHeader =
            unsafe extern "system" fn(Handle, u32, *mut WinCertificateHeader) -> i32;
        /// `BOOL ImageGetCertificateData(HANDLE FileHandle, DWORD CertificateIndex, LPWIN_CERTIFICATE Certificate, PDWORD RequiredLength)`.
        pub type ImageGetCertificateData =
            unsafe extern "system" fn(Handle, u32, *mut u8, *mut u32) -> i32;

        /// `WIN_CERTIFICATE` as `ImageGetCertificateHeader` fills it: the three
        /// header fields and the `bCertificate[ANYSIZE_ARRAY]` that
        /// `sizeof(WIN_CERTIFICATE)` counts one byte of, padded to 12. Room
        /// for 16 so a copy of `sizeof` bytes cannot overrun it.
        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct WinCertificateHeader {
            pub length: u32,
            pub revision: u16,
            pub kind: u16,
            pub first_bytes: [u8; 8],
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn last_error() -> u32 {
        // SAFETY: reading the calling thread's last error.
        unsafe { win32::GetLastError() }
    }

    /// `GetProcAddress(LoadLibraryW(dll), name)`, or null when `dll` does not
    /// export `name`.
    fn system_export(dll: &str, name: &std::ffi::CStr) -> *const core::ffi::c_void {
        // SAFETY: `wide` NUL-terminates; the handle is a module handle that
        // this file deliberately never releases.
        let module = unsafe { win32::LoadLibraryW(wide(dll).as_ptr()) };
        assert!(
            !module.is_null(),
            "this host cannot load `{dll}` (GetLastError = {}), so it cannot be the reference",
            last_error()
        );
        // SAFETY: the module handle is live and `name` is NUL-terminated.
        unsafe { win32::GetProcAddress(module, name.as_ptr() as *const u8) }
    }

    /// The three `imagehlp` entry points, resolved once.
    struct ImageHlp {
        enumerate: win32::ImageEnumerateCertificates,
        header: win32::ImageGetCertificateHeader,
        data: win32::ImageGetCertificateData,
    }

    fn imagehlp() -> ImageHlp {
        let resolve = |name: &std::ffi::CStr| {
            let address = system_export("imagehlp.dll", name);
            assert!(
                !address.is_null(),
                "this host's imagehlp.dll does not export {name:?}, which every Windows since NT 4 has"
            );
            address
        };
        // SAFETY: each export has the documented signature its type spells.
        unsafe {
            ImageHlp {
                enumerate: std::mem::transmute::<
                    *const core::ffi::c_void,
                    win32::ImageEnumerateCertificates,
                >(resolve(c"ImageEnumerateCertificates")),
                header: std::mem::transmute::<
                    *const core::ffi::c_void,
                    win32::ImageGetCertificateHeader,
                >(resolve(c"ImageGetCertificateHeader")),
                data: std::mem::transmute::<*const core::ffi::c_void, win32::ImageGetCertificateData>(
                    resolve(c"ImageGetCertificateData"),
                ),
            }
        }
    }

    /// A read-only handle on `path`, closed by its drop.
    struct ReadOnlyFile(win32::Handle);

    impl ReadOnlyFile {
        fn open(path: &str) -> Self {
            // SAFETY: `wide` NUL-terminates; every other argument is a
            // documented constant or null.
            let handle = unsafe {
                win32::CreateFileW(
                    wide(path).as_ptr(),
                    win32::GENERIC_READ,
                    win32::FILE_SHARE_READ | win32::FILE_SHARE_DELETE,
                    core::ptr::null_mut(),
                    win32::OPEN_EXISTING,
                    win32::FILE_ATTRIBUTE_NORMAL,
                    core::ptr::null_mut(),
                )
            };
            assert!(
                handle != win32::INVALID_HANDLE_VALUE,
                "this host cannot open `{path}` for reading (GetLastError = {})",
                last_error()
            );
            ReadOnlyFile(handle)
        }
    }

    impl Drop for ReadOnlyFile {
        fn drop(&mut self) {
            // SAFETY: the handle came from `CreateFileW` and is closed once.
            unsafe {
                win32::CloseHandle(self.0);
            }
        }
    }

    /// What `imagehlp` says about one entry: the type whose filter listed
    /// its index, its header, and the entry's bytes as
    /// `ImageGetCertificateData` copies them out.
    struct HostCertificate {
        listed_under: u16,
        length: u32,
        revision: u16,
        kind: u16,
        bytes: Vec<u8>,
    }

    /// `imagehlp`'s walk of `path`'s certificate table.
    fn host_certificates(api: &ImageHlp, path: &str) -> Vec<HostCertificate> {
        let file = ReadOnlyFile::open(path);

        // Table-wide index -> the type whose filter listed it. Sixteen slots
        // per type is far above any table in the sample (one entry each) and
        // the fixture (two); `count` receives that type's total regardless of
        // the array's size, and a table with more is reported rather than
        // silently truncated.
        let mut listed: std::collections::BTreeMap<u32, u16> = std::collections::BTreeMap::new();
        for kind in CERT_TYPES {
            let mut count = 0u32;
            let mut indices = [0u32; 16];
            // SAFETY: the handle is open; both out-pointers are live locals
            // and the array's length is what is passed as its length.
            let ok = unsafe {
                (api.enumerate)(
                    file.0,
                    kind,
                    &mut count,
                    indices.as_mut_ptr(),
                    indices.len() as u32,
                )
            };
            assert!(
                ok != 0,
                "ImageEnumerateCertificates refused `{path}` for type {kind} (GetLastError = {})",
                last_error()
            );
            assert!(
                (count as usize) <= indices.len(),
                "`{path}` has {count} certificate entries of type {kind}, more than this oracle's index array holds"
            );
            for &index in &indices[..count as usize] {
                assert!(
                    listed.insert(index, kind).is_none(),
                    "`{path}`: ImageEnumerateCertificates listed entry {index} under two types"
                );
            }
        }
        let count = listed.len() as u32;
        assert!(
            listed.keys().copied().eq(0..count),
            "`{path}`: the four WIN_CERT_TYPE_* filters listed entries {:?}, not 0..{count}; an entry of a type none of them names sits in the gap and this oracle does not know how to ask imagehlp for it",
            listed.keys().collect::<Vec<_>>()
        );

        let mut out = Vec::with_capacity(count as usize);
        for (index, listed_under) in listed {
            let mut header = win32::WinCertificateHeader {
                length: 0,
                revision: 0,
                kind: 0,
                first_bytes: [0; 8],
            };
            // SAFETY: the handle is open, the index is below the count the
            // same handle reported, and the out-structure is a live local.
            let ok = unsafe { (api.header)(file.0, index, &mut header) };
            assert!(
                ok != 0,
                "ImageGetCertificateHeader refused index {index} of `{path}` (GetLastError = {})",
                last_error()
            );

            // The data call sizes itself: a zero-length buffer is refused
            // with ERROR_INSUFFICIENT_BUFFER and the required length, which
            // is then compared with the header's own `dwLength` before the
            // real copy.
            let mut required = 0u32;
            // SAFETY: a zero-length query with a live out-length.
            let ok = unsafe { (api.data)(file.0, index, core::ptr::null_mut(), &mut required) };
            assert!(
                ok == 0 && last_error() == win32::ERROR_INSUFFICIENT_BUFFER,
                "ImageGetCertificateData on `{path}` index {index} with no buffer should fail with ERROR_INSUFFICIENT_BUFFER, not ok={ok} GetLastError={}",
                last_error()
            );
            assert_eq!(
                required, header.length,
                "`{path}` index {index}: ImageGetCertificateData wants {required} bytes for an entry whose header says dwLength {}",
                header.length
            );
            let mut bytes = vec![0u8; required as usize];
            // SAFETY: the buffer is exactly the length the API asked for.
            let ok = unsafe { (api.data)(file.0, index, bytes.as_mut_ptr(), &mut required) };
            assert!(
                ok != 0,
                "ImageGetCertificateData refused index {index} of `{path}` (GetLastError = {})",
                last_error()
            );
            assert_eq!(bytes.len(), required as usize);

            out.push(HostCertificate {
                listed_under,
                length: header.length,
                revision: header.revision,
                kind: header.kind,
                bytes,
            });
        }
        out
    }

    /// The comparison, for one file: count, every header field, and the
    /// bytes at the offset we reported against the bytes the host copied out.
    /// Returns how many entries were compared.
    fn compare(api: &ImageHlp, path: &str, file: &[u8]) -> usize {
        let ours = read_pe_certificates(file)
            .unwrap_or_else(|error| panic!("`{path}`: read_pe_certificates: {error:#}"));
        let host = host_certificates(api, path);
        assert_eq!(
            ours.len(),
            host.len(),
            "`{path}`: read_pe_certificates found {} certificate(s) and ImageEnumerateCertificates {}: {ours:?}",
            ours.len(),
            host.len()
        );
        for (index, (mine, theirs)) in ours.iter().zip(&host).enumerate() {
            let PeCertificate {
                offset,
                length,
                revision,
                kind,
            } = *mine;
            assert_eq!(
                (length, revision, kind),
                (theirs.length, theirs.revision, theirs.kind),
                "`{path}` certificate {index}: we read (dwLength, wRevision, wCertificateType) = ({length:#x}, {revision:#x}, {kind:#x}) at file offset {offset:#x}; ImageGetCertificateHeader says ({:#x}, {:#x}, {:#x})",
                theirs.length,
                theirs.revision,
                theirs.kind
            );
            assert_eq!(
                kind, theirs.listed_under,
                "`{path}` certificate {index}: ImageEnumerateCertificates listed it under type {}, and its header says {kind}",
                theirs.listed_under
            );
            let start = offset as usize;
            let end = start + length as usize;
            assert!(
                end <= file.len(),
                "`{path}` certificate {index}: {start:#x}..{end:#x} is past the file's {:#x} bytes",
                file.len()
            );
            assert!(
                file[start..end] == theirs.bytes[..],
                "`{path}` certificate {index}: the {length} bytes at file offset {offset:#x} are not the bytes ImageGetCertificateData copied out for index {index}, so the offset we report is not where the host's entry {index} is"
            );
        }
        ours.len()
    }

    /// The reader's oracle over shipped images: count, header fields and
    /// bytes-at-offset for every entry of every reference module, including
    /// the unsigned one.
    #[test]
    fn every_certificate_we_read_is_the_one_imagehlp_enumerates() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let api = imagehlp();
        let mut entries = 0usize;
        let mut signed = 0usize;
        let mut unsigned = Vec::new();
        for (path, module) in REFERENCE_MODULES {
            let file = std::fs::read(path)
                .unwrap_or_else(|error| panic!("this host cannot read `{path}`: {error}"));
            let compared = compare(&api, path, &file);
            entries += compared;
            if compared == 0 {
                unsigned.push(*module);
            } else {
                signed += 1;
            }
        }
        // The population has to have had both answers in it, or the
        // agreement proves less than it reads: a sample of all-unsigned files
        // agrees with any reader that returns nothing.
        assert!(
            signed >= 4,
            "only {signed} of the reference modules are signed; the comparison needs entries to compare"
        );
        assert_eq!(
            unsigned,
            ["esent.dll"],
            "esent.dll is the census's one unsigned sample image and the zero case here; a different set means the sample changed under this oracle"
        );
        eprintln!(
            "pe_certificates oracle: {entries} certificate entries across {signed} signed reference modules agreed with imagehlp on count, dwLength, wRevision, wCertificateType and bytes-at-offset; {unsigned:?} has none on either side"
        );
    }

    /// This binary's scratch files: `rdex-pe-certificates-<pid>-<test>` under
    /// `CARGO_TARGET_TMPDIR`, which cargo sets **at compile time** for
    /// integration tests (`dump_fixture::dump_directory` says why there and
    /// not `%TEMP%`) and which is inside `target/`, so nothing lands in the
    /// tree. One directory **per test**, because libtest runs them on
    /// threads and each removes its directory when done: with one shared
    /// name, the first test to finish deleted the fixture a sibling was
    /// about to open (`GetLastError = 2`, seen 2026-09-18 during a rule-3
    /// run that touched neither test).
    fn scratch_directory(test: &str) -> PathBuf {
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        let dir = base.join(format!(
            "rdex-pe-certificates-{}-{test}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)
            .unwrap_or_else(|error| panic!("cannot create {}: {error}", dir.display()));
        dir
    }

    /// The alignment pin: the two-entry fixture, on disk, walked by
    /// `imagehlp` and by us.
    ///
    /// No shipped sample image carries two entries, so this is the only file
    /// in the comparison where the second entry's position is a question, and
    /// the host's answer to it is what a reader is held to: the second entry
    /// begins on the 8-byte boundary after the first's unpadded 17 bytes. The
    /// test also asserts the fixture really has that shape — a first entry
    /// whose length is odd, so that no alignment smaller than 8 rounds it to
    /// the same place — because a two-entry table whose first entry was 24
    /// bytes long would agree with a reader that ignored the rule.
    #[test]
    fn the_two_entry_fixture_is_walked_the_way_imagehlp_walks_it() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let api = imagehlp();
        let blob = two_entry_certificate_blob();
        let mut code = Asm::at(TEXT_RVA);
        code.zero_eax().ret();
        let file = Fixture::x64()
            .section(Section::text(code.finish()))
            .certificate_table(blob.clone())
            .build();

        let dir = scratch_directory("two-entries");
        let path = dir.join("two-entries.dll");
        std::fs::write(&path, &file)
            .unwrap_or_else(|error| panic!("cannot write {}: {error}", path.display()));
        let path_text = path.to_str().expect("a UTF-8 scratch path").to_string();

        let compared = compare(&api, &path_text, &file);
        let ours = read_pe_certificates(&file).unwrap();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            compared, 2,
            "the fixture has two entries and both were compared"
        );
        assert!(
            !ours[0].length.is_multiple_of(2),
            "the first entry's {} bytes are even, so an alignment of 2 or 4 could round them to where 8 does and the padding this test exists to pin would not distinguish them",
            ours[0].length
        );
        assert_eq!(
            ours[1].offset,
            ours[0].offset + u64::from(ours[0].length).next_multiple_of(8),
            "the second entry is on the boundary after the first, and imagehlp agreed with it above"
        );
        assert_eq!(
            (
                ours[0].revision,
                ours[0].kind,
                ours[1].revision,
                ours[1].kind
            ),
            (
                CERT_REVISION_2_0,
                CERT_TYPE_PKCS_SIGNED_DATA,
                CERT_REVISION_1_0,
                CERT_TYPE_X509
            ),
            "the two entries differ in both header fields, so a swapped field is visible on either"
        );
        eprintln!(
            "pe_certificates oracle: the two-entry fixture (first entry {} bytes, second at +{}) is walked identically by imagehlp",
            ours[0].length,
            ours[1].offset - ours[0].offset
        );
    }

    /// A fixture with `blob` as its certificate table, `skew` bytes past the
    /// aligned place, written to `dir` as `name` — returned with the path as
    /// text, which is what the FFI wants.
    fn write_fixture(
        dir: &std::path::Path,
        name: &str,
        blob: Vec<u8>,
        skew: usize,
    ) -> (Vec<u8>, String) {
        let mut code = Asm::at(TEXT_RVA);
        code.zero_eax().ret();
        let file = Fixture::x64()
            .section(Section::text(code.finish()))
            .certificate_table(blob)
            .certificate_table_skew(skew)
            .build();
        let path = dir.join(name);
        std::fs::write(&path, &file)
            .unwrap_or_else(|error| panic!("cannot write {}: {error}", path.display()));
        (
            file,
            path.to_str().expect("a UTF-8 scratch path").to_string(),
        )
    }

    /// `ImageEnumerateCertificates(file, kind, …)` raw: `(ok, GetLastError, count)`.
    fn raw_enumerate(api: &ImageHlp, file: &ReadOnlyFile, kind: u16) -> (bool, u32, u32) {
        let mut count = 0u32;
        let mut indices = [0u32; 16];
        // SAFETY: the handle is open; both out-pointers are live locals and
        // the array's length is what is passed as its length.
        let ok = unsafe {
            (api.enumerate)(
                file.0,
                kind,
                &mut count,
                indices.as_mut_ptr(),
                indices.len() as u32,
            )
        };
        (ok != 0, last_error(), count)
    }

    /// `ImageGetCertificateHeader(file, index, …)` raw: `Some((dwLength,
    /// wRevision, wCertificateType))`, or `None` with the error code.
    fn raw_header(api: &ImageHlp, file: &ReadOnlyFile, index: u32) -> Result<(u32, u16, u16), u32> {
        let mut header = win32::WinCertificateHeader {
            length: 0,
            revision: 0,
            kind: 0,
            first_bytes: [0; 8],
        };
        // SAFETY: the handle is open and the out-structure is a live local.
        let ok = unsafe { (api.header)(file.0, index, &mut header) };
        if ok != 0 {
            Ok((header.length, header.revision, header.kind))
        } else {
            Err(last_error())
        }
    }

    /// **A table at an unaligned file offset**, and the rounding convention
    /// it would otherwise raise.
    ///
    /// The format requires the certificate table to start on an 8-byte
    /// boundary, and every sample image does; this fixture's starts at
    /// `0x604`. Two things are measured on it, and the reader is pinned to
    /// both:
    ///
    /// 1. **What Windows answers.** `ImageEnumerateCertificates` *succeeds*
    ///    with a count of zero for every type — it does not refuse the table,
    ///    it reports the file unsigned — while `ImageGetCertificateHeader(0)`
    ///    on the same handle reads the first entry's real header. Unsigned by
    ///    one function and signed by the next is the confidently wrong answer
    ///    a reader must not give either half of, so `read_pe_certificates`
    ///    refuses the table naming its offset; this test holds the host to
    ///    the measurement and the reader to the refusal.
    /// 2. **Which offset the walk rounds.** An unaligned start is the only
    ///    shape on which rounding the absolute offset and rounding relative
    ///    to the table differ: after the 17-byte first entry at `0x604`, the
    ///    absolute rule lands on `0x618` (four zero bytes of padding, then
    ///    `0d 00 00 00`) and the relative rule on `0x61c` (the real second
    ///    header, `(0xd, 0x100, 1)`). `ImageGetCertificateHeader(1)` returns
    ///    `(0, 0xd, 0)`: **absolute**. The reader also rounds absolutely, and
    ///    since it refuses this shape the two conventions coincide on every
    ///    table it accepts; the assertion here is what keeps that sentence
    ///    measured rather than argued.
    ///
    /// Red with the alignment refusal injected out (2026-09-18): the reader
    /// walked the table absolutely, read `dwLength 0` at `0x618` and refused
    /// *that* — an error, but blaming an entry the file does not have.
    #[test]
    fn a_table_at_an_unaligned_offset_is_refused_where_imagehlp_reports_none() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let api = imagehlp();
        let dir = scratch_directory("unaligned-start");
        let (file, path) =
            write_fixture(&dir, "unaligned-start.dll", two_entry_certificate_blob(), 4);
        let table = file.len() - two_entry_certificate_blob().len();
        assert_eq!(table % 8, 4, "the fixture's table starts 4 modulo 8");
        assert_eq!(
            &file[table + 17..table + 24],
            &[0; 7],
            "seven zero bytes of padding after the 17-byte first entry"
        );
        assert_eq!(
            &file[table + 24..table + 28],
            &[0x0d, 0, 0, 0],
            "the real second header at table + 24"
        );

        // The reader.
        let error = read_pe_certificates(&file)
            .expect_err("a table at an unaligned offset is refused")
            .to_string();
        for needle in [
            format!("file offset {table:#x}"),
            "not 8-byte aligned".to_string(),
        ] {
            assert!(
                error.contains(&needle),
                "the refusal must say `{needle}`, but said: {error}"
            );
        }

        // The host, both functions.
        let handle = ReadOnlyFile::open(&path);
        for kind in CERT_TYPES {
            let (ok, code, count) = raw_enumerate(&api, &handle, kind);
            assert!(
                ok && count == 0,
                "ImageEnumerateCertificates on the unaligned table, type {kind}: ok={ok} GetLastError={code} count={count}; measured 2026-09-18 as success with zero, which is what the reader's refusal message says Windows does"
            );
        }
        assert_eq!(
            raw_header(&api, &handle, 0),
            Ok((17, CERT_REVISION_2_0, CERT_TYPE_PKCS_SIGNED_DATA)),
            "ImageGetCertificateHeader(0) still reads the first entry of the table its sibling reported empty"
        );
        let second = raw_header(&api, &handle, 1);
        assert_ne!(
            second,
            Ok((13, CERT_REVISION_1_0, CERT_TYPE_X509)),
            "imagehlp found the second entry at table + 24, i.e. it rounds relative to the table's start; the reader rounds the absolute offset, and this measurement was the reason it may"
        );
        assert_eq!(
            second,
            Ok((0, 0x000d, 0)),
            "ImageGetCertificateHeader(1) is expected to read the bytes at the absolute-rounded 0x618 — four zero bytes then the real header's 0x0d — measured 2026-09-18"
        );
        drop(handle);
        let _ = std::fs::remove_dir_all(&dir);
        eprintln!(
            "pe_certificates oracle: a table at file offset {table:#x} is refused by the reader; imagehlp enumerates none for it and walks it absolutely"
        );
    }

    /// **An entry shorter than its own header** — `dwLength` 4 — in an
    /// otherwise aligned two-entry table: the reader refuses it by name, and
    /// `ImageEnumerateCertificates` fails the enumeration outright
    /// (`ERROR_INVALID_PARAMETER`, measured 2026-09-18 for `dwLength` 0 and
    /// 4 alike) for every type — the host's one refusal in this file, and
    /// the reader is held to it. `ImageGetCertificateHeader(0)` still reads
    /// the first entry, as it did above; a walk that can be asked for index
    /// 0 of a table the enumeration rejects is the same two-answers shape, on
    /// the host's side alone. Four rather than zero because a reader with the
    /// check injected out stands still on a zero-length entry forever, and a
    /// hang is not a red: with the check injected out (2026-09-18) it accepted
    /// the 4-byte entry at `0x618`, stepped to `0x620` and refused the 5-byte
    /// tail as too short for a header — red, blaming the wrong bytes.
    #[test]
    fn an_entry_shorter_than_its_header_is_refused_where_imagehlp_fails_the_enumeration() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let api = imagehlp();
        let dir = scratch_directory("short-entry");
        let mut blob = two_entry_certificate_blob();
        super::pe_fixture::write32(&mut blob, 24, 4);
        let (file, path) = write_fixture(&dir, "zero-length-entry.dll", blob, 0);
        let table = file.len() - two_entry_certificate_blob().len();

        let error = read_pe_certificates(&file)
            .expect_err("a zero-length entry is refused")
            .to_string();
        assert!(
            error.contains(&format!(
                "entry 1 at file offset {:#x} declares dwLength 4",
                table + 24
            )),
            "{error}"
        );

        let handle = ReadOnlyFile::open(&path);
        for kind in CERT_TYPES {
            let (ok, code, count) = raw_enumerate(&api, &handle, kind);
            assert!(
                !ok && code == win32::ERROR_INVALID_PARAMETER,
                "ImageEnumerateCertificates on the zero-length chain, type {kind}: ok={ok} GetLastError={code} count={count}; measured 2026-09-18 as a failure with ERROR_INVALID_PARAMETER (87)"
            );
        }
        assert_eq!(
            raw_header(&api, &handle, 0),
            Ok((17, CERT_REVISION_2_0, CERT_TYPE_PKCS_SIGNED_DATA)),
            "ImageGetCertificateHeader(0) still reads the first entry of a chain its sibling refuses"
        );
        drop(handle);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
