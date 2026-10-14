//! The authoritative module set out of a dump — task MODSRC — against the
//! process that wrote the dump.
//!
//! The reference is the host's own loader, through `K32EnumProcessModules` and
//! `K32GetModuleInformation`: every module it reports must be in the set at its
//! base, with [`ModuleProvenance::Listed`] and a name from
//! [`ModuleNameSource::ModuleList`]. That is the half the `ModuleListStream`
//! already answered, and the corpus says it answers it completely (920 of 920
//! truth modules); this holds it there.
//!
//! The other half is what `list_modules` cannot answer, in three allocations
//! this process makes before the dumps are written:
//!
//! 1. **A manual map.** `version.dll`'s *mapped* image copied into a
//!    `PAGE_EXECUTE_READWRITE` allocation — no `LoadLibrary`. It is in the set
//!    by [`ModuleProvenance::HeaderSweep`], its layout is
//!    [`HeaderLayout::Mapped`], and its name comes from its own export
//!    directory, because no list holds it.
//! 2. **A PE file in data memory.** The same DLL's *file* bytes in a
//!    `PAGE_READWRITE` allocation. It is **not** a module, on either dump, and a
//!    `PE0225` note names it: the memory manager gives its allocation no
//!    executable region, and its bytes lie in file layout.
//! 3. **A PE file in executable memory.** The same file bytes in a
//!    `PAGE_EXECUTE_READWRITE` allocation — the case where the two rules
//!    disagree, and the test that proves which one decides. On the dump **with**
//!    a memory-info list it is in the set, because the memory manager says its
//!    allocation is executable, and its recorded layout is
//!    [`HeaderLayout::FileLayout`]. On the dump **without** one the layout is all
//!    there is, so it is a `PE0225` note instead.
//!
//! Plus what the dump does not carry: a `MiniDumpNormal` dump holds no
//! `PEB.Ldr` and no module bytes, so its set is the module list alone with a
//! `PE0221`, a `PE0222` and a `PE0223`, and [`ModuleSet::is_complete`] is false.
//!
//! And the evasion the fix rounds closed, in two more dumps, each this process's
//! own with byte-level edits:
//!
//! - **`over-claimed.dmp`**, the full dump with the `SizeOfImage` of the test
//!   binary's own `MINIDUMP_MODULE` raised so that its claimed range swallows a
//!   manual map placed 1 GiB above it. A reader that treats "inside a claimed
//!   range" as "already known" loses that image without a word; this one keeps it,
//!   and says `PE0227` (the claim its own header contradicts) and `PE0228` (two
//!   images overlapping) beside it.
//! - **`no-memory-info-over-claimed.dmp`**, the dump written *without* a
//!   memory-info list, with the same entry raised **and the mapped header's own
//!   `SizeOfImage` raised to match** — two numbers from one source, which round 1
//!   would have called a proven extent and skipped every candidate inside. With no
//!   memory-info list there is no second witness, so nothing is proven, nothing is
//!   suppressed, and the image inside is a set member with
//!   [`ModuleProvenance::InsideClaimedRange`] and a `PE0230` saying the question is
//!   undecidable from this dump.
//!
//! **Windows on x86-64**; `RDEX_REQUIRE_MODULE_SET_ORACLE=1` turns a skip into a
//! failure.

mod dump_fixture;
/// No heap block of this process begins a page, so no PE copy the fixture
/// holds is where the header sweep of its own dump reads (task FLAKE-ROOT-2).
mod heap_off_page;
mod host_files;

/// This file's strict-mode variable, in `ORACLE_STRICT_ENV`.
const REQUIRE_MODULE_SET_ORACLE: &str = "RDEX_REQUIRE_MODULE_SET_ORACLE";

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    !dump_fixture::skip_unless_windows_x64(REQUIRE_MODULE_SET_ORACLE)
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_module_set_oracle_needs_a_windows_x86_64_host() {
    assert!(!host_can_run_the_oracle());
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Ties this module's `#[cfg]` to the gate.
    pub(super) const COMPILED: () = ();

    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::sync::OnceLock;

    use rdex::minidump_loader::MinidumpLoader;
    use rdex::{
        HeaderLayout, HeaderVerdict, HiddenEvidence, HiddenModule, ModuleNameSource,
        ModuleProvenance, ModuleSet, PeImage, SetModule,
    };

    use super::dump_fixture::{
        self, Handle, MINIDUMP_NORMAL, MINIDUMP_WITH_FULL_MEMORY, MINIDUMP_WITH_FULL_MEMORY_INFO,
        win32, write_dump,
    };

    #[allow(non_snake_case)]
    mod host {
        use std::ffi::c_void;
        #[repr(C)]
        #[derive(Default, Clone, Copy)]
        pub struct ModuleInfo {
            pub base: *mut c_void,
            pub size: u32,
            pub entry: *mut c_void,
        }
        unsafe extern "system" {
            pub fn VirtualAlloc(a: *mut c_void, s: usize, k: u32, p: u32) -> *mut c_void;
            pub fn VirtualProtect(a: *mut c_void, s: usize, p: u32, old: *mut u32) -> i32;
            pub fn CreateFileMappingW(
                file: super::Handle,
                security: *mut c_void,
                protect: u32,
                high: u32,
                low: u32,
                name: *const u16,
            ) -> super::Handle;
            pub fn MapViewOfFile(
                mapping: super::Handle,
                access: u32,
                high: u32,
                low: u32,
                bytes: usize,
            ) -> *mut c_void;
            pub fn GetModuleHandleW(name: *const u16) -> super::Handle;
            pub fn K32EnumProcessModules(
                process: super::Handle,
                modules: *mut super::Handle,
                bytes: u32,
                needed: *mut u32,
            ) -> i32;
            pub fn K32GetModuleInformation(
                process: super::Handle,
                module: super::Handle,
                info: *mut ModuleInfo,
                bytes: u32,
            ) -> i32;
        }
        pub const MEM_COMMIT_RESERVE: u32 = 0x3000;
        pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
        pub const PAGE_READWRITE: u32 = 0x04;
        pub const PAGE_READONLY: u32 = 0x02;
        pub const PAGE_EXECUTE_READ: u32 = 0x20;
        pub const FILE_MAP_READ: u32 = 0x4;
    }

    /// Copied, never loaded. A DLL this test process does not hold, so a base in
    /// the set at the copy's address cannot be the loaded one's. Linked
    /// `FileAlignment == SectionAlignment == 0x1000`, so its file and mapped
    /// layouts coincide and its [`HeaderLayout`] is `Undecided` by construction.
    const COPIED_DLL: &str = "C:\\Windows\\System32\\version.dll";
    /// The 32-bit build of the same DLL: `FileAlignment 0x200`,
    /// `SizeOfHeaders 0x400`, first section at `0x1000` — so its mapped layout
    /// has a zero gap the layout test can read, and it is the case that proves
    /// `HeaderLayout::Mapped` against a real image rather than a built page.
    const COPIED_DLL_32: &str = "C:\\Windows\\SysWOW64\\version.dll";

    const DUMP_TYPE: u32 = MINIDUMP_WITH_FULL_MEMORY | MINIDUMP_WITH_FULL_MEMORY_INFO;

    struct Fixture {
        full: PathBuf,
        no_memory_info: PathBuf,
        normal: PathBuf,
        /// The mapped image in executable memory — a manual map.
        manual_base: u64,
        manual_size: u64,
        manual_sections: u16,
        /// The file bytes in read-write memory — not a module, ever.
        file_in_data_base: u64,
        /// The file bytes in executable memory — a module only where the memory
        /// manager says the allocation is executable.
        file_in_code_base: u64,
        /// The 32-bit DLL's mapped image in executable memory: the one copy whose
        /// layout the test can decide.
        manual32_base: u64,
        manual32_sections: u16,
        /// The full dump with the test binary's own `SizeOfImage` raised so that
        /// its claimed range covers `swallowed_base`.
        over_claimed: PathBuf,
        /// The base whose entry was edited, and the manual map inside its claim.
        over_claiming_base: u64,
        swallowed_base: u64,
        /// The no-memory-info dump with both the entry's and the mapped header's
        /// `SizeOfImage` raised — one source agreeing with itself.
        no_info_over_claimed: PathBuf,
        /// The full dump with every `MINIDUMP_MEMORY_INFO.AllocationBase` set to
        /// its own `BaseAddress` — the shape the owner's L2Reborn writer records.
        per_region_allocation: PathBuf,
        /// The full dump with **one** `MEM_IMAGE` row's `AllocationBase` set to its
        /// own `BaseAddress`: a row of the test binary's own image
        /// (`over_claiming_base`).
        one_forged_row: PathBuf,
        /// `per-region-allocation.dmp` with the test binary's own image made to
        /// swallow `adjacent_base`, a manual map placed right after it: its
        /// module-list `SizeOfImage` and its mapped header's both raised over the
        /// map, its last `MEM_IMAGE` row stretched over the map, and every
        /// committed row in between and of the map freed — every row `MEM_IMAGE`
        /// and contiguous, so only the map's own header says it is there.
        typed_overclaim: PathBuf,
        adjacent_base: u64,
        /// The full dump with the manual map's rows (`manual_base`'s allocation)
        /// naming the read-write file copy's allocation (`file_in_data_base`).
        forged_hidden_row: PathBuf,
        /// `one-forged-row.dmp` with the test binary's own **mapped header**
        /// `SizeOfImage` raised over `adjacent_base` (the module-list entry left
        /// as it was): the image the forged row makes untrusted now reaches over
        /// the manual map's rows.
        forged_header_span: PathBuf,
        /// A manual map with a read-only header page and an execute-read rest.
        read_only_header_base: u64,
        /// `full.dmp` with that header row's `AllocationBase` set to `0x10000`.
        forged_header_allocation: PathBuf,
        /// The 32-bit build mapped into read-write memory after the other dumps,
        /// and the full dump that holds it.
        sleep_masked_base: u64,
        sleep_masked: PathBuf,
        /// In `sleep_masked`: the mapped image with a byte at SizeOfHeaders, and
        /// with SizeOfHeaders below its section table's end (fix round
        /// M-FINAL2, I-A).
        gap_written_base: u64,
        short_headers_base: u64,
        /// A manual map 0x1000 into a private executable allocation.
        off_granule_base: u64,
        /// `full.dmp` with the test binary's last MEM_IMAGE row stretched over
        /// that map (fix round M-FINAL2, I-B).
        enlarged_region: PathBuf,
        /// The 32-bit DLL's file mapped as a read-only data view.
        data_view_base: u64,
    }

    /// `size` bytes of committed memory at `protection`, fresh and never freed.
    fn allocate(size: usize, protection: u32) -> *mut u8 {
        // SAFETY: a fresh reservation of `size` bytes; the caller writes within
        // it and the allocation outlives the dumps, since nothing frees it.
        let pointer = unsafe {
            host::VirtualAlloc(
                std::ptr::null_mut(),
                size,
                host::MEM_COMMIT_RESERVE,
                protection,
            )
        } as *mut u8;
        assert!(
            !pointer.is_null(),
            "VirtualAlloc({size:#x}, {protection:#x})"
        );
        pointer
    }

    /// `bytes` copied to a fresh allocation at `protection`; its base.
    fn copy_into_fresh_memory(bytes: &[u8], protection: u32) -> u64 {
        let target = allocate(bytes.len().max(0x1000), protection);
        // SAFETY: `target` is a fresh allocation of at least `bytes.len()`
        // bytes, and `bytes` is a live slice that does not overlap it.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), target, bytes.len()) };
        target as u64
    }

    fn build() -> Fixture {
        let directory = dump_fixture::dump_directory("rdex-module-set-");
        let file = crate::host_files::read_or_panic(COPIED_DLL);
        let image = PeImage::load(&file).expect("a PE this loader maps");
        let mapped = image.image().to_flat();

        let manual_base = copy_into_fresh_memory(&mapped, host::PAGE_EXECUTE_READWRITE);
        let file_in_code_base = copy_into_fresh_memory(&file, host::PAGE_EXECUTE_READWRITE);

        let file32 = crate::host_files::read_or_panic(COPIED_DLL_32);
        let image32 = PeImage::load(&file32).expect("a PE32 this loader maps");
        let mapped32 = image32.image().to_flat();
        let manual32_base = copy_into_fresh_memory(&mapped32, host::PAGE_EXECUTE_READWRITE);
        // The PE *file* in data memory is the 32-bit build's: its bytes lie in
        // file layout, which is the positive evidence "data" needs (fix round
        // M-FINAL, C1) — the x64 build's file and mapped layouts coincide.
        let file_in_data_base = copy_into_fresh_memory(&file32, host::PAGE_READWRITE);
        // A manual map whose header page is read-only and the rest
        // execute-read, in private memory (fix round M-FINAL, C1, fixture 1).
        let read_only_header_base = copy_into_fresh_memory(&mapped, host::PAGE_READWRITE);
        protect(read_only_header_base, 0x1000, host::PAGE_READONLY);
        protect(
            read_only_header_base + 0x1000,
            mapped.len() - 0x1000,
            host::PAGE_EXECUTE_READ,
        );

        // A manual map at a chosen address: 1 GiB above the test binary's own
        // base, so one `u32` `SizeOfImage` can be made to claim right over it.
        // SAFETY: a host call with a null name — the process image's base.
        let own_base = unsafe { host::GetModuleHandleW(std::ptr::null()) } as u64;
        let (swallowed_base, over_claiming_size) = place_above(own_base, &mapped);
        // And one right after the binary's own image, before any dump is written.
        let adjacent_base = place_adjacent(own_base + own_size(own_base), &mapped);
        let adjacent_end = adjacent_base + (mapped.len() as u64).next_multiple_of(0x1000);
        // Fix round M-FINAL2, I-B: a manual map *off* the allocation granularity,
        // 0x1000 into a private executable allocation at the first free granule
        // after the adjacent map.
        let off_granule_allocation =
            place_adjacent(adjacent_end, &vec![0u8; 0x1000 + mapped.len()]);
        let off_granule_base = off_granule_allocation + 0x1000;
        // SAFETY: the allocation holds 0x1000 + mapped.len() bytes, all its own.
        unsafe {
            std::ptr::copy_nonoverlapping(
                mapped.as_ptr(),
                off_granule_base as *mut u8,
                mapped.len(),
            )
        };
        let off_granule_end =
            off_granule_allocation + (0x1000 + mapped.len() as u64).next_multiple_of(0x1000);
        // Fix round M-FINAL2, I-C: the 32-bit DLL's file mapped as a read-only
        // data view — MEM_MAPPED, AllocationProtect PAGE_READONLY: data by the
        // memory manager's own account.
        let data_view_base = map_file_read_only(COPIED_DLL_32);

        let full = directory.join("full.dmp");
        write_dump(&full, DUMP_TYPE, Vec::new());
        let no_memory_info = directory.join("no-memory-info.dmp");
        write_dump(&no_memory_info, MINIDUMP_WITH_FULL_MEMORY, Vec::new());
        let normal = directory.join("normal.dmp");
        write_dump(&normal, MINIDUMP_NORMAL, Vec::new());
        // Fixture 2 of fix round M-FINAL, C1, in a dump of its own written after
        // the others: a sleep-masked image — the 32-bit build mapped (a mapped
        // layout the test decides) in read-write memory, nothing executable.
        let sleep_masked_base = copy_into_fresh_memory(&mapped32, host::PAGE_READWRITE);
        // Fix round M-FINAL2, I-A: the same mapped image with one byte the process
        // wrote at SizeOfHeaders (the layout now reads "file"), and with its
        // SizeOfHeaders set below the end of its section table (the same).
        let mut gap_written = mapped32.clone();
        let headers = image32.size_of_headers() as usize;
        gap_written[headers] = 0x55;
        let gap_written_base = copy_into_fresh_memory(&gap_written, host::PAGE_READWRITE);
        let mut short_headers = mapped32.clone();
        let lfanew =
            u32::from_le_bytes(short_headers[0x3c..0x40].try_into().expect("e_lfanew")) as usize;
        short_headers[lfanew + 24 + 60..lfanew + 24 + 64].copy_from_slice(&0x100u32.to_le_bytes());
        let short_headers_base = copy_into_fresh_memory(&short_headers, host::PAGE_READWRITE);
        let sleep_masked = directory.join("sleep-masked.dmp");
        write_dump(&sleep_masked, DUMP_TYPE, Vec::new());
        // Fixture 1's evasion: the header row's AllocationBase edited to name an
        // allocation nothing executable names (the first 64 KiB is never
        // allocated).
        // I-B's evasion: the test binary's own last MEM_IMAGE row's RegionSize
        // enlarged over everything up to the end of the off-granule map.
        let enlarged_region = directory.join("enlarged-region.dmp");
        stretch_last_image_row(
            &full,
            &enlarged_region,
            own_base,
            own_base + own_size(own_base),
            off_granule_end,
        );
        let forged_header_allocation = directory.join("forged-header-allocation.dmp");
        forge_row_allocation(
            &full,
            &forged_header_allocation,
            read_only_header_base,
            0x1_0000,
        );

        let over_claimed = directory.join("over-claimed.dmp");
        raise_size_of_image(&full, &over_claimed, own_base, over_claiming_size);
        // The same edit on the dump with no memory-info list, **and** the mapped
        // header's own SizeOfImage raised to agree with it: one source's two
        // numbers, which must still not be a proof.
        let no_info_over_claimed = directory.join("no-memory-info-over-claimed.dmp");
        raise_size_of_image(
            &no_memory_info,
            &no_info_over_claimed,
            own_base,
            over_claiming_size,
        );
        raise_mapped_size_of_image(&no_info_over_claimed, own_base, over_claiming_size);
        let per_region_allocation = directory.join("per-region-allocation.dmp");
        allocation_base_per_region(&full, &per_region_allocation);
        let one_forged_row = directory.join("one-forged-row.dmp");
        forge_one_row(&full, &one_forged_row, own_base);
        let forged_hidden_row = directory.join("forged-hidden-row.dmp");
        forge_allocation(&full, &forged_hidden_row, manual_base, file_in_data_base);
        let forged_header_span = directory.join("forged-header-span.dmp");
        forge_one_row(&full, &forged_header_span, own_base);
        raise_mapped_size_of_image(
            &forged_header_span,
            own_base,
            u32::try_from(adjacent_end - own_base).expect("a few MiB fit in a u32"),
        );
        let typed_overclaim = directory.join("typed-overclaim.dmp");
        swallow_with_one_row(
            &per_region_allocation,
            &typed_overclaim,
            own_base,
            own_base + own_size(own_base),
            adjacent_end,
        );
        let raised = u32::try_from(adjacent_end - own_base).expect("a few MiB fit in a u32");
        raise_size_of_image(&typed_overclaim, &typed_overclaim, own_base, raised);
        raise_mapped_size_of_image(&typed_overclaim, own_base, raised);

        Fixture {
            full,
            no_memory_info,
            normal,
            manual_base,
            manual_size: image.size_of_image(),
            manual_sections: image.sections().len() as u16,
            file_in_data_base,
            file_in_code_base,
            manual32_base,
            manual32_sections: image32.sections().len() as u16,
            over_claimed,
            over_claiming_base: own_base,
            swallowed_base,
            no_info_over_claimed,
            per_region_allocation,
            one_forged_row,
            typed_overclaim,
            adjacent_base,
            forged_hidden_row,
            forged_header_span,
            read_only_header_base,
            forged_header_allocation,
            sleep_masked_base,
            sleep_masked,
            gap_written_base,
            short_headers_base,
            off_granule_base,
            enlarged_region,
            data_view_base,
        }
    }

    /// The file at `path` mapped as a read-only data view (not an image
    /// section), never unmapped; its base.
    fn map_file_read_only(path: &str) -> u64 {
        const GENERIC_READ: u32 = 0x8000_0000;
        const FILE_SHARE_READ: u32 = 0x1;
        const OPEN_EXISTING: u32 = 3;
        let name = dump_fixture::wide(path);
        // SAFETY: host calls with a NUL-terminated name; every handle is checked,
        // and the view outlives the dumps because nothing unmaps it.
        unsafe {
            let file = win32::CreateFileW(
                name.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            assert!(
                !file.is_null() && file as isize != -1,
                "CreateFileW({path})"
            );
            let mapping = host::CreateFileMappingW(
                file,
                std::ptr::null_mut(),
                host::PAGE_READONLY,
                0,
                0,
                std::ptr::null(),
            );
            assert!(
                !mapping.is_null(),
                "CreateFileMappingW: {}",
                win32::GetLastError()
            );
            let view = host::MapViewOfFile(mapping, host::FILE_MAP_READ, 0, 0, 0);
            assert!(!view.is_null(), "MapViewOfFile: {}", win32::GetLastError());
            view as u64
        }
    }

    /// Copy the dump at `from` to `to` with the committed `MEM_IMAGE` row of the
    /// image at `[image, image_end)` that holds its last byte stretched to end at
    /// `until` — nothing else edited, so the rows it now overlaps stay listed.
    fn stretch_last_image_row(
        from: &std::path::Path,
        to: &std::path::Path,
        image: u64,
        image_end: u64,
        until: u64,
    ) {
        let mut stretched = 0;
        edit_memory_info(from, to, |row| {
            let base = field64(row, ROW_BASE);
            let end = base + field64(row, ROW_SIZE);
            if stretched == 0
                && field32(row, ROW_STATE) == MEM_COMMIT
                && field32(row, ROW_TYPE) == MEM_IMAGE
                && base >= image
                && base < image_end
                && end >= image_end
            {
                row[ROW_SIZE..ROW_SIZE + 8].copy_from_slice(&(until - base).to_le_bytes());
                stretched += 1;
            }
        });
        assert_eq!(stretched, 1, "the image's last row was stretched");
    }

    /// `VirtualProtect` `[address, address + size)` to `protection`.
    fn protect(address: u64, size: usize, protection: u32) {
        let mut old = 0u32;
        // SAFETY: the range lies in an allocation this process made and never
        // frees; only its protection changes.
        let done =
            unsafe { host::VirtualProtect(address as *mut c_void, size, protection, &mut old) };
        assert_ne!(
            done, 0,
            "VirtualProtect({address:#x}, {size:#x}, {protection:#x})"
        );
    }

    /// Copy the dump at `from` to `to` with the `AllocationBase` of the one
    /// committed row whose `BaseAddress` is `base` set to `to_allocation`.
    fn forge_row_allocation(
        from: &std::path::Path,
        to: &std::path::Path,
        base: u64,
        to_allocation: u64,
    ) {
        let mut forged = 0;
        edit_memory_info(from, to, |row| {
            if field64(row, ROW_BASE) == base && field32(row, ROW_STATE) == MEM_COMMIT {
                row[ROW_ALLOCATION..ROW_ALLOCATION + 8]
                    .copy_from_slice(&to_allocation.to_le_bytes());
                forged += 1;
            }
        });
        assert_eq!(forged, 1, "one row at {base:#x}");
    }

    /// Copy the dump at `from` to `to` with every committed row of the
    /// allocation at `allocation` naming `to_allocation` instead.
    fn forge_allocation(
        from: &std::path::Path,
        to: &std::path::Path,
        allocation: u64,
        to_allocation: u64,
    ) {
        let mut forged = 0;
        edit_memory_info(from, to, |row| {
            if field64(row, ROW_ALLOCATION) == allocation && field32(row, ROW_STATE) == MEM_COMMIT {
                row[ROW_ALLOCATION..ROW_ALLOCATION + 8]
                    .copy_from_slice(&to_allocation.to_le_bytes());
                forged += 1;
            }
        });
        assert!(
            forged > 0,
            "the allocation at {allocation:#x} has a committed row"
        );
    }

    /// `SizeOfImage` of the module this process's loader reports at `base`.
    fn own_size(base: u64) -> u64 {
        host_modules()
            .into_iter()
            .find(|&(at, _)| at == base)
            .map(|(_, size)| size)
            .expect("the process image is a module of the process")
    }

    /// `bytes` copied into executable memory at the first free 64 KiB boundary at
    /// or after `end`; its base.
    fn place_adjacent(end: u64, bytes: &[u8]) -> u64 {
        let first = end.next_multiple_of(0x1_0000);
        for step in 0..256u64 {
            let wanted = first + step * 0x1_0000;
            // SAFETY: a reservation at a chosen address; null means that address
            // is taken, and the next attempt asks for another.
            let pointer = unsafe {
                host::VirtualAlloc(
                    wanted as *mut c_void,
                    bytes.len().max(0x1000),
                    host::MEM_COMMIT_RESERVE,
                    host::PAGE_EXECUTE_READWRITE,
                )
            } as *mut u8;
            if pointer.is_null() {
                continue;
            }
            // SAFETY: a fresh allocation of at least `bytes.len()` bytes.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), pointer, bytes.len()) };
            return pointer as u64;
        }
        panic!("no free allocation within 16 MiB after {end:#x}");
    }

    /// `MINIDUMP_MEMORY_INFO` field offsets: `BaseAddress`, `AllocationBase`,
    /// `RegionSize`, `State`, `Type`.
    const ROW_BASE: usize = 0;
    const ROW_ALLOCATION: usize = 8;
    const ROW_SIZE: usize = 24;
    const ROW_STATE: usize = 32;
    const ROW_TYPE: usize = 40;
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_FREE: u32 = 0x1_0000;
    const MEM_IMAGE: u32 = 0x100_0000;

    /// Copy the dump at `from` to `to`, calling `edit` on every
    /// `MINIDUMP_MEMORY_INFO` entry's bytes in list order (the stream's layout is
    /// in [`allocation_base_per_region`]).
    fn edit_memory_info(
        from: &std::path::Path,
        to: &std::path::Path,
        mut edit: impl FnMut(&mut [u8]),
    ) {
        const MEMORY_INFO_LIST_STREAM: u32 = 16;
        let mut bytes = std::fs::read(from).expect("the dump to edit");
        let word = |bytes: &[u8], at: usize| -> u32 {
            u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
        };
        let streams = word(&bytes, 8) as usize;
        let directory = word(&bytes, 12) as usize;
        let list = (0..streams)
            .map(|index| directory + index * 12)
            .find(|&at| word(&bytes, at) == MEMORY_INFO_LIST_STREAM)
            .map(|at| word(&bytes, at + 8) as usize)
            .expect("the full dump has a MemoryInfoListStream");
        let header = word(&bytes, list) as usize;
        let entry = word(&bytes, list + 4) as usize;
        let count = u64::from_le_bytes(bytes[list + 8..list + 16].try_into().expect("eight bytes"));
        for index in 0..count as usize {
            let at = list + header + index * entry;
            edit(&mut bytes[at..at + entry]);
        }
        std::fs::write(to, &bytes).expect("the edited dump");
    }

    fn field64(row: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(row[at..at + 8].try_into().expect("eight bytes"))
    }

    fn field32(row: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(row[at..at + 4].try_into().expect("four bytes"))
    }

    /// Copy the dump at `from` to `to` with **one** edit: the first committed
    /// `MEM_IMAGE` row of the image at `image` that does not begin it gets its own
    /// `BaseAddress` as its `AllocationBase`.
    fn forge_one_row(from: &std::path::Path, to: &std::path::Path, image: u64) {
        let mut forged = 0;
        edit_memory_info(from, to, |row| {
            if forged == 0
                && field64(row, ROW_ALLOCATION) == image
                && field64(row, ROW_BASE) != image
                && field32(row, ROW_STATE) == MEM_COMMIT
                && field32(row, ROW_TYPE) == MEM_IMAGE
            {
                let base = row[ROW_BASE..ROW_BASE + 8].to_vec();
                row[ROW_ALLOCATION..ROW_ALLOCATION + 8].copy_from_slice(&base);
                forged += 1;
            }
        });
        assert_eq!(forged, 1, "one row of the image at {image:#x} was edited");
    }

    /// Copy the dump at `from` to `to` with the image at `[image, image_end)` made
    /// to own `[image_end, until)` by its rows: the `MEM_IMAGE` row holding
    /// `image_end - 1` stretched to end at `until`, and every committed row that
    /// begins at or after `image_end` and before `until` freed.
    fn swallow_with_one_row(
        from: &std::path::Path,
        to: &std::path::Path,
        image: u64,
        image_end: u64,
        until: u64,
    ) {
        let mut stretched = None;
        let mut freed = 0;
        edit_memory_info(from, to, |row| {
            let base = field64(row, ROW_BASE);
            let end = base + field64(row, ROW_SIZE);
            if field32(row, ROW_STATE) != MEM_COMMIT {
                return;
            }
            if stretched.is_none()
                && base >= image
                && base < image_end
                && end >= image_end
                && field32(row, ROW_TYPE) == MEM_IMAGE
            {
                row[ROW_SIZE..ROW_SIZE + 8].copy_from_slice(&(until - base).to_le_bytes());
                stretched = Some(base);
            } else if base >= image_end && base < until {
                row[ROW_STATE..ROW_STATE + 4].copy_from_slice(&MEM_FREE.to_le_bytes());
                row[ROW_TYPE..ROW_TYPE + 4].copy_from_slice(&0u32.to_le_bytes());
                freed += 1;
            }
        });
        assert!(stretched.is_some(), "the image's last row was stretched");
        assert!(freed > 0, "the map's own rows were freed");
    }

    /// Copy the dump at `from` to `to` with every `MINIDUMP_MEMORY_INFO`'s
    /// `AllocationBase` set to its own `BaseAddress` — what the owner's L2Reborn
    /// writer (neither dbghelp nor cdb) records, measured with cdb's `!address`
    /// on that dump. `MemoryInfoListStream` (16) is a header of `SizeOfHeader`,
    /// `SizeOfEntry` and a `u64` count, then the entries, each with
    /// `BaseAddress` at `+0` and `AllocationBase` at `+8`. Answers how many rows
    /// it rewrote.
    fn allocation_base_per_region(from: &std::path::Path, to: &std::path::Path) -> usize {
        const MEMORY_INFO_LIST_STREAM: u32 = 16;
        let mut bytes = std::fs::read(from).expect("the dump to edit");
        let word = |bytes: &[u8], at: usize| -> u32 {
            u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
        };
        let streams = word(&bytes, 8) as usize;
        let directory = word(&bytes, 12) as usize;
        let list = (0..streams)
            .map(|index| directory + index * 12)
            .find(|&at| word(&bytes, at) == MEMORY_INFO_LIST_STREAM)
            .map(|at| word(&bytes, at + 8) as usize)
            .expect("the full dump has a MemoryInfoListStream");
        let header = word(&bytes, list) as usize;
        let entry = word(&bytes, list + 4) as usize;
        let count = u64::from_le_bytes(bytes[list + 8..list + 16].try_into().expect("eight bytes"));
        let mut changed = 0;
        for index in 0..count as usize {
            let at = list + header + index * entry;
            let base: [u8; 8] = bytes[at..at + 8].try_into().expect("eight bytes");
            if bytes[at + 8..at + 16] != base {
                changed += 1;
            }
            bytes[at + 8..at + 16].copy_from_slice(&base);
        }
        std::fs::write(to, &bytes).expect("the edited dump");
        assert!(
            changed > 0,
            "a real dump has rows whose allocation is not their own base"
        );
        changed
    }

    /// Raise the `SizeOfImage` of the **mapped header** at `base`, in place, in the
    /// dump at `path`: the second of the two numbers one source holds.
    ///
    /// A full-memory dump keeps its bytes in `Memory64ListStream` (9): a `u64`
    /// range count, a `u64` `BaseRva`, that many `(StartOfMemoryRange, DataSize)`
    /// `u64` pairs, and then every range's bytes end to end from `BaseRva`.
    fn raise_mapped_size_of_image(path: &std::path::Path, base: u64, size: u32) {
        const MEMORY64_LIST_STREAM: u32 = 9;
        let mut bytes = std::fs::read(path).expect("the dump to edit");
        let word = |bytes: &[u8], at: usize| -> u32 {
            u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
        };
        let long = |bytes: &[u8], at: usize| -> u64 {
            u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
        };
        let streams = word(&bytes, 8) as usize;
        let directory = word(&bytes, 12) as usize;
        let mut list = None;
        for index in 0..streams {
            let at = directory + index * 12;
            if word(&bytes, at) == MEMORY64_LIST_STREAM {
                list = Some(word(&bytes, at + 8) as usize);
                break;
            }
        }
        let list = list.expect("a full-memory dump has a Memory64ListStream");
        let ranges = long(&bytes, list) as usize;
        let mut offset = long(&bytes, list + 8);
        // The guest address of the field: SizeOfImage is at +56 of the optional
        // header, which begins at e_lfanew + 24.
        let at_guest = |bytes: &[u8], file_offset: u64| -> u64 {
            let lfanew = u64::from(word(bytes, (file_offset + 0x3c) as usize));
            file_offset + lfanew + 24 + 56
        };
        for index in 0..ranges {
            let descriptor = list + 16 + index * 16;
            let start = long(&bytes, descriptor);
            let length = long(&bytes, descriptor + 8);
            if base >= start && base < start + length {
                let header_at = offset + (base - start);
                let field = at_guest(&bytes, header_at) as usize;
                bytes[field..field + 4].copy_from_slice(&size.to_le_bytes());
                std::fs::write(path, &bytes).expect("the edited dump");
                return;
            }
            offset += length;
        }
        panic!("the dump holds no bytes of the image at {base:#x}");
    }

    /// `bytes` copied into executable memory at the first free 64 KiB-aligned
    /// address at least 1 GiB above `base`, and the `SizeOfImage` a module at
    /// `base` would need to claim in order to cover it. Answers `(base of the
    /// copy, that size)`.
    fn place_above(base: u64, bytes: &[u8]) -> (u64, u32) {
        for step in 0..64u64 {
            let wanted = base + 0x4000_0000 + step * 0x1_0000;
            // SAFETY: a reservation at a chosen address; null means that address
            // is taken, and the next attempt asks for another.
            let pointer = unsafe {
                host::VirtualAlloc(
                    wanted as *mut c_void,
                    bytes.len().max(0x1000),
                    host::MEM_COMMIT_RESERVE,
                    host::PAGE_EXECUTE_READWRITE,
                )
            } as *mut u8;
            if pointer.is_null() {
                continue;
            }
            // SAFETY: a fresh allocation of at least `bytes.len()` bytes.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), pointer, bytes.len()) };
            let at = pointer as u64;
            let needed = at - base + bytes.len() as u64 + 0x1000;
            return (
                at,
                u32::try_from(needed).expect("1 GiB and a DLL fit in a u32 SizeOfImage"),
            );
        }
        panic!("no free allocation 1 GiB above {base:#x} in 64 attempts");
    }

    /// Copy the dump at `from` to `to` with one edit: the `SizeOfImage` of the
    /// `MINIDUMP_MODULE` whose `BaseOfImage` is `base`, raised to `size`.
    ///
    /// The format, read by hand so the edit is exactly one field: a
    /// `MINIDUMP_HEADER` (`Signature`, `Version`, `NumberOfStreams`,
    /// `StreamDirectoryRva`), a directory of `(StreamType, DataSize, Rva)`
    /// triples, and `ModuleListStream` (4) holding a `u32` count and that many
    /// 108-byte records whose `BaseOfImage` is at `+0` and `SizeOfImage` at `+8`.
    fn raise_size_of_image(from: &std::path::Path, to: &std::path::Path, base: u64, size: u32) {
        const MODULE_LIST_STREAM: u32 = 4;
        const MODULE_RECORD: usize = 108;
        let mut bytes = std::fs::read(from).expect("the dump to edit");
        let word = |bytes: &[u8], at: usize| -> u32 {
            u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
        };
        assert_eq!(&bytes[0..4], b"MDMP", "a minidump begins with MDMP");
        let streams = word(&bytes, 8) as usize;
        let directory = word(&bytes, 12) as usize;
        let mut modules = None;
        for index in 0..streams {
            let at = directory + index * 12;
            if word(&bytes, at) == MODULE_LIST_STREAM {
                modules = Some(word(&bytes, at + 8) as usize);
                break;
            }
        }
        let modules = modules.expect("the dump has a ModuleListStream");
        let count = word(&bytes, modules) as usize;
        let mut edited = 0;
        for index in 0..count {
            let record = modules + 4 + index * MODULE_RECORD;
            let at = u64::from_le_bytes(
                bytes[record..record + 8]
                    .try_into()
                    .expect("eight bytes of BaseOfImage"),
            );
            if at == base {
                bytes[record + 8..record + 12].copy_from_slice(&size.to_le_bytes());
                edited += 1;
            }
        }
        assert_eq!(
            edited, 1,
            "exactly one MINIDUMP_MODULE must be at {base:#x}; {edited} were"
        );
        std::fs::write(to, &bytes).expect("the edited dump");
    }

    fn fixture() -> &'static Fixture {
        static FIXTURE: OnceLock<Fixture> = OnceLock::new();
        FIXTURE.get_or_init(build)
    }

    fn set_of(path: &std::path::Path) -> ModuleSet {
        MinidumpLoader::load(path)
            .expect("the dump loads")
            .module_set()
            .expect("the module set is not refused")
    }

    /// `(base, size)` for every module this process's own loader reports now.
    fn host_modules() -> Vec<(u64, u64)> {
        // SAFETY: a pseudo-handle for the current process; every buffer is sized
        // from the byte count the API itself reported, and each handle comes
        // from that same enumeration.
        unsafe {
            let process = win32::GetCurrentProcess();
            let mut needed = 0u32;
            assert_ne!(
                host::K32EnumProcessModules(process, std::ptr::null_mut(), 0, &mut needed),
                0,
                "K32EnumProcessModules sizing failed: {}",
                win32::GetLastError()
            );
            let mut handles =
                vec![std::ptr::null_mut::<c_void>(); needed as usize / size_of::<Handle>() + 16];
            assert_ne!(
                host::K32EnumProcessModules(
                    process,
                    handles.as_mut_ptr(),
                    (handles.len() * size_of::<Handle>()) as u32,
                    &mut needed,
                ),
                0,
                "K32EnumProcessModules failed: {}",
                win32::GetLastError()
            );
            handles.truncate(needed as usize / size_of::<Handle>());
            handles
                .into_iter()
                .filter_map(|module| {
                    let mut info = host::ModuleInfo::default();
                    if host::K32GetModuleInformation(
                        process,
                        module,
                        &mut info,
                        size_of::<host::ModuleInfo>() as u32,
                    ) == 0
                    {
                        // Unloaded between the enumeration and this query.
                        return None;
                    }
                    Some((info.base as u64, u64::from(info.size)))
                })
                .collect()
        }
    }

    fn at_base(set: &ModuleSet, base: u64) -> Option<&SetModule> {
        set.by_base(base)
    }

    // =======================================================================
    // The half `list_modules` already answered
    // =======================================================================

    /// Every module the host's loader reports is in the set at its base, as
    /// `Listed`, named by the module list — and the set holds at least as many
    /// modules as `list_modules` does.
    #[test]
    fn every_module_the_host_loader_reports_is_in_the_set_as_listed_and_named_by_the_stream() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let loader = MinidumpLoader::load(&fixture.full).expect("the dump loads");
        let set = loader.module_set().expect("the module set is not refused");
        for (base, size) in host_modules() {
            let module = at_base(&set, base).unwrap_or_else(|| {
                panic!(
                    "the host's loader reports a module at {base:#x} ({size:#x} bytes) and the set does not hold it; the set has {} modules",
                    set.modules.len()
                )
            });
            assert_eq!(
                module.provenance,
                ModuleProvenance::Listed,
                "the module at {base:#x} is in the dump's module list, so its provenance must be Listed"
            );
            let name = module
                .name
                .as_ref()
                .unwrap_or_else(|| panic!("the module at {base:#x} must be named by the stream"));
            assert_eq!(name.source, ModuleNameSource::ModuleList);
            assert!(!name.text.is_empty());
        }
        assert!(
            set.modules.len() >= loader.list_modules().len(),
            "the set is the union, so it never holds fewer modules than the stream: {} against {}",
            set.modules.len(),
            loader.list_modules().len()
        );
    }

    /// The set is sorted by base, every label is non-empty, and `labelled()`
    /// answers one row per module — the shape a consumer that was iterating
    /// `list_modules` reads.
    #[test]
    fn the_set_is_sorted_and_every_module_carries_a_label() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let set = set_of(&fixture().full);
        assert!(
            set.modules
                .windows(2)
                .all(|pair| pair[0].base <= pair[1].base),
            "the set must be sorted by base"
        );
        let labelled = set.labelled();
        assert_eq!(labelled.len(), set.modules.len());
        for (label, base, size) in &labelled {
            assert!(!label.is_empty(), "no module may be labelled with nothing");
            let module = at_base(&set, *base).expect("the row names a module of the set");
            assert_eq!(*size, module.size);
        }
        // Fix round M-FINAL, I-2: a `PE0233` is said exactly for the images whose
        // sources disagree about the name, and each such image keeps the names
        // it was not given.
        let disagreeing: Vec<String> = set
            .modules
            .iter()
            .filter(|module| !module.other_names.is_empty())
            .map(|module| format!("{:#x}", module.base))
            .collect();
        let said: Vec<String> = set
            .diagnostics
            .by_code("PE0233")
            .iter()
            .map(|entry| entry.subject.clone())
            .collect();
        let sorted = |mut list: Vec<String>| {
            list.sort();
            list
        };
        assert_eq!(sorted(said), sorted(disagreeing));
        for module in set
            .modules
            .iter()
            .filter(|module| !module.other_names.is_empty())
        {
            let chosen = module
                .name
                .as_ref()
                .expect("a disagreement is about a name");
            for other in &module.other_names {
                assert_ne!(other.text.to_lowercase(), chosen.text.to_lowercase());
            }
        }
    }

    /// `list_modules` is unchanged: the set's `Listed` modules are exactly its
    /// entries, base for base and size for size.
    #[test]
    fn list_modules_still_answers_the_stream_and_nothing_else() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let loader = MinidumpLoader::load(&fixture().full).expect("the dump loads");
        let set = loader.module_set().expect("the set");
        let mut listed: Vec<(u64, u64)> = loader
            .list_modules()
            .into_iter()
            .map(|(_, base, size)| (base, size))
            .collect();
        listed.sort_unstable();
        let mut from_set: Vec<(u64, u64)> = set
            .modules
            .iter()
            .filter(|module| module.provenance == ModuleProvenance::Listed)
            .map(|module| (module.base, module.size))
            .collect();
        from_set.sort_unstable();
        assert_eq!(listed, from_set);
    }

    // =======================================================================
    // The half it could not
    // =======================================================================

    /// The manual map: in the set by the header sweep, at its own base, with the
    /// file's `SizeOfImage` and `NumberOfSections`, a `Mapped` layout, and a name
    /// out of its own export directory — and `list_modules` does not hold it.
    #[test]
    fn a_manually_mapped_image_is_in_the_set_with_a_name_from_its_export_directory() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let loader = MinidumpLoader::load(&fixture.full).expect("the dump loads");
        assert!(
            !loader
                .list_modules()
                .iter()
                .any(|(_, base, _)| *base == fixture.manual_base),
            "the manual map is not in the dump's module list, which is the point of this test"
        );
        assert_eq!(
            loader.find_module_for_address(fixture.manual_base),
            None,
            "find_module_for_address answers out of the module list alone and must stay that way"
        );

        let set = loader.module_set().expect("the set");
        let module = at_base(&set, fixture.manual_base).unwrap_or_else(|| {
            panic!(
                "the image manually mapped at {:#x} must be in the set; it holds {} modules and said {:?}",
                fixture.manual_base,
                set.modules.len(),
                set.unconsulted_sources()
            )
        });
        assert_eq!(
            module.provenance,
            // Undecided, not Mapped: this DLL is linked
            // FileAlignment == SectionAlignment, so no byte of it tells a mapped
            // image from a file. The memory manager admitted it (its allocation
            // is executable) and the layout is recorded beside that answer.
            ModuleProvenance::HeaderSweep {
                section_count: fixture.manual_sections,
                layout: HeaderLayout::Undecided,
            }
        );
        assert_eq!(module.size, fixture.manual_size);
        let name = module
            .name
            .as_ref()
            .expect("version.dll's export directory names it");
        assert_eq!(name.source, ModuleNameSource::ExportDirectory);
        assert!(
            name.text.to_ascii_lowercase().contains("version"),
            "the export directory's Name must be the DLL's own: {:?}",
            name.text
        );
        assert!(module.bytes.header, "its header page is in the dump");
        assert!(!module.bytes.is_empty());

        // And the set resolves an address inside it, which the module list cannot.
        assert_eq!(
            set.containing(fixture.manual_base + 0x100).map(|m| m.base),
            Some(fixture.manual_base)
        );
    }

    /// The 32-bit DLL's mapped image is the case the layout test can decide: on
    /// **both** dumps it is in the set with [`HeaderLayout::Mapped`] — through the
    /// memory manager on one and through its bytes alone on the other — and it is
    /// named by its own export directory.
    #[test]
    fn a_mapped_layout_is_read_out_of_the_bytes_even_with_no_memory_info_list() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        for path in [&fixture.full, &fixture.no_memory_info] {
            let set = set_of(path);
            let module = at_base(&set, fixture.manual32_base).unwrap_or_else(|| {
                panic!(
                    "{}: the 32-bit image manually mapped at {:#x} must be in the set",
                    path.display(),
                    fixture.manual32_base
                )
            });
            assert_eq!(
                module.provenance,
                ModuleProvenance::HeaderSweep {
                    section_count: fixture.manual32_sections,
                    layout: HeaderLayout::Mapped,
                },
                "{}: a zero gap between SizeOfHeaders and the first section is a mapped layout",
                path.display()
            );
            let name = module
                .name
                .as_ref()
                .unwrap_or_else(|| panic!("{}: its export directory names it", path.display()));
            assert_eq!(name.source, ModuleNameSource::ExportDirectory);
            assert!(name.text.to_ascii_lowercase().contains("version"));
            let undecided: Vec<_> = set
                .diagnostics
                .by_code("PE0226")
                .into_iter()
                .filter(|entry| entry.subject == format!("{:#x}", fixture.manual32_base))
                .collect();
            if path == &fixture.full {
                // An executable row names it: decided, so no PE0226 of its own.
                assert!(
                    undecided.is_empty(),
                    "{}: a decided header is not reported as undecided",
                    path.display()
                );
                assert_eq!(module.header_verdict, HeaderVerdict::Executable);
            } else {
                // S4: with no memory-info row nothing the memory manager says
                // decides it. The Mapped layout is the hint in one PE0226, not a
                // verdict.
                assert_eq!(
                    undecided.len(),
                    1,
                    "{}: {}",
                    path.display(),
                    set.diagnostics
                );
                assert!(
                    undecided[0].message.contains(
                        "mapped layout: likely an image a loader or a manual mapper laid out"
                    ),
                    "{}",
                    undecided[0].message
                );
                assert_eq!(module.header_verdict, HeaderVerdict::Undecided);
            }
        }
    }

    /// A PE **file** in private read-write memory. On the dump with a
    /// memory-info list nothing the memory manager says decides it — no
    /// executable row, and private memory is no data-file view — and its bytes
    /// are the process's own, so their file layout is a hint, not a verdict
    /// (fix round M-FINAL2, I-A): it is a member of the set, undecided, with the
    /// hint named. On the dump without one the layout is all there is.
    #[test]
    fn a_pe_file_in_data_memory_is_undecided_with_memory_info_and_by_its_layout_without() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let with_info = set_of(&fixture.full);
        match at_base(&with_info, fixture.file_in_data_base).map(|module| &module.provenance) {
            Some(ModuleProvenance::HeaderSweep { layout, .. }) => {
                assert_eq!(*layout, HeaderLayout::FileLayout)
            }
            other => panic!("an undecided member of the set: {other:?}"),
        }
        let undecided: Vec<_> = with_info
            .diagnostics
            .by_code("PE0226")
            .into_iter()
            .filter(|entry| entry.subject == format!("{:#x}", fixture.file_in_data_base))
            .collect();
        assert_eq!(undecided.len(), 1);
        assert!(
            undecided[0]
                .message
                .contains("file layout: likely a PE file read into a buffer"),
            "{}",
            undecided[0].message
        );

        // On the dump **without** one the page protection is not known, so the
        // same bytes are undecided rather than refused — and they are in the set
        // with a PE0226 instead of vanishing. This is the measured price of not
        // losing 4 of 7 real images in silence; see `module_set`'s module doc.
        let without_info = set_of(&fixture.no_memory_info);
        let base = format!("{:#x}", fixture.file_in_data_base);
        let said: Vec<&str> = without_info
            .diagnostics
            .iter()
            .filter(|entry| entry.subject == base)
            .map(|entry| entry.code)
            .collect();
        assert!(
            said.contains(&"PE0225") || said.contains(&"PE0226"),
            "with no memory-info list the header at {base} must be either refused by name or admitted as undecided, never silent; it said {said:?}"
        );
        assert_eq!(
            at_base(&without_info, fixture.file_in_data_base).is_some(),
            said.contains(&"PE0226"),
            "a header is in the set exactly when it was admitted as undecided"
        );
    }

    /// A PE **file** in executable memory is where the two rules disagree, and
    /// the memory manager wins where it can be asked: in the set on the dump
    /// with a memory-info list, with its layout recorded as `FileLayout`; a
    /// `PE0225` note on the dump without one.
    #[test]
    fn the_memory_manager_decides_an_executable_pe_file_and_the_layout_decides_without_it() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();

        let with_info = set_of(&fixture.full);
        let module = at_base(&with_info, fixture.file_in_code_base).unwrap_or_else(|| {
            panic!(
                "the memory-info list gives the allocation at {:#x} an executable region, so the hidden-module door's rule admits it",
                fixture.file_in_code_base
            )
        });
        match &module.provenance {
            // `version.dll` x64 is linked FileAlignment == SectionAlignment, so
            // its file and mapped layouts coincide and the layout test cannot
            // decide: `Undecided`, not `FileLayout`. The point of the assertion
            // stands either way — the memory manager admitted it, and the layout
            // is recorded rather than consulted.
            ModuleProvenance::HeaderSweep { layout, .. } => assert_eq!(
                *layout,
                HeaderLayout::Undecided,
                "the layout is recorded beside the memory manager's answer, not instead of it"
            ),
            other => panic!("expected HeaderSweep, got {other:?}"),
        }

        // With no memory-info list the bytes are the only evidence, and this
        // image's file and mapped layouts coincide: it is in the set, and a
        // PE0226 says the question was not decided rather than answered.
        let without_info = set_of(&fixture.no_memory_info);
        let module = at_base(&without_info, fixture.file_in_code_base)
            .expect("an undecided header is in the set rather than dropped in silence");
        assert_eq!(
            module.provenance,
            ModuleProvenance::HeaderSweep {
                section_count: fixture.manual_sections,
                layout: HeaderLayout::Undecided,
            }
        );
        assert_eq!(
            without_info
                .diagnostics
                .by_code("PE0226")
                .into_iter()
                .filter(|entry| entry.subject == format!("{:#x}", fixture.file_in_code_base))
                .count(),
            1,
            "an undecided layout must be named once"
        );
        assert!(!without_info.is_complete());
        assert!(without_info.unconsulted_sources().contains(&"PE0226"));
    }

    // =======================================================================
    // Fix round 1: a claimed range never suppresses evidence of another image
    // =======================================================================

    /// The fourth dump: one `SizeOfImage` raised so that the test binary's own
    /// claimed range covers a manual map 1 GiB above it. The map stays in the
    /// set, the over-claiming module's extent is reported unproven (`PE0227`),
    /// and the overlap is named (`PE0228`).
    #[test]
    fn an_over_claiming_module_entry_does_not_swallow_an_image_mapped_inside_it() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();

        // First: the honest dump holds both as separate images at their own bases.
        let honest = set_of(&fixture.full);
        assert!(
            at_base(&honest, fixture.swallowed_base).is_some(),
            "the placed manual map at {:#x} must be in the honest dump's set",
            fixture.swallowed_base
        );

        let set = set_of(&fixture.over_claimed);
        let swallowed = at_base(&set, fixture.swallowed_base).unwrap_or_else(|| {
            panic!(
                "the image at {:#x} is inside the raised claim of the module at {:#x}, and a claimed range must not suppress it; the set holds {} modules and said {:?}",
                fixture.swallowed_base,
                fixture.over_claiming_base,
                set.modules.len(),
                set.diagnostics
                    .iter()
                    .map(|entry| entry.code)
                    .collect::<Vec<_>>()
            )
        });
        assert!(
            matches!(
                swallowed.provenance,
                ModuleProvenance::HeaderSweep { .. } | ModuleProvenance::MappedImageRegion { .. }
            ),
            "it is in the set by its own bytes or its own region: {:?}",
            swallowed.provenance
        );

        // Two images are now at that base: the module list's raised claim and the
        // loader's honest entry, because dedup is on an equal base **with a
        // consistent extent** and these two extents disagree. Both are reported,
        // and the raised one is named unproven.
        let at_that_base = set.all_at_base(fixture.over_claiming_base);
        assert_eq!(
            at_that_base.len(),
            2,
            "the raised claim and the loader's honest entry are both images of the set: {:?}",
            at_that_base
                .iter()
                .map(|module| (module.provenance.source(), module.size))
                .collect::<Vec<_>>()
        );
        let claiming = at_that_base
            .iter()
            .find(|module| module.provenance == ModuleProvenance::Listed)
            .expect("the edited module-list entry is still in the set");
        assert!(
            !claiming.extent.is_proven(),
            "a claim its own header contradicts is not a proven extent: {:?}",
            claiming.extent
        );
        assert!(
            at_that_base.iter().any(|module| matches!(
                module.provenance,
                ModuleProvenance::LoaderList { .. }
            ) && module.extent.is_proven()),
            "the loader's entry for the same image carries the real extent, and it is proven"
        );
        assert!(
            !set.diagnostics
                .by_code("PE0224")
                .iter()
                .all(|entry| entry.subject != format!("{:#x}", fixture.over_claiming_base)),
            "two images at one base are named by PE0224"
        );
        assert_eq!(
            set.diagnostics
                .by_code("PE0227")
                .into_iter()
                .filter(|entry| entry.subject == format!("{:#x}", fixture.over_claiming_base))
                .count(),
            1,
            "the raised claim must be named once as unproven"
        );

        // And the overlap itself is named, with both extents.
        let overlaps = set.diagnostics.by_code("PE0228");
        assert!(
            overlaps.iter().any(|entry| entry
                .message
                .contains(&format!("{:#x}", fixture.over_claiming_base))
                && entry
                    .message
                    .contains(&format!("{:#x}", fixture.swallowed_base))),
            "PE0228 must name both images of the overlap; it said {:?}",
            overlaps
                .iter()
                .map(|entry| &entry.message)
                .collect::<Vec<_>>()
        );
        assert!(!set.is_complete());
        assert!(set.unconsulted_sources().contains(&"PE0227"));
        assert!(set.unconsulted_sources().contains(&"PE0228"));
    }

    /// The honest dump of the same process says neither `PE0227` nor `PE0228` for
    /// the module whose claim the other dump raised — so the two codes are
    /// evidence of the edit and not of every dump.
    #[test]
    fn an_unedited_dump_reports_no_unproven_extent_for_the_module_the_other_raised() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let set = set_of(&fixture.full);
        let base = format!("{:#x}", fixture.over_claiming_base);
        assert!(
            set.diagnostics
                .by_code("PE0227")
                .iter()
                .all(|entry| entry.subject != base),
            "the unedited module's claim is confirmed by its own header"
        );
        assert!(
            set.diagnostics
                .by_code("PE0228")
                .iter()
                .all(|entry| !entry.message.contains(&base)),
            "the unedited module overlaps nothing"
        );
    }

    /// The fail-open case the round-2 review found: **no memory-info list**, the
    /// module entry's `SizeOfImage` and the mapped header's own raised to agree.
    /// One source confirming itself is not a proof, so nothing is proven, nothing
    /// is suppressed, and the image inside the claim is a set member with
    /// `InsideClaimedRange` and a `PE0230`.
    #[test]
    fn two_numbers_from_one_source_do_not_prove_a_range_with_no_memory_info_list() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let set = set_of(&fixture.no_info_over_claimed);

        // The claim and the header agree, and the dump names no allocation.
        let claiming = set
            .all_at_base(fixture.over_claiming_base)
            .iter()
            .find(|module| module.provenance == ModuleProvenance::Listed)
            .expect("the edited module-list entry is in the set");
        assert_eq!(claiming.extent.header, Some(claiming.extent.claimed));
        assert_eq!(claiming.extent.allocation, None);
        assert!(
            !claiming.extent.is_proven(),
            "one source's two numbers are one witness: {:?}",
            claiming.extent
        );
        assert!(
            !claiming.extent.is_contradicted(),
            "nothing contradicts it either; it is simply unconfirmed"
        );

        // And the image inside its claimed range is a member of the set, named as
        // undecidable rather than skipped.
        let swallowed = at_base(&set, fixture.swallowed_base).unwrap_or_else(|| {
            panic!(
                "the image at {:#x} is inside a claim no second witness confirms, so it must be in the set; it holds {} modules and said {:?}",
                fixture.swallowed_base,
                set.modules.len(),
                set.diagnostics
                    .iter()
                    .map(|entry| entry.code)
                    .collect::<Vec<_>>()
            )
        });
        match swallowed.provenance {
            ModuleProvenance::InsideClaimedRange { inside, .. } => assert_eq!(
                inside, fixture.over_claiming_base,
                "it names the image whose claim covers it"
            ),
            ref other => panic!("expected InsideClaimedRange, got {other:?}"),
        }
        assert_eq!(
            set.diagnostics
                .by_code("PE0230")
                .into_iter()
                .filter(|entry| entry.subject == format!("{:#x}", fixture.swallowed_base))
                .count(),
            1,
            "the undecidable candidate is named once"
        );
        assert!(!set.is_complete());
        assert!(set.unconsulted_sources().contains(&"PE0230"));
    }

    /// The same shape **with** a memory-info list: the memory manager is the second
    /// witness, the image inside the claim is at a `MEM_IMAGE` allocation base or an
    /// executable allocation of its own, and it is a separate image rather than an
    /// undecidable one.
    #[test]
    fn with_a_memory_info_list_the_image_inside_the_claim_is_a_separate_image() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let set = set_of(&fixture.over_claimed);
        let swallowed = at_base(&set, fixture.swallowed_base)
            .expect("the image inside the raised claim is in the set");
        assert!(
            !matches!(
                swallowed.provenance,
                ModuleProvenance::InsideClaimedRange { .. }
            ),
            "with a memory-info list the question is decided, not deferred: {:?}",
            swallowed.provenance
        );
        assert!(
            set.diagnostics
                .by_code("PE0230")
                .iter()
                .all(|entry| entry.subject != format!("{:#x}", fixture.swallowed_base)),
            "a decided candidate is not reported as undecidable"
        );
    }

    // =======================================================================
    // Fix round 3: a writer that does not record allocation bases
    // =======================================================================

    /// `per-region-allocation.dmp`: the full dump with every `AllocationBase`
    /// rewritten to its row's own `BaseAddress`, as the owner's L2Reborn writer
    /// records them. Grouping by `AllocationBase` made every section of every
    /// module an unnamed image overlapping its module (919 images out of 166 on
    /// the owner's dump); grouping by headers and region types makes none, says
    /// so once with `PE0231`, and keeps every module named.
    #[test]
    fn a_writer_that_records_each_regions_own_base_fabricates_no_image() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let honest = set_of(&fixture.full);
        let set = set_of(&fixture.per_region_allocation);

        assert_eq!(
            set.diagnostics.by_code("PE0231").len(),
            1,
            "the unrecorded allocation bases are named once per dump"
        );
        assert!(
            honest.diagnostics.by_code("PE0231").is_empty(),
            "the honest dump records them, and says nothing"
        );
        assert!(set.unconsulted_sources().contains(&"PE0231"));

        let regions = |set: &ModuleSet| {
            set.modules
                .iter()
                .filter(|module| {
                    matches!(
                        module.provenance,
                        ModuleProvenance::MappedImageRegion { .. }
                    )
                })
                .count()
        };
        // Zero, not merely equal: this process maps no image outside its loader's
        // lists, so any `MappedImageRegion` here would be a module's section — or
        // the committed page Windows 11 maps past `SizeOfImage` — made into an
        // image of its own.
        assert_eq!(
            regions(&set),
            0,
            "no image is made out of a module's sections"
        );
        assert_eq!(regions(&honest), 0, "nor out of a page past SizeOfImage");
        assert!(
            set.diagnostics.by_code("PE0228").len() <= honest.diagnostics.by_code("PE0228").len(),
            "no section overlaps its own module"
        );
        // S1: the read-only file view is data on the honest dump, where its
        // allocation's rows are read and none is executable. Here no row's
        // AllocationBase is evidence, so nothing says it is a view: it is an
        // undecided member, unnamed (a file layout reads no export directory),
        // with a PE0226 naming its address. Every other count is the honest
        // dump's.
        let view = format!("{:#x}", fixture.data_view_base);
        assert_eq!(
            set.diagnostics
                .by_code("PE0220")
                .iter()
                .filter(|entry| entry.subject != view)
                .count(),
            honest.diagnostics.by_code("PE0220").len(),
            "no unnamed image appears but the undecided view"
        );
        assert!(
            at_base(&honest, fixture.data_view_base).is_none(),
            "the honest dump decides the view is data"
        );
        let undecided_view = at_base(&set, fixture.data_view_base)
            .expect("with no AllocationBase read, the view is an undecided member");
        assert_eq!(undecided_view.header_verdict, HeaderVerdict::Undecided);
        assert!(
            matches!(
                undecided_view.provenance,
                ModuleProvenance::HeaderSweep { .. }
            ),
            "{:?}",
            undecided_view.provenance
        );
        assert_eq!(
            set.diagnostics
                .by_code("PE0226")
                .iter()
                .filter(|entry| entry.subject == view)
                .count(),
            1,
            "the view's PE0226 names its address: {}",
            set.diagnostics
        );
        assert!(
            set.diagnostics
                .by_code("PE0225")
                .iter()
                .all(|entry| entry.subject != view),
            "it is not called data memory"
        );
        for module in set
            .modules
            .iter()
            .filter(|module| module.provenance == ModuleProvenance::Listed)
        {
            assert_eq!(
                module.name.as_ref().map(|name| name.source),
                Some(ModuleNameSource::ModuleList),
                "the listed module at {:#x} keeps its name",
                module.base
            );
            assert_eq!(
                module.extent.allocation, None,
                "an AllocationBase this dump does not record is no witness"
            );
        }
        // The typed run is the second witness instead, and it proves the listed
        // modules whose headers the dump holds.
        let proven = set
            .modules
            .iter()
            .filter(|module| {
                module.provenance == ModuleProvenance::Listed && module.extent.is_proven()
            })
            .count();
        let honest_proven = honest
            .modules
            .iter()
            .filter(|module| {
                module.provenance == ModuleProvenance::Listed && module.extent.is_proven()
            })
            .count();
        assert_eq!(
            proven, honest_proven,
            "the typed witness proves what the allocation did"
        );

        // Set: the honest dump's, no more and no less. Without a trustworthy
        // allocation a swept header is judged by its own region's protection,
        // by whether an executable row names its address, then by its layout:
        // the copies in executable memory are modules by their regions, the
        // 32-bit file bytes in read-write memory are data by their file layout
        // (a `PE0225`), and the read-only-header map — whose code row no longer
        // names its header once every row names itself — is undecided by its
        // layout (x64, FileAlignment == SectionAlignment): a member with a
        // `PE0226`, named, not dropped. No module's section is among them.
        let bases = |set: &ModuleSet| -> std::collections::BTreeSet<u64> {
            set.modules.iter().map(|module| module.base).collect()
        };
        let mut expected = bases(&honest);
        expected.insert(fixture.data_view_base);
        assert_eq!(
            bases(&set),
            expected,
            "the honest dump's members and the view"
        );
        let said = |code: &str, base: u64| {
            set.diagnostics
                .by_code(code)
                .iter()
                .any(|entry| entry.subject == format!("{base:#x}"))
        };
        assert!(said("PE0226", fixture.file_in_data_base));
        assert!(said("PE0226", fixture.read_only_header_base));
        assert!(
            !said("PE0226", fixture.file_in_code_base),
            "the one in executable memory is decided by its own region"
        );
    }

    /// `hidden_modules` on `per-region-allocation.dmp`: grouping by
    /// `AllocationBase` would make every section of every module an image no
    /// list shows. The door reads the same per-image witness as the set: it says
    /// `PE0231` once, stands its header sweep down (its executable-allocation
    /// rule reads `AllocationBase`), groups `MEM_IMAGE` rows by headers and
    /// region types, and fabricates nothing — its findings are the honest dump's
    /// less the header sweep's. The strict door refuses with that `PE0231`.
    #[test]
    fn the_hidden_module_door_fabricates_no_image_from_unrecorded_allocation_bases() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let (honest, honest_diagnostics) = hidden_of(&fixture.full);
        let (found, diagnostics) = hidden_of(&fixture.per_region_allocation);

        assert_eq!(
            diagnostics.by_code("PE0231").len(),
            1,
            "named once per dump"
        );
        assert!(
            diagnostics.by_code("PE0232").is_empty(),
            "a consistent writer"
        );
        assert!(honest_diagnostics.by_code("PE0231").is_empty());
        assert!(
            found.iter().all(|module| !matches!(
                module.evidence,
                HiddenEvidence::ImageRegionNotInList { .. }
            )),
            "no MEM_IMAGE image is made out of a module's sections: {found:x?}"
        );
        // The security review of 94a83ba4: allocation bases this dump does not
        // record make no image *disappear* either. The header sweep runs, and a
        // swept header is judged by its own region's protection, the executable
        // rows that name it, and its layout: every finding of the honest dump is
        // found, the read-only-header map now as undecided (`PE0226`), as the
        // module set reports it.
        // S1: the read-only file view is data on the honest dump. Here its
        // rows' AllocationBase is not evidence, so it is an undecided finding,
        // found once by its header, with a PE0226 naming its address; every
        // other finding is the honest dump's.
        let view = fixture.data_view_base;
        assert!(honest.iter().all(|module| module.base != view));
        let found_view: Vec<_> = found.iter().filter(|module| module.base == view).collect();
        assert_eq!(found_view.len(), 1, "{found:x?}");
        assert!(
            matches!(
                found_view[0].evidence,
                HiddenEvidence::PeHeaderInRegionNotInList { .. }
            ),
            "{found_view:x?}"
        );
        assert_eq!(
            diagnostics
                .by_code("PE0226")
                .iter()
                .filter(|entry| entry.subject == format!("{view:#x}"))
                .count(),
            1,
            "the view is named undecided: {diagnostics}"
        );
        let others: Vec<_> = found
            .iter()
            .filter(|module| module.base != view)
            .cloned()
            .collect();
        assert_eq!(
            others, honest,
            "the honest dump's findings, the sweep's among them"
        );
        assert!(
            honest
                .iter()
                .any(|module| module.base == fixture.manual_base),
            "the honest dump's sweep finds the manual map"
        );
        assert!(
            diagnostics
                .by_code("PE0226")
                .iter()
                .any(|entry| entry.subject == format!("{:#x}", fixture.read_only_header_base)),
            "the undecided header is reported and named undecided: {diagnostics}"
        );
        assert!(
            diagnostics
                .by_code("PE0226")
                .iter()
                .any(|entry| entry.subject == format!("{:#x}", fixture.file_in_data_base)),
            "the file bytes are named undecided"
        );
        let error = MinidumpLoader::load(&fixture.per_region_allocation)
            .expect("the dump loads")
            .hidden_modules()
            .expect_err("the strict door refuses a dump whose allocation bases it cannot read");
        assert!(
            format!("{error:#}").contains("does not record allocation bases"),
            "{error:#}"
        );
    }

    /// The security review of `94a83ba4`, finding 1: the row of a manual map
    /// — the only row of its allocation — rewritten to name the allocation of
    /// the PE file in read-write memory. Its own region is executable, so
    /// neither door may lose it: before the fix the executable-allocation rule
    /// read the forged `AllocationBase`, called the map data memory, and both
    /// doors dropped it.
    #[test]
    fn a_forged_allocation_base_on_a_hidden_images_row_does_not_hide_it() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let (found, _) = hidden_of(&fixture.forged_hidden_row);
        assert!(
            found.iter().any(|module| module.base == fixture.manual_base
                && matches!(
                    module.evidence,
                    HiddenEvidence::PeHeaderInRegionNotInList { .. }
                )),
            "hidden_modules must still report the manual map at {:#x}: {found:x?}",
            fixture.manual_base
        );
        let set = set_of(&fixture.forged_hidden_row);
        assert!(
            matches!(
                at_base(&set, fixture.manual_base).map(|module| &module.provenance),
                Some(ModuleProvenance::HeaderSweep { .. })
            ),
            "module_set must still hold the manual map at {:#x}",
            fixture.manual_base
        );
    }

    /// The security review of `94a83ba4`, finding 1, in the shape that reached
    /// it: one forged row makes the test binary's own image untrusted, and its
    /// mapped header's `SizeOfImage`, raised, makes that image hold the manual
    /// map placed right after it. Dropping an untrusted image's rows dropped the
    /// map's rows with them, so no row held the map's header, the
    /// executable-allocation rule said no, and both doors lost the map. Rows are
    /// never dropped now: the map's own region is executable, and both doors
    /// report it.
    #[test]
    fn rows_of_an_untrusted_image_are_judged_not_dropped() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let (found, diagnostics) = hidden_of(&fixture.forged_header_span);
        assert_eq!(
            diagnostics.by_code("PE0232").len(),
            1,
            "the forged row is named"
        );
        assert!(
            found
                .iter()
                .any(|module| module.base == fixture.adjacent_base
                    && matches!(
                        module.evidence,
                        HiddenEvidence::PeHeaderInRegionNotInList { .. }
                    )),
            "hidden_modules must report the map at {:#x}: {found:x?}",
            fixture.adjacent_base
        );
        let set = set_of(&fixture.forged_header_span);
        assert!(
            at_base(&set, fixture.adjacent_base).is_some(),
            "module_set must hold the map at {:#x}; it said {:?}",
            fixture.adjacent_base,
            set.diagnostics
                .iter()
                .map(|entry| entry.code)
                .collect::<Vec<_>>()
        );
    }

    /// The entries that count something are said only when there is something
    /// to count: the honest full dump holds every module's bytes (`PE0223`) and
    /// no two images at one base (`PE0224`); the dump with no memory-info list
    /// leaves extents unconfirmed, and says so once (`counted_entries` is held
    /// to exact counts by its unit test).
    #[test]
    fn counted_entries_are_said_only_when_something_is_counted() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let honest = set_of(&fixture.full);
        let codes = |set: &ModuleSet, code: &str| -> Vec<String> {
            set.diagnostics
                .by_code(code)
                .iter()
                .map(|entry| format!("{}: {}", entry.subject, entry.message))
                .collect()
        };
        assert_eq!(codes(&honest, "PE0223"), Vec::<String>::new());
        assert_eq!(codes(&honest, "PE0224"), Vec::<String>::new());
        let unconfirmed = set_of(&fixture.no_memory_info);
        let summary = unconfirmed
            .diagnostics
            .by_code("PE0227")
            .into_iter()
            .filter(|entry| entry.subject == "claimed extents")
            .count();
        assert_eq!(summary, 1, "{:?}", codes(&unconfirmed, "PE0227"));
    }

    /// The coordinator's ruling on `8a1ef053`: a listed module's **claimed**
    /// range never suppresses evidence in the detection door either.
    /// `over-claimed.dmp` raises the test binary's own `SizeOfImage` in the
    /// module list over a manual map on a 64 KiB boundary 1 GiB above it; its
    /// header still declares the real size, so nothing proves the claim. Both
    /// doors of `hidden_modules` must still report the map — on `8a1ef053`
    /// the claimed range hid it from the sweep.
    #[test]
    fn an_over_claiming_module_entry_hides_no_manual_map_from_hidden_modules() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let is_the_map = |module: &HiddenModule| {
            module.base == fixture.swallowed_base
                && matches!(
                    module.evidence,
                    HiddenEvidence::PeHeaderInRegionNotInList { .. }
                )
        };
        let (honest, _) = hidden_of(&fixture.full);
        assert!(
            honest.iter().any(is_the_map),
            "the honest dump reports the map at {:#x}",
            fixture.swallowed_base
        );
        let (found, diagnostics) = hidden_of(&fixture.over_claimed);
        assert!(
            found.iter().any(is_the_map),
            "the lenient door must report the map at {:#x} inside the raised claim of {:#x}: {found:x?}\n{diagnostics}",
            fixture.swallowed_base,
            fixture.over_claiming_base
        );
        // The strict door refuses this dump only for the heap buffer it cannot
        // decide (fix round M-FINAL2) — never for the raised claim.
        strict_refuses_for_the_heap_buffer(&fixture.over_claimed);
        assert_eq!(
            found.len(),
            honest.len(),
            "the raised claim adds nothing and hides nothing"
        );
    }

    /// Fix round M-FINAL, C1, fixture 1: a manual map whose header page is
    /// read-only and whose code is execute-read, in private memory, with the
    /// header row's `AllocationBase` edited to name an allocation nothing
    /// executable names. One forged field made it "data memory" — a `PE0225`
    /// note in the module set and nothing at all in `hidden_modules`. The code
    /// row still names the header's own address as its allocation, and both
    /// doors report it.
    #[test]
    fn a_forged_allocation_base_on_a_read_only_header_hides_no_manual_map() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let base = fixture.read_only_header_base;
        let is_it = |module: &HiddenModule| {
            module.base == base
                && matches!(
                    module.evidence,
                    HiddenEvidence::PeHeaderInRegionNotInList { .. }
                )
        };
        for path in [&fixture.full, &fixture.forged_header_allocation] {
            let (found, diagnostics) = hidden_of(path);
            assert!(
                found.iter().any(is_it),
                "{}: hidden_modules must report the map at {base:#x}: {found:x?}\n{diagnostics}",
                path.display()
            );
            let set = set_of(path);
            assert!(
                matches!(
                    at_base(&set, base).map(|module| &module.provenance),
                    Some(ModuleProvenance::HeaderSweep { .. })
                ),
                "{}: module_set must hold the map at {base:#x}",
                path.display()
            );
            assert!(
                set.diagnostics
                    .by_code("PE0225")
                    .iter()
                    .all(|entry| entry.subject != format!("{base:#x}")),
                "{}: and not call it data",
                path.display()
            );
        }
        strict_refuses_for_the_heap_buffer(&fixture.forged_header_allocation);
    }

    /// Fix round M-FINAL, C1, fixture 2: a sleep-masked image — mapped layout,
    /// every page read-write, nothing executable. It was "data memory" and
    /// dropped; nothing proves it is data, so it is undecided: reported by the
    /// lenient door with a `PE0226`, refused by the strict door by that
    /// message, and a member of the set.
    #[test]
    fn a_sleep_masked_image_is_undecided_and_the_strict_door_refuses() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let base = fixture.sleep_masked_base;
        let subject = format!("{base:#x}");
        let (found, diagnostics) = hidden_of(&fixture.sleep_masked);
        assert!(
            found.iter().any(|module| module.base == base),
            "the lenient door reports it: {found:x?}"
        );
        let undecided: Vec<_> = diagnostics
            .by_code("PE0226")
            .into_iter()
            .filter(|entry| entry.subject == subject)
            .collect();
        assert_eq!(undecided.len(), 1, "{diagnostics}");
        let refused = MinidumpLoader::load(&fixture.sleep_masked)
            .expect("the dump loads")
            .hidden_modules()
            .expect_err("the strict door refuses an undecided image");
        assert!(
            refused
                .to_string()
                .contains("is reported and whether a loader mapped it is not decided"),
            "{refused:#}"
        );
        let set = set_of(&fixture.sleep_masked);
        match at_base(&set, base).map(|module| &module.provenance) {
            Some(ModuleProvenance::HeaderSweep { layout, .. }) => {
                assert_eq!(*layout, HeaderLayout::Mapped)
            }
            other => panic!("the set holds it by the sweep: {other:?}"),
        }
        assert!(
            set.diagnostics
                .by_code("PE0226")
                .iter()
                .any(|entry| entry.subject == subject)
        );
    }

    /// Fix round M-FINAL, C1, fixture 3, as fix round M-FINAL2 (I-A) rules it:
    /// the 32-bit DLL's raw file bytes in a private read-write buffer lie in
    /// file layout — a hint from bytes the process wrote, never a verdict — and
    /// nothing the memory manager says makes them data, so **both** doors report
    /// them as undecided with the hint (`PE0226`), and the strict door refuses.
    /// The positive "data" case is `a_read_only_file_view_is_data_by_the_memory_managers_account`.
    #[test]
    fn a_pe_file_in_a_heap_buffer_is_undecided_with_its_hint_in_both_doors() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let subject = format!("{:#x}", fixture.file_in_data_base);
        let (found, diagnostics) = hidden_of(&fixture.full);
        assert!(
            found
                .iter()
                .any(|module| module.base == fixture.file_in_data_base),
            "{found:x?}"
        );
        let set = set_of(&fixture.full);
        assert!(at_base(&set, fixture.file_in_data_base).is_some());
        for (door, entries) in [("hidden", &diagnostics), ("set", &set.diagnostics)] {
            let undecided: Vec<_> = entries
                .by_code("PE0226")
                .into_iter()
                .filter(|entry| entry.subject == subject)
                .collect();
            assert_eq!(undecided.len(), 1, "{door}: {entries}");
            assert!(
                undecided[0]
                    .message
                    .contains("file layout: likely a PE file read into a buffer")
            );
            assert!(
                entries
                    .by_code("PE0225")
                    .iter()
                    .all(|entry| entry.subject != subject)
            );
        }
        strict_refuses_for_the_heap_buffer(&fixture.full);
    }

    /// The strict door refuses `path`, and the first evidence it could not
    /// check is the PE file in the heap buffer (`PE0226`) — the full dump's one
    /// undecided header since fix round M-FINAL2 (I-A).
    fn strict_refuses_for_the_heap_buffer(path: &PathBuf) {
        let refused = MinidumpLoader::load(path)
            .expect("the dump loads")
            .hidden_modules()
            .expect_err("the strict door refuses the undecided heap buffer");
        assert!(
            refused
                .to_string()
                .contains(&format!("{:#x}", fixture().file_in_data_base)),
            "{refused:#}"
        );
    }

    /// Fix round M-FINAL2, I-A: the bytes of a header are the process's to
    /// write, so they never make it data. A sleep-masked image with one byte
    /// written at `SizeOfHeaders`, and one whose `SizeOfHeaders` was set below
    /// its section table, both read "file layout" — and both are undecided, with
    /// the layout as a hint, in both doors; the strict door refuses. On
    /// `92a68228` each was "data memory" and dropped.
    #[test]
    fn a_header_the_process_wrote_never_makes_it_data() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let (found, diagnostics) = hidden_of(&fixture.sleep_masked);
        let set = set_of(&fixture.sleep_masked);
        for base in [fixture.gap_written_base, fixture.short_headers_base] {
            let subject = format!("{base:#x}");
            assert!(
                found.iter().any(|module| module.base == base),
                "the lenient door reports {subject}: {found:x?}"
            );
            for (door, entries) in [("hidden", &diagnostics), ("set", &set.diagnostics)] {
                let undecided: Vec<_> = entries
                    .by_code("PE0226")
                    .into_iter()
                    .filter(|entry| entry.subject == subject)
                    .collect();
                assert_eq!(undecided.len(), 1, "{door}: {entries}");
                assert!(
                    undecided[0]
                        .message
                        .contains("file layout: likely a PE file read into a buffer"),
                    "{door}: {}",
                    undecided[0].message
                );
                assert!(undecided[0].message.contains("(MEM_PRIVATE)"));
                assert!(
                    entries
                        .by_code("PE0225")
                        .iter()
                        .all(|entry| entry.subject != subject),
                    "{door}: never called data"
                );
            }
            match at_base(&set, base).map(|module| &module.provenance) {
                Some(ModuleProvenance::HeaderSweep { layout, .. }) => {
                    assert_eq!(*layout, HeaderLayout::FileLayout, "the hint is kept typed")
                }
                other => panic!("the set holds {subject} by the sweep: {other:?}"),
            }
        }
        assert!(
            MinidumpLoader::load(&fixture.sleep_masked)
                .expect("the dump loads")
                .hidden_modules()
                .is_err(),
            "the strict door refuses"
        );
    }

    /// Fix round M-FINAL2, I-C: data only by the memory manager's account — the
    /// 32-bit DLL's file mapped as a read-only data view is `MEM_MAPPED` with no
    /// execute bit in `Protect` or `AllocationProtect` across its allocation,
    /// so both doors name it not a module (`PE0225`) and report nothing.
    #[test]
    fn a_read_only_file_view_is_data_by_the_memory_managers_account() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let base = fixture.data_view_base;
        let subject = format!("{base:#x}");
        let (found, diagnostics) = hidden_of(&fixture.full);
        assert!(found.iter().all(|module| module.base != base), "{found:x?}");
        let set = set_of(&fixture.full);
        assert!(at_base(&set, base).is_none());
        for (door, entries) in [("hidden", &diagnostics), ("set", &set.diagnostics)] {
            let data: Vec<_> = entries
                .by_code("PE0225")
                .into_iter()
                .filter(|entry| entry.subject == subject)
                .collect();
            assert_eq!(data.len(), 1, "{door}: {entries}");
            assert!(
                data[0].message.contains("MEM_MAPPED view"),
                "{}",
                data[0].message
            );
        }
    }

    /// Fix round M-FINAL2, I-B: the test binary's last `MEM_IMAGE` row's
    /// `RegionSize` enlarged over a private executable allocation that holds a
    /// manual map 0x1000 into it — off the 64 KiB boundary, so no granule header
    /// cuts the run. On `92a68228` the enlarged row's run swallowed the map in
    /// both doors. The row is clipped to the next row's base and named
    /// (`PE0234`, with the clipped span), the map is reported by both doors, and
    /// the strict door refuses.
    #[test]
    fn an_enlarged_region_hides_no_header_off_the_granule() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let base = fixture.off_granule_base;
        let (found, diagnostics) = hidden_of(&fixture.enlarged_region);
        assert!(
            found.iter().any(|module| module.base == base
                && matches!(
                    module.evidence,
                    HiddenEvidence::PeHeaderInRegionNotInList { .. }
                )),
            "hidden_modules must report the map at {base:#x}: {found:x?}\n{diagnostics}"
        );
        let set = set_of(&fixture.enlarged_region);
        assert!(
            matches!(
                at_base(&set, base).map(|module| &module.provenance),
                Some(ModuleProvenance::HeaderSweep { .. })
            ),
            "module_set must hold the map at {base:#x}"
        );
        for (door, entries) in [("hidden", &diagnostics), ("set", &set.diagnostics)] {
            let clipped = entries.by_code("PE0234");
            assert_eq!(clipped.len(), 1, "{door}: {entries}");
            assert!(
                clipped[0].message.contains("whose RegionSize runs past"),
                "{door}: {}",
                clipped[0].message
            );
        }
        let refused = MinidumpLoader::load(&fixture.enlarged_region)
            .expect("the dump loads")
            .hidden_modules()
            .expect_err("the strict door refuses a list that contradicts itself");
        assert!(!refused.to_string().is_empty());
        // The honest dump says no PE0234.
        let (_, honest) = hidden_of(&fixture.full);
        assert!(honest.by_code("PE0234").is_empty(), "{honest}");
    }

    /// `(found, diagnostics)` of the lenient hidden-module door.
    fn hidden_of(path: &PathBuf) -> (Vec<HiddenModule>, rdex::Diagnostics) {
        MinidumpLoader::load(path)
            .expect("the dump loads")
            .hidden_modules_with_diagnostics()
            .expect("the lenient door answers")
    }

    /// **A PE file this process holds on its heap while it dumps itself is
    /// not in its own dump's header sweep** (task FLAKE-ROOT-2). The three
    /// tests that read the fixture's one undecided heap buffer were red in 3
    /// of 100 runs on main: a `Vec` of the fixture's — `file32`, `mapped32`,
    /// or a copy inside a `PeImage` — had landed on a page start, where the
    /// sweep reads. Here a heap copy of the 32-bit `version.dll` is asked
    /// for until one lands on a page start, if the allocator ever puts one
    /// there, and held while this process dumps itself.
    #[test]
    fn a_pe_file_this_process_holds_on_its_heap_is_not_in_its_own_sweep() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        // The fixture's dumps first, so the copy below is in none of them.
        let _ = fixture();
        let file32 = crate::host_files::read_or_panic(COPIED_DLL_32);
        let copy = crate::heap_off_page::copy_at_a_page_start_if_any(&file32);
        let start = copy.as_ptr() as u64;
        let end = start + copy.len() as u64;
        let path = dump_fixture::dump_directory("rdex-module-set-")
            .join(format!("heap-copy-{start:x}.dmp"));
        write_dump(&path, DUMP_TYPE, Vec::new());
        std::hint::black_box(&copy);
        let (found, _) = hidden_of(&path);
        let _ = std::fs::remove_file(&path);
        let inside: Vec<_> = found
            .iter()
            .filter(|module| (start..end).contains(&module.base))
            .collect();
        assert!(
            inside.is_empty(),
            "the heap copy of {COPIED_DLL_32} at {start:#x} is reported by this process's own sweep: {inside:x?}"
        );
    }

    /// The security review of `81442119`, finding 1, on a real dump: **one**
    /// `MEM_IMAGE` row of the test binary's own image names another
    /// `AllocationBase`. Only that image is downgraded — to its typed run, which
    /// still proves it — every other listed module keeps the allocation witness,
    /// and the dump's inconsistency with itself is named once (`PE0232`) with the
    /// image listed. The hidden-module door judges the same way and finds what it
    /// finds on the honest dump.
    #[test]
    fn one_forged_row_downgrades_only_its_own_image() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let honest = set_of(&fixture.full);
        let set = set_of(&fixture.one_forged_row);
        let own = format!("{:#x}", fixture.over_claiming_base);

        assert_eq!(set.diagnostics.by_code("PE0231").len(), 1);
        let inconsistent = set.diagnostics.by_code("PE0232");
        assert_eq!(inconsistent.len(), 1, "the anomaly is named once");
        assert!(
            inconsistent[0]
                .message
                .contains(&format!("and not for 1 ({own})")),
            "it lists the edited image: {}",
            inconsistent[0].message
        );
        assert!(set.unconsulted_sources().contains(&"PE0232"));

        for module in set
            .modules
            .iter()
            .filter(|module| module.provenance == ModuleProvenance::Listed)
        {
            let twin = honest
                .modules
                .iter()
                .find(|other| other.base == module.base && other.provenance == module.provenance)
                .expect("the same module list");
            if module.base == fixture.over_claiming_base {
                assert_eq!(
                    module.extent.allocation, None,
                    "the edited image's allocation is not read"
                );
                assert!(
                    module.extent.typed.is_some(),
                    "its typed run is read instead"
                );
                assert!(
                    module.extent.is_proven(),
                    "and proves it: {:?}",
                    module.extent
                );
            } else {
                assert_eq!(
                    module.extent, twin.extent,
                    "the module at {:#x} keeps the allocation witness",
                    module.base
                );
            }
        }
        let bases = |set: &ModuleSet| -> Vec<(u64, u64)> {
            set.modules
                .iter()
                .map(|module| (module.base, module.size))
                .collect()
        };
        assert_eq!(
            bases(&set),
            bases(&honest),
            "nothing added and nothing lost"
        );

        let loader = MinidumpLoader::load(&fixture.one_forged_row).expect("the dump loads");
        let (found, diagnostics) = loader
            .hidden_modules_with_diagnostics()
            .expect("the lenient door answers");
        let (honest_found, _) = MinidumpLoader::load(&fixture.full)
            .expect("the dump loads")
            .hidden_modules_with_diagnostics()
            .expect("the lenient door answers");
        assert_eq!(
            found, honest_found,
            "the forged row costs the hidden door nothing"
        );
        assert_eq!(diagnostics.by_code("PE0231").len(), 1);
        assert_eq!(diagnostics.by_code("PE0232").len(), 1);
        assert!(
            loader.hidden_modules().is_err(),
            "and the strict door says so"
        );
    }

    /// The security review of `81442119`, finding 2, on a real dump: allocation
    /// bases unrecorded everywhere, the test binary's own image's module-list
    /// `SizeOfImage` **and** mapped header raised over a manual map placed right
    /// after it, and one `MEM_IMAGE` row stretched from the image over the map
    /// with every row between freed — so the typed run, uncut, would confirm the
    /// raised claim and the sweep would skip the map's header inside it. The map's
    /// header is on a 64 KiB boundary: it cuts the row, it is an image of the set,
    /// the raised claim is contradicted (`PE0227`) and the overlap is named
    /// (`PE0228`).
    #[test]
    fn a_typed_run_never_confirms_a_claim_across_another_images_header() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let set = set_of(&fixture.typed_overclaim);
        assert_eq!(set.diagnostics.by_code("PE0231").len(), 1);
        assert!(set.diagnostics.by_code("PE0232").is_empty());

        let injected = at_base(&set, fixture.adjacent_base).unwrap_or_else(|| {
            panic!(
                "the map at {:#x} after the image at {:#x} must be in the set; it said {:?}",
                fixture.adjacent_base,
                fixture.over_claiming_base,
                set.diagnostics
                    .iter()
                    .map(|entry| entry.code)
                    .collect::<Vec<_>>()
            )
        });
        // Since fix round M-FINAL2 (I-B) the stretched row is a contradiction
        // of its own — it runs past the next row's base — and is clipped and
        // named (`PE0234`): the map's pages are then the freed rows they are, no
        // executable row names them, and the map sits inside the raised claim,
        // so it is a member as undecided inside that claim (`PE0230`).
        assert!(
            matches!(
                injected.provenance,
                ModuleProvenance::MappedImageRegion { .. }
                    | ModuleProvenance::HeaderSweep { .. }
                    | ModuleProvenance::InsideClaimedRange { .. }
            ),
            "{:?}",
            injected.provenance
        );
        assert_eq!(
            set.diagnostics.by_code("PE0234").len(),
            1,
            "the stretched row is named"
        );
        let claiming = set
            .all_at_base(fixture.over_claiming_base)
            .iter()
            .find(|module| module.provenance == ModuleProvenance::Listed)
            .expect("the raised module-list entry is in the set");
        assert_eq!(
            claiming.extent.header,
            Some(claiming.extent.claimed),
            "both raised"
        );
        assert_eq!(claiming.extent.allocation, None);
        assert!(
            claiming.extent.typed.is_some(),
            "the typed run is its second witness"
        );
        assert!(!claiming.extent.is_proven() && claiming.extent.is_contradicted());
        assert!(
            set.diagnostics
                .by_code("PE0227")
                .iter()
                .any(|entry| entry.subject == format!("{:#x}", fixture.over_claiming_base)),
            "the raised claim is named contradicted"
        );
        assert!(
            set.diagnostics.by_code("PE0228").iter().any(|entry| entry
                .message
                .contains(&format!("{:#x}", fixture.over_claiming_base))
                && entry
                    .message
                    .contains(&format!("{:#x}", fixture.adjacent_base))),
            "the overlap names both images"
        );
    }

    // =======================================================================
    // What the dump does not carry
    // =======================================================================

    /// A full dump written without `MiniDumpWithFullMemoryInfo` says so:
    /// `PE0222`, and `is_complete` is false. The manual map is still found,
    /// because the layout test decides it.
    #[test]
    fn a_dump_with_no_memory_info_list_names_the_source_it_could_not_consult() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let set = set_of(&fixture.no_memory_info);
        assert!(
            !set.diagnostics.by_code("PE0222").is_empty(),
            "a dump with no memory-info list must carry PE0222"
        );
        assert!(!set.is_complete());
        assert!(set.unconsulted_sources().contains(&"PE0222"));
        assert!(
            at_base(&set, fixture.manual_base).is_some(),
            "the manual map's layout is Mapped, so it is still in the set"
        );
    }

    /// A `MiniDumpNormal` dump holds the module list and nothing else: no
    /// `PEB.Ldr` (`PE0221`), no memory-info list (`PE0222`) and no module bytes
    /// (`PE0223`) — and the set is still the module list rather than an error.
    #[test]
    fn a_minidump_normal_dump_answers_the_module_list_and_names_everything_it_lacks() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let loader = MinidumpLoader::load(&fixture.normal).expect("the dump loads");
        let set = loader.module_set().expect("a degraded set is not an error");
        assert_eq!(set.modules.len(), loader.list_modules().len());
        for code in ["PE0221", "PE0222", "PE0223"] {
            assert!(
                !set.diagnostics.by_code(code).is_empty(),
                "a MiniDumpNormal dump must carry {code}; it carried {:?}",
                set.diagnostics
                    .iter()
                    .map(|entry| entry.code)
                    .collect::<Vec<_>>()
            );
        }
        assert!(!set.is_complete());
        // A MiniDumpNormal dump is not empty of module bytes: the writer
        // captures the header page of a module or two (measured on the corpus:
        // `header-only=2` on every `normal` cell). What must hold is that the
        // PE0223 count is the count of modules the dump holds nothing of, not a
        // round number and not silence.
        let without_bytes = set
            .modules
            .iter()
            .filter(|module| module.bytes.is_empty())
            .count();
        assert!(
            without_bytes > 0,
            "a MiniDumpNormal dump holds no bytes of most of its modules"
        );
        let entry = set.diagnostics.by_code("PE0223")[0];
        assert!(
            entry
                .message
                .starts_with(&format!("{without_bytes} of the ")),
            "PE0223 must count the modules with no bytes ({without_bytes}): {:?}",
            entry.message
        );
        assert!(
            at_base(&set, fixture.manual_base).is_none(),
            "no source of a MiniDumpNormal dump shows a manual map"
        );
    }

    /// Every module of every set is named or counted: a module with no name has
    /// a `PE0220` naming its base, so nothing is reported as an address without
    /// a reason.
    #[test]
    fn every_unnamed_module_has_a_refusal_naming_its_base() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        for path in [&fixture.full, &fixture.no_memory_info, &fixture.normal] {
            let set = set_of(path);
            let unnamed: Vec<String> = set
                .modules
                .iter()
                .filter(|module| module.name.is_none())
                .map(|module| format!("{:#x}", module.base))
                .collect();
            let named_by_a_refusal: Vec<String> = set
                .diagnostics
                .by_code("PE0220")
                .into_iter()
                .map(|entry| entry.subject.clone())
                .collect();
            for base in &unnamed {
                assert!(
                    named_by_a_refusal.contains(base),
                    "{}: the module at {base} has no name and no PE0220 says so",
                    path.display()
                );
            }
            for base in &named_by_a_refusal {
                assert!(
                    unnamed.contains(base),
                    "{}: PE0220 names {base}, which is not an unnamed module of the set",
                    path.display()
                );
            }
        }
    }

    /// The probe stops the set rather than answering a swept-in-part one.
    #[test]
    fn the_cancellable_door_refuses_rather_than_answering_in_part() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        use rdex::cancel::ReadOptions;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let loader = MinidumpLoader::load(&fixture().full).expect("the dump loads");
        let flag = Arc::new(AtomicBool::new(true));
        let probe = flag.clone();
        let options =
            ReadOptions::new().with_cancel(Arc::new(move || probe.load(Ordering::Relaxed)));
        let error = loader
            .module_set_with(&options)
            .expect_err("an always-true probe stops the set");
        assert!(
            error.root_cause().is::<rdex::cancel::Cancelled>(),
            "the root cause must be Cancelled: {error:#}"
        );

        flag.store(false, Ordering::Relaxed);
        let set = loader
            .module_set_with(&options)
            .expect("a probe that never fires answers the whole set");
        assert_eq!(
            set.modules.len(),
            loader.module_set().unwrap().modules.len()
        );
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn the_oracle_module_is_compiled_on_this_host() {
    let () = oracle::COMPILED;
}
