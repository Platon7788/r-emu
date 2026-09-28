//! Reading a PE's load configuration directory from a hand-built image whose
//! every field is known before the file exists, and initialising the `/GS`
//! cookie it names the way ntdll's `LdrpInitSecurityCookie` does.
//!
//! `read_pe_load_config` is checked against `kernel32.dll` in its own unit
//! test and against the host's executable mapping of four System32 DLLs in
//! `pe_process_host_oracle.rs`; that proves it reads a real linker's structure
//! at PE32+ width and that `PeProcess` writes a cookie where the host writes
//! one. What a real image cannot prove is the *shape* cases — a PE32
//! structure, a `Size` from an old linker that stops before the Guard fields
//! or before the cookie, a structure claiming more bytes than its directory (a
//! shape `SysWOW64\jscript9.dll` ships), a cookie the image already
//! initialised — because a shipped DLL has whatever the current linker gave
//! it. The fixture puts each shape at a fixed RVA and the assertion names the
//! exact value.
//!
//! The fixture writes its fields at `winnt.h` offsets stated in
//! `pe_fixture/mod.rs` **independently** of the reader's own table, so the
//! two can disagree — which is what a fixture test is for.

mod pe_fixture;

use pe_fixture::*;
use rdex::{
    DEFAULT_SECURITY_COOKIE_32, DEFAULT_SECURITY_COOKIE_64, FunctionExecutor, PeImage,
    PeLoadConfig, PeProcess, ProcessTrait, read_pe_load_config,
};
use remu64::memory::MemoryTrait as _;

/// Where the fixture's cookie slot sits: the first eight bytes of `.data`.
const COOKIE_RVA: u32 = DATA_RVA;
/// A sentinel that follows the cookie slot, at every width. A store wider than
/// the cookie lands on it.
const SENTINEL: u64 = 0x5EA7_1E5E_A71E_5EA7;
/// A base other than the preferred one, for the relocated case.
const MOVED_BASE_64: u64 = 0x0001_8000_0000;
const MOVED_BASE_32: u64 = 0x0040_0000;

fn code() -> Vec<u8> {
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    code.finish()
}

/// Every field distinctive, none a small integer that a transposed offset
/// could reproduce by coincidence.
fn full_config(is_64_bit: bool, base: u64) -> LoadConfig {
    LoadConfig {
        size: if is_64_bit {
            LOAD_CONFIG_64_THROUGH_GUARD_FLAGS
        } else {
            LOAD_CONFIG_32_THROUGH_GUARD_FLAGS
        },
        security_cookie: base + u64::from(COOKIE_RVA),
        se_handler_table: (base + 0x2100, 0x2A),
        guard_cf_check_function_pointer: base + 0x2200,
        guard_cf_function_table: (base + 0x2300, 0x1234),
        guard_flags: 0x1041_7500,
    }
}

/// `.data` holding the placeholder for `is_64_bit`'s width, then the sentinel.
fn data_with_placeholder(is_64_bit: bool) -> Vec<u8> {
    let mut data = Vec::new();
    if is_64_bit {
        data.extend_from_slice(&DEFAULT_SECURITY_COOKIE_64.to_le_bytes());
    } else {
        data.extend_from_slice(&DEFAULT_SECURITY_COOKIE_32.to_le_bytes());
        // Pad to eight so the sentinel is at the same offset at both widths
        // and so the four bytes right after a PE32 cookie are also pinned.
        data.extend_from_slice(&0xA5A5_A5A5u32.to_le_bytes());
    }
    data.extend_from_slice(&SENTINEL.to_le_bytes());
    data
}

fn x64_with_config(blob: &[u8]) -> Vec<u8> {
    Fixture::x64()
        .section(Section::text(code()))
        .load_config(blob)
        .section(Section::data(data_with_placeholder(true)))
        .build()
}

fn x86_with_config(blob: &[u8]) -> Vec<u8> {
    Fixture::x86()
        .section(Section::text(code()))
        .load_config(blob)
        .section(Section::data(data_with_placeholder(false)))
        .build()
}

fn read(file: &[u8]) -> Option<PeLoadConfig> {
    let image = PeImage::load(file).expect("the fixture is well-formed");
    read_pe_load_config(&image).expect("the load config parses")
}

// ---------------------------------------------------------------------------
// The reader
// ---------------------------------------------------------------------------

#[test]
fn a_pe32_plus_structure_reads_back_every_field_at_the_64_bit_offsets() {
    let config = full_config(true, PREFERRED_BASE_64);
    let file = x64_with_config(&build_load_config_blob(true, &config));
    assert_eq!(
        read(&file),
        Some(PeLoadConfig {
            size: LOAD_CONFIG_64_THROUGH_GUARD_FLAGS,
            security_cookie_va: Some(PREFERRED_BASE_64 + u64::from(COOKIE_RVA)),
            se_handler_table: Some((PREFERRED_BASE_64 + 0x2100, 0x2A)),
            guard_cf_check_function_pointer_va: Some(PREFERRED_BASE_64 + 0x2200),
            guard_cf_function_table: Some((PREFERRED_BASE_64 + 0x2300, 0x1234)),
            guard_flags: Some(0x1041_7500),
        })
    );
}

#[test]
fn a_pe32_structure_reads_back_every_field_at_the_32_bit_offsets() {
    let config = full_config(false, PREFERRED_BASE_32);
    let file = x86_with_config(&build_load_config_blob(false, &config));
    assert_eq!(
        read(&file),
        Some(PeLoadConfig {
            size: LOAD_CONFIG_32_THROUGH_GUARD_FLAGS,
            security_cookie_va: Some(PREFERRED_BASE_32 + u64::from(COOKIE_RVA)),
            se_handler_table: Some((PREFERRED_BASE_32 + 0x2100, 0x2A)),
            guard_cf_check_function_pointer_va: Some(PREFERRED_BASE_32 + 0x2200),
            guard_cf_function_table: Some((PREFERRED_BASE_32 + 0x2300, 0x1234)),
            guard_flags: Some(0x1041_7500),
        })
    );
}

#[test]
fn an_image_with_no_load_config_reads_as_none() {
    let file = Fixture::x64().section(Section::text(code())).build();
    assert_eq!(read(&file), None);
}

/// `Size` governs, field by field. Each boundary is one byte short of covering
/// the next field, so a reader that tested "offset <= Size" rather than
/// "offset + width <= Size" would hand back the bytes after the structure as a
/// VA.
#[test]
fn a_pe32_plus_size_that_stops_before_a_field_leaves_that_field_none() {
    let mut config = full_config(true, PREFERRED_BASE_64);
    for (size, cookie, seh, cf_check, cf_table, flags) in [
        // Stops before SecurityCookie: the 0x40-byte shape of an old linker's
        // PE32 structure, and one byte short of the PE32+ cookie.
        (0x5F, false, false, false, false, false),
        (0x60, true, false, false, false, false),
        (0x6F, true, false, false, false, false),
        (0x70, true, true, false, false, false),
        (0x77, true, true, false, false, false),
        (0x78, true, true, true, false, false),
        (0x8F, true, true, true, false, false),
        (0x90, true, true, true, true, false),
        (0x93, true, true, true, true, false),
        (0x94, true, true, true, true, true),
    ] {
        config.size = size;
        let file = x64_with_config(&build_load_config_blob(true, &config));
        let read = read(&file).expect("a directory is declared");
        assert_eq!(read.size, size);
        assert_eq!(read.security_cookie_va.is_some(), cookie, "Size {size:#x}");
        assert_eq!(read.se_handler_table.is_some(), seh, "Size {size:#x}");
        assert_eq!(
            read.guard_cf_check_function_pointer_va.is_some(),
            cf_check,
            "Size {size:#x}"
        );
        assert_eq!(
            read.guard_cf_function_table.is_some(),
            cf_table,
            "Size {size:#x}"
        );
        assert_eq!(read.guard_flags.is_some(), flags, "Size {size:#x}");
    }
}

#[test]
fn a_pe32_size_that_stops_before_a_field_leaves_that_field_none() {
    let mut config = full_config(false, PREFERRED_BASE_32);
    for (size, cookie, seh, cf_check, cf_table, flags) in [
        (0x3F, false, false, false, false, false),
        (0x40, true, false, false, false, false),
        (0x47, true, false, false, false, false),
        // The VS2005–2013 shape: cookie and SafeSEH, no Guard.
        (0x48, true, true, false, false, false),
        (0x4C, true, true, true, false, false),
        (0x57, true, true, true, false, false),
        (0x58, true, true, true, true, false),
        (0x5B, true, true, true, true, false),
        (0x5C, true, true, true, true, true),
    ] {
        config.size = size;
        let file = x86_with_config(&build_load_config_blob(false, &config));
        let read = read(&file).expect("a directory is declared");
        assert_eq!(read.size, size);
        assert_eq!(read.security_cookie_va.is_some(), cookie, "Size {size:#x}");
        assert_eq!(read.se_handler_table.is_some(), seh, "Size {size:#x}");
        assert_eq!(
            read.guard_cf_check_function_pointer_va.is_some(),
            cf_check,
            "Size {size:#x}"
        );
        assert_eq!(
            read.guard_cf_function_table.is_some(),
            cf_table,
            "Size {size:#x}"
        );
        assert_eq!(read.guard_flags.is_some(), flags, "Size {size:#x}");
    }
}

/// The `jscript9.dll` shape: a data directory of 0x40 bytes around a
/// structure whose own `Size` says more. Windows reads by the structure's
/// `Size` — it once *required* the directory to say exactly 64 — so a reader
/// that bounded the structure by the directory refused a shipped DLL the host
/// loads. Read to `Size`; the bytes past the blob are the section's zero
/// fill, and the fields in them are `Some(0)`, which is what the loader
/// would read too.
#[test]
fn a_structure_larger_than_its_directory_is_read_to_its_own_size_as_the_loader_does() {
    let config = full_config(true, PREFERRED_BASE_64);
    let mut blob = build_load_config_blob(true, &config);
    // The structure still says 0x94; the directory now says 0x60, which
    // covers SecurityCookie and nothing after it.
    blob.truncate(0x60);
    assert_eq!(
        read(&x64_with_config(&blob)),
        Some(PeLoadConfig {
            size: LOAD_CONFIG_64_THROUGH_GUARD_FLAGS,
            security_cookie_va: Some(PREFERRED_BASE_64 + u64::from(COOKIE_RVA)),
            se_handler_table: Some((0, 0)),
            guard_cf_check_function_pointer_va: Some(0),
            guard_cf_function_table: Some((0, 0)),
            guard_flags: Some(0),
        })
    );

    // And the cookie named by such a structure is still initialised.
    let process = PeProcess::from_bytes("jscript9-shape.dll", &x64_with_config(&blob)).unwrap();
    assert!(process.security_cookie().is_some());
}

#[test]
fn a_size_that_runs_past_the_image_is_refused_naming_both_numbers() {
    let mut config = full_config(true, PREFERRED_BASE_64);
    config.size = LOAD_CONFIG_64_THROUGH_GUARD_FLAGS;
    let mut blob = build_load_config_blob(true, &config);
    // The structure claims 0x4000 bytes from RVA 0x2000 of a 0x5000-byte image.
    blob[..4].copy_from_slice(&0x4000u32.to_le_bytes());
    let file = x64_with_config(&blob);
    let image = PeImage::load(&file).unwrap();
    let error = read_pe_load_config(&image)
        .expect_err("0x2000 + 0x4000 leaves a 0x5000-byte image")
        .to_string();
    assert!(
        error.contains("says it is 0x4000 bytes")
            && error.contains("runs past the mapped image (0x5000 bytes)"),
        "the refusal must name the structure's Size and the image's, but said: {error}"
    );

    // PeProcess refuses such an image too, naming the directory.
    let error = match PeProcess::from_bytes("overlong.dll", &file) {
        Ok(_) => panic!("a structure past the image is not a process"),
        Err(error) => format!("{error:#}"),
    };
    assert!(
        error.contains("reading `overlong.dll`'s load config directory"),
        "{error}"
    );
}

// ---------------------------------------------------------------------------
// The cookie
// ---------------------------------------------------------------------------

fn cookie_bytes(process: &PeProcess, width: usize) -> Vec<u8> {
    let at = COOKIE_RVA as usize;
    process.image().image().get(at..at + width).unwrap()[..].to_vec()
}

fn sentinel_in(process: &PeProcess) -> u64 {
    let at = COOKIE_RVA as usize + 8;
    u64::from_le_bytes(
        process.image().image().get(at..at + 8).unwrap()[..]
            .try_into()
            .unwrap(),
    )
}

#[test]
fn a_pe32_plus_placeholder_is_replaced_by_a_non_default_eight_byte_cookie_at_the_named_va() {
    let config = full_config(true, PREFERRED_BASE_64);
    let file = x64_with_config(&build_load_config_blob(true, &config));
    let process = PeProcess::from_bytes("cookie64.dll", &file).unwrap();

    let va = PREFERRED_BASE_64 + u64::from(COOKIE_RVA);
    let (written_at, value) = process
        .security_cookie()
        .expect("the placeholder was there, so a cookie was written");
    assert_eq!(written_at, va);
    assert_ne!(value, DEFAULT_SECURITY_COOKIE_64);
    assert_ne!(value, 0);
    assert_eq!(
        value & 1,
        1,
        "the low bit is what keeps it off the placeholder"
    );
    assert_eq!(
        value,
        (DEFAULT_SECURITY_COOKIE_64 ^ (PREFERRED_BASE_64 >> 12)) | 1,
        "the documented formula, so a run is reproducible"
    );

    assert_eq!(cookie_bytes(&process, 8), value.to_le_bytes().to_vec());
    assert_eq!(sentinel_in(&process), SENTINEL, "eight bytes and no more");

    // And in the memory a guest sees, not only in the image buffer.
    let memory = process.create_memory().unwrap();
    assert_eq!(memory.read_u64(va).unwrap(), value);
    assert_eq!(memory.read_u64(va + 8).unwrap(), SENTINEL);
}

/// The PE32 cookie is `DWORD __security_cookie`: four bytes, compared against
/// the PE32 placeholder. The sentinel pins the width — an eight-byte store
/// into a four-byte cookie lands its high half on the padding after it.
#[test]
fn a_pe32_placeholder_is_replaced_by_a_non_default_four_byte_cookie_and_the_next_four_bytes_are_untouched()
 {
    let config = full_config(false, PREFERRED_BASE_32);
    let file = x86_with_config(&build_load_config_blob(false, &config));
    let process = PeProcess::from_bytes("cookie32.dll", &file).unwrap();

    let va = PREFERRED_BASE_32 + u64::from(COOKIE_RVA);
    let (written_at, value) = process.security_cookie().expect("a cookie was written");
    assert_eq!(written_at, va);
    assert_ne!(value, u64::from(DEFAULT_SECURITY_COOKIE_32));
    assert_ne!(value, 0);
    assert!(
        value <= u64::from(u32::MAX),
        "a PE32 cookie fits four bytes"
    );
    assert_eq!(
        value,
        u64::from((DEFAULT_SECURITY_COOKIE_32 ^ (PREFERRED_BASE_32 >> 12) as u32) | 1)
    );

    assert_eq!(
        cookie_bytes(&process, 4),
        (value as u32).to_le_bytes().to_vec()
    );
    assert_eq!(
        &cookie_bytes(&process, 8)[4..],
        &0xA5A5_A5A5u32.to_le_bytes(),
        "the four bytes after a PE32 cookie are not the cookie's"
    );
    assert_eq!(sentinel_in(&process), SENTINEL);

    let memory = process.create_memory().unwrap();
    assert_eq!(u64::from(memory.read_u32(va).unwrap()), value);
}

/// ntdll replaces the cookie only when it is still the placeholder. An image
/// that already initialised its own — a packer, a pre-seeded static — keeps
/// it, and `security_cookie()` says nothing was done.
#[test]
fn a_cookie_that_is_not_the_placeholder_is_left_alone_and_reported_as_none() {
    let config = full_config(true, PREFERRED_BASE_64);
    let blob = build_load_config_blob(true, &config);
    let mut data = data_with_placeholder(true);
    data[..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    let file = Fixture::x64()
        .section(Section::text(code()))
        .load_config(&blob)
        .section(Section::data(data))
        .build();
    let process = PeProcess::from_bytes("seeded.dll", &file).unwrap();
    assert_eq!(process.security_cookie(), None);
    assert_eq!(
        cookie_bytes(&process, 8),
        0x1122_3344_5566_7788u64.to_le_bytes().to_vec()
    );
}

/// A PE32 image whose four bytes happen to be the *low half* of the 64-bit
/// placeholder is not a placeholder at that width, and is left alone. This is
/// the case a reader comparing at the wrong width would get backwards.
#[test]
fn a_pe32_cookie_holding_the_low_half_of_the_64_bit_placeholder_is_not_a_placeholder() {
    let config = full_config(false, PREFERRED_BASE_32);
    let blob = build_load_config_blob(false, &config);
    let mut data = data_with_placeholder(false);
    data[..4].copy_from_slice(&(DEFAULT_SECURITY_COOKIE_64 as u32).to_le_bytes());
    let file = Fixture::x86()
        .section(Section::text(code()))
        .load_config(&blob)
        .section(Section::data(data))
        .build();
    let process = PeProcess::from_bytes("halved.dll", &file).unwrap();
    assert_eq!(process.security_cookie(), None);
}

#[test]
fn a_zero_security_cookie_va_means_no_cookie_and_nothing_is_written() {
    let mut config = full_config(true, PREFERRED_BASE_64);
    config.security_cookie = 0;
    let file = x64_with_config(&build_load_config_blob(true, &config));
    let process = PeProcess::from_bytes("gs-minus.dll", &file).unwrap();
    assert_eq!(process.security_cookie(), None);
    assert_eq!(
        cookie_bytes(&process, 8),
        DEFAULT_SECURITY_COOKIE_64.to_le_bytes().to_vec(),
        "the placeholder in .data is not the loader's business when no VA names it"
    );
}

#[test]
fn a_structure_that_stops_before_the_cookie_writes_nothing() {
    let mut config = full_config(true, PREFERRED_BASE_64);
    config.size = 0x40;
    let file = x64_with_config(&build_load_config_blob(true, &config));
    let process = PeProcess::from_bytes("old-linker.dll", &file).unwrap();
    assert_eq!(process.security_cookie(), None);
    assert_eq!(
        cookie_bytes(&process, 8),
        DEFAULT_SECURITY_COOKIE_64.to_le_bytes().to_vec()
    );
}

/// The cookie's VA is a VA, so a relocated image names a relocated slot. The
/// fixture carries the one `DIR64` entry for the `SecurityCookie` field; the
/// process at the moved base must write at the moved VA, and — since the
/// value folds in the base — write a different value than it would at the
/// preferred base, as two real loads at two bases would carry two cookies.
#[test]
fn at_a_moved_base_the_cookie_is_written_at_the_relocated_va_with_a_base_dependent_value() {
    let config = full_config(true, PREFERRED_BASE_64);
    let blob = build_load_config_blob(true, &config);
    let file = Fixture::x64()
        .section(Section::text(code()))
        .load_config(&blob)
        .section(Section::data(data_with_placeholder(true)))
        .reloc_block(
            LOAD_CONFIG_RVA,
            &[(IMAGE_REL_BASED_DIR64, 0x58), (IMAGE_REL_BASED_ABSOLUTE, 0)],
        )
        .build();

    let at_home = PeProcess::from_bytes("moved.dll", &file).unwrap();
    let moved = PeProcess::from_bytes_at("moved.dll", &file, MOVED_BASE_64).unwrap();

    let (home_va, home_value) = at_home.security_cookie().unwrap();
    let (moved_va, moved_value) = moved.security_cookie().unwrap();
    assert_eq!(home_va, PREFERRED_BASE_64 + u64::from(COOKIE_RVA));
    assert_eq!(moved_va, MOVED_BASE_64 + u64::from(COOKIE_RVA));
    assert_ne!(home_value, moved_value);
    assert_eq!(
        moved_value,
        (DEFAULT_SECURITY_COOKIE_64 ^ (MOVED_BASE_64 >> 12)) | 1
    );

    let memory = moved.create_memory().unwrap();
    assert_eq!(memory.read_u64(moved_va).unwrap(), moved_value);
}

#[test]
fn a_pe32_image_at_a_moved_base_relocates_the_cookie_va_four_bytes_wide() {
    let config = full_config(false, PREFERRED_BASE_32);
    let blob = build_load_config_blob(false, &config);
    let file = Fixture::x86()
        .section(Section::text(code()))
        .load_config(&blob)
        .section(Section::data(data_with_placeholder(false)))
        .reloc_block(
            LOAD_CONFIG_RVA,
            &[
                (IMAGE_REL_BASED_HIGHLOW, 0x3C),
                (IMAGE_REL_BASED_ABSOLUTE, 0),
            ],
        )
        .build();
    let moved = PeProcess::from_bytes_at("moved32.dll", &file, MOVED_BASE_32).unwrap();
    let (va, value) = moved.security_cookie().unwrap();
    assert_eq!(va, MOVED_BASE_32 + u64::from(COOKIE_RVA));
    assert_eq!(
        value,
        u64::from((DEFAULT_SECURITY_COOKIE_32 ^ (MOVED_BASE_32 >> 12) as u32) | 1)
    );
}

/// ntdll would write through a cookie VA outside the image and fault, so the
/// image does not load there either; here the refusal names the VA.
#[test]
fn a_cookie_va_outside_the_image_is_refused_naming_the_va() {
    let mut config = full_config(true, PREFERRED_BASE_64);
    config.security_cookie = PREFERRED_BASE_64 + u64::from(SIZE_OF_IMAGE) - 4;
    let file = x64_with_config(&build_load_config_blob(true, &config));
    let error = match PeProcess::from_bytes("wild.dll", &file) {
        Ok(_) => panic!("eight bytes at SizeOfImage - 4 leave the image"),
        Err(error) => error.to_string(),
    };
    assert!(
        error.contains(&format!(
            "SecurityCookie at VA {:#x}",
            PREFERRED_BASE_64 + u64::from(SIZE_OF_IMAGE) - 4
        )) && error.contains("outside its 0x5000-byte image"),
        "{error}"
    );

    config.security_cookie = PREFERRED_BASE_64 - 0x1000;
    let file = x64_with_config(&build_load_config_blob(true, &config));
    let error = match PeProcess::from_bytes("below.dll", &file) {
        Ok(_) => panic!("a VA below the base"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("below the image's base"), "{error}");
}

/// The cookie is written into the image buffer that becomes the copy-on-write
/// *base*, for the reason relocations are: a value in the overlay would go
/// back to the placeholder on `reset_for_reuse`, with nothing faulting and
/// every `__security_check_cookie` in the guest then comparing against a
/// canary an attacker could have guessed.
#[test]
fn the_cookie_survives_reset_for_reuse_because_it_is_in_the_base_not_the_overlay() {
    let config = full_config(true, PREFERRED_BASE_64);
    let file = x64_with_config(&build_load_config_blob(true, &config));
    let process = PeProcess::from_bytes("reset.dll", &file).unwrap();
    let (va, value) = process.security_cookie().unwrap();

    let mut executor = FunctionExecutor::new(&process).expect("the process maps");
    executor.reset_for_reuse().expect("the overlay resets");
    assert_eq!(
        executor.vm_context.engine.memory.read_u64(va).unwrap(),
        value,
        "with the overlay discarded, the engine reads straight through to the base, which must already hold the cookie"
    );
}
