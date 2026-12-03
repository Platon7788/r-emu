//! D2 (task ARCH-AUDIT-2a1): the dump door's cookie read holds the CRT
//! module's file to the section table the dump captured, and reads the cookie
//! from captured bytes only.

use super::*;
use crate::parsed_image::pe_fixture::{
    Fixture, LOAD_CONFIG_64_THROUGH_GUARD_FLAGS, LoadConfig, Section, build_load_config_blob,
};

#[path = "../../tests/synth_dump/mod.rs"]
mod synth_dump;

const COOKIE: u64 = 0x1122_3344_5566_7788;

/// A DLL whose load config names its cookie at `.data + 0x10`, written to a
/// scratch directory, and a dump listing it with its header page captured —
/// `.rdata`'s characteristics flipped when `altered` — and `.data` captured
/// holding [`COOKIE`]. Returns the dump's path and the module's base.
fn fixture(altered: bool) -> (std::path::PathBuf, u64) {
    let base = Fixture::x64().image_base;
    let config = build_load_config_blob(
        true,
        &LoadConfig {
            size: LOAD_CONFIG_64_THROUGH_GUARD_FLAGS,
            security_cookie: base + 0x3010,
            se_handler_table: (0, 0),
            guard_cf_check_function_pointer: 0,
            guard_cf_function_table: (0, 0),
            guard_flags: 0,
        },
    );
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x100]))
        .load_config(&config)
        .section(Section::data(vec![0x44; 0x200]))
        .build();
    let dir = std::env::temp_dir().join(format!(
        "rdex-cookie-layout-{}-{altered}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cookie_fixture.dll");
    std::fs::write(&path, &file).unwrap();
    let image = PeImage::load_at(&file, base).unwrap();
    let mut bytes = vec![0u8; 0x5000];
    image.as_memory().read(base, &mut bytes).unwrap();
    let mut header = bytes[..0x1000].to_vec();
    if altered {
        let e_lfanew = u32::from_le_bytes(header[0x3c..0x40].try_into().unwrap()) as usize;
        let optional_size =
            u16::from_le_bytes(header[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
        header[e_lfanew + 24 + optional_size + 40 + 36] ^= 0x40;
    }
    let mut data = bytes[0x3000..0x4000].to_vec();
    data[0x10..0x18].copy_from_slice(&COOKIE.to_le_bytes());
    let dump = synth_dump::Dump {
        modules: vec![synth_dump::Module {
            path: path.to_string_lossy().into_owned(),
            base,
            size_of_image: 0x5000,
            time_date_stamp: image.time_date_stamp(),
            rsds: None,
        }],
        memory: vec![(base, header), (base + 0x3000, data)],
        ..Default::default()
    };
    (dump.write(&dir, "cookie_fixture.dmp"), base)
}

fn cookie_read(altered: bool) -> Result<(u64, u64), String> {
    let (path, base) = fixture(altered);
    let answer = {
        let loader = MinidumpLoader::load(&path)
            .map(|loader| loader.with_disk_images(crate::disk_image::DiskImageOptions::searching()))
            .unwrap();
        let memory = DumpWithDiskImages::new(&loader);
        let never = Checkpoint::never();
        let source = LoaderSource::new(&loader, &memory, base, None, &never);
        source.cookie_of_module_at(base + 0x1004)
    };
    // The fixture's directory, removed once the dump and the file are
    // closed (review 2a1 B M5: every run left two behind under the temp
    // directory).
    if let Some(dir) = path.parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
    answer
}

/// The control: the file's layout is the captured one, its load config names
/// the cookie, and the cookie is the captured value.
#[test]
fn the_cookie_is_read_from_captured_bytes_through_a_file_whose_layout_holds() {
    let base = Fixture::x64().image_base;
    assert_eq!(cookie_read(false), Ok((base, COOKIE)));
}

/// D2: a file whose section table differs from the captured one does not say
/// where the cookie is: the read is refused, by `PE0262`.
#[test]
fn the_cookie_is_not_located_through_a_file_whose_section_table_differs() {
    let answer = cookie_read(true);
    assert!(
        matches!(&answer, Err(why) if why.contains("PE0262")),
        "{answer:?}"
    );
}
