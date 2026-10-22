//! Task K3h: the work meter sees every read and decode of the data map.
//!
//! The meter (`crate::work_meter`) is only as good as the reads that go
//! through it: a reader that takes an image's bytes or decodes an
//! instruction directly does work the `data_map` fuzz oracle cannot count.
//! So the sources are read here, and a direct read is red by file and line.

use std::path::{Path, PathBuf};

use super::*;
use crate::function_map::test_image::{self, CODE, RDATA};

/// The data map's own sources, the code scan it runs and the sandbox its
/// certificates run in (`sandbox.rs`, moved out of `data_map` by task R22
/// S1), without tests.
fn metered_sources() -> Vec<(String, String)> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut paths: Vec<PathBuf> = vec![
        src.join("data_map.rs"),
        src.join("rtti/code_scan.rs"),
        src.join("sandbox.rs"),
    ];
    for entry in std::fs::read_dir(src.join("data_map")).expect("src/data_map") {
        let path = entry.expect("an entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("rs")
            && path.file_name().and_then(|n| n.to_str()) != Some("tests.rs")
        {
            paths.push(path);
        }
    }
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path).expect("a source file");
            // The code before the file's own test module, comments dropped.
            let code: Vec<&str> = text
                .lines()
                .take_while(|l| l.trim() != "#[cfg(test)]" && !l.starts_with("mod tests"))
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect();
            let name = path
                .strip_prefix(&src)
                .expect("under src")
                .to_string_lossy()
                .replace('\\', "/");
            (name, code.join("\n"))
        })
        .collect()
}

/// Every place `code` reads image bytes or decodes without the meter.
fn unmetered(code: &str) -> Vec<String> {
    // Whitespace dropped, so a call rustfmt broke over lines is one token run.
    let squeezed: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let mut found = Vec::new();
    for reader in [
        "get(",
        "read_u16(",
        "read_u32(",
        "read_u64(",
        "read_array",
        "extents(",
        "view_at(",
        "stretch_at(",
        "stretches(",
        "runs(",
        "to_flat(",
    ] {
        let direct = format!(".image().{reader}");
        if squeezed.contains(&direct) {
            found.push(format!("a direct `{direct}`"));
        }
    }
    for (decode, metered) in [
        (".decode_out(", "work_meter::decode_out("),
        (".decode()", "work_meter::decode("),
    ] {
        let all = squeezed.matches(decode).count();
        if all > 0 {
            found.push(format!("{all} direct `{decode}` (use `{metered}`)"));
        }
    }
    // A dump read is charged on the line before it.
    let lines: Vec<&str> = code.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if line.contains(".dump().read(") {
            let before = &lines[i.saturating_sub(2)..i];
            if !before.iter().any(|l| l.contains("work_meter::read(")) {
                found.push(format!("a dump read not charged: `{}`", line.trim()));
            }
        }
    }
    found
}

#[test]
fn every_image_read_and_decode_in_the_data_map_is_metered() {
    let sources = metered_sources();
    assert!(
        sources.len() >= 9,
        "only {} sources were read: the walk is not reading src/data_map",
        sources.len()
    );
    let mut offenders = Vec::new();
    let mut metered = 0usize;
    for (name, code) in &sources {
        metered += code.matches("work_meter::").count();
        for what in unmetered(code) {
            offenders.push(format!("{name}: {what}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "the data map reads or decodes past the work meter, so the data_map fuzz oracle cannot count that work:\n{}",
        offenders.join("\n")
    );
    assert!(
        metered >= 20,
        "{metered} metered calls: the sources were not the data map's"
    );
    let sandbox = sources
        .iter()
        .find(|(name, _)| name == "sandbox.rs")
        .expect("the certificate sandbox's source");
    assert!(
        sandbox.1.contains("work_meter::emulated(1)"),
        "the certificate sandbox's code hook charges each instruction it runs"
    );
}

#[test]
fn the_detector_names_a_direct_read_a_direct_decode_and_an_uncharged_dump_read() {
    assert_eq!(
        unmetered("let b = image\n    .image()\n    .get(0..4);").len(),
        1
    );
    assert_eq!(unmetered("let w = image.image().read_u32(8);").len(), 1);
    assert!(unmetered("let b = crate::work_meter::image(image).get(0..4);").is_empty());
    assert_eq!(unmetered("decoder.decode_out(&mut i);").len(), 1);
    assert_eq!(unmetered("let j = decoder.decode();").len(), 1);
    assert!(unmetered("crate::work_meter::decode_out(&mut d, &mut i);").is_empty());
    assert_eq!(unmetered("self.memory.dump().read(va, buf)").len(), 1);
    assert!(
        unmetered("crate::work_meter::read(buf.len());\nself.memory.dump().read(va, buf)")
            .is_empty()
    );
}

/// The meter counts a real build: the bytes the map reads and the
/// instructions it decodes on an image laid by hand, nothing outside a
/// measure.
#[test]
fn a_map_build_is_counted_by_the_meter() {
    let mut code = vec![0x90u8; 0x40];
    code.push(0xC3);
    let mut rdata = vec![0u8; 0x100];
    rdata[0..6].copy_from_slice(b"hello\0");
    let file = test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[],
        0x1000,
    );
    let image = PeImage::load(&file).expect("the image loads");
    let parsed = ParsedImage::new(&image);
    let (map, work) = crate::work_meter::measure(|| {
        data_map(&parsed, &DataMapInputs::new(), &DataMapOptions::new())
    });
    assert!(map.is_ok());
    assert!(
        work.decoded >= 0x40,
        "the code scan decodes every nop: {work:?}"
    );
    let (_, outside) = crate::work_meter::measure(|| ());
    assert_eq!(outside, crate::work_meter::Work::default());
}
