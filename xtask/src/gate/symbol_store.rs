//! The pre-flight's symbol store: the PDBs the host oracles need, found by
//! the key each image's own debug record names.

use crate::gate::preflight::HostFacts;
use std::path::Path;

/// The file that says which images the strict PDB legs compare and where
/// the store is looked for (task HOS). Compiled in, so the pre-flight and
/// the legs read one list.
const SYMBOL_STORE_SOURCE: &str = include_str!("../../../rdex/tests/symbol_store/mod.rs");

/// The Microsoft public symbol server, the only one the store is fetched
/// from.
const SYMBOL_SERVER: &str = "https://msdl.microsoft.com/download/symbols";

/// The string literals of `pub const {name}: &[&str] = &[ ... ];` in
/// `source`, one per line, with `\\` read as `\`. Empty when the constant is
/// not there — which `the_symbol_store_lists_are_read_from_their_file`
/// refuses.
fn const_string_list(source: &str, name: &str) -> Vec<String> {
    let header = format!("pub const {name}: &[&str] = &[");
    let Some(start) = source.find(&header) else {
        return Vec::new();
    };
    let body = &source[start + header.len()..];
    let body = &body[..body.find("];").unwrap_or(body.len())];
    body.split('"')
        .skip(1)
        .step_by(2)
        .map(|literal| literal.replace("\\\\", "\\"))
        .collect()
}

/// `RDEX_SYMBOL_STORE`'s `;`-separated roots when it is set, else the
/// `DEFAULT_ROOTS` of `rdex/tests/symbol_store/mod.rs` — the rule the legs
/// use.
pub(crate) fn symbol_store_roots() -> Vec<String> {
    match std::env::var("RDEX_SYMBOL_STORE") {
        Ok(value) => value
            .split(';')
            .map(str::trim)
            .filter(|root| !root.is_empty())
            .map(str::to_string)
            .collect(),
        Err(_) => const_string_list(SYMBOL_STORE_SOURCE, "DEFAULT_ROOTS"),
    }
}

/// The PDB file name and the store key (`<GUID><age>`, uppercase hex, the
/// age unpadded — `symstore`'s spelling, and `symbol_store::pdb_key`'s) the
/// image's CodeView `RSDS` debug record names. Plain byte parsing of the PE
/// headers, the section table and the debug directory: xtask has no
/// dependencies, and this is all of the format the question needs.
fn rsds_key(image: &[u8]) -> Result<(String, String), String> {
    let u16_at = |at: usize| {
        image
            .get(at..at.saturating_add(2))
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .ok_or_else(|| format!("truncated at {at:#x}"))
    };
    let u32_at = |at: usize| {
        image
            .get(at..at.saturating_add(4))
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| format!("truncated at {at:#x}"))
    };
    if image.get(..2) != Some(b"MZ") {
        return Err("no MZ header".into());
    }
    let pe = u32_at(0x3C)? as usize;
    if image.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0") {
        return Err("no PE signature".into());
    }
    let sections = u16_at(pe + 6)? as usize;
    let optional_size = u16_at(pe + 20)? as usize;
    let optional = pe + 24;
    // Where the data directories start inside the optional header, and where
    // `NumberOfRvaAndSizes` is (fix round 2: a short optional header, or one
    // declaring fewer than seven directories, has no debug entry, and the
    // bytes past it are the section table).
    let (directories_at, count_at) = match u16_at(optional)? {
        0x10B => (96, 92),
        0x20B => (112, 108),
        magic => return Err(format!("optional header magic {magic:#x}")),
    };
    const DEBUG: usize = 6;
    let debug_entry_end = directories_at + (DEBUG + 1) * 8;
    if optional_size < debug_entry_end || (u32_at(optional + count_at)? as usize) <= DEBUG {
        return Err("no debug directory entry".into());
    }
    let entry = optional + directories_at + DEBUG * 8;
    let (debug_rva, debug_size) = (u32_at(entry)?, u32_at(entry + 4)?);
    if debug_rva == 0 {
        return Err("no debug directory".into());
    }
    let table = optional + optional_size;
    let file_offset = |rva: u32| -> Result<usize, String> {
        for index in 0..sections {
            let header = table + index * 40;
            let virtual_size = u32_at(header + 8)?;
            let virtual_address = u32_at(header + 12)?;
            let raw_size = u32_at(header + 16)?;
            let raw_pointer = u32_at(header + 20)?;
            let span = virtual_size.max(raw_size);
            if rva >= virtual_address && rva - virtual_address < span {
                // Fix round 2: a crafted `PointerToRawData` near `u32::MAX`
                // must be a named refusal, not an overflow panic.
                return raw_pointer
                    .checked_add(rva - virtual_address)
                    .map(|offset| offset as usize)
                    .ok_or_else(|| "section offset overflows".to_string());
            }
        }
        Err(format!("RVA {rva:#x} is in no section"))
    };
    let debug = file_offset(debug_rva)?;
    for entry in 0..(debug_size as usize / 28) {
        let at = debug.saturating_add(entry * 28);
        if u32_at(at.saturating_add(12))? != 2 {
            continue; // not IMAGE_DEBUG_TYPE_CODEVIEW
        }
        let size = u32_at(at.saturating_add(16))? as usize;
        let record = u32_at(at.saturating_add(24))? as usize;
        let bytes = image
            .get(record..record.saturating_add(size))
            .ok_or("the CodeView record is past the end of the file")?;
        if bytes.len() < 25 || &bytes[..4] != b"RSDS" {
            continue;
        }
        let g = &bytes[4..20];
        let age = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let path = &bytes[24..];
        let path = &path[..path.iter().position(|&b| b == 0).unwrap_or(path.len())];
        let path = String::from_utf8_lossy(path);
        let name = path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or_default()
            .to_string();
        if name.is_empty() {
            return Err("the RSDS record names no file".into());
        }
        let key = format!(
            "{:08X}{:04X}{:04X}{}{age:X}",
            u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
            u16::from_le_bytes([g[4], g[5]]),
            u16::from_le_bytes([g[6], g[7]]),
            g[8..]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>()
        );
        return Ok((name, key));
    }
    Err("no RSDS record in the debug directory".into())
}

/// The pre-flight's line about the store when it passed: how many images'
/// PDBs were verified by their exact key, and in which roots (task HOS fix
/// round 1) — so a log says which store the PDB legs measured against.
pub(crate) fn symbol_store_pass_line(facts: &HostFacts) -> String {
    format!(
        "symbol store: the PDBs of {} image(s) verified by name, GUID and age in {}",
        facts.verified_pdbs,
        facts.symbol_roots.join("; ")
    )
}

/// What [`check_gate_pdbs`] found: the images whose PDB is held by its exact
/// key, one line per image whose PDB is not (with the command that fetches
/// it), and one line per image whose key could not be read at all — counted
/// apart, because "the store lacks it" is not what a missing or malformed
/// image means (fix round 2).
#[derive(Debug, Default)]
pub(crate) struct StoreCheck {
    pub(crate) verified: usize,
    pub(crate) missing: Vec<String>,
    pub(crate) unreadable: Vec<String>,
}

/// Every image of `GATE_IMAGES` checked against `roots`. The fetch command
/// on a missing line names the first root searched as the downstream store
/// (fix round 2: it named `D:\remu64-symbols` whatever `RDEX_SYMBOL_STORE`
/// said), or the default store when there is no root at all.
pub(crate) fn check_gate_pdbs(roots: &[String]) -> StoreCheck {
    let mut check = StoreCheck::default();
    let downstream = roots.first().map_or("D:\\remu64-symbols", String::as_str);
    for image in const_string_list(SYMBOL_STORE_SOURCE, "GATE_IMAGES") {
        let key = std::fs::read(&image)
            .map_err(|e| format!("cannot be read: {e}"))
            .and_then(|bytes| rsds_key(&bytes));
        match key {
            Ok((name, key)) => {
                let held = roots
                    .iter()
                    .any(|root| Path::new(root).join(&name).join(&key).join(&name).is_file());
                if held {
                    check.verified += 1;
                } else {
                    check.missing.push(format!(
                        "{image} needs {name}\\{key} — symchk \"{image}\" /s \"srv*{downstream}*{SYMBOL_SERVER}\""
                    ));
                }
            }
            Err(why) => check.unreadable.push(format!("{image}: {why}")),
        }
    }
    check
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::preflight::preflight;
    use crate::test_support::CAPABLE;

    /// Task HOS: the pre-flight's lists are parsed out of
    /// `rdex/tests/symbol_store/mod.rs`, so a reshaped constant would make
    /// them empty and the check vacuous — an instrument that cannot fail.
    /// Held here: both lists are read, the defaults name the project's store
    /// on `D:`, and every entry is an image under `C:\Windows`, the SysWOW64
    /// twins among them.
    #[test]
    fn the_symbol_store_lists_are_read_from_their_file() {
        let roots = const_string_list(SYMBOL_STORE_SOURCE, "DEFAULT_ROOTS");
        assert_eq!(roots, vec!["D:\\remu64-symbols", "C:\\Symbols"]);
        let images = const_string_list(SYMBOL_STORE_SOURCE, "GATE_IMAGES");
        assert!(images.len() >= 20, "{images:?}");
        assert!(
            images.iter().all(|p| p.starts_with("C:\\Windows\\")),
            "{images:?}"
        );
        assert!(
            images.contains(&"C:\\Windows\\SysWOW64\\combase.dll".to_string()),
            "{images:?}"
        );
        let check = check_gate_pdbs(&[]);
        let (verified, missing) = (check.verified, check.missing);
        assert_eq!((verified, missing.len()), (0, images.len()), "{missing:?}");
    }

    /// Task HOS fix round 1, the defect the review found: `System32` and
    /// `SysWOW64` `combase.dll` both name `combase.pdb`, with different keys,
    /// and a pre-flight that looked for the name alone passed a store holding
    /// only the x64 one (measured red on 9a74c52: its `missing_gate_pdbs`
    /// did not name combase). Here a store with exactly the x64 key is built
    /// from the image's own record, and the SysWOW64 twin is named with its
    /// key while the x64 one is verified.
    #[cfg(windows)]
    #[test]
    fn a_store_with_only_the_x64_combase_key_is_refused_naming_the_syswow64_twin() {
        let x64 = std::fs::read("C:\\Windows\\System32\\combase.dll").unwrap();
        let x86 = std::fs::read("C:\\Windows\\SysWOW64\\combase.dll").unwrap();
        let (name, key) = rsds_key(&x64).unwrap();
        let (x86_name, x86_key) = rsds_key(&x86).unwrap();
        assert_eq!(
            (name.as_str(), x86_name.as_str()),
            ("combase.pdb", "combase.pdb")
        );
        assert_ne!(key, x86_key, "the twins' keys are the point of this test");
        let root = std::env::temp_dir().join(format!("xtask-hos-store-{}", std::process::id()));
        let dir = root.join(&name).join(&key);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(&name), b"").unwrap();
        let check = check_gate_pdbs(&[root.display().to_string()]);
        let (verified, missing) = (check.verified, check.missing);
        assert!(check.unreadable.is_empty(), "{:?}", check.unreadable);
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(verified, 1, "{missing:?}");
        let twin = format!("C:\\Windows\\SysWOW64\\combase.dll needs combase.pdb\\{x86_key}");
        assert!(
            missing.iter().any(|line| line.starts_with(&twin)),
            "{twin}\n{missing:#?}"
        );
        assert!(
            !missing
                .iter()
                .any(|line| line.starts_with("C:\\Windows\\System32\\combase.dll")),
            "{missing:#?}"
        );
        let err = preflight(HostFacts {
            missing_pdbs: missing,
            symbol_roots: vec![root.display().to_string()],
            ..CAPABLE
        })
        .expect_err("a store without the SysWOW64 combase key must be refused");
        assert!(err.contains(&twin), "{err}");
    }

    /// A PE32+ image cut to what `rsds_key` reads (fix round 2): one section
    /// at RVA 0x1000 whose `PointerToRawData` is `raw_pointer`, an optional
    /// header of `optional_size` bytes declaring `rva_count` data
    /// directories, and the debug entry (index 6) at RVA 0x1010, 28 bytes.
    fn crafted_pe(optional_size: u16, rva_count: u32, raw_pointer: u32) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[..2].copy_from_slice(b"MZ");
        b[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        b[coff + 16..coff + 18].copy_from_slice(&optional_size.to_le_bytes());
        let optional = coff + 20;
        b[optional..optional + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        b[optional + 108..optional + 112].copy_from_slice(&rva_count.to_le_bytes());
        let debug = optional + 112 + 6 * 8;
        b[debug..debug + 4].copy_from_slice(&0x1010u32.to_le_bytes());
        b[debug + 4..debug + 8].copy_from_slice(&28u32.to_le_bytes());
        let section = optional + usize::from(optional_size);
        b[section + 8..section + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        b[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        b[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        b[section + 20..section + 24].copy_from_slice(&raw_pointer.to_le_bytes());
        b
    }

    /// The control: a well-formed crafted header parses as far as the debug
    /// directory, which holds no CodeView entry.
    #[test]
    fn a_crafted_header_is_read_as_far_as_its_debug_directory() {
        assert_eq!(
            rsds_key(&crafted_pe(240, 16, 0x200)),
            Err("no RSDS record in the debug directory".to_string())
        );
    }

    /// Fix round 2: a `PointerToRawData` near `u32::MAX` is a named refusal,
    /// never an overflow panic in a dev-profile pre-flight.
    #[test]
    fn a_section_offset_that_overflows_is_refused_by_name() {
        assert_eq!(
            rsds_key(&crafted_pe(240, 16, 0xFFFF_FFF8)),
            Err("section offset overflows".to_string())
        );
    }

    /// Fix round 2: an optional header too short to hold the debug entry, or
    /// declaring six data directories or fewer, has no debug directory — its
    /// bytes past the end are the section table, never read as one.
    #[test]
    fn a_header_without_a_debug_entry_is_refused_by_name() {
        for (optional_size, rva_count) in [(112u16, 16u32), (167, 16), (240, 6), (240, 0)] {
            assert_eq!(
                rsds_key(&crafted_pe(optional_size, rva_count, 0x200)),
                Err("no debug directory entry".to_string()),
                "SizeOfOptionalHeader {optional_size}, NumberOfRvaAndSizes {rva_count}"
            );
        }
    }

    /// Fix round 2: the fetch command names the first root searched, not the
    /// default store, when `RDEX_SYMBOL_STORE` names another.
    #[cfg(windows)]
    #[test]
    fn the_fetch_command_names_the_first_root_searched() {
        let check = check_gate_pdbs(&["E:\\elsewhere".to_string(), "C:\\Symbols".to_string()]);
        assert!(!check.missing.is_empty());
        assert!(
            check
                .missing
                .iter()
                .all(|line| line.contains("\"srv*E:\\elsewhere*https://msdl.microsoft.com")),
            "{:#?}",
            check.missing
        );
    }

    /// The pre-flight reads the `RSDS` record the way `symstore` spells the
    /// key: `SysWOW64\ntdll.dll` names `wntdll.pdb`, and the key is 32 hex
    /// digits of GUID and the age.
    #[cfg(windows)]
    #[test]
    fn the_rsds_record_is_read_as_symstore_spells_it() {
        let (name, key) =
            rsds_key(&std::fs::read("C:\\Windows\\SysWOW64\\ntdll.dll").unwrap()).unwrap();
        assert_eq!(name, "wntdll.pdb");
        assert!(key.len() > 32, "{key}");
        assert!(
            key.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()),
            "{key}"
        );
        assert!(rsds_key(b"not a PE").is_err());
    }

    /// The pass line names the roots it verified (fix round 1).
    #[test]
    fn the_store_pass_line_names_its_roots() {
        let line = symbol_store_pass_line(&HostFacts {
            verified_pdbs: 25,
            symbol_roots: vec!["D:\\remu64-symbols".into(), "C:\\Symbols".into()],
            ..CAPABLE
        });
        assert_eq!(
            line,
            "symbol store: the PDBs of 25 image(s) verified by name, GUID and age in D:\\remu64-symbols; C:\\Symbols"
        );
    }
}
