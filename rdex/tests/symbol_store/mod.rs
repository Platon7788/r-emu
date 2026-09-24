//! The local symbol store the host oracles measure against (task HOS).
//!
//! # Where it is
//!
//! `RDEX_SYMBOL_STORE`, `;`-separated roots, when it is set; otherwise
//! [`DEFAULT_ROOTS`], in order. Each root is laid out as `symstore` and
//! `symchk` lay one out: `name.pdb\<GUID><age>\name.pdb`, and a PDB is found
//! only when its GUID and age are the image's, so a stale one is never
//! compared and a PDB of another build cannot stand in for the right one.
//!
//! `D:\remu64-symbols` is the project's own store: the PDB of every image in
//! [`GATE_IMAGES`], fetched from the Microsoft public symbol server, and the
//! `pingme.txt` `symsrv` writes at the root of any store it creates —
//! nothing else, so it can be deleted and rebuilt from this list. It is on
//! `D:` because this host's `C:` is short of space (1.1 to 12 GB free in
//! September 2026), and it is outside every repository and every task's
//! scratch directory, because a store that lived in a scratch directory
//! (`D:\w6t11btmp\sym`, task 11b) was deleted with it and the x86 leg of
//! `function_map_host_oracle.rs` then read zero for want of PDBs.
//!
//! # Rebuilding it
//!
//! A monthly Windows update replaces the images, and with them every GUID;
//! the store then needs the new PDBs. With `TEMP` and `TMP` on `D:`, run for
//! **each** path in [`GATE_IMAGES`] (Git Bash, the list pasted in):
//!
//! ```text
//! for image in <GATE_IMAGES>; do
//!   symchk "$image" /s 'srv*D:\remu64-symbols*https://msdl.microsoft.com/download/symbols'
//! done
//! ```
//!
//! `cargo xtask gate`'s pre-flight refuses a store that lacks one and prints
//! that command for each image it names.
//!
//! `C:\Symbols` is the host's older store, kept as a second root: it holds
//! most of the x64 PDBs and other ones besides.
//!
//! # What the gate checks
//!
//! [`GATE_IMAGES`] is every image a strict PDB leg compares, keyed by the
//! **image**, because the image decides the PDB: its `RSDS` record names the
//! file, the GUID and the age. Two images can name one file with different
//! keys (`System32\combase.dll` and `SysWOW64\combase.dll` are both
//! `combase.pdb`), which is why a list of PDB names could not say whether the
//! store was complete. The pre-flight parses this list, reads each image's
//! `RSDS` record and checks the exact `root\name\<GUID><age>\name` exists,
//! naming every image it does not find at once. The legs check the same
//! key, and fail by name under their strict variable when a module they
//! need was not compared.

#![allow(dead_code)]

use std::path::PathBuf;

/// The roots searched when `RDEX_SYMBOL_STORE` is not set, in order.
pub const DEFAULT_ROOTS: &[&str] = &["D:\\remu64-symbols", "C:\\Symbols"];

/// The x64 reference modules: `System32` DLLs the census already samples,
/// plus `kernelbase.dll` and `user32.dll` (which joined the sample with the
/// function-map oracle). The fitted leg, the RTTI data-symbol leg of
/// `function_map_host_oracle.rs` and the SEH corpus of
/// `pe_seh_host_oracle.rs` all read this one list.
pub const X64_REFERENCE_MODULES: &[&str] = &[
    "C:\\Windows\\System32\\ntdll.dll",
    "C:\\Windows\\System32\\kernelbase.dll",
    "C:\\Windows\\System32\\kernel32.dll",
    "C:\\Windows\\System32\\combase.dll",
    "C:\\Windows\\System32\\ucrtbase.dll",
    "C:\\Windows\\System32\\wintrust.dll",
    "C:\\Windows\\System32\\advapi32.dll",
    "C:\\Windows\\System32\\user32.dll",
];

/// The images the two PDB legs of `pointer_tables_host_oracle.rs` (COM and
/// jump-table recall) compare; that file pins its own lists to this one.
pub const POINTER_TABLES_MODULES: &[&str] = &[
    "C:\\Windows\\System32\\combase.dll",
    "C:\\Windows\\System32\\ole32.dll",
    "C:\\Windows\\System32\\WindowsCodecs.dll",
    "C:\\Windows\\System32\\ExplorerFrame.dll",
    "C:\\Windows\\System32\\twinapi.appcore.dll",
    "C:\\Windows\\System32\\msctf.dll",
    "C:\\Windows\\System32\\user32.dll",
    "C:\\Windows\\System32\\ntdll.dll",
    "C:\\Windows\\System32\\kernelbase.dll",
    "C:\\Windows\\System32\\ucrtbase.dll",
];

/// Every image whose PDB a strict host oracle compares against: the union of
/// the legs' lists (`X64_REFERENCE_MODULES`, `function_map_host_oracle.rs`'s
/// `WOW64_MODULES` and `HELD_OUT_MODULES`, `POINTER_TABLES_MODULES`), each
/// once. `cargo xtask gate`'s pre-flight parses this list, one string
/// literal per line; keep it that shape. A test in
/// `function_map_host_oracle.rs` holds it equal to that union both ways: a
/// leg's module missing here, or an entry here no leg reads, is red.
pub const GATE_IMAGES: &[&str] = &[
    "C:\\Windows\\System32\\ntdll.dll",
    "C:\\Windows\\System32\\kernelbase.dll",
    "C:\\Windows\\System32\\kernel32.dll",
    "C:\\Windows\\System32\\combase.dll",
    "C:\\Windows\\System32\\ucrtbase.dll",
    "C:\\Windows\\System32\\wintrust.dll",
    "C:\\Windows\\System32\\advapi32.dll",
    "C:\\Windows\\System32\\user32.dll",
    "C:\\Windows\\SysWOW64\\ntdll.dll",
    "C:\\Windows\\SysWOW64\\kernelbase.dll",
    "C:\\Windows\\SysWOW64\\kernel32.dll",
    "C:\\Windows\\SysWOW64\\combase.dll",
    "C:\\Windows\\SysWOW64\\ucrtbase.dll",
    "C:\\Windows\\SysWOW64\\user32.dll",
    "C:\\Windows\\System32\\ntoskrnl.exe",
    "C:\\Windows\\System32\\win32kbase_rs.sys",
    "C:\\Windows\\System32\\drivers\\tpm.sys",
    "C:\\Windows\\System32\\tcblaunch.exe",
    "C:\\Windows\\System32\\wow64cpu.dll",
    "C:\\Windows\\System32\\mscories.dll",
    "C:\\Windows\\System32\\ole32.dll",
    "C:\\Windows\\System32\\WindowsCodecs.dll",
    "C:\\Windows\\System32\\ExplorerFrame.dll",
    "C:\\Windows\\System32\\twinapi.appcore.dll",
    "C:\\Windows\\System32\\msctf.dll",
];

/// The roots this run searches: `RDEX_SYMBOL_STORE` when set, else
/// [`DEFAULT_ROOTS`].
pub fn roots() -> Vec<PathBuf> {
    match std::env::var("RDEX_SYMBOL_STORE") {
        Ok(value) => value
            .split(';')
            .map(str::trim)
            .filter(|root| !root.is_empty())
            .map(PathBuf::from)
            .collect(),
        Err(_) => DEFAULT_ROOTS.iter().map(PathBuf::from).collect(),
    }
}

/// The name the image's `RSDS` record gives its PDB, and the store key
/// (`<GUID><age>`, uppercase hex, the age without padding).
pub fn pdb_key(image: &rdex::pe_image::PeImage) -> Result<(String, String), String> {
    use rdex::pe_debug::{DebugPayload, read_pe_debug_directory};
    let entries = read_pe_debug_directory(image).map_err(|e| format!("{e:#}"))?;
    let info = entries
        .iter()
        .find_map(|e| match &e.payload {
            DebugPayload::CodeView(info) => Some(info.clone()),
            _ => None,
        })
        .ok_or("the image has no RSDS record")?;
    let name = info
        .filename
        .rsplit(['\\', '/'])
        .next()
        .filter(|n| !n.is_empty())
        .ok_or("the RSDS record names no file")?
        .to_string();
    let g = info.guid;
    let word = |at: usize| u32::from_le_bytes([g[at], g[at + 1], g[at + 2], g[at + 3]]);
    let half = |at: usize| u16::from_le_bytes([g[at], g[at + 1]]);
    let key = format!(
        "{:08X}{:04X}{:04X}{}{:X}",
        word(0),
        half(4),
        half(6),
        g[8..]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>(),
        info.age
    );
    Ok((name, key))
}

/// The PDB `image`'s `RSDS` record names, in the first root that holds it
/// with the image's GUID and age.
pub fn store_pdb(image: &rdex::pe_image::PeImage) -> Result<PathBuf, String> {
    let (name, key) = pdb_key(image)?;
    let roots = roots();
    roots
        .iter()
        .map(|root| root.join(&name).join(&key).join(&name))
        .find(|path| path.is_file())
        .ok_or_else(|| format!("{name} ({key}) is not in the symbol store {roots:?}"))
}
