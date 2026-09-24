//! The local symbol store the host oracles measure against (task HOS).
//!
//! # Where it is
//!
//! `RDEX_SYMBOL_STORE`, `;`-separated roots, when it is set; otherwise
//! [`DEFAULT_ROOTS`], in order. Each root is laid out as `symstore` and
//! `symchk` lay one out: `name.pdb\<GUID><age>\name.pdb`, and a PDB is found
//! only when its GUID and age are the image's, so a stale one is never
//! compared.
//!
//! `D:\remu64-symbols` is the project's own store: every PDB in
//! [`GATE_PDBS`], fetched from the Microsoft public symbol server, and
//! nothing else, so it can be deleted and fetched again from this file. It
//! is on `D:` because this host's `C:` is short of space (1.1 to 12 GB free
//! in September 2026), and it is outside every repository and every task's
//! scratch directory, because a store that lived in a scratch directory
//! (`D:\w6t11btmp\sym`, task 11b) was deleted with it and the x86 leg of
//! `function_map_host_oracle.rs` then read zero for want of PDBs. The fetch,
//! with `TEMP` and `TMP` on `D:` too, for each module a leg names:
//!
//! ```text
//! symchk C:\Windows\SysWOW64\kernelbase.dll /s srv*D:\remu64-symbols*https://msdl.microsoft.com/download/symbols
//! ```
//!
//! `C:\Symbols` is the host's older store, kept as a second root: it holds
//! most of the same PDBs and other ones besides.
//!
//! # What the gate needs from it
//!
//! [`GATE_PDBS`] is the list of PDB names the strict legs compare. `cargo
//! xtask gate` reads it from this file at its pre-flight and refuses to
//! start, naming every PDB no root holds, rather than letting a leg find out
//! twenty minutes in. The pre-flight checks the name only; the GUID and age
//! are checked here, by the legs, which fail by name under their strict
//! variable when a module they need was not compared.

#![allow(dead_code)]

use std::path::PathBuf;

/// The roots searched when `RDEX_SYMBOL_STORE` is not set, in order.
pub const DEFAULT_ROOTS: &[&str] = &["D:\\remu64-symbols", "C:\\Symbols"];

/// Every PDB name (as the image's `RSDS` record spells it) a strict host
/// oracle compares against: the x64 fitted leg, the `SysWOW64` leg and the
/// held-out leg of `function_map_host_oracle.rs`, the corpus of
/// `pe_seh_host_oracle.rs`, and the COM and recall legs of
/// `pointer_tables_host_oracle.rs`. `cargo xtask gate`'s pre-flight parses
/// this list, one string literal per line; keep it that shape.
pub const GATE_PDBS: &[&str] = &[
    "ntdll.pdb",
    "kernelbase.pdb",
    "kernel32.pdb",
    "combase.pdb",
    "ucrtbase.pdb",
    "wintrust.pdb",
    "advapi32.pdb",
    "user32.pdb",
    "wntdll.pdb",
    "wkernelbase.pdb",
    "wkernel32.pdb",
    "wuser32.pdb",
    "ntkrnlmp.pdb",
    "win32kbase_rs.pdb",
    "tpm.pdb",
    "tcblaunch.pdb",
    "wow64cpu.pdb",
    "mscories.pdb",
    "ole32.pdb",
    "WindowsCodecs.pdb",
    "ExplorerFrame.pdb",
    "twinapi.appcore.pdb",
    "msctf.pdb",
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
