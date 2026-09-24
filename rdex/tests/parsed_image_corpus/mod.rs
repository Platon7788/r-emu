//! The shipped images `parsed_image_host_oracle.rs` and `old_doors_digest.rs`
//! compare (task R1): the `pe_seeds` oracle's seven, the `pointer_tables`
//! oracle's, the four VectRE's request names (kernelbase, ntdll, shell32,
//! mshtml), the `function_map` oracle's held-out images, and one PE32 —
//! 25 `System32` paths and 1 `SysWOW64` path.

/// The corpus, by path.
pub const CORPUS: &[&str] = &[
    // pe_seeds_host_oracle.rs REFERENCE_MODULES
    "C:\\Windows\\System32\\wintrust.dll",
    "C:\\Windows\\System32\\netapi32.dll",
    "C:\\Windows\\System32\\winhttp.dll",
    "C:\\Windows\\System32\\esent.dll",
    "C:\\Windows\\System32\\shlwapi.dll",
    "C:\\Windows\\System32\\dbghelp.dll",
    "C:\\Windows\\System32\\appverifUI.dll",
    // pointer_tables_host_oracle.rs
    "C:\\Windows\\System32\\combase.dll",
    "C:\\Windows\\System32\\ole32.dll",
    "C:\\Windows\\System32\\WindowsCodecs.dll",
    "C:\\Windows\\System32\\ExplorerFrame.dll",
    "C:\\Windows\\System32\\twinapi.appcore.dll",
    "C:\\Windows\\System32\\msctf.dll",
    "C:\\Windows\\System32\\user32.dll",
    "C:\\Windows\\System32\\ucrtbase.dll",
    // VectRE's request (kernelbase, ntdll, shell32, mshtml)
    "C:\\Windows\\System32\\kernelbase.dll",
    "C:\\Windows\\System32\\ntdll.dll",
    "C:\\Windows\\System32\\shell32.dll",
    "C:\\Windows\\System32\\mshtml.dll",
    // function_map_host_oracle.rs HELD_OUT_MODULES
    "C:\\Windows\\System32\\ntoskrnl.exe",
    "C:\\Windows\\System32\\win32kbase_rs.sys",
    "C:\\Windows\\System32\\drivers\\tpm.sys",
    "C:\\Windows\\System32\\tcblaunch.exe",
    "C:\\Windows\\System32\\wow64cpu.dll",
    "C:\\Windows\\System32\\mscories.dll",
    // PE32
    "C:\\Windows\\SysWOW64\\kernel32.dll",
];

/// Images of [`CORPUS`] a host may lack, as in `pe_seeds_host_oracle.rs`.
#[allow(dead_code)] // read by the oracle, not by the digest
pub const OPTIONAL: &[&str] = &["appverifUI.dll"];
