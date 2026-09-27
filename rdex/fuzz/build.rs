//! Links `sancov_sections.c` on Windows MSVC: the coverage section bounds
//! the MSVC linker does not synthesise (see that file).

fn main() {
    println!("cargo:rerun-if-changed=sancov_sections.c");
    let target = std::env::var("TARGET").unwrap_or_default();
    if target.ends_with("windows-msvc") {
        cc::Build::new()
            .file("sancov_sections.c")
            .compile("rdex_fuzz_sancov_sections");
    }
}
