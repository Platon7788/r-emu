fn main() {
    assert_eq!(
        std::env::var("TARGET").unwrap(),
        "x86_64-pc-windows-msvc",
        "this native embedding smoke test is for MSVC x64"
    );
    println!("cargo:rerun-if-changed=probe.cpp");
    println!("cargo:rerun-if-changed=include/remu64_mxcsr.hpp");
    cc::Build::new()
        .cpp(true)
        .std("c++17")
        .flag("/fp:strict")
        .flag("/EHsc")
        .include("include")
        .file("probe.cpp")
        .compile("host_fp_probe");
}
