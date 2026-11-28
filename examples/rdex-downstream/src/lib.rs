//! Standalone consumer guide. Its Rust example is compiled and run by Cargo.
#![doc = include_str!("../../../docs/EMBEDDING.md")]
#![forbid(unsafe_code)]

#[path = "../../../rdex/tests/pe_fixture/mod.rs"]
mod pe_fixture;

/// Authored callees for the guide doctest only; not part of rdex.
#[doc(hidden)]
pub fn example_image(x86: bool) -> (rdex::PeProcess, u64, u64) {
    use pe_fixture::{Fixture, Section, TEXT_RVA};
    // uint32_t returns define only EAX. A caller must not depend on zero
    // extension: on Win64 both a cleared and a nonzero high half are legal.
    let mut text = if x86 {
        vec![0xb8, 42, 0, 0, 0, 0xc3] // mov eax,42; ret
    } else {
        vec![0x48, 0xb8, 42, 0, 0, 0, 1, 0, 0, 0, 0xc3] // mov rax,0x1_0000_002a; ret
    };
    text.resize(32, 0x90);
    if x86 {
        text.extend([0x8b, 0x44, 0x24, 4]); // first stack argument
    } else {
        text.extend([0x48, 0x89, 0xc8]); // RCX
    }
    text.extend([0xc6, 0, 7, 0xc6, 0x40, 1, 8, 0xc6, 0x40, 2, 9, 0xc3]);
    let fixture = if x86 { Fixture::x86() } else { Fixture::x64() };
    let image =
        rdex::PeProcess::from_bytes("guide.bin", &fixture.section(Section::text(text)).build())
            .unwrap();
    let start = image.base() + u64::from(TEXT_RVA);
    (image, start, start + 32)
}

/// Authored scalar conversion for the worker-reuse doctest only.
#[doc(hidden)]
pub fn rounding_example_image(x86: bool) -> (rdex::PeProcess, u64) {
    use pe_fixture::{Fixture, Section, TEXT_RVA};
    // MOV EAX,1.75f32.to_bits(); MOVD XMM0,EAX; CVTSS2SI EAX,XMM0; RET.
    let mut code = vec![0xb8];
    code.extend(1.75f32.to_bits().to_le_bytes());
    code.extend([0x66, 0x0f, 0x6e, 0xc0, 0xf3, 0x0f, 0x2d, 0xc0, 0xc3]);
    let fixture = if x86 { Fixture::x86() } else { Fixture::x64() };
    let image = rdex::PeProcess::from_bytes(
        "rounding.bin",
        &fixture.section(Section::text(code)).build(),
    )
    .unwrap();
    let entry = image.base() + u64::from(TEXT_RVA);
    (image, entry)
}
