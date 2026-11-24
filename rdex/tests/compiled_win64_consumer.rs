//! Check the same standalone consumer against the repository's own MSVC fixture.
//! The DLL is read by PeProcess; this test never loads it into the host process.
#[path = "../examples/compiled_win64_calls/consumer.rs"]
mod consumer;
mod cxx_fixture;
mod pe_fixture;

use anyhow::Result;
use rdex::PeProcess;

#[test]
fn four_returns_from_a_compiled_win64_pe() -> Result<()> {
    let target = cxx_fixture::Target::MSVC_X64
        .optimized()
        .with_flags(&["/TP"], &[]);
    let built = match cxx_fixture::build("../../probe_fixture/probe_fns.c", target) {
        Ok(b) => b,
        Err(skip) => {
            skip.require("RDEX_REQUIRE_PROBE_ORACLE");
            return Ok(());
        }
    };
    eprintln!(
        "compiled Win64 fixture: {} ({})",
        built.dll.display(),
        built.compiler
    );
    let pe = PeProcess::open(&built.dll)?;
    assert_eq!(
        consumer::verify(&pe)?,
        [
            ("probe_leaf", 0xffff_5ac8),
            ("probe_sd5", 331),
            ("probe_sd5", 344),
            ("probe_leaf", 0xa513)
        ]
    );
    Ok(())
}

#[test]
fn wrong_machine_and_missing_exports_are_not_successful_calls() -> Result<()> {
    use pe_fixture::{Fixture, Section};
    for (fixture, reason) in [
        (Fixture::x86(), "expected an AMD64 fixture"),
        (Fixture::x64(), "fixture lacks export probe_leaf"),
    ] {
        let image = fixture.section(Section::text(vec![0xc3])).build();
        let pe = PeProcess::from_bytes("not-the-probe.dll", &image)?;
        let error = consumer::verify(&pe).expect_err("not the compiled fixture");
        assert_eq!(error.to_string(), reason);
    }
    Ok(())
}
