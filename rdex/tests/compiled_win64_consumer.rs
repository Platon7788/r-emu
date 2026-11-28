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

// Unlike the Win64-only probe above, both ABIs must execute this ordinary C algorithm.
// Never load the fixture DLL in the host: PeProcess reads it as data.
#[test]
fn crc32c_returns_each_prefix_in_both_msvc_abis_and_optimizations() -> Result<()> {
    use cxx_fixture::Target;
    use rdex::{
        Abi, ArgumentType, Budget, FunctionExecutor, PeExportTarget, ReturnKind, Win32Argument,
        read_pe_exports,
    };

    fn fold(mut crc: u32, bytes: &[u8]) -> u32 {
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0x82f6_3b78
                } else {
                    crc >> 1
                };
            }
        }
        crc
    }

    for (debug, machine) in [(Target::MSVC_X86, 0x14c), (Target::MSVC_X64, 0x8664)] {
        for target in [debug, debug.optimized()] {
            let built = match cxx_fixture::build("crc32c.c", target) {
                Ok(built) => built,
                Err(skip) => {
                    skip.require("RDEX_REQUIRE_CXX_FIXTURES");
                    continue;
                }
            };
            let pe = PeProcess::open(&built.dll)?;
            assert_eq!(pe.image().machine(), machine, "{target:?}");
            let exports = read_pe_exports(pe.image())?;
            let address = |name| -> Result<u64> {
                let entry = exports
                    .iter()
                    .find(|x| x.names().any(|n| n == name))
                    .ok_or_else(|| anyhow::anyhow!("missing CRC fixture export {name}"))?;
                let PeExportTarget::Address { rva } = entry.target else {
                    anyhow::bail!("non-local {name}")
                };
                Ok(pe
                    .base()
                    .checked_add(u64::from(rva))
                    .expect("fixture export fits VA"))
            };
            let byte = address("crc_byte")?;
            let word = address("crc_word")?;
            let mut exec = FunctionExecutor::new(&pe)?;
            exec.enable_tracing(false);
            exec.set_budget(Budget {
                instructions: Some(1_000_000),
                ..Default::default()
            })?;
            let pattern: Vec<u8> = (0..31).map(|i| (101 * i + 37) as u8).collect();
            let mut calls = 0u32;
            for input in [
                b"123456789".as_slice(),
                pattern.as_slice(),
                &[0xff],
                &[0, 0xff, 0x80, 1],
            ] {
                for stride in [1, 4] {
                    let mut crc = u32::MAX;
                    let mut bytes = input;
                    while !bytes.is_empty() {
                        let (size, entry, arg) = if stride == 4 && bytes.len() >= 4 {
                            (4, word, u32::from_le_bytes(bytes[..4].try_into()?))
                        } else {
                            (1, byte, u32::from(bytes[0]))
                        };
                        let expected = fold(crc, &bytes[..size]);
                        let args = [crc, arg];
                        crc = if machine == 0x14c {
                            let out = exec.execute_win32_function(
                                entry,
                                Abi::Cdecl32,
                                args.map(Win32Argument::Integer).to_vec(),
                                ReturnKind::InRegister,
                            )?;
                            assert_eq!(out.esp_after, out.entry_esp + 4, "{target:?}");
                            out.eax
                        } else {
                            exec.execute_function(
                                entry,
                                args.map(|v| ArgumentType::Integer(u64::from(v))).to_vec(),
                            )?;
                            exec.get_return_value() as u32 // The declared C return type is unsigned.
                        };
                        assert_eq!(
                            crc,
                            expected,
                            "{target:?}, stride {stride}, remaining {}",
                            bytes.len()
                        );
                        assert_eq!(
                            exec.vm_context.engine.cpu.rip,
                            exec.vm_context.layout.return_sentinel()
                        );
                        calls += 1;
                        bytes = &bytes[size..];
                    }
                    if input == b"123456789" {
                        assert_eq!(!crc, 0xe306_9283);
                    }
                }
            }
            assert_eq!(calls, 60);
            eprintln!("{target:?}: {calls} checked CRC calls");
        }
    }
    Ok(())
}
