//! Win64 consumer example for the dump-specific function address below.
//! The example trusts neither the pointer nor the Num/Max fields returned by
//! guest code. The per-string cap is example policy, not a VM memory budget.
//!
//! Offline synthetic PE smoke test (no external dump required):
//! `cargo test -p rdex --no-default-features --example batch_string_processing`
use anyhow::{Result, ensure};
use rdex::{ArgumentType, DumpExec};
use remu64::memory::MemoryTrait;
use std::env;

/// Example showing efficient batch processing of thousands of strings
/// using CowMemory resets to prevent OOM issues
fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("Usage: {} <minidump_path>", args[0]);
        eprintln!("Example: {} StringProcessor.dmp", args[0]);
        std::process::exit(1);
    }

    let minidump_path = &args[1];
    let minidump_loader = DumpExec::load_minidump(minidump_path)?;

    // Process many strings efficiently
    process_strings_batch(&minidump_loader)?;

    Ok(())
}

fn process_strings_batch(minidump_loader: &rdex::MinidumpLoader<'static>) -> Result<()> {
    // Create executor once and reuse it
    let mut executor = DumpExec::create_executor(minidump_loader)?;

    for i in 0..1000000 {
        executor.reset_for_reuse()?;

        let result = process_single_string(&mut executor, (i, i))?;
        println!("  {}: {}", i, result);
    }
    Ok(())
}

fn process_single_string(
    executor: &mut rdex::FunctionExecutor,
    input: (i32, i32),
) -> Result<String> {
    let fname_bytes = [
        input.0.to_le_bytes(), // comparison_index
        input.1.to_le_bytes(), // value
    ]
    .concat();

    let fname_addr = executor.push_bytes_to_stack(&fname_bytes)?;
    let fstring_addr = executor.push_bytes_to_stack(&[0; 16])?;

    let args = vec![
        ArgumentType::Pointer(fname_addr),
        ArgumentType::Pointer(fstring_addr),
    ];

    let function_address = 0x7ff70fb37f20;
    executor.execute_function(function_address, args)?;

    read_guest_string(&executor.vm_context.engine.memory, fstring_addr)
}

// Win64 layout: Data (u64), Num and Max (signed i32 counts in UTF-16 units).
// Decode exactly Num units as before; do not guess whether a NUL is a terminator.
fn read_guest_string(memory: &impl MemoryTrait, descriptor: u64) -> Result<String> {
    const MAX_UNITS: usize = 64 * 1024;
    let mut header = [0; 16];
    memory.read(descriptor, &mut header)?;
    let ptr = u64::from_le_bytes(header[..8].try_into()?);
    let num = i32::from_le_bytes(header[8..12].try_into()?);
    let max = i32::from_le_bytes(header[12..].try_into()?);
    ensure!(
        num >= 0 && num <= max,
        "invalid FString counts: Num={num}, Max={max}"
    );
    ensure!(ptr != 0 || max == 0, "null FString data with Max={max}");
    let units = num as usize;
    ensure!(
        units <= MAX_UNITS,
        "FString length {units} exceeds limit {MAX_UNITS}"
    );
    if units == 0 {
        return Ok(String::new());
    }
    // The policy bound makes the multiplication and allocation independent of
    // the guest's claimed capacity. Only read the initialized prefix.
    let mut bytes = vec![0; units * 2];
    memory.read(ptr, &mut bytes)?;
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair));
    Ok(char::decode_utf16(units).collect::<Result<String, _>>()?)
}
#[cfg(test)]
#[path = "../tests/pe_fixture/mod.rs"]
mod pe_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use pe_fixture::{Fixture, Section};

    // A Win64 leaf called via the same public FunctionExecutor as the dump path.
    // Copy the two input i32s into Num/Max and return a fixed guest buffer in Data.
    // No OS service or external dump is involved.
    const BASE: u64 = 0x7ff7_0fb3_0000;
    const TEXT: u32 = 0x7000;
    const PAYLOAD: u64 = BASE + 0x7f80;

    fn pe(data_ptr: u64, units: &[u16]) -> rdex::PeProcess {
        let mut text = vec![0; 0x1000];
        let mut code = vec![0x48, 0xb8]; // mov rax, data_ptr
        code.extend(data_ptr.to_le_bytes());
        code.extend([
            0x48, 0x89, 0x02, 0x48, 0x8b, 0x01, 0x48, 0x89, 0x42, 8, 0xc3,
        ]);
        text[0xf20..0xf20 + code.len()].copy_from_slice(&code);
        for (out, value) in text[0xf80..].chunks_exact_mut(2).zip(units) {
            out.copy_from_slice(&value.to_le_bytes());
        }
        let mut section = Section::text(text);
        section.rva = TEXT;
        let file = Fixture::x64()
            .image_base(BASE)
            .size_of_image(0x8000)
            .section(section)
            .build();
        rdex::PeProcess::from_bytes("bounded-string.dll", &file).unwrap()
    }

    #[test]
    fn a_win64_consumer_validates_the_descriptor_before_reading_the_payload() {
        let process = pe(PAYLOAD, &[0x41, 0xd83d, 0xde42, 0x42]);
        let mut executor = rdex::FunctionExecutor::new(&process).unwrap();
        for input in [(-1, 4), (4, 3), (0, -1)] {
            assert!(
                process_single_string(&mut executor, input).is_err(),
                "accepted {input:?}"
            );
            executor.reset_for_reuse().unwrap();
        }
        assert_eq!(
            process_single_string(&mut executor, (4, 4)).unwrap(),
            "A\u{1f642}B"
        );
    }

    #[test]
    fn null_is_empty_only_for_an_empty_unallocated_descriptor() {
        let process = pe(0, &[]);
        let mut executor = rdex::FunctionExecutor::new(&process).unwrap();
        assert_eq!(process_single_string(&mut executor, (0, 0)).unwrap(), "");
        executor.reset_for_reuse().unwrap();
        assert!(process_single_string(&mut executor, (1, 1)).is_err());
    }
    #[test]
    fn out_of_policy_length_is_refused_before_an_unmapped_read() {
        let process = pe(1, &[]);
        let mut executor = rdex::FunctionExecutor::new(&process).unwrap();
        let err = process_single_string(&mut executor, (65_537, 65_537)).unwrap_err();
        assert!(err.to_string().contains("limit"), "{err:#}");
    }
    #[test]
    fn a_bounded_descriptor_still_requires_mapped_valid_utf16() {
        let process = pe(1, &[]);
        let mut executor = rdex::FunctionExecutor::new(&process).unwrap();
        assert!(
            process_single_string(&mut executor, (1, 1))
                .unwrap_err()
                .downcast_ref::<remu64::EmulatorError>()
                .is_some()
        );
        let process = pe(PAYLOAD, &[0xd800]);
        let mut executor = rdex::FunctionExecutor::new(&process).unwrap();
        assert!(process_single_string(&mut executor, (1, 1)).is_err());
    }
}
