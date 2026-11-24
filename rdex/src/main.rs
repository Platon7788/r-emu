//! The `rdex` command-line front end.
//!
//! A crate-level lint on `lib.rs` does not reach a sibling bin target: this is
//! a separate crate root and needs its own attribute. See `lib.rs` for why the
//! guard is `deny` rather than `forbid`.
#![deny(unsafe_code)]

use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use rdex::pe_symbolizer::PeSymbolizer;
use rdex::{ArgumentType, DumpExec, FName, FString};

#[derive(Parser)]
#[command(name = "rdex")]
#[command(about = "A minidump loader and function emulator")]
#[command(long_about = None)]
struct Cli {
    /// Enable instruction tracing with disassembly
    #[arg(long)]
    trace: bool,

    /// Enable full CPU state tracing with all registers
    #[arg(long)]
    full_trace: bool,

    /// List all modules found in the minidump
    #[arg(long)]
    list_modules: bool,

    /// Register view to print: raw RAX/EAX (default), or Win64 XMM0 as f32/f64.
    #[arg(long, value_enum, default_value_t = ReturnFormat::Raw)]
    return_format: ReturnFormat,

    /// Path to the minidump file
    minidump_path: String,

    /// Function address to execute (optional)
    function_address: Option<String>,

    /// Function arguments in format: 42, ptr:0x7ff000000, 3.14, fname:123,456, fstring:max_size[:initial_text], etc.
    /// FString capacity and initial length are in UTF-16 code units; the combined
    /// input capacity and combined output length are each limited to 65536 units.
    #[arg(trailing_var_arg = true)]
    args: Vec<String>,
}

// CLI policy, not a change to the guest ABI or the library's memory limits.
// Input counts writable capacity; output counts initialized UTF-16 code units.
const CLI_FSTRING_UNITS: usize = 64 * 1024;

fn parse_fstring(spec: &str, remaining_units: usize) -> Result<FString> {
    let (capacity, text) = spec.split_once(':').unwrap_or((spec, ""));
    let capacity = capacity
        .parse::<usize>()
        .context("invalid FString capacity")?;
    anyhow::ensure!(
        capacity <= remaining_units,
        "FString capacity {capacity} exceeds remaining CLI limit {remaining_units}"
    );
    let mut data = Vec::with_capacity(capacity);
    for unit in text.encode_utf16() {
        anyhow::ensure!(
            data.len() < capacity,
            "initial text exceeds FString capacity {capacity} UTF-16 units"
        );
        data.push(unit);
    }
    let num = data.len() as i32;
    // Win64 marshals data.len(), not Vec::capacity() or the guest's Max.
    data.resize(capacity, 0);
    Ok(FString {
        data: (capacity != 0).then_some(data),
        num,
        max: capacity as i32,
    })
}

fn parse_arguments(args: &[String]) -> Result<Vec<ArgumentType>> {
    let mut function_args = Vec::new();
    let mut remaining_units = CLI_FSTRING_UNITS;
    for arg in args {
        if let Some(rest) = arg.strip_prefix("ptr:0x") {
            let ptr_value = u64::from_str_radix(rest, 16)
                .map_err(|_| anyhow::anyhow!("Invalid pointer argument: {}", arg))?;
            function_args.push(ArgumentType::Pointer(ptr_value));
        } else if let Some(rest) = arg.strip_prefix("ptr:") {
            let ptr_value = rest
                .parse::<u64>()
                .map_err(|_| anyhow::anyhow!("Invalid pointer argument: {}", arg))?;
            function_args.push(ArgumentType::Pointer(ptr_value));
        } else if let Some(rest) = arg.strip_prefix("fname:") {
            let parts: Vec<&str> = rest.split(',').collect();
            if parts.len() != 2 {
                return Err(anyhow::anyhow!(
                    "FName format should be 'fname:comparison_index,value': {}",
                    arg
                ));
            }
            let comparison_index = parts[0]
                .parse::<i32>()
                .map_err(|_| anyhow::anyhow!("Invalid comparison_index in FName: {}", parts[0]))?;
            let value = parts[1]
                .parse::<i32>()
                .map_err(|_| anyhow::anyhow!("Invalid value in FName: {}", parts[1]))?;
            function_args.push(ArgumentType::FName(FName {
                comparison_index,
                value,
            }));
        } else if let Some(rest) = arg.strip_prefix("fstring:") {
            let value = parse_fstring(rest, remaining_units)?;
            remaining_units -= value.max as usize;
            function_args.push(ArgumentType::FString(value));
        } else if arg.contains('.') {
            let float_value = arg
                .parse::<f64>()
                .map_err(|_| anyhow::anyhow!("Invalid float argument: {}", arg))?;
            function_args.push(ArgumentType::Float(float_value));
        } else {
            let int_value = arg
                .parse::<u64>()
                .map_err(|_| anyhow::anyhow!("Invalid integer argument: {}", arg))?;
            function_args.push(ArgumentType::Integer(int_value));
        }
    }

    Ok(function_args)
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ReturnFormat {
    Raw,
    F32,
    F64,
}

#[derive(Debug)]
enum RegisterValue {
    Raw(u64),
    F32(f32),
    F64(f64),
}

impl std::fmt::Display for RegisterValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Raw(value) => write!(f, "Raw return register: 0x{value:x} ({value})"),
            Self::F32(value) => write!(f, "XMM0 as f32: {value} (bits 0x{:08x})", value.to_bits()),
            Self::F64(value) => write!(f, "XMM0 as f64: {value} (bits 0x{:016x})", value.to_bits()),
        }
    }
}

fn execute_and_read_outputs(
    executor: &mut rdex::FunctionExecutor<'_>,
    address: u64,
    args: Vec<ArgumentType>,
    format: ReturnFormat,
) -> Result<(RegisterValue, Vec<FString>)> {
    if !matches!(format, ReturnFormat::Raw)
        && executor.vm_context.architecture() != rdex::ProcessArchitecture::X64
    {
        anyhow::bail!(
            "--return-format f32/f64 requires a Win64 process; Win32 floating returns use x87 ST(0)"
        );
    }
    executor
        .execute_function(address, args)
        .context("function execution failed")?;
    let outputs = executor
        .read_fstring_outputs_bounded(CLI_FSTRING_UNITS)
        .context("failed to read FString outputs")?;
    let value = match format {
        ReturnFormat::Raw => RegisterValue::Raw(executor.get_return_value()),
        ReturnFormat::F32 => RegisterValue::F32(executor.win64_scalar_registers()?.xmm0_f32()),
        ReturnFormat::F64 => RegisterValue::F64(executor.win64_scalar_registers()?.xmm0_f64()),
    };
    Ok((value, outputs))
}

fn write_string_data(out: &mut impl std::io::Write, data: Option<&[u16]>) -> std::io::Result<()> {
    // None from bounded read-back means zero initialized units, not necessarily
    // a null guest pointer. Quote debug-style so control characters stay data.
    let units = data.unwrap_or_default();
    match String::from_utf16(units) {
        Ok(text) => writeln!(out, "    data: {text:?}"),
        Err(_) => {
            write!(out, "    data (raw): [")?;
            for (index, unit) in units.iter().enumerate() {
                if index != 0 {
                    write!(out, ", ")?;
                }
                write!(out, "{unit:04x}")?;
            }
            writeln!(out, "]")
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let minidump_path = &cli.minidump_path;

    println!("Loading minidump from: {}", minidump_path);
    let loader = DumpExec::load_minidump(minidump_path)?;

    if cli.list_modules {
        println!("Modules found:");
        for (name, base, size) in loader.list_modules() {
            println!("  {} - Base: 0x{:x}, Size: 0x{:x}", name, base, size);
        }
        println!();
    }

    let Some(function_address_str) = &cli.function_address else {
        println!(
            "No function address specified. Use the function_address argument to specify a function address to execute."
        );
        return Ok(());
    };

    let function_address = if let Some(hex) = function_address_str.strip_prefix("0x") {
        u64::from_str_radix(hex, 16)
    } else {
        function_address_str.parse::<u64>()
    }
    .map_err(|_| anyhow::anyhow!("Invalid function address: {}", function_address_str))?;

    let function_args = parse_arguments(&cli.args)?;

    println!("Creating function executor...");
    // Always use PE symbolizer - it won't do anything if tracing is disabled
    let pe_symbolizer = Box::new(PeSymbolizer::new(&loader));
    let mut executor = DumpExec::create_executor_with_symbolizer(&loader, pe_symbolizer)?;

    if cli.trace {
        println!("Enabling instruction tracing...");
        executor.enable_tracing(true);
    }

    if cli.full_trace {
        println!("Enabling full CPU state tracing...");
        executor.enable_tracing(true);
        executor.enable_full_trace(true);
    }

    println!(
        "Executing function at 0x{:x} with {} arguments",
        function_address,
        function_args.len()
    );

    let (return_value, fstrings) = execute_and_read_outputs(
        &mut executor,
        function_address,
        function_args,
        cli.return_format,
    )?;
    println!("Execution finished.");
    println!("{return_value}");
    if !fstrings.is_empty() {
        println!("\nFString outputs:");
        for (i, fstring) in fstrings.iter().enumerate() {
            println!("  FString[{}]:", i);
            println!("    num: {}", fstring.num);
            println!("    max: {}", fstring.max);
            write_string_data(&mut std::io::stdout().lock(), fstring.data.as_deref())?;
        }
    }
    Ok(())
}

// CLI regression fixtures
#[cfg(test)]
mod parser_tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Vec<ArgumentType>> {
        parse_arguments(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn empty_and_initialized_strings_back_every_advertised_unit() {
        let args = parse(&["fstring:3", "fstring:5:🙂:Z", "fstring:0:"]).unwrap();
        let [
            ArgumentType::FString(empty),
            ArgumentType::FString(text),
            ArgumentType::FString(null),
        ] = args.as_slice()
        else {
            panic!("expected strings")
        };
        assert_eq!(
            (empty.num, empty.max, empty.data.as_deref()),
            (0, 3, Some(&[0; 3][..]))
        );
        assert_eq!((text.num, text.max), (4, 5));
        assert_eq!(text.data.as_deref(), Some(&[0xd83d, 0xde42, 58, 90, 0][..]));
        assert!(null.data.is_none());
    }

    #[test]
    fn invalid_capacities_or_initializers_are_not_silently_accepted() {
        for spec in [
            "fstring:-1",
            "fstring:0:A",
            "fstring:1:🙂",
            "fstring:65537",
            "fstring:bad",
        ] {
            assert!(parse(&[spec]).is_err(), "accepted {spec}");
        }
    }

    #[test]
    fn capacity_is_shared_only_by_strings_in_the_same_call() {
        assert!(parse(&["fstring:65535", "ptr:0x10", "fstring:2"]).is_err());
        let exact = parse(&["fstring:65535", "42", "fstring:1:X"]).unwrap();
        assert!(matches!(exact[1], ArgumentType::Integer(42)));
        assert!(parse(&["fstring:65536"]).is_ok());
    }
}

#[cfg(test)]
#[path = "../tests/pe_fixture/mod.rs"]
mod pe_fixture;

#[cfg(test)]
mod call_tests {
    use super::*;
    use pe_fixture::{Fixture, PREFERRED_BASE_64, Section, TEXT_RVA};

    fn execute(code: &[u8], arg: &str) -> Result<(RegisterValue, Vec<FString>)> {
        let pe = Fixture::x64().section(Section::text(code.to_vec())).build();
        let process = rdex::PeProcess::from_bytes("cli-string.dll", &pe)?;
        let mut executor = rdex::FunctionExecutor::new(&process)?;
        execute_and_read_outputs(
            &mut executor,
            PREFERRED_BASE_64 + u64::from(TEXT_RVA),
            parse_arguments(&[arg.to_owned()])?,
            ReturnFormat::Raw,
        )
    }

    #[test]
    fn guest_can_fill_the_last_reserved_unit_of_an_empty_or_initialized_output() {
        // Read Data from RCX, store 'Z' at unit 2, set Num=3, return 42.
        let leaf = [
            0x48, 0x8b, 0x01, 0x66, 0xc7, 0x40, 0x04, 0x5a, 0, 0xc7, 0x41, 0x08, 3, 0, 0, 0, 0xb8,
            42, 0, 0, 0, 0xc3,
        ];
        for (arg, expected) in [
            ("fstring:3", [0, 0, 90]),
            ("fstring:3:🙂", [0xd83d, 0xde42, 90]),
        ] {
            let (value, outputs) = execute(&leaf, arg).unwrap();
            assert!(matches!(value, RegisterValue::Raw(42)));
            let [s] = outputs.as_slice() else {
                panic!("expected one output")
            };
            assert_eq!((s.num, s.max), (3, 3));
            assert_eq!(s.data.as_deref(), Some(&expected[..]));
        }
    }

    #[test]
    fn win32_float_selection_is_rejected_before_entering_the_guest() {
        let pe = rdex::PeProcess::from_bytes(
            "x86.dll",
            &Fixture::x86().section(Section::text(vec![0xc3])).build(),
        )
        .unwrap();
        let mut e = rdex::FunctionExecutor::new(&pe).unwrap();
        let before = e.vm_context.engine.reg_read(remu64::Register::RIP);
        let err = execute_and_read_outputs(
            &mut e,
            pe.base() + u64::from(TEXT_RVA),
            vec![],
            ReturnFormat::F32,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("requires a Win64 process"),
            "{err}"
        );
        assert_eq!(e.vm_context.engine.reg_read(remu64::Register::RIP), before);
    }

    #[test]
    fn a_returned_oversize_header_is_a_cli_error_not_a_successful_call_result() {
        // A callee may replace the descriptor: admission of the input is
        // not a bound on output. Return Num=Max=65537 without touching Data.
        let leaf = [0xc7, 0x41, 8, 1, 0, 1, 0, 0xc7, 0x41, 12, 1, 0, 1, 0, 0xc3];
        let err = execute(&leaf, "fstring:1").unwrap_err();
        assert_eq!(err.to_string(), "failed to read FString outputs");
        assert!(err.root_cause().to_string().contains("limit"));
    }
}

#[cfg(test)]
mod display_tests {
    use super::write_string_data;

    #[test]
    fn empty_control_and_nonunicode_outputs_are_unambiguous() {
        for (data, expected) in [
            (None, "    data: \"\"\n"),
            (Some(&[10, 34][..]), "    data: \"\\n\\\"\"\n"),
            (Some(&[0xd800, 0][..]), "    data (raw): [d800, 0000]\n"),
        ] {
            let mut out = Vec::new();
            write_string_data(&mut out, data).unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), expected);
        }
    }
}
