//! The x87 arithmetic held to Berkeley TestFloat (task x87 4.2).
//!
//! `tests/testfloat/extF80.witness` holds TestFloat's level-1 cases and the
//! result and flags its SoftFloat (specialized `8086-SSE`) gives each, written
//! by `cargo xtask testfloat-witness`. Each case runs here through the engine's
//! real instructions: `FNINIT`, `FLDCW` with every exception masked and the
//! case's rounding mode and precision control, the loads, the operation, a
//! store and `FNSTSW`. The result is compared bit for bit and the status's
//! `IE`, `ZE`, `OE`, `UE` and `PE` against SoftFloat's invalid, infinite,
//! overflow, underflow and inexact. `DE` and `C1` are left out: SoftFloat has
//! neither.
//!
//! What this adds to `src/f80/apfloat_tests.rs`: square root, remainder,
//! rounding to an integer, the conversions both ways, the comparisons,
//! infinities, NaNs and the invalid flag, and operands of all 64 bits under
//! precision control 53 and 24.
//!
//! `REMU64_TESTFLOAT_WITNESS=<file>` reads another witness, the whole level-1
//! set that `cargo xtask testfloat-witness --stride 1 --out <file>` writes, for
//! an off-line run.

use remu64::memory::MemoryTrait;
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register};
use std::collections::BTreeMap;

const PC: u64 = 0x1000;
const DATA: u64 = 0x6000;
/// Where the result is stored, the control word loaded and the status stored.
const RESULT: u64 = 0x20;
const CONTROL: u64 = 0x40;
const STATUS: u64 = 0x42;

/// One function's run: its name, options, and a result and flags per operand.
struct Run {
    function: String,
    options: Vec<String>,
    results: Vec<(String, u8)>,
}

/// The witness: operand streams by name, and the runs in file order.
struct Witness {
    operands: BTreeMap<String, Vec<Vec<String>>>,
    runs: Vec<Run>,
}

fn read_witness() -> Witness {
    let path = std::env::var("REMU64_TESTFLOAT_WITNESS").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/testfloat/extF80.witness"
        )
        .to_string()
    });
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut operands = BTreeMap::new();
    let mut runs: Vec<Run> = Vec::new();
    let mut stream: Option<String> = None;
    for line in text.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("operands ") {
            let (name, _) = rest.split_once(':').expect("operands <stream>: k of n");
            operands.insert(name.to_string(), Vec::new());
            stream = Some(name.to_string());
        } else if let Some(rest) = line.strip_prefix("function ") {
            let mut words = rest.split_whitespace().map(str::to_string);
            runs.push(Run {
                function: words.next().expect("a function name"),
                options: words.collect(),
                results: Vec::new(),
            });
            stream = None;
        } else if let Some(name) = &stream {
            let fields = line.split_whitespace().map(str::to_string).collect();
            operands.get_mut(name).expect("inserted").push(fields);
        } else {
            let (value, flags) = line.split_once(' ').expect("<result> <flags>");
            let flags = u8::from_str_radix(flags, 16).expect("hex flags");
            runs.last_mut()
                .expect("a function line first")
                .results
                .push((value.to_string(), flags));
        }
    }
    Witness { operands, runs }
}

/// The operand stream a function takes.
fn stream_of(function: &str) -> &'static str {
    match function {
        "f32_to_extF80" => "f32 1",
        "f64_to_extF80" => "f64 1",
        "i32_to_extF80" => "i32",
        "i64_to_extF80" => "i64",
        "extF80_sqrt" | "extF80_roundToInt" => "extF80 1",
        f if f.starts_with("extF80_to_") => "extF80 1",
        _ => "extF80 2",
    }
}

/// The control word for a run's options: every exception masked, its rounding
/// mode and precision control (64 bits and nearest when it names none).
fn control_word(options: &[String]) -> u16 {
    let mut rc = 0u16;
    let mut pc = 3u16;
    for option in options {
        match option.as_str() {
            "-rnear_even" => rc = 0,
            "-rmin" => rc = 1,
            "-rmax" => rc = 2,
            "-rminMag" => rc = 3,
            "-precision32" => pc = 0,
            "-precision64" => pc = 2,
            "-precision80" => pc = 3,
            "-exact" => {}
            other => panic!("an option this test does not know: {other}"),
        }
    }
    0x007F | pc << 8 | rc << 10
}

/// How one function is driven: its code, and how wide the stored result is
/// (0 for a comparison, whose result is in `RFLAGS`).
fn program(function: &str) -> (Vec<u8>, usize) {
    // FNINIT; FLDCW [rsi+CONTROL].
    let mut code = vec![0xDB, 0xE3, 0xD9, 0x6E, CONTROL as u8];
    const FLD_A80: [u8; 2] = [0xDB, 0x2E]; // fld tword [rsi]
    const FLD_B80: [u8; 3] = [0xDB, 0x6E, 0x10]; // fld tword [rsi+10h]
    const FSTP80: [u8; 3] = [0xDB, 0x7E, RESULT as u8]; // fstp tword [rsi+20h]
    let quiet_or_signaling = |quiet: bool| if quiet { [0xDB, 0xE9] } else { [0xDB, 0xF1] };
    let width = match function {
        "extF80_add" | "extF80_sub" | "extF80_mul" | "extF80_div" => {
            // ST1 = a, ST0 = b; the popping form leaves a op b.
            code.extend(FLD_A80);
            code.extend(FLD_B80);
            code.extend(match function {
                "extF80_add" => [0xDE, 0xC1],
                "extF80_sub" => [0xDE, 0xE9],
                "extF80_mul" => [0xDE, 0xC9],
                _ => [0xDE, 0xF9],
            });
            code.extend(FSTP80);
            10
        }
        "extF80_rem" => {
            // ST0 = a, ST1 = b; FPREM1 until C2 says the reduction is complete.
            code.extend(FLD_B80);
            code.extend(FLD_A80);
            // again: fprem1; fnstsw ax; test ah, 4; jnz again
            code.extend([0xD9, 0xF5, 0xDF, 0xE0, 0xF6, 0xC4, 0x04, 0x75, 0xF7]);
            code.extend(FSTP80);
            10
        }
        "extF80_eq"
        | "extF80_le"
        | "extF80_lt"
        | "extF80_eq_signaling"
        | "extF80_le_quiet"
        | "extF80_lt_quiet" => {
            // ST0 = a, ST1 = b: FCOMI/FUCOMI compare a with b.
            code.extend(FLD_B80);
            code.extend(FLD_A80);
            let quiet = matches!(
                function,
                "extF80_eq" | "extF80_le_quiet" | "extF80_lt_quiet"
            );
            code.extend(quiet_or_signaling(quiet));
            0
        }
        "extF80_sqrt" | "extF80_roundToInt" => {
            code.extend(FLD_A80);
            code.extend(if function == "extF80_sqrt" {
                [0xD9, 0xFA]
            } else {
                [0xD9, 0xFC]
            });
            code.extend(FSTP80);
            10
        }
        "extF80_to_f32" | "extF80_to_f64" | "extF80_to_i32" | "extF80_to_i64" => {
            code.extend(FLD_A80);
            let (store, width) = match function {
                "extF80_to_f32" => ([0xD9, 0x5E], 4), // fstp dword
                "extF80_to_f64" => ([0xDD, 0x5E], 8), // fstp qword
                "extF80_to_i32" => ([0xDB, 0x5E], 4), // fistp dword
                _ => ([0xDF, 0x7E], 8),               // fistp qword
            };
            code.extend(store);
            code.push(RESULT as u8);
            width
        }
        "f32_to_extF80" | "f64_to_extF80" | "i32_to_extF80" | "i64_to_extF80" => {
            code.extend(match function {
                "f32_to_extF80" => [0xD9, 0x06], // fld dword [rsi]
                "f64_to_extF80" => [0xDD, 0x06], // fld qword [rsi]
                "i32_to_extF80" => [0xDB, 0x06], // fild dword [rsi]
                _ => [0xDF, 0x2E],               // fild qword [rsi]
            });
            code.extend(FSTP80);
            10
        }
        other => panic!("a function this test does not drive: {other}"),
    };
    // FNSTSW [rsi+STATUS].
    code.extend([0xDD, 0x7E, STATUS as u8]);
    (code, width)
}

/// A hex value of the witness as little-endian bytes of `width`.
fn bytes(hex: &str, width: usize) -> Vec<u8> {
    let value = u128::from_str_radix(hex, 16).unwrap_or_else(|_| panic!("hex {hex}"));
    value.to_le_bytes()[..width].to_vec()
}

/// SoftFloat's flags from the x87 status word: invalid 0x10, infinite 0x08,
/// overflow 0x04, underflow 0x02, inexact 0x01.
fn flags_of(status: u16) -> u8 {
    let mut flags = 0;
    for (x87, softfloat) in [
        (0x01, 0x10),
        (0x04, 0x08),
        (0x08, 0x04),
        (0x10, 0x02),
        (0x20, 0x01),
    ] {
        if status & x87 != 0 {
            flags |= softfloat;
        }
    }
    flags
}

/// The comparison's answer from `RFLAGS` after `FCOMI`/`FUCOMI`.
fn compared(function: &str, rflags: u64) -> bool {
    let (cf, zf, pf) = (rflags & 1 != 0, rflags & 0x40 != 0, rflags & 4 != 0);
    if pf {
        return false;
    }
    match function {
        "extF80_eq" | "extF80_eq_signaling" => zf,
        "extF80_lt" | "extF80_lt_quiet" => cf,
        _ => cf || zf,
    }
}

#[test]
fn the_x87_arithmetic_is_testfloats() {
    let witness = read_witness();
    let mut engine: Engine<OwnedMemory> = Engine::new(EngineMode::Mode64);
    engine.memory.map(PC, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    let mut disagreements = Vec::new();
    let mut compared_cases = 0usize;
    let mut reach = [0usize; 5];
    let mut functions = 0usize;
    for run in &witness.runs {
        let stream = &witness.operands[stream_of(&run.function)];
        assert_eq!(
            stream.len(),
            run.results.len(),
            "{} {:?}",
            run.function,
            run.options
        );
        functions += 1;
        let (code, width) = program(&run.function);
        engine.memory.write(PC, &code).unwrap();
        let control = control_word(&run.options);
        let operand_width = match stream_of(&run.function) {
            "f32 1" | "i32" => 4,
            "f64 1" | "i64" => 8,
            _ => 10,
        };
        for (operands, (expected, expected_flags)) in stream.iter().zip(&run.results) {
            let mut data = vec![0u8; 0x50];
            for (k, operand) in operands.iter().enumerate() {
                data[k * 0x10..k * 0x10 + operand_width]
                    .copy_from_slice(&bytes(operand, operand_width));
            }
            data[CONTROL as usize..CONTROL as usize + 2].copy_from_slice(&control.to_le_bytes());
            engine.memory.write(DATA, &data).unwrap();
            engine.reg_write(Register::RSI, DATA);
            engine
                .emu_start(PC, PC + code.len() as u64, 0, 0)
                .unwrap_or_else(|e| panic!("{} {operands:?}: {e:?}", run.function));
            let mut status = [0u8; 2];
            engine.memory.read(DATA + STATUS, &mut status).unwrap();
            let flags = flags_of(u16::from_le_bytes(status));
            let (mine, theirs) = if width == 0 {
                let answer = compared(&run.function, engine.reg_read(Register::RFLAGS));
                (u8::from(answer).to_string(), expected.clone())
            } else {
                let mut out = vec![0u8; width];
                engine.memory.read(DATA + RESULT, &mut out).unwrap();
                let mut padded = [0u8; 16];
                padded[..width].copy_from_slice(&out);
                let digits = width * 2;
                (
                    format!("{:0digits$X}", u128::from_le_bytes(padded)),
                    expected.to_uppercase(),
                )
            };
            compared_cases += 1;
            for (bit, count) in reach.iter_mut().enumerate() {
                if expected_flags & (1 << bit) != 0 {
                    *count += 1;
                }
            }
            if mine != theirs || flags != *expected_flags {
                disagreements.push(format!(
                    "{} {} {}: engine {mine} {flags:02X}, TestFloat {theirs} {expected_flags:02X}",
                    run.function,
                    run.options.join(" "),
                    operands.join(" ")
                ));
            }
        }
    }
    // What the witness reached: every function, each flag many times over.
    assert!(
        functions >= 70 && compared_cases >= 70_000 && reach.iter().all(|&n| n >= 100),
        "{functions} runs, {compared_cases} cases, flags reached (inexact, underflow, overflow, infinite, invalid) {reach:?}"
    );
    eprintln!(
        "{functions} runs, {compared_cases} cases, flags reached (inexact, underflow, overflow, infinite, invalid) {reach:?}"
    );
    assert!(
        disagreements.is_empty(),
        "{} of {compared_cases} cases disagree; the first:\n{}",
        disagreements.len(),
        disagreements
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
