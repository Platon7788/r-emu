//! `INT n` in user mode, compared against real Windows threads at both widths.
//!
//! # The layer this compares
//!
//! The reference is the kernel's own answer to a software trap. It comes from
//! `rdex/tests/win32_fixture/int_vector.rs`, built for x64 and for i686 (a
//! WoW64 child), which runs `mov eax, <EAX>; <trap>; ret` under a vectored
//! handler and prints what that handler was handed. The emulated side runs
//! the same bytes at the same offsets in a bare `FunctionExecutor` at the
//! same width, with an assembled vectored handler that stores the same
//! fields. What is compared, field by field:
//! - the exception code and flags;
//! - `ExceptionAddress` and the context's PC, as offsets from the code;
//! - `NumberParameters` and the first two parameters.
//!
//! A red row is a defect in `rdex::winapi`'s trap table (`winapi/traps.rs`)
//! or in the dispatcher, not in the engine.
//!
//! # The rows
//!
//! - Every vector 0..=255 with EAX = 0xFFFF, at both widths. The one
//!   exception is x64 `INT 0x2E`: it is a system-call gate there, and EAX with
//!   bit 12 set selects the win32k table, whose answer depends on the
//!   kernel's. That vector runs with EAX = 0x0FFF instead, and its row is the
//!   service refusal (below).
//! - `INT 0x2D` with EAX 0..=6 at both widths, because at x64 the debug
//!   service's answer depends on EAX.
//! - `CC`, the one-byte breakpoint, at both widths.
//! - `INTO` (`CE`) with OF clear and with OF set, at both widths. It is
//!   `#UD` at x64. In WoW64 it does nothing when OF is clear, and raises
//!   `STATUS_INTEGER_OVERFLOW` when OF is set, with the PC on the next
//!   instruction.
//!
//! `INT 0x29` ends the host process with `0xC0000409`. The emulated run must
//! end naming `__fastfail`. x64 `INT 0x2E` returns
//! `STATUS_INVALID_SYSTEM_SERVICE` on the host for an unused service number.
//! The emulated run must refuse that number by name, because rdex binds no
//! service numbers by default; they are build-specific.
//!
//! # Host requirements
//!
//! Windows on x86-64 with the `i686-pc-windows-msvc` target, and the ability
//! to start a WoW64 child. That is exactly what `seh32_host_oracle.rs` needs,
//! so this file shares its strict-mode variable, `RDEX_REQUIRE_SEH32_ORACLE=1`.
//! `cargo xtask gate` sets it, and with it set a skip is a failure.

use std::sync::atomic::{AtomicUsize, Ordering};

static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

fn strict() -> bool {
    std::env::var("RDEX_REQUIRE_SEH32_ORACLE").as_deref() == Ok("1")
}

fn oracle_check(capable: bool, strict: bool, what: &str) -> bool {
    if capable {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_SEH32_ORACLE=1 but this host cannot {what}: the INT n comparisons that depend on it did not run, so they verified nothing"
        );
    }
    eprintln!("skipping: this host cannot {what}");
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true, "do the thing"));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(ORACLE_SKIPPED.load(Ordering::Relaxed) > before);
}

#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false, "do the thing"));
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_int_vector_oracle_needs_a_windows_x86_64_host() {
    assert!(!oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        strict(),
        "start a 32-bit Windows process"
    ));
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    use super::{oracle_check, strict};
    use anyhow::Result;
    use iced_x86::code_asm::*;
    use rdex::process_trait::VmMemory;
    use rdex::win32_call::Abi;
    use rdex::{FunctionExecutor, ModuleInfo, ProcessArchitecture, ProcessTrait, ReturnKind};
    use remu64::Permission;
    use remu64::memory::{MemoryTrait as _, OwnedMemory};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::OnceLock;

    // -----------------------------------------------------------------------
    // The rows
    // -----------------------------------------------------------------------

    /// One trap: `INT vector`, or the bytes in `raw`, with `eax` in EAX.
    #[derive(Debug, Clone)]
    struct Row {
        vector: u8,
        raw: Option<&'static [u8]>,
        eax: u32,
    }

    impl Row {
        fn trap_bytes(&self) -> Vec<u8> {
            match self.raw {
                Some(bytes) => bytes.to_vec(),
                None => vec![0xCD, self.vector],
            }
        }
    }

    fn rows(x86: bool) -> Vec<Row> {
        let mut rows: Vec<Row> = (0..=255u8)
            .map(|vector| Row {
                vector,
                raw: None,
                eax: if vector == 0x2E && !x86 {
                    0x0FFF
                } else {
                    0xFFFF
                },
            })
            .collect();
        rows.extend((0..=6).map(|value| Row {
            vector: 0x2D,
            raw: None,
            eax: value,
        }));
        // `CC`; `INTO` with OF clear and with OF set (`mov al, 0x7f;
        // add al, 1; into`). `INTO` is `#UD` at x64.
        for raw in [&[0xCC][..], &[0xCE], &[0xB0, 0x7F, 0x04, 0x01, 0xCE]] {
            rows.push(Row {
                vector: 3,
                raw: Some(raw),
                eax: 0,
            });
        }
        rows
    }

    /// What one side saw.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Seen {
        Exception {
            code: u32,
            flags: u32,
            address: i64,
            params: u32,
            p0: u64,
            p1: u64,
            pc: i64,
        },
        Returned(u32),
        FastFail,
        ServiceRefused,
        Other(String),
    }

    // -----------------------------------------------------------------------
    // The host side
    // -----------------------------------------------------------------------

    struct Fixtures {
        x64: PathBuf,
        x86: PathBuf,
    }

    static FIXTURES: OnceLock<Result<Fixtures, String>> = OnceLock::new();

    fn fixtures() -> Option<&'static Fixtures> {
        match FIXTURES.get_or_init(build_fixtures) {
            Ok(fixtures) => Some(fixtures),
            Err(reason) => {
                oracle_check(
                    false,
                    strict(),
                    &format!("build the INT n fixture ({reason})"),
                );
                None
            }
        }
    }

    fn build_fixtures() -> Result<Fixtures, String> {
        let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("int-vector-oracle")
            .join(format!("run-{}", std::process::id()));
        std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("win32_fixture")
            .join("int_vector.rs");
        let build = |target: &str, name: &str| -> Result<PathBuf, String> {
            let exe = directory.join(name);
            let output = Command::new("rustc")
                .args(["--edition", "2024", "--target", target, "-O"])
                .args(["-C", "debuginfo=0", "-C", "link-arg=/DEBUG:NONE"])
                .arg(&source)
                .arg("-o")
                .arg(&exe)
                .output()
                .map_err(|error| format!("rustc could not be run: {error}"))?;
            if !output.status.success() {
                return Err(format!(
                    "rustc could not build the fixture for {target} (`rustup target add {target}` is what it wants): {}",
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
            Ok(exe)
        };
        Ok(Fixtures {
            x64: build("x86_64-pc-windows-msvc", "int_vector64.exe")?,
            x86: build("i686-pc-windows-msvc", "int_vector32.exe")?,
        })
    }

    fn parse_hex(text: &str) -> u64 {
        u64::from_str_radix(text.trim_start_matches("0x"), 16).expect("the fixture prints hex")
    }

    fn host(exe: &Path, row: &Row) -> Seen {
        let mut command = Command::new(exe);
        command
            .arg(row.vector.to_string())
            .env("INT_VECTOR_EAX", format!("{:x}", row.eax));
        if let Some(raw) = row.raw {
            let hex: String = raw.iter().map(|byte| format!("{byte:02X}")).collect();
            command.env("INT_VECTOR_RAW", hex);
        }
        let output = command.output().expect("the fixture starts");
        let code = output.status.code().map(|code| code as u32);
        if code == Some(0xC000_0409) {
            return Seen::FastFail;
        }
        let line = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if line == "returned eax=0xc000001c" {
            return Seen::ServiceRefused;
        }
        if let Some(value) = line.strip_prefix("returned eax=") {
            return Seen::Returned(parse_hex(value) as u32);
        }
        let Some(fields) = line.strip_prefix("exception ") else {
            return Seen::Other(format!("{line} (exit {code:x?})"));
        };
        let field = |name: &str| -> &str {
            fields
                .split(' ')
                .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
                .unwrap_or_else(|| panic!("the fixture printed no {name}: {line}"))
        };
        Seen::Exception {
            code: parse_hex(field("code")) as u32,
            flags: parse_hex(field("flags")) as u32,
            address: field("address").parse().expect("decimal"),
            params: field("params").parse().expect("decimal"),
            p0: parse_hex(field("p0")),
            p1: parse_hex(field("p1")),
            pc: field("pc").parse().expect("decimal"),
        }
    }

    // -----------------------------------------------------------------------
    // The emulated side
    // -----------------------------------------------------------------------

    struct Bare {
        x86: bool,
    }

    impl Bare {
        fn teb(&self) -> u64 {
            if self.x86 {
                0x7020_0000
            } else {
                0x7fff_0000_0000
            }
        }
    }

    impl ProcessTrait for Bare {
        fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
            None
        }
        fn get_module_base_address(&self, _name: &str) -> Option<u64> {
            None
        }
        fn list_modules(&self) -> Vec<ModuleInfo> {
            Vec::new()
        }
        fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
            None
        }
        fn create_memory(&self) -> Result<VmMemory> {
            Ok(std::sync::Arc::new(OwnedMemory::new()))
        }
        fn get_teb_address(&self) -> Result<u64> {
            Ok(self.teb())
        }
        fn get_architecture(&self) -> ProcessArchitecture {
            if self.x86 {
                ProcessArchitecture::X86
            } else {
                ProcessArchitecture::X64
            }
        }
    }

    static BARE64: Bare = Bare { x86: false };
    static BARE32: Bare = Bare { x86: true };

    /// The code page: the trap body at 0, the continuation the handler sends
    /// the thread to at `STUB`, the handler at `HANDLER`, the results at
    /// `RESULTS` (eight 8-byte slots).
    fn code_base(x86: bool) -> u64 {
        if x86 { 0x0060_0000 } else { 0x1_4000_0000 }
    }
    const STUB: u64 = 0x300;
    const HANDLER: u64 = 0x400;
    const REGISTER: u64 = 0x600;
    const RESULTS: u64 = 0x800;
    const DONE: u32 = 0x600D;

    fn assemble(x86: bool, at: u64, build: impl FnOnce(&mut CodeAssembler)) -> Vec<u8> {
        let mut assembler = CodeAssembler::new(if x86 { 32 } else { 64 }).unwrap();
        build(&mut assembler);
        assembler.assemble(at).unwrap()
    }

    /// The vectored handler: store the record's code, flags, address,
    /// parameter count, first two parameters and the context's PC, send the
    /// thread to `STUB`, and answer `EXCEPTION_CONTINUE_EXECUTION`.
    fn handler(x86: bool) -> Vec<u8> {
        let base = code_base(x86);
        let results = base + RESULTS;
        assemble(x86, base + HANDLER, |a| {
            if x86 {
                a.mov(ecx, dword_ptr(esp + 4)).unwrap();
                a.mov(edx, dword_ptr(ecx)).unwrap();
                a.mov(ecx, dword_ptr(ecx + 4)).unwrap();
                let r = results as u32;
                for (slot, offset) in [
                    (0u32, 0u32),
                    (1, 4),
                    (2, 0xC),
                    (3, 0x10),
                    (4, 0x14),
                    (5, 0x18),
                ] {
                    a.mov(eax, dword_ptr(edx + offset)).unwrap();
                    a.mov(dword_ptr(r + slot * 8), eax).unwrap();
                }
                a.mov(eax, dword_ptr(ecx + 0xB8)).unwrap();
                a.mov(dword_ptr(r + 6 * 8), eax).unwrap();
                a.mov(dword_ptr(ecx + 0xB8), (base + STUB) as u32).unwrap();
                a.mov(eax, 0xFFFF_FFFFu32).unwrap();
                a.ret_1(4).unwrap();
            } else {
                a.mov(r8, qword_ptr(rcx)).unwrap();
                a.mov(r9, qword_ptr(rcx + 8)).unwrap();
                a.mov(r10, results).unwrap();
                for (slot, offset, wide) in [
                    (0u32, 0u32, false),
                    (1, 4, false),
                    (2, 0x10, true),
                    (3, 0x18, false),
                    (4, 0x20, true),
                    (5, 0x28, true),
                ] {
                    if wide {
                        a.mov(rax, qword_ptr(r8 + offset)).unwrap();
                    } else {
                        a.mov(eax, dword_ptr(r8 + offset)).unwrap();
                    }
                    a.mov(qword_ptr(r10 + slot * 8), rax).unwrap();
                }
                a.mov(rax, qword_ptr(r9 + 0xF8)).unwrap();
                a.mov(qword_ptr(r10 + 6 * 8), rax).unwrap();
                a.mov(rax, base + STUB).unwrap();
                a.mov(qword_ptr(r9 + 0xF8), rax).unwrap();
                a.mov(eax, 0xFFFF_FFFFu32).unwrap();
                a.ret().unwrap();
            }
        })
    }

    fn run_at(executor: &mut FunctionExecutor<'_>, x86: bool, at: u64) -> Result<u64> {
        if x86 {
            let outcome = executor.execute_win32_function(
                at,
                Abi::Cdecl32,
                vec![],
                ReturnKind::InRegister,
            )?;
            Ok(u64::from(outcome.eax))
        } else {
            executor.execute_function(at, vec![])?;
            Ok(executor.get_return_value())
        }
    }

    fn emulated(x86: bool, row: &Row) -> Seen {
        let process: &'static Bare = if x86 { &BARE32 } else { &BARE64 };
        let mut executor = FunctionExecutor::new(process).unwrap();
        executor.install_windows_environment().unwrap();
        let base = code_base(x86);
        {
            let memory = &mut executor.vm_context.engine.memory;
            memory.map(base, 0x1000, Permission::ALL).unwrap();
            memory
                .map(process.teb(), 0x2000, Permission::READ | Permission::WRITE)
                .unwrap();
        }
        let add_handler = executor
            .windows_environment()
            .unwrap()
            .trampoline("AddVectoredExceptionHandler")
            .expect("AddVectoredExceptionHandler is registered");
        let register = assemble(x86, base + REGISTER, |a| {
            if x86 {
                a.push((base + HANDLER) as i32).unwrap();
                a.push(1).unwrap();
                a.mov(eax, add_handler as u32).unwrap();
                a.call(eax).unwrap();
                a.ret().unwrap();
            } else {
                a.sub(rsp, 0x28).unwrap();
                a.mov(ecx, 1u32).unwrap();
                a.mov(rdx, base + HANDLER).unwrap();
                a.mov(rax, add_handler).unwrap();
                a.call(rax).unwrap();
                a.add(rsp, 0x28).unwrap();
                a.ret().unwrap();
            }
        });
        let stub = assemble(x86, base + STUB, |a| {
            a.mov(eax, DONE).unwrap();
            a.ret().unwrap();
        });
        let mut body = vec![0xB8];
        body.extend_from_slice(&row.eax.to_le_bytes());
        body.extend(row.trap_bytes());
        body.push(0xC3);
        {
            let memory = &mut executor.vm_context.engine.memory;
            memory.write(base, &body).unwrap();
            memory.write(base + STUB, &stub).unwrap();
            memory.write(base + HANDLER, &handler(x86)).unwrap();
            memory.write(base + REGISTER, &register).unwrap();
            memory.write(base + RESULTS, &[0; 64]).unwrap();
        }
        assert_ne!(
            run_at(&mut executor, x86, base + REGISTER).unwrap(),
            0,
            "AddVectoredExceptionHandler hands back a handle"
        );

        match run_at(&mut executor, x86, base) {
            Ok(value) if value as u32 == DONE => {}
            Ok(value) => return Seen::Returned(value as u32),
            Err(error) => {
                let text = format!("{error:#}");
                if text.contains("__fastfail") {
                    return Seen::FastFail;
                }
                if text.contains("unhandled Windows syscall") {
                    return Seen::ServiceRefused;
                }
                return Seen::Other(text);
            }
        }
        let mut slots = [0u8; 56];
        executor
            .vm_context
            .engine
            .memory
            .read(base + RESULTS, &mut slots)
            .unwrap();
        let slot = |n: usize| u64::from_le_bytes(slots[n * 8..n * 8 + 8].try_into().unwrap());
        let offset = |value: u64| {
            let value = if x86 { value as u32 as u64 } else { value };
            value.wrapping_sub(base) as i64
        };
        Seen::Exception {
            code: slot(0) as u32,
            flags: slot(1) as u32,
            address: offset(slot(2)),
            params: slot(3) as u32,
            p0: slot(4),
            p1: slot(5),
            pc: offset(slot(6)),
        }
    }

    /// The host fills only `NumberParameters` slots; past those it leaves
    /// whatever was there, so those are not compared.
    fn counted(seen: Seen) -> Seen {
        match seen {
            Seen::Exception {
                code,
                flags,
                address,
                params,
                p0,
                p1,
                pc,
            } => Seen::Exception {
                code,
                flags,
                address,
                params,
                p0: if params > 0 { p0 } else { 0 },
                p1: if params > 1 { p1 } else { 0 },
                pc,
            },
            other => other,
        }
    }

    fn compare(x86: bool) {
        let Some(fixtures) = fixtures() else {
            return;
        };
        let exe = if x86 { &fixtures.x86 } else { &fixtures.x64 };
        let rows = rows(x86);
        let hosts: Vec<Seen> = std::thread::scope(|scope| {
            let chunks: Vec<_> = rows
                .chunks(rows.len().div_ceil(8))
                .map(|chunk| {
                    scope.spawn(move || chunk.iter().map(|row| host(exe, row)).collect::<Vec<_>>())
                })
                .collect();
            chunks
                .into_iter()
                .flat_map(|chunk| chunk.join().unwrap())
                .collect()
        });
        let mut wrong = Vec::new();
        for (row, host) in rows.iter().zip(hosts) {
            let host = counted(host);
            let emulated = counted(emulated(x86, row));
            if host != emulated {
                wrong.push(format!(
                    "{row:?}\n    host     {host:?}\n    emulated {emulated:?}"
                ));
            }
        }
        assert!(
            wrong.is_empty(),
            "{} of {} INT rows differ from the {} host:\n{}",
            wrong.len(),
            rows.len(),
            if x86 { "WoW64" } else { "x64" },
            wrong.join("\n")
        );
    }

    #[test]
    fn every_int_vector_answers_as_the_x64_host_does() {
        compare(false);
    }

    #[test]
    fn every_int_vector_answers_as_the_wow64_host_does() {
        compare(true);
    }
}
