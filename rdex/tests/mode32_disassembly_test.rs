//! The two rdex disassemblers, pointed at a guest that is **not** 64 bits.
//!
//! # What this file is for
//!
//! `rdex` runs 32-bit guests: [`FunctionExecutor::execute_win32_function`] is
//! the whole 32-bit calling path, and [`VMContext::new`] puts the engine in
//! [`EngineMode::Mode32`] whenever the process source says `X86`. Two places in
//! `rdex` build their own `iced_x86::Decoder` rather than asking the engine
//! what it decoded, and both used to pass a literal `64`:
//!
//! * [`InstructionTracer::trace_instruction`] — every line of every trace.
//! * [`ExecutionController::format_instruction_error`] — the faulting
//!   instruction in a failure message, including **its length**.
//!
//! # Why a roster, and why this one
//!
//! A test that traces 64-bit code proves nothing here: the two bitnesses agree
//! about most encodings, which is exactly why a hardcoded `64` survived in a
//! crate whose 32-bit path is half its reason to exist. So every case below is
//! an encoding that the two modes read *differently*, and
//! [`the_roster_is_made_of_encodings_the_two_modes_disagree_about`] refuses to
//! let a case that cannot tell the modes apart count towards the floors.
//!
//! The set is taken from the tree rather than invented here.
//! `remu64/tests/differential/decode.rs` is the roster of "bytes that mean a
//! different instruction in 32-bit mode than in 64-bit" — `40`/`48` as
//! `INC`/`DEC r32` against REX, `63` as `ARPL` against `MOVSXD`, `mod=00
//! rm=101` as an absolute address against a RIP-relative one, `D6` as `SALC`
//! against #UD. `remu64/tests/differential/mode32_forms.rs` is the census's
//! list of `CODE32` rows with no `CODE64` twin at all, which is where the
//! `66`-prefixed `INC`/`DEC r16`, the group-1 `82` alias and the segment
//! `PUSH`/`POP` forms come from, and `remu64/tests/differential/bcd.rs` is
//! where `DAA`/`DAS`/`AAA`/`AAS`/`AAM`/`AAD` come from. The remainder —
//! `PUSHA`/`POPA`, `INTO`, the far `JMP`/`CALL ptr16:32`, `LES`/`LDS`/`BOUND`
//! and the `67` address-size prefix — are named in those files' "deliberately
//! absent" sections as things that exist only outside long mode.
//!
//! # Which of the two possible claims this proves
//!
//! `iced_x86` is on both sides of any comparison rdex could make against a
//! disassembler, so "ask iced at bitness 32 and check rdex agrees" would prove
//! only that an argument was threaded, not that the answer is right. This file
//! therefore does not do that. Each case carries **a written-down 32-bit
//! reading and length** — a constant in this file, which no amount of
//! threading a wrong value can move — and the behavioural tests assert against
//! those constants. `iced_x86` at bitness 64 is used in exactly one place,
//! [`the_roster_is_made_of_encodings_the_two_modes_disagree_about`], and there
//! it establishes a property of the *encodings* rather than checking rdex's
//! answer: the same thing
//! `decode.rs::the_same_bytes_are_something_else_at_bitness_64` does for the
//! differential oracle's roster.
//!
//! One case is stronger than a written-down constant, and it is
//! [`the_engine_that_executes_the_bytes_agrees_about_their_length`]: it takes
//! the length from **remu64's own decode loop** running in `Mode32`, which is
//! the length the differential oracle proves against this host's CPU through a
//! compatibility-mode excursion. That composes hardware → remu64's Mode32
//! decode → the length `format_instruction_error` prints, and it is the only
//! chain in this file that reaches real silicon.
//!
//! [`FunctionExecutor::execute_win32_function`]: rdex::FunctionExecutor::execute_win32_function
//! [`VMContext::new`]: rdex::VMContext

use std::cell::RefCell;
use std::io::Write;
use std::rc::Rc;

use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter};
use rdex::ExecutionController;
use rdex::process_trait::{ModuleInfo, ProcessArchitecture, ProcessTrait, VmMemory};
use rdex::tracer::InstructionTracer;
use remu64::memory::MemoryTrait;
use remu64::{Engine, EngineMode, HookAction, HookManager, OwnedMemory, Permission};

/// Where every case is decoded from. Above 64 KiB so that nothing about the
/// address itself is special, and fixed so that the RIP-relative reading of the
/// absolute-`disp32` cases is a constant this file can write down.
const IP: u64 = 0x1000;

/// One encoding the two modes disagree about.
struct Divergent {
    /// What the case is called when it fails.
    name: &'static str,
    /// The instruction as a 32-bit assembler would emit it — exactly the bytes,
    /// with nothing after them, which is what
    /// [`HookManager::on_code`] hands the tracer.
    bytes: &'static [u8],
    /// What the instruction *is* at 32 bits, in Intel syntax, written down here
    /// rather than computed. This is the constant a threading bug cannot move.
    text32: &'static str,
    /// How long the instruction is at 32 bits. The number
    /// `format_instruction_error` prints, and the one a REX misreading corrupts.
    len32: usize,
}

/// The roster. See the module header for where each block comes from.
///
/// `rustfmt::skip` because the value of a table like this is that a row is one
/// line and a missing or duplicated encoding is visible by eye; expanded to
/// five lines a row it is 200 lines nobody reads.
#[rustfmt::skip]
const ROSTER: &[Divergent] = &[
    // `40+r` / `48+r`: `INC`/`DEC r32` outside long mode, a REX prefix inside
    // it. `decode.rs::inc_and_dec_are_not_rex_prefixes` is the precedent.
    Divergent { name: "inc eax", bytes: &[0x40], text32: "inc eax", len32: 1 },
    Divergent { name: "inc ecx", bytes: &[0x41], text32: "inc ecx", len32: 1 },
    Divergent { name: "inc edx", bytes: &[0x42], text32: "inc edx", len32: 1 },
    Divergent { name: "inc ebx", bytes: &[0x43], text32: "inc ebx", len32: 1 },
    Divergent { name: "inc esp", bytes: &[0x44], text32: "inc esp", len32: 1 },
    Divergent { name: "inc ebp", bytes: &[0x45], text32: "inc ebp", len32: 1 },
    Divergent { name: "inc esi", bytes: &[0x46], text32: "inc esi", len32: 1 },
    Divergent { name: "inc edi", bytes: &[0x47], text32: "inc edi", len32: 1 },
    Divergent { name: "dec eax", bytes: &[0x48], text32: "dec eax", len32: 1 },
    Divergent { name: "dec ecx", bytes: &[0x49], text32: "dec ecx", len32: 1 },
    Divergent { name: "dec edx", bytes: &[0x4A], text32: "dec edx", len32: 1 },
    Divergent { name: "dec ebx", bytes: &[0x4B], text32: "dec ebx", len32: 1 },
    Divergent { name: "dec esp", bytes: &[0x4C], text32: "dec esp", len32: 1 },
    Divergent { name: "dec ebp", bytes: &[0x4D], text32: "dec ebp", len32: 1 },
    Divergent { name: "dec esi", bytes: &[0x4E], text32: "dec esi", len32: 1 },
    Divergent { name: "dec edi", bytes: &[0x4F], text32: "dec edi", len32: 1 },
    // `66 40+r` / `66 48+r`: the 16-bit siblings, which `mode32_forms.rs`
    // carries as `CODE32` rows with no 64-bit twin.
    Divergent { name: "inc ax", bytes: &[0x66, 0x40], text32: "inc ax", len32: 2 },
    Divergent { name: "dec bx", bytes: &[0x66, 0x4B], text32: "dec bx", len32: 2 },
    // `63 /r`: `ARPL` outside long mode, `MOVSXD` inside it.
    Divergent { name: "arpl bx,ax", bytes: &[0x63, 0xC3], text32: "arpl bx,ax", len32: 2 },
    // `mod=00 rm=101`: an absolute `disp32` outside long mode, RIP-relative
    // inside it — so the wrong bitness names an address that moves with `IP`.
    Divergent {
        name: "mov ecx,[disp32]",
        bytes: &[0x8B, 0x0D, 0x00, 0x05, 0x00, 0x00],
        text32: "mov ecx,[500h]",
        len32: 6,
    },
    Divergent {
        name: "add [disp32],eax",
        bytes: &[0x01, 0x05, 0x00, 0x05, 0x00, 0x00],
        text32: "add [500h],eax",
        len32: 6,
    },
    // `67`: the address-size prefix, whose *default* inverts with the mode. At
    // 32 bits it selects 16-bit addressing; at 64 bits, 32-bit addressing.
    Divergent { name: "mov eax,[bx]", bytes: &[0x67, 0x8B, 0x07], text32: "mov eax,[bx]", len32: 3 },
    // `D6`: `SALC` outside long mode, #UD inside it.
    Divergent { name: "salc", bytes: &[0xD6], text32: "salc", len32: 1 },
    // The segment `PUSH`/`POP` one-byte forms, all #UD in long mode.
    Divergent { name: "push es", bytes: &[0x06], text32: "push es", len32: 1 },
    Divergent { name: "pop es", bytes: &[0x07], text32: "pop es", len32: 1 },
    Divergent { name: "push cs", bytes: &[0x0E], text32: "push cs", len32: 1 },
    Divergent { name: "push ss", bytes: &[0x16], text32: "push ss", len32: 1 },
    Divergent { name: "pop ss", bytes: &[0x17], text32: "pop ss", len32: 1 },
    Divergent { name: "push ds", bytes: &[0x1E], text32: "push ds", len32: 1 },
    Divergent { name: "pop ds", bytes: &[0x1F], text32: "pop ds", len32: 1 },
    // `82 /r ib`: the group-1 alias of `80 /r ib`, which exists only outside
    // long mode. Three bytes there, and not an instruction at all here.
    Divergent { name: "add al,1 (82 alias)", bytes: &[0x82, 0xC0, 0x01], text32: "add al,1", len32: 3 },
    // `60`/`61`: `PUSHAD`/`POPAD`, #UD in long mode.
    Divergent { name: "pushad", bytes: &[0x60], text32: "pushad", len32: 1 },
    Divergent { name: "popad", bytes: &[0x61], text32: "popad", len32: 1 },
    // The BCD adjusts, all #UD in long mode — `bcd.rs`'s six.
    Divergent { name: "daa", bytes: &[0x27], text32: "daa", len32: 1 },
    Divergent { name: "das", bytes: &[0x2F], text32: "das", len32: 1 },
    Divergent { name: "aaa", bytes: &[0x37], text32: "aaa", len32: 1 },
    Divergent { name: "aas", bytes: &[0x3F], text32: "aas", len32: 1 },
    Divergent { name: "aam", bytes: &[0xD4, 0x0A], text32: "aam 0Ah", len32: 2 },
    Divergent { name: "aad", bytes: &[0xD5, 0x0A], text32: "aad 0Ah", len32: 2 },
    // `CE`: `INTO`, #UD in long mode.
    Divergent { name: "into", bytes: &[0xCE], text32: "into", len32: 1 },
    // The far transfers with an immediate `ptr16:32`, seven bytes here and #UD
    // in long mode — the widest length divergence in the roster.
    Divergent {
        name: "jmp far ptr16:32",
        bytes: &[0xEA, 0x00, 0x10, 0x00, 0x00, 0x08, 0x00],
        text32: "jmp far 00001000h,8",
        len32: 7,
    },
    Divergent {
        name: "call far ptr16:32",
        bytes: &[0x9A, 0x00, 0x10, 0x00, 0x00, 0x08, 0x00],
        text32: "call far 00001000h,8",
        len32: 7,
    },
    // `C4`/`C5`/`62`: `LES`, `LDS` and `BOUND` outside long mode; inside it the
    // same opcodes introduce a VEX or EVEX prefix, so the misreading swallows
    // whatever follows.
    Divergent { name: "les", bytes: &[0xC4, 0x01], text32: "les eax,[ecx]", len32: 2 },
    Divergent { name: "lds", bytes: &[0xC5, 0x01], text32: "lds eax,[ecx]", len32: 2 },
    Divergent {
        name: "bound",
        bytes: &[0x62, 0x01],
        text32: "bound eax,qword ptr [ecx]",
        len32: 2,
    },
];

/// The floor on how many encodings the roster drives that the two modes read
/// differently.
///
/// A floor rather than an equality so that adding a case is not a two-line
/// edit, and it is 45 because that is what the roster holds today: sixteen
/// one-byte `INC`/`DEC r32`, two `66`-prefixed `r16` siblings, `ARPL`, two
/// absolute-`disp32` forms, one `67` address-size case, `SALC`, seven segment
/// `PUSH`/`POP`s, the `82` alias, `PUSHAD`/`POPAD`, six BCD adjusts, `INTO`,
/// two far `ptr16:32` transfers, and `LES`/`LDS`/`BOUND`.
///
/// [`the_roster_is_made_of_encodings_the_two_modes_disagree_about`] holds the
/// other half of the ratchet: the count of roster entries that read the *same*
/// under both modes must be zero, so the floor cannot be met by padding the
/// roster with encodings that could not have caught this bug.
const DIVERGENT_FLOOR: usize = 45;

/// The floor on how many of those change **length**, not merely text, when a
/// 16-byte window at the fault address is decoded at the wrong bitness.
///
/// This is the specific claim `format_instruction_error` rests on, and it is
/// separate from [`DIVERGENT_FLOOR`] because the two are different failures. A
/// wrong mnemonic is a wrong word in a message; a wrong length is a wrong byte
/// column and a wrong `(n bytes)` figure — the message says the processor read
/// two bytes where it read one. 39 of the 45 do it; the six that do not are
/// `ARPL`, the two absolute-`disp32` forms, the `67` case and `AAM`/`AAD`,
/// which are the same length under both readings and diverge only in what they
/// say.
const LENGTH_DIVERGENT_FLOOR: usize = 39;

/// The floor on how many roster cases are executed by **remu64 itself** in
/// `Mode32` in
/// [`the_engine_that_executes_the_bytes_agrees_about_their_length`].
///
/// Sixteen: the one-byte `INC`/`DEC r32` family, which is the block whose
/// misreading as REX is the whole defect. It is a floor on *executed* cases
/// rather than on attempted ones, because an encoding remu64 declines to run
/// yields no length from the engine and so proves nothing about the chain.
const ENGINE_EXECUTED_FLOOR: usize = 16;

/// The instruction bytes as a caller reading a window at the fault address
/// would have them: the encoding, then whatever follows it in the code stream.
///
/// `format_instruction_error` takes such a window and *decides for itself*
/// where the instruction ends, which is the whole reason the bitness matters
/// there more than it does in the tracer — the tracer is handed exactly one
/// instruction by the engine and cannot mistake its length.
///
/// The filler is `0x90`. It is a one-byte `NOP` under both readings, so nothing
/// about the divergence this file measures is an artefact of the padding: what
/// changes is only how many of those bytes the *first* instruction absorbs.
fn window(bytes: &[u8]) -> Vec<u8> {
    let mut window = bytes.to_vec();
    window.resize(16, 0x90);
    window
}

/// Decode the first instruction in `bytes` at `bitness`, and give back its
/// length and its Intel-syntax text.
///
/// Used only to establish what the *wrong* bitness would have said — never to
/// check what rdex says. See the module header.
fn read_at(bitness: u32, bytes: &[u8]) -> (usize, String) {
    let mut decoder = Decoder::with_ip(bitness, bytes, IP, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    decoder.decode_out(&mut instruction);
    let mut text = String::new();
    IntelFormatter::new().format(&instruction, &mut text);
    (instruction.len(), text)
}

/// A `Write` a test can read back, for [`InstructionTracer::new_with_output`].
#[derive(Clone, Default)]
struct Captured(Rc<RefCell<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8(self.0.borrow().clone()).expect("the tracer writes UTF-8")
    }
}

/// One traced line for `bytes`, from an engine in `mode`.
///
/// Colour is forced off rather than left to `colored`'s tty sniffing so that
/// the assertion is on the text and not on whether the harness happened to be
/// attached to a terminal.
fn traced(mode: EngineMode, bytes: &[u8]) -> String {
    colored::control::set_override(false);
    let sink = Captured::default();
    let mut tracer = InstructionTracer::new_with_output(true, Box::new(sink.clone()));
    let engine: Engine<OwnedMemory> = Engine::new(mode);
    tracer
        .trace_instruction(IP, bytes, &engine, None)
        .expect("writing to a Vec cannot fail");
    sink.text()
}

/// The least a [`ProcessTrait`] can be, reporting the architecture it is asked
/// to report. `format_instruction_error` consults it for the module name and —
/// since this change — for the bitness to decode at.
struct Guest(ProcessArchitecture);

impl ProcessTrait for Guest {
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
    fn create_memory(&self) -> anyhow::Result<VmMemory> {
        Ok(std::sync::Arc::new(OwnedMemory::new()))
    }
    fn get_teb_address(&self) -> anyhow::Result<u64> {
        Ok(0)
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        self.0
    }
}

/// The message `format_instruction_error` builds for a window at [`IP`].
///
/// It never returns `Ok`, which is documented on the function itself, so the
/// `Err` is the result and unwrapping the `Ok` arm would be the bug.
fn fault_report(architecture: ProcessArchitecture, bytes: &[u8]) -> String {
    let error = ExecutionController::format_instruction_error(
        &Guest(architecture),
        IP,
        &window(bytes),
        remu64::EmulatorError::UnsupportedInstruction("under test".to_string()),
    )
    .expect_err("format_instruction_error never returns Ok");
    format!("{error}")
}

/// The roster is fit for its purpose, and stays fit.
///
/// Two ratchets in one test, because they fail for different reasons. The
/// floors catch a roster that shrank; the zero-cap catches a roster that grew
/// with cases that cannot tell the two modes apart — which is the failure that
/// would let this file go green while the bug came back, since a case both
/// bitnesses agree about passes before the fix as well as after it.
#[test]
fn the_roster_is_made_of_encodings_the_two_modes_disagree_about() {
    let mut agree_on_everything = Vec::new();
    let mut length_divergent = 0usize;

    for case in ROSTER {
        // As the tracer sees it: exactly the instruction, no trailing bytes.
        let (len64, text64) = read_at(64, case.bytes);
        if (len64, text64.as_str()) == (case.len32, case.text32) {
            agree_on_everything.push(case.name);
        }
        // As `format_instruction_error` sees it: a window it must find the end
        // of by itself.
        let (window_len64, _) = read_at(64, &window(case.bytes));
        if window_len64 != case.len32 {
            length_divergent += 1;
        }
    }

    assert!(
        agree_on_everything.is_empty(),
        "these cases read identically under both bitnesses, so they would pass \
         against the hardcoded 64 this file exists to catch and must not count \
         towards the floor: {agree_on_everything:?}"
    );
    assert!(
        ROSTER.len() >= DIVERGENT_FLOOR,
        "the roster drives {} mode-divergent encodings, below the floor of \
         {DIVERGENT_FLOOR}",
        ROSTER.len()
    );
    assert!(
        length_divergent >= LENGTH_DIVERGENT_FLOOR,
        "only {length_divergent} of the roster's encodings change *length* when \
         a window is read at the wrong bitness, below the floor of \
         {LENGTH_DIVERGENT_FLOOR}; that is the claim `format_instruction_error` \
         rests on"
    );
}

/// Reusing the formatter must not carry one instruction's width into the next.
/// A ten-byte immediate also exercises the hex column extending past 26 bytes.
#[test]
fn numeric_trace_columns_survive_reuse_toggle_and_sink_failure() {
    colored::control::set_override(false);
    let sink = Captured::default();
    let mut tracer = InstructionTracer::new_with_output(false, Box::new(sink.clone()));
    let mut engine: Engine<OwnedMemory> = Engine::new(EngineMode::Mode64);
    engine.reg_write(remu64::Register::RAX, 0x1234);
    let long = [0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8]; // mov rax, imm64
    let short = [0x48, 0xff, 0xc0]; // inc rax

    tracer.trace_instruction(IP, &short, &engine, None).unwrap();
    assert_eq!(tracer.get_instruction_count(), 0);
    assert!(sink.text().is_empty());
    tracer.set_enabled(true);
    for bytes in [&long[..], &short, &long] {
        tracer.trace_instruction(IP, bytes, &engine, None).unwrap();
    }
    let text = sink.text();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 3);
    for (i, (line, bytes)) in lines.iter().zip([&long[..], &short, &long]).enumerate() {
        // Independent plain rendering; placing a suffix after a *minimum*
        // width also handles an overlong disassembly without truncation.
        let (_, disasm) = read_at(64, bytes);
        let hex = bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let body = format!("{hex:26} {disasm}");
        let expected = format!(
            "[{:06}] 0x{IP:016x} {body:59}  \t RAX=0000000000001234",
            i + 1
        );
        assert_eq!(**line, expected);
    }

    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut tracer = InstructionTracer::new_with_output(true, Box::new(Broken));
    let err = tracer
        .trace_instruction(IP, &short, &engine, None)
        .unwrap_err();
    assert_eq!(
        err.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::BrokenPipe
    );
    assert_eq!(tracer.get_instruction_count(), 1);
}

/// A trace of a `Mode32` guest names the instruction the guest actually ran.
#[test]
fn a_mode32_trace_names_the_instruction_the_guest_ran() {
    for case in ROSTER {
        let line = traced(EngineMode::Mode32, case.bytes);
        assert!(
            line.contains(case.text32),
            "tracing {} ({:02x?}) under Mode32 produced\n  {}\nwhich does not \
             contain the 32-bit reading `{}`",
            case.name,
            case.bytes,
            line.trim_end(),
            case.text32
        );
    }
}

/// And a trace of a `Mode64` guest still names the 64-bit reading, so the fix
/// cannot be "swap one literal for another".
#[test]
fn a_mode64_trace_still_reads_the_bytes_as_long_mode() {
    for case in ROSTER {
        let (_, text64) = read_at(64, case.bytes);
        let line = traced(EngineMode::Mode64, case.bytes);
        assert!(
            line.contains(text64.trim()),
            "tracing {} ({:02x?}) under Mode64 produced\n  {}\nwhich does not \
             contain the 64-bit reading `{}`",
            case.name,
            case.bytes,
            line.trim_end(),
            text64
        );
    }
}

/// A fault report for an `X86` guest gives the instruction's 32-bit length —
/// the number, the byte column, and the text — not a REX misreading of it.
#[test]
fn a_fault_report_for_a_32_bit_guest_gives_the_32_bit_length() {
    for case in ROSTER {
        let message = fault_report(ProcessArchitecture::X86, case.bytes);
        assert!(
            message.contains(&format!("({} bytes)", case.len32)),
            "the report for {} ({:02x?}) does not say `({} bytes)`:\n{message}",
            case.name,
            case.bytes,
            case.len32
        );
        let expected_hex = case
            .bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            message.contains(&format!("[{expected_hex}]")),
            "the report for {} shows a byte column other than `[{expected_hex}]`:\n{message}",
            case.name
        );
        assert!(
            message.contains(case.text32),
            "the report for {} does not disassemble it as `{}`:\n{message}",
            case.name,
            case.text32
        );
    }
}

/// And a fault report for an `X64` guest is unchanged, for the same reason as
/// the `Mode64` trace above.
#[test]
fn a_fault_report_for_a_64_bit_guest_still_reads_long_mode() {
    for case in ROSTER {
        let (len64, text64) = read_at(64, &window(case.bytes));
        let message = fault_report(ProcessArchitecture::X64, case.bytes);
        assert!(
            message.contains(&format!("({len64} bytes)")),
            "the X64 report for {} ({:02x?}) does not say `({len64} bytes)`:\n{message}",
            case.name,
            case.bytes
        );
        if text64.trim() != "(bad)" {
            assert!(
                message.contains(text64.trim()),
                "the X64 report for {} does not disassemble it as `{text64}`:\n{message}",
                case.name
            );
        }
    }
}

/// Counts the length remu64's own decode loop found, for every instruction it
/// executed.
#[derive(Default)]
struct RecordLengths(Vec<usize>);

impl HookManager<OwnedMemory> for RecordLengths {
    fn on_code(
        &mut self,
        _engine: &mut Engine<OwnedMemory>,
        _address: u64,
        size: usize,
    ) -> remu64::Result<HookAction> {
        self.0.push(size);
        Ok(HookAction::Continue)
    }
}

/// The one case in this file whose reference is not a constant: the length the
/// report prints is the length **remu64 decoded and executed** in `Mode32`.
///
/// This is what makes the file an oracle rather than a spelling test. remu64's
/// `Mode32` decoding is what the differential oracle proves against this host's
/// CPU through a compatibility-mode excursion — `remu64/tests/differential/`,
/// which runs the one-byte `INC`/`DEC r32` family in
/// `decode.rs::inc_and_dec_are_not_rex_prefixes` — so agreeing with the engine
/// here composes into agreeing with hardware. The written-down `len32` is
/// asserted against the engine too, so a wrong constant in this file is caught
/// rather than believed.
///
/// Only the encodings remu64 actually runs can take part; the rest yield no
/// length from the engine. [`ENGINE_EXECUTED_FLOOR`] is what stops that
/// shrinking to nothing.
#[test]
fn the_engine_that_executes_the_bytes_agrees_about_their_length() {
    const CODE: u64 = IP;
    let mut executed = 0usize;

    for case in ROSTER {
        let mut engine: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
        engine
            .memory
            .map(CODE, 0x1000, Permission::ALL)
            .expect("mapping a fresh page");
        // The stack, for the roster's pushes and pops.
        engine
            .memory
            .map(0x8000, 0x2000, Permission::READ | Permission::WRITE)
            .expect("mapping a fresh page");
        engine.reg_write(remu64::Register::ESP, 0x9000);
        engine
            .memory
            .write(CODE, &window(case.bytes))
            .expect("the page was just mapped");

        let mut lengths = RecordLengths::default();
        if engine
            .emu_start_with_hooks(CODE, 0, 0, 1, &mut lengths)
            .is_err()
        {
            continue;
        }
        let Some(&size) = lengths.0.first() else {
            continue;
        };
        executed += 1;

        assert_eq!(
            size, case.len32,
            "remu64 decoded {} ({:02x?}) as {size} bytes in Mode32, but this \
             file writes its length down as {}",
            case.name, case.bytes, case.len32
        );
        let message = fault_report(ProcessArchitecture::X86, case.bytes);
        assert!(
            message.contains(&format!("({size} bytes)")),
            "remu64 executed {size} bytes of {}, but the fault report does not \
             say `({size} bytes)`:\n{message}",
            case.name
        );
    }

    assert!(
        executed >= ENGINE_EXECUTED_FLOOR,
        "remu64 executed only {executed} of the roster's encodings in Mode32, \
         below the floor of {ENGINE_EXECUTED_FLOOR}; without those the length \
         claim rests on a constant in this file and nothing else"
    );
}
