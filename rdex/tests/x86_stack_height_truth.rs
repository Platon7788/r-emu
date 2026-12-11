//! The x86 walk against the truth of an execution (task x86-call-stack 1.4,
//! review finding 7): generated 32-bit programs run in remu64 with a shadow
//! call stack, stopped at many points, and walked. Host-free.
//!
//! The fuzz oracle (`fuzz_oracles/stack32.rs`) checks that a frame's return
//! address sits in its slot and follows a call; it cannot tell a *wrong*
//! caller from a right one. Here the shadow stack is the truth: every
//! `call` the engine executes pushes `(return address, the slot it was
//! written to)` and every `ret` pops it. At each stop:
//!
//! - **Precision 1.0.** Every frame after the context's is a shadow entry,
//!   in order from the top: a `StackHeight` or chain frame is `(return
//!   address, slot + 4)`; a `LeafReturn` frame is the top entry's return
//!   address (its slot is the context's ESP, or elsewhere when the
//!   function moved its return address and returns through a copy). The order check
//!   lets a frame skip live calls: recall counts those. A frame the shadow stack does not have
//!   fails, with the program and the stop named.
//! - **Recall is printed and floored**: the shadow entries the walk found,
//!   over all of them.
//!
//! The programs are what a compiler emits for x86 (`/O2 /Oy` and not):
//! frameless and framed functions, callee-saved pushes, locals by `sub esp`
//! with 8- and 32-bit immediates (and `add esp, -n`), stdcall and cdecl
//! cleanup, `_alloca` (`sub esp, eax`) and realignment (`and esp, -16`) in
//! framed functions, `leave` and `lea esp, [ebp-n]` epilogues, balanced
//! branches, a counted loop around calls, a jump table, calls through a
//! register loaded from memory (a virtual call: the bytes name no target),
//! and functions whose frame is built and torn down by helpers shaped like
//! MSVC's `__SEH_prolog4`/`__SEH_epilog4` (byte for byte but for the `fs:`
//! accesses, which are `nop`s here): the prologue moves its own return
//! address, sets its caller's EBP, and moves ESP by a size read from the
//! stack; the epilogue pops its own return address. Seeded
//! SplitMix64, so a failure reproduces from its seed:
//! `X86_TRUTH_SEED=<n> X86_TRUTH_PROGRAMS=1 cargo test -p rdex --test x86_stack_height_truth -- --nocapture`.

use rdex::{CallStackOptions, Frame, FrameKind, ModuleHit, ThreadContext, UnwindTables};
use remu64::memory::{MemoryTrait, OwnedMemory};
use remu64::{Engine, EngineMode, HookAction, HookManager, Permission, Register};

const CODE: u64 = 0x40_0000;
const CODE_SIZE: usize = 0x1_0000;
const DATA: u64 = 0x50_0000;
const STACK: u64 = 0x10_0000;
const STACK_SIZE: usize = 0x2_0000;
const STACK_TOP: u64 = STACK + STACK_SIZE as u64 - 0x100;

struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// One generated function's shape.
#[derive(Debug, Clone)]
struct Shape {
    framed: bool,
    saves: usize,
    locals: u32,
    dynamic: Option<Dynamic>,
    stdcall: bool,
    args: u32,
    /// Uses EDI as a loop counter (and so saves it).
    looped: bool,
    table: bool,
    /// Built by the SEH4-shaped helpers, with this many bytes of locals.
    seh: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
enum Dynamic {
    Alloca,
    Realign,
}

/// Code being emitted, with labels resolved at the end.
struct Asm {
    bytes: Vec<u8>,
    fixups: Vec<(usize, Fixup)>,
}

enum Fixup {
    /// A rel32 to function `n`.
    Function(usize),
}

impl Asm {
    fn at(&self) -> usize {
        self.bytes.len()
    }
    fn put(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }
    fn imm32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }
    /// `call rel32` to an offset already emitted.
    fn call_at(&mut self, offset: usize) {
        self.put(&[0xE8]);
        let rel = offset as i64 - (self.at() as i64 + 4);
        self.imm32(rel as i32 as u32);
    }
    fn call(&mut self, function: usize) {
        self.put(&[0xE8]);
        self.fixups.push((self.at(), Fixup::Function(function)));
        self.imm32(0);
    }
    /// `sub esp, n` (or `add esp, -n`), in the encoding a compiler picks.
    fn grow(&mut self, n: u32, rng: &mut SplitMix) {
        if n == 0 {
            return;
        }
        if n <= 128 && rng.chance(30) {
            self.put(&[0x83, 0xC4, (n as i32).wrapping_neg() as u8]);
        } else if n <= 127 {
            self.put(&[0x83, 0xEC, n as u8]);
        } else {
            self.put(&[0x81, 0xEC]);
            self.imm32(n);
        }
    }
    /// `add esp, n` (or `sub esp, -n`).
    fn shrink(&mut self, n: u32, rng: &mut SplitMix) {
        if n == 0 {
            return;
        }
        if n <= 128 && rng.chance(30) {
            self.put(&[0x83, 0xEC, (n as i32).wrapping_neg() as u8]);
        } else if n <= 127 {
            self.put(&[0x83, 0xC4, n as u8]);
        } else {
            self.put(&[0x81, 0xC4]);
            self.imm32(n);
        }
    }
}

/// MSVC's `__SEH_prolog4`, the `fs:` accesses replaced by `push 0` and
/// `nop`s and the cookie by an immediate.
const SEH_PROLOG4: &[u8] = &[
    0x6A, 0x00, // push offset _except_handler4 (here 0)
    0x6A, 0x00, // push dword ptr fs:[0] (here 0)
    0x8B, 0x44, 0x24, 0x10, // mov eax, [esp+10h]
    0x89, 0x6C, 0x24, 0x10, // mov [esp+10h], ebp
    0x8D, 0x6C, 0x24, 0x10, // lea ebp, [esp+10h]
    0x2B, 0xE0, // sub esp, eax
    0x53, 0x56, 0x57, // push ebx; push esi; push edi
    0xB8, 0x4E, 0xE6, 0x40, 0xBB, // mov eax, __security_cookie
    0x31, 0x45, 0xFC, // xor [ebp-4], eax
    0x33, 0xC5, // xor eax, ebp
    0x50, // push eax
    0x89, 0x65, 0xE8, // mov [ebp-18h], esp
    0xFF, 0x75, 0xF8, // push dword ptr [ebp-8]
    0x8B, 0x45, 0xFC, // mov eax, [ebp-4]
    0xC7, 0x45, 0xFC, 0xFE, 0xFF, 0xFF, 0xFF, // mov dword ptr [ebp-4], -2
    0x89, 0x45, 0xF8, // mov [ebp-8], eax
    0x8D, 0x45, 0xF0, // lea eax, [ebp-10h]
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // mov fs:[0], eax
    0xC3, // ret
];

/// MSVC's `__SEH_epilog4`, `fs:` replaced by `nop`s.
const SEH_EPILOG4: &[u8] = &[
    0x8B, 0x4D, 0xF0, // mov ecx, [ebp-10h]
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // mov fs:[0], ecx
    0x59, 0x5F, 0x5F, 0x5E, 0x5B, // pop ecx; pop edi; pop edi; pop esi; pop ebx
    0x8B, 0xE5, // mov esp, ebp
    0x5D, // pop ebp
    0x51, // push ecx
    0xC3, // ret
];

const SAVES: [u8; 3] = [0x53, 0x56, 0x57]; // push ebx, esi, edi
const RESTORES: [u8; 3] = [0x5B, 0x5E, 0x5F];

/// A program: function `n` calls only functions above `n`; function 0 is
/// called from a stub at `CODE`.
struct Program {
    code: Vec<u8>,
    data: Vec<u8>,
    shapes: Vec<Shape>,
    /// Each function's offset in `code`.
    starts: Vec<usize>,
}

impl Program {
    /// The function holding `pc`, by index.
    fn function_at(&self, pc: u64) -> Option<usize> {
        let offset = pc.checked_sub(CODE)? as usize;
        self.starts.iter().rposition(|&start| start <= offset)
    }
}

fn generate(rng: &mut SplitMix) -> Program {
    let count = 2 + rng.below(6) as usize;
    let shapes: Vec<Shape> = (0..count)
        .map(|_| {
            let framed = rng.chance(40);
            let looped = rng.chance(25);
            Shape {
                framed,
                saves: if looped { 3 } else { rng.below(4) as usize },
                locals: [0u32, 4, 8, 0x40, 0x80, 0x84, 0x100][rng.below(7) as usize],
                dynamic: (framed && rng.chance(40)).then(|| {
                    if rng.chance(50) {
                        Dynamic::Alloca
                    } else {
                        Dynamic::Realign
                    }
                }),
                stdcall: rng.chance(50),
                args: rng.below(4) as u32,
                looped,
                table: rng.chance(20),
                seh: None,
            }
        })
        .collect::<Vec<Shape>>()
        .into_iter()
        .map(|mut shape: Shape| {
            if rng.chance(20) {
                // The helpers save EBX, ESI and EDI and set EBP.
                shape.seh = Some([8u32, 0x10, 0x20, 0x40][rng.below(4) as usize]);
                shape.framed = false;
                shape.saves = 0;
                shape.locals = 0;
                shape.dynamic = None;
            }
            shape
        })
        .collect();
    let mut asm = Asm {
        bytes: Vec::new(),
        fixups: Vec::new(),
    };
    let mut data = Vec::new();
    // The stub: call f0; jmp $.
    asm.call(0);
    asm.put(&[0xEB, 0xFE]);
    let prolog = asm.at();
    asm.put(SEH_PROLOG4);
    let epilog = asm.at();
    asm.put(SEH_EPILOG4);
    let mut starts = vec![0usize; count];
    // Function addresses a call through a register reads: (data offset,
    // function).
    let mut pointers = Vec::new();
    for (n, shape) in shapes.iter().enumerate() {
        while !asm.at().is_multiple_of(16) {
            asm.put(&[0xCC]);
        }
        starts[n] = asm.at();
        if shape.framed {
            asm.put(&[0x55, 0x8B, 0xEC]);
        }
        if let Some(size) = shape.seh {
            // push size; push scopetable; call __SEH_prolog4
            asm.put(&[0x6A, size as u8, 0x68]);
            asm.imm32(DATA as u32);
            asm.call_at(prolog);
        }
        for save in &SAVES[..shape.saves] {
            asm.put(&[*save]);
        }
        asm.grow(shape.locals, rng);
        match shape.dynamic {
            // mov eax, n; sub esp, eax
            Some(Dynamic::Alloca) => {
                asm.put(&[0xB8]);
                asm.imm32(4 * (1 + rng.below(8) as u32));
                asm.put(&[0x2B, 0xE0]);
            }
            // and esp, -16
            Some(Dynamic::Realign) => asm.put(&[0x83, 0xE4, 0xF0]),
            None => {}
        }
        if shape.dynamic.is_none() && shape.locals >= 8 && rng.chance(70) {
            // Decoys: this function's own return address copied into its
            // locals, so a slot at a wrong height holds a return that
            // follows a call to this very function. A walker whose height
            // is off by any multiple of 4 inside the locals takes one.
            let height = 4 * (u32::from(shape.framed) + shape.saves as u32) + shape.locals;
            // mov eax, [esp + height]
            asm.put(&[0x8B, 0x84, 0x24]);
            asm.imm32(height);
            for _ in 0..1 + rng.below(4) {
                let offset = 4 * rng.below(u64::from(shape.locals / 4)) as u32;
                // mov [esp + offset], eax
                asm.put(&[0x89, 0x84, 0x24]);
                asm.imm32(offset);
            }
        }
        if shape.looped {
            // mov edi, 2
            asm.put(&[0xBF]);
            asm.imm32(2);
        }
        let loop_top = asm.at();
        let callees: Vec<usize> = (n + 1..count).filter(|_| rng.chance(60)).collect();
        for &callee in &callees {
            let target = &shapes[callee];
            if rng.chance(30) {
                // A balanced branch: test eax, eax; jz +2; push eax; pop eax.
                asm.put(&[0x85, 0xC0, 0x74, 0x02, 0x50, 0x58]);
            }
            if shape.table {
                // xor eax, eax; jmp [eax*4 + table]; the one case follows.
                let table = DATA + data.len() as u64;
                asm.put(&[0x33, 0xC0, 0xFF, 0x24, 0x85]);
                asm.imm32(table as u32);
                data.extend_from_slice(&((CODE as usize + asm.at()) as u32).to_le_bytes());
            }
            if rng.chance(50) {
                for _ in 0..target.args {
                    asm.put(&[0x6A, rng.below(100) as u8]);
                }
            } else {
                // Decoys above the return slot: each argument is this very
                // call's return address (`push imm32`, five bytes each), so
                // a height too high by any argument's distance lands on a
                // return that follows a call to the callee.
                let ret = CODE as usize + asm.at() + 5 * target.args as usize + 5;
                for _ in 0..target.args {
                    asm.put(&[0x68]);
                    asm.imm32(ret as u32);
                }
            }
            if rng.chance(25) {
                // mov eax, [pointer]; call eax: a call the bytes do not
                // resolve.
                let pointer = DATA + data.len() as u64;
                pointers.push((data.len(), callee));
                data.extend_from_slice(&[0; 4]);
                asm.put(&[0xA1]);
                asm.imm32(pointer as u32);
                asm.put(&[0xFF, 0xD0]);
            } else {
                asm.call(callee);
            }
            if !target.stdcall {
                asm.shrink(4 * target.args, rng);
            }
        }
        if shape.looped {
            // dec edi; jnz loop_top
            asm.put(&[0x4F]);
            let back = loop_top as i64 - (asm.at() as i64 + 6);
            asm.put(&[0x0F, 0x85]);
            asm.imm32(back as i32 as u32);
        }
        // A leaf with no callee still does work the walk can stop in.
        asm.put(&[0x90, 0x90]);
        // The epilogue.
        if shape.seh.is_some() {
            asm.call_at(epilog);
        } else if shape.framed {
            let rebuild = shape.dynamic.is_some() || rng.chance(50);
            if shape.saves == 0 && rebuild && rng.chance(50) {
                asm.put(&[0xC9]); // leave
            } else {
                if !rebuild {
                    asm.shrink(shape.locals, rng);
                } else if shape.saves == 0 {
                    asm.put(&[0x8B, 0xE5]); // mov esp, ebp
                } else {
                    // lea esp, [ebp - 4 * saves]
                    asm.put(&[0x8D, 0x65, (-(4 * shape.saves as i32)) as u8]);
                }
                for restore in RESTORES[..shape.saves].iter().rev() {
                    asm.put(&[*restore]);
                }
                asm.put(&[0x5D]); // pop ebp
            }
        } else {
            asm.shrink(shape.locals, rng);
            for restore in RESTORES[..shape.saves].iter().rev() {
                asm.put(&[*restore]);
            }
        }
        if shape.stdcall && shape.args > 0 {
            asm.put(&[0xC2]);
            asm.put(&((4 * shape.args) as u16).to_le_bytes());
        } else {
            asm.put(&[0xC3]);
        }
    }
    let mut code = asm.bytes;
    for (at, fixup) in asm.fixups {
        let Fixup::Function(n) = fixup;
        let rel = (starts[n] as i64 - (at as i64 + 4)) as i32;
        code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
    }
    for (at, n) in pointers {
        let address = (CODE as usize + starts[n]) as u32;
        data[at..at + 4].copy_from_slice(&address.to_le_bytes());
    }
    assert!(code.len() <= CODE_SIZE);
    Program {
        code,
        data,
        shapes,
        starts,
    }
}

/// The shadow call stack the engine's execution keeps.
#[derive(Default)]
struct Shadow {
    /// `(return address, slot)` per live call, bottom first.
    stack: Vec<(u64, u64)>,
}

impl HookManager<OwnedMemory> for Shadow {
    fn on_code(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        address: u64,
        size: usize,
    ) -> remu64::Result<HookAction> {
        let mut bytes = [0u8; 3];
        let _ = engine.memory.read(address, &mut bytes);
        let esp = engine.reg_read(Register::RSP);
        match bytes[0] {
            0xE8 => self.stack.push((address + size as u64, esp - 4)),
            // call r/m32
            0xFF if (bytes[1] >> 3) & 7 == 2 => self.stack.push((address + size as u64, esp - 4)),
            0xC3 | 0xC2 => {
                self.stack.pop();
            }
            _ => {}
        }
        Ok(HookAction::Continue)
    }
}

/// The shadow call stack: each live call's return address and its slot.
type ShadowCalls = Vec<(u64, u64)>;

/// The program loaded, run for `steps` instructions.
fn stopped(program: &Program, steps: usize) -> Option<(Engine<OwnedMemory>, ShadowCalls)> {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine
        .memory
        .map(CODE, CODE_SIZE, Permission::READ | Permission::EXEC)
        .unwrap();
    engine.memory.write_code(CODE, &program.code).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.memory.write(DATA, &program.data).unwrap();
    engine
        .memory
        .map(STACK, STACK_SIZE, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, STACK_TOP);
    engine.reg_write(Register::RBP, 0);
    let mut shadow = Shadow::default();
    engine
        .emu_start_with_hooks(CODE, 0, 0, steps, &mut shadow)
        .ok()?;
    Some((engine, shadow.stack))
}

fn modules(pc: u64) -> Option<ModuleHit> {
    (CODE..CODE + CODE_SIZE as u64)
        .contains(&pc)
        .then(|| ModuleHit {
            name: "truth32.dll".into(),
            base: CODE,
            offset: pc - CODE,
        })
}

fn walk(engine: &Engine<OwnedMemory>) -> Vec<Frame> {
    let mut context = ThreadContext::new_x86(1, 0);
    context.rip = engine.reg_read(Register::RIP);
    context.gpr[4] = engine.reg_read(Register::RSP);
    context.gpr[5] = engine.reg_read(Register::RBP);
    rdex::call_stack_with(
        &engine.memory,
        &modules,
        &context,
        &UnwindTables::new(),
        &[],
        &CallStackOptions::new(64),
    )
    .expect("an x86 context is walked")
}

#[test]
fn every_x86_frame_is_a_call_the_execution_made() {
    let seed: u64 = std::env::var("X86_TRUTH_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x5EED_0001);
    let programs: u64 = std::env::var("X86_TRUTH_PROGRAMS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);
    let mut stops = 0usize;
    let mut live = 0usize;
    let mut found = 0usize;
    let mut by_height = 0usize;
    let mut missed = std::collections::BTreeMap::<String, usize>::new();
    for program_index in 0..programs {
        let program_seed = seed.wrapping_add(program_index);
        let mut rng = SplitMix(program_seed);
        let program = generate(&mut rng);
        for _ in 0..24 {
            let steps = 1 + rng.below(400) as usize;
            let Some((engine, shadow)) = stopped(&program, steps) else {
                continue;
            };
            stops += 1;
            let frames = walk(&engine);
            let report = || {
                let ours: Vec<_> = frames.iter().map(|f| (f.rip, f.rsp, f.how)).collect();
                format!(
                    "seed {program_seed} steps {steps}\nours {ours:#x?}\nshadow (bottom first) {shadow:#x?}\nshapes {:#?}",
                    program.shapes
                )
            };
            // The truth, top first, in each frame kind's convention.
            let mut truth = shadow.iter().rev().peekable();
            for frame in &frames[1..] {
                let matched = loop {
                    let Some(&(ret, slot)) = truth.next() else {
                        break false;
                    };
                    // A `LeafReturn` frame is where the context's `ret`
                    // goes: the top call, whose slot is the context's ESP
                    // unless the function moved its return address (the
                    // SEH4 helpers re-push it, below or above where the
                    // `call` wrote it), when the `ret` reads the copy.
                    let rsp_matches = match frame.how {
                        FrameKind::LeafReturn => {
                            std::ptr::eq(frame, &frames[1]) && Some(&(ret, slot)) == shadow.last()
                        }
                        _ => frame.rsp == slot + 4,
                    };
                    if frame.rip == ret && rsp_matches {
                        break true;
                    }
                };
                assert!(
                    matched,
                    "a {:?} frame {:#x}/{:#x} is not a call the execution made, in order\n{}",
                    frame.how,
                    frame.rip,
                    frame.rsp,
                    report()
                );
                found += 1;
                by_height += usize::from(frame.how == FrameKind::StackHeight);
            }
            live += shadow.len();
            // Why recall was lost: the frame the walk stopped below, by the
            // shape of the function it stands in.
            if frames.len() <= shadow.len() {
                let last = frames.last().expect("a frame");
                let why = match program.function_at(last.rip) {
                    Some(n) => {
                        let shape = &program.shapes[n];
                        format!(
                            "{:?} in f{} seh={} framed={} dynamic={:?} table={} looped={} stop={:?}",
                            last.how,
                            usize::from(n > 0),
                            shape.seh.is_some(),
                            shape.framed,
                            shape.dynamic,
                            shape.table,
                            shape.looped,
                            last.stop.as_ref().map(|s| format!("{s:?}")
                                .split([' ', '{', '('])
                                .next()
                                .unwrap_or("")
                                .to_string())
                        )
                    }
                    None => format!("{:?} outside, stop={:?}", last.how, last.stop),
                };
                if std::env::var_os("X86_TRUTH_DUMP").is_some() && missed.is_empty() {
                    eprintln!(
                        "{why}
{}
code {:02x?}",
                        report(),
                        &program.code[..program.code.len().min(160)]
                    );
                }
                *missed.entry(why).or_default() += 1;
            }
        }
    }
    eprintln!(
        "x86 truth: {programs} programs, {stops} stops, {found}/{live} live calls found ({by_height} by stack height)"
    );
    if std::env::var_os("X86_TRUTH_WHY").is_some() {
        let mut ranked: Vec<_> = missed.iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(a.1));
        for (why, n) in ranked.iter().take(25) {
            eprintln!("{n:>7}  {why}");
        }
    }
    assert!(stops >= programs as usize * 12, "{stops} stops");
    assert!(by_height > 0, "no frame was found by stack height");
    // A floor, not the target: 81.3% measured on 2026-12-10 over 3 seeds of
    // 10,000 programs (720,000 stops, no wrong frame). The misses, by
    // `X86_TRUTH_WHY`: a frameless function's height after a call through a
    // register (its `ret N` is not known, so neither is ESP after it), a
    // jump table's cases, and a stop inside the SEH4 helpers once they moved
    // their return address.
    assert!(
        found * 100 >= live * 79,
        "x86 truth recall fell below the 79% floor: {found}/{live}"
    );
}
