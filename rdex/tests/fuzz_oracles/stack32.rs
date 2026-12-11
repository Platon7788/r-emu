//! The `x86_call_stack` target's oracle (task x86-call-stack 1.4): the
//! 32-bit stack walk, whose tier 2 decodes a function from every return
//! address the stack holds, over hostile code and a hostile stack.
//!
//! # The input
//!
//! A twelve-byte header, then the code, then the stack:
//!
//! * bytes 0..2: EIP's offset into the code (modulo its mapped size);
//! * bytes 2..4: ESP's offset into the stack (modulo, four-aligned);
//! * bytes 4..8: EBP's offset into the stack (modulo), or zero when the
//!   word is `0xFFFF_FFFF`;
//! * bytes 8..10: the code's length, at most [`CODE_MAX`] and what the
//!   input holds; the stack is the rest, at most [`STACK_MAX`].
//!
//! The code is mapped at [`MODULE`] and is the one module; the stack at
//! [`STACK`]. Both are small addresses, so a stack word that points into
//! the code is a few mutations away.
//!
//! # The oracle ([`x86_call_stack`])
//!
//! * no panic, and an x86 context is always walked;
//! * at most the frames asked for, the first the context's own;
//! * every later frame's ESP above the one before, inside the stack;
//! * every frame reached by a return (`LeafReturn`, `StackHeight`, the
//!   chain) has its return address in the slot just below its ESP (for a
//!   `ret N` frame, at the ESP of the frame above), in the module, right
//!   after a `call`;
//! * **memory**: the walk's peak at most [`PEAK`] — tier 2's work is
//!   bounded by `MAX_STACK_HEIGHT_STEPS` decoded instructions per walk,
//!   whatever the input, and each keeps one state;
//! * **work**: the walk's CPU time linear in the input.

use rdex::{CallStackOptions, FrameKind, ModuleHit, ThreadContext, UnwindTables};
use remu64::Permission;
use remu64::memory::{MemoryTrait, OwnedMemory};

use super::alloc::{Usage, measure};
use super::work::Linear;

/// Where the code is mapped.
pub const MODULE: u64 = 0x1_0000;
/// Where the stack is mapped.
pub const STACK: u64 = 0x7_0000;
/// The most code an input maps.
pub const CODE_MAX: usize = 0x2000;
/// The most stack an input maps.
pub const STACK_MAX: usize = 0x4000;
const HEADER: usize = 12;
/// The frames asked for.
const FRAMES: usize = 64;
/// The walk's peak: tier 2 keeps at most `MAX_STACK_HEIGHT_STEPS` (262,144)
/// states of a few dozen bytes each in hash maps, whatever the input.
pub const PEAK: usize = 48 << 20;

/// The work bound, per input byte and as a base: a walk decodes at most
/// the tier-2 budget, a few tens of milliseconds, plus one slot scan per
/// frame.
const WORK: Linear = Linear {
    per_unit: std::time::Duration::from_micros(20),
    base: std::time::Duration::from_secs(2),
};

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    bytes
        .get(at..at + 2)
        .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The input taken apart: the memory, the module's mapped size, and the
/// context.
pub fn parts(input: &[u8]) -> (OwnedMemory, u64, u64, ThreadContext) {
    let body = input.get(HEADER..).unwrap_or(&[]);
    let code_len = usize::from(u16_at(input, 8)).min(CODE_MAX).min(body.len());
    let (code, stack) = body.split_at(code_len);
    let stack = &stack[..stack.len().min(STACK_MAX)];
    let code_size = code_len.max(1).next_multiple_of(0x1000);
    let stack_size = stack.len().max(1).next_multiple_of(0x1000);
    let mut memory = OwnedMemory::new();
    memory
        .map(MODULE, code_size, Permission::READ | Permission::EXEC)
        .expect("the code maps");
    memory
        .write_code(MODULE, code)
        .expect("the code is written");
    memory
        .map(STACK, stack_size, Permission::READ | Permission::WRITE)
        .expect("the stack maps");
    memory.write(STACK, stack).expect("the stack is written");
    let mut context = ThreadContext::new_x86(1, 0);
    context.rip = MODULE + u64::from(u16_at(input, 0)) % code_size as u64;
    context.gpr[4] = STACK + ((u64::from(u16_at(input, 2)) % stack_size as u64) & !3);
    let ebp = u32_at(input, 4);
    context.gpr[5] = if ebp == u32::MAX {
        0
    } else {
        STACK + u64::from(ebp) % stack_size as u64
    };
    (memory, code_size as u64, stack_size as u64, context)
}

/// Whether a `call` ends at `return_address`: any of the lengths a call
/// has, decoded independently of rdex.
fn follows_a_call(memory: &OwnedMemory, return_address: u64) -> bool {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic};
    (2..=7usize).any(|length| {
        let Some(start) = return_address.checked_sub(length as u64) else {
            return false;
        };
        let mut bytes = vec![0u8; length];
        if memory.read(start, &mut bytes).is_err() {
            return false;
        }
        let mut decoder = Decoder::with_ip(32, &bytes, start, DecoderOptions::NONE);
        let instruction = decoder.decode();
        !instruction.is_invalid()
            && instruction.len() == length
            && instruction.mnemonic() == Mnemonic::Call
    })
}

/// The oracle; `Ok` says what the input reached.
pub fn x86_call_stack(input: &[u8]) -> Result<(Usage, String), String> {
    super::alloc::assert_installed("x86_call_stack");
    let (memory, code_size, stack_size, context) = parts(input);
    let modules = |pc: u64| {
        (MODULE..MODULE + code_size)
            .contains(&pc)
            .then(|| ModuleHit {
                name: "fuzz32.dll".into(),
                base: MODULE,
                offset: pc - MODULE,
            })
    };
    let options = CallStackOptions::new(FRAMES);
    let tables = UnwindTables::new();
    let ((walked, usage), cpu) = super::work::timed(|| {
        measure(|| rdex::call_stack_with(&memory, &modules, &context, &tables, &[], &options))
    });
    let n = input.len();
    if usage.peak > PEAK {
        return Err(format!(
            "a {n}-byte input held {} bytes at its peak, above {PEAK}",
            usage.peak
        ));
    }
    super::work::hold("x86_call_stack", "input bytes", cpu, n as u64, WORK)?;
    let frames = walked.map_err(|error| format!("an x86 context was not walked: {error}"))?;
    if frames.is_empty() || frames.len() > FRAMES {
        return Err(format!("{} frames for {FRAMES} asked", frames.len()));
    }
    if frames[0].how != FrameKind::Context || frames[0].rip != context.rip {
        return Err(format!(
            "the first frame is not the context's: {:x?}",
            frames[0]
        ));
    }
    let mut kinds = std::collections::BTreeMap::<String, usize>::new();
    for pair in frames.windows(2) {
        let (above, frame) = (&pair[0], &pair[1]);
        *kinds.entry(format!("{:?}", frame.how)).or_default() += 1;
        if frame.rsp <= above.rsp {
            return Err(format!("ESP did not climb: {above:x?} then {frame:x?}"));
        }
        if !(STACK..=STACK + stack_size).contains(&frame.rsp) {
            return Err(format!("a frame's ESP off the stack: {frame:x?}"));
        }
        if matches!(
            frame.how,
            FrameKind::LeafReturn | FrameKind::StackHeight | FrameKind::FramePointerChain
        ) {
            // A `ret N` frame's ESP is past the N bytes it pops: its return
            // address is the one at the context's own ESP.
            let at = if frame.how == FrameKind::LeafReturn {
                above.rsp
            } else {
                frame.rsp - 4
            };
            let slot = memory.read_u32(at).ok().map(u64::from);
            if slot != Some(frame.rip) {
                return Err(format!(
                    "{:?} frame's return address is not in the slot below its ESP ({slot:x?}): {frame:x?}",
                    frame.how
                ));
            }
            if modules(frame.rip).is_none() || !follows_a_call(&memory, frame.rip) {
                return Err(format!(
                    "{:?} frame returns where no call ends: {frame:x?}",
                    frame.how
                ));
            }
        }
    }
    let kinds: Vec<String> = kinds.iter().map(|(k, n)| format!("{n} {k}")).collect();
    Ok((
        usage,
        format!("{} frame(s): {}", frames.len(), kinds.join(", ")),
    ))
}

// ---------------------------------------------------------------------------
// The seeds: synthetic, each a shape named
// ---------------------------------------------------------------------------

/// One input: EIP and ESP offsets, EBP (`None`: zero), code pieces at their
/// offsets, stack words at their offsets.
fn input(
    eip: u16,
    esp: u16,
    ebp: Option<u32>,
    code: &[(usize, &[u8])],
    stack: &[(usize, u64)],
) -> Vec<u8> {
    let code_len = code.iter().map(|(at, b)| at + b.len()).max().unwrap_or(0);
    let stack_len = stack
        .iter()
        .map(|(at, _)| at + 4)
        .max()
        .unwrap_or(0)
        .max(0x200);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&eip.to_le_bytes());
    bytes.extend_from_slice(&esp.to_le_bytes());
    bytes.extend_from_slice(&ebp.unwrap_or(u32::MAX).to_le_bytes());
    bytes.extend_from_slice(&(code_len as u16).to_le_bytes());
    bytes.extend_from_slice(&[0, 0]);
    let mut code_bytes = vec![0xCCu8; code_len];
    for (at, piece) in code {
        code_bytes[*at..at + piece.len()].copy_from_slice(piece);
    }
    let mut stack_bytes = vec![0u8; stack_len];
    for (at, value) in stack {
        stack_bytes[*at..at + 4].copy_from_slice(&(*value as u32).to_le_bytes());
    }
    bytes.extend(code_bytes);
    bytes.extend(stack_bytes);
    bytes
}

fn call(at: usize, target: usize) -> Vec<u8> {
    let mut bytes = vec![0xE8];
    bytes.extend_from_slice(&(target.wrapping_sub(at + 5) as u32).to_le_bytes());
    bytes
}

/// The seeds, by name.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let m = |offset: usize| MODULE + offset as u64;
    // G (0x100): push ebx; push eax; call F; pop ebx; ret
    let mut g = vec![0x53, 0x50];
    g.extend(call(0x102, 0x200));
    g.extend([0x5B, 0xC3]);
    // H (0x180): push ebp; mov ebp, esp; push eax; call F; leave; ret
    let mut h = vec![0x55, 0x8B, 0xEC, 0x50];
    h.extend(call(0x184, 0x200));
    h.extend([0xC9, 0xC3]);
    // F (0x200): push edi; sub esp, 8; nop; add esp, 8; pop edi; ret 4
    let f: &[u8] = &[
        0x57, 0x83, 0xEC, 0x08, 0x90, 0x83, 0xC4, 0x08, 0x5F, 0xC2, 0x04, 0x00,
    ];
    // F2 (0x240): push edi; sub esp, eax; nop; mov edi, [ebp-4]; leave; ret 4
    let f2: &[u8] = &[
        0x57, 0x2B, 0xE0, 0x90, 0x8B, 0x7D, 0xFC, 0xC9, 0xC2, 0x04, 0x00,
    ];
    // K (0x300): call G; ret.  K2 (0x320): call H; ret
    let mut k = call(0x300, 0x100);
    k.push(0xC3);
    let mut k2 = call(0x320, 0x180);
    k2.push(0xC3);
    // K3 (0x340): call J; ret
    let mut k3 = call(0x340, 0x520);
    k3.push(0xC3);
    // L (0x400): a loop around a call to F, the height kept:
    // push esi; push 1; call F; dec ecx; jnz -10 (to push 1); pop esi; ret
    let mut l = vec![0x56, 0x6A, 0x01];
    l.extend(call(0x403, 0x200));
    l.extend([0x49, 0x75, 0xF6, 0x5E, 0xC3]);
    // S (0x500): a stub ending on `ret 4`, the context standing on it.
    let s: &[u8] = &[0xC2, 0x04, 0x00];
    // J (0x520): a jump table between the entry and the call: jmp [eax*4+..]
    // then push eax; call F.
    let mut j = vec![0xFF, 0x24, 0x85, 0x00, 0x00, 0x01, 0x00, 0x50];
    j.extend(call(0x528, 0x200));
    j.extend([0xC3]);
    let code: Vec<(usize, &[u8])> = vec![
        (0x10, &[0xE8, 0, 0, 0, 0, 0xC3]),
        (0x100, &g),
        (0x180, &h),
        (0x200, f),
        (0x240, f2),
        (0x300, &k),
        (0x320, &k2),
        (0x340, &k3),
        (0x400, &l),
        (0x500, s),
        (0x520, &j),
    ];
    vec![
        (
            "frameless-under-frameless",
            input(
                0x204,
                0x100,
                None,
                &code,
                &[
                    (0x100, m(0x305)),
                    (0x104, m(0x107)),
                    (0x10C, m(0x107)),
                    (0x118, m(0x305)),
                ],
            ),
        ),
        (
            "frameless-under-framed",
            input(
                0x204,
                0x100,
                Some(0x114),
                &code,
                &[
                    (0x10C, m(0x189)),
                    (0x114, STACK + 0x180),
                    (0x118, m(0x325)),
                    (0x184, m(0x15)),
                ],
            ),
        ),
        (
            "unknown-height-falls-back-to-the-chain",
            input(
                0x243,
                0x100,
                Some(0x200),
                &code,
                &[
                    (0x10C, m(0x107)),
                    (0x118, m(0x305)),
                    (0x204, m(0x107)),
                    (0x210, m(0x305)),
                ],
            ),
        ),
        (
            "a-loop-around-the-call",
            input(
                0x204,
                0x100,
                None,
                &code,
                &[(0x10C, m(0x408)), (0x118, m(0x15))],
            ),
        ),
        (
            "standing-on-a-ret",
            input(
                0x500,
                0x100,
                None,
                &code,
                &[(0x100, m(0x107)), (0x10C, m(0x305))],
            ),
        ),
        (
            "a-jump-table-before-the-call",
            input(
                0x204,
                0x100,
                None,
                &code,
                // J's call site is reached only through its jump table,
                // which is not followed: no height there, so K3's return
                // address is not taken.
                &[(0x10C, m(0x52D)), (0x114, m(0x345))],
            ),
        ),
        (
            "every-slot-a-return",
            input(
                0x204,
                0x100,
                Some(0x100),
                &code,
                &(0..0x80)
                    .map(|i| (0x100 + 4 * i, m([0x107, 0x189, 0x305, 0x325][i % 4])))
                    .collect::<Vec<_>>(),
            ),
        ),
    ]
}
