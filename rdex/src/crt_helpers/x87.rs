//! The x86 CRT functions that work on the x87 register stack, which no
//! ordinary calling convention describes: the conversions behind `(int)x`
//! (`_ftol` and its kin) and the maths functions an optimising compiler
//! calls with its operands already loaded (`_CIpow` and its kin).
//!
//! A name decides the role, or, for a body without one that starts by using
//! an operand its caller left in `ST0`, its runs do: the first role of
//! [`TRIED`] they all fit. A body in the image is run on inputs that tell
//! the roles apart, on two or more control words, and once more as if
//! the CRT had found a processor with SSE2 (the file's data says it has
//! not looked yet). Only what every run shows is reported.

use remu64::Register;
use remu64::cpu::{FPU_TAG_EMPTY, FpuState};
use remu64::f80::F80;

use super::{GprSet, HelperBody, Identity};
use crate::cancel::{CancelProbe, Cancelled, Checkpoint};
use crate::parsed_image::ParsedImage;
use crate::pe_image::PeImage;
use crate::sandbox::{Ending, GPRS, Run, Sandbox, SandboxError, Spec, Word};

/// What an x87 helper computes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum X87Role {
    /// Pops `ST0` and returns it as an integer, truncated whatever the
    /// control word's rounding mode: in `eax`, or `edx:eax` for 64 bits.
    ToInteger {
        /// 32 or 64. The other bits of `edx:eax` are not part of the
        /// result.
        bits: u8,
        /// Whether the result is signed.
        signed: bool,
    },
    /// Pops its operands and pushes the result.
    Math(X87Function),
}

impl X87Role {
    /// How many values it pops.
    #[must_use]
    pub fn pops(self) -> u8 {
        match self {
            X87Role::ToInteger { .. } => 1,
            X87Role::Math(function) => 1 + u8::from(function.is_binary()),
        }
    }

    /// How many values it pushes.
    #[must_use]
    pub fn pushes(self) -> u8 {
        u8::from(matches!(self, X87Role::Math(_)))
    }
}

/// The C function a maths helper computes. The first C argument of a
/// function of two is in `ST1` and the second in `ST0`: `pow`'s base,
/// `atan2`'s `y` and `fmod`'s dividend are in `ST1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(missing_docs, reason = "each is the C function of its name")]
pub enum X87Function {
    Acos,
    Asin,
    Atan,
    Atan2,
    Cos,
    Cosh,
    Exp,
    Fmod,
    Log,
    Log10,
    Pow,
    Sin,
    Sinh,
    Sqrt,
    Tan,
    Tanh,
}

impl X87Function {
    /// Whether it takes two arguments.
    #[must_use]
    pub fn is_binary(self) -> bool {
        matches!(
            self,
            X87Function::Atan2 | X87Function::Fmod | X87Function::Pow
        )
    }

    fn of(self, first: f64, second: f64) -> f64 {
        match self {
            X87Function::Acos => second.acos(),
            X87Function::Asin => second.asin(),
            X87Function::Atan => second.atan(),
            X87Function::Atan2 => first.atan2(second),
            X87Function::Cos => second.cos(),
            X87Function::Cosh => second.cosh(),
            X87Function::Exp => second.exp(),
            X87Function::Fmod => first % second,
            X87Function::Log => second.ln(),
            X87Function::Log10 => second.log10(),
            X87Function::Pow => first.powf(second),
            X87Function::Sin => second.sin(),
            X87Function::Sinh => second.sinh(),
            X87Function::Sqrt => second.sqrt(),
            X87Function::Tan => second.tan(),
            X87Function::Tanh => second.tanh(),
        }
    }
}

/// One x87 helper.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct X87Helper {
    /// Where it is.
    pub body: HelperBody,
    /// What it computes.
    pub role: X87Role,
    /// What decided the role.
    pub identity: Identity,
    /// What it does to its caller beside its role.
    pub effect: X87Effect,
}

impl X87Helper {
    pub(super) fn is_at(&self, at: u32) -> bool {
        matches!(self.body, HelperBody::InImage { rva, .. } if rva == at)
    }
}

/// Where an x87 helper's effect comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum X87Effect {
    /// Every run did what the role says.
    Observed(X87Observed),
    /// Only the name is known: the body is another module's, or its runs
    /// could not be finished.
    ByName {
        /// Why, in a sentence.
        why: String,
    },
    /// A run did not do what the name promises: do not use the role.
    Refuted {
        /// What it did, in a sentence.
        why: String,
    },
}

/// What the runs of an x87 helper showed, on those runs and no others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct X87Observed {
    /// The general registers some run changed, the result's included.
    pub clobbered: GprSet,
    /// Whether some run changed a status flag.
    pub flags_changed: bool,
    /// The integer returned for a NaN. `None` for a maths function, and
    /// when it depends on the processor the CRT finds.
    pub nan: Option<u64>,
    /// The integer returned for `1e30`, as [`nan`](Self::nan).
    pub overflow: Option<u64>,
}

const I32: X87Role = X87Role::ToInteger {
    bits: 32,
    signed: true,
};
const U32: X87Role = X87Role::ToInteger {
    bits: 32,
    signed: false,
};
const I64: X87Role = X87Role::ToInteger {
    bits: 64,
    signed: true,
};
const U64: X87Role = X87Role::ToInteger {
    bits: 64,
    signed: false,
};

/// The C names. The CRT's `_ftol3`, `_dtol3` and their kin take `xmm0`.
const NAMES: &[(&str, X87Role)] = &[
    ("_ftol", I64),
    ("_ftol2", I64),
    ("_ftol2_sse", I32),
    ("_ftol2_sse_excpt", I32),
    ("_ftoi2", I32),
    ("_ftoui2", U32),
    ("_ftoul2", U64),
    ("_ftoul2_legacy", U64),
    ("_CIacos", X87Role::Math(X87Function::Acos)),
    ("_CIasin", X87Role::Math(X87Function::Asin)),
    ("_CIatan", X87Role::Math(X87Function::Atan)),
    ("_CIatan2", X87Role::Math(X87Function::Atan2)),
    ("_CIcos", X87Role::Math(X87Function::Cos)),
    ("_CIcosh", X87Role::Math(X87Function::Cosh)),
    ("_CIexp", X87Role::Math(X87Function::Exp)),
    ("_CIfmod", X87Role::Math(X87Function::Fmod)),
    ("_CIlog", X87Role::Math(X87Function::Log)),
    ("_CIlog10", X87Role::Math(X87Function::Log10)),
    ("_CIpow", X87Role::Math(X87Function::Pow)),
    ("_CIsin", X87Role::Math(X87Function::Sin)),
    ("_CIsinh", X87Role::Math(X87Function::Sinh)),
    ("_CIsqrt", X87Role::Math(X87Function::Sqrt)),
    ("_CItan", X87Role::Math(X87Function::Tan)),
    ("_CItanh", X87Role::Math(X87Function::Tanh)),
];

/// The role `name` gives an x86 body: written as in C (`_ftol2`) or as a
/// symbol (`__ftol2`), after any `module!`.
pub(super) fn role_of_name(name: &str) -> Option<X87Role> {
    let bare = name.rsplit('!').next().unwrap_or(name);
    let find = |name: &str| {
        NAMES
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, role)| *role)
    };
    find(bare).or_else(|| find(bare.strip_prefix('_')?))
}

/// What lies under the operands: a helper leaves it alone.
const BELOW: [f64; 2] = [1234.5, -0.0625];
/// Nearest and 53 bits (the CRT's), nearest and 64 bits, up, down.
const CONTROLS: [u16; 4] = [0x27f, 0x37f, 0xb7f, 0x77f];
/// A processor level past every one the CRT's switches ask for.
const SSE2_AND_MORE: u32 = 6;
const FLAGS: u64 = 0x202;
const STATUS_FLAGS: u64 = 0x8d5;

/// One input: the operands from `ST0` down, and what must come back.
struct Case {
    operands: Vec<f64>,
    wanted: Wanted,
}

enum Wanted {
    Integer(u64),
    Near(f64),
    Nan,
    Overflow,
}

fn cases(role: X87Role) -> Vec<Case> {
    let case = |operands: &[f64], wanted| Case {
        operands: operands.to_vec(),
        wanted,
    };
    match role {
        X87Role::ToInteger { bits, signed } => {
            let mut values = vec![0.75, 0.0, 2.2, 2.7, 1e9 + 0.5];
            if signed {
                values.extend([-0.75, -2.2, -2.7, -2_147_483_648.0]);
            }
            if bits == 64 || !signed {
                values.push(3e9 + 0.5);
            }
            if bits == 64 {
                values.push(5e9 + 0.5);
            }
            if bits == 64 && signed {
                values.push(-5e9 - 0.5);
            }
            if bits == 64 && !signed {
                values.push(1.5e19);
            }
            let mut cases: Vec<Case> = values
                .into_iter()
                .map(|x: f64| {
                    let whole = if signed { x as i64 as u64 } else { x as u64 };
                    case(&[x], Wanted::Integer(whole))
                })
                .collect();
            cases.push(case(&[f64::NAN], Wanted::Nan));
            cases.push(case(&[1e30], Wanted::Overflow));
            cases
        }
        X87Role::Math(function) if function.is_binary() => [(7.0, 3.0), (2.5, 0.5), (0.5, 2.0)]
            .iter()
            .map(|&(first, second)| {
                case(&[second, first], Wanted::Near(function.of(first, second)))
            })
            .collect(),
        X87Role::Math(function) => [0.25, 0.5, 0.875]
            .iter()
            .map(|&x| case(&[x], Wanted::Near(function.of(0.0, x))))
            .collect(),
    }
}

/// Why a certificate ended early.
enum Stop {
    Cancelled,
    ByName(String),
    Refuted(String),
}

impl From<SandboxError> for Stop {
    fn from(error: SandboxError) -> Self {
        Stop::ByName(format!("no run could be laid: {error:?}"))
    }
}

struct Runner<'s, 'a, 'c> {
    sandbox: &'s Sandbox<'a>,
    entry: u64,
    role: X87Role,
    checkpoint: &'s Checkpoint<'c>,
    spent: u64,
}

impl Runner<'_, '_, '_> {
    fn run(&mut self, control: u16, case: &Case, overrides: &[(u64, Word)]) -> Result<Run, Stop> {
        let mut fpu = FpuState {
            control_word: control,
            top: (8 - BELOW.len() - case.operands.len()) as u8,
            ..FpuState::default()
        };
        for (i, &value) in case.operands.iter().chain(&BELOW).enumerate() {
            fpu.write_st(i as u8, F80::from_f64(value));
        }
        let mut registers: Vec<(Register, u64)> = (0..8)
            .filter(|&n| n != 4)
            .map(|n| (GPRS[n], marker(n)))
            .collect();
        registers.push((Register::RFLAGS, FLAGS));
        let run = self.sandbox.run(
            &Spec {
                entry: self.entry,
                args: &[],
                callee_pops: false,
                table: &[],
                overrides,
                returns: &[],
                stack_limit: None,
                registers: &registers,
                sp_bias: 0,
                x87: Some(&fpu),
            },
            self.checkpoint,
        )?;
        self.spent = self.spent.saturating_add(run.steps + LAYING);
        match &run.ending {
            Ending::Cancelled => Err(Stop::Cancelled),
            Ending::Returned => Ok(run),
            other => {
                let import = match other {
                    Ending::Import(i) => self.sandbox.import_name(*i),
                    _ => None,
                };
                Err(Stop::ByName(format!(
                    "its run on {:?} did not return: {}",
                    case.operands,
                    import.map_or_else(|| format!("{other:?}"), |name| format!("it called {name}"))
                )))
            }
        }
    }

    /// Judge one run; the integer it returned, for a conversion.
    fn judge(&self, control: u16, case: &Case, run: &Run) -> Result<u64, Stop> {
        let refuted = |what: String| {
            Err(Stop::Refuted(format!(
                "on {:?} with control word {control:#x} it {what}",
                case.operands
            )))
        };
        let fpu = &run.x87;
        if !run.balanced {
            return refuted("moved the stack pointer".into());
        }
        if fpu.control_word != control {
            return refuted(format!("left control word {:#x}", fpu.control_word));
        }
        let pushed = usize::from(self.role.pushes());
        let depth = (0..8).filter(|&i| fpu.tag_of(i) != FPU_TAG_EMPTY).count();
        let below =
            (0..BELOW.len()).all(|i| fpu.read_st((pushed + i) as u8) == F80::from_f64(BELOW[i]));
        if depth != pushed + BELOW.len() || !below {
            return refuted(format!(
                "left {depth} values on the x87 stack, not {}, or changed those under its operands",
                pushed + BELOW.len()
            ));
        }
        let mut whole = run.registers[0] & 0xffff_ffff;
        let mut mask = 0xffff_ffff;
        if matches!(self.role, X87Role::ToInteger { bits: 64, .. }) {
            whole |= (run.registers[2] & 0xffff_ffff) << 32;
            mask = u64::MAX;
        }
        match case.wanted {
            Wanted::Integer(wanted) if whole != wanted & mask => {
                refuted(format!("returned {whole:#x}, not {:#x}", wanted & mask))
            }
            Wanted::Near(wanted) => {
                let got = fpu.read_st(0).to_f64();
                if (got - wanted).abs() <= 1e-9 * wanted.abs().max(1.0) {
                    Ok(0)
                } else {
                    refuted(format!("returned {got}, not {wanted}"))
                }
            }
            _ => Ok(whole),
        }
    }

    fn is_writable(&self, va: u64) -> bool {
        let image = self.sandbox.image();
        let rva = va.wrapping_sub(image.base());
        image.sections().iter().any(|s| {
            s.characteristics & object::pe::IMAGE_SCN_MEM_WRITE.0 != 0
                && (u64::from(s.rva)..u64::from(s.end_rva())).contains(&rva)
        })
    }

    fn certify(&mut self) -> Result<X87Observed, Stop> {
        let mut out = X87Observed {
            clobbered: GprSet::EMPTY,
            flags_changed: false,
            nan: None,
            overflow: None,
        };
        let (mut nan, mut overflow) = (Vec::new(), Vec::new());
        for case in cases(self.role) {
            for control in CONTROLS {
                let mut switches: Vec<(u64, Word)> = Vec::new();
                loop {
                    let run = self.run(control, &case, &switches)?;
                    let whole = self.judge(control, &case, &run)?;
                    match case.wanted {
                        Wanted::Nan => nan.push(whole),
                        Wanted::Overflow => overflow.push(whole),
                        _ => {}
                    }
                    for n in (0..8).filter(|&n| n != 4) {
                        if run.registers[n] & 0xffff_ffff != marker(n) {
                            out.clobbered.0 |= 1 << n;
                        }
                    }
                    out.flags_changed |= (run.rflags ^ FLAGS) & STATUS_FLAGS != 0;
                    // A switch the CRT sets at start: read as a word, and a
                    // small number in the file.
                    let known = switches.len();
                    for &(va, value) in &run.image_words_read {
                        if value < SSE2_AND_MORE
                            && self.is_writable(va)
                            && !switches.iter().any(|(at, _)| *at == va)
                        {
                            switches.push((va, Word::Value(SSE2_AND_MORE.into())));
                        }
                    }
                    if switches.len() == known {
                        break;
                    }
                }
            }
        }
        let same = |values: &[u64]| {
            let first = *values.first()?;
            values.iter().all(|&v| v == first).then_some(first)
        };
        out.nan = same(&nan);
        out.overflow = same(&overflow);
        Ok(out)
    }
}

/// How many instructions [`takes_st0`] reads.
const LOOK: usize = 40;

/// What one look counts as in the image's code-scan budget, in bytes.
pub(super) const LOOK_BYTES: u64 = 64;
/// How much code [`branch_targets`] reads at once.
pub(super) const SCAN_STEP: usize = 0x1000;

/// Where the `call rel32`s and `jmp rel32`s that start in one step of the
/// code from `at` go. Every byte that could be one is taken as one.
pub(super) fn branch_targets(image: &PeImage, at: u32, end: u32) -> impl Iterator<Item = u32> {
    let last = (u64::from(at) + SCAN_STEP as u64 + 4).min(u64::from(end)) as usize;
    let code = crate::work_meter::image(image)
        .get(at as usize..last)
        .unwrap_or_default()
        .into_owned();
    (0..code.len().saturating_sub(4)).filter_map(move |i| {
        let [0xe8 | 0xe9, a, b, c, d] = code[i..i + 5] else {
            return None;
        };
        let next = at.wrapping_add(i as u32 + 5);
        Some(next.wrapping_add(u32::from_le_bytes([a, b, c, d])))
    })
}

/// Whether the body at `rva` uses `ST0` before it loads anything there: an
/// operand its caller left. Read along its `jmp`s; a conditional one is
/// taken not to jump.
pub(super) fn takes_st0(image: &PeImage, rva: u32) -> bool {
    use iced_x86::Mnemonic as M;
    let memory = crate::work_meter::image(image);
    let mut at = u64::from(rva);
    let mut zero = false;
    for _ in 0..LOOK {
        let Some(code) = usize::try_from(at)
            .ok()
            .and_then(|at| memory.get(at..at.checked_add(15)?))
        else {
            return false;
        };
        let mut decoder = iced_x86::Decoder::with_ip(32, &code, at, iced_x86::DecoderOptions::NONE);
        let instruction = crate::work_meter::decode(&mut decoder);
        at = instruction.next_ip();
        match instruction.mnemonic() {
            // `fldz; fucomip st, st(1)`: the operand's sign.
            M::Fldz => zero = true,
            M::Fucomip | M::Fcomip if zero => return true,
            _ if zero => return false,
            M::Jmp if instruction.is_jmp_short_or_near() => {
                at = instruction.near_branch_target();
            }
            M::INVALID | M::Ret | M::Jmp | M::Call | M::Int3 => return false,
            M::Fst | M::Fstp | M::Fist | M::Fistp | M::Fisttp | M::Fxch | M::Fxam => return true,
            M::Fld if instruction.op0_register().is_st() => return true,
            _ if instruction.fpu_stack_increment_info().writes_top() => return false,
            _ => {}
        }
    }
    false
}

/// The roles an unnamed body is tried as. A conversion to 64 bits also fits
/// the 32-bit roles, so the wider ones are first, and the unsigned of them,
/// which the signed body does not fit.
pub(super) const TRIED: [X87Role; 20] = {
    let mut tried = [U64; 20];
    tried[1] = I64;
    tried[2] = U32;
    tried[3] = I32;
    let mut i = 0;
    while i < 16 {
        tried[4 + i] = NAMES[NAMES.len() - 16 + i].1;
        i += 1;
    }
    tried
};

/// What laying one run costs of the image's step budget, so that many short
/// runs are bounded too.
const LAYING: u64 = 64;

/// What a register holds before a run.
fn marker(n: usize) -> u64 {
    0x5a00_1100 + n as u64 * 0x0101
}

/// Run the body at `rva` as `role`; the effect, and the instructions spent.
pub(super) fn certify(
    parsed: &ParsedImage<'_>,
    rva: u32,
    role: X87Role,
    cancel: Option<&CancelProbe>,
) -> Result<(X87Effect, u64), Cancelled> {
    let checkpoint = Checkpoint::new(cancel);
    let imports = parsed.imports_with_notes().map(|(i, _)| i).ok();
    let image = parsed.image();
    let sandbox = match Sandbox::new(image, imports) {
        Ok(sandbox) => sandbox,
        Err(error) => {
            let why = format!("no sandbox could be laid: {error:?}");
            return Ok((X87Effect::ByName { why }, 0));
        }
    };
    let mut runner = Runner {
        sandbox: &sandbox,
        entry: image.base().saturating_add(u64::from(rva)),
        role,
        checkpoint: &checkpoint,
        spent: 0,
    };
    let effect = match runner.certify() {
        Ok(observed) => X87Effect::Observed(observed),
        Err(Stop::Cancelled) => return Err(Cancelled),
        Err(Stop::ByName(why)) => X87Effect::ByName { why },
        Err(Stop::Refuted(why)) => X87Effect::Refuted { why },
    };
    Ok((effect, runner.spent))
}
