//! Machine state exchanged between remu64 and the reference oracle, plus the
//! seeded generator that produces it.

use remu64::Register;

/// GPRs in x86 *encoding* order, which is the order the oracle's stub uses.
pub const GPR_NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

pub const GPR_REGS: [Register; 16] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::RBX,
    Register::RSP,
    Register::RBP,
    Register::RSI,
    Register::RDI,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

pub const XMM_REGS: [Register; 16] = [
    Register::XMM0,
    Register::XMM1,
    Register::XMM2,
    Register::XMM3,
    Register::XMM4,
    Register::XMM5,
    Register::XMM6,
    Register::XMM7,
    Register::XMM8,
    Register::XMM9,
    Register::XMM10,
    Register::XMM11,
    Register::XMM12,
    Register::XMM13,
    Register::XMM14,
    Register::XMM15,
];

pub const YMM_REGS: [Register; 16] = [
    Register::YMM0,
    Register::YMM1,
    Register::YMM2,
    Register::YMM3,
    Register::YMM4,
    Register::YMM5,
    Register::YMM6,
    Register::YMM7,
    Register::YMM8,
    Register::YMM9,
    Register::YMM10,
    Register::YMM11,
    Register::YMM12,
    Register::YMM13,
    Register::YMM14,
    Register::YMM15,
];

/// The flags a data-processing instruction is defined to write: CF, PF, AF,
/// ZF, SF, OF. Everything else in RFLAGS is either system state we deliberately
/// hold fixed or a reserved bit whose value is not architecturally meaningful,
/// so comparing it would produce noise rather than findings.
pub const ARITH_FLAGS: u64 = 0x001 | 0x004 | 0x010 | 0x040 | 0x080 | 0x800;

/// The direction flag. Not an arithmetic result — nothing in the roster writes
/// it — but an *input*, and the only one that decides which way a string
/// operation walks. It has to be transferred into both engines like a register,
/// and it is compared afterwards like one: an instruction that leaves DF changed
/// has changed it wrongly, whatever else it got right.
pub const DF: u64 = 0x400;

/// Everything the harness puts into a generated state and reads back out of it.
pub const STATE_FLAGS: u64 = ARITH_FLAGS | DF;

/// Bits forced on in every generated input: bit 1 is reserved-and-always-1, and
/// IF matches the state any user-mode thread actually runs with. TF is never
/// set — a trap flag in the oracle's stub would raise a single-step exception
/// in the host process rather than produce a comparable result.
pub const RFLAGS_BASE: u64 = 0x002 | 0x200;

pub const RAX_INDEX: usize = 0;
pub const RCX_INDEX: usize = 1;
pub const RBX_INDEX: usize = 3;
pub const RSP_INDEX: usize = 4;
pub const RBP_INDEX: usize = 5;
pub const RSI_INDEX: usize = 6;
pub const RDI_INDEX: usize = 7;

/// The lane width, in bits, that a case's operands are structured around. Also
/// the width the packed coverage checks in `main.rs` interpret a result at.
pub const DEFAULT_LANES: u32 = 8;

/// The MXCSR every generated state carries: all six SSE exceptions masked,
/// round-to-nearest-even, flush-to-zero and denormals-are-zero both off.
///
/// It is a constant rather than something the generator varies, and that is a
/// scope decision with a specific reason. remu64 has no MXCSR: nothing in
/// `CpuState` holds one, and its floating point is Rust `f32`/`f64` arithmetic,
/// which on this target compiles to the very SSE instructions under test and so
/// inherits *the host's* mode. Handing the host a rounding mode remu64 cannot
/// know about would report a divergence on every draw and be silenced by
/// whoever hit it next — the same argument that keeps RDTSC out of this oracle.
///
/// Pinning it is not a no-op, though. The host's MXCSR at stub entry is
/// whatever the process left there, and a library that switched flush-to-zero on
/// would silently turn every denormal result into a signed zero and make this
/// suite's answers depend on what else linked into the test binary. Loading it
/// per run is what makes "these comparisons are round-to-nearest with denormals
/// intact" true rather than assumed, and `compare` checks the mode came back
/// unchanged.
pub const MXCSR_DEFAULT: u32 = 0x1F80;

/// The MXCSR fields that decide how a result is *rounded* rather than what
/// happened to it: rounding control, flush-to-zero, denormals-are-zero. These
/// must read back exactly as they went in; the six sticky exception-flag bits
/// below them are expected to change and are not compared.
pub const MXCSR_MODE: u32 = 0x0000_E040;

/// How a case's vector operands are shaped: as packed integers, or as packed
/// IEEE-754 values of the case's lane width.
///
/// Drawing float operands from the integer generator is not merely suboptimal,
/// it is close to useless: a uniformly random 32-bit pattern is a NaN about one
/// time in 256 and a denormal about one time in 256, and the edge values the
/// integer generator prefers — 0, 1, 2, `0x7FFFFFFF` — are, read as floats,
/// zero and a handful of indistinguishable denormals. Every interesting input a
/// floating-point instruction has (the infinities, the quiet and signalling
/// NaNs, the exponent boundaries, the values that make a product overflow or a
/// difference cancel) has to be built deliberately.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LaneKind {
    Int,
    Float,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct X86State {
    pub gpr: [u64; 16],
    pub xmm: [u128; 16],
    /// Bits 128-255 of each vector register. Transferred and compared only for
    /// a case that declares itself 256 bits wide; zero everywhere else, so a
    /// case that never asked for AVX runs through the same stub it always did.
    pub ymm_hi: [u128; 16],
    pub rflags: u64,
    pub mxcsr: u32,
}

impl X86State {
    pub fn zeroed() -> Self {
        Self {
            gpr: [0; 16],
            xmm: [0; 16],
            ymm_hi: [0; 16],
            rflags: RFLAGS_BASE,
            mxcsr: MXCSR_DEFAULT,
        }
    }

    pub fn flag_names(&self) -> String {
        const NAMED: [(u64, &str); 7] = [
            (0x001, "CF"),
            (0x004, "PF"),
            (0x010, "AF"),
            (0x040, "ZF"),
            (0x080, "SF"),
            (0x400, "DF"),
            (0x800, "OF"),
        ];
        let set: Vec<&str> = NAMED
            .iter()
            .filter(|(bit, _)| self.rflags & bit != 0)
            .map(|(_, name)| *name)
            .collect();
        if set.is_empty() {
            "-".to_string()
        } else {
            set.join("|")
        }
    }
}

/// SplitMix64. Chosen so the harness carries no RNG dependency and so a failing
/// seed reproduces exactly, on any machine, forever.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

/// Values that sit on the boundaries where carry, overflow and sign disagree —
/// the region where a plausible-looking implementation and the architecture
/// actually diverge. Uniform random operands almost never land here.
const EDGE_VALUES: [u64; 24] = [
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0001,
    0x0000_0000_0000_0002,
    0x0000_0000_0000_000F,
    0x0000_0000_0000_0010,
    0x0000_0000_0000_007F,
    0x0000_0000_0000_0080,
    0x0000_0000_0000_00FF,
    0x0000_0000_0000_7FFF,
    0x0000_0000_0000_8000,
    0x0000_0000_0000_FFFF,
    0x0000_0000_7FFF_FFFF,
    0x0000_0000_8000_0000,
    0x0000_0000_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
    0x8000_0000_0000_0000,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFE,
    0x0000_0000_0000_0020,
    0x0000_0000_0000_003F,
    0x0000_0000_0000_0040,
    0x0000_0000_0000_001F,
    0x5555_5555_5555_5555,
    0xAAAA_AAAA_AAAA_AAAA,
];

/// Structured-random: mostly edge values and near-misses, some uniform noise.
pub fn gen_value(rng: &mut Rng) -> u64 {
    match rng.below(8) {
        0..=3 => EDGE_VALUES[rng.below(EDGE_VALUES.len() as u64) as usize],
        4..=5 => {
            let base = EDGE_VALUES[rng.below(EDGE_VALUES.len() as u64) as usize];
            let delta = rng.below(5).wrapping_sub(2);
            base.wrapping_add(delta)
        }
        6 => rng.next_u64() & rng.next_u64(),
        _ => rng.next_u64(),
    }
}

/// Mask of one lane of `bits` bits.
pub fn lane_mask(bits: u32) -> u64 {
    if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// One lane's worth of value, drawn from the boundaries a lane-wise operation
/// actually turns on: the unsigned carry-out edge, the signed sign-change edge,
/// and the alternating patterns that make a lane-index mistake visible.
///
/// These are the *per-lane* analogue of `EDGE_VALUES`. Drawing a full 128-bit
/// operand uniformly and hoping a lane lands on `0x7F` is hopeless at byte
/// width and worse at word width; building the operand lane by lane puts the
/// boundary in every lane of every draw that asks for one.
fn lane_edge(rng: &mut Rng, bits: u32) -> u64 {
    let max = lane_mask(bits);
    let sign = 1u64 << (bits - 1);
    match rng.below(12) {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => max,
        4 => max - 1,
        // The signed boundary: most negative, most positive, and the two values
        // that straddle it. PCMPGT* and the saturating packs turn here.
        5 => sign,
        6 => sign - 1,
        7 => sign + 1,
        8 => 0x5555_5555_5555_5555 & max,
        9 => 0xAAAA_AAAA_AAAA_AAAA & max,
        10 => rng.next_u64() & max,
        _ => rng.next_u64() & rng.next_u64() & max,
    }
}

/// The shape of an IEEE-754 binary interchange format: how many exponent bits,
/// how many significand bits. Only the two SSE supports.
fn ieee_shape(bits: u32) -> (u32, u32) {
    match bits {
        32 => (8, 23),
        64 => (11, 52),
        other => panic!("no IEEE-754 binary format of {other} bits"),
    }
}

/// Is this lane a NaN, read as a float of `bits` bits?
pub fn lane_is_nan(v: u64, bits: u32) -> bool {
    let (exp_bits, mant_bits) = ieee_shape(bits);
    let exp = (v >> mant_bits) & ((1 << exp_bits) - 1);
    exp == (1 << exp_bits) - 1 && v & ((1 << mant_bits) - 1) != 0
}

/// Is this lane an infinity?
pub fn lane_is_inf(v: u64, bits: u32) -> bool {
    let (exp_bits, mant_bits) = ieee_shape(bits);
    let exp = (v >> mant_bits) & ((1 << exp_bits) - 1);
    exp == (1 << exp_bits) - 1 && v & ((1 << mant_bits) - 1) == 0
}

/// Is this lane a nonzero denormal?
pub fn lane_is_denormal(v: u64, bits: u32) -> bool {
    let (_, mant_bits) = ieee_shape(bits);
    let mant = v & ((1 << mant_bits) - 1);
    (v >> mant_bits) & lane_mask(bits - mant_bits - 1) == 0 && mant != 0
}

/// One lane's worth of IEEE-754 bit pattern, drawn from the classes a
/// floating-point instruction actually distinguishes.
///
/// The four special classes — zero, denormal, infinity, NaN — are what the SDM
/// writes separate rules for, so an implementation gets them wrong
/// independently of getting normal arithmetic right, and uniform random bits
/// reach three of them almost never. The exponent extremes are here because
/// overflow to infinity and underflow to a denormal are the two places a lane's
/// result stops being the obvious one, and the small exact integers because
/// they are where a conversion's rounding mode becomes visible: 2.5 rounds to 2
/// under round-half-to-even and to 3 under round-half-away-from-zero, and
/// nothing else in a random draw tells those apart.
fn float_lane(rng: &mut Rng, bits: u32) -> u64 {
    let (exp_bits, mant_bits) = ieee_shape(bits);
    let max_exp = (1u64 << exp_bits) - 1;
    let bias = (1u64 << (exp_bits - 1)) - 1;
    let mant_max = (1u64 << mant_bits) - 1;
    let sign = |s: u64, v: u64| (s << (bits - 1)) | v;
    let of = |exp: u64, mant: u64| (exp << mant_bits) | mant;
    // The value 2^k, which for k at the width of a signed integer is exactly
    // the first float a conversion to that integer cannot represent.
    let pow2 = |k: i64| of((bias as i64 + k) as u64, 0);

    let s = rng.below(2);
    match rng.below(18) {
        // Zeroes, both signs: negative zero is a distinct bit pattern that a
        // great many operations must produce or preserve exactly.
        0 => sign(s, 0),
        // Denormals: smallest, largest, and one at random.
        1 => sign(s, 1),
        2 => sign(s, mant_max),
        3 => sign(s, rng.next_u64() & mant_max | 1),
        // The normal range's two ends.
        4 => sign(s, of(1, 0)),
        5 => sign(s, of(max_exp - 1, mant_max)),
        // Infinities.
        6 => sign(s, of(max_exp, 0)),
        // The default quiet NaN — the one an invalid operation produces — and a
        // quiet NaN carrying a payload, which propagation has to preserve.
        7 => sign(s, of(max_exp, 1 << (mant_bits - 1))),
        8 => sign(
            s,
            of(
                max_exp,
                (1 << (mant_bits - 1)) | (rng.next_u64() & (mant_max >> 1)),
            ),
        ),
        // Signalling NaNs: quiet bit clear, significand nonzero. Quieting one is
        // a rule of its own and the payload survives it.
        9 => sign(s, of(max_exp, 1)),
        10 => sign(s, of(max_exp, mant_max >> 1)),
        // Exact small values, including the halfway cases that separate the
        // rounding modes.
        11 => sign(s, pow2(0)),
        12 => sign(s, pow2(1)),
        13 => sign(s, pow2(-1)),
        14 => sign(s, of(bias + 1, 1 << (mant_bits - 1))), // 2.5 (and 3.5 nearby)
        // The signed-integer conversion boundaries. 2^31 is the first f32 that
        // CVTPS2DQ cannot represent, and 2^63 the first CVTSS2SI cannot.
        15 => sign(s, pow2(31)),
        16 => sign(s, pow2(63)),
        _ => rng.next_u64() & lane_mask(bits),
    }
}

/// A 128-bit operand of IEEE-754 lanes of `bits` bits.
pub fn gen_xmm_float(rng: &mut Rng, bits: u32) -> u128 {
    let mut v = 0u128;
    for lane in 0..(128 / bits) {
        v |= (float_lane(rng, bits) as u128) << (lane * bits);
    }
    v
}

/// A 128-bit operand structured for lanes of `bits` bits.
pub fn gen_xmm(rng: &mut Rng, bits: u32) -> u128 {
    match rng.below(8) {
        0 => 0,
        1 => u128::MAX,
        2..=5 => {
            let mut v = 0u128;
            for lane in 0..(128 / bits) {
                v |= (lane_edge(rng, bits) as u128) << (lane * bits);
            }
            v
        }
        6 => ((rng.next_u64() as u128) << 64) | rng.next_u64() as u128,
        _ => {
            let hi = (rng.next_u64() & rng.next_u64()) as u128;
            let lo = (rng.next_u64() & rng.next_u64()) as u128;
            (hi << 64) | lo
        }
    }
}

/// Apply `f` to every lane of `v`.
pub fn map_lanes(v: u128, bits: u32, f: impl Fn(u64) -> u64) -> u128 {
    let mask = lane_mask(bits) as u128;
    let mut out = 0u128;
    for lane in 0..(128 / bits) {
        let x = ((v >> (lane * bits)) & mask) as u64;
        out |= ((f(x) & lane_mask(bits)) as u128) << (lane * bits);
    }
    out
}

/// Read lane `lane` of `v`, zero-extended.
pub fn lane_of(v: u128, bits: u32, lane: u32) -> u64 {
    ((v >> (lane * bits)) & lane_mask(bits) as u128) as u64
}

/// Nudge exactly one lane of `v` by one, up or down.
///
/// This is the relation that makes packed comparisons say something. XMM1 equal
/// to XMM0 gives PCMPEQ an all-ones result and PCMPGT an all-zero one; two
/// independent draws give the opposite, and neither ever produces a result with
/// *some* lanes set and some clear. Only a one-lane difference does, and that
/// mixed result is the only one that can tell a correct per-lane comparison
/// apart from one that compares the whole register.
fn perturb_one_lane(rng: &mut Rng, v: u128, bits: u32) -> u128 {
    let lanes = 128 / bits;
    let lane = rng.below(lanes as u64) as u32;
    let mask = lane_mask(bits);
    let old = lane_of(v, bits, lane);
    let new = if rng.below(2) == 0 {
        old.wrapping_add(1) & mask
    } else {
        old.wrapping_sub(1) & mask
    };
    (v & !((mask as u128) << (lane * bits))) | ((new as u128) << (lane * bits))
}

/// Flip the sign bit of every lane.
fn negate_lanes(v: u128, bits: u32) -> u128 {
    map_lanes(v, bits, |x| x ^ (1u64 << (bits - 1)))
}

/// Move one lane by one unit in the last place, up or down.
///
/// The float analogue of `perturb_one_lane`, and it does the same job for the
/// same reason — a mixed result is the only one that separates a per-lane
/// implementation from one that computes a lane and broadcasts it — but it also
/// reaches somewhere the integer version cannot: one ULP either side of a
/// power of two is where the exponent changes, and one ULP either side of the
/// largest normal is the overflow-to-infinity boundary.
fn perturb_one_float_lane(rng: &mut Rng, v: u128, bits: u32) -> u128 {
    let lanes = 128 / bits;
    let lane = rng.below(lanes as u64) as u32;
    let mask = lane_mask(bits);
    let old = lane_of(v, bits, lane);
    let new = if rng.below(2) == 0 {
        old.wrapping_add(1) & mask
    } else {
        old.wrapping_sub(1) & mask
    };
    (v & !((mask as u128) << (lane * bits))) | ((new as u128) << (lane * bits))
}

/// Relate the float operand pair the way `gen_state` relates the integer one,
/// and for the same reason: independent draws sit in general position, where
/// none of the invalid operations the SDM writes a separate rule for can
/// happen.
///
/// Each relation below reaches one of them by construction. Equality makes
/// `x - x` and `x / x` produce `inf - inf` and `0 / 0` whenever a lane is an
/// infinity or a zero; sign inversion makes `x + (-x)` do the same for
/// addition; a zero second operand reaches `0 * inf` and division by zero. Those
/// three are exactly the cases whose answer is the default quiet NaN rather
/// than a propagated operand, which is the distinction an implementation is
/// most likely to collapse.
fn relate_float_operands(rng: &mut Rng, state: &mut X86State, lanes: u32) {
    match rng.below(8) {
        0 => state.xmm[1] = state.xmm[0],
        1 => state.xmm[1] = negate_lanes(state.xmm[0], lanes),
        2 => state.xmm[1] = 0,
        3 => state.xmm[0] = 0,
        4 | 5 => state.xmm[1] = perturb_one_float_lane(rng, state.xmm[0], lanes),
        6 => state.xmm[1] = state.xmm[0].rotate_left(lanes),
        _ => {}
    }
}

/// Build one input state. `rsp` is pinned to the oracle's scratch stack rather
/// than randomized: both engines must agree on where the stack lives for a
/// memory comparison to mean anything. `lanes` is the lane width the XMM
/// operands are structured around, and `kind` whether they are packed integers
/// or packed IEEE-754 values.
pub fn gen_state(rng: &mut Rng, rsp: u64, lanes: u32, kind: LaneKind, wide: bool) -> X86State {
    let mut state = X86State::zeroed();
    for gpr in state.gpr.iter_mut() {
        *gpr = gen_value(rng);
    }

    // Five draws in sixteen relate RBX to RAX, the operand pair almost every
    // case uses. Independent draws practically never make a result come out zero —
    // `add rax, rbx` needs RBX to be exactly the negation of RAX — so ZF, and
    // with it every condition that folds ZF in (JE, JNE, JBE, JA, JLE, JG),
    // would sit at one value for a whole run and any branch depending on it
    // would agree with the hardware for free. These four relations put equality
    // and the two off-by-one neighbours of it, which is where the signed and
    // unsigned comparisons change direction, into the stream by construction.
    // The relation holds in the low 8, 16 and 32 bits too, so it reaches the
    // narrow forms unchanged.
    match rng.below(16) {
        0 => state.gpr[RBX_INDEX] = state.gpr[RAX_INDEX],
        1 => state.gpr[RBX_INDEX] = state.gpr[RAX_INDEX].wrapping_neg(),
        2 => state.gpr[RBX_INDEX] = state.gpr[RAX_INDEX].wrapping_sub(1),
        3 => state.gpr[RBX_INDEX] = state.gpr[RAX_INDEX].wrapping_add(1),
        // The logic family's ZF boundary is the all-zero result, and for OR that
        // needs *both* operands zero — a coincidence the relations above never
        // produce, which left `or; ja` running one direction for a whole draw.
        4 => {
            state.gpr[RAX_INDEX] = 0;
            state.gpr[RBX_INDEX] = 0;
        }
        _ => {}
    }

    for xmm in state.xmm.iter_mut() {
        *xmm = match kind {
            LaneKind::Int => gen_xmm(rng, lanes),
            LaneKind::Float => gen_xmm_float(rng, lanes),
        };
    }

    // The same argument as the RBX/RAX relations above, one level up: XMM0 and
    // XMM1 are the operand pair every packed case uses, and independent draws
    // put them in general position, where a packed compare answers "no lane is
    // equal" every single time and a packed add never lands a lane on zero.
    // These relations put equality, lane-wise negation, and a one-lane
    // difference into the stream by construction.
    match kind {
        LaneKind::Int => match rng.below(8) {
            0 => state.xmm[1] = state.xmm[0],
            1 => state.xmm[1] = !state.xmm[0],
            2 => state.xmm[1] = map_lanes(state.xmm[0], lanes, |x| x.wrapping_neg()),
            3 | 4 => state.xmm[1] = perturb_one_lane(rng, state.xmm[0], lanes),
            // Rotate by one lane: a result that depends on which lane a value
            // landed in changes, so a lane-index mistake has somewhere to show.
            5 => state.xmm[1] = state.xmm[0].rotate_left(lanes),
            _ => {}
        },
        LaneKind::Float => relate_float_operands(rng, &mut state, lanes),
    }

    // The upper half of each vector register, for a 256-bit case. Generated and
    // related exactly as the low half is: a VEX.256 instruction is two
    // independent 128-bit lanes as far as everything in the roster is
    // concerned, so the operand relations have to hold in the upper half too or
    // the upper half tests nothing the lower one did not.
    if wide {
        for ymm_hi in state.ymm_hi.iter_mut() {
            *ymm_hi = match kind {
                LaneKind::Int => gen_xmm(rng, lanes),
                LaneKind::Float => gen_xmm_float(rng, lanes),
            };
        }
        let mut upper = X86State {
            xmm: state.ymm_hi,
            ..X86State::zeroed()
        };
        match kind {
            LaneKind::Int => match rng.below(8) {
                0 => upper.xmm[1] = upper.xmm[0],
                1 => upper.xmm[1] = !upper.xmm[0],
                2 => upper.xmm[1] = map_lanes(upper.xmm[0], lanes, |x| x.wrapping_neg()),
                3 | 4 => upper.xmm[1] = perturb_one_lane(rng, upper.xmm[0], lanes),
                5 => upper.xmm[1] = upper.xmm[0].rotate_left(lanes),
                _ => {}
            },
            LaneKind::Float => relate_float_operands(rng, &mut upper, lanes),
        }
        state.ymm_hi = upper.xmm;
    }

    state.gpr[RSP_INDEX] = rsp;
    state.rflags = RFLAGS_BASE | (rng.next_u64() & STATE_FLAGS);
    state
}
