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
pub const RSI_INDEX: usize = 6;
pub const RDI_INDEX: usize = 7;

/// The lane width, in bits, that a case's operands are structured around. Also
/// the width the packed coverage checks in `main.rs` interpret a result at.
pub const DEFAULT_LANES: u32 = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct X86State {
    pub gpr: [u64; 16],
    pub xmm: [u128; 16],
    pub rflags: u64,
}

impl X86State {
    pub fn zeroed() -> Self {
        Self {
            gpr: [0; 16],
            xmm: [0; 16],
            rflags: RFLAGS_BASE,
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

/// Build one input state. `rsp` is pinned to the oracle's scratch stack rather
/// than randomized: both engines must agree on where the stack lives for a
/// memory comparison to mean anything. `lanes` is the lane width the XMM
/// operands are structured around.
pub fn gen_state(rng: &mut Rng, rsp: u64, lanes: u32) -> X86State {
    let mut state = X86State::zeroed();
    for i in 0..16 {
        state.gpr[i] = gen_value(rng);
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

    for i in 0..16 {
        state.xmm[i] = gen_xmm(rng, lanes);
    }

    // The same argument as the RBX/RAX relations above, one level up: XMM0 and
    // XMM1 are the operand pair every packed case uses, and independent draws
    // put them in general position, where a packed compare answers "no lane is
    // equal" every single time and a packed add never lands a lane on zero.
    // These relations put equality, lane-wise negation, and a one-lane
    // difference into the stream by construction.
    match rng.below(8) {
        0 => state.xmm[1] = state.xmm[0],
        1 => state.xmm[1] = !state.xmm[0],
        2 => state.xmm[1] = map_lanes(state.xmm[0], lanes, |x| x.wrapping_neg()),
        3 | 4 => state.xmm[1] = perturb_one_lane(rng, state.xmm[0], lanes),
        // Rotate by one lane: a result that depends on which lane a value
        // landed in changes, so a lane-index mistake has somewhere to show.
        5 => state.xmm[1] = state.xmm[0].rotate_left(lanes),
        _ => {}
    }

    state.gpr[RSP_INDEX] = rsp;
    state.rflags = RFLAGS_BASE | (rng.next_u64() & STATE_FLAGS);
    state
}
