//! The ciphers Windows' libraries have, from their standards: FIPS 197 (AES), FIPS 46-3
//! (DES), and RC4. They are for keys a program in the emulator has: nothing here hides
//! how long it takes.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Kind {
    Aes,
    Des,
    Rc4,
    /// A key that only hashes use.
    Secret,
}

impl Kind {
    /// The size of a block; RC4 has none.
    pub fn block(self) -> usize {
        match self {
            Kind::Aes => 16,
            Kind::Des => 8,
            Kind::Rc4 | Kind::Secret => 1,
        }
    }
}

/// How the blocks of a text depend on each other.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Mode {
    Chained,
    Alone,
}

/// Encrypt or decrypt whole blocks; the chain goes on from `vector`.
pub(super) fn blocks(
    kind: Kind,
    key: &[u8],
    mode: Mode,
    vector: &mut [u8],
    data: &mut [u8],
    encrypt: bool,
) {
    let size = kind.block();
    let aes = match kind {
        Kind::Aes => aes_keys(key),
        _ => Vec::new(),
    };
    let one = |block: &mut [u8]| match kind {
        Kind::Aes => aes_block(&aes, block, encrypt),
        _ => des_block(key, block, encrypt),
    };
    let mix = |block: &mut [u8], other: &[u8]| {
        for (byte, other) in block.iter_mut().zip(other) {
            *byte ^= other;
        }
    };
    for block in data.chunks_exact_mut(size) {
        let mut before = [0; 16];
        before[..size].copy_from_slice(block);
        match (mode, encrypt) {
            (Mode::Alone, _) => one(block),
            (Mode::Chained, true) => {
                mix(block, vector);
                one(block);
                vector.copy_from_slice(block);
            }
            (Mode::Chained, false) => {
                one(block);
                mix(block, vector);
                vector.copy_from_slice(&before[..size]);
            }
        }
    }
}

/// RC4: the state a key makes.
pub(super) fn rc4_state(key: &[u8]) -> Vec<u8> {
    let mut state = Vec::from_iter(0..=255u8);
    let mut other = 0u8;
    for index in 0..256 {
        other = other
            .wrapping_add(state[index])
            .wrapping_add(key[index % key.len()]);
        state.swap(index, other.into());
    }
    state.extend([0, 0]);
    state
}

/// The state's last two bytes are where it is.
pub(super) fn rc4(state: &mut [u8], data: &mut [u8]) {
    for byte in data {
        state[256] = state[256].wrapping_add(1);
        let first = usize::from(state[256]);
        state[257] = state[257].wrapping_add(state[first]);
        let other = usize::from(state[257]);
        state.swap(first, other);
        let sum = state[first].wrapping_add(state[other]);
        *byte ^= state[usize::from(sum)];
    }
}

/// Multiply by x in the field of AES.
const fn twice(byte: u8) -> u8 {
    byte << 1 ^ if byte & 0x80 != 0 { 0x1B } else { 0 }
}

const fn times(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        a = twice(a);
        b >>= 1;
    }
    product
}

/// What AES puts in a byte's place, and back.
const BOXES: ([u8; 256], [u8; 256]) = {
    let (mut there, mut back) = ([0; 256], [0; 256]);
    // `power` goes through all powers of 3, and `inverse` through those of 1/3.
    let (mut power, mut inverse) = (1u8, 1u8);
    loop {
        let own = inverse;
        let mixed = own ^ own.rotate_left(1) ^ own.rotate_left(2) ^ own.rotate_left(3);
        there[power as usize] = mixed ^ own.rotate_left(4) ^ 0x63;
        power = times(power, 3);
        inverse = times(inverse, 0xF6);
        if power == 1 {
            break;
        }
    }
    there[0] = 0x63;
    let mut index = 0;
    while index < 256 {
        back[there[index] as usize] = index as u8;
        index += 1;
    }
    (there, back)
};

fn aes_keys(key: &[u8]) -> Vec<[u8; 4]> {
    let mut words = key.as_chunks::<4>().0.to_vec();
    let size = words.len();
    let mut round = 1;
    for index in size..4 * (size + 7) {
        let mut word = words[index - 1];
        if index % size == 0 {
            word.rotate_left(1);
            word = word.map(|byte| BOXES.0[usize::from(byte)]);
            word[0] ^= round;
            round = twice(round);
        } else if size > 6 && index % size == 4 {
            word = word.map(|byte| BOXES.0[usize::from(byte)]);
        }
        let before = words[index - size];
        words.push(std::array::from_fn(|n| word[n] ^ before[n]));
    }
    words
}

fn aes_block(keys: &[[u8; 4]], block: &mut [u8], encrypt: bool) {
    let add = |block: &mut [u8], round: usize| {
        for (byte, key) in block.iter_mut().zip(keys[4 * round..].iter().flatten()) {
            *byte ^= key;
        }
    };
    let mix = |block: &mut [u8], by: [u8; 4]| {
        for column in block.as_chunks_mut::<4>().0 {
            let own = *column;
            for (row, byte) in column.iter_mut().enumerate() {
                *byte = (0..4).fold(0, |sum, n| sum ^ times(own[n], by[(n + 4 - row) % 4]));
            }
        }
    };
    let last = keys.len() / 4 - 1;
    let mut own = [0; 16];
    if encrypt {
        add(block, 0);
        for round in 1..=last {
            own.copy_from_slice(block);
            for (at, byte) in block.iter_mut().enumerate() {
                *byte = BOXES.0[usize::from(own[(at + 4 * (at % 4)) % 16])];
            }
            if round != last {
                mix(block, [2, 3, 1, 1]);
            }
            add(block, round);
        }
    } else {
        for round in (1..=last).rev() {
            add(block, round);
            if round != last {
                mix(block, [14, 11, 13, 9]);
            }
            own.copy_from_slice(block);
            for (at, byte) in block.iter_mut().enumerate() {
                *byte = BOXES.1[usize::from(own[(at + 16 - 4 * (at % 4)) % 16])];
            }
        }
        add(block, 0);
    }
}

const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];
/// The eight boxes, a digit an entry, row by row.
const S: [[u64; 4]; 8] = [
    [
        0xE4D1_2FB8_3A6C_5907,
        0x0F74_E2D1_A6CB_9538,
        0x41E8_D62B_FC97_3A50,
        0xFC82_4917_5B3E_A06D,
    ],
    [
        0xF18E_6B34_972D_C05A,
        0x3D47_F28E_C01A_69B5,
        0x0E7B_A4D1_58C6_932F,
        0xD8A1_3F42_B67C_05E9,
    ],
    [
        0xA09E_63F5_1DC7_B428,
        0xD709_346A_285E_CBF1,
        0xD649_8F30_B12C_5AE7,
        0x1AD0_6987_4FE3_B52C,
    ],
    [
        0x7DE3_069A_1285_BC4F,
        0xD8B5_6F03_472C_1AE9,
        0xA690_CB7D_F13E_5284,
        0x3F06_A1D8_945B_C72E,
    ],
    [
        0x2C41_7AB6_853F_D0E9,
        0xEB2C_47D1_50FA_3986,
        0x421B_AD78_F9C5_630E,
        0xB8C7_1E2D_6F09_A453,
    ],
    [
        0xC1AF_9268_0D34_E75B,
        0xAF42_7C95_61DE_0B38,
        0x9EF5_28C3_704A_1DB6,
        0x432C_95FA_BE17_608D,
    ],
    [
        0x4B2E_F08D_3C97_5A61,
        0xD0B7_491A_E35C_2F86,
        0x14BD_C37E_AF68_0592,
        0x6BD8_14A7_950F_E23C,
    ],
    [
        0xD284_6FB1_A93E_50C7,
        0x1FD8_A374_C56B_0E92,
        0x7B41_9CE2_06AD_F358,
        0x21E7_4A8D_FC90_356B,
    ],
];

/// The bits of a number of `from` bits that a table names, the first first.
fn chosen(value: u64, from: u32, table: &[u8]) -> u64 {
    let bits = table.iter();
    bits.fold(0, |all, bit| {
        all << 1 | value >> (from - u32::from(*bit)) & 1
    })
}

fn des(key: u64, value: u64, encrypt: bool) -> u64 {
    let mut keys = [0; 16];
    let halves = chosen(key, 64, &PC1);
    let (mut high, mut low) = (halves >> 28, halves & 0xFFF_FFFF);
    for (round, key) in keys.iter_mut().enumerate() {
        let by = if [0, 1, 8, 15].contains(&round) { 1 } else { 2 };
        high = (high << by | high >> (28 - by)) & 0xFFF_FFFF;
        low = (low << by | low >> (28 - by)) & 0xFFF_FFFF;
        *key = chosen(high << 28 | low, 56, &PC2);
    }
    if !encrypt {
        keys.reverse();
    }
    let value = chosen(value, 64, &IP);
    let (mut left, mut right) = (value >> 32, value & 0xFFFF_FFFF);
    for key in keys {
        let wide = chosen(right, 32, &E) ^ key;
        let mut mixed = 0;
        for (index, rows) in S.iter().enumerate() {
            let six = wide >> (42 - 6 * index) & 0x3F;
            let row = rows[(six >> 4 & 2 | six & 1) as usize];
            mixed = mixed << 4 | row >> (60 - 4 * (six >> 1 & 0xF)) & 0xF;
        }
        (left, right) = (right, left ^ chosen(mixed, 32, &P));
    }
    chosen(right << 32 | left, 64, &FP)
}

/// DES with a key of 8 bytes, and 3DES with 16 or 24.
fn des_block(key: &[u8], block: &mut [u8], encrypt: bool) {
    let Ok(bytes) = <&mut [u8; 8]>::try_from(block) else {
        return;
    };
    let keys = key.as_chunks::<8>().0.iter();
    let keys = Vec::from_iter(keys.map(|key| u64::from_be_bytes(*key)));
    let order = match (keys.len(), encrypt) {
        (1, _) => vec![(0, encrypt)],
        (count, true) => vec![(0, true), (1, false), (2 % count, true)],
        (count, false) => vec![(2 % count, false), (1, true), (0, false)],
    };
    let value = u64::from_be_bytes(*bytes);
    let value = order.into_iter().fold(value, |value, (key, encrypt)| {
        des(keys[key], value, encrypt)
    });
    *bytes = value.to_be_bytes();
}
