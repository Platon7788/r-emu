//! Hashes and ciphers: the `Crypt…` functions of `advapi32.dll`, and `bcrypt.dll`.
//!
//! They only compute, so they need no simulated world. Public keys, certificates and
//! keys kept on the machine are not modelled: they end the run by name.

mod ciphers;

use std::collections::BTreeMap;

use md5::{Digest as _, Md5};
use remu64::Result;
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};

use super::machine::random;
use super::network::taken;
use super::tree::{Done, Failure, plainly};
use super::{ApiCall, Row, ShimAbi, probe_work, text};
use ciphers::{Kind, Mode};

const MORE_DATA: u32 = 234;
const NOT_SUPPORTED: u32 = 50;
const INVALID_PARAMETER: u32 = 87;
/// `NTE_BAD_LEN`, `NTE_BAD_DATA`, `NTE_BAD_ALGID`, `NTE_BAD_HASH_STATE`,
/// `NTE_BAD_KEYSET`.
const BAD_LENGTH: u32 = 0x8009_0004;
const BAD_DATA: u32 = 0x8009_0005;
const BAD_ALGORITHM: u32 = 0x8009_0008;
const BAD_HASH_STATE: u32 = 0x8009_000C;
const BAD_KEYSET: u32 = 0x8009_0016;

/// The statuses of `bcrypt.dll`.
const STATUS_INVALID_HANDLE: u64 = 0xC000_0008;
const STATUS_INVALID_PARAMETER: u64 = 0xC000_000D;
const STATUS_TOO_SMALL: u64 = 0xC000_0023;
const STATUS_INVALID_SIZE: u64 = 0xC000_0206;
const STATUS_NOT_FOUND: u64 = 0xC000_0225;
const STATUS_UNSUCCESSFUL: u64 = 0xC000_0001;

const HMAC: u32 = 0x8009;
const RC2: u32 = 0x6602;
const RC4: u32 = 0x6801;
/// `PROV_RSA_AES`.
const WITH_AES: u32 = 24;
const PLAIN_KEY: u8 = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hash {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

/// The hashes: their number, their name in `bcrypt.dll`, and the handles that always
/// stand for them there, plain and with a key.
const HASHES: [(Hash, u32, &str, u64, u64); 5] = [
    (Hash::Md5, 0x8003, "MD5", 0x21, 0x91),
    (Hash::Sha1, 0x8004, "SHA1", 0x31, 0xA1),
    (Hash::Sha256, 0x800C, "SHA256", 0x41, 0xB1),
    (Hash::Sha384, 0x800D, "SHA384", 0x51, 0xC1),
    (Hash::Sha512, 0x800E, "SHA512", 0x61, 0xD1),
];

impl Hash {
    fn of(self, data: &[u8]) -> Vec<u8> {
        match self {
            Hash::Md5 => Md5::digest(data).to_vec(),
            Hash::Sha1 => Sha1::digest(data).to_vec(),
            Hash::Sha256 => Sha256::digest(data).to_vec(),
            Hash::Sha384 => Sha384::digest(data).to_vec(),
            Hash::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    fn size(self) -> usize {
        match self {
            Hash::Md5 => 16,
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    /// The hash of a text and a secret key (RFC 2104).
    fn keyed(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let size = match self {
            Hash::Sha384 | Hash::Sha512 => 128,
            _ => 64,
        };
        let short = match key.len() > size {
            true => self.of(key),
            false => key.to_vec(),
        };
        let pad = |with: u8| {
            let mut block = [with; 128];
            for (byte, key) in block.iter_mut().zip(&short) {
                *byte ^= key;
            }
            block[..size].to_vec()
        };
        let inner = self.of(&[&pad(0x36), data].concat());
        self.of(&[pad(0x5C), inner].concat())
    }
}

#[derive(Clone)]
struct Key {
    number: u32,
    kind: Kind,
    bytes: Vec<u8>,
    mode: Mode,
    /// What a text starts from, and where the chain is, or RC4's state.
    vector: Vec<u8>,
    chain: Option<Vec<u8>>,
}

impl Key {
    fn new(number: u32, kind: Kind, bytes: Vec<u8>) -> Self {
        Key {
            number,
            kind,
            bytes,
            mode: Mode::Chained,
            vector: [0; 16][..kind.block()].to_vec(),
            chain: None,
        }
    }

    /// Encrypt or decrypt the next part of a text. The last one ends the chain.
    fn part(&mut self, data: &mut [u8], encrypt: bool, last: bool) {
        let mut chain = match self.chain.take() {
            Some(chain) => chain,
            None if self.kind == Kind::Rc4 => ciphers::rc4_state(&self.bytes),
            None => self.vector.clone(),
        };
        match self.kind {
            Kind::Rc4 => ciphers::rc4(&mut chain, data),
            kind => ciphers::blocks(kind, &self.bytes, self.mode, &mut chain, data, encrypt),
        }
        self.chain = (!last).then_some(chain);
    }
}

/// The text with what fills its last block: each byte says how many there are.
fn filled(mut data: Vec<u8>, block: usize) -> Vec<u8> {
    let count = block - data.len() % block;
    data.extend(&[count as u8; 16][..count]);
    data
}

/// How long a text is without what filled its last block.
fn unfilled(data: &[u8], block: usize) -> Option<usize> {
    let count = usize::from(*data.last()?);
    let length = data.len().checked_sub(count)?;
    let right = (1..=block).contains(&count) && data[length..].iter().all(|b| *b == count as u8);
    right.then_some(length)
}

#[derive(Clone)]
enum Thing {
    Provider(u32),
    Hash {
        kind: Hash,
        /// Whether the program said which hash one with a key uses.
        chosen: bool,
        /// The key, when it has one.
        key: Option<Vec<u8>>,
        keyed: bool,
        data: Vec<u8>,
        done: Option<Vec<u8>>,
    },
    Key(Key),
    /// `bcrypt.dll`'s: a hash, and whether it wants a key.
    HashAlgorithm(Hash, bool),
    CipherAlgorithm(Kind, Mode),
}

/// What the program made, by its handle.
#[derive(Clone, Default)]
pub(crate) struct Crypto {
    things: BTreeMap<u64, Thing>,
    last: u64,
}

/// Handles are addresses on Windows; nothing is at these.
const FIRST: u64 = 0x0C00_0000;

fn things<'a>(call: &'a mut ApiCall<'_>) -> &'a mut Crypto {
    &mut call.state_mut().run_records.crypto
}

fn keep(call: &mut ApiCall<'_>, to: u64, thing: Thing) -> Done<u64> {
    let own = things(call);
    own.last += 0x10;
    let handle = FIRST + own.last;
    own.things.insert(handle, thing);
    call.write_pointer(to, handle)?;
    Ok(1)
}

fn thing<'a>(call: &'a mut ApiCall<'_>, index: usize) -> Done<&'a mut Thing> {
    let handle = call.arg(index)?;
    let known = things(call).things.contains_key(&handle);
    if !known {
        return Err(Failure::Code(INVALID_PARAMETER));
    }
    Ok(things(call).things.get_mut(&handle).expect("just seen"))
}

fn key<'a>(call: &'a mut ApiCall<'_>, index: usize) -> Done<&'a mut Key> {
    match thing(call, index)? {
        Thing::Key(key) => Ok(key),
        _ => Err(Failure::Code(INVALID_PARAMETER)),
    }
}

fn destroy(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        thing(call, 0)?;
        let handle = call.arg(0)?;
        things(call).things.remove(&handle);
        Ok(1)
    })
}

/// `BOOL CryptAcquireContext(HCRYPTPROV *, LPCTSTR container, LPCTSTR provider, DWORD
/// type, DWORD flags)`. Nobody has keys on the machine.
fn acquire(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    plainly(call, 0, |call| {
        let (to, kind, flags) = (call.arg(0)?, call.arg_u32(3)?, call.arg_u32(4)?);
        let name = match call.arg(2)? {
            0 => String::new(),
            _ => text(call, 2, wide)?,
        };
        if ![1, WITH_AES].contains(&kind) || name.contains("Base") {
            let what = format!("provider {name:?} of type {kind} is not modelled");
            return Err(call.fail(what).into());
        }
        // `CRYPT_VERIFYCONTEXT`, `CRYPT_NEWKEYSET`, `CRYPT_DELETEKEYSET`.
        match flags & 0xF000_0018 {
            0 => Err(Failure::Code(BAD_KEYSET)),
            0x10 => Ok(1),
            _ => keep(call, to, Thing::Provider(kind)),
        }
    })
}

fn provider(call: &mut ApiCall<'_>) -> Done<u32> {
    match thing(call, 0)? {
        Thing::Provider(kind) => Ok(*kind),
        _ => Err(Failure::Code(INVALID_PARAMETER)),
    }
}

/// `BOOL CryptCreateHash(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *)`.
fn create_hash(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (provider, number, to) = (provider(call)?, call.arg_u32(1)?, call.arg(4)?);
        let (kind, key) = if number == HMAC {
            (Hash::Sha1, Some(key(call, 2)?.bytes.clone()))
        } else {
            let found = HASHES.iter().find(|hash| hash.1 == number);
            let found = found.filter(|hash| provider == WITH_AES || hash.1 < 0x8005);
            // A cipher is not a hash.
            let code = match number >> 13 {
                3 => NOT_SUPPORTED,
                _ => BAD_ALGORITHM,
            };
            (found.ok_or(Failure::Code(code))?.0, None)
        };
        let thing = Thing::Hash {
            kind,
            chosen: key.is_none(),
            keyed: key.is_some(),
            key,
            data: Vec::new(),
            done: None,
        };
        keep(call, to, thing)
    })
}

/// `BOOL CryptSetHashParam(HCRYPTHASH, DWORD, const BYTE *, DWORD)`: which hash one with
/// a key uses (`HP_HMAC_INFO`).
fn set_hash(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (what, at) = (call.arg_u32(1)?, call.arg(2)?);
        if what != 5 {
            return Err(call
                .fail(format!("parameter {what} of a hash is not modelled"))
                .into());
        }
        let number = call.read_u32(at)?;
        let found = HASHES.iter().find(|hash| hash.1 == number);
        let wanted = found.ok_or(Failure::Code(BAD_ALGORITHM))?.0;
        match thing(call, 0)? {
            Thing::Hash { kind, chosen, .. } => (*kind, *chosen) = (wanted, true),
            _ => return Err(Failure::Code(INVALID_PARAMETER)),
        }
        Ok(1)
    })
}

fn add_to_hash(call: &mut ApiCall<'_>, size: u32) -> Done<()> {
    let at = call.arg(1)?;
    let more = taken(call, &[(at, size)])?;
    match thing(call, 0)? {
        Thing::Hash { chosen: false, .. } => Err(Failure::Code(BAD_ALGORITHM)),
        Thing::Hash { done: Some(_), .. } => Err(Failure::Code(BAD_HASH_STATE)),
        Thing::Hash { data, .. } => {
            data.extend(more);
            Ok(())
        }
        _ => Err(Failure::Code(INVALID_PARAMETER)),
    }
}

/// `BOOL CryptHashData(HCRYPTHASH, const BYTE *, DWORD, DWORD)`.
fn hash_data(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let size = call.arg_u32(2)?;
        add_to_hash(call, size)?;
        Ok(1)
    })
}

/// The value of a hash, which takes nothing more.
fn value(thing: &mut Thing) -> Done<(Hash, Vec<u8>)> {
    let Thing::Hash {
        kind,
        chosen,
        key,
        data,
        done,
        ..
    } = thing
    else {
        return Err(Failure::Code(INVALID_PARAMETER));
    };
    if !*chosen {
        return Err(Failure::Code(BAD_ALGORITHM));
    }
    let value = done.get_or_insert_with(|| match key {
        Some(key) => kind.keyed(key, data),
        None => kind.of(data),
    });
    Ok((*kind, value.clone()))
}

/// Give `bytes` in a buffer whose size is at `size`.
fn give(call: &mut ApiCall<'_>, to: u64, size: u64, bytes: &[u8]) -> Done<u64> {
    let room = call.read_u32(size)?;
    call.write_u32(size, bytes.len() as u32)?;
    if to != 0 {
        if (room as usize) < bytes.len() {
            return Err(Failure::Code(MORE_DATA));
        }
        probe_work::write(call.engine(), to, bytes)?;
    }
    Ok(1)
}

/// `BOOL CryptGetHashParam(HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD)`.
fn get_hash(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (what, to, size) = (call.arg_u32(1)?, call.arg(2)?, call.arg(3)?);
        let Thing::Hash { kind, keyed, .. } = thing(call, 0)? else {
            return Err(Failure::Code(INVALID_PARAMETER));
        };
        let (kind, keyed) = (*kind, *keyed);
        let own = HASHES.iter().find(|hash| hash.0 == kind);
        let number = own.map_or(0, |hash| hash.1);
        let bytes = match what {
            1 => (if keyed { HMAC } else { number }).to_le_bytes().to_vec(),
            2 if to == 0 => [0; 64][..kind.size()].to_vec(),
            2 => {
                if (call.read_u32(size)? as usize) < kind.size() {
                    call.write_u32(size, kind.size() as u32)?;
                    return Err(Failure::Code(MORE_DATA));
                }
                value(thing(call, 0)?)?.1
            }
            4 => (kind.size() as u32).to_le_bytes().to_vec(),
            _ => return Err(Failure::Code(0x8009_000A)),
        };
        give(call, to, size, &bytes)
    })
}

/// The cipher a number of `advapi32.dll` means, and how long its key is.
fn cipher(call: &mut ApiCall<'_>, number: u32, provider: u32) -> Done<(Kind, usize)> {
    match number {
        RC4 => Ok((Kind::Rc4, 16)),
        RC2 => Err(call.fail("RC2 is not modelled").into()),
        0x6601 => Ok((Kind::Des, 8)),
        0x6609 => Ok((Kind::Des, 16)),
        0x6603 => Ok((Kind::Des, 24)),
        0x660E if provider == WITH_AES => Ok((Kind::Aes, 16)),
        0x660F if provider == WITH_AES => Ok((Kind::Aes, 24)),
        0x6610 if provider == WITH_AES => Ok((Kind::Aes, 32)),
        _ => Err(Failure::Code(BAD_ALGORITHM)),
    }
}

/// `BOOL CryptDeriveKey(HCRYPTPROV, ALG_ID, HCRYPTHASH, DWORD flags, HCRYPTKEY *)`.
fn derive(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (number, flags, to) = (call.arg_u32(1)?, call.arg_u32(3)?, call.arg(4)?);
        let provider = provider(call)?;
        let (kind, usual) = cipher(call, number, provider)?;
        let (hash, mut bytes) = value(thing(call, 2)?)?;
        let size = match flags >> 16 {
            0 => usual,
            bits if kind == Kind::Rc4 && (40..=128).contains(&bits) => bits as usize / 8,
            bits if bits as usize == 8 * usual => usual,
            _ => return Err(Failure::Code(0x8009_0009)),
        };
        let newer = [Hash::Sha256, Hash::Sha384, Hash::Sha512].contains(&hash);
        let stretches = !newer && (kind == Kind::Aes || kind == Kind::Des && usual == 24);
        if stretches || bytes.len() < size {
            let pad = |with: u8| {
                let mut block = [with; 64];
                for (byte, own) in block.iter_mut().zip(&bytes) {
                    *byte ^= own;
                }
                hash.of(&block)
            };
            bytes = [pad(0x36), pad(0x5C)].concat();
        }
        bytes.truncate(size);
        keep(call, to, Thing::Key(Key::new(number, kind, bytes)))
    })
}

/// `BOOL CryptImportKey(HCRYPTPROV, const BYTE *, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY *)`.
fn import(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (at, size, to) = (call.arg(1)?, call.arg_u32(2)?, call.arg(5)?);
        let provider = provider(call)?;
        let mut head = [0; 12];
        if size < 12 {
            return Err(Failure::Code(BAD_DATA));
        }
        probe_work::read(call.engine_ref(), at, &mut head)?;
        if head[0] != PLAIN_KEY || call.arg(3)? != 0 {
            let what = format!("a key of type {} is not modelled", head[0]);
            return Err(call.fail(what).into());
        }
        let [_, _, _, _, a, b, c, d, length @ ..] = head;
        let number = u32::from_le_bytes([a, b, c, d]);
        let length = u32::from_le_bytes(length);
        // `CRYPT_IPSEC_HMAC_KEY`.
        let secret = number == RC2 && call.arg_u32(4)? & 0x100 != 0;
        let (kind, usual) = match secret {
            true => (Kind::Secret, length as usize),
            false => cipher(call, number, provider)?,
        };
        let right = match kind {
            Kind::Rc4 => (5..=16).contains(&length),
            _ => length as usize == usual,
        };
        if !right || size < 12 + length {
            return Err(Failure::Code(BAD_LENGTH));
        }
        let bytes = taken(call, &[(at + 12, length)])?;
        keep(call, to, Thing::Key(Key::new(number, kind, bytes)))
    })
}

/// `BOOL CryptExportKey(HCRYPTKEY, HCRYPTKEY, DWORD type, DWORD, BYTE *, DWORD *)`.
fn export(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (kind, to, size) = (call.arg_u32(2)?, call.arg(4)?, call.arg(5)?);
        if kind != u32::from(PLAIN_KEY) || call.arg(1)? != 0 {
            return Err(call
                .fail(format!("a key of type {kind} is not modelled"))
                .into());
        }
        let key = key(call, 0)?;
        let mut bytes = vec![PLAIN_KEY, 2, 0, 0];
        bytes.extend(key.number.to_le_bytes());
        bytes.extend((key.bytes.len() as u32).to_le_bytes());
        bytes.extend(&key.bytes);
        give(call, to, size, &bytes)
    })
}

/// `BOOL CryptGetKeyParam(HCRYPTKEY, DWORD, BYTE *, DWORD *, DWORD)`.
fn get_key(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (what, to, size) = (call.arg_u32(1)?, call.arg(2)?, call.arg(3)?);
        let key = key(call, 0)?;
        let stream = key.kind == Kind::Rc4;
        let number = match what {
            1 => {
                let vector = key.vector.clone();
                return give(call, to, size, &vector);
            }
            3 | 4 | 8 if stream => 0,
            3 => 1,
            4 => match key.mode {
                Mode::Chained => 1,
                Mode::Alone => 2,
            },
            7 => key.number,
            8 => 8 * key.kind.block() as u32,
            9 => 8 * key.bytes.len() as u32,
            _ => {
                return Err(call
                    .fail(format!("parameter {what} of a key is not modelled"))
                    .into());
            }
        };
        give(call, to, size, &number.to_le_bytes())
    })
}

/// `BOOL CryptSetKeyParam(HCRYPTKEY, DWORD, const BYTE *, DWORD)`.
fn set_key(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (what, at) = (call.arg_u32(1)?, call.arg(2)?);
        let kind = key(call, 0)?.kind;
        match what {
            1 => {
                let mut bytes = [0; 16];
                let bytes = &mut bytes[..kind.block()];
                probe_work::read(call.engine_ref(), at, bytes)?;
                let bytes = bytes.to_vec();
                let key = key(call, 0)?;
                (key.vector, key.chain) = (bytes, None);
            }
            4 => {
                let mode = match call.read_u32(at)? {
                    1 => Mode::Chained,
                    2 => Mode::Alone,
                    other => {
                        return Err(call.fail(format!("mode {other} is not modelled")).into());
                    }
                };
                key(call, 0)?.mode = mode;
            }
            _ => {
                return Err(call
                    .fail(format!("parameter {what} of a key is not modelled"))
                    .into());
            }
        }
        Ok(1)
    })
}

/// `BOOL CryptEncrypt(HCRYPTKEY, HCRYPTHASH, BOOL last, DWORD, BYTE *, DWORD *, DWORD)`.
fn encrypt(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let last = call.arg_u32(2)? != 0;
        let (at, size, room) = (call.arg(4)?, call.arg(5)?, call.arg_u32(6)?);
        check(call)?;
        let (kind, length) = (key(call, 0)?.kind, call.read_u32(size)?);
        let block = kind.block() as u32;
        let fills = last && kind != Kind::Rc4;
        if !last && length % block != 0 {
            return Err(Failure::Code(BAD_LENGTH));
        }
        let needed = if fills {
            length - length % block + block
        } else {
            length
        };
        if at == 0 || room < needed {
            call.write_u32(size, needed)?;
            return match at {
                0 => Ok(1),
                _ => Err(Failure::Code(MORE_DATA)),
            };
        }
        let mut data = taken(call, &[(at, length)])?;
        if fills {
            data = filled(data, kind.block());
        }
        key(call, 0)?.part(&mut data, true, last);
        probe_work::write(call.engine(), at, &data)?;
        call.write_u32(size, needed)?;
        Ok(1)
    })
}

/// End the run when what a cipher is asked for is not modelled.
fn check(call: &mut ApiCall<'_>) -> Done<()> {
    if call.arg(1)? != 0 {
        return Err(call.fail("a cipher that hashes too is not modelled").into());
    }
    match key(call, 0)?.kind {
        Kind::Secret => Err(call.fail("RC2 is not modelled").into()),
        _ => Ok(()),
    }
}

/// `BOOL CryptDecrypt(HCRYPTKEY, HCRYPTHASH, BOOL last, DWORD, BYTE *, DWORD *)`.
fn decrypt(call: &mut ApiCall<'_>) -> Result<u64> {
    plainly(call, 0, |call| {
        let (last, at, size) = (call.arg_u32(2)? != 0, call.arg(4)?, call.arg(5)?);
        check(call)?;
        let (kind, length) = (key(call, 0)?.kind, call.read_u32(size)?);
        if !(length as usize).is_multiple_of(kind.block()) {
            return Err(Failure::Code(BAD_DATA));
        }
        let mut data = taken(call, &[(at, length)])?;
        key(call, 0)?.part(&mut data, false, last);
        if last && kind != Kind::Rc4 {
            let length = unfilled(&data, kind.block());
            data.truncate(length.ok_or(Failure::Code(BAD_DATA))?);
        }
        probe_work::write(call.engine(), at, &data)?;
        call.write_u32(size, data.len() as u32)?;
        Ok(1)
    })
}

/// A function of `bcrypt.dll`: its answer is a status.
fn newer(
    call: &mut ApiCall<'_>,
    body: impl FnOnce(&mut ApiCall<'_>) -> Done<std::result::Result<(), u64>>,
) -> Result<u64> {
    match body(call) {
        Ok(Ok(())) => Ok(0),
        Ok(Err(status)) => Ok(status),
        Err(Failure::Code(BAD_HASH_STATE)) => Ok(STATUS_INVALID_PARAMETER),
        Err(Failure::Code(_)) => Ok(STATUS_INVALID_HANDLE),
        Err(Failure::Stop(error)) => Err(error),
    }
}

/// `NTSTATUS BCryptOpenAlgorithmProvider(BCRYPT_ALG_HANDLE *, LPCWSTR name, LPCWSTR, ULONG
/// flags)`.
fn open(call: &mut ApiCall<'_>) -> Result<u64> {
    newer(call, |call| {
        let (to, name, flags) = (call.arg(0)?, text(call, 1, true)?, call.arg_u32(3)?);
        let hash = HASHES.iter().find(|hash| hash.2 == name);
        let thing = match (hash, name.as_str()) {
            // `BCRYPT_ALG_HANDLE_HMAC_FLAG`.
            (Some(hash), _) => Thing::HashAlgorithm(hash.0, flags & 8 != 0),
            (_, "AES") => Thing::CipherAlgorithm(Kind::Aes, Mode::Chained),
            (_, "DES" | "3DES") => Thing::CipherAlgorithm(Kind::Des, Mode::Chained),
            (_, "RC4") => Thing::CipherAlgorithm(Kind::Rc4, Mode::Chained),
            (_, "RSA" | "ECDSA_P256" | "ECDH_P256" | "DH" | "DSA" | "RNG" | "MD4" | "PBKDF2") => {
                return Err(call.fail(format!("{name} is not modelled")).into());
            }
            _ => return Ok(Err(STATUS_NOT_FOUND)),
        };
        keep(call, to, thing)?;
        Ok(Ok(()))
    })
}

/// The algorithm at argument 0. Some handles always stand for one.
fn algorithm(call: &mut ApiCall<'_>) -> Done<Thing> {
    let handle = call.arg(0)?;
    for (hash, _, _, plain, keyed) in HASHES {
        if [plain, keyed].contains(&handle) {
            return Ok(Thing::HashAlgorithm(hash, handle == keyed));
        }
    }
    Ok(thing(call, 0)?.clone())
}

/// `NTSTATUS BCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE, ULONG)`, and the like.
fn close(call: &mut ApiCall<'_>) -> Result<u64> {
    newer(call, |call| {
        thing(call, 0)?;
        let handle = call.arg(0)?;
        things(call).things.remove(&handle);
        Ok(Ok(()))
    })
}

/// `NTSTATUS BCryptGetProperty(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG *, ULONG)`.
fn get_property(call: &mut ApiCall<'_>) -> Result<u64> {
    newer(call, |call| {
        let (name, to) = (text(call, 1, true)?, call.arg(2)?);
        let (room, size) = (call.arg_u32(3)?, call.arg(4)?);
        let own = algorithm(call)?;
        let (hash, block) = match &own {
            Thing::HashAlgorithm(hash, _) | Thing::Hash { kind: hash, .. } => (hash.size(), 64),
            Thing::CipherAlgorithm(kind, _) | Thing::Key(Key { kind, .. }) => (0, kind.block()),
            Thing::Provider(_) => return Ok(Err(STATUS_INVALID_HANDLE)),
        };
        let number = match name.as_str() {
            "HashDigestLength" if hash != 0 => hash as u32,
            "BlockLength" => block as u32,
            // Room for what is kept here instead.
            "ObjectLength" => 654,
            _ => return Err(call.fail(format!("property {name} is not modelled")).into()),
        };
        call.write_u32(size, 4)?;
        if to != 0 {
            if room < 4 {
                return Ok(Err(STATUS_TOO_SMALL));
            }
            call.write_u32(to, number)?;
        }
        Ok(Ok(()))
    })
}

/// `NTSTATUS BCryptSetProperty(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG)`.
fn set_property(call: &mut ApiCall<'_>) -> Result<u64> {
    newer(call, |call| {
        let name = text(call, 1, true)?;
        let value = match name.as_str() {
            "ChainingMode" => text(call, 2, true)?,
            _ => return Err(call.fail(format!("property {name} is not modelled")).into()),
        };
        let wanted = match value.as_str() {
            "ChainingModeCBC" => Mode::Chained,
            "ChainingModeECB" => Mode::Alone,
            _ => return Err(call.fail(format!("{value} is not modelled")).into()),
        };
        match thing(call, 0)? {
            Thing::CipherAlgorithm(_, mode) | Thing::Key(Key { mode, .. }) => *mode = wanted,
            _ => return Ok(Err(STATUS_INVALID_HANDLE)),
        }
        Ok(Ok(()))
    })
}

/// `NTSTATUS BCryptCreateHash(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, PUCHAR, ULONG, PUCHAR
/// key, ULONG, ULONG)`.
fn make_hash(call: &mut ApiCall<'_>) -> Result<u64> {
    newer(call, |call| {
        let (to, at, size) = (call.arg(1)?, call.arg(4)?, call.arg_u32(5)?);
        let Thing::HashAlgorithm(kind, keyed) = algorithm(call)? else {
            return Ok(Err(STATUS_INVALID_HANDLE));
        };
        if !keyed && at != 0 {
            return Ok(Err(STATUS_INVALID_PARAMETER));
        }
        let key = match keyed {
            true => Some(taken(call, &[(at, size)])?),
            false => None,
        };
        let thing = Thing::Hash {
            kind,
            chosen: true,
            key,
            keyed,
            data: Vec::new(),
            done: None,
        };
        keep(call, to, thing)?;
        Ok(Ok(()))
    })
}

/// `NTSTATUS BCryptHashData(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG)`.
fn add_data(call: &mut ApiCall<'_>) -> Result<u64> {
    newer(call, |call| {
        let size = call.arg_u32(2)?;
        add_to_hash(call, size)?;
        Ok(Ok(()))
    })
}

/// `NTSTATUS BCryptFinishHash(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG)`.
fn finish(call: &mut ApiCall<'_>) -> Result<u64> {
    newer(call, |call| {
        let (to, size) = (call.arg(1)?, call.arg_u32(2)?);
        let Thing::Hash { kind, .. } = thing(call, 0)? else {
            return Ok(Err(STATUS_INVALID_HANDLE));
        };
        if size as usize != kind.size() {
            return Ok(Err(STATUS_INVALID_PARAMETER));
        }
        let (_, value) = value(thing(call, 0)?)?;
        probe_work::write(call.engine(), to, &value)?;
        Ok(Ok(()))
    })
}

/// `NTSTATUS BCryptGenerateSymmetricKey(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *, PUCHAR,
/// ULONG, PUCHAR key, ULONG, ULONG)`.
fn make_key(call: &mut ApiCall<'_>) -> Result<u64> {
    newer(call, |call| {
        let (to, at, size) = (call.arg(1)?, call.arg(4)?, call.arg_u32(5)?);
        let Thing::CipherAlgorithm(kind, mode) = algorithm(call)? else {
            return Ok(Err(STATUS_INVALID_HANDLE));
        };
        let right: &[u32] = match kind {
            Kind::Aes => &[16, 24, 32],
            Kind::Des => &[8, 24],
            Kind::Rc4 | Kind::Secret => &[5, 7, 8, 16],
        };
        if !right.contains(&size) {
            return Ok(Err(STATUS_INVALID_PARAMETER));
        }
        let mut key = Key::new(0, kind, taken(call, &[(at, size)])?);
        key.mode = mode;
        keep(call, to, Thing::Key(key))?;
        Ok(Ok(()))
    })
}

/// `NTSTATUS BCryptEncrypt(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, VOID *, PUCHAR vector, ULONG,
/// PUCHAR to, ULONG, ULONG *size, ULONG flags)`, and `BCryptDecrypt`.
fn transform(call: &mut ApiCall<'_>, encrypt: bool) -> Result<u64> {
    newer(call, |call| {
        let (at, length, vector) = (call.arg(1)?, call.arg_u32(2)?, call.arg(4)?);
        let (to, room) = (call.arg(6)?, call.arg_u32(7)?);
        let (size, fills) = (call.arg(8)?, call.arg_u32(9)? & 1 != 0);
        if call.arg(3)? != 0 {
            return Err(call
                .fail("a cipher that proves its text is not modelled")
                .into());
        }
        let mut key = key(call, 0)?.clone();
        let block = key.kind.block();
        let uneven = !(length as usize).is_multiple_of(block);
        if uneven && !(fills && encrypt) {
            return Ok(Err(STATUS_INVALID_SIZE));
        }
        let needed = match fills && encrypt {
            true => length - length % block as u32 + block as u32,
            false => length,
        };
        call.write_u32(size, needed)?;
        if to == 0 {
            return Ok(Ok(()));
        }
        let chained = key.kind != Kind::Rc4 && key.mode == Mode::Chained;
        if chained && vector != 0 {
            let mut bytes = [0; 16];
            probe_work::read(call.engine_ref(), vector, &mut bytes[..block])?;
            key.chain = Some(bytes[..block].to_vec());
        }
        let mut data = taken(call, &[(at, length)])?;
        if fills && encrypt {
            data = filled(data, block);
        }
        key.part(&mut data, encrypt, false);
        if fills && !encrypt {
            match unfilled(&data, block) {
                Some(length) => data.truncate(length),
                None => return Ok(Err(STATUS_UNSUCCESSFUL)),
            }
        }
        if (room as usize) < data.len() {
            return Ok(Err(STATUS_TOO_SMALL));
        }
        probe_work::write(call.engine(), to, &data)?;
        call.write_u32(size, data.len() as u32)?;
        // The chain goes on from what is left there.
        let chain = key.chain.take().unwrap_or_default();
        if chained && vector != 0 {
            probe_work::write(call.engine(), vector, &chain)?;
        } else if key.kind == Kind::Rc4 {
            self::key(call, 0)?.chain = Some(chain);
        }
        Ok(Ok(()))
    })
}

/// `BOOL CryptGenRandom(HCRYPTPROV, DWORD, BYTE *)`.
fn fill(call: &mut ApiCall<'_>) -> Result<u64> {
    let (size, to) = (call.arg_u32(1)?, call.arg(2)?);
    random(call, to, size.into())?;
    Ok(1)
}

pub(super) const ROWS: &[Row] = &[("CryptGenRandom", ShimAbi::stdcall(3), fill)];

pub(in crate::winapi) const HANDLERS: &[Row] = &[
    ("CryptAcquireContextA", ShimAbi::stdcall(5), |call| {
        acquire(call, false)
    }),
    ("CryptAcquireContextW", ShimAbi::stdcall(5), |call| {
        acquire(call, true)
    }),
    ("CryptReleaseContext", ShimAbi::stdcall(2), destroy),
    ("CryptCreateHash", ShimAbi::stdcall(5), create_hash),
    ("CryptSetHashParam", ShimAbi::stdcall(4), set_hash),
    ("CryptGetHashParam", ShimAbi::stdcall(5), get_hash),
    ("CryptHashData", ShimAbi::stdcall(4), hash_data),
    ("CryptDestroyHash", ShimAbi::stdcall(1), destroy),
    ("CryptDeriveKey", ShimAbi::stdcall(5), derive),
    ("CryptImportKey", ShimAbi::stdcall(6), import),
    ("CryptExportKey", ShimAbi::stdcall(6), export),
    ("CryptGetKeyParam", ShimAbi::stdcall(5), get_key),
    ("CryptSetKeyParam", ShimAbi::stdcall(4), set_key),
    ("CryptEncrypt", ShimAbi::stdcall(7), encrypt),
    ("CryptDecrypt", ShimAbi::stdcall(6), decrypt),
    ("CryptDestroyKey", ShimAbi::stdcall(1), destroy),
    ("BCryptOpenAlgorithmProvider", ShimAbi::stdcall(4), open),
    ("BCryptCloseAlgorithmProvider", ShimAbi::stdcall(2), close),
    ("BCryptGetProperty", ShimAbi::stdcall(6), get_property),
    ("BCryptSetProperty", ShimAbi::stdcall(5), set_property),
    ("BCryptCreateHash", ShimAbi::stdcall(7), make_hash),
    ("BCryptHashData", ShimAbi::stdcall(4), add_data),
    ("BCryptFinishHash", ShimAbi::stdcall(4), finish),
    ("BCryptDestroyHash", ShimAbi::stdcall(1), close),
    ("BCryptGenerateSymmetricKey", ShimAbi::stdcall(7), make_key),
    ("BCryptEncrypt", ShimAbi::stdcall(10), |call| {
        transform(call, true)
    }),
    ("BCryptDecrypt", ShimAbi::stdcall(10), |call| {
        transform(call, false)
    }),
    ("BCryptDestroyKey", ShimAbi::stdcall(1), close),
];
