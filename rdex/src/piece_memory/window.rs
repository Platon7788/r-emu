//! A bounded cache of file windows (task ARCH-AUDIT-2a1 fix round 2, VectRE
//! R37.1): the safe backing of a piece of a file. Every read is a copy out of
//! a window of `page` bytes, aligned in its file; at most `count` windows are
//! held at once, so the private memory a scan costs is bounded by
//! `page * count` whatever the size of the files, and a window is evicted by
//! the clock rule (a window read since the hand last passed it is spared
//! once).
//!
//! The windows are split over shards by their key, each with its own lock and
//! its share of the count, so threads that read different windows rarely
//! wait on one another. A miss reads the window outside the lock, by a
//! positioned read the caller hands in, and a window that two threads missed
//! at once is read twice and kept once.
//!
//! Standard library only, and nothing of the crate: the off-line
//! measurement `tests/piece_memory_adenland.rs` compiles this same file.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::Mutex;

/// A window's key: the file's index and the window's index in the file.
type Key = (usize, u64);

/// How a window not held is read: fill the buffer from the file offset
/// given, or say why not.
pub(crate) type Fill<'a> = dyn Fn(u64, &mut [u8]) -> Result<(), String> + 'a;

/// The multiply-shift hash of a [`Key`]: both halves are small integers, so
/// SipHash's guard against chosen keys buys nothing here and costs a read
/// that hits.
#[derive(Default)]
struct KeyHasher(u64);

impl Hasher for KeyHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(u64::from(byte));
        }
    }
    fn write_u64(&mut self, value: u64) {
        self.0 = (self.0.rotate_left(5) ^ value).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
    fn write_usize(&mut self, value: usize) {
        self.write_u64(value as u64);
    }
}

/// One window held: its key, its bytes, and whether it was read since the
/// clock's hand last passed it.
struct Slot {
    key: Key,
    bytes: Vec<u8>,
    referenced: bool,
}

/// One shard: its windows by key, and its clock.
struct Shard {
    index: HashMap<Key, usize, BuildHasherDefault<KeyHasher>>,
    slots: Vec<Slot>,
    hand: usize,
}

/// The windows of every file of one memory.
pub(crate) struct Windows {
    page: u64,
    per_shard: usize,
    shards: Vec<Mutex<Shard>>,
}

impl std::fmt::Debug for Windows {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Windows")
            .field("page", &self.page)
            .field("count", &(self.per_shard * self.shards.len()))
            .finish()
    }
}

impl Windows {
    /// At most `count` windows of `page` bytes (both at least 1), over at
    /// most 16 shards.
    pub(crate) fn new(page: u64, count: usize) -> Windows {
        let page = page.max(1);
        let count = count.max(1);
        let shards = count.min(16);
        Windows {
            page,
            per_shard: count / shards,
            shards: (0..shards)
                .map(|_| {
                    Mutex::new(Shard {
                        index: HashMap::default(),
                        slots: Vec::new(),
                        hand: 0,
                    })
                })
                .collect(),
        }
    }

    /// The most bytes the windows hold at once (for the tests and the
    /// measurement).
    #[cfg(test)]
    pub(crate) fn bound(&self) -> u64 {
        self.page * (self.per_shard * self.shards.len()) as u64
    }

    fn shard_of(&self, key: Key) -> &Mutex<Shard> {
        let mut hasher = KeyHasher::default();
        hasher.write_usize(key.0);
        hasher.write_u64(key.1);
        let at = (hasher.finish() >> 32) as usize % self.shards.len();
        &self.shards[at]
    }

    /// Fill `buf` with the bytes of file `file` (of `file_len` bytes) from
    /// `offset`, window by window. A window not held is read by `fill(at,
    /// window)`, which fills `window` from offset `at` of the file and fails
    /// with the reason when it cannot (a short file, an I/O error). `Err` if
    /// `buf` runs past `file_len` or a fill fails; `buf` is then partly
    /// written.
    pub(crate) fn read(
        &self,
        file: usize,
        file_len: u64,
        offset: u64,
        buf: &mut [u8],
        fill: &Fill<'_>,
    ) -> Result<(), String> {
        let end = offset
            .checked_add(buf.len() as u64)
            .filter(|&end| end <= file_len)
            .ok_or_else(|| {
                format!(
                    "{:#x} bytes at offset {offset:#x} run past the file's {file_len:#x}",
                    buf.len()
                )
            })?;
        let mut at = offset;
        while at < end {
            let window = at / self.page;
            let start = window * self.page;
            let from = (at - start) as usize;
            let want = (end - at).min(self.page - (at - start)) as usize;
            let done = (at - offset) as usize;
            let out = &mut buf[done..done + want];
            let key = (file, window);
            let shard = self.shard_of(key);
            if !Self::copy_held(shard, key, from, out) {
                let len = (file_len - start).min(self.page) as usize;
                let mut bytes = vec![0u8; len];
                fill(start, &mut bytes)?;
                out.copy_from_slice(&bytes[from..from + want]);
                self.keep(shard, key, bytes);
            }
            at += want as u64;
        }
        Ok(())
    }

    /// Copy `out.len()` bytes from `from` of the window `key` into `out`
    /// when the shard holds it, marking it read.
    fn copy_held(shard: &Mutex<Shard>, key: Key, from: usize, out: &mut [u8]) -> bool {
        let mut shard = shard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(&slot) = shard.index.get(&key) else {
            return false;
        };
        let slot = &mut shard.slots[slot];
        slot.referenced = true;
        out.copy_from_slice(&slot.bytes[from..from + out.len()]);
        true
    }

    /// Keep `bytes` as window `key`, evicting by the clock when the shard is
    /// full; a window another thread kept meanwhile is left as it is.
    fn keep(&self, shard: &Mutex<Shard>, key: Key, bytes: Vec<u8>) {
        let mut shard = shard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if shard.index.contains_key(&key) {
            return;
        }
        if shard.slots.len() < self.per_shard {
            let at = shard.slots.len();
            shard.slots.push(Slot {
                key,
                bytes,
                referenced: true,
            });
            shard.index.insert(key, at);
            return;
        }
        loop {
            let hand = shard.hand;
            shard.hand = (hand + 1) % shard.slots.len();
            let slot = &mut shard.slots[hand];
            if slot.referenced {
                slot.referenced = false;
                continue;
            }
            let old = std::mem::replace(
                slot,
                Slot {
                    key,
                    bytes,
                    referenced: true,
                },
            );
            shard.index.remove(&old.key);
            shard.index.insert(key, hand);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(7) ^ (i >> 8) as u8)
            .collect()
    }

    fn filler(bytes: &[u8]) -> impl Fn(u64, &mut [u8]) -> Result<(), String> + '_ {
        move |at, out| {
            let at = at as usize;
            out.copy_from_slice(&bytes[at..at + out.len()]);
            Ok(())
        }
    }

    /// Every read is the file's bytes, across window boundaries and at the
    /// file's end, whatever was evicted before it.
    #[test]
    fn reads_are_the_files_bytes_across_windows_and_evictions() {
        let bytes = file(10_000);
        let windows = Windows::new(256, 4);
        let fill = filler(&bytes);
        let mut seed = 0x1234_5678u64;
        for _ in 0..5_000 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let at = (seed >> 33) as usize % bytes.len();
            let len = ((seed >> 20) as usize % 700).min(bytes.len() - at);
            let mut got = vec![0u8; len];
            windows
                .read(0, bytes.len() as u64, at as u64, &mut got, &fill)
                .unwrap();
            assert_eq!(got, bytes[at..at + len], "{len} bytes at {at}");
        }
    }

    /// No more than `count` windows are ever held.
    #[test]
    fn the_windows_held_never_pass_the_count() {
        let bytes = file(1 << 16);
        let windows = Windows::new(64, 32);
        let fill = filler(&bytes);
        for at in (0..bytes.len() as u64).step_by(61) {
            let mut got = [0u8; 8];
            let len = (bytes.len() as u64 - at).min(8) as usize;
            windows
                .read(0, bytes.len() as u64, at, &mut got[..len], &fill)
                .unwrap();
        }
        let (held, bytes): (usize, u64) = windows
            .shards
            .iter()
            .map(|shard| {
                let shard = shard.lock().unwrap();
                let bytes: u64 = shard.slots.iter().map(|s| s.bytes.len() as u64).sum();
                (shard.slots.len(), bytes)
            })
            .fold((0, 0), |(n, b), (m, c)| (n + m, b + c));
        // A scan of 1,024 windows fills the cache to its count exactly,
        // never past it, and the bytes held are within the bound.
        assert_eq!(held, 32, "{held} windows held");
        assert!(bytes <= windows.bound(), "{bytes} bytes held");
        assert_eq!(windows.bound(), 64 * 32);
        // A count the shards do not divide is rounded down, never up.
        assert!(Windows::new(64, 33).bound() <= 64 * 33);
    }

    /// A read past the file's length, and a fill that fails, are errors
    /// naming why.
    #[test]
    fn a_read_past_the_file_or_a_failed_fill_is_an_error() {
        let bytes = file(100);
        let windows = Windows::new(64, 4);
        let mut got = [0u8; 8];
        let past = windows.read(0, 100, 96, &mut got, &filler(&bytes));
        assert!(past.unwrap_err().contains("run past"));
        let failing = |_: u64, _: &mut [u8]| Err("the disk said no".to_string());
        let failed = windows.read(1, 100, 0, &mut got, &failing);
        assert_eq!(failed.unwrap_err(), "the disk said no");
    }
}
