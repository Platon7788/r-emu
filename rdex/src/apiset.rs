//! The API-set namespace — `api-ms-win-core-heap-l1-1-0` → `kernelbase.dll`
//! — read out of a process's PEB or out of `apisetschema.dll`, and resolved
//! the way `ntdll`'s `ApiSetResolveToHost` resolves it (wave 6 task 7,
//! VectRE items 15 and 22).
//!
//! # What the map is
//!
//! Since Windows 7 the import tables of the system DLLs name *contracts*
//! (`api-ms-win-core-…`, `ext-ms-win-…`) rather than the DLLs that
//! implement them, and the loader turns a contract into a host DLL through
//! a table the kernel maps into every process: the `.apiset` section of
//! `apisetschema.dll`, pointed at by `PEB.ApiSetMap`. Version 6 of the
//! table — Windows 10 1704 onwards, and this host's — is three arrays of
//! little-endian `u32`s inside one blob, every offset relative to the
//! blob's start:
//!
//! ```text
//! API_SET_NAMESPACE        { Version = 6, Size, Flags, Count, EntryOffset, HashOffset, HashFactor }   28 bytes
//! API_SET_NAMESPACE_ENTRY  { Flags, NameOffset, NameLength, HashedLength, ValueOffset, ValueCount }   24 bytes, Count of them at EntryOffset
//! API_SET_VALUE_ENTRY      { Flags, NameOffset, NameLength, ValueOffset, ValueLength }                20 bytes, ValueCount of them at each entry's ValueOffset
//! API_SET_HASH_ENTRY       { Hash, Index }                                                            8 bytes, Count of them at HashOffset, sorted by Hash
//! ```
//!
//! Every string is UTF-16 without a terminator, `*Length` in bytes. An
//! entry's `Name` is the contract *with* its version (`api-ms-win-core-heap-l1-1-0`)
//! and `HashedLength` is how much of it the hash covers: everything before
//! the last `-` (`api-ms-win-core-heap-l1-1`), so `…-l1-1-0` and `…-l1-1-3`
//! are one entry. A value is `(importer, host)`: `values[0]` has an empty
//! importer and is the default host; every later value names the importer
//! (`kernel32.dll`, on this host — the only one) that gets a different
//! host. A host of length zero is a contract the schema knows and maps to
//! nothing.
//!
//! # Measured on this host, 2026-09-19 (`tests/apiset_host_oracle.rs`)
//!
//! Version 6, 981 entries, `HashFactor` 31, `Size` 0x29984; the hash table
//! verifies against the hash rule below on 981 of 981 entries and is sorted;
//! six entries carry two values, none more, and every alternate importer is
//! `kernel32.dll`; 138 entries map to no host. The map read out of this
//! process's PEB equals the one read out of `C:\Windows\System32\apisetschema.dll`
//! entry for entry, value for value. The oracle holds [`ApiSetMap::resolve`]
//! to `LoadLibraryW(contract)` + `GetModuleFileNameW` on twenty contracts.
//!
//! # The resolution rule (`ApiSetResolveToHost`, `ApiSetpSearchForApiSet`)
//!
//! 1. The name must be at least four characters and begin `api-` or `ext-`
//!    (case-insensitively); anything else is not a contract and resolves to
//!    nothing — the loader loads it by name.
//! 2. The extension is dropped (everything from the last `.`), then the
//!    version: everything from the last `-`. What is left is hashed:
//!    `hash = hash * HashFactor + lowercase(char)`, wrapping at 32 bits, over
//!    the UTF-16 units.
//! 3. The hash table is binary-searched; on a hit the entry's name is
//!    compared with the search name over `HashedLength` units,
//!    case-insensitively, and both lengths must agree — a hash collision is
//!    not a match.
//! 4. With one value, that value's host. With several and a known importer,
//!    the value whose importer equals the importer's base name
//!    (case-insensitively); otherwise `values[0]`. An empty host is `None`.
//!
//! Rule 3 (the wave's test rule) is what the oracle's linear cross-check is
//! for: a lookup that hashed with the wrong factor, or skipped the name
//! comparison, would answer a different entry than a scan over every name
//! does, and the test compares the two for every entry.
//!
//! # Ceilings
//!
//! [`MAX_APISET_ENTRIES`] on `Count`, [`MAX_APISET_VALUES`] on any
//! `ValueCount`, [`MAX_APISET_MAP_SIZE`] on `Size` when the map is read
//! whole out of guest memory; every offset is checked against `Size`
//! before it is followed, so a map whose entry points past its own end is
//! refused naming the entry rather than read past.
//!
//! # Two doors, one set of invariants
//!
//! **A type with two construction doors owes every invariant to both.**
//! This one has two: the bytes (`from_bytes_typed`, which `from_memory`,
//! `from_peb` and `from_schema_file` all funnel through) and the wire
//! (`Deserialize`, when a consumer caches a map under the `serde`
//! feature). The wire door is not a convenience — it is an untrusted
//! input path exactly like the guest-memory one, and a cached map is read
//! back by the same `lookup` with the same assumptions.
//!
//! So neither door builds an [`ApiSetMap`] itself: both hand their parts
//! to [`ApiSetMap::assembled`], which is where the version, the entry
//! ceiling, [`check_hash_table`] and [`check_entries`] live. Two lists of
//! checks that have to be kept in step by hand is how fix rounds 1, 2 and
//! 3 each found the same defect one field over — the ordering, then the
//! table's length, then `hashed_units`. One constructor cannot drift.

use core::fmt;

use anyhow::Result;
use remu64::memory::MemoryTrait;

use crate::limits::{MAX_APISET_ENTRIES, MAX_APISET_MAP_SIZE, MAX_APISET_VALUES};
use crate::process_trait::ProcessArchitecture;

/// `sizeof(API_SET_NAMESPACE)` at version 6.
const NAMESPACE_SIZE: u32 = 28;
/// `sizeof(API_SET_NAMESPACE_ENTRY)`.
const ENTRY_SIZE: u32 = 24;
/// `sizeof(API_SET_VALUE_ENTRY)`.
const VALUE_SIZE: u32 = 20;
/// `sizeof(API_SET_HASH_ENTRY)`.
const HASH_ENTRY_SIZE: u32 = 8;
/// The one version this reader speaks; 2 (Windows 7) and 4 (8.1) are
/// refused by name.
const SUPPORTED_VERSION: u32 = 6;

/// Why an API-set map was refused (wave 6 task 7). `#[non_exhaustive]`:
/// a later reader may add a refusal without breaking a match.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiSetError {
    /// Guest memory did not hold the bytes asked for.
    Unreadable {
        /// The address read.
        at: u64,
        /// How many bytes.
        len: u32,
        /// The memory's sentence.
        reason: String,
    },
    /// The map's `Version` is not 6.
    UnsupportedVersion {
        /// The version read.
        version: u32,
    },
    /// The map's `Size` is below the header, or above
    /// [`MAX_APISET_MAP_SIZE`] when read from memory.
    SizeOutOfRange {
        /// The declared size.
        size: u32,
        /// The bound it broke.
        bound: u32,
        /// `below` or `above`.
        direction: &'static str,
    },
    /// The blob handed in is shorter than the 28-byte header, so it
    /// declares nothing at all.
    HeaderTooShort {
        /// The bytes there are.
        have: usize,
        /// 28.
        header: u32,
    },
    /// The blob handed in is shorter than the `Size` it declares.
    Truncated {
        /// The declared size.
        size: u32,
        /// The bytes there are.
        have: usize,
    },
    /// The hash table is not in ascending hash order, which
    /// [`ApiSetMap::lookup`] binary-searches it on the assumption of.
    ///
    /// Refused rather than tolerated (fix round 1, M1): a lookup over a
    /// scrambled table answers `None` for a contract the map does hold,
    /// and `None` is what a caller reads as "this contract has no host"
    /// and acts on — an invented answer, which is what item 24 of the
    /// consumer's list forbids. The map comes out of guest memory, so
    /// "the kernel wrote it sorted" is a fact about a healthy process,
    /// not a property of the bytes in a dump.
    HashTableNotSorted {
        /// The index of the entry that goes backwards.
        at: u32,
        /// The hash before it.
        previous: u32,
        /// Its own hash.
        hash: u32,
    },
    /// A hash entry names an entry index the map does not have.
    HashIndexOutOfRange {
        /// The index of the hash entry.
        at: u32,
        /// The entry index it names.
        index: u32,
        /// How many entries there are.
        entries: u32,
    },
    /// An entry says its hash covers more of its name than the name has.
    ///
    /// The parse path refuses this as a geometry error (`HashedLength`
    /// above `NameLength`); on the wire it is a `usize` beside a `String`,
    /// and [`lookup`](ApiSetMap::lookup) compares it for exact equality
    /// against the searched prefix's length, so a wrong value makes the
    /// entry permanently unmatchable (fix round 3, R6).
    HashedPrefixPastName {
        /// Which entry, by index.
        entry: u32,
        /// What it claims.
        hashed_units: usize,
        /// What its name has.
        name_units: usize,
    },
    /// A hash entry's hash is not the hash of the entry it indexes.
    ///
    /// The invariant in one line — *the table is the hash of the names it
    /// indexes* — recomputed from each entry's own name, its own
    /// `hashed_units` and the map's `HashFactor` (fix round 3, R6). It
    /// subsumes a wrong `hashed_units` (the prefix hashed would not be the
    /// one the table was built from) and closes the symmetric gap where a
    /// map's `hash_factor` does not match its own hashes — a cache that
    /// would resolve nothing, refused instead of quietly unresolvable.
    HashDoesNotMatchEntry {
        /// The index of the hash entry.
        at: u32,
        /// The entry it names.
        index: u32,
        /// That entry's name.
        name: String,
        /// The hash the table carries.
        hash: u32,
        /// The hash the entry's own prefix gives under `HashFactor`.
        expected: u32,
    },
    /// The hash table does not have one entry per namespace entry.
    ///
    /// The third part of the invariant [`ApiSetMap::lookup`] rests on (fix
    /// round 2, R1), and the one a cache can break where the parse path
    /// cannot: `from_bytes_typed` builds the table `Count` long by
    /// construction, but a deserialised map may carry a short or empty
    /// table beside a full entry list — and every contract whose hash
    /// entry is missing then resolves to `None`, which the caller reads as
    /// "this contract has no host". The same invented answer `M1` closed
    /// at the front door.
    HashTableWrongLength {
        /// How many hash entries there are.
        hashes: usize,
        /// How many namespace entries there are.
        entries: u32,
    },
    /// `Count` is above [`MAX_APISET_ENTRIES`].
    TooManyEntries {
        /// The declared count.
        count: u32,
        /// The ceiling.
        max: u32,
    },
    /// An entry's `ValueCount` is above [`MAX_APISET_VALUES`].
    TooManyValues {
        /// Which entry, by index.
        entry: u32,
        /// The declared count.
        count: u32,
        /// The ceiling.
        max: u32,
    },
    /// A table, entry, value or string lies outside the map's `Size`.
    OutsideMap {
        /// `the entry table`, `entry 12's name`, `value 1 of entry 12`, …
        what: String,
        /// Its offset.
        offset: u32,
        /// Its length.
        len: u32,
        /// The map's size.
        size: u32,
    },
    /// A string's length is odd, or its units are not UTF-16.
    NotUtf16 {
        /// Which string.
        what: String,
        /// Its offset.
        offset: u32,
    },
    /// The file is not a PE, or its headers cannot be walked.
    NotPe {
        /// The reason.
        reason: String,
    },
    /// The file has no `.apiset` section.
    NoApiSetSection,
    /// The PEB could not be read (`crate::peb::api_set_map_pointer`'s
    /// sentence).
    Peb {
        /// The sentence.
        reason: String,
    },
}

impl fmt::Display for ApiSetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiSetError::Unreadable { at, len, reason } => write!(
                f,
                "the API-set map's {len} bytes at {at:#x} could not be read: {reason}"
            ),
            ApiSetError::UnsupportedVersion { version } => write!(
                f,
                "the API-set map declares version {version}; only version 6 (Windows 10 1704 and later) is read, and versions 2 and 4 are refused by name rather than parsed with the wrong layout"
            ),
            ApiSetError::SizeOutOfRange {
                size,
                bound,
                direction,
            } => write!(
                f,
                "the API-set map declares Size {size:#x}, which is {direction} {bound:#x}"
            ),
            ApiSetError::HeaderTooShort { have, header } => write!(
                f,
                "the API-set map is {have:#x} bytes, shorter than the {header}-byte API_SET_NAMESPACE header, so it declares no Size at all"
            ),
            ApiSetError::Truncated { size, have } => write!(
                f,
                "the API-set map declares Size {size:#x} but only {have:#x} bytes were given"
            ),
            ApiSetError::HashTableNotSorted { at, previous, hash } => write!(
                f,
                "the API-set map's hash table is not in ascending order: entry {at} hashes {hash:#x} after {previous:#x}. The lookup binary-searches this table, so an unsorted one answers no entry for a contract the map holds — and a caller reads that as `this contract has no host` and acts on it"
            ),
            ApiSetError::HashIndexOutOfRange { at, index, entries } => write!(
                f,
                "hash entry {at} of the API-set map names entry {index}, of {entries} entries"
            ),
            ApiSetError::HashedPrefixPastName {
                entry,
                hashed_units,
                name_units,
            } => write!(
                f,
                "API-set entry {entry} says its hash covers {hashed_units} UTF-16 units of a name {name_units} units long. The lookup compares that number for equality with the searched prefix, so an entry claiming more of its name than it has can never be matched"
            ),
            ApiSetError::HashDoesNotMatchEntry {
                at,
                index,
                name,
                hash,
                expected,
            } => write!(
                f,
                "hash entry {at} of the API-set map carries {hash:#x} for entry {index} (`{name}`), whose own prefix hashes to {expected:#x} under this map's HashFactor. The table must be the hash of the names it indexes, or the contracts it indexes resolve to nothing"
            ),
            ApiSetError::HashTableWrongLength { hashes, entries } => write!(
                f,
                "the API-set map has {hashes} hash entries for {entries} namespace entries. The lookup reaches an entry only through its hash entry, so a table of the wrong length answers nothing for every contract it cannot reach — and a caller reads that as `this contract has no host`"
            ),
            ApiSetError::TooManyEntries { count, max } => write!(
                f,
                "the API-set map declares Count = {count}, above MAX_APISET_ENTRIES ({max})"
            ),
            ApiSetError::TooManyValues { entry, count, max } => write!(
                f,
                "API-set entry {entry} declares ValueCount = {count}, above MAX_APISET_VALUES ({max})"
            ),
            ApiSetError::OutsideMap {
                what,
                offset,
                len,
                size,
            } => write!(
                f,
                "{what} at offset {offset:#x} ({len:#x} bytes) lies outside the API-set map's Size {size:#x}"
            ),
            ApiSetError::NotUtf16 { what, offset } => {
                write!(f, "{what} at offset {offset:#x} is not a UTF-16 string")
            }
            ApiSetError::NotPe { reason } => {
                write!(
                    f,
                    "the schema file is not a PE this reader can walk: {reason}"
                )
            }
            ApiSetError::NoApiSetSection => f.write_str(
                "the schema file has no `.apiset` section, so it is not apisetschema.dll",
            ),
            ApiSetError::Peb { reason } => f.write_str(reason),
        }
    }
}

impl std::error::Error for ApiSetError {}

/// One contract and its hosts.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ApiSetEntry {
    /// The contract as the map spells it, version included, without an
    /// extension: `api-ms-win-core-heap-l1-1-0`.
    pub name: String,
    /// `(importer, host)` — `values[0]`'s importer is empty and is the
    /// default host; every later value names the importer that gets a
    /// different host. A host may be empty: the contract maps to nothing.
    pub values: Vec<(String, String)>,
    /// `API_SET_NAMESPACE_ENTRY.Flags` (bit 0: sealed).
    pub flags: u32,
    /// How many UTF-16 units of `name` the hash covers — everything before
    /// the last `-`.
    pub hashed_units: usize,
}

impl ApiSetEntry {
    /// The default host: `values[0]`'s, or `None` when it is empty or there
    /// is none.
    pub fn default_host(&self) -> Option<&str> {
        self.values
            .first()
            .map(|(_, host)| host.as_str())
            .filter(|host| !host.is_empty())
    }
}

/// The API-set namespace, read once and queried by contract name.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct ApiSetMap {
    /// `API_SET_NAMESPACE.Version` — 6.
    pub version: u32,
    /// `Flags`.
    pub flags: u32,
    /// `HashFactor`: the multiplier of the name hash (31 on this host).
    pub hash_factor: u32,
    /// Every entry, in the map's own order (the entry table's).
    pub entries: Vec<ApiSetEntry>,
    /// `(hash, entry index)` in the map's hash-table order, which
    /// [`resolve`](Self::resolve) binary-searches.
    hash_table: Vec<(u32, u32)>,
}

/// `serde`: a cached map is checked on the way in **exactly** as a map
/// read out of bytes is (fix round 1, L7; completed in fix round 3, R6) —
/// not by a parallel list of checks but by the same
/// [`ApiSetMap::assembled`] the byte door calls. The wire is an untrusted
/// input path: a stale or hand-edited cache would otherwise mis-resolve in
/// silence, and `lookup` cannot tell a wrong `hashed_units` from a
/// contract the map does not hold.
#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for ApiSetMap {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // `deny_unknown_fields` is the dependency-free half of the
        // round-trip test that is parked for want of `serde_json` (fix
        // round 2, R5): a field added to `ApiSetMap` and forgotten here
        // would otherwise be dropped in silence on the way in, and the
        // map that came back would differ from the one that was cached.
        // With this, the cache refuses loudly instead.
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            version: u32,
            flags: u32,
            hash_factor: u32,
            entries: Vec<ApiSetEntry>,
            hash_table: Vec<(u32, u32)>,
        }
        let wire = Wire::deserialize(deserializer)?;
        // The same constructor the byte door uses, so the two cannot
        // drift: version, entry ceiling, the table's three invariants and
        // the entries' own, all of them, in one call (fix round 3, R6).
        ApiSetMap::assembled(
            wire.version,
            wire.flags,
            wire.hash_factor,
            wire.entries,
            wire.hash_table,
        )
        .map_err(serde::de::Error::custom)
    }
}

impl ApiSetMap {
    /// **The one place an [`ApiSetMap`] is built from parts**, and where
    /// every invariant the type promises is established: the version, the
    /// entry ceiling, [`check_hash_table`] and [`check_entries`].
    ///
    /// Both construction doors go through it — the bytes
    /// ([`from_bytes_typed`](Self::from_bytes_typed), and so
    /// `from_memory`, `from_peb`, `from_schema_file`) and the wire (the
    /// `serde` `Deserialize` impl). That is the module doc's rule made
    /// structural: a second list of checks beside a first is how the same
    /// defect was found three times, one field over each time.
    ///
    /// `pub(crate)`: the parts are this module's business, and a consumer
    /// has the two doors.
    pub(crate) fn assembled(
        version: u32,
        flags: u32,
        hash_factor: u32,
        entries: Vec<ApiSetEntry>,
        hash_table: Vec<(u32, u32)>,
    ) -> std::result::Result<ApiSetMap, ApiSetError> {
        if version != SUPPORTED_VERSION {
            return Err(ApiSetError::UnsupportedVersion { version });
        }
        let count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        if count > MAX_APISET_ENTRIES {
            return Err(ApiSetError::TooManyEntries {
                count,
                max: MAX_APISET_ENTRIES,
            });
        }
        check_hash_table(&hash_table, count)?;
        check_entries(hash_factor, &entries, &hash_table)?;
        Ok(ApiSetMap {
            version,
            flags,
            hash_factor,
            entries,
            hash_table,
        })
    }

    /// The map at `map_va` in `memory` — the address `PEB.ApiSetMap` holds
    /// ([`crate::peb::api_set_map_pointer`] reads it).
    ///
    /// The header is read first, its `Version` and `Size` checked, then the
    /// `Size` bytes (at most [`MAX_APISET_MAP_SIZE`]) are read a page at a
    /// time — held only as the memory gives them — and parsed as
    /// [`from_bytes`](Self::from_bytes) would.
    pub fn from_memory(memory: &dyn MemoryTrait, map_va: u64) -> Result<ApiSetMap> {
        Self::from_memory_typed(memory, map_va).map_err(anyhow::Error::from)
    }

    /// [`from_memory`](Self::from_memory) with its refusal typed.
    pub fn from_memory_typed(
        memory: &dyn MemoryTrait,
        map_va: u64,
    ) -> std::result::Result<ApiSetMap, ApiSetError> {
        let mut header = [0u8; NAMESPACE_SIZE as usize];
        memory
            .read(map_va, &mut header)
            .map_err(|error| ApiSetError::Unreadable {
                at: map_va,
                len: NAMESPACE_SIZE,
                reason: error.to_string(),
            })?;
        let version = u32_at(&header, 0);
        if version != SUPPORTED_VERSION {
            return Err(ApiSetError::UnsupportedVersion { version });
        }
        let size = u32_at(&header, 4);
        if size > MAX_APISET_MAP_SIZE {
            return Err(ApiSetError::SizeOutOfRange {
                size,
                bound: MAX_APISET_MAP_SIZE,
                direction: "above MAX_APISET_MAP_SIZE",
            });
        }
        if size < NAMESPACE_SIZE {
            return Err(ApiSetError::SizeOutOfRange {
                size,
                bound: NAMESPACE_SIZE,
                direction: "below the header's",
            });
        }
        // Read a page at a time, the buffer growing as each page arrives: the
        // `Size` is the map's claim, and reserving it whole before a byte was
        // read held 16 MiB for a map of one page (task FUZZ, the structural
        // guard's review). What is held is what the memory gave.
        const PIECE: u32 = 0x1000;
        let unreadable = |reason: String| ApiSetError::Unreadable {
            at: map_va,
            len: size,
            reason,
        };
        let mut bytes: Vec<u8> = Vec::new();
        let mut done = 0u32;
        while done < size {
            let len = (size - done).min(PIECE);
            let at = map_va
                .checked_add(u64::from(done))
                .ok_or_else(|| unreadable("the map runs past the address space".to_string()))?;
            let start = bytes.len();
            bytes.resize(start + len as usize, 0);
            memory
                .read(at, &mut bytes[start..])
                .map_err(|error| unreadable(error.to_string()))?;
            done += len;
        }
        Self::from_bytes_typed(&bytes)
    }

    /// The map the process whose PEB is at `peb` resolves through:
    /// [`crate::peb::api_set_map_pointer`] then [`from_memory`](Self::from_memory).
    pub fn from_peb(
        memory: &dyn MemoryTrait,
        peb: u64,
        architecture: ProcessArchitecture,
    ) -> Result<ApiSetMap> {
        Self::from_peb_typed(memory, peb, architecture).map_err(anyhow::Error::from)
    }

    /// [`from_peb`](Self::from_peb) with its refusal typed.
    pub fn from_peb_typed(
        memory: &dyn MemoryTrait,
        peb: u64,
        architecture: ProcessArchitecture,
    ) -> std::result::Result<ApiSetMap, ApiSetError> {
        let map_va =
            crate::peb::api_set_map_pointer(memory, peb, architecture).map_err(|error| {
                ApiSetError::Peb {
                    reason: format!("{error:#}"),
                }
            })?;
        Self::from_memory_typed(memory, map_va)
    }

    /// The map inside `apisetschema.dll`'s bytes: the raw data of its
    /// `.apiset` section, which is what the kernel maps at `PEB.ApiSetMap`.
    pub fn from_schema_file(file: &[u8]) -> Result<ApiSetMap> {
        Self::from_schema_file_typed(file).map_err(anyhow::Error::from)
    }

    /// [`from_schema_file`](Self::from_schema_file) with its refusal typed.
    pub fn from_schema_file_typed(file: &[u8]) -> std::result::Result<ApiSetMap, ApiSetError> {
        let section = apiset_section(file)?;
        Self::from_bytes_typed(section)
    }

    /// The map from its own bytes — an `API_SET_NAMESPACE` at offset 0 —
    /// which both other readers reduce to.
    pub fn from_bytes(bytes: &[u8]) -> Result<ApiSetMap> {
        Self::from_bytes_typed(bytes).map_err(anyhow::Error::from)
    }

    /// [`from_bytes`](Self::from_bytes) with its refusal typed.
    pub fn from_bytes_typed(bytes: &[u8]) -> std::result::Result<ApiSetMap, ApiSetError> {
        if bytes.len() < NAMESPACE_SIZE as usize {
            return Err(ApiSetError::HeaderTooShort {
                have: bytes.len(),
                header: NAMESPACE_SIZE,
            });
        }
        let version = u32_at(bytes, 0);
        if version != SUPPORTED_VERSION {
            return Err(ApiSetError::UnsupportedVersion { version });
        }
        let size = u32_at(bytes, 4);
        if size < NAMESPACE_SIZE {
            return Err(ApiSetError::SizeOutOfRange {
                size,
                bound: NAMESPACE_SIZE,
                direction: "below the header's",
            });
        }
        if bytes.len() < size as usize {
            return Err(ApiSetError::Truncated {
                size,
                have: bytes.len(),
            });
        }
        // Everything past `Size` is not the map, whatever the section holds.
        let map = &bytes[..size as usize];
        let flags = u32_at(map, 8);
        let count = u32_at(map, 12);
        let entry_offset = u32_at(map, 16);
        let hash_offset = u32_at(map, 20);
        let hash_factor = u32_at(map, 24);
        if count > MAX_APISET_ENTRIES {
            return Err(ApiSetError::TooManyEntries {
                count,
                max: MAX_APISET_ENTRIES,
            });
        }

        let entries_bytes = range(map, "the entry table", entry_offset, count, ENTRY_SIZE)?;
        let mut entries = Vec::with_capacity(count as usize);
        for index in 0..count {
            let at = (index * ENTRY_SIZE) as usize;
            let entry = &entries_bytes[at..at + ENTRY_SIZE as usize];
            let entry_flags = u32_at(entry, 0);
            let name_offset = u32_at(entry, 4);
            let name_length = u32_at(entry, 8);
            let hashed_length = u32_at(entry, 12);
            let value_offset = u32_at(entry, 16);
            let value_count = u32_at(entry, 20);
            let name = utf16(
                map,
                &format!("entry {index}'s name"),
                name_offset,
                name_length,
            )?;
            if hashed_length > name_length || !hashed_length.is_multiple_of(2) {
                return Err(ApiSetError::NotUtf16 {
                    what: format!(
                        "entry {index}'s hashed prefix ({hashed_length} of {name_length} bytes)"
                    ),
                    offset: name_offset,
                });
            }
            if value_count > MAX_APISET_VALUES {
                return Err(ApiSetError::TooManyValues {
                    entry: index,
                    count: value_count,
                    max: MAX_APISET_VALUES,
                });
            }
            let values_bytes = range(
                map,
                &format!("entry {index}'s values"),
                value_offset,
                value_count,
                VALUE_SIZE,
            )?;
            let mut values = Vec::with_capacity(value_count as usize);
            for value_index in 0..value_count {
                let at = (value_index * VALUE_SIZE) as usize;
                let value = &values_bytes[at..at + VALUE_SIZE as usize];
                let importer = utf16(
                    map,
                    &format!("value {value_index} of entry {index}, the importer"),
                    u32_at(value, 4),
                    u32_at(value, 8),
                )?;
                let host = utf16(
                    map,
                    &format!("value {value_index} of entry {index}, the host"),
                    u32_at(value, 12),
                    u32_at(value, 16),
                )?;
                values.push((importer, host));
            }
            entries.push(ApiSetEntry {
                name,
                values,
                flags: entry_flags,
                hashed_units: (hashed_length / 2) as usize,
            });
        }

        let hash_bytes = range(map, "the hash table", hash_offset, count, HASH_ENTRY_SIZE)?;
        let mut hash_table = Vec::with_capacity(count as usize);
        for index in 0..count {
            let at = (index * HASH_ENTRY_SIZE) as usize;
            hash_table.push((u32_at(hash_bytes, at), u32_at(hash_bytes, at + 4)));
        }
        // Every invariant — the table's length, order and indices (fix
        // round 1, M1; fix round 2, R1) and the entries' own (fix round 3,
        // R6) — is established in the one constructor both doors share,
        // before anything looks a contract up.
        ApiSetMap::assembled(version, flags, hash_factor, entries, hash_table)
    }

    /// The hash the map's rule gives `name` over its UTF-16 units:
    /// `hash = hash * HashFactor + lowercase(unit)`, wrapping.
    pub fn hash_of(&self, name: &str) -> u32 {
        hash_units(name.encode_utf16(), self.hash_factor)
    }

    /// The entry `contract` names, by the loader's rule (steps 1–3 of the
    /// module doc), or `None`: not a contract, no such entry, or a hash hit
    /// whose name does not match.
    pub fn lookup(&self, contract: &str) -> Option<&ApiSetEntry> {
        let units = hashed_prefix(contract)?;
        let hash = hash_units(units.iter().copied(), self.hash_factor);
        // Binary search on the hash; equal hashes are adjacent, and the name
        // comparison decides among them. The ascending order this rests on
        // is checked when the map is built or deserialised — see
        // `check_hash_table` — never assumed of bytes out of a dump.
        let first = self.hash_table.partition_point(|&(h, _)| h < hash);
        self.hash_table[first..]
            .iter()
            .take_while(|&&(h, _)| h == hash)
            .filter_map(|&(_, index)| self.entries.get(index as usize))
            .find(|entry| entry_matches(entry, &units))
    }

    /// [`lookup`](Self::lookup) without the hash table: a scan over every
    /// entry with the same name rule. What the oracle cross-checks
    /// `lookup` against; a consumer has no reason to call it.
    pub fn lookup_linear(&self, contract: &str) -> Option<&ApiSetEntry> {
        let units = hashed_prefix(contract)?;
        self.entries
            .iter()
            .find(|entry| entry_matches(entry, &units))
    }

    /// The host DLL `contract` resolves to for `importer` (the importing
    /// module's base name, `kernel32.dll`; `None` when unknown), or `None`
    /// when the name is not a contract, the map has no entry for it, or the
    /// entry maps to nothing.
    pub fn resolve(&self, contract: &str, importer: Option<&str>) -> Option<&str> {
        let entry = self.lookup(contract)?;
        let host = match importer {
            Some(importer) if entry.values.len() > 1 => entry.values[1..]
                .iter()
                .find(|(who, _)| module_names_equal(who, importer))
                .map(|(_, host)| host.as_str())
                .unwrap_or_else(|| entry.values[0].1.as_str()),
            _ => entry.values.first().map(|(_, host)| host.as_str())?,
        };
        if host.is_empty() { None } else { Some(host) }
    }

    /// Whether `name` has the shape of a contract: at least four characters,
    /// beginning `api-` or `ext-` case-insensitively — the loader's first
    /// test, before any table is consulted.
    pub fn is_contract_name(name: &str) -> bool {
        hashed_prefix(name).is_some()
    }

    /// The hash table as `(hash, entry index)` in table order — for a
    /// caller that wants to verify it, as the oracle does.
    pub fn hash_table(&self) -> &[(u32, u32)] {
        &self.hash_table
    }
}

/// The three invariants [`ApiSetMap::lookup`] rests on: the hash table has
/// one entry per namespace entry, it is in ascending hash order (it is
/// binary-searched), and every `Index` names an entry the map has. Checked
/// when the map is read out of bytes **and** when one is deserialised from
/// a consumer's cache (fix round 1, M1/L7; the length since fix round 2,
/// R1) — a map that fails any of the three would answer `None` for a
/// contract it holds, which a caller cannot tell from "no host".
///
/// The length is the one a cache can break where the parse path cannot:
/// `from_bytes_typed` reads exactly `Count` hash entries, so there it is
/// true by construction; `Deserialize` takes both vectors from the wire.
fn check_hash_table(table: &[(u32, u32)], entries: u32) -> std::result::Result<(), ApiSetError> {
    if table.len() as u64 != u64::from(entries) {
        return Err(ApiSetError::HashTableWrongLength {
            hashes: table.len(),
            entries,
        });
    }
    let mut previous: Option<u32> = None;
    for (at, &(hash, index)) in table.iter().enumerate() {
        let at = u32::try_from(at).unwrap_or(u32::MAX);
        if let Some(previous) = previous
            && hash < previous
        {
            return Err(ApiSetError::HashTableNotSorted { at, previous, hash });
        }
        previous = Some(hash);
        if index >= entries {
            return Err(ApiSetError::HashIndexOutOfRange { at, index, entries });
        }
    }
    Ok(())
}

/// What [`ApiSetMap::lookup`] needs of the **entries**, as opposed to the
/// table: no entry claims more of its name than the name has, no entry
/// carries more values than [`MAX_APISET_VALUES`], and — the invariant
/// that subsumes the first — every hash in the table is the hash of the
/// entry it indexes, recomputed here from that entry's own name, its own
/// `hashed_units` and the map's `hash_factor` (fix round 3, R6).
///
/// The recomputation is what makes the two doors provably equivalent
/// rather than two lists kept in step by hand: a cached entry whose
/// `hashed_units` is wrong hashes to something the table does not carry,
/// and a cached map whose `hash_factor` does not match its own hashes is
/// refused here instead of resolving nothing at run time.
///
/// Call [`check_hash_table`] first: this one relies on the table's length
/// and on every `Index` being in range.
///
/// Cost: one pass over the entries, hashing at most `hashed_units` UTF-16
/// units each — 981 entries and ~30 units apiece on this host's schema,
/// measured at well under a millisecond (`the_entry_check_costs_a_pass_over_the_names`
/// in `tests/apiset_host_oracle.rs` prints it).
fn check_entries(
    hash_factor: u32,
    entries: &[ApiSetEntry],
    table: &[(u32, u32)],
) -> std::result::Result<(), ApiSetError> {
    for (at, entry) in entries.iter().enumerate() {
        let at = u32::try_from(at).unwrap_or(u32::MAX);
        let name_units = entry.name.encode_utf16().count();
        if entry.hashed_units > name_units {
            return Err(ApiSetError::HashedPrefixPastName {
                entry: at,
                hashed_units: entry.hashed_units,
                name_units,
            });
        }
        let values = u32::try_from(entry.values.len()).unwrap_or(u32::MAX);
        if values > MAX_APISET_VALUES {
            return Err(ApiSetError::TooManyValues {
                entry: at,
                count: values,
                max: MAX_APISET_VALUES,
            });
        }
    }
    for (at, &(hash, index)) in table.iter().enumerate() {
        let at = u32::try_from(at).unwrap_or(u32::MAX);
        // `check_hash_table` has already held every index to the entry
        // count; the `else` is the total-function spelling of that, not a
        // second policy.
        let Some(entry) = entries.get(index as usize) else {
            return Err(ApiSetError::HashIndexOutOfRange {
                at,
                index,
                entries: u32::try_from(entries.len()).unwrap_or(u32::MAX),
            });
        };
        let expected = hash_units(
            entry.name.encode_utf16().take(entry.hashed_units),
            hash_factor,
        );
        if hash != expected {
            return Err(ApiSetError::HashDoesNotMatchEntry {
                at,
                index,
                name: entry.name.clone(),
                hash,
                expected,
            });
        }
    }
    Ok(())
}

/// `bytes[at..at + 4]` as a little-endian `u32`. The caller has bounded `at`.
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// `count` records of `each` bytes at `offset`, held inside `map`.
fn range<'m>(
    map: &'m [u8],
    what: &str,
    offset: u32,
    count: u32,
    each: u32,
) -> std::result::Result<&'m [u8], ApiSetError> {
    let size = u32::try_from(map.len()).unwrap_or(u32::MAX);
    let outside = |len: u32| ApiSetError::OutsideMap {
        what: what.to_string(),
        offset,
        len,
        size,
    };
    let len = count.checked_mul(each).ok_or_else(|| outside(u32::MAX))?;
    let end = offset.checked_add(len).ok_or_else(|| outside(len))?;
    if end as usize > map.len() {
        return Err(outside(len));
    }
    Ok(&map[offset as usize..end as usize])
}

/// The UTF-16 string of `length` bytes at `offset`, held inside `map`. A
/// zero length is the empty string (an importer of `values[0]`, a host
/// that maps to nothing).
fn utf16(
    map: &[u8],
    what: &str,
    offset: u32,
    length: u32,
) -> std::result::Result<String, ApiSetError> {
    if length == 0 {
        return Ok(String::new());
    }
    if !length.is_multiple_of(2) {
        return Err(ApiSetError::NotUtf16 {
            what: what.to_string(),
            offset,
        });
    }
    let bytes = range(map, what, offset, length / 2, 2)?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    String::from_utf16(&units).map_err(|_| ApiSetError::NotUtf16 {
        what: what.to_string(),
        offset,
    })
}

/// The `.apiset` section's raw bytes out of a PE file, through this crate's
/// own file view (`pe_file.rs`): the section is found by name in the table
/// and its raw range held to the file's length — the file is trusted no
/// further than its bounds.
fn apiset_section(file: &[u8]) -> std::result::Result<&[u8], ApiSetError> {
    let not_pe = |reason: String| ApiSetError::NotPe { reason };
    let inspect = crate::pe_inspect::PeInspect::from_bytes(file)
        .map_err(|error| not_pe(format!("{error:#}")))?;
    let view = crate::pe_file::FileView::parse(file).map_err(|error| not_pe(error.to_string()))?;
    let index = inspect
        .section_names
        .iter()
        .position(|name| name == ".apiset")
        .ok_or(ApiSetError::NoApiSetSection)?;
    let section = view
        .sections
        .get(index)
        .ok_or(ApiSetError::NoApiSetSection)?;
    let start = section.raw_offset as usize;
    let len = section.raw_size as usize;
    let end = start
        .checked_add(len)
        .filter(|&end| end <= file.len())
        .ok_or_else(|| {
            not_pe(format!(
                "the `.apiset` section's raw data ({start:#x}+{len:#x}) lies outside the {:#x}-byte file",
                file.len()
            ))
        })?;
    Ok(&file[start..end])
}

/// `hash * factor + lowercase(unit)` over `units`, wrapping at 32 bits.
fn hash_units(units: impl Iterator<Item = u16>, factor: u32) -> u32 {
    units.fold(0u32, |hash, unit| {
        hash.wrapping_mul(factor)
            .wrapping_add(u32::from(lowercase_unit(unit)))
    })
}

/// `RtlDowncaseUnicodeChar` for the range a contract name uses: ASCII.
fn lowercase_unit(unit: u16) -> u16 {
    match unit {
        0x41..=0x5A => unit + 0x20,
        other => other,
    }
}

/// The units the hash covers for `contract`: the name without its
/// extension and without everything from the last `-` — or `None` when the
/// name is not a contract (shorter than four units, no `api-`/`ext-`
/// prefix, or no `-` to cut at).
fn hashed_prefix(contract: &str) -> Option<Vec<u16>> {
    let mut units: Vec<u16> = contract.encode_utf16().collect();
    if let Some(dot) = units.iter().rposition(|&u| u == u16::from(b'.')) {
        units.truncate(dot);
    }
    if units.len() < 4 {
        return None;
    }
    let prefix: Vec<u16> = units[..4].iter().map(|&u| lowercase_unit(u)).collect();
    let api: Vec<u16> = "api-".encode_utf16().collect();
    let ext: Vec<u16> = "ext-".encode_utf16().collect();
    if prefix != api && prefix != ext {
        return None;
    }
    let dash = units.iter().rposition(|&u| u == u16::from(b'-'))?;
    units.truncate(dash);
    Some(units)
}

/// Whether `entry`'s hashed prefix equals `units` case-insensitively, both
/// lengths included — the loader's comparison after the hash hit.
fn entry_matches(entry: &ApiSetEntry, units: &[u16]) -> bool {
    let name: Vec<u16> = entry.name.encode_utf16().collect();
    if entry.hashed_units != units.len() || name.len() < entry.hashed_units {
        return false;
    }
    name[..entry.hashed_units]
        .iter()
        .zip(units)
        .all(|(&a, &b)| lowercase_unit(a) == lowercase_unit(b))
}

/// `kernel32.dll` == `KERNEL32.DLL` == `kernel32` — the importer's base
/// name as the schema spells it, or without its extension.
fn module_names_equal(a: &str, b: &str) -> bool {
    let stem = |name: &str| {
        let name = name.rsplit(['\\', '/']).next().unwrap_or(name);
        name.strip_suffix(".dll")
            .or_else(|| name.strip_suffix(".DLL"))
            .unwrap_or(name)
            .to_ascii_lowercase()
    };
    stem(a) == stem(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A version-6 map built from `(name, hashed_prefix_len, values)`, with
    /// the hash table sorted as the kernel's is.
    fn build(factor: u32, entries: &[(&str, &[(&str, &str)])]) -> Vec<u8> {
        let count = entries.len() as u32;
        let entry_offset = NAMESPACE_SIZE;
        let hash_offset = entry_offset + count * ENTRY_SIZE;
        let values_offset = hash_offset + count * HASH_ENTRY_SIZE;
        let mut values_bytes = Vec::new();
        let mut strings = Vec::new();
        // First pass: how much the values take, so strings can follow.
        let total_values: u32 = entries.iter().map(|(_, v)| v.len() as u32).sum();
        let strings_offset = values_offset + total_values * VALUE_SIZE;
        let mut put_string = |text: &str| -> (u32, u32) {
            let at = strings_offset + strings.len() as u32;
            let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            strings.extend_from_slice(&units);
            (at, units.len() as u32)
        };
        let mut entry_bytes = Vec::new();
        let mut hashes = Vec::new();
        for (index, (name, values)) in entries.iter().enumerate() {
            let (name_at, name_len) = put_string(name);
            let hashed = name.rfind('-').map(|i| i * 2).unwrap_or(0) as u32;
            let value_at = values_offset + (values_bytes.len() as u32);
            for (importer, host) in values.iter() {
                let (i_at, i_len) = put_string(importer);
                let (h_at, h_len) = put_string(host);
                for v in [0u32, i_at, i_len, h_at, h_len] {
                    values_bytes.extend_from_slice(&v.to_le_bytes());
                }
            }
            for v in [
                1u32,
                name_at,
                name_len,
                hashed,
                value_at,
                values.len() as u32,
            ] {
                entry_bytes.extend_from_slice(&v.to_le_bytes());
            }
            let prefix: Vec<u16> = name.encode_utf16().take((hashed / 2) as usize).collect();
            hashes.push((hash_units(prefix.into_iter(), factor), index as u32));
        }
        hashes.sort();
        let mut out = Vec::new();
        let size = strings_offset + strings.len() as u32;
        for v in [6u32, size, 0, count, entry_offset, hash_offset, factor] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&entry_bytes);
        for (hash, index) in hashes {
            out.extend_from_slice(&hash.to_le_bytes());
            out.extend_from_slice(&index.to_le_bytes());
        }
        out.extend_from_slice(&values_bytes);
        out.extend_from_slice(&strings);
        out
    }

    const ENTRIES: &[(&str, &[(&str, &str)])] = &[
        ("api-ms-win-core-heap-l1-1-0", &[("", "kernelbase.dll")]),
        (
            "api-ms-win-core-appinit-l1-1-0",
            &[("", "kernel32.dll"), ("kernel32.dll", "kernelbase.dll")],
        ),
        ("ext-ms-win-nothing-l1-1-0", &[("", "")]),
    ];

    #[test]
    fn a_built_map_resolves_by_the_loaders_rule() {
        let map = ApiSetMap::from_bytes(&build(31, ENTRIES)).unwrap();
        assert_eq!(map.version, 6);
        assert_eq!(map.hash_factor, 31);
        assert_eq!(map.entries.len(), 3);
        assert_eq!(
            map.resolve("api-ms-win-core-heap-l1-1-0.dll", None),
            Some("kernelbase.dll")
        );
        // The version after the last `-` is not hashed: `-0` and `-7` are
        // one entry, and case does not matter.
        assert_eq!(
            map.resolve("API-MS-WIN-CORE-HEAP-L1-1-7", None),
            Some("kernelbase.dll")
        );
        // The importer chooses among the alternates; unknown importers and
        // importers with no alternate get the default.
        assert_eq!(
            map.resolve("api-ms-win-core-appinit-l1-1-0", None),
            Some("kernel32.dll")
        );
        assert_eq!(
            map.resolve("api-ms-win-core-appinit-l1-1-0", Some("KERNEL32.DLL")),
            Some("kernelbase.dll")
        );
        assert_eq!(
            map.resolve("api-ms-win-core-appinit-l1-1-0", Some("kernel32")),
            Some("kernelbase.dll")
        );
        assert_eq!(
            map.resolve("api-ms-win-core-appinit-l1-1-0", Some("advapi32.dll")),
            Some("kernel32.dll")
        );
        // A contract the schema maps to nothing, and names that are not
        // contracts at all.
        assert_eq!(map.resolve("ext-ms-win-nothing-l1-1-0", None), None);
        assert!(map.lookup("ext-ms-win-nothing-l1-1-0").is_some());
        assert_eq!(map.resolve("kernel32.dll", None), None);
        assert_eq!(map.resolve("api", None), None);
        assert_eq!(map.resolve("api-ms-win-core-heap-l1-1-0-extra", None), None);
        assert!(!ApiSetMap::is_contract_name("ntdll.dll"));
        assert!(ApiSetMap::is_contract_name("EXT-ms-x-l1-1-0"));
        for entry in &map.entries {
            assert_eq!(
                map.lookup(&entry.name).map(|e| &e.name),
                map.lookup_linear(&entry.name).map(|e| &e.name)
            );
        }
    }

    /// A hash hit whose name differs is not a match: two names with one
    /// hash under a factor of 1 (any permutation of the same letters) must
    /// resolve to their own entries.
    #[test]
    fn a_hash_collision_is_decided_by_the_name() {
        let entries: &[(&str, &[(&str, &str)])] = &[
            ("api-ab-l1-1-0", &[("", "first.dll")]),
            ("api-ba-l1-1-0", &[("", "second.dll")]),
        ];
        let map = ApiSetMap::from_bytes(&build(1, entries)).unwrap();
        assert_eq!(map.hash_of("api-ab-l1-1"), map.hash_of("api-ba-l1-1"));
        assert_eq!(map.resolve("api-ab-l1-1-0", None), Some("first.dll"));
        assert_eq!(map.resolve("api-ba-l1-1-0", None), Some("second.dll"));
    }

    /// R6: the wire door owes every invariant the byte door establishes.
    ///
    /// Each case takes a **real built map**, pulls it apart into the parts
    /// the `Wire` mirror carries, mutates one of them the way a stale or
    /// hand-edited cache would, and hands them back through
    /// `ApiSetMap::assembled` — which is literally the call the
    /// `Deserialize` impl makes after `Wire::deserialize`, so this is the
    /// wire door minus serde's byte decoding. (A true round trip needs a
    /// data format; `rdex` has no `serde_json` dev-dependency here, and
    /// adding one is a dependency decision — follow-up item 3.)
    ///
    /// Every case must be a **named refusal**, never an `Ok` whose
    /// `resolve` answers `None`: that is the whole point of R1, R6 and the
    /// module doc's two-doors rule.
    #[test]
    fn the_wire_door_refuses_what_the_byte_door_would_have() {
        let good = ApiSetMap::from_bytes(&build(31, ENTRIES)).unwrap();
        let parts = |map: &ApiSetMap| {
            (
                map.version,
                map.flags,
                map.hash_factor,
                map.entries.clone(),
                map.hash_table().to_vec(),
            )
        };
        // The unmutated parts rebuild, so each refusal below is the
        // mutation's doing and not the round trip's.
        let (version, flags, factor, entries, table) = parts(&good);
        assert_eq!(
            ApiSetMap::assembled(version, flags, factor, entries, table).unwrap(),
            good
        );

        // (a) one entry's `hashed_units` bumped. `entry_matches` compares
        // it for exact equality, so the entry would be permanently
        // unmatchable and `resolve` would answer `None` for a contract the
        // map holds — R1's defect one field over.
        let (version, flags, factor, mut entries, table) = parts(&good);
        entries[0].hashed_units += 1;
        let name = entries[0].name.clone();
        let error = ApiSetMap::assembled(version, flags, factor, entries, table)
            .expect_err("a wrong hashed_units is refused, not tolerated");
        assert!(
            matches!(&error, ApiSetError::HashDoesNotMatchEntry { name: found, .. } if *found == name),
            "{error}"
        );
        assert!(
            error.to_string().contains("hash of the names it indexes"),
            "{error}"
        );
        // And the contract it would have made unreachable is one the good
        // map really resolves.
        assert!(good.lookup(&name).is_some());

        // The same field the other way: too short is as unmatchable as too
        // long, and a value past the name's length is refused on its own.
        let (version, flags, factor, mut entries, table) = parts(&good);
        entries[0].hashed_units -= 1;
        assert!(matches!(
            ApiSetMap::assembled(version, flags, factor, entries, table),
            Err(ApiSetError::HashDoesNotMatchEntry { .. })
        ));
        let (version, flags, factor, mut entries, table) = parts(&good);
        entries[0].hashed_units = entries[0].name.encode_utf16().count() + 1;
        let error = ApiSetMap::assembled(version, flags, factor, entries, table).unwrap_err();
        assert!(
            matches!(error, ApiSetError::HashedPrefixPastName { entry: 0, .. }),
            "{error}"
        );

        // (b) an entry carrying more than MAX_APISET_VALUES values — the
        // ceiling the byte door enforces per entry and the wire door did
        // not.
        let (version, flags, factor, mut entries, table) = parts(&good);
        entries[0].values = (0..=MAX_APISET_VALUES)
            .map(|index| (format!("importer{index}.dll"), "host.dll".to_string()))
            .collect();
        let error = ApiSetMap::assembled(version, flags, factor, entries, table).unwrap_err();
        assert!(
            matches!(
                error,
                ApiSetError::TooManyValues {
                    entry: 0,
                    count: c,
                    max: MAX_APISET_VALUES
                } if c == MAX_APISET_VALUES + 1
            ),
            "{error}"
        );

        // (c) a version this reader does not speak. The type's documented
        // contract is version 6 only, and a cached `version: 2` map was
        // handed to a consumer as if it had been read.
        let (_, flags, factor, entries, table) = parts(&good);
        let error = ApiSetMap::assembled(7, flags, factor, entries, table).unwrap_err();
        assert!(
            matches!(error, ApiSetError::UnsupportedVersion { version: 7 }),
            "{error}"
        );

        // (d) the symmetric gap the strong form closes for free: a map
        // whose `hash_factor` does not match its own hashes resolves
        // nothing. Refused rather than silently unresolvable.
        let (version, flags, _, entries, table) = parts(&good);
        let error = ApiSetMap::assembled(version, flags, 33, entries, table).unwrap_err();
        assert!(
            matches!(error, ApiSetError::HashDoesNotMatchEntry { .. }),
            "{error}"
        );
    }

    #[test]
    fn the_refusals_name_what_they_refuse() {
        let good = build(31, ENTRIES);
        let mut v4 = good.clone();
        v4[0] = 4;
        assert!(matches!(
            ApiSetMap::from_bytes_typed(&v4),
            Err(ApiSetError::UnsupportedVersion { version: 4 })
        ));
        let mut short = good.clone();
        short.truncate(good.len() - 1);
        assert!(matches!(
            ApiSetMap::from_bytes_typed(&short),
            Err(ApiSetError::Truncated { .. })
        ));
        let mut many = good.clone();
        many[12..16].copy_from_slice(&(MAX_APISET_ENTRIES + 1).to_le_bytes());
        let error = ApiSetMap::from_bytes_typed(&many).unwrap_err().to_string();
        assert!(error.contains("MAX_APISET_ENTRIES"), "{error}");
        let mut values = good.clone();
        let entry0 = NAMESPACE_SIZE as usize;
        values[entry0 + 20..entry0 + 24].copy_from_slice(&(MAX_APISET_VALUES + 1).to_le_bytes());
        let error = ApiSetMap::from_bytes_typed(&values)
            .unwrap_err()
            .to_string();
        assert!(error.contains("MAX_APISET_VALUES"), "{error}");
        let mut outside = good.clone();
        outside[entry0 + 4..entry0 + 8].copy_from_slice(&0xFFFF_0000u32.to_le_bytes());
        let error = ApiSetMap::from_bytes_typed(&outside)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("entry 0's name") && error.contains("outside"),
            "{error}"
        );
        assert!(matches!(
            ApiSetMap::from_schema_file_typed(b"not a pe"),
            Err(ApiSetError::NotPe { .. })
        ));
        // A blob shorter than the header declares no Size, and the message
        // says that rather than quoting one (fix round 1, L8).
        let stub = ApiSetMap::from_bytes_typed(&good[..8]).unwrap_err();
        assert!(
            matches!(stub, ApiSetError::HeaderTooShort { have: 8, .. }),
            "{stub}"
        );
        assert!(
            stub.to_string().contains("shorter than the 28-byte"),
            "{stub}"
        );
    }

    /// M1: `lookup` binary-searches the hash table, so a map whose table is
    /// not ascending is refused when it is read — not tolerated into a
    /// `None` the caller reads as "this contract has no host".
    #[test]
    fn a_hash_table_that_is_not_ascending_is_refused_when_the_map_is_read() {
        let good = build(31, ENTRIES);
        let hash_offset = u32_at(&good, 20) as usize;
        let count = u32_at(&good, 12) as usize;
        // The table is sorted as built; swap the first two entries.
        let mut swapped = good.clone();
        let first = good[hash_offset..hash_offset + 8].to_vec();
        let second = good[hash_offset + 8..hash_offset + 16].to_vec();
        assert!(
            u32_at(&first, 0) < u32_at(&second, 0),
            "the fixture's table is ascending before the swap"
        );
        swapped[hash_offset..hash_offset + 8].copy_from_slice(&second);
        swapped[hash_offset + 8..hash_offset + 16].copy_from_slice(&first);
        let error = ApiSetMap::from_bytes_typed(&swapped).unwrap_err();
        assert!(
            matches!(error, ApiSetError::HashTableNotSorted { at: 1, .. }),
            "{error}"
        );
        assert!(
            error.to_string().contains("not in ascending order"),
            "{error}"
        );

        // And a hash entry that names an entry the map does not have.
        let mut wild = good.clone();
        wild[hash_offset + 4..hash_offset + 8].copy_from_slice(&(count as u32).to_le_bytes());
        let error = ApiSetMap::from_bytes_typed(&wild).unwrap_err();
        assert!(
            matches!(error, ApiSetError::HashIndexOutOfRange { at: 0, .. }),
            "{error}"
        );

        // A table one entry short, as a truncated cache would carry it
        // (fix round 2, R1): refused by name rather than answering `None`
        // for the contract whose hash entry is gone.
        let map = ApiSetMap::from_bytes(&good).unwrap();
        let mut short = map.hash_table().to_vec();
        let dropped = short.pop().expect("the fixture has hash entries");
        let error = check_hash_table(&short, count as u32).unwrap_err();
        assert!(
            matches!(
                error,
                ApiSetError::HashTableWrongLength {
                    hashes: 2,
                    entries: 3
                }
            ),
            "{error}"
        );
        // And the contract that entry reached is one the map really holds,
        // so the silent answer this refusal replaces would have been a
        // `None` for a listed contract.
        let orphaned = &map.entries[dropped.1 as usize];
        assert!(map.lookup(&orphaned.name).is_some(), "{}", orphaned.name);

        // The good map still reads, and every contract still resolves
        // through the table — so the check is not refusing valid maps.
        for entry in &map.entries {
            assert!(map.lookup(&entry.name).is_some());
        }
    }

    /// The same check on the way in from a cache (L7): the `Deserialize`
    /// impl runs [`check_hash_table`] before it builds an `ApiSetMap`, so
    /// `lookup` cannot be handed a table it would binary-search wrongly.
    ///
    /// The checker itself is what is exercised here: a serde round trip
    /// would need a data format, and `rdex` has no `serde_json`
    /// dev-dependency (adding one is a dependency decision, not a test
    /// decision). The impl's one line is
    /// `check_hash_table(&wire.hash_table, entries).map_err(..)?`, on the
    /// same function these cases drive.
    #[test]
    fn the_hash_table_checker_refuses_what_a_cache_could_carry() {
        assert_eq!(check_hash_table(&[(1, 0), (2, 1), (2, 2)], 3), Ok(()));
        assert_eq!(check_hash_table(&[], 0), Ok(()));
        // R1: one hash entry per namespace entry. A table short by one —
        // what a truncated or stale cache carries — is refused by name,
        // not tolerated into a `None` for the contracts it cannot reach.
        assert!(matches!(
            check_hash_table(&[(1, 0), (2, 1)], 3),
            Err(ApiSetError::HashTableWrongLength {
                hashes: 2,
                entries: 3
            })
        ));
        assert!(matches!(
            check_hash_table(&[], 981),
            Err(ApiSetError::HashTableWrongLength {
                hashes: 0,
                entries: 981
            })
        ));
        assert!(matches!(
            check_hash_table(&[(1, 0), (2, 0), (3, 0)], 2),
            Err(ApiSetError::HashTableWrongLength {
                hashes: 3,
                entries: 2
            })
        ));
        let error = check_hash_table(&[(1, 0)], 3).unwrap_err().to_string();
        assert!(
            error.contains("1 hash entries for 3 namespace entries"),
            "{error}"
        );
        assert!(matches!(
            check_hash_table(&[(5, 0), (4, 1)], 2),
            Err(ApiSetError::HashTableNotSorted {
                at: 1,
                previous: 5,
                hash: 4
            })
        ));
        assert!(matches!(
            check_hash_table(&[(1, 0), (2, 7)], 2),
            Err(ApiSetError::HashIndexOutOfRange {
                at: 1,
                index: 7,
                entries: 2
            })
        ));
    }
}
