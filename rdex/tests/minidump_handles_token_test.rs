//! Fixture tests for the two minidump streams hardening wave 4 task 8 gave
//! `rdex` a reader for: `HandleDataStream` (12), read by
//! `MinidumpLoader::handles`, and `TokenStream` (19), read by
//! `MinidumpLoader::token`.
//!
//! # What this proves that the host oracle cannot
//!
//! `minidump_streams_host_oracle.rs` compares both readers with the process
//! that wrote the dump, which is the real evidence — but it can only compare
//! the shapes this host's `dbghelp` produces, and it produces exactly one of
//! each: 40-byte `MINIDUMP_HANDLE_DESCRIPTOR_2` entries with a 16-byte
//! header, and a token element whose header is 72 bytes. The 32-byte
//! `MINIDUMP_HANDLE_DESCRIPTOR` (older writers, and the shape
//! `minidumpapiset.h` documents first), a header padded past 16 bytes, a
//! SID with a 48-bit identifier authority, and every malformed layout the
//! token reader answers `None` to, exist in no dump this host writes. They
//! are built here, byte by byte.
//!
//! # Every number below is an independent statement
//!
//! The offsets are copied from `minidumpapiset.h` (and, for the token
//! element's undocumented tail, from the measurement `MinidumpLoader::token`
//! records) into this file's own constants; nothing is imported from the
//! reader and nothing is computed from a `size_of` of the reader's types. A
//! fixture that agreed with the reader by construction would agree with a
//! wrong reader too — the reviewers of this crate's earlier fixtures rejected
//! exactly that shape, and it is why the builder here is its own.
//!
//! No host requirement: the fixture is a file this test writes, and the
//! loader is pure Rust.

use rdex::minidump_loader::{MinidumpLoader, TokenInfo};
use rdex::process_trait::HandleEntry;
use std::path::PathBuf;

// ===========================================================================
// minidumpapiset.h, by hand
// ===========================================================================

/// `MINIDUMP_HEADER`: `Signature`, `Version`, `NumberOfStreams`,
/// `StreamDirectoryRva`, `CheckSum`, `TimeDateStamp`, `Flags` (u64) — 32
/// bytes. `'MDMP'` little-endian, and the version the writer stamps in the
/// low sixteen bits.
const MINIDUMP_SIGNATURE: u32 = 0x504d_444d;
const MINIDUMP_VERSION: u32 = 42899;
const HEADER_SIZE: u32 = 32;
/// `MINIDUMP_DIRECTORY`: `StreamType`, then `MINIDUMP_LOCATION_DESCRIPTOR
/// { DataSize, Rva }` — 12 bytes.
const DIRECTORY_ENTRY_SIZE: u32 = 12;

/// `MINIDUMP_STREAM_TYPE`.
const SYSTEM_INFO_STREAM: u32 = 7;
const HANDLE_DATA_STREAM: u32 = 12;
const TOKEN_STREAM: u32 = 19;

/// `PROCESSOR_ARCHITECTURE_AMD64`, the first `u16` of the 56-byte
/// `MINIDUMP_SYSTEM_INFO`; the loader refuses a dump without the stream, so
/// every fixture carries one.
const PROCESSOR_ARCHITECTURE_AMD64: u16 = 9;
const SYSTEM_INFO_SIZE: usize = 56;

/// `MINIDUMP_HANDLE_DATA_STREAM { SizeOfHeader @0, SizeOfDescriptor @4,
/// NumberOfDescriptors @8, Reserved @12 }` — 16 bytes as documented.
const HANDLE_DATA_HEADER: u32 = 16;
/// `MINIDUMP_HANDLE_DESCRIPTOR { Handle u64 @0, TypeNameRva @8,
/// ObjectNameRva @12, Attributes @16, GrantedAccess @20, HandleCount @24,
/// PointerCount @28 }` — 32 bytes.
const HANDLE_DESCRIPTOR_SIZE: u32 = 32;
/// `MINIDUMP_HANDLE_DESCRIPTOR_2`: the same, then `ObjectInfoRva @32` and
/// `Reserved0 @36` — 40 bytes.
const HANDLE_DESCRIPTOR_2_SIZE: u32 = 40;

/// `MINIDUMP_TOKEN_INFO_LIST { TokenListSize @0, TokenListEntries @4,
/// ListHeaderSize @8, ElementHeaderSize @12 }`.
const TOKEN_LIST_HEADER: u32 = 16;
/// `MINIDUMP_TOKEN_INFO_HEADER { TokenSize @0, TokenId @4, TokenHandle u64
/// @8 }` — the documented 16 bytes — followed, as measured on this host's
/// `dbghelp` 10.0.26100 (2026-09-18), by seven `(offset, size)` pairs of
/// `u32`, offsets relative to the element's start: 72 bytes in all.
const TOKEN_ELEMENT_HEADER_DOCUMENTED: u32 = 16;
const TOKEN_BLOB_PAIRS: u32 = 7;
const TOKEN_ELEMENT_HEADER_MEASURED: u32 = TOKEN_ELEMENT_HEADER_DOCUMENTED + TOKEN_BLOB_PAIRS * 8;
/// Which pair is which, as measured: 1 is `TokenUser`, 2 is `TokenGroups`.
const TOKEN_USER_PAIR: usize = 1;
const TOKEN_GROUPS_PAIR: usize = 2;

/// `SID { Revision u8, SubAuthorityCount u8, IdentifierAuthority [u8; 6]
/// big-endian, SubAuthority [u32; count] }`.
fn sid(authority: u64, sub_authorities: &[u32]) -> Vec<u8> {
    let mut bytes = vec![1u8, sub_authorities.len() as u8];
    bytes.extend_from_slice(&authority.to_be_bytes()[2..]);
    for sub in sub_authorities {
        bytes.extend_from_slice(&sub.to_le_bytes());
    }
    bytes
}

/// A `MINIDUMP_STRING`: `Length` in bytes (not counting the terminator),
/// then UTF-16 with a NUL.
fn minidump_string(text: &str) -> Vec<u8> {
    let units: Vec<u16> = text.encode_utf16().collect();
    let mut bytes = ((units.len() * 2) as u32).to_le_bytes().to_vec();
    for unit in units.iter().chain(std::iter::once(&0)) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

// ===========================================================================
// The builder
// ===========================================================================

/// A little-endian byte buffer whose `len` is a file-absolute RVA.
#[derive(Default)]
struct Buf(Vec<u8>);

impl Buf {
    fn rva(&self) -> u32 {
        self.0.len() as u32
    }
    fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.0.extend_from_slice(v);
        self
    }
    fn align(&mut self, to: usize) -> &mut Self {
        while !self.0.len().is_multiple_of(to) {
            self.0.push(0);
        }
        self
    }
}

/// One handle of the fixture: the descriptor fields, with the names as text
/// (`None` writes a zero RVA, which the format defines as "no name").
struct Handle {
    handle: u64,
    type_name: Option<&'static str>,
    object_name: Option<&'static str>,
    attributes: u32,
    granted_access: u32,
}

/// The `HandleDataStream` of the fixture.
struct HandleData {
    /// `SizeOfHeader`; 16 is documented, larger is padding a reader must skip.
    size_of_header: u32,
    /// `SizeOfDescriptor`: 32 or 40.
    size_of_descriptor: u32,
    handles: Vec<Handle>,
}

/// The `TokenStream` of the fixture, in the measured shape unless a field
/// says otherwise.
struct Token {
    token_id: u32,
    token_handle: u64,
    /// `TokenUser`'s SID and attributes.
    user: (Vec<u8>, u32),
    /// `TokenGroups`.
    groups: Vec<(Vec<u8>, u32)>,
    /// `ElementHeaderSize` to *declare*; the pair table is always written in
    /// full, so a smaller value makes the reader see fewer pairs.
    element_header_size: u32,
    /// The `SidOffset` word to write in the user blob instead of the true
    /// one, for the bounds test.
    user_sid_offset_override: Option<u32>,
    /// The `(offset, size)` pair to write for `TokenUser` in the element
    /// header instead of the true one, for the element-bounds test.
    user_pair_override: Option<(u32, u32)>,
    /// Bytes written after the element but inside the stream's extent (the
    /// list size counts them), so a pair can overrun its element without
    /// overrunning the stream.
    bytes_after_element: Vec<u8>,
}

/// Assemble a minidump with a system-info stream and whichever of the two
/// streams under test the caller supplies, strings placed *before* the
/// handle stream as this host's writer places them.
fn build(handle_data: Option<&HandleData>, token: Option<&Token>) -> Vec<u8> {
    let stream_count = 1 + u32::from(handle_data.is_some()) + u32::from(token.is_some());
    let mut file = Buf::default();
    file.0.resize(
        (HEADER_SIZE + stream_count * DIRECTORY_ENTRY_SIZE) as usize,
        0,
    );
    let mut directory: Vec<(u32, u32, u32)> = Vec::new();

    // --- SystemInfoStream ---
    let rva = file.rva();
    let mut system_info = vec![0u8; SYSTEM_INFO_SIZE];
    system_info[..2].copy_from_slice(&PROCESSOR_ARCHITECTURE_AMD64.to_le_bytes());
    file.bytes(&system_info);
    directory.push((SYSTEM_INFO_STREAM, SYSTEM_INFO_SIZE as u32, rva));

    // --- HandleDataStream ---
    if let Some(data) = handle_data {
        // The strings first, outside the stream, at RVAs the descriptors
        // will carry — exactly where dbghelp puts them.
        let mut name_rvas = Vec::new();
        for handle in &data.handles {
            let place = |file: &mut Buf, text: Option<&str>| match text {
                Some(text) => {
                    file.align(4);
                    let rva = file.rva();
                    file.bytes(&minidump_string(text));
                    rva
                }
                None => 0,
            };
            let type_rva = place(&mut file, handle.type_name);
            let object_rva = place(&mut file, handle.object_name);
            name_rvas.push((type_rva, object_rva));
        }
        file.align(4);
        let rva = file.rva();
        file.u32(data.size_of_header)
            .u32(data.size_of_descriptor)
            .u32(data.handles.len() as u32)
            .u32(0);
        for _ in HANDLE_DATA_HEADER..data.size_of_header {
            file.0.push(0xEE); // padding a reader must not read as a descriptor
        }
        for (handle, &(type_rva, object_rva)) in data.handles.iter().zip(&name_rvas) {
            file.u64(handle.handle)
                .u32(type_rva)
                .u32(object_rva)
                .u32(handle.attributes)
                .u32(handle.granted_access)
                .u32(2) // HandleCount
                .u32(65537); // PointerCount
            if data.size_of_descriptor == HANDLE_DESCRIPTOR_2_SIZE {
                file.u32(0).u32(0); // ObjectInfoRva, Reserved0
            } else {
                assert_eq!(data.size_of_descriptor, HANDLE_DESCRIPTOR_SIZE);
            }
        }
        directory.push((HANDLE_DATA_STREAM, file.rva() - rva, rva));
    }

    // --- TokenStream ---
    if let Some(token) = token {
        file.align(4);
        let rva = file.rva();

        // The seven blobs, in the measured order, each built as the writer
        // packs it: every PSID a u32 offset from the blob's start, every
        // SID_AND_ATTRIBUTES a (SidOffset, Attributes) pair.
        let user_blob = {
            let mut blob = Buf::default();
            let sid_offset = token.user_sid_offset_override.unwrap_or(8);
            blob.u32(sid_offset).u32(token.user.1).bytes(&token.user.0);
            blob.0
        };
        let groups_blob = {
            let mut blob = Buf::default();
            blob.u32(token.groups.len() as u32);
            let mut sid_at = 4 + 8 * token.groups.len();
            sid_at = sid_at.next_multiple_of(8);
            let mut offsets = Vec::new();
            for (sid, _) in &token.groups {
                offsets.push(sid_at as u32);
                sid_at += sid.len();
            }
            for ((_, attributes), offset) in token.groups.iter().zip(&offsets) {
                blob.u32(*offset).u32(*attributes);
            }
            blob.align(8);
            for (sid, _) in &token.groups {
                blob.bytes(sid);
            }
            blob.0
        };
        // The other five pairs carry what the writer's other classes carry,
        // as opaque filler of the measured sizes; the two the reader names
        // go at the indices this file states.
        let mut blobs: [Vec<u8>; TOKEN_BLOB_PAIRS as usize] = [
            vec![1, 0, 0, 0],
            Vec::new(),
            Vec::new(),
            vec![0xAA; 32],
            vec![0xBB; 304],
            vec![0xCC; 56],
            vec![0; 8],
        ];
        blobs[TOKEN_USER_PAIR] = user_blob;
        blobs[TOKEN_GROUPS_PAIR] = groups_blob;

        // Lay the blobs out after the measured 72-byte header, 8-aligned.
        let mut offsets = Vec::new();
        let mut at = TOKEN_ELEMENT_HEADER_MEASURED as usize;
        for blob in &blobs {
            offsets.push(at as u32);
            at += blob.len();
            at = at.next_multiple_of(8);
        }
        let token_size = at as u32;

        let trailing = token.bytes_after_element.len() as u32;
        file.u32(TOKEN_LIST_HEADER + token_size + trailing) // TokenListSize
            .u32(1) // TokenListEntries
            .u32(TOKEN_LIST_HEADER)
            .u32(token.element_header_size);
        let element = file.rva();
        file.u32(token_size)
            .u32(token.token_id)
            .u64(token.token_handle);
        for (index, (offset, blob)) in offsets.iter().zip(&blobs).enumerate() {
            match token.user_pair_override {
                Some((offset, size)) if index == TOKEN_USER_PAIR => file.u32(offset).u32(size),
                _ => file.u32(*offset).u32(blob.len() as u32),
            };
        }
        for (offset, blob) in offsets.iter().zip(&blobs) {
            assert_eq!(file.rva() - element, *offset);
            file.bytes(blob);
            while !((file.rva() - element) as usize).is_multiple_of(8) {
                file.0.push(0);
            }
        }
        assert_eq!(file.rva() - element, token_size);
        // Inside the stream, outside the element: what a second element, or
        // whatever the writer puts after the last one, would occupy.
        file.bytes(&token.bytes_after_element);
        directory.push((TOKEN_STREAM, file.rva() - rva, rva));
    }

    // --- Header and directory, into the space reserved for them ---
    let mut head = Buf::default();
    head.u32(MINIDUMP_SIGNATURE)
        .u32(MINIDUMP_VERSION)
        .u32(stream_count)
        .u32(HEADER_SIZE)
        .u32(0)
        .u32(0)
        .u64(0);
    for (stream_type, size, rva) in directory {
        head.u32(stream_type).u32(size).u32(rva);
    }
    let reserved = head.0.len();
    file.0[..reserved].copy_from_slice(&head.0);
    file.0
}

/// A fixture on disk under `CARGO_TARGET_TMPDIR`, removed on drop.
struct Fixture(PathBuf);

impl Fixture {
    fn write(name: &str, bytes: &[u8]) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rdex-handles-token-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{name}.dmp"));
        std::fs::write(&path, bytes).unwrap();
        Fixture(path)
    }
    fn load(&self) -> MinidumpLoader<'static> {
        MinidumpLoader::load(&self.0).expect("the fixture must load: its core streams are sound")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Where stream `stream_type` starts in `bytes`, found by walking the
/// dump's own directory (`NumberOfStreams` at 8, `StreamDirectoryRva` at
/// 12, twelve-byte entries with the RVA at +8) — the tests that damage a
/// fixture after building it locate the stream this way rather than
/// remembering where the builder put it.
fn stream_rva(bytes: &[u8], stream_type: u32) -> usize {
    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let directory_rva = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    (0..count)
        .map(|index| directory_rva + index * DIRECTORY_ENTRY_SIZE as usize)
        .find(|&entry| {
            u32::from_le_bytes(bytes[entry..entry + 4].try_into().unwrap()) == stream_type
        })
        .map(|entry| u32::from_le_bytes(bytes[entry + 8..entry + 12].try_into().unwrap()) as usize)
        .unwrap_or_else(|| panic!("the fixture carries stream {stream_type}"))
}

// ===========================================================================
// HandleDataStream (12)
// ===========================================================================

fn three_handles() -> Vec<Handle> {
    vec![
        Handle {
            handle: 0x4,
            type_name: Some("File"),
            object_name: None,
            attributes: 0,
            granted_access: 0x0012_019f,
        },
        Handle {
            handle: 0x118,
            type_name: Some("Event"),
            object_name: Some("\\Sessions\\1\\BaseNamedObjects\\fixture-event"),
            attributes: 0x2,
            granted_access: 0x001f_0003,
        },
        Handle {
            handle: 0xffff_fffe_0000_011c,
            type_name: None,
            object_name: Some("\\Device\\Ünïcode\\名前"),
            attributes: 0,
            granted_access: 0,
        },
    ]
}

fn expected_entries() -> Vec<HandleEntry> {
    vec![
        HandleEntry {
            handle: 0x4,
            type_name: "File".to_string(),
            object_name: String::new(),
            attributes: 0,
            granted_access: 0x0012_019f,
        },
        HandleEntry {
            handle: 0x118,
            type_name: "Event".to_string(),
            object_name: "\\Sessions\\1\\BaseNamedObjects\\fixture-event".to_string(),
            attributes: 0x2,
            granted_access: 0x001f_0003,
        },
        HandleEntry {
            handle: 0xffff_fffe_0000_011c,
            type_name: String::new(),
            object_name: "\\Device\\Ünïcode\\名前".to_string(),
            attributes: 0,
            granted_access: 0,
        },
    ]
}

/// The documented shape: 32-byte descriptors under a 16-byte header. No
/// writer on this host produces it, which is what makes it this file's job.
/// Rule-3 probe: a reader that accepted only the `_2` shape read this as no
/// handles.
#[test]
fn the_32_byte_descriptor_shape_reads_every_field_and_both_names() {
    let data = HandleData {
        size_of_header: HANDLE_DATA_HEADER,
        size_of_descriptor: HANDLE_DESCRIPTOR_SIZE,
        handles: three_handles(),
    };
    let fixture = Fixture::write("descriptor-32", &build(Some(&data), None));
    assert_eq!(fixture.load().handles(), expected_entries());
}

/// The shape this host's writer produces, and the one the oracle already
/// covers: pinned here too so the two shapes are compared against one
/// expectation rather than two.
#[test]
fn the_40_byte_descriptor_shape_reads_the_same_fields() {
    let data = HandleData {
        size_of_header: HANDLE_DATA_HEADER,
        size_of_descriptor: HANDLE_DESCRIPTOR_2_SIZE,
        handles: three_handles(),
    };
    let fixture = Fixture::write("descriptor-40", &build(Some(&data), None));
    assert_eq!(fixture.load().handles(), expected_entries());
}

/// `SizeOfHeader` is honoured: a header padded to 24 bytes puts the first
/// descriptor 8 bytes later, and a reader that assumed 16 would read padding
/// as a handle value.
#[test]
fn a_padded_stream_header_is_skipped_by_its_declared_size() {
    let data = HandleData {
        size_of_header: 24,
        size_of_descriptor: HANDLE_DESCRIPTOR_2_SIZE,
        handles: three_handles(),
    };
    let fixture = Fixture::write("header-24", &build(Some(&data), None));
    assert_eq!(fixture.load().handles(), expected_entries());
}

/// A descriptor size that is neither shape is a stream the reader cannot
/// interpret, and per the wave-3 ruling that reads as no handles, not as a
/// refusal of the dump.
#[test]
fn an_unknown_descriptor_size_reads_as_no_handles_and_the_dump_still_loads() {
    let data = HandleData {
        size_of_header: HANDLE_DATA_HEADER,
        size_of_descriptor: HANDLE_DESCRIPTOR_2_SIZE,
        handles: three_handles(),
    };
    let mut bytes = build(Some(&data), None);
    // Find the stream through the directory and overwrite SizeOfDescriptor.
    let stream_rva = stream_rva(&bytes, HANDLE_DATA_STREAM);
    bytes[stream_rva + 4..stream_rva + 8].copy_from_slice(&48u32.to_le_bytes());
    let fixture = Fixture::write("descriptor-48", &bytes);
    let loader = fixture.load();
    assert_eq!(loader.handles(), Vec::<HandleEntry>::new());
}

/// A dump with neither stream: empty and `None`, the pre-task answers.
#[test]
fn a_dump_without_either_stream_answers_empty_and_none() {
    let fixture = Fixture::write("neither", &build(None, None));
    let loader = fixture.load();
    assert_eq!(loader.handles(), Vec::<HandleEntry>::new());
    assert_eq!(loader.token(), None);
}

// ===========================================================================
// TokenStream (19)
// ===========================================================================

fn measured_token() -> Token {
    Token {
        token_id: 25712,
        token_handle: 0x1d0,
        user: (
            sid(5, &[21, 2_959_719_630, 1_990_028_423, 2_465_126_394, 1001]),
            0,
        ),
        groups: vec![
            (
                sid(5, &[21, 2_959_719_630, 1_990_028_423, 2_465_126_394, 513]),
                0x7,
            ),
            (sid(1, &[0]), 0x7),
            (sid(5, &[32, 544]), 0xf),
            (sid(5, &[5, 0, 121_155]), 0xc000_0007),
            (sid(16, &[12288]), 0x60),
        ],
        element_header_size: TOKEN_ELEMENT_HEADER_MEASURED,
        user_sid_offset_override: None,
        user_pair_override: None,
        bytes_after_element: Vec::new(),
    }
}

/// The measured layout, built from this file's own offsets: the user SID,
/// its attributes, every group in order with its attributes, and the two
/// header words. Rule-3 probe: a SID parser one sub-authority short reads
/// the user as `S-1-5-21-…-2465126394` and is red here before it is red on
/// the host.
#[test]
fn the_measured_token_layout_reads_the_user_and_every_group() {
    let fixture = Fixture::write("token", &build(None, Some(&measured_token())));
    assert_eq!(
        fixture.load().token(),
        Some(TokenInfo {
            token_id: 25712,
            token_handle: 0x1d0,
            user_sid: "S-1-5-21-2959719630-1990028423-2465126394-1001".to_string(),
            user_attributes: 0,
            groups: vec![
                (
                    "S-1-5-21-2959719630-1990028423-2465126394-513".to_string(),
                    0x7
                ),
                ("S-1-1-0".to_string(), 0x7),
                ("S-1-5-32-544".to_string(), 0xf),
                ("S-1-5-5-0-121155".to_string(), 0xc000_0007),
                ("S-1-16-12288".to_string(), 0x60),
            ],
        })
    );
}

/// `ConvertSidToStringSidW`'s two spellings of the identifier authority: in
/// decimal when it fits 32 bits, and as `0x` plus twelve hex digits when it
/// does not. No token on this host has the second kind; the format does.
#[test]
fn an_identifier_authority_above_32_bits_is_spelled_in_hex() {
    let mut token = measured_token();
    token.user = (sid(0x0001_0000_0000, &[7]), 0);
    token.groups = vec![(sid(0xFFFF_FFFF_FFFF, &[1, 2]), 0)];
    let fixture = Fixture::write("token-hex-authority", &build(None, Some(&token)));
    let info = fixture.load().token().expect("a well-formed stream");
    assert_eq!(info.user_sid, "S-1-0x000100000000-7");
    assert_eq!(info.groups, vec![("S-1-0xFFFFFFFFFFFF-1-2".to_string(), 0)]);
}

/// A user blob with no sub-authorities at all and a group list that is
/// empty are both legal shapes.
#[test]
fn an_empty_group_list_and_a_bare_authority_read_as_such() {
    let mut token = measured_token();
    token.user = (sid(3, &[]), 0);
    token.groups = Vec::new();
    let fixture = Fixture::write("token-empty", &build(None, Some(&token)));
    let info = fixture.load().token().expect("a well-formed stream");
    assert_eq!(info.user_sid, "S-1-3");
    assert_eq!(info.groups, Vec::<(String, u32)>::new());
}

/// Every way the measured layout can fail to hold is `None`, and none of
/// them refuses the dump. The `SidOffset` word is honoured **and**
/// bounds-checked: the reader follows it (a blob whose word points past its
/// own end is `None`, not a read of the next blob's bytes).
#[test]
fn a_token_stream_whose_layout_does_not_hold_reads_as_none_and_the_dump_still_loads() {
    // The documented 16-byte element header: no pair table, so nothing
    // names the user blob.
    let mut token = measured_token();
    token.element_header_size = TOKEN_ELEMENT_HEADER_DOCUMENTED;
    let fixture = Fixture::write("token-documented-header", &build(None, Some(&token)));
    assert_eq!(fixture.load().token(), None);

    // A pair table that stops before the groups pair.
    let mut token = measured_token();
    token.element_header_size = TOKEN_ELEMENT_HEADER_DOCUMENTED + 2 * 8;
    let fixture = Fixture::write("token-two-pairs", &build(None, Some(&token)));
    assert_eq!(fixture.load().token(), None);

    // A user SidOffset that points past the blob.
    let mut token = measured_token();
    token.user_sid_offset_override = Some(0x1000);
    let fixture = Fixture::write("token-sid-out-of-blob", &build(None, Some(&token)));
    assert_eq!(fixture.load().token(), None);

    // A user pair whose (offset, size) runs past TokenSize but stays inside
    // the stream, where a decoy user blob with a different SID sits — what
    // the next element, or the writer's trailing bytes, would occupy. The
    // pair is refused, not read from the neighbour: a reader that bounded
    // only against the stream would answer S-1-5-99 here. Rule-3 probe: with
    // the element-bounds check removed from the reader this is the one red.
    let mut token = measured_token();
    let decoy = {
        let mut blob = 8u32.to_le_bytes().to_vec();
        blob.extend_from_slice(&0u32.to_le_bytes());
        blob.extend_from_slice(&sid(5, &[99]));
        blob
    };
    let token_size = {
        let bytes = build(None, Some(&token));
        let stream = stream_rva(&bytes, TOKEN_STREAM);
        u32::from_le_bytes(
            bytes[stream + TOKEN_LIST_HEADER as usize..stream + TOKEN_LIST_HEADER as usize + 4]
                .try_into()
                .unwrap(),
        )
    };
    token.user_pair_override = Some((token_size, decoy.len() as u32));
    token.bytes_after_element = decoy;
    let fixture = Fixture::write("token-pair-past-element", &build(None, Some(&token)));
    assert_eq!(
        fixture.load().token(),
        None,
        "a pair that runs past its element must be refused, not read from the bytes after it"
    );

    // A SID whose revision is not 1, and one claiming sixteen
    // sub-authorities.
    let mut token = measured_token();
    token.user.0[0] = 2;
    let fixture = Fixture::write("token-sid-revision", &build(None, Some(&token)));
    assert_eq!(fixture.load().token(), None);
    let mut token = measured_token();
    token.groups[0].0[1] = 16;
    let fixture = Fixture::write("token-sid-too-many", &build(None, Some(&token)));
    assert_eq!(fixture.load().token(), None);

    // A TokenListEntries of zero: nothing to read.
    let bytes = build(None, Some(&measured_token()));
    let mut zero_entries = bytes.clone();
    let stream_rva = stream_rva(&bytes, TOKEN_STREAM);
    zero_entries[stream_rva + 4..stream_rva + 8].copy_from_slice(&0u32.to_le_bytes());
    let fixture = Fixture::write("token-zero-entries", &zero_entries);
    assert_eq!(fixture.load().token(), None);

    // A TokenSize larger than the stream: the element runs off the end.
    let mut oversized = bytes.clone();
    let element = stream_rva + TOKEN_LIST_HEADER as usize;
    oversized[element..element + 4].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
    let fixture = Fixture::write("token-oversized", &oversized);
    let loader = fixture.load();
    assert_eq!(loader.token(), None);
    assert_eq!(
        loader.handles(),
        Vec::<HandleEntry>::new(),
        "and the other stream is simply absent from this fixture"
    );
}

/// Both streams in one dump, each read independently of the other.
#[test]
fn both_streams_in_one_dump_are_read_independently() {
    let data = HandleData {
        size_of_header: HANDLE_DATA_HEADER,
        size_of_descriptor: HANDLE_DESCRIPTOR_2_SIZE,
        handles: three_handles(),
    };
    let fixture = Fixture::write("both", &build(Some(&data), Some(&measured_token())));
    let loader = fixture.load();
    assert_eq!(loader.handles(), expected_entries());
    assert_eq!(
        loader.token().map(|token| token.user_sid),
        Some("S-1-5-21-2959719630-1990028423-2465126394-1001".to_string())
    );
}
