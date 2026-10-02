//! The heap structure layouts, one table per layout family and width, and
//! the `ntdll` builds each family is accepted for.
//!
//! # Where the numbers come from
//!
//! Every offset below was read out of the public PDB of `ntdll` by
//! `cargo run -p rdex --example heap_layouts -- <ntdll.pdb>`: `ntdll.pdb`
//! for the 64-bit tables and `wntdll.pdb` (the WOW64 `ntdll`) for the
//! 32-bit ones, both of `ntdll` 10.0.26100.7920 as Windows 11 25H2 (OS
//! build 10.0.26200) ships it (debug ids
//! `5A9F4004DB806B50BCBD7B6C55417B041` and
//! `AB913EB299DA20C88774FA999509732A1`). `tests/heap_host_oracle.rs`
//! re-reads the host's PDB under its strict variable and fails when a table
//! disagrees with it, so a monthly update that moves a field is caught on
//! this host rather than in a customer's dump.
//!
//! # Which dump a family is accepted for: two checks, both required
//!
//! 1. **The build** (task K1 fix round 1, review I4). A family is tried on a
//!    world's heaps only when the `ntdll` the dump lists for that world is a
//!    build the family is accepted for ([`ACCEPTED`]): its version
//!    resource's build number, as the dump recorded it, is one the family's
//!    tables were read from; or, when the dump recorded no version, its
//!    `TimeDateStamp` is one measured for such a build. Any other build is
//!    refused before a byte of the heap is read as structure:
//!    `HeapRefusalReason::UnknownLayout`, naming the build and the
//!    timestamp. The version's major and minor numbers are not compared:
//!    `dbghelp` records `6.2` for the very file whose resource says `10.0`
//!    (measured: three dumps of this host's writers say 6.2.26100.7920, one
//!    10.0.26100.7920). A world whose `ntdll` the dump does not list (the
//!    64-bit world of a dump written by a 32-bit writer) takes the other
//!    world's: one system ships both from one build. Failing both, a record
//!    named `ntdll.dll` whose header the dump does not carry is taken; one
//!    whose header names another machine (an ARM64 `ntdll`) never is (K1
//!    fix round 2). A revision of an accepted build the tables were not
//!    measured on is walked and named in a note, `PE0167`
//!    (`DumpHeaps::notes`).
//! 2. **The heap's own redundancy** at the table's offsets
//!    (`nt::validate_heap`): the signature, both self-pointers, the segment
//!    signature, and the first block header's checksum; then every block
//!    re-proves it. A heap that fails is `HeapRefusalReason::HeadInvalid`.
//!
//! What this validates, exactly: that the dump says its `ntdll` is a build
//! whose layout these tables are, and that the heap's head agrees. It does
//! not validate that every revision of build 26100 keeps every field where
//! revision 7920 has it: the head check catches a moved signature,
//! self-pointer, `Encoding` or segment field, and every block's checksum
//! catches a moved header, but a moved field the head check does not read
//! (an LFH or segment-heap field) would show as that part's refusal, not as
//! `UnknownLayout`. The host oracle's PDB check is what holds the tables to
//! the host's revision each run.

/// The name of a layout family: the `ntdll` build its tables were read
/// from.
///
/// `#[non_exhaustive]`, so a family can be added without a break.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum LayoutFamily {
    /// The NT heap of `ntdll` 10.0.26100 (Windows 11 24H2 and 25H2;
    /// `_HEAP` with `UserContext` and `Spare` before `FrontEndHeap`):
    /// 32-bit `_HEAP` of 0x258 bytes, 64-bit of 0x2c0.
    Nt26100,
    /// The segment heap of `ntdll` 10.0.26100, 64-bit.
    Segment26100,
}

impl LayoutFamily {
    /// A stable short name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            LayoutFamily::Nt26100 => "nt-10.0.26100",
            LayoutFamily::Segment26100 => "segment-10.0.26100",
        }
    }
}

/// The `ntdll` builds a family's tables are accepted for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Accepted {
    /// The version resource's build number.
    pub build: u16,
    /// The revisions the tables were measured on: another revision of
    /// `build` is walked too, and named in a note (`PE0167`).
    pub revisions_measured: &'static [u16],
    /// The `TimeDateStamp`s of the measured `ntdll`s (x64, x86): accepted
    /// when the dump recorded no version.
    pub timestamps: &'static [u32],
}

/// The builds both families are accepted for: `ntdll` 10.0.26100, measured
/// at revision 7920 (this host; the two owner dumps), x64 `TimeDateStamp`
/// `0x5FFC11EB`, x86 `0x01973EBF`.
pub(crate) const ACCEPTED: &[Accepted] = &[Accepted {
    build: 26100,
    revisions_measured: &[7920],
    timestamps: &[0x5FFC_11EB, 0x0197_3EBF],
}];

/// What the dump recorded about a world's `ntdll`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct NtdllIdentity {
    /// The version resource, `major.minor.build.revision`.
    pub version: Option<[u16; 4]>,
    /// `TimeDateStamp`.
    pub timestamp: Option<u32>,
}

impl NtdllIdentity {
    /// Whether the families of this build of rdex are accepted for it.
    pub(crate) fn accepted(&self) -> bool {
        ACCEPTED.iter().any(|a| match self.version {
            Some(version) => version[2] == a.build,
            None => self.timestamp.is_some_and(|t| a.timestamps.contains(&t)),
        })
    }

    /// The version, when the build is accepted but its revision is not one
    /// the tables were measured on (a `PE0167` note).
    pub(crate) fn unmeasured_revision(&self) -> Option<[u16; 4]> {
        let version = self.version?;
        let accepted = ACCEPTED.iter().find(|a| a.build == version[2])?;
        (!accepted.revisions_measured.contains(&version[3])).then_some(version)
    }

    /// The refusal for a build no family is accepted for.
    pub(crate) fn unknown(&self) -> super::HeapRefusalReason {
        let [major, minor, build, _] = self.version.unwrap_or_default();
        super::HeapRefusalReason::UnknownLayout {
            major,
            minor,
            build,
            ntdll_timestamp: self.timestamp,
        }
    }
}

/// One width's offsets into the NT heap's structures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NtLayout {
    pub family: LayoutFamily,
    /// Pointer size: 4 or 8.
    pub ptr: u64,
    /// The block unit (`_HEAP_ENTRY` size): 8 or 16.
    pub granularity: u64,
    /// Where the 8 encoded bytes of a `_HEAP_ENTRY` start: 0 (x86), 8 (x64,
    /// after `PreviousBlockPrivateData`).
    pub entry_code: u64,

    // _HEAP (and its embedded _HEAP_SEGMENT)
    pub heap_size: u64,
    pub segment_signature: u64,
    pub segment_list_entry: u64,
    pub segment_heap: u64,
    pub segment_base: u64,
    pub segment_number_of_pages: u64,
    pub segment_first_entry: u64,
    pub segment_last_valid_entry: u64,
    pub segment_ucr_list: u64,
    /// `sizeof(_HEAP_SEGMENT)`: what a segment other than the first holds
    /// before its first block.
    pub segment_size: u64,
    pub encode_flag_mask: u64,
    pub encoding: u64,
    pub signature: u64,
    pub virtual_allocd_blocks: u64,
    pub segment_list: u64,
    pub front_end_heap: u64,
    pub front_end_heap_type: u64,

    // _HEAP_UCR_DESCRIPTOR
    pub ucr_segment_entry: u64,
    pub ucr_address: u64,
    pub ucr_size: u64,

    // _HEAP_VIRTUAL_ALLOC_ENTRY
    pub vae_commit_size: u64,
    pub vae_reserve_size: u64,
    pub vae_busy_block: u64,
    pub vae_size: u64,

    // _LFH_HEAP
    pub lfh_heap: u64,

    // _HEAP_SUBSEGMENT
    pub ss_local_info: u64,
    pub ss_user_blocks: u64,
    pub ss_block_size: u64,
    pub ss_block_count: u64,
    pub ss_size_index: u64,

    // _HEAP_LOCAL_SEGMENT_INFO / _HEAP_LOCAL_DATA
    pub lsi_local_data: u64,
    pub ld_low_frag_heap: u64,

    // _HEAP_USERDATA_HEADER
    pub ud_sub_segment: u64,
    pub ud_signature: u64,
    pub ud_encoded_offsets: u64,
    pub ud_bitmap_size: u64,
    pub ud_bitmap_buffer: u64,
    pub ud_bitmap_data: u64,
}

/// `_HEAP.Signature`.
pub(crate) const HEAP_SIGNATURE: u32 = 0xEEFF_EEFF;
/// `_HEAP_SEGMENT.SegmentSignature`.
pub(crate) const SEGMENT_SIGNATURE: u32 = 0xFFEE_FFEE;
/// `_SEGMENT_HEAP.Signature`.
pub(crate) const SEGMENT_HEAP_SIGNATURE: u32 = 0xDDEE_DDEE;
/// `_HEAP_USERDATA_HEADER.Signature`.
pub(crate) const USERDATA_SIGNATURE: u32 = 0xF0E0_D0C0;
/// `EncodeFlagMask`'s bit for "block headers are XOR-encoded".
pub(crate) const ENCODE_HEADERS: u32 = 0x0010_0000;
/// `_SEGMENT_HEAP.Signature`'s offset: x86, x64.
pub(crate) const SEGMENT_HEAP_SIGNATURE_AT: [u64; 2] = [0x08, 0x10];

/// `ntdll` 10.0.26100, 32-bit (`wntdll.pdb`).
pub(crate) const NT_26100_X86: NtLayout = NtLayout {
    family: LayoutFamily::Nt26100,
    ptr: 4,
    granularity: 8,
    entry_code: 0,
    heap_size: 0x258,
    segment_signature: 0x08,
    segment_list_entry: 0x10,
    segment_heap: 0x18,
    segment_base: 0x1c,
    segment_number_of_pages: 0x20,
    segment_first_entry: 0x24,
    segment_last_valid_entry: 0x28,
    segment_ucr_list: 0x38,
    segment_size: 0x40,
    encode_flag_mask: 0x4c,
    encoding: 0x50,
    signature: 0x60,
    virtual_allocd_blocks: 0x9c,
    segment_list: 0xa4,
    front_end_heap: 0xe4,
    front_end_heap_type: 0xea,
    ucr_segment_entry: 0x08,
    ucr_address: 0x10,
    ucr_size: 0x14,
    vae_commit_size: 0x10,
    vae_reserve_size: 0x14,
    vae_busy_block: 0x18,
    vae_size: 0x20,
    lfh_heap: 0x0c,
    ss_local_info: 0x00,
    ss_user_blocks: 0x04,
    ss_block_size: 0x14,
    ss_block_count: 0x18,
    ss_size_index: 0x1a,
    lsi_local_data: 0x00,
    ld_low_frag_heap: 0x0c,
    ud_sub_segment: 0x00,
    ud_signature: 0x0c,
    ud_encoded_offsets: 0x10,
    ud_bitmap_size: 0x14,
    ud_bitmap_buffer: 0x18,
    ud_bitmap_data: 0x1c,
};

/// `ntdll` 10.0.26100, 64-bit (`ntdll.pdb`).
pub(crate) const NT_26100_X64: NtLayout = NtLayout {
    family: LayoutFamily::Nt26100,
    ptr: 8,
    granularity: 16,
    entry_code: 8,
    heap_size: 0x2c0,
    segment_signature: 0x10,
    segment_list_entry: 0x18,
    segment_heap: 0x28,
    segment_base: 0x30,
    segment_number_of_pages: 0x38,
    segment_first_entry: 0x40,
    segment_last_valid_entry: 0x48,
    segment_ucr_list: 0x60,
    segment_size: 0x70,
    encode_flag_mask: 0x7c,
    encoding: 0x80,
    signature: 0x98,
    virtual_allocd_blocks: 0x110,
    segment_list: 0x120,
    front_end_heap: 0x198,
    front_end_heap_type: 0x1a2,
    ucr_segment_entry: 0x10,
    ucr_address: 0x20,
    ucr_size: 0x28,
    vae_commit_size: 0x20,
    vae_reserve_size: 0x28,
    vae_busy_block: 0x30,
    vae_size: 0x40,
    lfh_heap: 0x18,
    ss_local_info: 0x00,
    ss_user_blocks: 0x08,
    ss_block_size: 0x24,
    ss_block_count: 0x28,
    ss_size_index: 0x2a,
    lsi_local_data: 0x00,
    ld_low_frag_heap: 0x18,
    ud_sub_segment: 0x00,
    ud_signature: 0x14,
    ud_encoded_offsets: 0x18,
    ud_bitmap_size: 0x20,
    ud_bitmap_buffer: 0x28,
    ud_bitmap_data: 0x30,
};

/// Every family of one width, in the order they are tried.
pub(crate) fn families(ptr: u64) -> &'static [NtLayout] {
    if ptr == 8 {
        &[NT_26100_X64]
    } else {
        &[NT_26100_X86]
    }
}

/// The table of `family` at pointer size `ptr`.
pub(crate) fn table(family: LayoutFamily, ptr: u64) -> Option<&'static NtLayout> {
    match (family, ptr) {
        (LayoutFamily::Nt26100, 8) => Some(&NT_26100_X64),
        (LayoutFamily::Nt26100, _) => Some(&NT_26100_X86),
        (LayoutFamily::Segment26100, _) => None,
    }
}

/// `(structure, field, offset)` for every offset of `layout` that names a
/// PDB field, and `(structure, "sizeof", size)` for the sizes it uses: what
/// the host oracle compares with the host's own PDB.
pub(crate) fn fields(layout: &NtLayout) -> Vec<(&'static str, &'static str, u64)> {
    let l = layout;
    vec![
        ("_HEAP", "sizeof", l.heap_size),
        ("_HEAP_SEGMENT", "SegmentSignature", l.segment_signature),
        ("_HEAP_SEGMENT", "SegmentListEntry", l.segment_list_entry),
        ("_HEAP_SEGMENT", "Heap", l.segment_heap),
        ("_HEAP_SEGMENT", "BaseAddress", l.segment_base),
        ("_HEAP_SEGMENT", "NumberOfPages", l.segment_number_of_pages),
        ("_HEAP_SEGMENT", "FirstEntry", l.segment_first_entry),
        (
            "_HEAP_SEGMENT",
            "LastValidEntry",
            l.segment_last_valid_entry,
        ),
        ("_HEAP_SEGMENT", "UCRSegmentList", l.segment_ucr_list),
        ("_HEAP_SEGMENT", "sizeof", l.segment_size),
        ("_HEAP", "EncodeFlagMask", l.encode_flag_mask),
        ("_HEAP", "Encoding", l.encoding),
        ("_HEAP", "Signature", l.signature),
        ("_HEAP", "VirtualAllocdBlocks", l.virtual_allocd_blocks),
        ("_HEAP", "SegmentList", l.segment_list),
        ("_HEAP", "FrontEndHeap", l.front_end_heap),
        ("_HEAP", "FrontEndHeapType", l.front_end_heap_type),
        ("_HEAP_ENTRY", "sizeof", l.granularity),
        ("_HEAP_ENTRY", "Size", l.entry_code),
        ("_HEAP_UCR_DESCRIPTOR", "SegmentEntry", l.ucr_segment_entry),
        ("_HEAP_UCR_DESCRIPTOR", "Address", l.ucr_address),
        ("_HEAP_UCR_DESCRIPTOR", "Size", l.ucr_size),
        ("_HEAP_VIRTUAL_ALLOC_ENTRY", "CommitSize", l.vae_commit_size),
        (
            "_HEAP_VIRTUAL_ALLOC_ENTRY",
            "ReserveSize",
            l.vae_reserve_size,
        ),
        ("_HEAP_VIRTUAL_ALLOC_ENTRY", "BusyBlock", l.vae_busy_block),
        ("_HEAP_VIRTUAL_ALLOC_ENTRY", "sizeof", l.vae_size),
        ("_LFH_HEAP", "Heap", l.lfh_heap),
        ("_HEAP_SUBSEGMENT", "LocalInfo", l.ss_local_info),
        ("_HEAP_SUBSEGMENT", "UserBlocks", l.ss_user_blocks),
        ("_HEAP_SUBSEGMENT", "BlockSize", l.ss_block_size),
        ("_HEAP_SUBSEGMENT", "BlockCount", l.ss_block_count),
        ("_HEAP_SUBSEGMENT", "SizeIndex", l.ss_size_index),
        ("_HEAP_LOCAL_SEGMENT_INFO", "LocalData", l.lsi_local_data),
        ("_HEAP_LOCAL_DATA", "LowFragHeap", l.ld_low_frag_heap),
        ("_HEAP_USERDATA_HEADER", "SubSegment", l.ud_sub_segment),
        ("_HEAP_USERDATA_HEADER", "Signature", l.ud_signature),
        (
            "_HEAP_USERDATA_HEADER",
            "EncodedOffsets",
            l.ud_encoded_offsets,
        ),
        ("_HEAP_USERDATA_HEADER", "BusyBitmap", l.ud_bitmap_size),
        ("_HEAP_USERDATA_HEADER", "BitmapData", l.ud_bitmap_data),
    ]
}
