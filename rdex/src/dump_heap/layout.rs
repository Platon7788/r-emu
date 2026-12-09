//! PDB-derived heap layouts selected by the listed ntdll binary's
//! TimeDateStamp AND SizeOfImage, at the requested pointer width.
//!
//! A fixed or string version is not a layout identity: servicing can change
//! a layout within one build, and string/fixed versions can disagree. No
//! neighboring layout is tried for an unknown identity, and no world's
//! identity authorizes the other width. Heap heads and blocks still prove
//! their own structure after exact selection.
//!
//! Original tables: ntdll/wntdll PDBs 5A9F4004DB806B50BCBD7B6C55417B041 /
//! AB913EB299DA20C88774FA999509732A1 (revision7920).
//! Expanded tables: C031D45B0DA18A6E74D06ED6AB2DD9E11 /
//! DBC4B3053C0F3189895B2BE009A0D2A41 (26200; PDB-derived only, no live walk),
//! independently re-read from DC3DD41745DCA8311D7377D95BFAB28B1 /
//! BBF11C25924C85EF02F22412E37C864D1 (live26300), and again from
//! 44294CBD55E8CD67B3D56B689F03152D1 / 04AB4E4FD47CD467F0091C1529E97CA41
//! (26300.9974, 2026-11-16: same tables, new identities). Every NT, LFH and segment
//! field used below was compared in all six PDBs. Only _HEAP.sizeof used by
//! the walker changed: x64 0x2c0->0x2c8; x86 0x258->0x260. The unconsumed
//! _HEAP.TuningParameters also moved: x64 0x2b0->0x2b8, x86 0x250->0x254.
//! All segment-heap fields are identical across these measured PDBs.
//! The old26200 table is retained, but an inferred PDB timestamp/aligned
//! section end is never installed as a measured PE identity.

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
    /// The expanded NT heap of the independently measured servicing PDBs:
    /// x86 `_HEAP`0x260, x64 `_HEAP`0x2c8. Other consumed fields are unchanged.
    Nt26100Expanded,
}

impl LayoutFamily {
    /// A stable short name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            LayoutFamily::Nt26100 => "nt-10.0.26100",
            LayoutFamily::Nt26100Expanded => "nt-10.0.26100-expanded",
            LayoutFamily::Segment26100 => "segment-10.0.26100",
        }
    }
}

/// A measured PE identity, never a build-wide or timestamp-only rule.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Accepted {
    pub ptr: u64,
    pub timestamp: u32,
    pub size_of_image: u32,
    pub family: LayoutFamily,
}

/// Only identities whose binary binding has actually been measured.
/// The older expanded PDB tables exist below; their unverified PE identity
/// is deliberately not inferred from a PDB Info signature or section end.
pub(crate) const ACCEPTED: &[Accepted] = &[
    Accepted {
        ptr: 4,
        timestamp: 0x0197_3ebf,
        size_of_image: 0x1bf000,
        family: LayoutFamily::Nt26100,
    },
    Accepted {
        ptr: 8,
        timestamp: 0x5ffc_11eb,
        size_of_image: 0x267000,
        family: LayoutFamily::Nt26100,
    },
    Accepted {
        ptr: 4,
        timestamp: 0xd194_7208,
        size_of_image: 0x1c4000,
        family: LayoutFamily::Nt26100Expanded,
    },
    Accepted {
        ptr: 8,
        timestamp: 0x6715_6ed3,
        size_of_image: 0x26c000,
        family: LayoutFamily::Nt26100Expanded,
    },
    // 26300.9974 (KB5132061, 2026-11-12): the live binaries of this host,
    // wntdll 04AB4E4FD47CD467F0091C1529E97CA41 and ntdll
    // 44294CBD55E8CD67B3D56B689F03152D1. Every consumed NT field, and for x64
    // every segment-heap field, was compared against those PDBs by
    // `the_heap_layout_tables_are_this_hosts_ntdll_pdbs`, and each witness heap
    // was walked block for block against HeapWalk, on 2026-11-16.
    Accepted {
        ptr: 4,
        timestamp: 0x1778_28de,
        size_of_image: 0x1c4000,
        family: LayoutFamily::Nt26100Expanded,
    },
    Accepted {
        ptr: 8,
        timestamp: 0xa2b8_4216,
        size_of_image: 0x26c000,
        family: LayoutFamily::Nt26100Expanded,
    },
    // 26300.10248 (KB5135565/KB5135566, 2026-12-09): the live binaries of
    // this host. Held the same two ways as the entries above, on 2026-12-09:
    // field by field against their PDBs, and every witness heap block for
    // block against HeapWalk.
    Accepted {
        ptr: 4,
        timestamp: 0xbc7a_16a0,
        size_of_image: 0x1c4000,
        family: LayoutFamily::Nt26100Expanded,
    },
    Accepted {
        ptr: 8,
        timestamp: 0x363d_4cb0,
        size_of_image: 0x26c000,
        family: LayoutFamily::Nt26100Expanded,
    },
];

/// The listed world's ntdll identity; the version is diagnostic only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct NtdllIdentity {
    pub version: Option<[u16; 4]>,
    pub timestamp: Option<u32>,
    pub size_of_image: Option<u32>,
}

impl NtdllIdentity {
    pub(crate) fn family(&self, ptr: u64) -> Option<LayoutFamily> {
        let timestamp = self.timestamp?;
        let size = self.size_of_image?;
        ACCEPTED
            .iter()
            .find(|a| a.ptr == ptr && a.timestamp == timestamp && a.size_of_image == size)
            .map(|a| a.family)
    }

    pub(crate) fn unknown(&self, at: Option<u64>) -> super::HeapRefusal {
        let [major, minor, build, _] = self.version.unwrap_or_default();
        super::HeapRefusal {
            at,
            reason: super::HeapRefusalReason::UnknownLayout {
                major,
                minor,
                build,
                ntdll_timestamp: self.timestamp,
                ntdll_size_of_image: self.size_of_image,
            },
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

/// Expanded tables, independently checked field-by-field against both
/// old26200 PDBs (PDB-only, never live-walked) and live26300 PDBs. Reuse of
/// the remaining fields records measured equality, not an assumed layout.
pub(crate) const NT_26100_EXPANDED_X86: NtLayout = NtLayout {
    family: LayoutFamily::Nt26100Expanded,
    heap_size: 0x260,
    ..NT_26100_X86
};
pub(crate) const NT_26100_EXPANDED_X64: NtLayout = NtLayout {
    family: LayoutFamily::Nt26100Expanded,
    heap_size: 0x2c8,
    ..NT_26100_X64
};

/// The table of `family` at pointer size `ptr`.
pub(crate) fn table(family: LayoutFamily, ptr: u64) -> Option<&'static NtLayout> {
    match (family, ptr) {
        (LayoutFamily::Nt26100, 8) => Some(&NT_26100_X64),
        (LayoutFamily::Nt26100, 4) => Some(&NT_26100_X86),
        (LayoutFamily::Nt26100Expanded, 8) => Some(&NT_26100_EXPANDED_X64),
        (LayoutFamily::Nt26100Expanded, 4) => Some(&NT_26100_EXPANDED_X86),
        _ => None,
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
