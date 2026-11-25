//! Keep the on-wire refusal independent of Rust's published four-field
//! UnknownLayout pattern. Reports written with or without SizeOfImage can be
//! read without losing evidence. Keep enum order for positional serde formats.
use super::{HeapLimit, HeapRefusal, HeapRefusalReason as Public};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(rename = "HeapRefusal")]
pub(super) struct Refusal {
    at: Option<u64>,
    reason: Reason,
}

// Declare unit variants once for the wire enum and both exhaustive conversions.
// LimitReached is between these two groups in the original encoding.
macro_rules! reason_wire {
    ($($before:ident),* ; $($after:ident),*) => {
        #[derive(Serialize, Deserialize)]
        #[serde(rename = "HeapRefusalReason")]
        enum Reason {
            UnknownLayout {
                major: u16,
                minor: u16,
                build: u16,
                ntdll_timestamp: Option<u32>,
                #[serde(default)]
                ntdll_size_of_image: Option<u32>,
            },
            $($before,)*
            LimitReached { limit: HeapLimit, reached: u64 },
            $($after,)*
        }

        impl From<Refusal> for HeapRefusal {
            fn from(value: Refusal) -> Self {
                let reason = match value.reason {
                    Reason::UnknownLayout { major, minor, build, ntdll_timestamp, ntdll_size_of_image } =>
                        return Self { at: value.at, reason: Public::UnknownLayout { major, minor, build, ntdll_timestamp }, ntdll_size_of_image },
                    $(Reason::$before => Public::$before,)*
                    Reason::LimitReached { limit, reached } => Public::LimitReached { limit, reached },
                    $(Reason::$after => Public::$after,)*
                };
                Self::new(value.at, reason)
            }
        }

        impl From<HeapRefusal> for Refusal {
            fn from(value: HeapRefusal) -> Self {
                let reason = match value.reason {
                    Public::UnknownLayout { major, minor, build, ntdll_timestamp } =>
                        Reason::UnknownLayout { major, minor, build, ntdll_timestamp, ntdll_size_of_image: value.ntdll_size_of_image() },
                    $(Public::$before => Reason::$before,)*
                    Public::LimitReached { limit, reached } => Reason::LimitReached { limit, reached },
                    $(Public::$after => Reason::$after,)*
                };
                Self { at: value.at, reason }
            }
        }
    };
}
reason_wire!(
    AmbiguousLayout,
    HeadInvalid,
    UnencodedHeap,
    NotCaptured,
    ZeroFilled,
    HeaderChecksum,
    BlockSizeZero,
    UnusedBytesInvalid,
    BlockPastSegmentEnd,
    PreviousSizeMismatch,
    ListBroken;
    SegmentInvalid,
    VirtualBlockInvalid,
    SubsegmentInvalid,
    LfhKeyNotProven,
    UnsupportedHeapKind,
    NoProcessEnvironment,
    HeapListAmbiguous,
    HeapListNotFound,
    UnknownFrontEnd,
    HeapKeyNotProven,
    VsChunkInvalid,
    RangeInvalid,
    LargeTreeEncoded,
    RangeOverlap
);
