//! The data map's independent work meter (task K3h): a test seam, not a
//! supported item (`#[doc(hidden)]`, in no facts version).
//!
//! # Why a second count
//!
//! Three security reviews of task K3 found ceilings that bounded what the
//! data map *kept* (claims, items, strings) and not what it *did* to get
//! there: a loop that read or decoded past every budget and then dropped
//! the result passed every test of the result. A budget counts what its
//! own reader chooses to charge, so it cannot see the work its reader
//! forgot to charge. This meter is the other count: it is kept where the
//! work happens — every byte a data-map reader takes from an image or a
//! dump, every instruction decoded for it, every instruction its emulation
//! certificate executes — by code that charges no budget and stops nothing.
//! The `data_map` fuzz oracle (`rdex/tests/fuzz_oracles/data_map.rs`) holds
//! what it counted to a bound linear in the input plus the declared
//! budgets; a reader that does work its budget never heard of shows there.
//!
//! # Where it counts
//!
//! * **Bytes**: every read a `data_map` reader makes of an image goes
//!   through [`MeteredImage`] (the module's own source test,
//!   `data_map::tests::every_image_read_and_decode_in_the_data_map_is_metered`,
//!   refuses a direct one), and the dump door's reads of a dump and of the
//!   module's file are charged where they are made.
//! * **Decodes**: each instruction the data map's own decoders and the code
//!   scan it runs (`rtti/code_scan.rs`, shared with the object census)
//!   decode is charged through [`decode_out`] and [`decode`].
//! * **Emulation**: each instruction a certificate run executes.
//!
//! The readers the map calls for its artifacts — type recovery, the function
//! map, the pointer-table scan, the import, debug, load-config and
//! relocation readers — are not metered here: each has its own budgets and
//! its own fuzz target (`pe_image`, `pointer_tables`, `pe_relocations`).
//!
//! # Cost
//!
//! Outside a [`measure`] the meter is one thread-local read per charge
//! that finds nothing to add to. Counts are per thread: work a reader hands
//! to a rayon worker is not in them (the fuzz targets build rdex without
//! `parallel`).

use std::borrow::Cow;
use std::cell::Cell;
use std::ops::Range;

use iced_x86::{Decoder, Instruction};

use crate::pe_image::PeImage;
use crate::sparse_image::SparseImage;

/// What one [`measure`] counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Work {
    /// Bytes read from an image or a dump.
    pub bytes_read: u64,
    /// Instructions decoded.
    pub decoded: u64,
    /// Instructions executed by an emulation certificate.
    pub emulated: u64,
}

impl Work {
    fn plus(self, other: Work) -> Work {
        Work {
            bytes_read: self.bytes_read.saturating_add(other.bytes_read),
            decoded: self.decoded.saturating_add(other.decoded),
            emulated: self.emulated.saturating_add(other.emulated),
        }
    }
}

thread_local! {
    /// The running count of the innermost [`measure`] on this thread.
    static METER: Cell<Option<Work>> = const { Cell::new(None) };
}

/// `f`'s result and the work this thread's metered readers did inside it.
/// A measure inside another adds its count to the outer one when it ends.
pub fn measure<T>(f: impl FnOnce() -> T) -> (T, Work) {
    let outer = METER.with(|m| m.replace(Some(Work::default())));
    let out = f();
    let work = METER.with(|m| m.replace(outer)).unwrap_or_default();
    if let Some(outer) = outer {
        METER.with(|m| m.set(Some(outer.plus(work))));
    }
    (out, work)
}

fn charge(add: Work) {
    METER.with(|m| {
        if let Some(work) = m.get() {
            m.set(Some(work.plus(add)));
        }
    });
}

/// `bytes` read from an image or a dump.
pub(crate) fn read(bytes: usize) {
    charge(Work {
        bytes_read: bytes as u64,
        ..Work::default()
    });
}

/// `n` instructions decoded.
pub(crate) fn decoded(n: u64) {
    charge(Work {
        decoded: n,
        ..Work::default()
    });
}

/// `n` instructions executed by an emulation certificate.
pub(crate) fn emulated(n: u64) {
    charge(Work {
        emulated: n,
        ..Work::default()
    });
}

/// `decoder.decode_out(instruction)`, charged.
pub(crate) fn decode_out(decoder: &mut Decoder<'_>, instruction: &mut Instruction) {
    decoder.decode_out(instruction);
    decoded(1);
}

/// `decoder.decode()`, charged.
pub(crate) fn decode(decoder: &mut Decoder<'_>) -> Instruction {
    decoded(1);
    decoder.decode()
}

/// An image's bytes, every read charged: the only way a data-map reader
/// reads an image.
#[derive(Clone, Copy)]
pub(crate) struct MeteredImage<'a> {
    bytes: &'a SparseImage,
}

/// `image`'s bytes, metered.
pub(crate) fn image(image: &PeImage) -> MeteredImage<'_> {
    MeteredImage {
        bytes: image.image(),
    }
}

impl<'a> MeteredImage<'a> {
    /// [`SparseImage::view_at`], the run of bytes at `rva` cut to `at_most`,
    /// charged by the bytes it answers (task K3h-g: the dump door's image
    /// read a page at a time, so its caller cuts to a page).
    pub(crate) fn view_at(self, rva: usize, at_most: usize) -> Option<&'a [u8]> {
        let bytes = self.bytes.view_at(rva)?;
        let bytes = &bytes[..bytes.len().min(at_most)];
        read(bytes.len());
        Some(bytes)
    }

    /// [`SparseImage::get`], charged by the bytes it answers.
    pub(crate) fn get(self, range: Range<usize>) -> Option<Cow<'a, [u8]>> {
        let bytes = self.bytes.get(range)?;
        read(bytes.len());
        Some(bytes)
    }

    /// [`SparseImage::read_u32`], charged.
    pub(crate) fn read_u32(self, rva: usize) -> Option<u32> {
        read(4);
        self.bytes.read_u32(rva)
    }

    /// [`SparseImage::read_u64`], charged.
    pub(crate) fn read_u64(self, rva: usize) -> Option<u64> {
        read(8);
        self.bytes.read_u64(rva)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_measure_counts_only_inside_it_and_a_nested_one_adds_to_the_outer() {
        read(100);
        let ((), outer) = measure(|| {
            read(3);
            let ((), inner) = measure(|| {
                read(5);
                decoded(2);
            });
            assert_eq!(
                inner,
                Work {
                    bytes_read: 5,
                    decoded: 2,
                    emulated: 0
                }
            );
            emulated(7);
        });
        assert_eq!(
            outer,
            Work {
                bytes_read: 8,
                decoded: 2,
                emulated: 7
            }
        );
        let ((), after) = measure(|| {});
        assert_eq!(after, Work::default());
    }
}
