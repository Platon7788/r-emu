//! A length a file declares, read a page at a time (task FUZZ).
//!
//! A table's size is the file's claim. Reserving it whole before a byte of
//! it was read holds the whole claim for a table the memory does not hold:
//! 16 MiB for an API-set map of one page, 8 MiB for an IAT over a module
//! whose memory held its headers only, 16 MiB for an exception directory
//! (task FUZZ and its fix round 1, the structural guard's review). Here the
//! buffer grows a piece at a time, each piece read before the next is
//! added, so what is held is at most twice what the memory gave.

/// The piece: one page.
pub(crate) const PIECE: usize = 0x1000;

/// `len` bytes, read by `read(offset, into)` a [`PIECE`] at a time; the
/// first error ends the read and is returned as `read` gave it.
pub(crate) fn read_in_pieces<E>(
    len: usize,
    mut read: impl FnMut(usize, &mut [u8]) -> Result<(), E>,
) -> Result<Vec<u8>, E> {
    let mut bytes = Vec::new();
    while bytes.len() < len {
        let start = bytes.len();
        let piece = (len - start).min(PIECE);
        bytes.resize(start + piece, 0);
        read(start, &mut bytes[start..])?;
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_is_read_once_in_order_and_an_error_ends_the_read() {
        let source: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        let mut offsets = Vec::new();
        let read = read_in_pieces(source.len(), |at, into: &mut [u8]| {
            offsets.push((at, into.len()));
            into.copy_from_slice(&source[at..at + into.len()]);
            Ok::<(), ()>(())
        });
        assert_eq!(read, Ok(source.clone()));
        assert_eq!(offsets, vec![(0, 4096), (4096, 4096), (8192, 1808)]);
        let failed = read_in_pieces(
            source.len(),
            |at, _| if at >= PIECE { Err(at) } else { Ok(()) },
        );
        assert_eq!(failed, Err(PIECE));
        assert_eq!(read_in_pieces(0, |_, _| Err(())), Ok(Vec::new()));
    }
}
