//! Windows structures at the guest's pointer size.

use super::teb::TebLayout;

/// A structure being built at the guest's pointer size.
pub(super) struct Record {
    pub bytes: Vec<u8>,
    pub width: usize,
}

impl Record {
    pub fn new(layout: &TebLayout) -> Self {
        Self {
            bytes: Vec::new(),
            width: layout.pointer_bytes() as usize,
        }
    }

    pub fn numbers(&mut self, values: &[u32]) {
        self.bytes
            .extend(values.iter().flat_map(|v| v.to_le_bytes()));
    }

    pub fn pointers(&mut self, values: &[u64]) {
        let gap = self.bytes.len().next_multiple_of(self.width) - self.bytes.len();
        self.bytes.extend_from_slice(&[0; 8][..gap]);
        for value in values {
            self.bytes
                .extend_from_slice(&value.to_le_bytes()[..self.width]);
        }
    }

    /// A `UNICODE_STRING` of `text`, which is at `at` with its terminator.
    #[cfg(feature = "emulate")]
    pub fn text(&mut self, at: u64, text: &str) {
        self.pointers(&[]);
        let bytes = 2 * text.encode_utf16().count() as u32;
        self.numbers(&[bytes | (bytes + 2) << 16]);
        self.pointers(&[at]);
    }
}
