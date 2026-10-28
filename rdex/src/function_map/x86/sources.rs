//! Streaming source selection over the library's validated relocation sites.
use super::*;

// Admission into the support graph is still pending.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) struct RelocatedPointers<'a> {
    image: &'a PeImage,
    sites: &'a Sites,
    loader: &'a [(u32, u32)],
    data: &'a [(u32, u32)],
    from: Option<u32>,
    checkpoint: &'a Checkpoint<'a>,
}

#[cfg_attr(not(test), allow(dead_code))]
impl<'a> RelocatedPointers<'a> {
    /// `loader` and `data` are sorted, merged half-open intervals.
    pub fn new(
        image: &'a PeImage,
        sites: &'a Sites,
        loader: &'a [(u32, u32)],
        data: &'a [(u32, u32)],
        checkpoint: &'a Checkpoint<'a>,
    ) -> Self {
        Self {
            image,
            sites,
            loader,
            data,
            from: Some(0),
            checkpoint,
        }
    }
}

impl Iterator for RelocatedPointers<'_> {
    type Item = (u32, u32);

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(site) = self.from.and_then(|from| self.sites.next_from(from)) {
            self.from = site.checked_add(1);
            if self.checkpoint.poll() {
                self.from = None;
                return None;
            }
            let section = self
                .image
                .sections()
                .iter()
                .find(|s| s.rva <= site && site < s.end_rva());
            if section.is_none_or(|s| s.characteristics & 0xa000_0000 != 0)
                || data(self.loader, site)
            {
                continue;
            }
            let Some(target) = pointer(self.image, site)
                .filter(|&target| self.image.is_code_rva(target) && !data(self.data, target))
            else {
                continue;
            };
            let Some(section) = self
                .image
                .sections()
                .iter()
                .find(|s| s.rva <= target && target < s.end_rva())
            else {
                continue;
            };
            let end = section.rva.saturating_add(if section.virtual_size == 0 {
                section.raw_size
            } else {
                section.virtual_size
            });
            if target >= end
                || (target == section.rva
                    && site
                        .checked_add(4)
                        .and_then(|next| pointer(self.image, next))
                        == Some(end))
            {
                continue;
            }
            return Some((site, target));
        }
        self.from = None;
        None
    }
}
