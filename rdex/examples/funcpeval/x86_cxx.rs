//! Refusal-only x86 FuncInfo evidence. No GT, symbol or parent reachability.
use rdex::{limits::*, pe_image::PeImage};
use std::collections::BTreeSet;

fn word(image: &PeImage, at: u32) -> Option<u32> {
    image
        .image()
        .read_array::<4>(at as usize)
        .map(u32::from_le_bytes)
}
fn read_only(image: &PeImage, at: u32, len: u32) -> bool {
    at.checked_add(len).is_some_and(|end| {
        image.sections().iter().any(|s| {
            s.rva <= at
                && end <= s.end_rva()
                && s.characteristics & 0xA000_0000 == 0
                && s.characteristics & 0x4000_0000 != 0
        }) && image.image().get(at as usize..end as usize).is_some()
    })
}
fn map(image: &PeImage, reloc: &BTreeSet<u32>, field: u32, count: u32, size: u32) -> Option<u32> {
    let raw = word(image, field)?;
    if raw == 0 {
        return (count == 0).then_some(0);
    }
    let at = u32::try_from(u64::from(raw).checked_sub(image.base())?).ok()?;
    (reloc.contains(&field) && read_only(image, at, count.checked_mul(size)?.max(1))).then_some(at)
}
fn code_pointer(image: &PeImage, reloc: &BTreeSet<u32>, site: u32) -> Option<Option<u32>> {
    let raw = word(image, site)?;
    if raw == 0 {
        return Some(None);
    }
    let at = u32::try_from(u64::from(raw).checked_sub(image.base())?).ok()?;
    (reloc.contains(&site) && image.is_code_rva(at)).then_some(Some(at))
}

// The caller has already verified the relocated code-immediate anchor.
// Publish no partial result: a malformed later record invalidates the table.
pub(super) fn records(
    image: &PeImage,
    reloc: &BTreeSet<u32>,
    table: u32,
    visit: &mut dyn FnMut() -> bool,
) -> Option<Vec<(u32, u32)>> {
    let magic = word(image, table)? & 0x1fff_ffff;
    if !(0x1993_0520..=0x1993_0522).contains(&magic) {
        return None;
    }
    let header = 28 + 4 * (magic - 0x1993_0520);
    if !read_only(image, table, header) {
        return None;
    }
    let states = word(image, table + 4)?;
    let tries = word(image, table + 12)?;
    let ips = word(image, table + 20)?;
    if states > MAX_CXX_EH_STATES || tries > MAX_CXX_EH_TRY_BLOCKS || ips > MAX_CXX_EH_IP_ENTRIES {
        return None;
    }
    let unwind = map(image, reloc, table + 8, states, 8)?;
    let try_map = map(image, reloc, table + 16, tries, 20)?;
    // The x86 field is reserved, but a nonempty map must still be bounded,
    // relocated and readable before it can establish structural validity.
    map(image, reloc, table + 24, ips, 8)?;
    let mut result = Vec::new();
    for n in 0..states {
        if visit() {
            return None;
        }
        let site = unwind + 8 * n;
        let to_state = word(image, site)? as i32;
        if to_state < -1 || i64::from(to_state) >= i64::from(states) {
            return None;
        }
        if let Some(target) = code_pointer(image, reloc, site + 4)? {
            result.push((site + 4, target));
        }
    }
    let mut handlers = 0u64;
    for n in 0..tries {
        if visit() {
            return None;
        }
        let site = try_map + 20 * n;
        let low = word(image, site)?;
        let high = word(image, site + 4)?;
        let catch = word(image, site + 8)?;
        let count = word(image, site + 12)?;
        handlers += u64::from(count);
        if low > high
            || high >= catch
            || catch > states
            || count > MAX_CXX_EH_HANDLERS
            || handlers > MAX_CXX_EH_HANDLERS_TOTAL
        {
            return None;
        }
        let array = map(image, reloc, site + 16, count, 16)?;
        for n in 0..count {
            if visit() {
                return None;
            }
            let handler = array + 16 * n + 12;
            let target = code_pointer(image, reloc, handler)??;
            result.push((handler, target));
        }
    }
    Some(result)
}
