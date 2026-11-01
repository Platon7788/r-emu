//! Anchored PE32 exception metadata. Anchor discovery belongs to the facts
//! layer; this reader validates bytes, relocations and record budgets only.
//! C++ FuncInfo validation lives here beside EH4 because both consume the
//! same x86 absolute-pointer records and the same image-wide scope allowance.

use std::collections::BTreeSet;

use crate::cancel::{self, Checkpoint};
use crate::limits::{
    MAX_CXX_EH_HANDLERS, MAX_CXX_EH_HANDLERS_TOTAL, MAX_CXX_EH_IP_ENTRIES, MAX_CXX_EH_STATES,
    MAX_CXX_EH_TRY_BLOCKS, MAX_SCOPE_RECORDS_PER_IMAGE, MAX_X86_SCOPE_RECORDS,
};
use crate::pe_image::PeImage;

/// The image's HIGHLOW relocation sites, as these readers ask about them:
/// whatever set the caller keeps (task X86-RECALL C1: discovery's is a bit
/// per present byte).
pub(crate) trait RelocationSites {
    /// Whether `site` is a HIGHLOW relocation site.
    fn contains(&self, site: &u32) -> bool;
}
impl RelocationSites for BTreeSet<u32> {
    fn contains(&self, site: &u32) -> bool {
        BTreeSet::contains(self, site)
    }
}

pub(crate) fn word(image: &PeImage, at: u32) -> Option<u32> {
    image
        .image()
        .read_array::<4>(at as usize)
        .map(u32::from_le_bytes)
}

pub(crate) fn pointer(image: &PeImage, at: u32) -> Option<u32> {
    u64::from(word(image, at)?)
        .checked_sub(image.base())
        .and_then(|n| u32::try_from(n).ok())
}

fn readonly(image: &PeImage, at: u32, len: u32) -> bool {
    at.checked_add(len).is_some_and(|end| {
        image.sections().iter().any(|s| {
            s.rva <= at
                && end <= s.end_rva()
                && s.characteristics & 0xa000_0000 == 0
                && s.characteristics & 0x4000_0000 != 0
        }) && (end as usize) <= image.image().len()
    })
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ScopeRead {
    pub targets: Vec<u32>,
    pub records: u32,
    pub refused: bool,
    pub cut: bool,
    pub failure: Option<&'static str>,
    /// Whether the section the records were read from is executable;
    /// `None` when no record was read (no section admits the table, or
    /// its header does not fit).
    pub executable: Option<bool>,
}

/// EH4 has a sixteen-byte cookie header followed by twelve-byte records.
/// A valid prefix is usable; the first failing record ends it. The format
/// has no length field, so even a failed record consumes one visit.
pub(crate) fn eh4(
    image: &PeImage,
    reloc: &impl RelocationSites,
    table: u32,
    visits: &mut u64,
    checkpoint: &Checkpoint<'_>,
) -> ScopeRead {
    let mut out = ScopeRead::default();
    // Review P6: as the decision laboratory reads EH4 records, the section
    // must not be writable; IMAGE_SCN_MEM_READ is not required. (A C++
    // FuncInfo does require it, and a non-executable section, as the frozen
    // C++ reader does.) X86-FINALLY: an executable section is admitted, as
    // the laboratory revision's fin-tail admits it, because Windows system
    // DLLs keep their scope tables in `.text` (characteristics `0x60000020`
    // on SysWOW64 ntdll, kernelbase, combase, ucrtbase and user32).
    let Some(section) = image
        .sections()
        .iter()
        .find(|s| s.rva <= table && table < s.end_rva() && s.characteristics & 0x8000_0000 == 0)
    else {
        out.refused = true;
        out.failure = Some("table is outside a non-writable section");
        return out;
    };
    if table
        .checked_add(16)
        .is_none_or(|end| end > section.end_rva())
        || image.image().read_array::<16>(table as usize).is_none()
    {
        out.refused = true;
        out.failure = Some("sixteen-byte EH4 header is outside readable section bytes");
        return out;
    }
    out.executable = Some(section.characteristics & 0x2000_0000 != 0);
    let mut stride = checkpoint.stride(cancel::PER_READ);
    for n in 0..MAX_X86_SCOPE_RECORDS {
        if stride.tick() || *visits >= MAX_SCOPE_RECORDS_PER_IMAGE {
            out.cut = true;
            break;
        }
        *visits += 1;
        let parsed = (|| -> Result<(Option<u32>, u32), &'static str> {
            let at = table
                .checked_add(16 + n * 12)
                .ok_or("record address overflow")?;
            if at.checked_add(12).is_none_or(|end| end > section.end_rva()) {
                return Err("record exceeds section");
            }
            let level = word(image, at).ok_or("unreadable enclosing level")?;
            if level != 0xffff_fffe && level >= n {
                return Err("enclosing level is not an earlier record or -2");
            }
            let handler = pointer(image, at + 8)
                .filter(|&r| image.is_code_rva(r))
                .ok_or("handler does not name code")?;
            if !reloc.contains(&(at + 8)) {
                return Err("handler field has no HIGHLOW relocation");
            }
            let filter = word(image, at + 4).ok_or("unreadable filter")?;
            let filter = if filter == 0 {
                None
            } else {
                let target = pointer(image, at + 4)
                    .filter(|&r| image.is_code_rva(r))
                    .ok_or("filter does not name code")?;
                if !reloc.contains(&(at + 4)) {
                    return Err("filter field has no HIGHLOW relocation");
                }
                Some(target)
            };
            Ok((filter, handler))
        })();
        let (filter, handler) = match parsed {
            Ok(record) => record,
            Err(failure) => {
                out.failure = Some(failure);
                break;
            }
        };
        if let Some(filter) = filter {
            out.targets.push(filter);
        }
        out.targets.push(handler);
        out.records += 1;
    }
    out.refused = out.records == 0 && !out.cut;
    out
}

/// X86-NOCF-D2 rule (c) (`x86_recall_nocf.rs`, `nocf_eh3_records`): the
/// header-less scope table clang-cl emits (EH3): twelve-byte records
/// `{enclosing level, filter, handler}` from the table's first byte. The
/// first record's level is -1, each later one -1 or an earlier record; the
/// handler and a non-zero filter are relocated pointers to code, in a
/// non-writable section. Only handlers are returned: clang-cl outlines a
/// filter as a function of its own. As in [`eh4`], every record tried takes
/// one visit of the image-wide allowance, the failing one included. The
/// read's `refused`, `failure` and `executable` are filled as [`eh4`] fills
/// them, for a diagnostic; discovery reads `targets`, `records` and `cut`.
pub(crate) fn eh3_handlers(
    image: &PeImage,
    reloc: &impl RelocationSites,
    table: u32,
    visits: &mut u64,
    checkpoint: &Checkpoint<'_>,
) -> ScopeRead {
    let mut out = ScopeRead::default();
    let Some(section) = image
        .sections()
        .iter()
        .find(|s| s.rva <= table && table < s.end_rva() && s.characteristics & 0x8000_0000 == 0)
    else {
        out.refused = true;
        out.failure = Some("table is outside a non-writable section");
        return out;
    };
    out.executable = Some(section.characteristics & 0x2000_0000 != 0);
    let mut stride = checkpoint.stride(cancel::PER_READ);
    for n in 0..MAX_X86_SCOPE_RECORDS {
        if stride.tick() || *visits >= MAX_SCOPE_RECORDS_PER_IMAGE {
            out.cut = true;
            break;
        }
        *visits += 1;
        let parsed = (|| -> Result<u32, &'static str> {
            let at = table.checked_add(n * 12).ok_or("record address overflow")?;
            if at.checked_add(12).is_none_or(|end| end > section.end_rva()) {
                return Err("record exceeds section");
            }
            image
                .image()
                .read_array::<12>(at as usize)
                .ok_or("unreadable record")?;
            let level = word(image, at).ok_or("unreadable enclosing level")?;
            if (n == 0 && level != u32::MAX) || (level != u32::MAX && level >= n) {
                return Err("enclosing level is not an earlier record or -1");
            }
            let handler = pointer(image, at + 8)
                .filter(|&r| image.is_code_rva(r))
                .ok_or("handler does not name code")?;
            if !reloc.contains(&(at + 8)) {
                return Err("handler field has no HIGHLOW relocation");
            }
            if word(image, at + 4).ok_or("unreadable filter")? != 0 {
                pointer(image, at + 4)
                    .filter(|&r| image.is_code_rva(r))
                    .ok_or("filter does not name code")?;
                if !reloc.contains(&(at + 4)) {
                    return Err("filter field has no HIGHLOW relocation");
                }
            }
            Ok(handler)
        })();
        match parsed {
            Ok(handler) => {
                out.targets.push(handler);
                out.records += 1;
            }
            Err(failure) => {
                out.failure = Some(failure);
                break;
            }
        }
    }
    out.refused = out.records == 0 && !out.cut;
    out
}

fn array(
    image: &PeImage,
    reloc: &impl RelocationSites,
    field: u32,
    count: u32,
    width: u32,
) -> Option<u32> {
    if word(image, field)? == 0 {
        return (count == 0).then_some(0);
    }
    let at = pointer(image, field)?;
    (reloc.contains(&field) && readonly(image, at, count.checked_mul(width)?.max(1))).then_some(at)
}

fn code(image: &PeImage, reloc: &impl RelocationSites, site: u32) -> Option<Option<u32>> {
    if word(image, site)? == 0 {
        return Some(None);
    }
    let target = pointer(image, site)?;
    (reloc.contains(&site) && image.is_code_rva(target)).then_some(Some(target))
}

/// The most records [`func_info`] can return for `table`, read from its
/// header before any record is (task X86-RECALL C1d, so that a caller can
/// admit them first): its states, and its try blocks' handlers, which are
/// at most `MAX_CXX_EH_HANDLERS` per block and `MAX_CXX_EH_HANDLERS_TOTAL`
/// in all. Zero where [`func_info`] refuses the header, before it reads or
/// allocates anything.
pub(crate) fn func_info_bound(image: &PeImage, table: u32) -> u64 {
    let header = || -> Option<u64> {
        let magic = word(image, table)? & 0x1fff_ffff;
        if !(0x1993_0520..=0x1993_0522).contains(&magic)
            || !readonly(image, table, 28 + 4 * (magic - 0x1993_0520))
        {
            return None;
        }
        let states = word(image, table + 4)?;
        let tries = word(image, table + 12)?;
        let ips = word(image, table + 20)?;
        if states > MAX_CXX_EH_STATES
            || tries > MAX_CXX_EH_TRY_BLOCKS
            || ips > MAX_CXX_EH_IP_ENTRIES
        {
            return None;
        }
        let handlers =
            (u64::from(tries) * u64::from(MAX_CXX_EH_HANDLERS)).min(MAX_CXX_EH_HANDLERS_TOTAL);
        Some(u64::from(states) + handlers)
    };
    header().unwrap_or(0)
}

/// All-or-nothing strict FuncInfo v1/v2/v3 validation. Neither an immediate
/// reference nor a registered handler thunk can bypass this function. No
/// reservation uses a file-declared count; output grows only on checked reads.
pub(crate) fn func_info(
    image: &PeImage,
    reloc: &impl RelocationSites,
    table: u32,
    visits: &mut u64,
    cut: &mut bool,
    checkpoint: &Checkpoint<'_>,
) -> Option<Vec<(u32, u32)>> {
    let magic = word(image, table)? & 0x1fff_ffff;
    if !(0x1993_0520..=0x1993_0522).contains(&magic)
        || !readonly(image, table, 28 + 4 * (magic - 0x1993_0520))
    {
        return None;
    }
    let states = word(image, table + 4)?;
    let tries = word(image, table + 12)?;
    let ips = word(image, table + 20)?;
    if states > MAX_CXX_EH_STATES || tries > MAX_CXX_EH_TRY_BLOCKS || ips > MAX_CXX_EH_IP_ENTRIES {
        return None;
    }
    let unwind = array(image, reloc, table + 8, states, 8)?;
    let trymap = array(image, reloc, table + 16, tries, 20)?;
    array(image, reloc, table + 24, ips, 8)?;
    let mut stride = checkpoint.stride(cancel::PER_READ);
    let mut visit = || {
        if stride.tick() || *visits >= MAX_SCOPE_RECORDS_PER_IMAGE {
            *cut = true;
            return false;
        }
        *visits += 1;
        true
    };
    let mut result = Vec::new();
    for n in 0..states {
        if !visit() {
            return None;
        }
        let site = unwind.checked_add(n.checked_mul(8)?)?;
        let state = word(image, site)? as i32;
        if state < -1 || i64::from(state) >= i64::from(states) {
            return None;
        }
        if let Some(target) = code(image, reloc, site + 4)? {
            result.push((site + 4, target));
        }
    }
    let mut total = 0u64;
    for n in 0..tries {
        if !visit() {
            return None;
        }
        let site = trymap.checked_add(n.checked_mul(20)?)?;
        let low = word(image, site)?;
        let high = word(image, site + 4)?;
        let catch = word(image, site + 8)?;
        let count = word(image, site + 12)?;
        total += u64::from(count);
        if low > high
            || high >= catch
            || catch > states
            || count > MAX_CXX_EH_HANDLERS
            || total > MAX_CXX_EH_HANDLERS_TOTAL
        {
            return None;
        }
        let handlers = array(image, reloc, site + 16, count, 16)?;
        for n in 0..count {
            if !visit() {
                return None;
            }
            let site = handlers.checked_add(n.checked_mul(16)?)?.checked_add(12)?;
            result.push((site, code(image, reloc, site)??));
        }
    }
    Some(result)
}
