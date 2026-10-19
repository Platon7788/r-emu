//! VectRE's plan of a dumper folder at 182338d7, replayed for the `V1` key
//! (task ARCH-AUDIT-2a2, VectRE's amendments 3 and A4): its rules, not ours,
//! exactly as `crates/vect-image/src/snapshot/plan{,/modules,/regions}.rs`
//! wrote them, so `key_with(V1)` is VectRE's `snapshot_identity` and the
//! parity test can compare its entries line for line with VectRE's recorded
//! ones. Nothing here decides a byte of the snapshot: the snapshot's own
//! plan is `super::v1`/`super::v2`'s.
//!
//! It reads what VectRE read: each module file's first 64 KiB (its
//! `HEAD_BYTES`) and every file's length. It runs only when the `V1` key or
//! the parity hook asks, never in `load`.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use super::json::Num;
use crate::pe_inspect::PeInspect;
use crate::process_snapshot::{KeyFile, LegacyPlan};

/// VectRE's `HEAD_BYTES`.
const HEAD_BYTES: u64 = 64 << 10;

/// One module entry as VectRE's `ModuleEntry` held it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Entry {
    pub(crate) name: Option<String>,
    pub(crate) file: Option<String>,
    pub(crate) bytes: Option<u64>,
    pub(crate) status: Option<String>,
    pub(crate) base: Num,
    pub(crate) size: Option<u64>,
    pub(crate) layout: Option<String>,
    pub(crate) is_main: bool,
}

/// One region entry as VectRE's `RegionEntry` held it.
#[derive(Debug, Clone, Default)]
pub(crate) struct RegionEntry {
    pub(crate) base: Num,
    pub(crate) size: Option<u64>,
    pub(crate) protection: Option<String>,
    pub(crate) category: Option<String>,
    pub(crate) kind: Option<String>,
    pub(crate) file: Option<String>,
    pub(crate) non_resident_bytes: Option<u64>,
    pub(crate) holes: Vec<(u64, u64)>,
}

/// What VectRE's `open` was handed.
#[derive(Debug, Clone, Default)]
pub(crate) struct Input {
    pub(crate) folder: PathBuf,
    pub(crate) entries: Vec<Entry>,
    pub(crate) main_base: Option<u64>,
    pub(crate) regions: Vec<RegionEntry>,
    pub(crate) declared_bits: Option<u64>,
    /// The `RGN` lines VectRE pushed before the plan (schema, status,
    /// suspension, the regions file).
    pub(crate) early: Vec<&'static str>,
}

struct Cand {
    name: String,
    file: String,
    path: PathBuf,
    base: u64,
    size: u64,
    len: u64,
    head: Vec<u8>,
    is_main: bool,
}

/// VectRE's `inside`.
fn inside(folder: &Path, name: &str) -> Option<PathBuf> {
    let rel = Path::new(name);
    rel.components().next()?;
    rel.components()
        .all(|c| matches!(c, Component::Normal(_)))
        .then(|| folder.join(rel))
}

/// VectRE's `protection`: `None` when unknown.
fn protection(s: &str) -> Option<(bool, bool)> {
    // Only (writable, executable) matter to the replay: VectRE's mapped
    // bytes do not depend on them; the `RGN0038` count does.
    let t = s.trim().to_ascii_uppercase();
    match t.as_str() {
        "NA" | "NOACCESS" | "-" => return Some((false, false)),
        "" => return None,
        _ => {}
    }
    let (mut w, mut x) = (false, false);
    let mut rest = t.as_str();
    if let Some(r) = rest.strip_prefix("WC") {
        w = true;
        rest = r;
    }
    for c in rest.chars() {
        match c {
            'R' => {}
            'W' => w = true,
            'X' => x = true,
            _ => return None,
        }
    }
    Some((w, x))
}

/// `[s, e)` without the sorted, disjoint `claimed`.
fn uncovered(claimed: &[(u64, u64)], s: u64, e: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut at = s;
    let first = claimed.partition_point(|c| c.1 <= s);
    for &(cs, ce) in &claimed[first..] {
        if cs >= e {
            break;
        }
        if cs > at {
            out.push((at, cs));
        }
        at = at.max(ce);
    }
    if at < e {
        out.push((at, e));
    }
    out
}

fn read_head(path: &Path) -> std::io::Result<(u64, Vec<u8>)> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    let mut head = Vec::new();
    (&mut f).take(HEAD_BYTES).read_to_end(&mut head)?;
    Ok((len, head))
}

fn head_bits(head: &[u8]) -> Option<u32> {
    match PeInspect::from_bytes(head).ok()?.bits() {
        b @ (32 | 64) => Some(b),
        _ => None,
    }
}

/// VectRE's plan of `input`: the `V1` key's members, its entries in its
/// recorded `P` format, and its `RGN` counts; `Err` where VectRE refused
/// the folder (the code, then why).
pub(crate) fn plan(input: &Input) -> Result<LegacyPlan, String> {
    let mut rgn: BTreeMap<String, u64> = BTreeMap::new();
    let mut push = |code: &str| *rgn.entry(code.to_string()).or_insert(0) += 1;
    for code in &input.early {
        push(code);
    }
    let folder = &input.folder;
    // modules::collect
    let mut mods: Vec<Cand> = Vec::new();
    for m in &input.entries {
        let name = m
            .name
            .clone()
            .or_else(|| m.file.clone())
            .unwrap_or_else(|| "?".into());
        let status = m.status.as_deref().unwrap_or("ok");
        if !(m.file.is_some() && status == "ok") {
            push("RGN0017");
            continue;
        }
        let file = m.file.clone().unwrap_or_default();
        if m.layout.as_deref().is_some_and(|l| l != "memory") {
            push("RGN0029");
            continue;
        }
        let Some(path) = inside(folder, &file) else {
            push("RGN0010");
            continue;
        };
        let (len, head) = match read_head(&path) {
            Ok(x) => x,
            Err(_) => {
                push("RGN0011");
                continue;
            }
        };
        if len == 0 {
            push("RGN0012");
            continue;
        }
        let Ok(pe) = PeInspect::from_bytes(&head) else {
            push("RGN0013");
            continue;
        };
        let manifest_base = match &m.base {
            Some(Ok(b)) => Some(*b),
            Some(Err(_)) => {
                push("RGN0015");
                None
            }
            None => None,
        };
        let header_base = pe.preferred_base;
        let base = manifest_base
            .or(if m.is_main { input.main_base } else { None })
            .unwrap_or(header_base);
        if base != header_base {
            push("RGN0014");
        }
        let size = m.size.unwrap_or(len);
        let declared = m.size.or(m.bytes);
        if declared.is_some_and(|d| d != len) {
            push("RGN0012");
        }
        mods.push(Cand {
            name,
            file,
            path,
            base,
            size,
            len: size.min(len),
            head,
            is_main: m.is_main,
        });
    }
    let bits = match input.declared_bits {
        Some(b @ (32 | 64)) => b as u32,
        _ => match mods.iter().find(|m| m.is_main).or(mods.first()) {
            Some(m) => head_bits(&m.head).ok_or_else(|| "RGN0004".to_string())?,
            None => return Err("RGN0004".into()),
        },
    };
    let space = 1u128 << bits;
    // modules::check
    mods.retain(|m| {
        // An end at exactly 2^64 has no u64: refused as past the space
        // (review C1; VectRE's corpus has no such module).
        let fits =
            u128::from(m.base) + u128::from(m.len) <= space && m.base.checked_add(m.len).is_some();
        if !fits {
            push("RGN0016");
        }
        fits
    });
    for m in &mods {
        if head_bits(&m.head).is_some_and(|b| b != bits) {
            push("RGN0026");
        }
    }
    mods.sort_by_key(|m| m.base);
    let mut kept: Vec<Cand> = Vec::new();
    for m in mods.drain(..) {
        if let Some(prev) = kept.last_mut() {
            if prev.base == m.base {
                push("RGN0020");
                continue;
            }
            if prev.base + prev.len > m.base {
                push("RGN0020");
                prev.len = m.base - prev.base;
            }
        }
        kept.push(m);
    }
    let mods = kept;
    let claimed: Vec<(u64, u64)> = mods.iter().map(|m| (m.base, m.base + m.len)).collect();
    let mut any_piece = mods.iter().any(|m| m.len > 0);
    let mut pieces: Vec<(u64, u64, PathBuf, u64)> = mods
        .iter()
        .filter(|m| m.len > 0)
        .map(|m| (m.base, m.len, m.path.clone(), 0))
        .collect();
    // regions::place
    let mut list: Vec<(u64, &RegionEntry)> = Vec::new();
    for r in &input.regions {
        match &r.base {
            Some(Ok(b)) => list.push((*b, r)),
            _ => push("RGN0015"),
        }
    }
    list.sort_by_key(|(b, _)| *b);
    struct Placed {
        base: u64,
        size: u64,
        file: Option<String>,
        mapped: u64,
    }
    let mut placed: Vec<Placed> = Vec::new();
    let mut floor = 0u64;
    for (base, r) in list {
        let size = r.size.unwrap_or(0);
        let mut mapped = 0u64;
        'one: {
            let Some(file) = r.file.as_deref() else {
                push("RGN0018");
                break 'one;
            };
            let Some(path) = inside(folder, file) else {
                push("RGN0010");
                break 'one;
            };
            let len = match std::fs::metadata(&path) {
                Ok(meta) if meta.is_file() => meta.len(),
                _ => {
                    push("RGN0011");
                    break 'one;
                }
            };
            if size == 0 || len != size {
                push("RGN0012");
            }
            let len = len.min(size);
            if len == 0 {
                break 'one;
            }
            if u128::from(base) + u128::from(len) > space || base.checked_add(len).is_none() {
                push("RGN0016");
                break 'one;
            }
            let shown = r.protection.as_deref().unwrap_or("");
            let (_, exec) = protection(shown).unwrap_or_else(|| {
                push("RGN0023");
                (false, false)
            });
            if r.non_resident_bytes.unwrap_or(0) > 0 && r.holes.is_empty() {
                push("RGN0024");
            }
            let mut holes: Vec<(u64, u64)> = Vec::new();
            for &(off, n) in &r.holes {
                // `base + e` checked, so `base + off` (off < e) is in range.
                match off
                    .checked_add(n)
                    .filter(|&e| e <= size)
                    .filter(|&e| base.checked_add(e).is_some())
                {
                    Some(e) if n > 0 => holes.push((base + off, base + e)),
                    _ => push("RGN0025"),
                }
            }
            holes.sort_unstable();
            let mut keep: Vec<(u64, u64)> = uncovered(&holes, base, base + len);
            let before: u64 = keep.iter().map(|(s, e)| e - s).sum();
            keep = keep
                .into_iter()
                .flat_map(|(s, e)| uncovered(&claimed, s, e))
                .collect();
            let after: u64 = keep.iter().map(|(s, e)| e - s).sum();
            if after < before {
                push("RGN0021");
            }
            if base < floor {
                let prev = [(0, floor)];
                keep = keep
                    .into_iter()
                    .flat_map(|(s, e)| uncovered(&prev, s, e))
                    .collect();
                push("RGN0022");
            }
            floor = floor.max(base + len);
            let mapped_section = match r.kind.as_deref() {
                Some(kind) => kind.eq_ignore_ascii_case("mapped"),
                None => r
                    .category
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case("MappedSection")),
            };
            if exec && mapped_section {
                push("RGN0038");
            }
            mapped = keep.iter().map(|(s, e)| e - s).sum();
            for &(s, e) in &keep {
                pieces.push((s, e - s, path.clone(), s - base));
            }
            any_piece |= mapped > 0;
        }
        placed.push(Placed {
            base,
            size,
            file: r.file.clone(),
            mapped,
        });
    }
    if !any_piece {
        return Err("RGN0005".into());
    }
    let mut files = Vec::new();
    let mut lines: Vec<(u64, String, String)> = Vec::new();
    for m in &mods {
        files.push(KeyFile {
            base: m.base,
            size: m.size,
            path: m.path.clone(),
            declared: None,
        });
        lines.push((
            m.base,
            m.name.clone(),
            format!(
                "module\t{:#x}\t{}\t{}\t{}\t{}",
                m.base, m.size, m.file, m.len, m.name
            ),
        ));
    }
    for r in &placed {
        if r.mapped > 0
            && let Some(file) = &r.file
        {
            files.push(KeyFile {
                base: r.base,
                size: r.size,
                path: folder.join(file),
                declared: None,
            });
        }
        let file = r.file.as_deref().unwrap_or("-");
        lines.push((
            r.base,
            file.to_string(),
            format!("region\t{:#x}\t{}\t{file}\t{}\t-", r.base, r.size, r.mapped),
        ));
    }
    lines.sort();
    pieces.sort_by_key(|p| p.0);
    Ok(LegacyPlan {
        pieces,
        files,
        p_lines: lines.into_iter().map(|(_, _, line)| line).collect(),
        rgn,
    })
}
