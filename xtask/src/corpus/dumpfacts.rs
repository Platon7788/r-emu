//! The facts `rdex`'s `corpus_facts` example reads out of one dump
//! (`rdex/examples/corpus_facts.rs` documents the lines), parsed here so
//! the comparators can be std-only and tested on synthetic facts.

use std::collections::{BTreeMap, BTreeSet};

/// The largest facts file read.
pub(crate) const MAX_FACTS_BYTES: u64 = 512 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Page {
    /// The bytes of the page the dump captured (4096 for a whole page).
    pub captured: u64,
    pub zero: bool,
    pub hash: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModuleFact {
    pub base: u64,
    pub size: u64,
    pub timestamp: u64,
    pub checksum: u64,
    pub debug_id: String,
    pub debug_file: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BlockFact {
    pub width: u8,
    pub heap: u64,
    pub address: u64,
    pub user: Option<u64>,
    pub user_size: Option<u64>,
    pub size: u64,
    /// `busy`, `free`, or `internal:<kind>`.
    pub state: String,
    /// `backend`, `lfh`, `virtual`, `vs`, `pagerange`, `large`.
    pub origin: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeapFact {
    pub width: u8,
    pub base: u64,
    pub kind: String,
    pub front_end: String,
    pub discovery: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SegmentFact {
    pub width: u8,
    pub heap: u64,
    pub base: u64,
    /// `[base, first_block)` is the segment's own header.
    pub first_block: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    pub sha256: String,
    pub size: u64,
    /// `native` or `native-of-wow64`.
    pub view: String,
    /// Stream type to its size.
    pub streams: BTreeMap<u32, u64>,
    pub ranges: Vec<(u64, u64)>,
    pub pages: BTreeMap<u64, Page>,
    pub modules: Vec<ModuleFact>,
    pub threads: BTreeSet<u64>,
    pub heaps: Vec<HeapFact>,
    pub segments: Vec<SegmentFact>,
    pub blocks: Vec<BlockFact>,
    /// `(width, heap or None for the world, code)`.
    pub refusals: Vec<(u8, Option<u64>, String)>,
    /// The probed words: `None` when the dump does not hold the address.
    pub words: BTreeMap<u64, Option<u64>>,
    /// `(ranges the memory view dropped as overlapping, bytes two kept
    /// ranges both carry)`.
    pub overlap: (u64, u64),
    /// Each thread's stack as the thread list records it: `(thread,
    /// start, end, words the extractor read)`.
    pub stacks: Vec<(u64, u64, u64, u64)>,
    /// The 32-bit words of those stacks the dump holds, by address.
    pub swords: BTreeMap<u64, u32>,
}

fn hex(s: &str, line: usize) -> Result<u64, String> {
    u64::from_str_radix(s, 16).map_err(|_| format!("facts line {line}: `{s}` is not hex"))
}

fn opt(s: &str, line: usize) -> Result<Option<u64>, String> {
    if s == "-" {
        Ok(None)
    } else {
        hex(s, line).map(Some)
    }
}

pub(crate) fn parse(text: &str) -> Result<Facts, String> {
    let mut f = Facts::default();
    let mut header = false;
    let mut end = None;
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let c: Vec<&str> = line.split('\t').collect();
        let want = |k: usize| -> Result<(), String> {
            if c.len() == k {
                Ok(())
            } else {
                Err(format!(
                    "facts line {n}: `{}` has {} fields, not {k}",
                    c[0],
                    c.len()
                ))
            }
        };
        if end.is_some() {
            return Err(format!("facts line {n}: a line after `end`"));
        }
        match c[0] {
            "facts" => {
                want(5)?;
                if c[1] != "1" {
                    return Err(format!("facts schema {}", c[1]));
                }
                f.sha256 = c[2].to_string();
                f.size = hex(c[3], n)?;
                f.view = c[4].to_string();
                header = true;
            }
            _ if !header => return Err(format!("facts line {n}: no `facts` header first")),
            "stream" => {
                want(3)?;
                f.streams.insert(hex(c[1], n)? as u32, hex(c[2], n)?);
            }
            "range" => {
                want(3)?;
                f.ranges.push((hex(c[1], n)?, hex(c[2], n)?));
            }
            "page" => {
                want(5)?;
                let page = Page {
                    captured: hex(c[2], n)?,
                    zero: c[3] == "1",
                    hash: hex(c[4], n)?,
                };
                let at = hex(c[1], n)?;
                // The extractor writes one line per page, its captured
                // parts merged: a second line is a defect, not merged here.
                if f.pages.insert(at, page).is_some() {
                    return Err(format!("facts line {n}: page {at:x} listed twice"));
                }
            }
            "stack" => {
                want(5)?;
                f.stacks
                    .push((hex(c[1], n)?, hex(c[2], n)?, hex(c[3], n)?, hex(c[4], n)?));
            }
            "sword" => {
                want(3)?;
                let v = u32::try_from(hex(c[2], n)?)
                    .map_err(|_| format!("facts line {n}: a stack word wider than 32 bits"))?;
                f.swords.insert(hex(c[1], n)?, v);
            }
            "overlap" => {
                want(3)?;
                f.overlap = (hex(c[1], n)?, hex(c[2], n)?);
            }
            "module" => {
                want(8)?;
                f.modules.push(ModuleFact {
                    base: hex(c[1], n)?,
                    size: hex(c[2], n)?,
                    timestamp: hex(c[3], n)?,
                    checksum: hex(c[4], n)?,
                    debug_id: c[5].to_string(),
                    debug_file: c[6].to_string(),
                    name: c[7].to_string(),
                });
            }
            "thread" => {
                want(2)?;
                f.threads.insert(hex(c[1], n)?);
            }
            "heap" => {
                want(6)?;
                f.heaps.push(HeapFact {
                    width: c[1].parse().map_err(|_| format!("facts line {n}: width"))?,
                    base: hex(c[2], n)?,
                    kind: c[3].to_string(),
                    front_end: c[4].to_string(),
                    discovery: c[5].to_string(),
                });
            }
            "segment" => {
                want(6)?;
                f.segments.push(SegmentFact {
                    width: c[1].parse().map_err(|_| format!("facts line {n}: width"))?,
                    heap: hex(c[2], n)?,
                    base: hex(c[3], n)?,
                    first_block: hex(c[4], n)?,
                    end: hex(c[5], n)?,
                });
            }
            "block" => {
                want(9)?;
                f.blocks.push(BlockFact {
                    width: c[1].parse().map_err(|_| format!("facts line {n}: width"))?,
                    heap: hex(c[2], n)?,
                    address: hex(c[3], n)?,
                    user: opt(c[4], n)?,
                    user_size: opt(c[5], n)?,
                    size: hex(c[6], n)?,
                    state: c[7].to_string(),
                    origin: c[8].to_string(),
                });
            }
            "refusal" => {
                want(4)?;
                f.refusals.push((
                    c[1].parse().map_err(|_| format!("facts line {n}: width"))?,
                    opt(c[2], n)?,
                    c[3].to_string(),
                ));
            }
            "word" => {
                want(3)?;
                let v = if c[2] == "absent" {
                    None
                } else {
                    Some(hex(c[2], n)?)
                };
                f.words.insert(hex(c[1], n)?, v);
            }
            "end" => {
                want(2)?;
                end = Some(hex(c[1], n)?);
            }
            other => return Err(format!("facts line {n}: unknown kind `{other}`")),
        }
    }
    match end {
        None => Err("facts: no `end` line: the file was cut short".to_string()),
        Some(count) if count != f.blocks.len() as u64 => Err(format!(
            "facts: `end` says {count} blocks, the file has {}",
            f.blocks.len()
        )),
        Some(_) => Ok(f),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "facts\t1\tab\t10\tnative\nstream\t3\tc4\nrange\t1000\t3000\npage\t1000\t1000\t0\t12\npage\t2000\t1000\t1\t34\nmodule\t400000\t1000\t5\t0\tid\tw.pdb\tw.exe\nthread\t10\nheap\t64\t500000\tNt\tLfh\tHeapList\nblock\t64\t500000\t500000\t500010\t20\t40\tbusy\tbackend\nrefusal\t32\t-\tPE0001\nword\t500010\tdeadbeef\nword\t9\tabsent\nend\t1\n";

    #[test]
    fn the_facts_lines_are_read() {
        let f = parse(SAMPLE).unwrap();
        assert_eq!(f.pages.len(), 2);
        assert!(f.pages[&0x2000].zero);
        assert_eq!(f.blocks[0].user, Some(0x500010));
        assert_eq!(f.words[&9], None);
        assert_eq!(f.words[&0x500010], Some(0xdeadbeef));
        assert_eq!(f.refusals, vec![(32, None, "PE0001".to_string())]);
    }

    /// One fact per page: the extractor merges a page's captured parts
    /// itself, so a second line for a page is a defect, never merged here.
    #[test]
    fn a_page_listed_twice_is_refused() {
        let twice = SAMPLE.replace("page\t2000", "page\t1000");
        assert!(parse(&twice).unwrap_err().contains("twice"));
    }

    #[test]
    fn a_cut_or_padded_facts_file_is_refused() {
        assert!(
            parse(&SAMPLE.replace("end\t1\n", ""))
                .unwrap_err()
                .contains("cut short")
        );
        assert!(parse(&SAMPLE.replace("end\t1", "end\t2")).is_err());
        assert!(parse(&format!("{SAMPLE}thread\t1\n")).is_err());
        assert!(parse(&SAMPLE.replace("facts\t1\tab\t10\tnative\n", "")).is_err());
        assert!(parse(&SAMPLE.replace("thread\t10", "thread\t10\t11")).is_err());
        assert!(parse(&SAMPLE.replace("thread\t10", "bogus\t10")).is_err());
    }
}
