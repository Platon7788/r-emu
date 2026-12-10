//! A module's PDB, found in the caller's local symbol stores and held to the
//! module's `RSDS` identity (task PDB-STORE, asked by VectRE 2026-12-10).
//!
//! [`DiskImageOptions::find_pdb`] looks where the image search looks, and
//! nowhere else: the PDB path the linker recorded when
//! [`recorded_path`](DiskImageOptions::recorded_path) is on (under the image
//! search's rules for that path: a share or a device path is refused with
//! `PE0077` unless `any_recorded_path` allows it), then the stores the caller
//! added, then the local directories `_NT_SYMBOL_PATH` names when the options
//! ask for it. Nothing is fetched, no
//! URL is followed, and a directory on a share is left out, because each
//! lookup there would tell that server a file name taken from the image.
//!
//! The layout is the symbol server's: `<store>/<name>/<KEY>/<name>` and its
//! two-tier form `<store>/<na>/<name>/<KEY>/<name>`, where `KEY` is the GUID in
//! its text form (`Data1` `Data2` `Data3` then the eight bytes, upper-case hex)
//! followed by the age in upper-case hex. A compressed `<name.pd_>` there is
//! refused by name ([`PDB_COMPRESSED`]): rdex does not expand cabinets.
//!
//! # Identity
//!
//! A file at the right place is not yet the right PDB. Its own record is read
//! through a small, bounded MSF reader that needs no PDB parser, so the door
//! works in every feature set: the superblock, the stream directory, the PDB
//! information stream (stream 1: signature, age, GUID) and, when present, the
//! DBI stream's header (stream 3: the age the linker wrote). The answer is
//! [`PdbInfo::matches_pdb_identity`], the same rule the rest of rdex applies.
//! Only those pages are read; a PDB of a gigabyte costs a few kilobytes.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::diagnostics::{
    Diagnostics, PDB_COMPRESSED, PDB_IDENTITY_MISMATCH, PDB_NOT_FOUND, PDB_UNREADABLE,
    RECORDED_PATH_REFUSED, Refusal,
};
use crate::disk_image::{DiskImageOptions, SearchPlan, openable_recorded_path, usable_file_name};
use crate::pe_debug::PdbInfo;

/// The MSF 7.00 superblock's magic.
const MSF_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

/// The largest MSF block size (the superblock's is one of 512, 1024, 2048
/// or 4096).
const MAX_BLOCK_SIZE: usize = 4096;

/// The most streams a directory may declare before it is called damaged.
const MAX_STREAMS: u32 = 1 << 20;

/// A stream size that means "no stream".
const NIL_STREAM: u32 = u32::MAX;

/// A PDB the stores held whose own record is the module's.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FoundPdb {
    /// Where it was found.
    pub path: PathBuf,
    /// The age its information stream carries (not below the image's; it
    /// may be higher, since `mspdbsrv` bumps it on a later incremental link).
    pub information_age: u32,
    /// The age its DBI stream carries, when it has one: the image's own.
    pub linker_age: Option<u32>,
}

/// What a PDB file says about itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PdbOwnIdentity {
    guid: [u8; 16],
    information_age: u32,
    linker_age: Option<u32>,
}

impl DiskImageOptions {
    /// The PDB of the image whose `RSDS` record is `pdb`, from the local
    /// stores these options name, or `None` with nothing found.
    ///
    /// The same places as the image search, under the same rules (see the
    /// [module documentation](crate::pdb_store)): the recorded PDB path when
    /// [`recorded_path`](Self::recorded_path) is on, the caller's stores, then
    /// `_NT_SYMBOL_PATH`'s local directories when
    /// [`nt_symbol_path`](Self::nt_symbol_path) is on. A file whose own GUID
    /// and age are not the image's is passed over, never returned. What each
    /// place said is in [`find_pdb_with_diagnostics`](Self::find_pdb_with_diagnostics).
    ///
    /// `Err` only when the record cannot name a file: a PDB name that is
    /// empty, a path, `.` or `..`, or not a name this machine can open.
    pub fn find_pdb(&self, pdb: &PdbInfo) -> anyhow::Result<Option<FoundPdb>> {
        Ok(self.find_pdb_with_diagnostics(pdb)?.0)
    }

    /// [`find_pdb`](Self::find_pdb), with a finding for every place looked
    /// that did not answer: [`PDB_NOT_FOUND`] (Degraded) naming each when
    /// nothing was found, [`PDB_IDENTITY_MISMATCH`] for a file that is another
    /// build's, [`PDB_UNREADABLE`] for one that is not a PDB or is damaged,
    /// and [`PDB_COMPRESSED`] for a `.pd_` in the right place.
    pub fn find_pdb_with_diagnostics(
        &self,
        pdb: &PdbInfo,
    ) -> anyhow::Result<(Option<FoundPdb>, Diagnostics)> {
        let name = pdb_file_name(&pdb.filename).ok_or_else(|| {
            anyhow::anyhow!(
                "the RSDS record's PDB name {:?} names no file",
                pdb.filename
            )
        })?;
        let plan = SearchPlan::of(self);
        let mut diagnostics = Diagnostics::new();
        let mut leading = Vec::new();
        // A record that holds a bare file name (rustc and many release
        // builds ask the linker for `/PDBALTPATH:%_PDB%`) has no recorded
        // path to look at; only the stores can answer it.
        let bare = !pdb.filename.contains(['\\', '/']);
        if plan.use_recorded_path && !bare {
            match openable_recorded_path(&pdb.filename) {
                Ok(path) => leading.push(PathBuf::from(path)),
                Err(_) if plan.allow_any_recorded_path => {
                    leading.push(PathBuf::from(&pdb.filename));
                }
                Err(shape) => diagnostics.push(Refusal::note(
                    name,
                    format!(
                        "the PDB path the linker recorded, {:?}, is not looked at: it is {}",
                        pdb.filename,
                        shape.why()
                    ),
                    RECORDED_PATH_REFUSED,
                )),
            }
        }
        Ok(search(
            pdb,
            name,
            leading,
            &plan.stores,
            &plan.skipped,
            diagnostics,
        ))
    }
}

/// The last component of the recorded PDB path, whichever separator the
/// build machine used, when it is a name a store can hold.
fn pdb_file_name(recorded: &str) -> Option<&str> {
    let name = recorded.rsplit(['\\', '/']).next()?;
    usable_file_name(name).then_some(name)
}

/// The symbol-store directory of `pdb`: the GUID's text form then the age.
pub(crate) fn pdb_store_key(pdb: &PdbInfo) -> String {
    format!("{}{:X}", guid_text(&pdb.guid), pdb.age)
}

/// A GUID in the symbol server's text form: `Data1` `Data2` `Data3` as
/// little-endian integers, then the eight bytes, all upper-case hex.
fn guid_text(g: &[u8; 16]) -> String {
    let data1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let data2 = u16::from_le_bytes([g[4], g[5]]);
    let data3 = u16::from_le_bytes([g[6], g[7]]);
    let mut key = format!("{data1:08X}{data2:04X}{data3:04X}");
    for byte in &g[8..] {
        key.push_str(&format!("{byte:02X}"));
    }
    key
}

/// Every place `name` may sit under `stores`, flat then two-tier per store.
fn candidates(name: &str, key: &str, stores: &[PathBuf]) -> Vec<PathBuf> {
    let prefix: String = name.to_ascii_lowercase().chars().take(2).collect();
    let mut out = Vec::new();
    for store in stores {
        out.push(store.join(name).join(key).join(name));
        if prefix.chars().count() == 2 {
            out.push(store.join(&prefix).join(name).join(key).join(name));
        }
    }
    out
}

/// `name` with its last character replaced by `_`: the compressed file's name.
fn compressed_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .take(name.chars().count().saturating_sub(1))
        .collect();
    out.push('_');
    out
}

fn search(
    pdb: &PdbInfo,
    name: &str,
    leading: Vec<PathBuf>,
    stores: &[PathBuf],
    skipped: &[PathBuf],
    mut diagnostics: Diagnostics,
) -> (Option<FoundPdb>, Diagnostics) {
    let key = pdb_store_key(pdb);
    let mut looked = leading;
    looked.extend(candidates(name, &key, stores));
    let mut passed_over = Vec::new();
    for path in &looked {
        match read_identity(path) {
            Ok(None) => {
                let packed = path.with_file_name(compressed_name(name));
                if packed.is_file() {
                    diagnostics.push(Refusal::degraded(
                        name,
                        format!(
                            "{} holds the PDB compressed (a cabinet); rdex does not expand it, so expand it in place (expand -r) to use it",
                            packed.display()
                        ),
                        PDB_COMPRESSED,
                    ));
                    passed_over.push(format!("{}: compressed", packed.display()));
                } else {
                    passed_over.push(format!("{}: no file", path.display()));
                }
            }
            Ok(Some(own)) => {
                if pdb.matches_pdb_identity(own.guid, own.information_age, own.linker_age) {
                    return (
                        Some(FoundPdb {
                            path: path.clone(),
                            information_age: own.information_age,
                            linker_age: own.linker_age,
                        }),
                        diagnostics,
                    );
                }
                diagnostics.push(Refusal::degraded(
                    name,
                    format!(
                        "{} is another build's PDB: GUID {}, information age {}, linker age {}; the image wants {key}",
                        path.display(),
                        guid_text(&own.guid),
                        own.information_age,
                        own.linker_age.map_or("absent".to_string(), |age| age.to_string()),
                    ),
                    PDB_IDENTITY_MISMATCH,
                ));
                passed_over.push(format!("{}: another build", path.display()));
            }
            Err(why) => {
                diagnostics.push(Refusal::degraded(
                    name,
                    format!("{} is not a readable PDB: {why}", path.display()),
                    PDB_UNREADABLE,
                ));
                passed_over.push(format!("{}: unreadable", path.display()));
            }
        }
    }
    let mut message = format!("no PDB {name} with key {key} in ");
    if looked.is_empty() {
        message.push_str("any store: none was given (DiskImageOptions::store, nt_symbol_path)");
    } else {
        message.push_str(&format!(
            "{} place(s): {}",
            looked.len(),
            passed_over.join("; ")
        ));
    }
    if !skipped.is_empty() {
        message.push_str(&format!(
            "; {} store(s) past the cap not searched",
            skipped.len()
        ));
    }
    diagnostics.push(Refusal::degraded(name, message, PDB_NOT_FOUND));
    (None, diagnostics)
}

/// The identity a PDB file records, or `None` when there is no file at `path`.
fn read_identity(path: &Path) -> Result<Option<PdbOwnIdentity>, String> {
    // As the image search does: only a file is a candidate, so a directory
    // or a device at the place is "no file", not an unreadable PDB.
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Ok(None),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(format!("cannot be probed: {error}")),
    }
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(format!("cannot be opened: {error}")),
    };
    let len = file
        .metadata()
        .map_err(|e| format!("cannot be measured: {e}"))?
        .len();
    msf_identity(&mut file, len).map(Some)
}

/// The identity in an MSF 7.00 file of `len` bytes.
fn msf_identity<R: Read + Seek>(file: &mut R, len: u64) -> Result<PdbOwnIdentity, String> {
    let mut superblock = [0u8; 56];
    read_exact_at(file, 0, &mut superblock, len).map_err(|e| format!("no MSF superblock: {e}"))?;
    if &superblock[..32] != MSF_MAGIC {
        return Err("not an MSF 7.00 file (the magic differs)".to_string());
    }
    let word = |at: usize| u32::from_le_bytes(superblock[at..at + 4].try_into().unwrap());
    let block_size = word(32);
    let num_blocks = word(40);
    let directory_bytes = word(44);
    let block_map_addr = word(52);
    if !matches!(block_size, 512 | 1024 | 2048 | 4096) {
        return Err(format!("block size {block_size} is not one MSF uses"));
    }
    if u64::from(num_blocks) * u64::from(block_size) > len {
        return Err(format!(
            "{num_blocks} blocks of {block_size} bytes run past the file's {len} bytes"
        ));
    }
    // The directory's block list sits in the one block `block_map_addr`
    // names, so the directory is at most a block's worth of block numbers
    // long: 4 MiB at 4 KiB blocks. A larger claim is damage, not a big PDB.
    let directory_blocks = directory_bytes.div_ceil(block_size);
    if u64::from(directory_blocks) * 4 > u64::from(block_size) {
        return Err(format!(
            "a stream directory of {directory_bytes} bytes needs more block numbers than the one map block holds"
        ));
    }
    let msf = Msf {
        block_size,
        num_blocks,
        len,
    };
    // The map fits in one block (checked above), so it fits in the largest
    // block there is.
    let mut block = [0u8; MAX_BLOCK_SIZE];
    let map = &mut block[..directory_blocks as usize * 4];
    msf.read_block_range(file, block_map_addr, map)?;
    let blocks: Vec<u32> = map
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    let directory = msf.read_stream(file, &blocks, directory_bytes)?;
    let streams = parse_directory(&directory, block_size)?;
    let info = streams
        .get(1)
        .filter(|(size, _)| *size >= 28)
        .ok_or("no PDB information stream (stream 1)")?;
    let info = msf.read_stream(file, &info.1, 28)?;
    let information_age = u32::from_le_bytes(info[8..12].try_into().unwrap());
    let guid: [u8; 16] = info[12..28].try_into().unwrap();
    // DBI header: signature (-1), version, age.
    let linker_age = match streams.get(3) {
        Some((size, blocks)) if *size >= 12 => {
            let dbi = msf.read_stream(file, blocks, 12)?;
            (dbi[0..4] == [0xFF; 4]).then(|| u32::from_le_bytes(dbi[8..12].try_into().unwrap()))
        }
        _ => None,
    };
    Ok(PdbOwnIdentity {
        guid,
        information_age,
        linker_age,
    })
}

/// Stream sizes and block lists of the first four streams; the rest are
/// counted for their lengths only.
fn parse_directory(directory: &[u8], block_size: u32) -> Result<Vec<(u32, Vec<u32>)>, String> {
    let take = |at: usize| -> Result<u32, String> {
        directory
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .ok_or_else(|| format!("the stream directory ends at byte {at}"))
    };
    let count = take(0)?;
    if count > MAX_STREAMS {
        return Err(format!("{count} streams is past the {MAX_STREAMS} ceiling"));
    }
    let wanted = count.min(4) as usize;
    let mut sizes = Vec::new();
    for i in 0..wanted {
        sizes.push(take(4 + 4 * i)?);
    }
    // Block lists start after every size; streams 0..wanted come first.
    let mut at = 4 + 4 * count as usize;
    let mut out = Vec::new();
    for size in sizes {
        let n = if size == NIL_STREAM {
            0
        } else {
            size.div_ceil(block_size)
        } as usize;
        let mut blocks = Vec::new();
        for _ in 0..n {
            blocks.push(take(at)?);
            at += 4;
        }
        out.push((if size == NIL_STREAM { 0 } else { size }, blocks));
    }
    Ok(out)
}

struct Msf {
    block_size: u32,
    num_blocks: u32,
    len: u64,
}

impl Msf {
    /// The first `want` bytes of the stream on `blocks`.
    fn read_stream<R: Read + Seek>(
        &self,
        file: &mut R,
        blocks: &[u32],
        want: u32,
    ) -> Result<Vec<u8>, String> {
        let need = want.div_ceil(self.block_size) as usize;
        if blocks.len() < need {
            return Err(format!(
                "a stream of {want} bytes lists only {} blocks",
                blocks.len()
            ));
        }
        // Grown a block at a time as the blocks are read: `want` is a size
        // the file declares.
        let mut out = Vec::new();
        let mut block = [0u8; MAX_BLOCK_SIZE];
        let mut left = want as usize;
        for &number in &blocks[..need] {
            let take = left.min(self.block_size as usize);
            self.read_block_range(file, number, &mut block[..take])?;
            out.extend_from_slice(&block[..take]);
            left -= take;
        }
        Ok(out)
    }

    /// `buf.len()` bytes from block `block` on (a run of whole blocks for the
    /// directory's map, part of one block otherwise).
    fn read_block_range<R: Read + Seek>(
        &self,
        file: &mut R,
        block: u32,
        buf: &mut [u8],
    ) -> Result<(), String> {
        let blocks = (buf.len() as u64).div_ceil(u64::from(self.block_size));
        if block == 0 || u64::from(block) + blocks > u64::from(self.num_blocks) {
            return Err(format!(
                "block {block} is outside the file's {} blocks",
                self.num_blocks
            ));
        }
        read_exact_at(
            file,
            u64::from(block) * u64::from(self.block_size),
            buf,
            self.len,
        )
        .map_err(|e| format!("block {block}: {e}"))
    }
}

fn read_exact_at<R: Read + Seek>(
    file: &mut R,
    at: u64,
    buf: &mut [u8],
    len: u64,
) -> Result<(), String> {
    if at.checked_add(buf.len() as u64).is_none_or(|end| end > len) {
        return Err(format!(
            "{} bytes at {at} run past the file's {len}",
            buf.len()
        ));
    }
    file.seek(SeekFrom::Start(at)).map_err(|e| e.to_string())?;
    file.read_exact(buf).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests;
