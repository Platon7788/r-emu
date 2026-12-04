//! What a program learns and changes about a file or folder through its handle, and
//! how it opens one beside another.

use super::*;

const INSUFFICIENT_BUFFER: u32 = 122;
const MORE_DATA: u32 = 234;

/// `FILE_INFO_BY_HANDLE_CLASS`.
const BASIC: u32 = 0;
const STANDARD: u32 = 1;
const NAME: u32 = 2;
const DISPOSITION: u32 = 4;
const END_OF_FILE: u32 = 6;
const ATTRIBUTE_TAG: u32 = 9;
const ID_BOTH_DIRECTORY: u32 = 10;
const ID_BOTH_DIRECTORY_RESTART: u32 = 11;
const ID: u32 = 18;
const DISPOSITION_EX: u32 = 21;

/// `NtOpenFile`'s options.
const ONLY_FOLDERS: u32 = 1;
const ONLY_FILES: u32 = 0x40;
/// How it is cached and waited for, `FILE_OPEN_FOR_BACKUP_INTENT` and
/// `FILE_OPEN_REPARSE_POINT` change nothing here.
const HARMLESS: u32 = ONLY_FOLDERS | ONLY_FILES | 0x0020_4836;

/// A directory entry's size before its name.
const ENTRY: usize = 104;

impl Disk {
    /// Where `node` is, in upper case; `None` when it was deleted.
    fn place(&self, node: usize) -> Result<Option<Vec<u16>>> {
        probe_work::access(self.paths.len() as u64)?;
        let found = self.paths.iter().find(|(_, own)| **own == node);
        Ok(found.map(|(path, _)| path.clone()))
    }

    /// The path with its letters as they were written.
    fn shown(&self, path: &[u16]) -> String {
        let ends = (0..path.len()).filter(|&at| path[at] == u16::from(b'\\'));
        let parts = ends
            .chain([path.len()])
            .filter_map(|end| self.at(&path[..end]));
        let names: Vec<&str> = parts.map(|node| &self.nodes[node].name[..]).collect();
        names.join("\\")
    }
}

/// An open file's node.
fn node(call: &mut ApiCall<'_>) -> Done<(u32, usize)> {
    let object = own(call)?;
    Ok((object, disk_of(call).open[&object].node))
}

/// `BOOL GetFileInformationByHandleEx(HANDLE, FILE_INFO_BY_HANDLE_CLASS, LPVOID, DWORD)`.
fn get_information_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (class, to, size) = (call.arg_u32(1)?, call.arg(2)?, call.arg_u32(3)? as usize);
        let (object, number) = node(call)?;
        if let ID_BOTH_DIRECTORY | ID_BOTH_DIRECTORY_RESTART = class {
            return list(call, object, class == ID_BOTH_DIRECTORY_RESTART);
        }
        let disk = disk_of(call);
        let node = &disk.nodes[number];
        let mut bytes = Vec::new();
        let mut add = |values: &[u64]| bytes.extend(values.iter().flat_map(|v| v.to_le_bytes()));
        match class {
            BASIC => {
                add(&node.times);
                add(&[node.times[2], shown(node.attributes).into()]);
            }
            STANDARD => {
                let folder = u64::from(node.data.is_none());
                let room = node.size().next_multiple_of(4096);
                let dying = u64::from(disk.open[&object].delete_on_close);
                let links = u64::from(disk.links(number));
                add(&[room, node.size(), links | dying << 32 | folder << 40]);
            }
            ATTRIBUTE_TAG => add(&[shown(node.attributes).into()]),
            ID => add(&[SERIAL.into(), number as u64 + 1, 0]),
            NAME => {
                let path = disk.place(number)?.ok_or(Failure::Code(ACCESS_DENIED))?;
                // Without the drive.
                let name = encode(&disk.shown(&path)[2..], true);
                let name = if name.is_empty() {
                    encode("\\", true)
                } else {
                    name
                };
                bytes.extend((name.len() as u32).to_le_bytes());
                bytes.extend(name);
            }
            _ => {
                let error = call.fail(format!("class {class} of it is not modelled"));
                return Err(error.into());
            }
        }
        let fits = bytes.len() <= size;
        if !fits && (class != NAME || size < 8) {
            return Err(Failure::Code(BAD_LENGTH));
        }
        probe_work::write(call.engine(), to, &bytes[..bytes.len().min(size)])?;
        if !fits {
            return Err(Failure::Code(MORE_DATA));
        }
        Ok(1)
    })
}

/// Fill the program's buffer with what is in its folder, from where the last call
/// ended or from the start.
fn list(call: &mut ApiCall<'_>, object: u32, restart: bool) -> Done<u64> {
    let (to, size) = (call.arg(2)?, call.arg_u32(3)? as usize);
    if size < ENTRY + 8 {
        return Err(Failure::Code(BAD_LENGTH));
    }
    let disk = disk_of(call);
    let node = disk.open[&object].node;
    if disk.nodes[node].data.is_some() {
        return Err(Failure::Code(INVALID_PARAMETER));
    }
    if restart || !disk.finds.contains_key(&object) {
        let folder = disk.place(node)?.ok_or(Failure::Code(ACCESS_DENIED))?;
        let find = Find {
            last: inside(&folder),
            folder,
            pattern: pattern("*"),
            dots: 0,
        };
        disk.finds.insert(object, find);
    }
    let mut bytes: Vec<u8> = Vec::new();
    let mut last = 0;
    loop {
        let mut find = disk.finds[&object].clone();
        let (name, number) = match found(disk, &mut find) {
            Ok(found) => found,
            Err(Failure::Code(NO_MORE_FILES)) if !bytes.is_empty() => break,
            Err(error) => return Err(error),
        };
        let name = encode(&name, true);
        let start = bytes.len().next_multiple_of(8);
        if start + ENTRY + name.len() > size {
            if bytes.is_empty() {
                return Err(Failure::Code(MORE_DATA));
            }
            break;
        }
        bytes.extend(&[0; 8][..start - bytes.len()]);
        if start != 0 {
            let next = (start - last) as u32;
            bytes[last..last + 4].copy_from_slice(&next.to_le_bytes());
        }
        last = start;
        let node = &disk.nodes[number];
        let room = node.size().next_multiple_of(4096);
        let [made, read, written] = node.times;
        for value in [0, made, read, written, written, node.size(), room] {
            bytes.extend(value.to_le_bytes());
        }
        bytes.extend(shown(node.attributes).to_le_bytes());
        bytes.extend((name.len() as u32).to_le_bytes());
        // No extended attributes and no short name.
        bytes.extend([0; 32]);
        bytes.extend((number as u64 + 1).to_le_bytes());
        bytes.extend(name);
        disk.finds.insert(object, find);
    }
    // NTFS passes `..` over when it did not fit in the first call.
    if let Some(find) = disk.finds.get_mut(&object) {
        find.dots = 2;
    }
    probe_work::write(call.engine(), to, &bytes)?;
    Ok(1)
}

/// `BOOL SetFileInformationByHandle(HANDLE, FILE_INFO_BY_HANDLE_CLASS, LPVOID, DWORD)`.
fn set_information(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (class, from, size) = (call.arg_u32(1)?, call.arg(2)?, call.arg_u32(3)? as usize);
        let (object, number) = node(call)?;
        let wanted = match class {
            BASIC => 40,
            DISPOSITION => 1,
            END_OF_FILE => 8,
            DISPOSITION_EX => 4,
            _ => {
                let error = call.fail(format!("class {class} of it is not modelled"));
                return Err(error.into());
            }
        };
        if size < wanted {
            return Err(Failure::Code(BAD_LENGTH));
        }
        let mut bytes = [0; 40];
        probe_work::read(call.engine(), from, &mut bytes[..wanted])?;
        let word = |n: usize| u64::from_le_bytes(*bytes[8 * n..].first_chunk().expect("in it"));
        let open = disk_of(call).open[&object];
        match class {
            BASIC => {
                set_times(call, object, [word(0), word(1), word(2)])?;
                let node = &mut disk_of(call).nodes[number];
                let attributes = word(4) as u32 & 0x3127;
                if word(4) as u32 != 0 {
                    node.attributes = attributes | node.attributes & FOLDER;
                }
            }
            END_OF_FILE => set_length(call, object, word(0))?,
            _ => {
                if open.access & DELETE == 0 {
                    return Err(Failure::Code(ACCESS_DENIED));
                }
                let ignores_read_only = class == DISPOSITION_EX && bytes[0] & 0x10 != 0;
                let disk = disk_of(call);
                let delete = bytes[0] & 1 != 0;
                if delete && disk.nodes[number].attributes & READ_ONLY != 0 && !ignores_read_only {
                    return Err(Failure::Code(ACCESS_DENIED));
                }
                if delete
                    && let Some(place) = disk.place(number)?
                    && next_in(&disk.paths, &place, &inside(&place))?.is_some()
                {
                    return Err(Failure::Code(DIR_NOT_EMPTY));
                }
                let open = disk.open.get_mut(&object).expect("it is open");
                open.delete_on_close = delete;
            }
        }
        Ok(1)
    })
}

/// Set when a file was made, read and written; 0 and -1 leave one as it is.
fn set_times(call: &mut ApiCall<'_>, object: u32, times: [u64; 3]) -> Done<()> {
    let disk = disk_of(call);
    let open = disk.open[&object];
    if open.access & (WRITE | TIMES) == 0 {
        return Err(Failure::Code(ACCESS_DENIED));
    }
    for (own, new) in disk.nodes[open.node].times.iter_mut().zip(times) {
        if new != 0 && new != u64::MAX {
            *own = new;
        }
    }
    Ok(())
}

/// `BOOL SetFileTime(HANDLE, const FILETIME *made, … *read, … *written)`.
fn set_file_time(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (object, _) = node(call)?;
        let mut times = [0; 3];
        for (n, time) in times.iter_mut().enumerate() {
            let from = call.arg(n + 1)?;
            let mut bytes = [0; 8];
            if from != 0 {
                probe_work::read(call.engine(), from, &mut bytes)?;
            }
            *time = u64::from_le_bytes(bytes);
        }
        set_times(call, object, times)?;
        Ok(1)
    })
}

/// `BOOL GetFileTime(HANDLE, LPFILETIME made, … read, … written)`.
fn get_file_time(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (_, number) = node(call)?;
        let times = disk_of(call).nodes[number].times;
        for (n, time) in times.into_iter().enumerate() {
            let to = call.arg(n + 1)?;
            if to != 0 {
                probe_work::write(call.engine(), to, &time.to_le_bytes())?;
            }
        }
        Ok(1)
    })
}

/// `DWORD GetFinalPathNameByHandle(HANDLE, LPTSTR, DWORD, DWORD flags)`.
fn final_path(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (to, size, flags) = (call.arg(1)?, call.arg_u32(2)?, call.arg_u32(3)?);
        let (_, number) = node(call)?;
        let disk = disk_of(call);
        let path = disk.place(number)?.ok_or(Failure::Code(ACCESS_DENIED))?;
        let mut path = disk.shown(&path);
        if path.len() == 2 {
            path.push('\\');
        }
        // Normalized or as it was opened is the same here.
        let path = match flags & !8 {
            0 => format!("{VERBATIM}{path}"),
            4 => path[2..].to_string(),
            _ => {
                let error = call.fail(format!("flags {flags:#x} are not modelled"));
                return Err(error.into());
            }
        };
        let length = give(call, &path, to, size, wide)?;
        if length > u64::from(size) {
            call.set_last_error(INSUFFICIENT_BUFFER)?;
        }
        Ok(length)
    })
}

/// `NTSTATUS NtOpenFile(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
/// ULONG share, ULONG options)`.
fn nt_open_file(call: &mut ApiCall<'_>) -> Result<u64> {
    let (handle, asked, object) = (call.arg(0)?, call.arg_u32(1)?, call.arg(2)?);
    let (status, share, options) = (call.arg(3)?, call.arg_u32(4)? & 7, call.arg_u32(5)?);
    if options & !HARMLESS != 0 {
        return Err(call.fail(format!("options {options:#x} are not modelled")));
    }
    let width = call.teb_layout().pointer_bytes();
    let root = call.read_pointer(object + width)?;
    let text = call.read_pointer(object + 2 * width)?;
    let mut length = [0; 2];
    probe_work::read(call.engine(), text, &mut length)?;
    let buffer = call.read_pointer(text + width)?;
    let mut name = vec![0; usize::from(u16::from_le_bytes(length))];
    probe_work::read(call.engine(), buffer, &mut name)?;
    let name = name.as_chunks::<2>().0.iter();
    let name: Vec<u16> = name.map(|unit| u16::from_le_bytes(*unit)).collect();
    let Ok(name) = String::from_utf16(&name) else {
        return Err(call.fail("a name with a lone surrogate is not modelled"));
    };
    let opened = (|| {
        let path = if root == 0 {
            match name.strip_prefix(r"\??\") {
                Some(path) => path.to_string(),
                None => return Err(call.fail(format!("{name:?} is not modelled")).into()),
            }
        } else {
            let root = call.handle(root);
            let object = super::opened(call, root).ok_or(Failure::Code(INVALID_HANDLE))?;
            let disk = disk_of(call);
            let folder = disk.place(disk.open[&object].node)?;
            let folder = disk.shown(&folder.ok_or(Failure::Code(NOT_FOUND))?);
            match &name[..] {
                "" => folder,
                name => format!("{folder}\\{name}"),
            }
        };
        let path = look(call, &format!("{VERBATIM}{path}"))?;
        let disk = disk_of(call);
        let is_file = disk.nodes[path.node(disk)?].data.is_some();
        if options & ONLY_FILES != 0 && !is_file {
            return Err(Failure::Code(IS_A_FOLDER));
        }
        if options & ONLY_FOLDERS != 0 && is_file {
            return Err(Failure::Code(NOT_A_FOLDER));
        }
        open_path(call, path, asked, share, 3, BACKUP_SEMANTICS)
    })();
    let (opened, code) = match opened {
        Ok(opened) => (opened, 0),
        Err(Failure::Code(code)) => (0, status_of(code)),
        Err(Failure::Stop(error)) => return Err(error),
    };
    if code == 0 {
        call.write_pointer(handle, opened)?;
        call.write_pointer(status, 0)?;
        call.write_pointer(status + width, 1)?;
    }
    Ok(code.into())
}

pub(in crate::winapi::world) const PAIRS: &[Row] = pairs! {
    "GetFinalPathNameByHandleA" "GetFinalPathNameByHandleW" 4 final_path;
};

pub(in crate::winapi::world) const ROWS: &[Row] = &[
    (
        "GetFileInformationByHandleEx",
        ShimAbi::stdcall(4),
        get_information_ex,
    ),
    (
        "SetFileInformationByHandle",
        ShimAbi::stdcall(4),
        set_information,
    ),
    ("SetFileTime", ShimAbi::stdcall(4), set_file_time),
    ("GetFileTime", ShimAbi::stdcall(4), get_file_time),
    ("NtOpenFile", ShimAbi::stdcall(6), nt_open_file),
];
