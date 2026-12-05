//! Files as programs ask `ntdll` for them.

use super::by_handle::{self, about, change};
use super::*;
use crate::winapi::counted;
use crate::winapi::record::Record;

/// The options of `NtCreateFile` and `NtOpenFile`.
const ONLY_FOLDERS: u32 = 1;
const ONLY_FILES: u32 = 0x40;
const DELETE_ON_CLOSE: u32 = 0x1000;
/// How it is cached and waited for, `FILE_OPEN_FOR_BACKUP_INTENT` and
/// `FILE_OPEN_REPARSE_POINT` change nothing here.
const HARMLESS: u32 = ONLY_FOLDERS | ONLY_FILES | DELETE_ON_CLOSE | 0x0020_4836;

/// Run `body`; its failure is the answer, as a status.
pub(super) fn native(
    call: &mut ApiCall<'_>,
    body: impl FnOnce(&mut ApiCall<'_>) -> Done<u64>,
) -> Result<u64> {
    world_of(call);
    match body(call) {
        Ok(status) => Ok(status),
        Err(Failure::Code(code)) => Ok(status_of(code).into()),
        Err(Failure::Stop(error)) => Err(error),
    }
}

/// The path that the `OBJECT_ATTRIBUTES` at argument `index` name.
fn named(call: &mut ApiCall<'_>, index: usize) -> Done<Path> {
    let at = call.arg(index)?;
    let (root, name) = counted::object(call, at)?;
    let path = if root == 0 {
        match (
            name.strip_prefix(r"\??\"),
            name.strip_prefix(r"\SystemRoot\"),
        ) {
            (Some(path), _) => path.to_string(),
            (_, Some(path)) => format!(r"C:\Windows\{path}"),
            _ => return Err(call.fail(format!("{name:?} is not modelled")).into()),
        }
    } else {
        let root = call.handle(root);
        let object = opened(call, root).ok_or(Failure::Code(INVALID_HANDLE))?;
        let disk = disk_of(call);
        let folder = disk.place(disk.open[&object].node)?;
        let folder = disk.shown(&folder.ok_or(Failure::Code(NOT_FOUND))?);
        match &name[..] {
            "" => folder,
            name if name.starts_with('\\') => return Err(Failure::Code(INVALID_PARAMETER)),
            name => format!(r"{folder}\{name}"),
        }
    };
    look(call, &format!("{VERBATIM}{path}"))
}

/// Tell an `IO_STATUS_BLOCK` of a success.
fn tell(call: &mut ApiCall<'_>, block: u64, information: u64) -> Result<()> {
    let width = call.teb_layout().pointer_bytes();
    call.write_pointer(block, 0)?;
    call.write_pointer(block + width, information)
}

/// The file that the first arguments name, opened `how` the system calls it.
fn open(call: &mut ApiCall<'_>, how: u32, share: u32, options: u32) -> Result<u64> {
    if options & !HARMLESS != 0 {
        return Err(call.fail(format!("options {options:#x} are not modelled")));
    }
    native(call, |call| {
        let (to, asked, block) = (call.arg(0)?, call.arg_u32(1)?, call.arg(3)?);
        let mut path = named(call, 2)?;
        let time = now(call);
        let disk = disk_of(call);
        let existed = path.node.is_some();
        let is_file = path.node.map(|node| disk.nodes[node].data.is_some());
        if options & ONLY_FILES != 0 && is_file == Some(false) {
            return Err(Failure::Code(IS_A_FOLDER));
        }
        if options & ONLY_FOLDERS != 0 && is_file == Some(true) {
            return Err(Failure::Code(NOT_A_FOLDER));
        }
        // What `CreateFile` calls it, and what came of it.
        let (mut how, did) = match how {
            0 => (2, if existed { 0 } else { 2 }),
            1 => (3, 1),
            2 => (1, 2),
            3 => (4, if existed { 1 } else { 2 }),
            4 => (5, 3),
            5 => (2, if existed { 3 } else { 2 }),
            _ => return Err(Failure::Code(INVALID_PARAMETER)),
        };
        if options & ONLY_FOLDERS != 0 && !existed && ![3, 5].contains(&how) {
            path.free(disk)?;
            path.node = Some(disk.create(&path.full, None, 0, time));
            how = 3;
        }
        let deletes = match options & DELETE_ON_CLOSE {
            0 => 0,
            _ => DELETE_WHEN_CLOSED,
        };
        let opened = open_path(
            call,
            path,
            asked,
            share & 7,
            how,
            BACKUP_SEMANTICS | deletes,
        )?;
        call.write_pointer(to, opened)?;
        tell(call, block, did)?;
        Ok(0)
    })
}

/// `NTSTATUS NtCreateFile(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
/// PLARGE_INTEGER room, ULONG attributes, ULONG share, ULONG how, ULONG options, PVOID
/// extended, ULONG)`.
fn create(call: &mut ApiCall<'_>) -> Result<u64> {
    let (share, how, options) = (call.arg_u32(6)?, call.arg_u32(7)?, call.arg_u32(8)?);
    let attributes = call.arg_u32(5)?;
    if attributes & !0xA0 != 0 || call.arg_u32(10)? != 0 {
        return Err(call.fail("a new file's attributes are not modelled"));
    }
    open(call, how, share, options)
}

/// `NTSTATUS NtOpenFile(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
/// ULONG share, ULONG options)`.
fn open_file(call: &mut ApiCall<'_>) -> Result<u64> {
    let (share, options) = (call.arg_u32(4)?, call.arg_u32(5)?);
    open(call, 1, share, options)
}

/// `FILE_NETWORK_OPEN_INFORMATION` and, without the sizes, `FILE_BASIC_INFORMATION`.
fn attributes(node: &Node, sizes: bool) -> Vec<u8> {
    let [made, read, written] = node.times;
    let mut values = vec![made, read, written, written];
    if sizes {
        values.extend([node.size().next_multiple_of(BLOCK as u64), node.size()]);
    }
    values.push(shown(node.attributes).into());
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

/// `NTSTATUS NtQueryInformationFile(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG,
/// FILE_INFORMATION_CLASS)`.
fn query(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let (block, to, size) = (call.arg(1)?, call.arg(2)?, call.arg_u32(3)? as usize);
        let class = call.arg_u32(4)?;
        let object = own(call)?;
        let disk = disk_of(call);
        let open = disk.open[&object];
        let bytes = match class {
            4 => about(call, object, by_handle::BASIC)?,
            5 => about(call, object, by_handle::STANDARD)?,
            9 => about(call, object, by_handle::NAME)?,
            35 => about(call, object, by_handle::ATTRIBUTE_TAG)?,
            6 => (open.node as u64 + 1).to_le_bytes().to_vec(),
            // No extended attributes.
            7 => vec![0; 4],
            14 => open.at.to_le_bytes().to_vec(),
            34 => attributes(&disk.nodes[open.node], true),
            _ => {
                let error = call.fail(format!("class {class} of a file is not modelled"));
                return Err(error.into());
            }
        };
        let fits = bytes.len() <= size;
        if !fits && (class != 9 || size < 8) {
            return Err(Failure::Code(BAD_LENGTH));
        }
        let given = bytes.len().min(size);
        probe_work::write(call.engine(), to, &bytes[..given])?;
        tell(call, block, given as u64)?;
        Ok(if fits { 0 } else { 0x8000_0005 })
    })
}

/// `NTSTATUS NtSetInformationFile(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG,
/// FILE_INFORMATION_CLASS)`.
fn set(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let (block, from, size) = (call.arg(1)?, call.arg(2)?, call.arg_u32(3)?);
        let object = own(call)?;
        match call.arg_u32(4)? {
            4 => change(call, by_handle::BASIC, from, size)?,
            13 => change(call, by_handle::DISPOSITION, from, size)?,
            20 => change(call, by_handle::END_OF_FILE, from, size)?,
            64 => change(call, by_handle::DISPOSITION_EX, from, size)?,
            14 if size < 8 => return Err(Failure::Code(BAD_LENGTH)),
            14 => {
                let mut place = [0; 8];
                probe_work::read(call.engine_ref(), from, &mut place)?;
                let open = disk_of(call).open.get_mut(&object).expect("it is open");
                open.at = u64::from_le_bytes(place);
            }
            class => {
                let error = call.fail(format!("class {class} of a file is not modelled"));
                return Err(error.into());
            }
        }
        tell(call, block, 0)?;
        Ok(0)
    })
}

/// `NTSTATUS NtQueryAttributesFile(POBJECT_ATTRIBUTES, PFILE_BASIC_INFORMATION)`;
/// `NtQueryFullAttributesFile` tells the sizes too.
fn query_by_name(call: &mut ApiCall<'_>, sizes: bool) -> Result<u64> {
    native(call, |call| {
        let to = call.arg(1)?;
        let path = named(call, 0)?;
        let disk = disk_of(call);
        let node = path.node(disk)?;
        let bytes = attributes(&disk.nodes[node], sizes);
        probe_work::write(call.engine(), to, &bytes)?;
        Ok(0)
    })
}

/// `NTSTATUS NtFlushBuffersFile(HANDLE, PIO_STATUS_BLOCK)`.
fn flush(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let block = call.arg(1)?;
        own(call)?;
        tell(call, block, 0)?;
        Ok(0)
    })
}

/// `BOOLEAN RtlDosPathNameToNtPathName_U(PCWSTR, PUNICODE_STRING, PWSTR *last, PVOID
/// relative)`.
fn system_path(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, last, relative) = (call.arg(1)?, call.arg(2)?, call.arg(3)?);
    let asked = text(call, 0, true)?;
    let Ok((mut path, folder)) = disk_of(call).spelled(&asked, true) else {
        return Err(call.fail(format!("{asked:?} is not modelled")));
    };
    if folder || path.len() == 2 {
        path.push('\\');
    }
    let path = format!(r"\??\{path}");
    if counted::allocate(call, to, &path)? != 0 {
        return Ok(0);
    }
    if last != 0 {
        let width = call.teb_layout().pointer_bytes();
        let at = call.read_pointer(to + width)?;
        let name = last_part(&path);
        let start = encode(&path[..path.len() - name.len()], true).len() as u64;
        call.write_pointer(last, if name.is_empty() { 0 } else { at + start })?;
    }
    if relative != 0 {
        // Nothing is below a folder of its own: the path is a whole one.
        let mut record = Record::new(&call.teb_layout());
        record.pointers(&[0; 4]);
        probe_work::write(call.engine(), relative, &record.bytes)?;
    }
    Ok(1)
}

pub(in crate::winapi::world) const ROWS: &[Row] = &[
    ("NtCreateFile", ShimAbi::stdcall(11), create),
    ("NtOpenFile", ShimAbi::stdcall(6), open_file),
    ("NtQueryInformationFile", ShimAbi::stdcall(5), query),
    ("NtSetInformationFile", ShimAbi::stdcall(5), set),
    ("NtQueryAttributesFile", ShimAbi::stdcall(2), |call| {
        query_by_name(call, false)
    }),
    ("NtQueryFullAttributesFile", ShimAbi::stdcall(2), |call| {
        query_by_name(call, true)
    }),
    ("NtDeleteFile", ShimAbi::stdcall(1), |call| {
        native(call, |call| {
            let path = named(call, 0)?;
            remove(call, &path)?;
            Ok(0)
        })
    }),
    ("NtFlushBuffersFile", ShimAbi::stdcall(2), flush),
    (
        "RtlDosPathNameToNtPathName_U",
        ShimAbi::stdcall(4),
        system_path,
    ),
];
