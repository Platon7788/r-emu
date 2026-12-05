//! Files in memory. A view is a copy of its part of the file; what the program
//! writes there is in the file whenever someone looks. Two views of the same bytes,
//! one of them written, would need shared pages and end the run by name.

use super::native::native;
use super::*;
use crate::process_trait::ModuleInfo;
use crate::winapi::counted;
use crate::winapi::probe_trail::read_any;
use crate::winapi::virtual_memory::{map_view, protect_view, unmap_view};
use crate::winapi::world::processes::process_of;
use crate::winapi::world::{injection, transfers};

const MAPPED_ALIGNMENT: u32 = 1132;
const INVALID_ADDRESS: u32 = 487;
const NOT_ENOUGH_MEMORY: u32 = 8;
const FILE_INVALID: u32 = 1006;
/// `ERROR_USER_MAPPED_FILE`.
pub(super) const IS_MAPPED: u32 = 1224;

/// `SEC_COMMIT`, which is the default, and `SEC_IMAGE`.
const COMMIT: u32 = 0x0800_0000;
const IMAGE: u32 = 0x0100_0000;

const NO_ROOM: u64 = 0xC000_0018;
const NOT_MAPPED: u64 = 0xC000_0019;
const INVALID_EXTENT: u64 = 0xC000_001F;
const INVALID_PROTECTION: u64 = 0xC000_0045;
const OTHER_PROTECTION: u64 = 0xC000_004E;
const INVALID_SIZE: u64 = 0xC000_00F2;
const INVALID_KIND: u64 = 0xC000_00F4;
const NO_IMAGE: u64 = 0xC000_012F;
const MISALIGNED: u64 = 0xC000_0220;

const NO_ACCESS: u32 = 1;
const READ_ONLY_PAGES: u32 = 2;
const WRITTEN: u32 = 4;
const COPIED: u32 = 8;
/// What turns a protection into the one that can be executed too.
const RUN: u32 = 4;

#[derive(Clone, Copy)]
struct Section {
    node: usize,
    protect: u32,
    size: u64,
}

#[derive(Clone, Copy)]
struct View {
    node: usize,
    offset: u64,
    size: u64,
    /// What is written to it goes to the file.
    shared: bool,
}

#[derive(Clone, Default)]
pub(super) struct Mapped {
    sections: BTreeMap<u32, Section>,
    names: BTreeMap<String, u32>,
    /// By where they are.
    views: BTreeMap<u64, View>,
    /// Those in other processes, by the process and where they are.
    given: BTreeMap<(usize, u64), View>,
}

impl Mapped {
    pub fn closed(&mut self, object: u32) {
        if self.sections.remove(&object).is_some() {
            self.names.retain(|_, own| *own != object);
        }
    }

    /// Whether a file cannot get shorter.
    pub fn holds(&self, node: usize) -> bool {
        self.sections.values().any(|section| section.node == node)
            || self.views.values().any(|view| view.node == node)
    }

    /// The view that has `address`.
    fn at(&self, address: u64) -> Option<(u64, View)> {
        let (base, view) = self.views.range(..=address).next_back()?;
        let pages = view.size.next_multiple_of(BLOCK as u64);
        (address - base < pages).then_some((*base, *view))
    }

    /// The views of a file that are written to it.
    fn shared(&self, node: usize) -> Vec<(u64, View)> {
        let views = self.views.iter().map(|(at, view)| (*at, *view));
        let shared = views.filter(|(_, view)| view.shared && view.node == node);
        shared.collect()
    }
}

/// Put what was written to a view into its file.
fn keep(node: &mut Node, view: View, bytes: &[u8]) -> bool {
    let data = node.data.as_mut();
    let Some(data) = data.and_then(|data| data.get_mut(view.offset as usize..)) else {
        return false;
    };
    let count = data.len().min(bytes.len());
    let written = data[..count] != bytes[..count];
    if written {
        data[..count].copy_from_slice(&bytes[..count]);
        node.changed = true;
    }
    written
}

/// Bring a file up to date with what the program wrote to its views.
pub(super) fn settle(call: &mut ApiCall<'_>, node: usize) -> Result<()> {
    for (at, view) in disk_of(call).mapped.shared(node) {
        let time = now(call);
        let mut bytes = vec![0; view.size as usize];
        // The program may have made it unreadable.
        probe_work::access(view.size / 16)?;
        read_any(&call.engine_ref().memory, at, &mut bytes);
        let node = &mut disk_of(call).nodes[node];
        if keep(node, view, &bytes) {
            node.times[2] = time;
        }
    }
    Ok(())
}

impl Disk {
    /// [`settle`] for every file, when the run is over.
    #[cfg(feature = "emulate")]
    pub fn settle(&mut self, read: impl Fn(u64, &mut [u8])) {
        for (at, view) in self.mapped.views.iter().filter(|(_, view)| view.shared) {
            let mut bytes = vec![0; view.size as usize];
            read(*at, &mut bytes);
            keep(&mut self.nodes[view.node], *view, &bytes);
        }
    }

    /// The views in other processes: the process, where they are and what is in them.
    #[cfg(feature = "emulate")]
    pub fn given(&self) -> impl Iterator<Item = (usize, u64, &[u8])> {
        let given = self.mapped.given.iter();
        given.map(|((n, base), view)| (*n, *base, self.nodes[view.node].part(*view)))
    }
}

/// An error when a file that is in memory would be written by its handle.
pub(super) fn unmapped(call: &mut ApiCall<'_>, node: usize) -> Result<()> {
    if disk_of(call).mapped.views.values().any(|v| v.node == node) {
        return Err(call.fail("writing a file that is in memory is not modelled"));
    }
    Ok(())
}

/// What a section is called; `Local\` is where names are anyway.
fn name(call: &mut ApiCall<'_>, index: usize, wide: bool) -> Result<Option<String>> {
    let at = call.arg(index)?;
    if at == 0 {
        return Ok(None);
    }
    let name = text(call, index, wide)?;
    let name = name.strip_prefix("Local\\").unwrap_or(&name).to_string();
    Ok(Some(name).filter(|name| !name.is_empty()))
}

/// One more handle of the section with a name.
fn named(call: &mut ApiCall<'_>, name: &str) -> Done<Option<u64>> {
    let Some(object) = disk_of(call).mapped.names.get(name).copied() else {
        return Ok(None);
    };
    let handle = call.state_mut().objects.issue_again(object);
    let full = || call.fail("the handle table is full");
    Ok(Some(handle.ok_or_else(full)?))
}

/// `HANDLE CreateFileMapping(HANDLE, LPSECURITY_ATTRIBUTES, DWORD protect, DWORD high,
/// DWORD low, LPCTSTR name)`.
fn create(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (file, protect) = (call.arg_handle(0)?, call.arg_u32(2)?);
        let asked = u64::from(call.arg_u32(3)?) << 32 | u64::from(call.arg_u32(4)?);
        let name = name(call, 5, wide)?;
        let kind = protect & !0xFFFF;
        if kind & !COMMIT != 0 {
            let error = call.fail(format!("a mapping of kind {kind:#x} is not modelled"));
            return Err(error.into());
        }
        let protect = protect & 0xFFFF;
        let runs = matches!(protect, 0x20 | 0x40 | 0x80);
        if !runs && !matches!(protect, READ_ONLY_PAGES | WRITTEN | COPIED) {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        if let Some(name) = &name
            && let Some(handle) = named(call, name)?
        {
            call.set_last_error(ALREADY_EXISTS)?;
            return Ok(handle);
        }
        let handle = section(call, file, protect, asked, name)?;
        call.set_last_error(0)?;
        Ok(handle)
    })
}

/// A section of `asked` bytes of a file or of none, with a handle.
fn section(
    call: &mut ApiCall<'_>,
    file: u64,
    protect: u32,
    asked: u64,
    name: Option<String>,
) -> Done<u64> {
    let runs = matches!(protect, 0x20 | 0x40 | 0x80);
    let written = matches!(protect, WRITTEN | 0x40);
    let section = if file == INVALID_HANDLE_VALUE {
        if asked == 0 {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        grow(call, asked)?;
        let time = now(call);
        let disk = disk_of(call);
        disk.nodes.push(Node {
            name: String::new(),
            data: Some(vec![0; asked as usize]),
            attributes: 0,
            times: [time; 3],
            changed: false,
            closed: false,
        });
        Section {
            node: disk.nodes.len() - 1,
            protect,
            size: asked,
        }
    } else {
        let object = opened(call, file).ok_or(Failure::Code(INVALID_HANDLE))?;
        let open = disk_of(call).open[&object];
        let needed = [(READ, true), (WRITE, written), (EXECUTE, runs)];
        if needed.iter().any(|(bit, on)| *on && open.access & bit == 0) {
            return Err(Failure::Code(ACCESS_DENIED));
        }
        let size = disk_of(call).nodes[open.node].size();
        if asked > size {
            if !written {
                return Err(Failure::Code(NOT_ENOUGH_MEMORY));
            }
            set_length(call, object, asked)?;
        }
        let size = if asked == 0 { size } else { asked };
        if size == 0 {
            return Err(Failure::Code(FILE_INVALID));
        }
        Section {
            node: open.node,
            protect,
            size,
        }
    };
    let (handle, object) = issue(call, "Section")?;
    let mapped = &mut disk_of(call).mapped;
    mapped.sections.insert(object, section);
    mapped.names.extend(name.map(|name| (name, object)));
    Ok(handle)
}

/// `HANDLE OpenFileMapping(DWORD access, BOOL inherit, LPCTSTR name)`.
fn open(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let name = name(call, 2, wide)?;
        let name = name.ok_or(Failure::Code(INVALID_PARAMETER))?;
        named(call, &name)?.ok_or(Failure::Code(NOT_FOUND))
    })
}

fn view(call: &mut ApiCall<'_>, address: u64) -> Result<u64> {
    answer(call, 0, |call| {
        let (handle, access) = (call.arg_handle(0)?, call.arg_u32(1)?);
        let offset = u64::from(call.arg_u32(2)?) << 32 | u64::from(call.arg_u32(3)?);
        let asked = call.arg(4)?;
        let section = section_of(call, handle)?;
        let (writes, runs) = (access & 2 != 0, access & 0x20 != 0);
        let mut protect = match access {
            _ if writes => WRITTEN,
            _ if access & 1 != 0 => COPIED,
            _ if access & 4 != 0 => READ_ONLY_PAGES,
            _ => NO_ACCESS,
        };
        let refused =
            writes && !matches!(section.protect, WRITTEN | 0x40) || runs && section.protect < 0x20;
        if refused {
            return Err(Failure::Code(ACCESS_DENIED));
        }
        if runs && protect != NO_ACCESS {
            protect <<= RUN;
        }
        show(call, section, (address, asked), offset, protect)
    })
}

fn section_of(call: &mut ApiCall<'_>, handle: u64) -> Done<Section> {
    let object = call.state().objects.foreign_object(handle);
    let sections = &disk_of(call).mapped.sections;
    let section = object.and_then(|object| sections.get(&object));
    Ok(*section.ok_or(Failure::Code(INVALID_HANDLE))?)
}

/// How many bytes a view of `section` has: whole pages.
fn extent(section: Section, (address, asked): (u64, u64), offset: u64) -> Done<u64> {
    let pages = section.size.next_multiple_of(BLOCK as u64);
    if !(offset | address).is_multiple_of(0x1_0000) {
        return Err(Failure::Code(MAPPED_ALIGNMENT));
    }
    if offset >= section.size || asked > pages - offset {
        return Err(Failure::Code(ACCESS_DENIED));
    }
    let size = if asked == 0 { pages - offset } else { asked };
    Ok(size.next_multiple_of(BLOCK as u64))
}

/// Put a part of `section` into memory, and say where. 0 when there is no room.
fn show(
    call: &mut ApiCall<'_>,
    section: Section,
    (address, asked): (u64, u64),
    offset: u64,
    protect: u32,
) -> Done<u64> {
    let size = extent(section, (address, asked), offset)?;
    let writes = matches!(protect, WRITTEN | 0x40);
    let view = View {
        node: section.node,
        offset,
        size,
        shared: writes,
    };
    let others = disk_of(call).mapped.views.values();
    let meets = |other: &View| {
        other.node == view.node
            && (other.shared || view.shared)
            && other.offset < offset + size
            && offset < other.offset + other.size
    };
    if others.clone().any(meets) {
        let error = "two views of the same bytes, one of them written, are not modelled";
        return Err(call.fail(error).into());
    }
    let base = map_view(call, address, size, protect)?;
    if base == 0 {
        // It said why.
        return Ok(0);
    }
    let mut chunk = [0; BLOCK];
    for done in (0..size).step_by(BLOCK) {
        let data = disk_of(call).nodes[view.node].data.as_deref();
        let data = data.and_then(|data| data.get((offset + done) as usize..));
        let data = data.unwrap_or_default();
        let count = data.len().min(BLOCK);
        chunk[..count].copy_from_slice(&data[..count]);
        probe_work::write(call.engine(), base + done, &chunk[..count])?;
    }
    protect_view(call, base, size, protect)?;
    disk_of(call).mapped.views.insert(base, view);
    Ok(base)
}

/// `LPVOID MapViewOfFile(HANDLE, DWORD access, DWORD high, DWORD low, SIZE_T)`.
fn map(call: &mut ApiCall<'_>) -> Result<u64> {
    view(call, 0)
}

/// `LPVOID MapViewOfFileEx(HANDLE, DWORD, DWORD high, DWORD low, SIZE_T, LPVOID)`.
fn map_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(5)?;
    view(call, address)
}

/// `BOOL UnmapViewOfFile(LPCVOID)`.
fn unmap(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let address = call.arg(0)?;
        if !take_away(call, address)? {
            return Err(Failure::Code(INVALID_ADDRESS));
        }
        Ok(1)
    })
}

/// Take the view that has `address` away, if there is one.
fn take_away(call: &mut ApiCall<'_>, address: u64) -> Result<bool> {
    let Some((base, view)) = disk_of(call).mapped.at(address) else {
        return Ok(false);
    };
    settle(call, view.node)?;
    disk_of(call).mapped.views.remove(&base);
    unmap_view(call, base)?;
    Ok(true)
}

/// `NTSTATUS NtCreateSection(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PLARGE_INTEGER,
/// ULONG protect, ULONG kind, HANDLE file)`.
fn create_native(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let (to, names, size) = (call.arg(0)?, call.arg(2)?, call.arg(3)?);
        let (protect, kind, file) = (call.arg_u32(4)?, call.arg_u32(5)?, call.arg_handle(6)?);
        let name = match names {
            0 => String::new(),
            names => counted::object(call, names)?.1,
        };
        let size = match size {
            0 => 0,
            at => transfers::wide(call, at)?,
        };
        if !name.is_empty() {
            return Err(call
                .fail("a section with a name of the system is not modelled")
                .into());
        }
        if kind & !(COMMIT | IMAGE) != 0 || kind == 0 {
            return Ok(INVALID_KIND);
        }
        if protection(protect).is_none() {
            return Ok(INVALID_PROTECTION);
        }
        let file = if file == 0 {
            INVALID_HANDLE_VALUE
        } else {
            file
        };
        if file == INVALID_HANDLE_VALUE && size == 0 {
            return Ok(INVALID_SIZE);
        }
        if kind & IMAGE != 0 {
            let object = opened(call, file).ok_or(Failure::Code(INVALID_HANDLE))?;
            let disk = disk_of(call);
            let data = disk.nodes[disk.open[&object].node].data.as_deref();
            if !data.unwrap_or_default().starts_with(b"MZ") {
                return Ok(NO_IMAGE);
            }
            return Err(call
                .fail("a program loaded as a section is not modelled")
                .into());
        }
        let handle = section(call, file, protect, size, None)?;
        call.write_pointer(to, handle)?;
        Ok(0)
    })
}

/// Whether a page protection that a view can have writes, runs.
fn protection(protect: u32) -> Option<(bool, bool)> {
    match protect {
        NO_ACCESS | READ_ONLY_PAGES | COPIED => Some((false, false)),
        WRITTEN => Some((true, false)),
        0x10 | 0x20 | 0x80 => Some((false, true)),
        0x40 => Some((true, true)),
        _ => None,
    }
}

/// `NTSTATUS NtMapViewOfSection(HANDLE, HANDLE process, PVOID *, ULONG_PTR, SIZE_T,
/// PLARGE_INTEGER offset, PSIZE_T, ULONG inherit, ULONG kind, ULONG protect)`.
fn map_native(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let (handle, process, at) = (call.arg_handle(0)?, call.arg_handle(1)?, call.arg(2)?);
        let (offset, size) = (call.arg(5)?, call.arg(6)?);
        let (kind, protect) = (call.arg_u32(8)?, call.arg_u32(9)?);
        if kind != 0 {
            return Err(call
                .fail(format!("a view of kind {kind:#x} is not modelled"))
                .into());
        }
        let offset = match offset {
            0 => 0,
            at => transfers::wide(call, at)?,
        };
        let place = (call.read_pointer(at)?, call.read_pointer(size)?);
        let Some((writes, runs)) = protection(protect) else {
            return Ok(INVALID_PROTECTION);
        };
        let section = section_of(call, handle)?;
        if writes && !matches!(section.protect, WRITTEN | 0x40) || runs && section.protect < 0x20 {
            return Ok(OTHER_PROTECTION);
        }
        let extent = match extent(section, place, offset) {
            Err(Failure::Code(MAPPED_ALIGNMENT)) => return Ok(MISALIGNED),
            Err(Failure::Code(_)) => return Ok(INVALID_EXTENT),
            extent => extent?,
        };
        let base = match process_of(call, process) {
            Some(n) => {
                let base = injection::allocate(call, n, (place.0, extent), protect)?;
                let view = View {
                    node: section.node,
                    offset,
                    size: extent,
                    shared: writes,
                };
                disk_of(call).mapped.given.insert((n, base), view);
                base
            }
            None => show(call, section, place, offset, protect)?,
        };
        if base == 0 {
            return Ok(NO_ROOM);
        }
        call.write_pointer(at, base)?;
        call.write_pointer(size, extent)?;
        Ok(0)
    })
}

/// `NTSTATUS NtUnmapViewOfSection(HANDLE, PVOID)`.
fn unmap_native(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let (process, at) = (call.arg_handle(0)?, call.arg(1)?);
        let other = process_of(call, process);
        let gone = match other {
            Some(n) => {
                share(call, n)?;
                let base = injection::take_away(call, n, at);
                if let Some(base) = base {
                    disk_of(call).mapped.given.remove(&(n, base));
                }
                base.is_some()
            }
            None => take_away(call, at)?,
        };
        let holds = |own: &ModuleInfo| at.wrapping_sub(own.base_address) < own.size;
        if !gone && other.is_none() && call.state().modules.iter().any(holds) {
            return Err(call.fail("taking a module away is not modelled").into());
        }
        Ok(if gone { 0 } else { NOT_MAPPED })
    })
}

/// Bring the views in process `n` up to date with their sections.
pub(in crate::winapi::world) fn share(call: &mut ApiCall<'_>, n: usize) -> Result<()> {
    let given = disk_of(call).mapped.given.range((n, 0)..(n + 1, 0));
    let given = Vec::from_iter(given.map(|((_, base), view)| (*base, *view)));
    for (base, view) in given {
        settle(call, view.node)?;
        let bytes = disk_of(call).nodes[view.node].part(view).to_vec();
        probe_work::access(view.size / 16)?;
        injection::put(call, n, base, &bytes);
    }
    Ok(())
}

/// Whether some of `size` bytes at `at` of process `n` are a section's.
pub(in crate::winapi::world) fn is_view(
    call: &mut ApiCall<'_>,
    n: usize,
    at: u64,
    size: u64,
) -> bool {
    let end = at.saturating_add(size);
    let mut given = disk_of(call).mapped.given.range((n, 0)..(n, end));
    given
        .next_back()
        .is_some_and(|((_, base), view)| at < base + view.size)
}

impl Node {
    /// What of it is in `view`.
    fn part(&self, view: View) -> &[u8] {
        let data = self.data.as_deref().unwrap_or_default();
        let data = data.get(view.offset as usize..).unwrap_or_default();
        &data[..data.len().min(view.size as usize)]
    }
}

/// `BOOL FlushViewOfFile(LPCVOID, SIZE_T)`.
fn flush(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (address, size) = (call.arg(0)?, call.arg(1)?);
        let found = disk_of(call).mapped.at(address);
        let (base, view) = found.ok_or(Failure::Code(INVALID_ADDRESS))?;
        if size > view.size - (address - base) {
            return Err(Failure::Code(INVALID_ADDRESS));
        }
        settle(call, view.node)?;
        Ok(1)
    })
}

pub(in crate::winapi::world) const PAIRS: &[Row] = pairs! {
    "CreateFileMappingA" "CreateFileMappingW" 6 create;
    "OpenFileMappingA" "OpenFileMappingW" 3 open;
};

pub(in crate::winapi::world) const ROWS: &[Row] = &[
    ("MapViewOfFile", ShimAbi::stdcall(5), map),
    ("MapViewOfFileEx", ShimAbi::stdcall(6), map_ex),
    ("UnmapViewOfFile", ShimAbi::stdcall(1), unmap),
    ("FlushViewOfFile", ShimAbi::stdcall(2), flush),
    ("NtCreateSection", ShimAbi::stdcall(7), create_native),
    ("NtMapViewOfSection", ShimAbi::stdcall(10), map_native),
    ("NtUnmapViewOfSection", ShimAbi::stdcall(2), unmap_native),
];
