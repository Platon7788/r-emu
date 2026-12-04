//! Files in memory. A view is a copy of its part of the file; what the program
//! writes there is in the file whenever someone looks. Two views of the same bytes,
//! one of them written, would need shared pages and end the run by name.

use super::*;
use crate::winapi::probe_trail::read_any;
use crate::winapi::virtual_memory::{map_view, protect_view, unmap_view};

const MAPPED_ALIGNMENT: u32 = 1132;
const INVALID_ADDRESS: u32 = 487;
const NOT_ENOUGH_MEMORY: u32 = 8;
const FILE_INVALID: u32 = 1006;
/// `ERROR_USER_MAPPED_FILE`.
pub(super) const IS_MAPPED: u32 = 1224;

/// `SEC_COMMIT`, which is the default.
const COMMIT: u32 = 0x0800_0000;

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
        call.set_last_error(0)?;
        Ok(handle)
    })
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
        let object = call.state().objects.foreign_object(handle);
        let sections = &disk_of(call).mapped.sections;
        let section = object.and_then(|object| sections.get(&object));
        let section = *section.ok_or(Failure::Code(INVALID_HANDLE))?;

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
        let pages = section.size.next_multiple_of(BLOCK as u64);
        if !(offset | address).is_multiple_of(0x1_0000) {
            return Err(Failure::Code(MAPPED_ALIGNMENT));
        }
        if offset >= section.size || asked > pages - offset {
            return Err(Failure::Code(ACCESS_DENIED));
        }
        let size = if asked == 0 { pages - offset } else { asked };
        let size = size.next_multiple_of(BLOCK as u64);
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
    })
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
        let found = disk_of(call).mapped.at(address);
        let (base, view) = found.ok_or(Failure::Code(INVALID_ADDRESS))?;
        settle(call, view.node)?;
        disk_of(call).mapped.views.remove(&base);
        unmap_view(call, base)?;
        Ok(1)
    })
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
];
