//! Holding a span of this process's address space so that nothing placed
//! later can sit in it (task SEH-PREFERRED-TAKEN-FLAKE).
//!
//! The SEH and unwind oracles re-run themselves with their arenas' preferred
//! addresses taken, to hold the fallback placement to every case. Taking
//! them used to be one `VirtualAlloc` at the fixed address, asserted: in 2
//! of 500 children something ASLR placed (an image, a heap, a thread stack)
//! already sat inside the span, and the child failed before any case ran.
//! That region already keeps the arenas off their preferred addresses,
//! which is what the child is for. [`hold`] therefore walks the span with
//! `VirtualQuery`, reserves each free part, and reports which regions it
//! found held; only a part that is free, refuses the reservation, and is
//! still free in the same extent when asked again is an error.
//!
//! Windows x86-64 only, like the oracles that use it.

#![allow(dead_code)]

use core::ffi::c_void;

#[allow(non_snake_case)]
mod win32 {
    use core::ffi::c_void;

    pub const MEM_RESERVE: u32 = 0x2000;
    pub const MEM_FREE: u32 = 0x1_0000;
    pub const PAGE_NOACCESS: u32 = 0x01;

    /// `MEMORY_BASIC_INFORMATION` (x64).
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub struct MemoryBasicInformation {
        pub BaseAddress: usize,
        pub AllocationBase: usize,
        pub AllocationProtect: u32,
        pub PartitionId: u16,
        pub RegionSize: usize,
        pub State: u32,
        pub Protect: u32,
        pub Type: u32,
    }

    unsafe extern "system" {
        pub fn GetLastError() -> u32;
        pub fn VirtualAlloc(
            address: *mut c_void,
            size: usize,
            allocation_type: u32,
            protect: u32,
        ) -> *mut c_void;
        pub fn VirtualQuery(
            address: *const c_void,
            info: *mut MemoryBasicInformation,
            length: usize,
        ) -> usize;
    }
}

/// The allocation granularity: every allocation, and every arena's
/// preferred address, starts on it.
pub const GRANULARITY: u64 = 0x1_0000;

/// One region `VirtualQuery` names.
#[derive(Debug, Clone, Copy)]
pub struct Region {
    pub base: u64,
    pub end: u64,
    pub state: u32,
    pub kind: u32,
}

impl Region {
    pub fn is_free(&self) -> bool {
        self.state == win32::MEM_FREE
    }
}

impl std::fmt::Display for Region {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:#x}..{:#x} state {:#x} type {:#x}",
            self.base, self.end, self.state, self.kind
        )
    }
}

/// The region holding `address`, as `VirtualQuery` names it.
pub fn query(address: u64) -> Region {
    let mut info = win32::MemoryBasicInformation::default();
    // SAFETY: `info` is a live, writable `MEMORY_BASIC_INFORMATION` of the
    // length passed; the call only reads the address space.
    let written = unsafe {
        win32::VirtualQuery(
            address as *const c_void,
            &mut info,
            std::mem::size_of::<win32::MemoryBasicInformation>(),
        )
    };
    assert_ne!(
        written,
        0,
        "VirtualQuery({address:#x}) failed (GetLastError = {})",
        // SAFETY: reading the calling thread's last error.
        unsafe { win32::GetLastError() }
    );
    Region {
        base: info.BaseAddress as u64,
        end: info.BaseAddress as u64 + info.RegionSize as u64,
        state: info.State,
        kind: info.Type,
    }
}

/// `VirtualAlloc(at, size, MEM_RESERVE, PAGE_NOACCESS)`: whether it was
/// placed at `at`, else the `GetLastError` of the refusal.
fn reserve(at: u64, size: u64) -> Result<(), u32> {
    // SAFETY: a fresh reservation, never freed and never committed.
    let taken = unsafe {
        win32::VirtualAlloc(
            at as *mut _,
            size as usize,
            win32::MEM_RESERVE,
            win32::PAGE_NOACCESS,
        )
    };
    if taken as u64 == at {
        Ok(())
    } else {
        // SAFETY: reading the calling thread's last error.
        Err(unsafe { win32::GetLastError() })
    }
}

/// A span after [`hold`]: every part of it is held, by a reservation of
/// this call or by a region that was already there.
#[derive(Debug, Clone)]
pub struct Holding {
    pub base: u64,
    pub end: u64,
    /// The regions found already held, clipped to the span.
    pub others: Vec<Region>,
}

impl Holding {
    /// The line a child prints, which its parent reads:
    /// `<who>: the preferred span <base>..<end> is occupied by us`, or
    /// `... is already held by another region (<regions>); its free parts
    /// are occupied by us`.
    pub fn describe(&self, who: &str) -> String {
        let (base, end) = (self.base, self.end);
        if self.others.is_empty() {
            format!("{who}: the preferred span {base:#x}..{end:#x} is occupied by us")
        } else {
            let others: Vec<String> = self.others.iter().map(Region::to_string).collect();
            format!(
                "{who}: the preferred span {base:#x}..{end:#x} is already held by another region ({}); its free parts are occupied by us",
                others.join(", ")
            )
        }
    }
}

/// Hold `base..base + size`, which must start on [`GRANULARITY`].
pub fn hold(base: u64, size: u64) -> Holding {
    hold_with(base, size, |_| {})
}

/// [`hold`], with `between(part)` called after each free part is queried
/// and before it is reserved: the window in which another thread's
/// allocation can land inside the part. A test places one there.
pub fn hold_with(base: u64, size: u64, mut between: impl FnMut(Region)) -> Holding {
    assert_eq!(
        base % GRANULARITY,
        0,
        "the span {base:#x} must start on the allocation granularity"
    );
    let end = base + size;
    let mut others = Vec::new();
    let mut cursor = base;
    let mut refusals = 0;
    while cursor < end {
        let region = query(cursor);
        let region_end = region.end.min(end);
        if !region.is_free() {
            others.push(Region {
                base: cursor,
                end: region_end,
                ..region
            });
            cursor = region_end;
            continue;
        }
        // A free tail below the next boundary can hold no allocation.
        let start = cursor.next_multiple_of(GRANULARITY);
        if start >= region_end {
            cursor = region_end;
            continue;
        }
        between(Region {
            base: start,
            end: region_end,
            ..region
        });
        let Err(error) = reserve(start, region_end - start) else {
            cursor = region_end;
            continue;
        };
        // Ask again before naming a cause. Something placed between the
        // query and the reservation can sit at the part's start (the start
        // is no longer free) or anywhere inside it (the free region at the
        // start now ends sooner); either way the walk goes on from the
        // cursor and the next query finds it. Only a part the second query
        // still names free from its start to its end refused for itself.
        let again = query(start);
        if again.is_free() && again.end >= region_end {
            panic!(
                "{start:#x}..{region_end:#x} inside the span {base:#x}..{end:#x} is free (VirtualQuery names {again} after the refusal), but it could not be reserved (GetLastError = {error})"
            );
        }
        refusals += 1;
        assert!(
            refusals < 64,
            "the span {base:#x}..{end:#x} kept changing under the walk: {refusals} reservations refused, the last {start:#x}..{region_end:#x} (GetLastError = {error}), after which VirtualQuery names {again}"
        );
    }
    Holding { base, end, others }
}

/// Reserve `at..at + size` as a region of its own, standing for one that
/// ASLR placed there first. Something already holding part of it serves the
/// same; only a free extent that refuses is an error.
pub fn squat(at: u64, size: u64, why: &str) {
    let Err(error) = reserve(at, size) else {
        return;
    };
    let region = query(at);
    assert!(
        !(region.is_free() && region.end >= at + size),
        "{why}: {at:#x}..{:#x} is free ({region}) but could not be reserved (GetLastError = {error})",
        at + size
    );
}
