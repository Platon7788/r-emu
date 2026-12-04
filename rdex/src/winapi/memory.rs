//! Changing page protections: `NtProtectVirtualMemory` and `VirtualProtect`.
//!
//! Both delegate to [`MemoryTrait::protect`], so they compose with the
//! protection-fault path: a page the dump captured as read-only really is
//! read-only in the engine, a guest store to it really does raise
//! `PermissionDenied`, and a `VirtualProtect` to `PAGE_READWRITE` really does
//! make the retry succeed. Self-modifying and self-unpacking code depends on
//! exactly that sequence working.
//!
//! # Divergence from Windows
//!
//! - `ProcessHandle` is ignored. There is one address space here and it is the
//!   dumped process's; a call naming another process could not be honoured by
//!   any means, so refusing to notice is no worse than pretending.
//! - `PAGE_NOCACHE` and `PAGE_WRITECOMBINE` are accepted and dropped: they
//!   carry no access rights of their own, so the page ends up with exactly the
//!   rights of the `PAGE_*` value they modify. Windows accepts them the same
//!   way, which `rdex/tests/winapi_host_oracle.rs` measures rather than assumes.
//! - **`PAGE_GUARD` is refused**, and this is a divergence: Windows *accepts*
//!   `PAGE_GUARD | PAGE_READWRITE` and arms the page. remu64's [`Permission`]
//!   has three bits and no one-shot guard semantics, so the two things this
//!   layer could do are both lies — dropping the bit hands back a page whose
//!   guard silently never fires, and honouring it as `Permission::NONE` traps
//!   *every* access rather than the first. `protection_to_permission` collapses
//!   any guard protection to `NONE`, and `protect` turns an empty permission
//!   that is not `PAGE_NOACCESS` into `STATUS_INVALID_PAGE_PROTECTION`, so the
//!   call fails naming itself. That is the failing direction, which costs a run
//!   and says why. (This paragraph used to claim the bit was "accepted and
//!   dropped", grouped with the two above; it never was, and the oracle's
//!   `page_guard_is_refused_although_the_host_accepts_it` is what keeps the
//!   claim and the code together from here on.)
//! - `OldProtect` is reconstructed from the three permission bits, so it is the
//!   simplest `PAGE_*` value with those rights rather than the exact value the
//!   process last set. Measured against the host, the reconstruction is exact
//!   for `PAGE_NOACCESS`, `PAGE_READONLY`, `PAGE_READWRITE`, `PAGE_EXECUTE`,
//!   `PAGE_EXECUTE_READ` and `PAGE_EXECUTE_READWRITE`. `PAGE_WRITECOPY` comes
//!   back as `PAGE_READWRITE`; there is no host answer to compare that against,
//!   because Windows refuses `PAGE_WRITECOPY` outright on private memory and
//!   accepts it only on a file-backed section, and this layer has one kind of
//!   page.

use remu64::memory::MemoryTrait;
use remu64::{Permission, Result};

use super::ApiCall;
use super::world::{injection, processes};
use crate::minidump_memory::protection_to_permission;
use crate::syscall::{STATUS_INVALID_PAGE_PROTECTION, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

/// `STATUS_NOT_COMMITTED`: the range is not committed throughout.
const STATUS_NOT_COMMITTED: u32 = 0xC000_002D;

// The six `PAGE_*` protections this layer round-trips. Each maps onto exactly
// one [`remu64::Permission`] combination and back, which is what makes
// `VirtualProtect`'s "previous protection" out-parameter answerable; see the
// module docs for the one that does not round-trip, `PAGE_WRITECOPY`.
/// `PAGE_NOACCESS` — [`Permission::NONE`](remu64::Permission).
pub const PAGE_NOACCESS: u32 = 0x01;
/// `PAGE_READONLY` — `READ`.
pub const PAGE_READONLY: u32 = 0x02;
/// `PAGE_READWRITE` — `READ | WRITE`. Also what `PAGE_WRITECOPY` comes back
/// as, which is the one lossy direction.
pub const PAGE_READWRITE: u32 = 0x04;
/// `PAGE_EXECUTE`. Named execute-only, but x86-64 paging has no execute-only
/// bit, so [`protection_to_permission`] grants `READ | EXEC` — the same rights
/// as [`PAGE_EXECUTE_READ`], deliberately. The round trip back through
/// [`permission_to_protection`] therefore reports `PAGE_EXECUTE_READ`, and
/// this constant is only ever an input.
pub const PAGE_EXECUTE: u32 = 0x10;
/// `PAGE_EXECUTE_READ` — `READ | EXEC`, and the canonical name for those
/// rights on the way back out.
pub const PAGE_EXECUTE_READ: u32 = 0x20;
/// `PAGE_EXECUTE_READWRITE` — `READ | WRITE | EXEC`.
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;

/// remu64's page size, which is what a protection change is rounded to.
const PAGE_SIZE: u64 = remu64::DEFAULT_PAGE_SIZE;

/// The simplest `PAGE_*` constant carrying `permission`'s rights.
///
/// The inverse of [`protection_to_permission`] is not a function — several
/// `PAGE_*` values map to the same three bits — so this picks the canonical one.
pub fn permission_to_protection(permission: Permission) -> u32 {
    let read = permission.contains(Permission::READ);
    let write = permission.contains(Permission::WRITE);
    let exec = permission.contains(Permission::EXEC);

    match (exec, write, read) {
        (true, true, _) => PAGE_EXECUTE_READWRITE,
        (true, false, true) => PAGE_EXECUTE_READ,
        (true, false, false) => PAGE_EXECUTE,
        (false, true, _) => PAGE_READWRITE,
        (false, false, true) => PAGE_READONLY,
        (false, false, false) => PAGE_NOACCESS,
    }
}

/// The rights `protection` grants, or `None` for a value this layer refuses.
///
/// [`protection_to_permission`] collapses everything it does not recognise to
/// `NONE`, which makes an unknown constant indistinguishable from a deliberate
/// `PAGE_NOACCESS` — and a page that traps on every access is not what a caller
/// asking for `PAGE_WRITECOPY` or `PAGE_GUARD | PAGE_READWRITE` meant. Both the
/// protection change below and [`virtual_alloc`](super::virtual_memory::virtual_alloc)
/// refuse rather than guess, and they refuse the same set because they share
/// this function.
pub fn page_permission(protection: u32) -> Option<Permission> {
    let permission = protection_to_permission(protection);
    if permission.is_empty() && protection != PAGE_NOACCESS {
        None
    } else {
        Some(permission)
    }
}

/// `NTSTATUS NtProtectVirtualMemory(HANDLE ProcessHandle, PVOID *BaseAddress,
/// PSIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect)`
///
/// `BaseAddress` and `RegionSize` are in/out: the kernel rounds the range out
/// to whole pages and writes the rounded values back, and callers rely on
/// reading them afterwards. Both are written back here for the same reason.
///
/// # Both are pointer-*width*, not eight bytes
///
/// `PVOID*` and `PSIZE_T` are four bytes in a 32-bit process. Reading eight
/// takes the guest's next four bytes as the high half — a `RegionSize` of some
/// enormous plausible number — and writing eight back overwrites whatever
/// follows the caller's local. Neither fails; both produce a call that
/// "succeeded" over a range nobody asked about. So the width comes from the
/// guest's own architecture through [`ApiCall::read_pointer`] and
/// [`ApiCall::write_pointer`]. `OldProtect` is a `PULONG` and stays 32 bits at
/// both widths.
pub fn nt_protect_virtual_memory(call: &mut ApiCall<'_>) -> Result<u64> {
    let base_pointer = call.arg(1)?;
    let size_pointer = call.arg(2)?;
    let new_protect = call.arg_u32(3)?;
    let old_protect_pointer = call.arg(4)?;

    if base_pointer == 0 || size_pointer == 0 {
        return Ok(u64::from(STATUS_INVALID_PARAMETER));
    }

    let requested_base = call.read_pointer(base_pointer)?;
    let requested_size = call.read_pointer(size_pointer)?;

    let process = call.arg_handle(0)?;
    if let Some(n) = processes::process_of(call, process) {
        let place = (requested_base, requested_size);
        return match injection::protect(call, n, place, new_protect)? {
            Some(old) => {
                call.write_u32(old_protect_pointer, old)?;
                Ok(0)
            }
            None => Ok(u64::from(STATUS_NOT_COMMITTED)),
        };
    }
    let (base, size, old) = match protect(call, requested_base, requested_size, new_protect)? {
        Ok(rounded) => rounded,
        Err(status) => return Ok(u64::from(status)),
    };

    call.write_pointer(base_pointer, base)?;
    call.write_pointer(size_pointer, size)?;
    if old_protect_pointer != 0 {
        call.engine()
            .memory
            .write_u32(old_protect_pointer, permission_to_protection(old))?;
    }

    Ok(u64::from(STATUS_SUCCESS))
}

/// `BOOL VirtualProtect(LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect,
/// PDWORD lpflOldProtect)`
///
/// The Win32 face of the same operation. Windows requires `lpflOldProtect` to be
/// non-null and fails the call otherwise; so does this.
pub fn virtual_protect(call: &mut ApiCall<'_>) -> Result<u64> {
    protect_from(call, 0)
}

/// [`virtual_protect`], whose first argument is argument `first`.
pub(super) fn protect_from(call: &mut ApiCall<'_>, first: usize) -> Result<u64> {
    let address = call.arg(first)?;
    let size = call.arg(first + 1)?;
    let new_protect = call.arg_u32(first + 2)?;
    let old_protect_pointer = call.arg(first + 3)?;

    if old_protect_pointer == 0 {
        return Ok(0);
    }

    let old = match protect(call, address, size, new_protect)? {
        Ok((_, _, old)) => old,
        Err(status) => {
            if status == STATUS_NOT_COMMITTED {
                call.set_last_error(super::virtual_memory::ERROR_INVALID_ADDRESS)?;
            }
            return Ok(0);
        }
    };

    call.engine()
        .memory
        .write_u32(old_protect_pointer, permission_to_protection(old))?;
    Ok(1)
}

/// Round the range out to whole pages and re-protect it.
///
/// Returns `Ok((base, size, old_permission))` on success, or `Err(status)` for a
/// request that is malformed rather than merely unlucky. A `protect` that fails
/// because part of the range is unmapped is reported as
/// `STATUS_INVALID_PARAMETER`, matching the kernel, rather than propagated: the
/// guest asked a question about its own address space and the answer "no" is a
/// real answer, not an emulator failure.
fn protect(
    call: &mut ApiCall<'_>,
    address: u64,
    size: u64,
    new_protect: u32,
) -> Result<std::result::Result<(u64, u64, Permission), u32>> {
    if size == 0 {
        return Ok(Err(STATUS_INVALID_PARAMETER));
    }

    // `protection_to_permission` collapses everything it does not know to
    // `NONE`, so an unrecognised constant would otherwise silently become a
    // page that traps on every access. See [`page_permission`].
    let Some(permission) = page_permission(new_protect) else {
        return Ok(Err(STATUS_INVALID_PAGE_PROTECTION));
    };

    let base = address & !(PAGE_SIZE - 1);
    // Both steps are checked. `address` and `size` are guest values — Win32
    // registers for `VirtualProtect`, guest memory for `NtProtectVirtualMemory`'s
    // in/out pair — and rounding the sum up to a page overflows for any range
    // ending in the last page of the address space even when the sum itself did
    // not. Unchecked, that panics in debug and in release wraps `end` to 0, so
    // `end - base` underflows into an enormous `usize` handed straight to
    // `MemoryTrait::protect`.
    let end = match address
        .checked_add(size)
        .and_then(|end| end.checked_next_multiple_of(PAGE_SIZE))
    {
        Some(end) => end,
        None => return Ok(Err(STATUS_INVALID_PARAMETER)),
    };
    let rounded_size = end - base;

    // Memory the guest allocated is all committed or the call is refused and
    // changes nothing, as on the host. A range over an image or a dump may have
    // holes the capture did not hold, so there only its size is bounded: an
    // image's is 32 bits. Either way the walk below is charged for first.
    let in_bounds = match call.split().1.virtual_memory.is_committed(base, end) {
        Some(committed) => committed,
        None => rounded_size <= 1 << 32,
    };
    if !in_bounds {
        return Ok(Err(STATUS_NOT_COMMITTED));
    }
    super::probe_work::access(rounded_size / PAGE_SIZE)?;

    // The old protection is the first page's, which is what the kernel reports
    // for a multi-page range too.
    let old = match call.engine_ref().memory.permissions(base) {
        Ok(old) => old,
        Err(_) => return Ok(Err(STATUS_INVALID_PARAMETER)),
    };

    match call
        .engine()
        .memory
        .protect(base, rounded_size as usize, permission)
    {
        Ok(()) => Ok(Ok((base, rounded_size, old))),
        Err(_) => Ok(Err(STATUS_INVALID_PARAMETER)),
    }
}
