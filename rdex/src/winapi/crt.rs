//! The CRT memory and string block: `memset`, `memcpy`, `memmove`, `memcmp`,
//! `memcpy_s`, `wcscmp`.
//!
//! `memset` is the largest non-Rust call-site count in the whole sample —
//! 16,834 anchored sites across 77 of 101 binaries — and fifth by *depth*,
//! with 5,251 of 43,371 entry points reaching it within three calls. `memcpy`
//! is sixth. They are also the cheapest correct shims in the ranking: a
//! read/write loop, no handle table, no state, no policy. And they are what a
//! string-decryption routine calls, which is this crate's own worked example.
//!
//! # Chunked, because a guest may ask for a lot
//!
//! Nothing here allocates a host buffer the size of the guest's request. A
//! copy moves [`CHUNK`] bytes at a time, so `memcpy(dst, src, 1 << 30)` costs
//! one page of host memory rather than a gigabyte, and a fault partway through
//! is reported at the address that faulted.
//!
//! # Return values, measured
//!
//! `memset`, `memcpy` and `memmove` return their destination pointer.
//! `memcmp` and `wcscmp` return **-1, 0 or 1** on this host's UCRT rather than
//! the byte difference — a normalisation the C standard permits and does not
//! require, so it was measured rather than assumed — and both compare
//! *unsigned*: `0x80` sorts above `0x01`, and the wide unit `0xFFFF` above
//! `0x0001`.
//!
//! # `memcpy_s`, and the failure path that kills the process
//!
//! Its constraint violations were measured with a thread-local
//! invalid-parameter handler installed, because with the *default* handler the
//! host does not return at all — the probe process died on the first bad call.
//! With one installed the host returns `EINVAL` (22) for a null pointer and
//! `ERANGE` (34) when the destination is too small, and in both cases **zeroes
//! the whole destination buffer** first. `count == 0` succeeds and touches
//! nothing, even when both pointers are null.
//!
//! # Overlap
//!
//! `memmove` handles it, and copies backwards when it has to. `memcpy` with
//! overlapping regions is undefined on the host — its SSE implementation
//! produces whatever it produces — so there is no host answer to compare
//! against, and this one copies forwards without complaint. That is the same
//! call the oracle already makes about `HeapFree` of a pointer the heap never
//! handed out.

use remu64::Result;
use remu64::memory::MemoryTrait;

use crate::syscall::GuestEngine;

/// How much of a copy or compare crosses the host at once.
const CHUNK: usize = 0x1000;

/// `EINVAL`, the `errno_t` `memcpy_s` returns for a null pointer.
pub const EINVAL: u64 = 22;

/// `ERANGE`, the `errno_t` `memcpy_s` returns when the destination is too
/// small.
pub const ERANGE: u64 = 34;

/// Fill `count` bytes at `destination` with `value`.
pub fn fill(engine: &mut GuestEngine, destination: u64, value: u8, count: u64) -> Result<()> {
    let block = [value; CHUNK];
    let mut done = 0u64;
    while done < count {
        let step = (count - done).min(CHUNK as u64) as usize;
        engine.memory.write(destination + done, &block[..step])?;
        done += step as u64;
    }
    Ok(())
}

/// Copy `count` bytes from `source` to `destination`, low addresses first.
pub fn copy_forward(
    engine: &mut GuestEngine,
    destination: u64,
    source: u64,
    count: u64,
) -> Result<()> {
    let mut block = [0u8; CHUNK];
    let mut done = 0u64;
    while done < count {
        let step = (count - done).min(CHUNK as u64) as usize;
        engine.memory.read(source + done, &mut block[..step])?;
        engine.memory.write(destination + done, &block[..step])?;
        done += step as u64;
    }
    Ok(())
}

/// Copy `count` bytes from `source` to `destination`, high addresses first.
fn copy_backward(
    engine: &mut GuestEngine,
    destination: u64,
    source: u64,
    count: u64,
) -> Result<()> {
    let mut block = [0u8; CHUNK];
    let mut left = count;
    while left > 0 {
        let step = left.min(CHUNK as u64);
        left -= step;
        let step = step as usize;
        engine.memory.read(source + left, &mut block[..step])?;
        engine.memory.write(destination + left, &block[..step])?;
    }
    Ok(())
}

/// Copy that survives overlap, choosing its direction the way `memmove` does.
pub fn copy_overlapping(
    engine: &mut GuestEngine,
    destination: u64,
    source: u64,
    count: u64,
) -> Result<()> {
    if destination > source && destination - source < count {
        copy_backward(engine, destination, source, count)
    } else {
        copy_forward(engine, destination, source, count)
    }
}

/// Compare `count` bytes, unsigned, normalised to -1 / 0 / 1 as this host's
/// UCRT does.
pub fn compare(engine: &GuestEngine, left: u64, right: u64, count: u64) -> Result<i64> {
    let mut a = [0u8; CHUNK];
    let mut b = [0u8; CHUNK];
    let mut done = 0u64;
    while done < count {
        let step = (count - done).min(CHUNK as u64) as usize;
        engine.memory.read(left + done, &mut a[..step])?;
        engine.memory.read(right + done, &mut b[..step])?;
        for i in 0..step {
            if a[i] != b[i] {
                return Ok(if a[i] < b[i] { -1 } else { 1 });
            }
        }
        done += step as u64;
    }
    Ok(0)
}

/// The longest wide string `wcscmp` will walk before deciding neither pointer
/// is a string. Generous next to anything a real comparison sees, and small
/// enough that a bad pointer stops rather than walking the address space —
/// the same bound, and the same argument, as `ApiCall::read_wide_string`.
pub const MAX_WIDE_COMPARE_UNITS: u64 = 0x1000;

/// Compare two NUL-terminated UTF-16 strings, unsigned by code unit,
/// normalised to -1 / 0 / 1.
///
/// `None` when neither string terminated inside [`MAX_WIDE_COMPARE_UNITS`],
/// which the caller turns into a loud failure: on the host that call reads
/// until it faults or finds a zero, and an emulator that answered "equal" for
/// two runaway pointers would be inventing the one thing the guest asked.
pub fn compare_wide(engine: &GuestEngine, left: u64, right: u64) -> Result<Option<i64>> {
    for step in 0..MAX_WIDE_COMPARE_UNITS {
        let a = engine.memory.read_u16(left + 2 * step)?;
        let b = engine.memory.read_u16(right + 2 * step)?;
        if a != b {
            return Ok(Some(if a < b { -1 } else { 1 }));
        }
        if a == 0 {
            return Ok(Some(0));
        }
    }
    Ok(None)
}

/// What `memcpy_s` should do with this argument list, decided before anything
/// is written.
///
/// Split out from the handler so the ordering of the three checks — which the
/// host settles and a reading of the standard does not — is one testable
/// function rather than a chain of early returns inside an I/O path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopySafe {
    /// Nothing to do and nothing to check: `count == 0` succeeds even with two
    /// null pointers. Measured.
    Nothing,
    /// Copy `count` bytes and return zero.
    Copy,
    /// Return the error, having first zeroed `zero` bytes at the destination.
    /// `zero` is `None` when the destination pointer is itself null and there
    /// is nothing that can be zeroed.
    Refuse { error: u64, zero: Option<u64> },
}

/// The rule `memcpy_s` follows, measured against a UCRT with a thread-local
/// invalid-parameter handler installed.
pub fn memcpy_s_rule(destination: u64, destination_size: u64, source: u64, count: u64) -> CopySafe {
    if count == 0 {
        return CopySafe::Nothing;
    }
    if destination == 0 {
        return CopySafe::Refuse {
            error: EINVAL,
            zero: None,
        };
    }
    if source == 0 {
        return CopySafe::Refuse {
            error: EINVAL,
            zero: Some(destination_size),
        };
    }
    if destination_size < count {
        return CopySafe::Refuse {
            error: ERANGE,
            zero: Some(destination_size),
        };
    }
    CopySafe::Copy
}

// ---------------------------------------------------------------------------
// The handlers.
// ---------------------------------------------------------------------------

use super::ApiCall;

/// `void *memset(void *dest, int c, size_t count)`.
pub fn memset(call: &mut ApiCall<'_>) -> Result<u64> {
    let destination = call.arg(0)?;
    let value = call.arg_u32(1)? as u8;
    let count = call.arg(2)?;
    fill(call.engine(), destination, value, count)?;
    Ok(destination)
}

/// `void *memcpy(void *dest, const void *src, size_t count)`.
pub fn memcpy(call: &mut ApiCall<'_>) -> Result<u64> {
    let destination = call.arg(0)?;
    let source = call.arg(1)?;
    let count = call.arg(2)?;
    copy_forward(call.engine(), destination, source, count)?;
    Ok(destination)
}

/// `void *memmove(void *dest, const void *src, size_t count)`.
pub fn memmove(call: &mut ApiCall<'_>) -> Result<u64> {
    let destination = call.arg(0)?;
    let source = call.arg(1)?;
    let count = call.arg(2)?;
    copy_overlapping(call.engine(), destination, source, count)?;
    Ok(destination)
}

/// `int memcmp(const void *lhs, const void *rhs, size_t count)`.
///
/// The result is sign-extended into RAX because the C return type is `int`:
/// a `-1` has to read as `0xFFFFFFFF` in EAX, and a caller that widens EAX
/// with `movsxd` has to see `-1` in RAX too.
pub fn memcmp(call: &mut ApiCall<'_>) -> Result<u64> {
    let left = call.arg(0)?;
    let right = call.arg(1)?;
    let count = call.arg(2)?;
    let order = compare(call.engine_ref(), left, right, count)?;
    Ok(order as u64)
}

/// `int wcscmp(const wchar_t *lhs, const wchar_t *rhs)`.
pub fn wcscmp(call: &mut ApiCall<'_>) -> Result<u64> {
    let left = call.arg(0)?;
    let right = call.arg(1)?;
    match compare_wide(call.engine_ref(), left, right)? {
        Some(order) => Ok(order as u64),
        None => Err(call.fail(format!(
            "neither of the wide strings at {:#x} and {:#x} terminated within {} code units, so \
             this is not a pair of strings and there is no comparison to report",
            left, right, MAX_WIDE_COMPARE_UNITS
        ))),
    }
}

/// `errno_t memcpy_s(void *dest, rsize_t destSize, const void *src, rsize_t count)`.
pub fn memcpy_s(call: &mut ApiCall<'_>) -> Result<u64> {
    let destination = call.arg(0)?;
    let destination_size = call.arg(1)?;
    let source = call.arg(2)?;
    let count = call.arg(3)?;
    match memcpy_s_rule(destination, destination_size, source, count) {
        CopySafe::Nothing => Ok(0),
        CopySafe::Copy => {
            copy_forward(call.engine(), destination, source, count)?;
            Ok(0)
        }
        CopySafe::Refuse { error, zero } => {
            if let Some(bytes) = zero {
                fill(call.engine(), destination, 0, bytes)?;
            }
            Ok(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memcpy_s_matches_the_four_answers_the_host_gave() {
        // memcpy_s(d, 8, src, 4) -> 0
        assert_eq!(memcpy_s_rule(0x1000, 8, 0x2000, 4), CopySafe::Copy);
        // memcpy_s(d, 2, src, 4) -> 34, first 2 bytes of d zeroed
        assert_eq!(
            memcpy_s_rule(0x1000, 2, 0x2000, 4),
            CopySafe::Refuse {
                error: ERANGE,
                zero: Some(2)
            }
        );
        // memcpy_s(d, 8, NULL, 4) -> 22, all 8 bytes of d zeroed
        assert_eq!(
            memcpy_s_rule(0x1000, 8, 0, 4),
            CopySafe::Refuse {
                error: EINVAL,
                zero: Some(8)
            }
        );
        // memcpy_s(NULL, 8, src, 4) -> 22, nothing to zero
        assert_eq!(
            memcpy_s_rule(0, 8, 0x2000, 4),
            CopySafe::Refuse {
                error: EINVAL,
                zero: None
            }
        );
    }

    #[test]
    fn a_zero_count_succeeds_however_null_the_pointers_are() {
        // Measured three ways on the host: (d, 8, src, 0), (NULL, 8, src, 0)
        // and (NULL, 0, NULL, 0) all returned 0 and touched nothing.
        assert_eq!(memcpy_s_rule(0x1000, 8, 0x2000, 0), CopySafe::Nothing);
        assert_eq!(memcpy_s_rule(0, 8, 0x2000, 0), CopySafe::Nothing);
        assert_eq!(memcpy_s_rule(0, 0, 0, 0), CopySafe::Nothing);
    }
}
