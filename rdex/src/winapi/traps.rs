//! What Windows does with a software trap instruction in user mode: `INT n`,
//! `INT3` (`CC`) and `INT 3` (`CD 03`).
//!
//! Every row is the host's answer, not an architecture manual's. It was
//! measured 2026-12-10 on Windows 11 26300, at x64 and in a WoW64 process, by
//! `rdex/tests/win32_fixture/int_vector.rs`. That probe runs
//! `mov eax, <EAX>; <trap>; ret` under a vectored handler, once per vector
//! 0..=255, plus EAX sweeps for `0x2D` and `0x2E`.
//! `rdex/tests/int_vector_host_oracle.rs` re-runs it on every strict gate and
//! compares each answer against [`answer`].
//!
//! Most vectors are DPL-0 gates, so `INT n` from ring 3 is a `#GP`, and the
//! kernel reports it as an access violation at the instruction with
//! `ExceptionInformation = [0, all ones]`. That is the default row. The
//! exceptions to it are these:
//! - **3**: `STATUS_BREAKPOINT`, with the address and the context's PC both
//!   one byte back from the next instruction. So `CC` reports itself and
//!   `CD 03` reports its second byte. One parameter, `0`.
//! - **4**: `STATUS_INTEGER_OVERFLOW`, at the byte before the next
//!   instruction, with the PC on the next instruction.
//! - **0x29**: `__fastfail`. The process ends (exit code `0xC0000409`) and no
//!   handler runs.
//! - **0x2C**: `STATUS_ASSERTION_FAILURE`, at the instruction.
//! - **0x2D**: the debug service. It is `STATUS_BREAKPOINT` one byte past the
//!   next instruction, with the PC on the next instruction and one parameter,
//!   EAX. The one exception is x64 with EAX in {1, 3, 4, 5}: there it is an
//!   access violation one byte past the next instruction, with parameters
//!   `[1, EAX]`, and RCX and RDX make no difference to it.
//! - **0x2E**: at x64 a system-call gate taking the same registers as
//!   `SYSCALL`, which returns inline and leaves RCX and R11 alone. In a WoW64
//!   process it is `STATUS_ILLEGAL_INSTRUCTION` at the instruction.
//!
//! `SYSCALL` reaches `on_interrupt` as vector `0x80`, which is the engine's
//! convention. So does a literal `CD 80`, which Windows treats like any other
//! gate. The two are told apart by the bytes that end the instruction.

use super::exceptions::{
    STATUS_ACCESS_VIOLATION, STATUS_ASSERTION_FAILURE, STATUS_BREAKPOINT,
    STATUS_ILLEGAL_INSTRUCTION, STATUS_INTEGER_OVERFLOW,
};

/// What the kernel does with one trap instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TrapAnswer {
    /// An exception to the thread's handlers. `address` is the record's
    /// `ExceptionAddress`, and `pc` is the context's `Rip`/`Eip`. They differ
    /// for vectors 4 and 0x2D.
    Raise {
        code: u32,
        address: u64,
        pc: u64,
        information: Vec<u64>,
    },
    /// `__fastfail`: the process ends here.
    FastFail,
    /// A system service, numbered by EAX, read the way `SYSCALL` reads it.
    SystemService,
}

/// The instruction as the engine reported it.
#[derive(Debug, Clone, Copy)]
pub(super) struct TrapSite {
    /// The vector `on_interrupt` was given.
    pub vector: u64,
    /// The first byte of the instruction, prefixes included.
    pub start: u64,
    /// The next instruction.
    pub next: u64,
    /// Whether the instruction ends `0F 05`, which marks a `SYSCALL` reported
    /// as vector `0x80`.
    pub is_syscall: bool,
}

/// The kernel's answer to `site` in a guest of the given width with `eax` in
/// EAX.
pub(super) fn answer(x86: bool, site: TrapSite, eax: u32) -> TrapAnswer {
    let TrapSite {
        vector,
        start,
        next,
        is_syscall,
    } = site;
    let raise = |code, address, pc, information| TrapAnswer::Raise {
        code,
        address,
        pc,
        information,
    };
    match vector {
        0x80 if is_syscall => TrapAnswer::SystemService,
        3 => raise(
            STATUS_BREAKPOINT,
            next.wrapping_sub(1),
            next.wrapping_sub(1),
            vec![0],
        ),
        4 => raise(STATUS_INTEGER_OVERFLOW, next.wrapping_sub(1), next, vec![]),
        0x29 => TrapAnswer::FastFail,
        0x2C => raise(STATUS_ASSERTION_FAILURE, start, start, vec![]),
        0x2D if !x86 && matches!(eax, 1 | 3 | 4 | 5) => raise(
            STATUS_ACCESS_VIOLATION,
            next.wrapping_add(1),
            next.wrapping_add(1),
            vec![1, u64::from(eax)],
        ),
        0x2D => raise(
            STATUS_BREAKPOINT,
            next.wrapping_add(1),
            next,
            vec![u64::from(eax)],
        ),
        0x2E if !x86 => TrapAnswer::SystemService,
        0x2E => raise(STATUS_ILLEGAL_INSTRUCTION, start, start, vec![]),
        _ => {
            let all_ones = if x86 { u64::from(u32::MAX) } else { u64::MAX };
            raise(STATUS_ACCESS_VIOLATION, start, start, vec![0, all_ones])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `mov eax, ..` at 0, the trap at 5: the probe's layout.
    fn int_n(vector: u64) -> TrapSite {
        TrapSite {
            vector,
            start: 5,
            next: 7,
            is_syscall: false,
        }
    }

    fn raised(code: u32, address: u64, pc: u64, information: &[u64]) -> TrapAnswer {
        TrapAnswer::Raise {
            code,
            address,
            pc,
            information: information.to_vec(),
        }
    }

    #[test]
    fn every_ordinary_gate_is_an_access_violation_at_the_instruction() {
        for x86 in [false, true] {
            let all_ones = if x86 { 0xFFFF_FFFF } else { u64::MAX };
            for vector in (0..=255).filter(|v| ![3, 4, 0x29, 0x2C, 0x2D, 0x2E].contains(v)) {
                assert_eq!(
                    answer(x86, int_n(vector), 0xFFFF),
                    raised(STATUS_ACCESS_VIOLATION, 5, 5, &[0, all_ones]),
                    "vector {vector:#x}, x86 {x86}"
                );
            }
        }
    }

    #[test]
    fn the_breakpoint_forms_report_the_byte_before_the_next_instruction() {
        let cc = TrapSite {
            vector: 3,
            start: 5,
            next: 6,
            is_syscall: false,
        };
        for x86 in [false, true] {
            assert_eq!(answer(x86, cc, 0), raised(STATUS_BREAKPOINT, 5, 5, &[0]));
            assert_eq!(
                answer(x86, int_n(3), 0),
                raised(STATUS_BREAKPOINT, 6, 6, &[0])
            );
            assert_eq!(
                answer(x86, int_n(4), 0),
                raised(STATUS_INTEGER_OVERFLOW, 6, 7, &[])
            );
            assert_eq!(
                answer(x86, int_n(0x2C), 0),
                raised(STATUS_ASSERTION_FAILURE, 5, 5, &[])
            );
            assert_eq!(answer(x86, int_n(0x29), 0), TrapAnswer::FastFail);
        }
    }

    #[test]
    fn the_debug_service_depends_on_width_and_eax() {
        for eax in [0, 2, 6, 7, 0x11, 0x101, 0xFFFF, u32::MAX] {
            for x86 in [false, true] {
                assert_eq!(
                    answer(x86, int_n(0x2D), eax),
                    raised(STATUS_BREAKPOINT, 8, 7, &[u64::from(eax)])
                );
            }
        }
        for eax in [1, 3, 4, 5] {
            assert_eq!(
                answer(false, int_n(0x2D), eax),
                raised(STATUS_ACCESS_VIOLATION, 8, 8, &[1, u64::from(eax)])
            );
            assert_eq!(
                answer(true, int_n(0x2D), eax),
                raised(STATUS_BREAKPOINT, 8, 7, &[u64::from(eax)])
            );
        }
    }

    #[test]
    fn int_2e_is_a_service_gate_at_x64_and_illegal_in_wow64() {
        assert_eq!(
            answer(false, int_n(0x2E), 0x0FFF),
            TrapAnswer::SystemService
        );
        assert_eq!(
            answer(true, int_n(0x2E), 0x0FFF),
            raised(STATUS_ILLEGAL_INSTRUCTION, 5, 5, &[])
        );
    }

    #[test]
    fn vector_0x80_is_a_service_only_when_the_instruction_was_syscall() {
        let syscall = TrapSite {
            is_syscall: true,
            ..int_n(0x80)
        };
        assert_eq!(answer(false, syscall, 0x55), TrapAnswer::SystemService);
        assert_eq!(
            answer(false, int_n(0x80), 0x55),
            raised(STATUS_ACCESS_VIOLATION, 5, 5, &[0, u64::MAX])
        );
    }
}
