//! The names each CRT helper role is known by, read as **names**: an
//! export, an import, or a symbol the caller supplies decides a kind as a
//! name ([`super::IdentitySource::Name`], `Proven`), and nothing else here
//! does. A name never decides an effect: the body is still run (task R22
//! §2.5, the precedence).
//!
//! The table is the documented spellings per role and width (MSVC, MinGW,
//! libgcc and ntdll's exports). An x86 symbol may be decorated
//! (`__chkstk`, `@__security_check_cookie@4`, `___report_gsfailure`); it is
//! read undecorated first and as written second, so an export spelled
//! `_chkstk` is found as written.

use super::CrtHelperKind;
use crate::pe_exception::HandlerKind;

/// Which roles' names, at which width: (name, x64?, role).
const ROLE_NAMES: &[(&str, bool, Role)] = &[
    ("__chkstk", true, Role::StackProbe),
    ("_alloca_probe", true, Role::StackProbe),
    ("___chkstk_ms", true, Role::StackProbe),
    ("___chkstk_ms", false, Role::StackProbe),
    ("_chkstk", false, Role::AllocaProbe),
    ("_alloca_probe", false, Role::AllocaProbe),
    ("___chkstk", false, Role::AllocaProbe),
    ("__alloca", false, Role::AllocaProbe),
    ("_alloca_probe_8", false, Role::Aligned(8)),
    ("_alloca_probe_16", false, Role::Aligned(16)),
    ("__security_check_cookie", true, Role::Cookie),
    ("__security_check_cookie", false, Role::Cookie),
    ("__report_gsfailure", true, Role::Report),
    ("__report_gsfailure", false, Role::Report),
    ("__GSHandlerCheck", true, Role::Handler(0)),
    ("__GSHandlerCheck_SEH", true, Role::Handler(1)),
    ("__GSHandlerCheck_EH", true, Role::Handler(2)),
    ("__GSHandlerCheck_EH4", true, Role::Handler(3)),
];

/// A row's role, `const`-friendly.
#[derive(Clone, Copy)]
enum Role {
    StackProbe,
    AllocaProbe,
    Aligned(u8),
    Cookie,
    Report,
    Handler(u8),
}

impl Role {
    fn kind(self) -> CrtHelperKind {
        match self {
            Role::StackProbe => CrtHelperKind::StackProbe,
            Role::AllocaProbe => CrtHelperKind::AllocaProbe,
            Role::Aligned(align) => CrtHelperKind::AllocaProbeAligned { align },
            Role::Cookie => CrtHelperKind::SecurityCheckCookie,
            Role::Report => CrtHelperKind::ReportGsFailure,
            Role::Handler(n) => CrtHelperKind::GsHandlerCheck(match n {
                0 => HandlerKind::GsHandlerCheck,
                1 => HandlerKind::GsHandlerCheckSeh,
                2 => HandlerKind::GsHandlerCheckEh,
                _ => HandlerKind::GsHandlerCheckEh4,
            }),
        }
    }
}

/// An x86 public's name without its decoration: `_name` (cdecl),
/// `_name@N` (stdcall) and `@name@N` (fastcall) all give `name`.
fn undecorate(name: &str) -> &str {
    if let Some(rest) = name.strip_prefix('@') {
        return match rest.rsplit_once('@') {
            Some((stem, digits))
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) =>
            {
                stem
            }
            _ => rest,
        };
    }
    let Some(stem) = name.strip_prefix('_') else {
        return name;
    };
    match stem.rsplit_once('@') {
        Some((plain, digits))
            if !plain.is_empty()
                && !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit()) =>
        {
            plain
        }
        _ => stem,
    }
}

fn exact(name: &str, wide: bool) -> Option<CrtHelperKind> {
    ROLE_NAMES
        .iter()
        .find(|(n, w, _)| *w == wide && *n == name)
        .map(|(_, _, role)| role.kind())
}

/// Whether `name` (after any `module!` prefix) is an import slot's,
/// `__imp_…`: the pointer the IAT holds, never a body (review I-2).
pub(super) fn is_import_slot_name(name: &str) -> bool {
    name.rsplit('!')
        .next()
        .unwrap_or(name)
        .starts_with("__imp_")
}

/// The role `name` gives a body at a width, if any: x64 names as written;
/// x86 names undecorated first, then as written. A `module!` prefix and an
/// `__imp_` prefix are dropped first.
pub(super) fn role_of_name(name: &str, wide: bool) -> Option<CrtHelperKind> {
    let bare = name.rsplit('!').next().unwrap_or(name);
    let bare = bare.strip_prefix("__imp_").unwrap_or(bare);
    if wide {
        return exact(bare, true);
    }
    exact(undecorate(bare), false).or_else(|| exact(bare, false))
}

/// Whether `library` is one the CRT helpers are imported from: the loader
/// and the system's CRT and Win32 base libraries (controller ruling N2,
/// 2026-10-23). Compared without case and without a `.dll` suffix:
/// `ntdll`, `kernelbase` and `kernel32` exactly; `ucrtbase*`,
/// `vcruntime*`, `msvcr*` (`msvcrt`, `msvcr120`, ...) and `api-ms-win-*`
/// as prefixes. The kernel's two loaders of the role, `ntoskrnl.exe` and
/// `win32k.sys`, are the same kind for a driver: L1's
/// `System32\win32kbase_rs.sys` imports `WIN32K.SYS!__chkstk` (measured
/// 2026-10-23, task R22 S4; the ruling's list named the user-mode ones).
pub(super) fn crt_library(library: &str) -> bool {
    let lower = library.to_ascii_lowercase();
    let stem = lower.strip_suffix(".dll").unwrap_or(&lower);
    matches!(
        stem,
        "ntdll" | "kernelbase" | "kernel32" | "ntoskrnl.exe" | "win32k.sys"
    ) || ["ucrtbase", "vcruntime", "msvcr", "api-ms-win-"]
        .iter()
        .any(|prefix| stem.starts_with(prefix))
}

/// The role an import gives at this width: its name's role
/// ([`role_of_name`]), and only when its library is a [`crt_library`]. An
/// import of a role's name from any other library gives no role (ruling
/// N2): the import directory is the image's to write.
pub(super) fn role_of_import(library: &str, name: &str, wide: bool) -> Option<CrtHelperKind> {
    crt_library(library)
        .then(|| role_of_name(name, wide))
        .flatten()
}

/// [`role_of_import`] of a `library!function` spelling, as the sandbox
/// names an import; no `!` is no library, and gives no role.
pub(super) fn role_of_reached(reached: &str, wide: bool) -> Option<CrtHelperKind> {
    let (library, name) = reached.rsplit_once('!')?;
    role_of_import(library, name, wide)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_role_comes_from_an_import_only_of_a_crt_or_loader_library() {
        for library in [
            "ntdll.dll",
            "KERNELBASE.dll",
            "KERNEL32.DLL",
            "ucrtbase.dll",
            "ucrtbased.dll",
            "VCRUNTIME140.dll",
            "vcruntime140d.dll",
            "msvcrt.dll",
            "MSVCR120.dll",
            "api-ms-win-crt-private-l1-1-0.dll",
            "ntdll",
            "WIN32K.SYS",
            "ntoskrnl.exe",
        ] {
            assert!(crt_library(library), "{library}");
            assert_eq!(
                role_of_import(library, "_alloca_probe", false),
                Some(CrtHelperKind::AllocaProbe),
                "{library}"
            );
        }
        for library in [
            "evil.dll",
            "ntdll2.dll",
            "kernel32x.dll",
            "user32.dll",
            "win32kfull.sys",
            "ntoskrnl.dll",
            "msvcp140.dll",
            "",
        ] {
            assert!(!crt_library(library), "{library}");
            assert_eq!(role_of_import(library, "_alloca_probe", false), None);
        }
        assert_eq!(
            role_of_reached("ntdll.dll!__chkstk", true),
            Some(CrtHelperKind::StackProbe)
        );
        assert_eq!(role_of_reached("evil.dll!__chkstk", true), None);
        assert_eq!(role_of_reached("__chkstk", true), None);
    }

    #[test]
    fn every_spelling_reads_as_its_role_at_its_width_only() {
        for (name, kind) in [
            ("__chkstk", CrtHelperKind::AllocaProbe),
            ("_chkstk", CrtHelperKind::AllocaProbe),
            ("__alloca_probe", CrtHelperKind::AllocaProbe),
            (
                "_alloca_probe_16",
                CrtHelperKind::AllocaProbeAligned { align: 16 },
            ),
            (
                "__alloca_probe_8",
                CrtHelperKind::AllocaProbeAligned { align: 8 },
            ),
            (
                "@__security_check_cookie@4",
                CrtHelperKind::SecurityCheckCookie,
            ),
            ("___report_gsfailure", CrtHelperKind::ReportGsFailure),
            ("___chkstk_ms", CrtHelperKind::StackProbe),
            ("ntdll.dll!_chkstk", CrtHelperKind::AllocaProbe),
        ] {
            assert_eq!(role_of_name(name, false), Some(kind), "{name}");
        }
        assert_eq!(
            role_of_name("__chkstk", true),
            Some(CrtHelperKind::StackProbe)
        );
        assert_eq!(
            role_of_name("__GSHandlerCheck_EH4", true),
            Some(CrtHelperKind::GsHandlerCheck(
                HandlerKind::GsHandlerCheckEh4
            ))
        );
        // No alloca probe and no language handler at the other width, and
        // the CRT's neighbours of the roles are no role.
        assert_eq!(role_of_name("_alloca_probe_16", true), None);
        assert_eq!(role_of_name("__GSHandlerCheck", false), None);
        for name in [
            "__GSHandlerCheckCommon",
            "__report_securityfailure",
            "__security_init_cookie",
            "memset",
        ] {
            assert_eq!(role_of_name(name, true), None, "{name}");
            assert_eq!(role_of_name(name, false), None, "{name}");
        }
    }
}
