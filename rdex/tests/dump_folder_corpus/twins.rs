//! HOST-26300 F4: identity-bound twins, with separately declared absence.
//! Local runtime records attest the exact fetched bytes verified on their date;
//! they are dump-derived, never tracked, and not a corpus comparison result.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use crate::host_files;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Identity {
    pub name: String,
    pub bitness: u16,
    pub timestamp: u32,
    pub size: u64,
}

impl std::fmt::Display for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {}-bit TimeDateStamp {:#010x} SizeOfImage {:#x}",
            self.name, self.bitness, self.timestamp, self.size
        )
    }
}

impl Identity {
    pub fn of(name: &str, bytes: &[u8], restored_size: Option<u64>) -> Option<Self> {
        let word = |at: usize| Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
        let dword = |at: usize| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
        if bytes.get(..2)? != b"MZ" {
            return None;
        }
        let pe = dword(0x3c)? as usize;
        if bytes.get(pe..pe + 4)? != b"PE\0\0" {
            return None;
        }
        let bitness = match (word(pe + 4)?, word(pe + 24)?) {
            (0x14c, 0x10b) => 32,
            (0x8664, 0x20b) => 64,
            _ => return None,
        };
        Some(Self {
            name: name.to_ascii_lowercase(),
            bitness,
            timestamp: dword(pe + 8)?,
            size: restored_size.unwrap_or(u64::from(dword(pe + 24 + 56)?)),
        })
    }

    fn store_key(&self) -> String {
        format!("{:08X}{:x}", self.timestamp, self.size)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    EmbeddedValid,
    CatalogValid,
    MsdlProvenance,
}

impl std::fmt::Display for Tier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::EmbeddedValid => "embedded-valid Microsoft signature",
            Self::CatalogValid => "live catalog-valid Microsoft signature",
            Self::MsdlProvenance => "msdl-provenance (NotSigned; old catalog unavailable)",
        })
    }
}

#[derive(Clone, Debug)]
pub struct Twin {
    pub path: PathBuf,
    pub tier: Tier,
}

#[derive(Clone, Debug)]
pub enum Outcome {
    Available(Twin),
    Unavailable,
}

fn record_rows(text: &str) -> impl Iterator<Item = Vec<&str>> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split('\t').collect())
}

fn recorded_identity(row: &[&str]) -> Identity {
    assert!(row.len() >= 4, "malformed twin identity record: {row:?}");
    Identity {
        name: row[0].to_ascii_lowercase(),
        bitness: row[1].parse().expect("recorded bitness"),
        timestamp: u32::from_str_radix(row[2].trim_start_matches("0x"), 16)
            .expect("recorded timestamp"),
        size: u64::from_str_radix(row[3].trim_start_matches("0x"), 16)
            .expect("recorded image size"),
    }
}

#[derive(Debug)]
struct Records {
    unavailable: Vec<Identity>,
    profile_cohort: Vec<Identity>,
    verified: String,
}

fn read_records(directory: &Path, required: bool) -> Option<Records> {
    let read = |name: &str| {
        let path = directory.join(name);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                let why = format!("{} cannot be read ({error})", path.display());
                if required {
                    panic!(
                        "{why}, so this did not measure the identity-bound twin records; the local dump-folder corpus is required here (RDEX_REQUIRE_DUMP_FOLDER_CORPUS=1)"
                    );
                }
                eprintln!("skipping the identity-bound twin records: {why}");
                return None;
            }
        };
        Some(text)
    };
    let unavailable = read("unavailable-twins.tsv")?;
    let profile_cohort = read("profile-cohort.tsv")?;
    let verified = read("verified-twins.tsv")?;
    Some(Records {
        unavailable: record_rows(&unavailable)
            .map(|row| recorded_identity(&row))
            .collect(),
        profile_cohort: record_rows(&profile_cohort)
            .map(|row| recorded_identity(&row))
            .collect(),
        verified,
    })
}

fn records() -> Option<&'static Records> {
    static RECORDS: OnceLock<Option<Records>> = OnceLock::new();
    RECORDS
        .get_or_init(|| {
            let required = std::env::var("RDEX_REQUIRE_DUMP_FOLDER_CORPUS").as_deref() == Ok("1");
            let local =
                crate::dump_folder_local::local(required, "the identity-bound twin records")?;
            read_records(&local.records, required)
        })
        .as_ref()
}

/// Missing local records skip the whole corpus, never substitute empty lists.
/// Under the corpus's strict flag the reader instead fails naming the file.
pub fn records_available() -> bool {
    records().is_some()
}

fn unavailable() -> &'static [Identity] {
    &records()
        .expect("twin records checked before lookup")
        .unavailable
}

fn profile_cohort() -> &'static [Identity] {
    &records()
        .expect("twin records checked before lookup")
        .profile_cohort
}

fn verified() -> &'static str {
    &records()
        .expect("twin records checked before lookup")
        .verified
}

/// Keep the original cohort even when a live filename vanishes, plus
/// exact twin records and current bitness-matching system filenames.
/// The cohort grants scope only, never permission to remain unavailable.
pub fn profile_in_scope(id: &Identity, view_bitness: u16) -> bool {
    let windows = std::env::var_os("SystemRoot").map(PathBuf::from);
    profile_in_scope_for_view_with_root(id, view_bitness, windows.as_deref())
}

fn profile_in_scope_with_root(id: &Identity, windows: Option<&Path>) -> bool {
    profile_in_scope_for_view_with_root(id, id.bitness, windows)
}

fn profile_in_scope_for_view_with_root(
    id: &Identity,
    view_bitness: u16,
    windows: Option<&Path>,
) -> bool {
    if profile_cohort().contains(id)
        || unavailable().contains(id)
        || record_rows(verified()).any(|row| recorded_identity(&row) == *id)
    {
        return true;
    }
    // The old profile used the snapshot world's system directory. A new
    // native-world DLL in a WOW64 snapshot is not a new legacy candidate.
    // Historical/attested identities above retain scope independently.
    if id.bitness != view_bitness {
        return false;
    }
    let directory = match id.bitness {
        32 => "SysWOW64",
        64 => "System32",
        _ => return false,
    };
    windows.is_some_and(|root| root.join(directory).join(&id.name).is_file())
}

fn run_signature_verifier<T>(
    mut run: impl FnMut(&str) -> std::io::Result<T>,
) -> std::io::Result<T> {
    match run("pwsh.exe") {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => run("powershell.exe"),
        result => result,
    }
}

fn signature_tier(signature: &serde_json::Value) -> Result<Tier, String> {
    let subject = signature["subject"].as_str().unwrap_or("");
    if signature["status"] != "Valid"
        || !(subject.starts_with("CN=Microsoft Windows,")
            || subject.starts_with("CN=Microsoft Corporation,")
            || subject.starts_with("CN=Microsoft Windows Software Compatibility Publisher,"))
    {
        return Err(format!("no admitted Microsoft signature: {signature}"));
    }
    match signature["signature_type"].as_str() {
        Some("Authenticode") => Ok(Tier::EmbeddedValid),
        Some("Catalog") => Ok(Tier::CatalogValid),
        _ => Err(format!("unknown Microsoft signature type: {signature}")),
    }
}

fn attest(path: &Path, id: &Identity, bytes: &[u8]) -> Result<Tier, String> {
    let digest = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    // These digests were checked independently against the controller's
    // exact-identity HTTPS fetch and Get-AuthenticodeSignature. Pinning the
    // bytes in the local runtime record keeps the historical provenance exact.
    for row in record_rows(verified()) {
        if recorded_identity(&row) == *id && row[4] == digest {
            return match row[5] {
                "embedded-valid" => Ok(Tier::EmbeddedValid),
                "msdl-provenance" => Ok(Tier::MsdlProvenance),
                other => Err(format!("unknown twin provenance tier {other}")),
            };
        }
    }
    // A previously unavailable twin that returns must be used, not hidden
    // behind the closed list. A new Microsoft-signed file is admissible;
    // a new NotSigned digest needs its own explicit provenance decision.
    let output = run_signature_verifier(|shell| {
        std::process::Command::new(shell)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$ErrorActionPreference='Stop'; $s=Get-AuthenticodeSignature -FilePath $env:RDEX_TWIN_PATH; @{status=$s.Status.ToString();subject=$s.SignerCertificate.Subject;signature_type=$s.SignatureType.ToString()}|ConvertTo-Json -Compress",
            ])
            .env("RDEX_TWIN_PATH", path)
            .output()
    })
    .map_err(|error| format!("{id}: verifying {}: {error}", path.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{id}: signature verification of {} exited {}: {}",
            path.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let signature: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("{id}: signature response: {error}"))?;
    signature_tier(&signature).map_err(|error| format!("{id}: {}: {error}", path.display()))
}

/// One test's lookups and comparison obligations. Each returned instance
/// must be acknowledged after its actual comparison, even for a listed ID.
pub struct Lookup {
    symbol_roots: Vec<PathBuf>,
    host_dirs: Vec<PathBuf>,
    cache: BTreeMap<Identity, Outcome>,
    pending: BTreeMap<Identity, usize>,
    enumeration_failures: Vec<host_files::HostReadFailure>,
}

impl Lookup {
    pub fn new() -> Self {
        Self::with_enumerator(std::env::var_os("SystemRoot").map(PathBuf::from), |path| {
            std::fs::read_dir(path).map(|entries| {
                entries
                    .map(|entry| entry.map(|entry| entry.path()))
                    .collect()
            })
        })
    }

    fn with_enumerator(
        windows: Option<PathBuf>,
        enumerate: impl FnOnce(&Path) -> std::io::Result<Vec<std::io::Result<PathBuf>>>,
    ) -> Self {
        let mut host_dirs = Vec::new();
        let mut enumeration_failures = Vec::new();
        if let Some(windows) = windows {
            host_dirs.extend([windows.join("System32"), windows.join("SysWOW64")]);
            let path = windows.join("WinSxS");
            let mut failed = |error: std::io::Error| {
                enumeration_failures.push(host_files::HostReadFailure {
                    path: path.clone(),
                    kind: error.kind(),
                    os_code: error.raw_os_error(),
                    text: error.to_string(),
                    reread: false,
                });
            };
            match enumerate(&path) {
                Ok(entries) => {
                    for entry in entries {
                        match entry {
                            Ok(path) => host_dirs.push(path),
                            Err(error) => failed(error),
                        }
                    }
                }
                Err(error) => failed(error),
            }
        }
        let mut lookup = Self::with_locations(crate::symbol_store::roots(), host_dirs);
        lookup.enumeration_failures = enumeration_failures;
        lookup
    }

    fn with_locations(symbol_roots: Vec<PathBuf>, host_dirs: Vec<PathBuf>) -> Self {
        Self {
            symbol_roots,
            host_dirs,
            cache: BTreeMap::new(),
            pending: BTreeMap::new(),
            enumeration_failures: Vec::new(),
        }
    }

    pub fn resolve(
        &mut self,
        id: &Identity,
        unread: &mut host_files::HostFiles,
    ) -> Result<Outcome, String> {
        self.resolve_with(id, unread, attest)
    }

    fn resolve_with(
        &mut self,
        id: &Identity,
        unread: &mut host_files::HostFiles,
        mut verify: impl FnMut(&Path, &Identity, &[u8]) -> Result<Tier, String>,
    ) -> Result<Outcome, String> {
        // An incomplete search cannot establish that a generation is gone,
        // even if the identity is on the closed absence list.
        if !self.enumeration_failures.is_empty() {
            for failure in &self.enumeration_failures {
                unread.leave_out(failure.clone());
            }
            return Err(format!(
                "twin search enumeration unread: {}",
                unread.report()
            ));
        }
        let outcome = if let Some(outcome) = self.cache.get(id) {
            outcome.clone()
        } else {
            // Exact-key store candidates first: recovered generation twins
            // need not probe every unrelated WinSxS directory each time.
            let candidates = self
                .symbol_roots
                .iter()
                .map(|root| {
                    (
                        root.join(&id.name).join(id.store_key()).join(&id.name),
                        true,
                    )
                })
                .chain(self.host_dirs.iter().map(|dir| (dir.join(&id.name), false)));
            let mut found = None;
            for (path, exact_key) in candidates {
                let bytes = match host_files::read(&path) {
                    Ok(bytes) => bytes,
                    Err(failure) => {
                        if !failure.is_absent() {
                            unread.leave_out(failure);
                        }
                        continue;
                    }
                };
                if Identity::of(&id.name, &bytes, None).as_ref() != Some(id) {
                    if exact_key {
                        return Err(format!(
                            "{id}: exact-key symbol-store file {} has the wrong PE identity",
                            path.display()
                        ));
                    }
                    continue;
                }
                let tier = verify(&path, id, &bytes)?;
                found = Some(Twin { path, tier });
                break;
            }
            let outcome = match found {
                Some(twin) => Outcome::Available(twin),
                None if unavailable().contains(id) => Outcome::Unavailable,
                None => {
                    return Err(format!(
                        "{id}: unavailable identity is not on the closed generation-gone list"
                    ));
                }
            };
            self.cache.insert(id.clone(), outcome.clone());
            outcome
        };
        if matches!(outcome, Outcome::Available(_)) {
            *self.pending.entry(id.clone()).or_default() += 1;
        }
        Ok(outcome)
    }

    pub fn compared(&mut self, id: &Identity) {
        let pending = self.pending.get_mut(id).expect("twin was returned");
        assert!(*pending > 0, "{id}: comparison acknowledged twice");
        *pending -= 1;
    }

    pub fn finish(&self) -> Result<(), String> {
        let missing: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, count)| **count != 0)
            .map(|(id, count)| format!("{id}: {count} available twin instance(s) not compared"))
            .collect();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(missing.join("\n"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_verified_record_names_the_file_in_strict_mode_and_skips_otherwise() {
        let directory =
            std::env::temp_dir().join(format!("rdex-twin-records-fixture-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        for name in ["unavailable-twins.tsv", "profile-cohort.tsv"] {
            std::fs::write(directory.join(name), b"# synthetic empty record\n").unwrap();
        }
        let failure = std::panic::catch_unwind(|| read_records(&directory, true)).unwrap_err();
        let message = failure
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| failure.downcast_ref::<&str>().copied())
            .expect("the strict failure names the unread record");
        assert!(message.contains("verified-twins.tsv"), "{message}");
        assert!(
            message.contains(&directory.display().to_string()),
            "{message}"
        );
        assert!(read_records(&directory, false).is_none());
        for name in ["unavailable-twins.tsv", "profile-cohort.tsv"] {
            std::fs::remove_file(directory.join(name)).unwrap();
        }
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn winsxs_enumeration_failures_are_unread_not_unavailable() {
        if !records_available() {
            return;
        }
        for at_open in [true, false] {
            let windows = std::env::temp_dir().join("rdex-twin-enumeration-error-fixture");
            let expected_path = windows.join("WinSxS");
            let mut lookup = Lookup::with_enumerator(Some(windows), |path| {
                assert_eq!(path, expected_path);
                let error = std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected WinSxS enumeration failure",
                );
                if at_open {
                    Err(error)
                } else {
                    Ok(vec![Err(error)])
                }
            });
            // Do not consult a real symbol store: this is the direction in
            // which a listed absent identity used to excuse the failed search.
            lookup.symbol_roots.clear();
            let mut unread = host_files::HostFiles::new();
            let error = lookup
                .resolve_with(&unavailable()[0], &mut unread, |_, _, _| {
                    panic!("no twin was supplied")
                })
                .unwrap_err();
            assert_eq!(unread.count(), 1);
            assert_eq!(unread.left_out()[0].path, expected_path);
            assert!(
                error.contains("injected WinSxS enumeration failure"),
                "{error}"
            );
            assert!(
                error.contains(&expected_path.display().to_string()),
                "{error}"
            );
            println!("expected unread red control: {error}");
        }
    }

    #[test]
    fn microsoft_software_compatibility_publisher_is_a_verified_microsoft_signer() {
        let mut response = serde_json::json!({
            "status": "Valid", "signature_type": "Authenticode",
            "subject": "CN=Microsoft Windows Software Compatibility Publisher, O=Microsoft Corporation, C=US"
        });
        assert_eq!(signature_tier(&response).unwrap(), Tier::EmbeddedValid);
        response["status"] = "NotSigned".into();
        assert!(signature_tier(&response).is_err());
    }

    #[test]
    fn a_new_other_world_filename_does_not_expand_the_original_profile_cohort() {
        if !records_available() {
            return;
        }
        let id = Identity {
            name: "fixture64.dll".into(),
            bitness: 64,
            timestamp: 1,
            size: 0x2000,
        };
        let root = std::env::temp_dir().join(format!("rdex-f4-other-world-{}", std::process::id()));
        let directory = root.join("System32");
        std::fs::create_dir_all(&directory).unwrap();
        let file = directory.join(&id.name);
        std::fs::write(&file, b"synthetic scope fixture").unwrap();
        let own = profile_in_scope_for_view_with_root(&id, 64, Some(&root));
        let other = profile_in_scope_for_view_with_root(&id, 32, Some(&root));
        std::fs::remove_file(&file).unwrap();
        std::fs::remove_dir(directory).unwrap();
        std::fs::remove_dir(root).unwrap();
        assert!(own);
        assert!(
            !other,
            "a current other-world filename broadened the legacy profile cohort"
        );
        // A historical cohort identity never disappears merely because a
        // captured view omits its own world's current filename.
        assert!(profile_in_scope_for_view_with_root(
            &profile_cohort()[0],
            32,
            None
        ));
    }

    #[test]
    fn parsed_signature_type_keeps_embedded_and_catalog_tiers_distinct() {
        let mut response = serde_json::json!({
            "status": "Valid", "subject": "CN=Microsoft Windows, fixture",
            "signature_type": "Authenticode"
        });
        assert_eq!(signature_tier(&response).unwrap(), Tier::EmbeddedValid);
        response["signature_type"] = "Catalog".into();
        assert_eq!(signature_tier(&response).unwrap(), Tier::CatalogValid);
        assert_eq!(
            Tier::CatalogValid.to_string(),
            "live catalog-valid Microsoft signature"
        );
    }

    #[test]
    fn parsed_signature_response_fails_closed_on_unadmitted_type_status_or_signer() {
        let valid = serde_json::json!({
            "status": "Valid", "subject": "CN=Microsoft Corporation, fixture",
            "signature_type": "Catalog"
        });
        for field in ["signature_type", "status", "subject"] {
            let mut response = valid.clone();
            response[field] = "unknown".into();
            assert!(signature_tier(&response).is_err(), "{response}");
            response.as_object_mut().unwrap().remove(field);
            assert!(signature_tier(&response).is_err(), "{response}");
        }
        let mut not_signed = valid;
        not_signed["status"] = "NotSigned".into();
        assert!(signature_tier(&not_signed).is_err());
    }

    #[test]
    fn profile_scope_keeps_recorded_identities_without_a_live_filename() {
        if !records_available() {
            return;
        }
        let cohort_unique: std::collections::BTreeSet<_> = profile_cohort().iter().collect();
        assert_eq!(cohort_unique.len(), profile_cohort().len());
        for id in profile_cohort()
            .iter()
            .chain(unavailable())
            .cloned()
            .chain(record_rows(verified()).map(|row| recorded_identity(&row)))
        {
            assert!(profile_in_scope_with_root(&id, None), "{id}");
        }
    }

    #[test]
    fn a_cohort_only_identity_without_a_live_filename_is_still_in_scope_and_red() {
        if !records_available() {
            return;
        }
        let id = profile_cohort()
            .iter()
            .find(|id| {
                !unavailable().contains(id)
                    && !record_rows(verified()).any(|row| recorded_identity(&row) == **id)
            })
            .expect("the historical cohort includes live-only identities")
            .clone();
        assert!(profile_in_scope_with_root(&id, None));
        let error = Lookup::with_locations(Vec::new(), Vec::new())
            .resolve(&id, &mut host_files::HostFiles::new())
            .unwrap_err();
        println!("expected historical-cohort red control: {error}");
        assert!(error.contains("not on the closed generation-gone list"));
    }

    #[test]
    fn profile_scope_requires_the_matching_bitness_system_filename() {
        if !records_available() {
            return;
        }
        let mut id = Identity {
            name: "fixture.dll".into(),
            bitness: 32,
            timestamp: 1,
            size: 0x2000,
        };
        let root = std::env::temp_dir().join(format!("rdex-f4-scope-{}", std::process::id()));
        let directory = root.join("SysWOW64");
        std::fs::create_dir_all(&directory).unwrap();
        let file = directory.join(&id.name);
        std::fs::write(&file, b"synthetic scope fixture").unwrap();
        assert!(profile_in_scope_with_root(&id, Some(&root)));
        id.bitness = 64;
        assert!(!profile_in_scope_with_root(&id, Some(&root)));
        id.bitness = 32;
        std::fs::remove_file(&file).unwrap();
        assert!(!profile_in_scope_with_root(&id, Some(&root)));
        std::fs::remove_dir(directory).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn an_unknown_identity_within_profile_scope_still_fails_resolution() {
        if !records_available() {
            return;
        }
        let mut id = unavailable()[0].clone();
        id.timestamp ^= 1;
        let root = std::env::temp_dir().join(format!("rdex-f4-scope-red-{}", std::process::id()));
        let directory = root.join(if id.bitness == 32 {
            "SysWOW64"
        } else {
            "System32"
        });
        std::fs::create_dir_all(&directory).unwrap();
        let file = directory.join(&id.name);
        std::fs::write(&file, b"synthetic scope fixture").unwrap();
        assert!(profile_in_scope_with_root(&id, Some(&root)));
        let error = Lookup::with_locations(Vec::new(), Vec::new())
            .resolve(&id, &mut host_files::HostFiles::new())
            .unwrap_err();
        println!("expected in-scope red control: {error}");
        assert!(error.contains("not on the closed generation-gone list"));
        std::fs::remove_file(file).unwrap();
        std::fs::remove_dir(directory).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn signature_runner_falls_back_only_for_a_missing_pwsh_executable() {
        let mut calls = Vec::new();
        let value = run_signature_verifier(|shell| {
            calls.push(shell.to_string());
            if shell == "pwsh.exe" {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            } else {
                Ok(false)
            }
        })
        .unwrap();
        assert!(!value);
        assert_eq!(calls, ["pwsh.exe", "powershell.exe"]);

        calls.clear();
        let bad_verdict = run_signature_verifier(|shell| {
            calls.push(shell.to_string());
            Ok(false)
        })
        .unwrap();
        assert!(!bad_verdict);
        assert_eq!(calls, ["pwsh.exe"], "a bad verdict must not retry");

        calls.clear();
        let error = run_signature_verifier::<()>(|shell| {
            calls.push(shell.to_string());
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        })
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(calls, ["pwsh.exe"], "non-NotFound errors must not retry");
    }

    fn fixture_bytes(id: &Identity) -> Vec<u8> {
        let mut bytes = vec![0u8; 0x200];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let (machine, magic): (u16, u16) = if id.bitness == 64 {
            (0x8664, 0x20b)
        } else {
            (0x14c, 0x10b)
        };
        bytes[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        bytes[0x88..0x8c].copy_from_slice(&id.timestamp.to_le_bytes());
        bytes[0x98..0x9a].copy_from_slice(&magic.to_le_bytes());
        bytes[0xd0..0xd4].copy_from_slice(&(id.size as u32).to_le_bytes());
        bytes
    }

    #[test]
    fn first_exact_key_with_wrong_bytes_does_not_fall_through() {
        let id = Identity {
            name: "fixture.dll".into(),
            bitness: 32,
            timestamp: 0x1234abcd,
            size: 0x5a00,
        };
        let dir = std::env::temp_dir().join(format!("rdex-first-key-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let roots = [dir.join("first"), dir.join("second")];
        let relative = Path::new(&id.name).join(id.store_key()).join(&id.name);
        let first = roots[0].join(&relative);
        let second = roots[1].join(&relative);
        std::fs::create_dir_all(first.parent().unwrap()).unwrap();
        std::fs::create_dir_all(second.parent().unwrap()).unwrap();
        let good = fixture_bytes(&id);
        let mut other = good.clone();
        other[0x180] ^= 1; // Identical PE identity, different bytes.
        std::fs::write(&second, &good).unwrap();
        let check = || {
            Lookup::with_locations(roots.to_vec(), Vec::new()).resolve_with(
                &id,
                &mut host_files::HostFiles::new(),
                |_, _, bytes| {
                    if bytes == good {
                        Ok(Tier::EmbeddedValid)
                    } else {
                        Err("wrong fixture bytes".into())
                    }
                },
            )
        };
        assert!(matches!(check(), Ok(Outcome::Available(_))));
        std::fs::write(&first, other).unwrap();
        assert_eq!(check().unwrap_err(), "wrong fixture bytes");
        std::fs::write(&first, b"not an image").unwrap();
        assert!(check().unwrap_err().contains("wrong PE identity"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_unlisted_missing_identity_is_red_not_an_unavailable_pass() {
        if !records_available() {
            return;
        }
        let id = Identity {
            name: "fixture.dll".into(),
            bitness: 64,
            timestamp: 1,
            size: 0x2000,
        };
        let mut lookup = Lookup::with_locations(Vec::new(), Vec::new());
        let error = lookup
            .resolve(&id, &mut host_files::HostFiles::new())
            .unwrap_err();
        println!("expected red control: {error}");
        assert!(
            error.contains("not on the closed generation-gone list"),
            "{error}"
        );
    }

    #[test]
    fn a_returned_listed_twin_must_be_compared_not_excused_as_unavailable() {
        if !records_available() {
            return;
        }
        let id = unavailable()[0].clone();
        let root = std::env::temp_dir().join(format!("rdex-f4-twin-{}", std::process::id()));
        let path = root.join(&id.name).join(id.store_key()).join(&id.name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, fixture_bytes(&id)).unwrap();
        let mut lookup = Lookup::with_locations(vec![root.clone()], Vec::new());
        let outcome = lookup
            .resolve_with(&id, &mut host_files::HostFiles::new(), |_, _, _| {
                Ok(Tier::EmbeddedValid)
            })
            .unwrap();
        assert!(
            matches!(outcome, Outcome::Available(_)),
            "a returned twin was hidden by the list"
        );
        let error = lookup.finish().unwrap_err();
        println!("expected red control: {error}");
        assert!(
            error.contains("available twin instance(s) not compared"),
            "{error}"
        );
        lookup.compared(&id);
        assert!(lookup.finish().is_ok());
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(path.parent().unwrap()).unwrap();
        std::fs::remove_dir(root.join(&id.name)).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn restored_size_not_the_inflated_capture_header_keys_the_twin() {
        if !records_available() {
            return;
        }
        let id = unavailable()[0].clone();
        let mut inflated = fixture_bytes(&id);
        inflated[0xd0..0xd4].copy_from_slice(&((id.size + 0x1000) as u32).to_le_bytes());
        assert_ne!(Identity::of(&id.name, &inflated, None), Some(id.clone()));
        assert_eq!(Identity::of(&id.name, &inflated, Some(id.size)), Some(id));
    }

    #[test]
    fn verified_tiers_are_distinct_and_every_record_is_unique() {
        if !records_available() {
            return;
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut tiers = std::collections::BTreeSet::new();
        for row in record_rows(verified()) {
            assert_eq!(row.len(), 6);
            assert_eq!(row[4].len(), 64);
            assert!(seen.insert(recorded_identity(&row)), "duplicate identity");
            assert!(matches!(row[5], "embedded-valid" | "msdl-provenance"));
            tiers.insert(row[5]);
        }
        assert_eq!(tiers.len(), 2);
        let absent: std::collections::BTreeSet<_> = unavailable().iter().collect();
        assert_eq!(absent.len(), unavailable().len());
        assert!(unavailable().iter().all(|id| !seen.contains(id)));
    }
}
