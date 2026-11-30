//! The optional, checkout-local exact-key image witness (bytes only; never loaded).

use crate::gate::sha256::sha256_hex;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

pub(super) const PIN: &str = "local-records/gate-store-witness.tsv";

struct Witness {
    name: String,
    key: String,
    sha: String,
}

impl Witness {
    fn relative(&self) -> PathBuf {
        Path::new(&self.name).join(&self.key).join(&self.name)
    }
}

// Build the two path components from a restricted DLL basename and numeric PE
// identity. Never treat a row as a path or a command. Key casing matches
// rdex/tests/dump_folder_corpus/twins.rs (timestamp uppercase, image size lowercase).
fn parse(text: &str) -> Result<Witness, String> {
    let line = text.strip_suffix('\n').unwrap_or(text);
    let line = line.strip_suffix('\r').unwrap_or(line);
    let mut cols = line.split('\t');
    let bad = || format!("{PIN}: expected one DLL<TAB>timestamp+image-size<TAB>SHA-256 row");
    let name = cols.next().ok_or_else(bad)?.to_ascii_lowercase();
    let key = cols.next().ok_or_else(bad)?;
    let sha = cols.next().ok_or_else(bad)?;
    let stem = name.strip_suffix(".dll").ok_or_else(bad)?;
    let device = matches!(stem, "con" | "prn" | "aux" | "nul")
        || ["com", "lpt"].iter().any(|p| {
            stem.strip_prefix(p)
                .is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
        });
    if cols.next().is_some()
        || device
        || stem.len() > 251
        || !stem
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !stem
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        || !(9..=16).contains(&key.len())
        || !key.bytes().all(|c| c.is_ascii_hexdigit())
        || key.as_bytes()[8] == b'0'
        || sha.len() != 64
        || !sha.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err(bad());
    }
    Ok(Witness {
        name,
        key: key[..8].to_ascii_uppercase() + &key[8..].to_ascii_lowercase(),
        sha: sha.to_ascii_lowercase(),
    })
}

// Only absence permits trying another root. Refuse non-files, unreadable
// candidates and size changes above the bound rather than skipping a shadow.
fn read_optional(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, String> {
    let problem = |e: std::io::Error| format!("{}: {e}", path.display());
    let meta = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        result => result.map_err(problem)?,
    };
    if !meta.is_file() || meta.len() > limit {
        return Err(format!(
            "{} must be a regular file of at most {limit} bytes",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(problem)?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(problem)?;
    if bytes.len() as u64 > limit {
        return Err(format!("{} exceeds {limit} bytes", path.display()));
    }
    Ok(Some(bytes))
}

pub(super) fn qualify(pin: &Path, roots: &[String]) -> Result<Option<PathBuf>, String> {
    let Some(raw) = read_optional(pin, 1024)? else {
        return Ok(None);
    };
    let witness = parse(std::str::from_utf8(&raw).map_err(|_| format!("{PIN}: expected UTF-8"))?)?;
    let relative = witness.relative();
    for root in roots {
        let path = Path::new(root).join(&relative);
        if let Some(bytes) = read_optional(&path, 64 * 1024 * 1024)? {
            let actual = sha256_hex(&bytes);
            if actual != witness.sha {
                return Err(format!(
                    "exact-key witness mismatch at {}: expected {}, got {actual}; a later copy cannot supersede it",
                    path.display(),
                    witness.sha
                ));
            }
            return Ok(Some(path));
        }
    }
    Err(format!(
        "pinned exact-key witness {} not found in the effective RDEX_SYMBOL_STORE roots",
        relative.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn rejects_ambiguous_paths_and_keys_before_lookup() {
        let row = |n: &str, k: &str| format!("{n}\t{k}\t{SHA}\n");
        for name in [
            "../f.dll",
            "sub/f.dll",
            "C:f.dll",
            "f.dll:data",
            "a\\f.dll",
            "CON.dll",
            "LpT1.dll",
            "m .dll",
            ".dll",
            "a..dll",
        ] {
            assert!(parse(&row(name, "112233442000")).is_err(), "{name}");
        }
        for key in [
            ".",
            "1234567",
            "AABBCCD000",
            "123456780",
            "1234567801",
            "12345678/aa",
            "12345678fffffffff",
        ] {
            assert!(parse(&row("lib.dll", key)).is_err(), "{key}");
        }
        assert!(
            parse(&format!(
                "{}{}",
                row("a.dll", "123456781"),
                row("b.dll", "123456781")
            ))
            .is_err()
        );
        assert!(parse(&row("lib.dll", "123456781").replace(SHA, &SHA[..16])).is_err());
        let parsed = parse(&format!(
            "LIB.dll\tabcdef12FE00\t{}\r\n",
            SHA.to_uppercase()
        ))
        .unwrap();
        assert_eq!(parsed.relative(), Path::new("lib.dll/ABCDEF12fe00/lib.dll"));
    }

    #[test]
    fn optional_pin_checks_the_first_occupied_key_not_any_matching_copy() {
        let dir = std::env::temp_dir().join(format!("xtask-exact-witness-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let pin = dir.join("pin");
        let roots: Vec<String> = ["one", "two"]
            .map(|s| dir.join(s).to_str().unwrap().to_owned())
            .into();
        let probe = || qualify(&pin, &roots);
        assert_eq!(probe().unwrap(), None);
        std::fs::write(&pin, format!("fixture.dll\t010203041a\t{SHA}\n")).unwrap();
        let sub = Path::new("fixture.dll/010203041a/fixture.dll");
        let a = Path::new(&roots[0]).join(sub);
        let b = Path::new(&roots[1]).join(sub);
        assert!(probe().unwrap_err().contains("not found"));
        for f in [&a, &b] {
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        }
        std::fs::write(&b, b"abc").unwrap();
        assert_eq!(probe().unwrap(), Some(b.clone()));
        std::fs::write(&a, b"abd").unwrap();
        assert!(probe().unwrap_err().contains("mismatch"));
        std::fs::write(&a, b"abc").unwrap();
        assert_eq!(probe().unwrap(), Some(a.clone()));
        std::fs::remove_file(&a).unwrap();
        std::fs::create_dir(&a).unwrap();
        assert!(probe().is_err());
        std::fs::write(&pin, vec![b'x'; 1025]).unwrap();
        assert!(probe().is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
