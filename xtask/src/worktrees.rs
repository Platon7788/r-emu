//! `cargo xtask worktrees`: every git worktree of this clone with its
//! branch, HEAD, whether `main` already contains that HEAD, whether it is
//! locked, and how many bytes its `target/` holds; and, with `--clean`,
//! the removal of those `target/` directories (task HOSTGUARD).
//!
//! Why: each worktree under `.claude/worktrees/` keeps a `target/` of 4 to
//! 13 GB, three hand cleanings were needed in one session, and a drive that
//! filled to zero crashed rustc mid-build. The owner's rule is "clean every
//! few merges, never while building", so `--clean` refuses a worktree whose
//! build directory cargo holds locked, and never removes anything but a
//! directory named `target` that is a real directory inside the worktree.
//!
//! ```text
//! cargo xtask worktrees                    list, with a total
//! cargo xtask worktrees --clean <name>     one worktree's target/ (by directory name or branch)
//! cargo xtask worktrees --clean --merged   every unlocked worktree whose HEAD main contains
//! cargo xtask worktrees --clean --main     the main checkout's target/, only when named so
//! ```

use crate::gate::room::{dir_size, gb};
use crate::util::workspace_root;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// The branch a HEAD must be contained in to count as merged.
const MERGED_INTO: &str = "main";

/// One block of `git worktree list --porcelain`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Worktree {
    pub(crate) path: PathBuf,
    pub(crate) head: Option<String>,
    /// `refs/heads/` stripped; `None` when detached or bare.
    pub(crate) branch: Option<String>,
    pub(crate) bare: bool,
    pub(crate) detached: bool,
    /// `Some(reason)` when locked; the reason may be empty.
    pub(crate) locked: Option<String>,
    pub(crate) prunable: Option<String>,
}

impl Worktree {
    /// The directory's own name, which `--clean <name>` accepts.
    pub(crate) fn name(&self) -> String {
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| self.path.display().to_string())
    }
}

/// Parse `git worktree list --porcelain`. The first block is the main
/// checkout, as git always lists it.
pub(crate) fn parse_porcelain(text: &str) -> Vec<Worktree> {
    let mut out = Vec::new();
    let mut current: Option<Worktree> = None;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            out.extend(current.take());
            continue;
        }
        let (key, value) = match line.split_once(' ') {
            Some((key, value)) => (key, Some(value)),
            None => (line, None),
        };
        if key == "worktree" {
            out.extend(current.take());
            current = Some(Worktree {
                path: PathBuf::from(value.unwrap_or_default()),
                ..Worktree::default()
            });
            continue;
        }
        let Some(worktree) = current.as_mut() else {
            continue;
        };
        match key {
            "HEAD" => worktree.head = value.map(str::to_string),
            "branch" => {
                worktree.branch =
                    value.map(|b| b.strip_prefix("refs/heads/").unwrap_or(b).to_string())
            }
            "bare" => worktree.bare = true,
            "detached" => worktree.detached = true,
            "locked" => worktree.locked = Some(value.unwrap_or_default().to_string()),
            "prunable" => worktree.prunable = Some(value.unwrap_or_default().to_string()),
            _ => {}
        }
    }
    out.extend(current);
    out
}

/// Whether `branch` contains `head`, asked of the repository at `repo`.
pub(crate) fn is_merged(repo: &Path, head: &str, branch: &str) -> Result<bool, String> {
    let status = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["merge-base", "--is-ancestor", head, branch])
        .status()
        .map_err(|e| format!("git could not be started: {e}"))?;
    match status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        other => Err(format!(
            "git merge-base --is-ancestor {head} {branch} exited with {other:?}"
        )),
    }
}

/// The `target/` of `worktree` if it may be removed: `Ok(None)` when there
/// is none, an error naming why when the path is a link, a junction or not
/// a directory. This is the one place a path to delete is made, so every
/// deletion is of a real directory named `target` directly inside the
/// worktree.
pub(crate) fn removable_target(worktree: &Path) -> Result<Option<PathBuf>, String> {
    let target = worktree.join("target");
    let meta = match std::fs::symlink_metadata(&target) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{} cannot be read: {e}", target.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{} is a link or a junction, not a directory: refusing to delete through it",
            target.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", target.display()));
    }
    Ok(Some(target))
}

/// The `.cargo-lock` files cargo holds while it builds into `target`:
/// `target/.cargo-lock`, `target/<profile>/.cargo-lock` and
/// `target/<triple>/<profile>/.cargo-lock`.
fn cargo_locks(target: &Path) -> Vec<PathBuf> {
    let mut locks = Vec::new();
    let mut dirs = vec![(target.to_path_buf(), 0)];
    while let Some((dir, depth)) = dirs.pop() {
        let lock = dir.join(".cargo-lock");
        if lock.is_file() {
            locks.push(lock);
        }
        if depth == 2 {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                dirs.push((entry.path(), depth + 1));
            }
        }
    }
    locks.sort();
    locks
}

/// `Err` naming the lock when a build holds `target`: each `.cargo-lock` is
/// opened with no sharing (which fails while any other process has it
/// open) and then locked without waiting (which fails while cargo holds
/// its lock). An error that is neither is also a refusal: a lock the gate
/// cannot inspect is not a lock it may assume free.
pub(crate) fn build_in_use(target: &Path) -> Result<(), String> {
    for lock in cargo_locks(target) {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(0);
        }
        let file = match options.open(&lock) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "{} is in use (open without sharing failed: {e}): a build is running there",
                    lock.display()
                ));
            }
        };
        if let Err(e) = file.try_lock() {
            return Err(format!(
                "{} is locked ({e}): a build is running there",
                lock.display()
            ));
        }
    }
    Ok(())
}

/// Remove `worktree`'s `target/`, refusing when a build holds it. Returns
/// the bytes freed.
pub(crate) fn clean_target(worktree: &Path) -> Result<u64, String> {
    let Some(target) = removable_target(worktree)? else {
        return Ok(0);
    };
    build_in_use(&target)?;
    let (bytes, _) = dir_size(&target);
    // `remove_dir_all` removes a link or junction met inside as itself and
    // never what it points to.
    std::fs::remove_dir_all(&target)
        .map_err(|e| format!("removing {} stopped part way: {e}", target.display()))?;
    Ok(bytes)
}

fn git_worktrees(repo: &Path) -> Result<Vec<Worktree>, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["worktree", "list", "--porcelain"])
        .output()
        .map_err(|e| format!("git could not be started: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git worktree list failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(parse_porcelain(&String::from_utf8_lossy(&output.stdout)))
}

/// What `--clean` was asked to clean.
#[derive(Debug, PartialEq, Eq)]
enum Clean {
    Named(String),
    Merged,
    Main,
}

pub(crate) fn run_worktrees(args: &[String]) -> ExitCode {
    let clean = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => None,
        ["--clean", "--merged"] => Some(Clean::Merged),
        ["--clean", "--main"] => Some(Clean::Main),
        ["--clean", name] if !name.starts_with("--") => Some(Clean::Named(name.to_string())),
        _ => {
            eprintln!(
                "usage: cargo xtask worktrees [--clean <name> | --clean --merged | --clean --main]"
            );
            return ExitCode::from(2);
        }
    };
    let repo = workspace_root();
    let worktrees = match git_worktrees(&repo) {
        Ok(w) if !w.is_empty() => w,
        Ok(_) => {
            eprintln!("xtask worktrees: git listed no worktree");
            return ExitCode::from(1);
        }
        Err(why) => {
            eprintln!("xtask worktrees: {why}");
            return ExitCode::from(1);
        }
    };
    match clean {
        None => list(&repo, &worktrees),
        Some(clean) => run_clean(&repo, &worktrees, &clean),
    }
}

fn merged_word(repo: &Path, worktree: &Worktree) -> &'static str {
    match worktree
        .head
        .as_deref()
        .map(|h| is_merged(repo, h, MERGED_INTO))
    {
        Some(Ok(true)) => "yes",
        Some(Ok(false)) => "no",
        _ => "?",
    }
}

fn list(repo: &Path, worktrees: &[Worktree]) -> ExitCode {
    println!(
        "{:<28} {:<20} {:<12} {:<6} {:<6} {:>9}",
        "worktree", "branch", "head", "merged", "locked", "target"
    );
    let mut total = 0u64;
    let mut skipped_total = 0usize;
    for (index, worktree) in worktrees.iter().enumerate() {
        let name = if index == 0 {
            format!("{} (main)", worktree.name())
        } else {
            worktree.name()
        };
        let branch = worktree.branch.clone().unwrap_or_else(|| {
            if worktree.bare {
                "(bare)"
            } else {
                "(detached)"
            }
            .to_string()
        });
        let head: String = worktree
            .head
            .as_deref()
            .unwrap_or("-")
            .chars()
            .take(12)
            .collect();
        let size = match removable_target(&worktree.path) {
            Ok(Some(target)) => {
                let (bytes, skipped) = dir_size(&target);
                total += bytes;
                skipped_total += skipped;
                gb(bytes)
            }
            Ok(None) => "none".to_string(),
            Err(_) => "link".to_string(),
        };
        let locked = if worktree.locked.is_some() {
            "yes"
        } else {
            "no"
        };
        println!(
            "{name:<28} {branch:<20} {head:<12} {:<6} {locked:<6} {size:>9}",
            merged_word(repo, worktree)
        );
    }
    println!(
        "total: {} under target/ in {} worktrees ({} unreadable entries skipped); merged means `{MERGED_INTO}` contains the HEAD",
        gb(total),
        worktrees.len(),
        skipped_total
    );
    ExitCode::SUCCESS
}

fn run_clean(repo: &Path, worktrees: &[Worktree], clean: &Clean) -> ExitCode {
    let main = &worktrees[0];
    let chosen: Vec<&Worktree> = match clean {
        Clean::Main => vec![main],
        Clean::Named(name) => {
            let found: Vec<&Worktree> = worktrees
                .iter()
                .filter(|w| w.name() == *name || w.branch.as_deref() == Some(name))
                .collect();
            match found[..] {
                [] => {
                    eprintln!(
                        "xtask worktrees: no worktree is named or on a branch named `{name}`"
                    );
                    return ExitCode::from(1);
                }
                [one] if std::ptr::eq(one, main) => {
                    eprintln!(
                        "xtask worktrees: `{name}` is the main checkout; its target/ is cleaned only by `--clean --main`"
                    );
                    return ExitCode::from(1);
                }
                [one] => vec![one],
                _ => {
                    eprintln!(
                        "xtask worktrees: `{name}` names more than one worktree; use the directory name"
                    );
                    return ExitCode::from(1);
                }
            }
        }
        Clean::Merged => {
            let mut chosen = Vec::new();
            for worktree in &worktrees[1..] {
                if merged_word(repo, worktree) != "yes" {
                    continue;
                }
                if let Some(reason) = &worktree.locked {
                    println!(
                        "skipped {}: merged but locked ({reason}); name it to clean it anyway",
                        worktree.name()
                    );
                    continue;
                }
                chosen.push(worktree);
            }
            chosen
        }
    };
    let mut freed = 0u64;
    let mut refused = 0usize;
    for worktree in chosen {
        match clean_target(&worktree.path) {
            Ok(0) => println!("{}: no target/ to remove", worktree.name()),
            Ok(bytes) => {
                freed += bytes;
                println!(
                    "removed {} ({} freed)",
                    worktree.path.join("target").display(),
                    gb(bytes)
                );
            }
            Err(why) => {
                refused += 1;
                println!("refused {}: {why}", worktree.name());
            }
        }
    }
    println!("freed {} in total; {refused} refused", gb(freed));
    if refused == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// A directory junction at `link` pointing at `target`, through `mklink /J`
/// (no privilege needed, unlike a symbolic link).
#[cfg(test)]
pub(crate) fn make_junction(link: &Path, target: &Path) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("junctions are a Windows feature".to_string());
    }
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .map_err(|e| e.to_string())?;
    if status.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&status.stderr).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::ScratchStore;

    /// Captured from this clone on 2026-10-05 (two blocks shortened), plus
    /// a detached, a bare and a prunable block.
    const PORCELAIN: &str = "worktree D:/GitHub/Rust_Projects/remu64\nHEAD 90f6d21476f511468c6fd26f3e3e8e4fe9a156c0\nbranch refs/heads/main\n\nworktree D:/GitHub/Rust_Projects/remu64/.claude/worktrees/agent-a8720a06e311e2194\nHEAD 44a77d910ac4f6b7bc746baa23fe848eeb4d88a9\nbranch refs/heads/modsrc\nlocked claude agent agent-a8720a06e311e2194 (pid 24024)\n\nworktree D:/GitHub/Rust_Projects/remu64/.claude/worktrees/wk2\nHEAD 9450ee53d9aece04a2cc4fd89d09c8a3a143e4d0\nbranch refs/heads/wk2\n\nworktree D:/x/detached\nHEAD 0123456789abcdef0123456789abcdef01234567\ndetached\nlocked\nprunable gitdir file points to non-existent location\n\nworktree D:/x/bare.git\nbare\n";

    #[test]
    fn the_porcelain_parser_reads_every_block() {
        let list = parse_porcelain(PORCELAIN);
        assert_eq!(list.len(), 5, "{list:#?}");
        assert_eq!(
            list[0].path,
            PathBuf::from("D:/GitHub/Rust_Projects/remu64")
        );
        assert_eq!(list[0].branch.as_deref(), Some("main"));
        assert_eq!(list[0].locked, None);
        assert_eq!(list[1].name(), "agent-a8720a06e311e2194");
        assert_eq!(list[1].branch.as_deref(), Some("modsrc"));
        assert_eq!(
            list[1].locked.as_deref(),
            Some("claude agent agent-a8720a06e311e2194 (pid 24024)")
        );
        assert_eq!(
            list[2].head.as_deref(),
            Some("9450ee53d9aece04a2cc4fd89d09c8a3a143e4d0")
        );
        assert!(list[3].detached && list[3].branch.is_none());
        assert_eq!(list[3].locked.as_deref(), Some(""));
        assert_eq!(
            list[3].prunable.as_deref(),
            Some("gitdir file points to non-existent location")
        );
        assert!(list[4].bare && list[4].head.is_none());
        // CRLF and a missing trailing blank line read the same.
        assert_eq!(parse_porcelain(&PORCELAIN.replace('\n', "\r\n")), list);
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .expect("git runs");
        assert!(output.status.success(), "git {args:?}: {output:?}");
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    /// A scratch repository: two commits on `main`, a branch with one more.
    /// The first commit is merged, the branch's is not, and `main` itself is.
    #[test]
    fn merged_means_main_contains_the_head() {
        let root = std::env::temp_dir().join(format!("xtask-hg-merged-{}", std::process::id()));
        let _scratch = ScratchStore(root.clone());
        std::fs::create_dir_all(&root).unwrap();
        git(&root, &["init", "-q", "-b", "main"]);
        std::fs::write(root.join("a"), "1").unwrap();
        git(&root, &["add", "a"]);
        git(&root, &["commit", "-q", "-m", "one"]);
        let first = git(&root, &["rev-parse", "HEAD"]);
        std::fs::write(root.join("a"), "2").unwrap();
        git(&root, &["commit", "-q", "-am", "two"]);
        let second = git(&root, &["rev-parse", "HEAD"]);
        git(&root, &["switch", "-q", "-c", "side"]);
        std::fs::write(root.join("a"), "3").unwrap();
        git(&root, &["commit", "-q", "-am", "three"]);
        let side = git(&root, &["rev-parse", "HEAD"]);
        assert_eq!(is_merged(&root, &first, "main"), Ok(true));
        assert_eq!(is_merged(&root, &second, "main"), Ok(true));
        assert_eq!(is_merged(&root, &side, "main"), Ok(false));
        assert!(is_merged(&root, &side, "no-such-branch").is_err());
    }

    /// A build in progress is refused by name: the lock file held open by
    /// this test (as cargo holds it) stops the clean, and nothing is
    /// removed; released, the same clean succeeds.
    #[test]
    fn a_held_build_lock_refuses_the_clean() {
        let root = std::env::temp_dir().join(format!("xtask-hg-lock-{}", std::process::id()));
        let _scratch = ScratchStore(root.clone());
        let debug = root.join("target").join("debug");
        std::fs::create_dir_all(&debug).unwrap();
        std::fs::write(debug.join("artifact"), [0u8; 100]).unwrap();
        let lock = debug.join(".cargo-lock");
        // Opened and locked the way cargo does it: default sharing, then
        // an exclusive lock.
        let held = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock)
            .unwrap();
        held.lock().unwrap();
        let err = clean_target(&root).expect_err("a held build lock must refuse the clean");
        assert!(err.contains(".cargo-lock"), "{err}");
        assert!(err.contains("a build is running there"), "{err}");
        assert!(
            debug.join("artifact").exists(),
            "the refusal removed something"
        );
        drop(held);
        assert_eq!(clean_target(&root), Ok(100));
        assert!(!root.join("target").exists());
        assert!(root.exists(), "the worktree itself must stay");
    }

    /// Nothing outside `target/` is removed: a sibling file of the worktree
    /// stays, a `target` that is a junction to another directory is refused
    /// and its destination untouched, and a junction *inside* target is
    /// removed as a link, never followed.
    #[test]
    fn nothing_outside_target_is_ever_removed() {
        let root = std::env::temp_dir().join(format!("xtask-hg-outside-{}", std::process::id()));
        let _scratch = ScratchStore(root.clone());
        let worktree = root.join("wt");
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(worktree.join("target").join("debug")).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(worktree.join("Cargo.toml"), "kept").unwrap();
        std::fs::write(elsewhere.join("precious"), "kept").unwrap();
        std::fs::write(worktree.join("target").join("debug").join("x"), [0u8; 7]).unwrap();
        // On Windows the junction must be made: a silently skipped half is the
        // half this test exists for.
        let junctions = cfg!(windows);
        if junctions {
            make_junction(&worktree.join("target").join("out"), &elsewhere).unwrap();
        }

        assert_eq!(clean_target(&worktree), Ok(7));
        assert!(worktree.join("Cargo.toml").exists());
        assert!(
            elsewhere.join("precious").exists(),
            "a junction inside target/ was followed"
        );
        assert!(!worktree.join("target").exists());

        if junctions {
            make_junction(&worktree.join("target"), &elsewhere).unwrap();
            let err = clean_target(&worktree).expect_err("a target that is a junction is refused");
            assert!(err.contains("link or a junction"), "{err}");
            assert!(elsewhere.join("precious").exists());
            std::fs::remove_dir(worktree.join("target")).unwrap();
        }
        // A worktree with no target/ has nothing to clean and loses nothing.
        assert_eq!(clean_target(&worktree), Ok(0));
        assert!(worktree.join("Cargo.toml").exists());
        // A `target` that is a file is not a build directory.
        std::fs::write(worktree.join("target"), "a file").unwrap();
        assert!(clean_target(&worktree).is_err());
        assert!(worktree.join("target").exists());
    }

    #[test]
    fn the_command_line_is_one_of_four_shapes() {
        let run = |args: &[&str]| -> ExitCode {
            run_worktrees(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>())
        };
        assert_eq!(run(&["--clean"]), ExitCode::from(2));
        assert_eq!(run(&["--clean", "--merged", "x"]), ExitCode::from(2));
        assert_eq!(run(&["--bogus"]), ExitCode::from(2));
    }
}
