//! Harness-side transport for a *closed* set of protected-mode arithmetic and data-transfer
//! fixtures. The helper is built from this test binary's embedded C source.
//! Neither a path to another program nor bytes to execute cross the protocol.

use super::X86State;
use std::{
    fs,
    io::{self, Read, Write},
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    sync::mpsc::{self, Receiver, Sender},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const MAGIC: u32 = 0x3757_4858;
const UNAVAILABLE: i32 = 77;
const WINDOW: usize = 3072;
const MAX_FIXTURE: usize = 256;
const REQUEST_BYTES: usize = (3 + 8 + 2) * 4 + 8 * 16 + WINDOW;
const REPLY_BYTES: usize = (4 + 8 + 2) * 4 + 8 * 16 + WINDOW + 4 + MAX_FIXTURE;
const TIMEOUT: Duration = Duration::from_secs(30);

pub(super) const DATA_BASE: u64 = 0x2000_0000;
/// CS, SS, DS, ES, FS, GS of the closed worker. Deliberately different so
/// using the wrong register cannot pass either PUSH width by coincidence.
pub(super) const SELECTORS: [u16; 6] = [0x11b, 0x223, 0x32b, 0x433, 0x53b, 0x643];
const FIRST_SAVE: u32 = 613;
const FIRST_MASK: u32 = FIRST_SAVE + 3;
const FIRST_FAULT: u32 = FIRST_MASK + 2;
const WORD_AND: u32 = FIRST_FAULT + 3;
const CACHE_FLUSH: u32 = WORD_AND + 1;
const FORM_COUNT: u32 = CACHE_FLUSH + 2;
pub(super) fn is_fault_form(form: u32) -> bool {
    (FIRST_FAULT..WORD_AND).contains(&form)
}
fn fixture_capacity(form: u32) -> usize {
    if (FIRST_SAVE..FIRST_MASK).contains(&form) {
        1024
    } else {
        MAX_FIXTURE
    }
}
fn reply_size(form: u32) -> usize {
    REPLY_BYTES - MAX_FIXTURE + fixture_capacity(form) + if is_fault_form(form) { 12 } else { 0 }
}
pub(super) enum Profile {
    Scalar,
    Avx,
    Avx2,
    EvexMask,
    Faults,
}

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        // Never a name this process used before: Windows refuses to create a
        // directory while a removed one of that name is still going away.
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        for _ in 0..128 {
            let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("fixed_whp-{}-{number}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("creating WHP worker directory: {e}"),
            }
        }
        panic!("no fresh WHP worker directory");
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("WHP worker cleanup {}: {e}", self.0.display());
        }
    }
}

fn read_exact_vec(reader: &mut impl Read, n: usize) -> io::Result<Vec<u8>> {
    let mut result = vec![0; n];
    reader.read_exact(&mut result)?;
    Ok(result)
}

// Blocking writes, including a full pipe if the child never reads, stay off
// the test thread. Each row, startup, clean EOF, and final exit are bounded.
fn pump(
    mut stdin: impl Write,
    mut stdout: impl Read,
    rx: Receiver<Vec<u8>>,
    tx: &Sender<io::Result<Vec<u8>>>,
) -> io::Result<()> {
    let send = |data| {
        tx.send(Ok(data))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    };
    let mut first = [0u8; 1];
    if stdout.read(&mut first)? == 0 {
        return send(Vec::new());
    }
    let mut hello = vec![first[0]; 12];
    stdout.read_exact(&mut hello[1..])?;
    send(hello)?;
    for request in rx {
        stdin.write_all(&request)?;
        stdin.flush()?;
        let form = u32::from_le_bytes(request[8..12].try_into().unwrap());
        send(read_exact_vec(&mut stdout, reply_size(form))?)?;
    }
    drop(stdin);
    let footer = read_exact_vec(&mut stdout, 8)?;
    if stdout.read(&mut first)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing WHP bytes",
        ));
    }
    send(footer)
}

pub(super) struct WhpWorker {
    child: Child,
    requests: Option<Sender<Vec<u8>>>,
    responses: Receiver<io::Result<Vec<u8>>>,
    pump: Option<JoinHandle<()>>,
    rows: u32,
    _directory: Directory,
}

impl WhpWorker {
    /// None means the helper's explicit "hypervisor unavailable" result:
    /// clean EOF *before* any hello bytes, followed by its designated status.
    /// A compiler, launch, setup or protocol failure is never a skipped test.
    pub(super) fn try_build(profile: Profile) -> Option<Self> {
        let directory = Directory::new();
        fs::write(
            directory.0.join("worker.c"),
            include_bytes!("../fixtures/fixed_whp/worker.c"),
        )
        .expect("write embedded fixed WHP fixture");
        let out = cc::windows_registry::find("x86_64-pc-windows-msvc", "cl.exe")
            .expect("fixed WHP oracle requires the MSVC x64 compiler and Windows SDK")
            .current_dir(&directory.0)
            .args([
                "/nologo",
                "/O2",
                "/W4",
                "/WX",
                "worker.c",
                "/Feworker.exe",
                "/link",
                "/DELAYLOAD:WinHvPlatform.dll",
                "delayimp.lib",
                "WinHvPlatform.lib",
            ])
            .output()
            .expect("launch WHP worker compiler");
        assert!(
            out.status.success(),
            "build fixed WHP worker: {}\n{}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let mut command = Command::new(directory.0.join("worker.exe"));
        match profile {
            Profile::Scalar => {}
            Profile::Faults => {
                command.arg("--fixed-faults");
            }
            Profile::EvexMask => {
                command.arg("--evex-mask");
            }
            Profile::Avx => {
                command.arg("--avx");
            }
            Profile::Avx2 => {
                command.arg("--avx2");
            }
        }
        let mut child = command
            .current_dir(&directory.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start fixed WHP worker");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (requests, rx) = mpsc::channel();
        let (tx, responses) = mpsc::channel();
        let pump = thread::spawn(move || {
            if let Err(e) = pump(stdin, stdout, rx, &tx) {
                let _ = tx.send(Err(e));
            }
        });
        let mut worker = Self {
            child,
            requests: Some(requests),
            responses,
            pump: Some(pump),
            rows: 0,
            _directory: directory,
        };
        let hello = worker.receive();
        if hello.is_empty() {
            let status = worker.wait_exit();
            assert_eq!(
                status.code(),
                Some(UNAVAILABLE),
                "WHP worker exited before hello: {status}"
            );
            return None;
        }
        let mut h = hello.as_slice();
        assert_eq!(
            [word(&mut h), word(&mut h), word(&mut h)],
            [MAGIC, 17, FORM_COUNT],
            "WHP protocol/version/catalogue length"
        );
        Some(worker)
    }

    fn wait_exit(&mut self) -> ExitStatus {
        let until = Instant::now() + TIMEOUT;
        loop {
            if let Some(s) = self.child.try_wait().expect("poll WHP worker") {
                return s;
            }
            assert!(Instant::now() < until, "WHP worker did not exit");
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn receive(&self) -> Vec<u8> {
        self.responses
            .recv_timeout(TIMEOUT)
            .expect("missing or late WHP reply")
            .expect("incomplete WHP reply")
    }

    pub(super) fn observe(
        &mut self,
        form: u32,
        bytes: &[u8],
        input: &X86State,
        stack: &[u8],
    ) -> (X86State, Vec<u8>) {
        assert!(!is_fault_form(form));
        self.exchange(form, bytes, input, stack)
    }
    pub(super) fn observe_fault(
        &mut self,
        form: u32,
        bytes: &[u8],
        input: &X86State,
        stack: &[u8],
    ) -> (X86State, Vec<u8>) {
        assert!(is_fault_form(form));
        self.exchange(form, bytes, input, stack)
    }
    fn exchange(
        &mut self,
        form: u32,
        bytes: &[u8],
        input: &X86State,
        stack: &[u8],
    ) -> (X86State, Vec<u8>) {
        assert!(form < FORM_COUNT, "unknown WHP form {form}");
        assert!(
            !bytes.is_empty() && bytes.len() <= fixture_capacity(form),
            "unmatched WHP fixture size"
        );
        assert_eq!(stack.len(), WINDOW);
        assert_eq!(
            input.gpr[4], 0x2000_0c00,
            "wrong guest ESP for fixed window"
        );
        let mut req = Vec::with_capacity(REQUEST_BYTES);
        for x in [MAGIC, self.rows, form] {
            req.extend(x.to_le_bytes());
        }
        for &x in &input.gpr[..8] {
            req.extend(u32::try_from(x).expect("non-i386 GPR").to_le_bytes());
        }
        req.extend(u32::try_from(input.rflags).unwrap().to_le_bytes());
        req.extend(input.mxcsr.to_le_bytes());
        for x in &input.xmm[..8] {
            req.extend(x.to_le_bytes());
        }
        req.extend_from_slice(stack);
        assert_eq!(req.len(), REQUEST_BYTES);
        self.requests
            .as_ref()
            .expect("WHP already finalized")
            .send(req)
            .expect("send WHP row");
        let frame = self.receive();
        assert_eq!(frame.len(), reply_size(form), "WHP response size");
        let mut src = frame.as_slice();
        if is_fault_form(form) {
            let (body, mut tail) = src.split_at(REPLY_BYTES);
            let want = match bytes {
                [0x0f, 0x0b] => [6, 0, 0],
                [0xcf] | [0x66, 0xcf] => [13, 1, 0],
                _ => panic!("not a fixed fault subject"),
            };
            assert_eq!(
                [word(&mut tail), word(&mut tail), word(&mut tail)],
                want,
                "wrong vector or exception error code"
            );
            assert!(tail.is_empty());
            src = body;
        }
        assert_eq!(
            [word(&mut src), word(&mut src), word(&mut src)],
            [MAGIC, self.rows, form],
            "WHP row identity"
        );
        assert_eq!(
            u64::from(word(&mut src)),
            super::remu::CODE_BASE
                + if is_fault_form(form) {
                    0
                } else {
                    bytes.len() as u64
                },
            "WHP form {form} row {}: wrong observation PC",
            self.rows
        );
        let mut out = X86State::zeroed();
        for r in &mut out.gpr[..8] {
            *r = u64::from(word(&mut src));
        }
        out.rflags = u64::from(word(&mut src));
        out.mxcsr = word(&mut src);
        for x in &mut out.xmm[..8] {
            *x = u128::from_le_bytes(take(&mut src));
        }
        let (stack, rest) = src.split_at(WINDOW);
        src = rest;
        let length = word(&mut src) as usize;
        assert_eq!(length, bytes.len(), "WHP fixture length");
        assert_eq!(
            &src[..length],
            bytes,
            "WHP form {form}: measured fixture differs from original sequence"
        );
        assert!(
            src[length..].iter().all(|&x| x == 0),
            "extra bytes in WHP fixture field"
        );
        self.rows = self.rows.checked_add(1).expect("WHP row counter overflow");
        (out, stack.to_vec())
    }

    pub(super) fn finish(&mut self, expected: usize) {
        assert_eq!(self.rows as usize, expected, "WHP draw coverage");
        drop(self.requests.take().expect("WHP already finalized"));
        let footer = self.receive();
        let mut src = footer.as_slice();
        assert_eq!(
            [word(&mut src), word(&mut src)],
            [MAGIC, self.rows],
            "WHP footer count"
        );
        assert!(src.is_empty());
        let status = self.wait_exit();
        assert!(status.success(), "WHP final exit: {status}");
    }
}

fn take<const N: usize>(src: &mut &[u8]) -> [u8; N] {
    let (a, b) = src.split_first_chunk().expect("truncated WHP field");
    *src = b;
    *a
}
fn word(src: &mut &[u8]) -> u32 {
    u32::from_le_bytes(take(src))
}

impl Drop for WhpWorker {
    fn drop(&mut self) {
        drop(self.requests.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(t) = self.pump.take() {
            let _ = t.join();
        }
    }
}
