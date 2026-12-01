// Test-only x86 worker. Its code is fixed at build time; stdin carries only
// a bounded selector, registers, and one page of data. Never accept a cached
// binary: compile from the sources embedded in this exact differential test.
use std::{
    fs,
    io::{self, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, Sender},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const MAGIC: u32 = 0x32504552;
const LIMIT: Duration = Duration::from_secs(30);
const ROW_BYTES: usize = 16 * 4 + PAGE as usize;

// A dedicated thread pumps both pipes. In particular, waiting for a reply
// can time out even if the child stops reading its input mid-frame.
struct Session {
    child: Child,
    requests: Option<Sender<Vec<u8>>>,
    responses: Receiver<io::Result<Vec<u8>>>,
    pump: Option<JoinHandle<()>>,
}
#[derive(Copy, Clone, PartialEq, Eq)]
enum Profile {
    Standard,
    Strings,
    Memory,
    Branch,
    Scalar,
}

impl Session {
    fn new(path: &Path, profile: Profile) -> Self {
        let mut cmd = Command::new(path);
        match profile {
            Profile::Standard | Profile::Branch | Profile::Scalar => {}
            Profile::Strings => {
                cmd.arg("--a16-string");
            }
            Profile::Memory => {
                cmd.arg("--a16-memory");
            }
        }
        let row_bytes = match profile {
            Profile::Scalar => 18 * 4,
            Profile::Branch | Profile::Memory => ROW_BYTES + 20,
            _ => ROW_BYTES,
        };
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("launch fixed x86 REP witness");
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let (requests, rx) = mpsc::channel::<Vec<u8>>();
        let (tx, responses) = mpsc::channel();
        let pump = thread::spawn(move || {
            let exchange = || -> io::Result<()> {
                let mut read_frame = |n| -> io::Result<Vec<u8>> {
                    let mut data = vec![0; n];
                    output.read_exact(&mut data)?;
                    Ok(data)
                };
                let send = |data| {
                    tx.send(Ok(data))
                        .map_err(|_| io::Error::from(ErrorKind::BrokenPipe))
                };
                send(read_frame(16)?)?;
                for row in rx {
                    input.write_all(&row)?;
                    input.flush()?;
                    send(read_frame(row_bytes)?)?;
                }
                drop(input);
                let footer = read_frame(8)?;
                let mut extra = [0u8; 1];
                if output.read(&mut extra)? != 0 {
                    return Err(io::Error::new(ErrorKind::InvalidData, "trailing PE32 data"));
                }
                send(footer)
            };
            if let Err(e) = exchange() {
                let _ = tx.send(Err(e));
            }
        });
        Self {
            child,
            requests: Some(requests),
            responses,
            pump: Some(pump),
        }
    }
    fn receive(&self) -> Vec<u8> {
        self.responses
            .recv_timeout(LIMIT)
            .expect("missing or late PE32 response")
            .expect("incomplete PE32 response")
    }
    fn finish(&mut self, n: usize) {
        drop(self.requests.take());
        let end = self.receive();
        let expected = [MAGIC, u32::try_from(n).unwrap()];
        assert_eq!(
            end,
            expected
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect::<Vec<_>>(),
            "PE32 completion count"
        );
        let deadline = Instant::now() + LIMIT;
        loop {
            if let Some(status) = self.child.try_wait().expect("poll PE32") {
                assert!(status.success(), "PE32 final status {status}");
                break;
            }
            assert!(Instant::now() < deadline, "PE32 did not exit");
            thread::sleep(Duration::from_millis(2));
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        drop(self.requests.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(p) = self.pump.take() {
            let _ = p.join();
        }
    }
}

pub(crate) struct Worker {
    dir: PathBuf,
    rows: usize,
    base: u32,
    session: Option<Session>,
}

impl Worker {
    pub(crate) fn base(&self) -> u64 {
        u64::from(self.base)
    }
    pub(crate) fn finish(&mut self, expected: usize) {
        assert_eq!(self.rows, expected);
        self.session.as_mut().unwrap().finish(expected);
    }
    pub(crate) fn build() -> Self {
        Self::build_profile(Profile::Standard)
    }
    pub(crate) fn addr16_strings() -> Self {
        Self::build_profile(Profile::Strings)
    }
    pub(crate) fn addr16_memory() -> Self {
        Self::build_profile(Profile::Memory)
    }
    pub(crate) fn branches() -> Self {
        Self::build_profile(Profile::Branch)
    }
    pub(crate) fn scalar32() -> Self {
        Self::build_profile(Profile::Scalar)
    }
    fn build_profile(profile: Profile) -> Self {
        let root = std::env::temp_dir();
        let pid = std::process::id();
        let dir = (0u32..128)
            .find_map(|n| {
                let p = root.join(format!("rep32-{pid}-{n}"));
                match fs::create_dir(&p) {
                    Ok(()) => Some(p),
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => None,
                    Err(e) => panic!("creating PE32 fixture directory: {e}"),
                }
            })
            .expect("no fresh directory for PE32 witness");
        let mut worker = Self {
            dir,
            rows: 0,
            session: None,
            base: 0,
        };
        fs::write(
            worker.dir.join("fixed.asm"),
            if profile == Profile::Branch {
                &include_bytes!("../fixtures/branch16/fixed.asm")[..]
            } else if profile == Profile::Scalar {
                &include_bytes!("../fixtures/scalar32/fixed.asm")[..]
            } else {
                &include_bytes!("../fixtures/rep32/fixed.asm")[..]
            },
        )
        .unwrap();
        fs::write(
            worker.dir.join("worker.c"),
            if profile == Profile::Branch {
                &include_bytes!("../fixtures/branch16/worker.c")[..]
            } else if profile == Profile::Scalar {
                &include_bytes!("../fixtures/scalar32/worker.c")[..]
            } else {
                &include_bytes!("../fixtures/rep32/worker.c")[..]
            },
        )
        .unwrap();
        for (tool, args) in [
            (
                "ml.exe",
                &["/nologo", "/c", "/Fofixed.obj", "fixed.asm"][..],
            ),
            (
                "cl.exe",
                &[
                    "/nologo",
                    "/O2",
                    "/W4",
                    "/WX",
                    "worker.c",
                    "fixed.obj",
                    "/Ferep32.exe",
                ][..],
            ),
        ] {
            let out = cc::windows_registry::find("i686-pc-windows-msvc", tool)
                .unwrap_or_else(|| panic!("PE32 REP oracle requires the MSVC x86 tool {tool}"))
                .current_dir(&worker.dir)
                .args(args)
                .output()
                .expect("launch PE32 build tool");
            assert!(
                out.status.success(),
                "{tool}: {}\n{}{}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let session = Session::new(&worker.dir.join("rep32.exe"), profile);
        let hello = session.receive();
        let (words, tail) = hello.as_chunks::<4>();
        assert!(tail.is_empty() && words.len() == 4);
        let vals: Vec<_> = words.iter().copied().map(u32::from_le_bytes).collect();
        assert_eq!(vals[0], MAGIC);
        assert_eq!(vals[2..], [0x14c, 0x8664], "worker/native architecture");
        worker.base = vals[1];
        assert!((0x10000000..0x20000000).contains(&worker.base) && worker.base & 65535 == 0);
        worker.session = Some(session);
        worker
    }
    pub(super) fn observe(&mut self, plan: &Plan) -> (HostFault, Vec<u8>) {
        let b = &plan.bytes;
        let (word, prefix, opcode) = match b.as_slice() {
            [prefix, op] => (false, *prefix, *op),
            [0x66, prefix, op] => (true, *prefix, *op),
            _ => panic!("not a fixed REP fixture: {b:x?}"),
        };
        let family = match opcode & !1 {
            0xa4 => 0,
            0xaa => 1,
            0xac => 2,
            0xae => 3,
            0xa6 => 4,
            _ => panic!("unsupported fixed REP form {opcode:x}"),
        };
        let width = match (word, opcode & 1) {
            (false, 0) => 0,
            (true, 1) => 1,
            (false, 1) => 2,
            _ => panic!("bad word prefix"),
        };
        let op = family * 6
            + width * 2
            + match prefix {
                0xf3 => 0,
                0xf2 => 1,
                _ => panic!("bad repeat prefix"),
            };
        self.exchange(
            op,
            b,
            [plan.rax, plan.rcx, plan.rsi, plan.rdi],
            plan.rflags(),
            &plan.page,
        )
    }
    // CLI/STI have no data operands. Preserve the original drawn registers
    // the fixture can observe, flags and the entire scratch window independently
    // of the instruction's refusal; never accept a different exception as parity.
    pub(crate) fn privilege(
        &mut self,
        opcode: u8,
        state: &crate::X86State,
        stack: &[u8],
    ) -> HostFault {
        let op = match opcode {
            0xfa => 30,
            0xfb => 31,
            _ => panic!("not CLI/STI"),
        };
        let f = self.unchanged_fault(op, &[opcode], state, stack);
        assert_eq!(f.code, 0xc0000096, "not a privileged-instruction exception");
        f
    }
    pub(crate) fn addr16_fault(
        &mut self,
        bytes: &[u8],
        state: &crate::X86State,
        stack: &[u8],
    ) -> HostFault {
        let op = match bytes {
            [0x67, 0xa4] => 32,
            [0x67, 0xf3, 0xa4] => 33,
            [0x67, 0xa5] => 34,
            [0x67, 0xf3, 0xa5] => 35,
            [0x67, 0xaa] => 36,
            [0x67, 0xf3, 0xaa] => 37,
            [0x67, 0xab] => 38,
            [0x67, 0xf3, 0xab] => 39,
            [0x67, 0xac] => 40,
            [0x67, 0xf3, 0xac] => 41,
            [0x67, 0xad] => 42,
            [0x67, 0xf3, 0xad] => 43,
            [0x67, 0xae] => 44,
            [0x67, 0xf3, 0xae] => 45,
            [0x67, 0xf2, 0xae] => 46,
            [0x67, 0xa6] => 47,
            [0x67, 0xf3, 0xa6] => 48,
            [0x67, 0xf2, 0xa6] => 49,
            [0x67, 0xd7] => 50,
            [0x67, 0x8b, 7] => 51,
            [0x67, 0x89, 0x46, 0x10] => 52,
            [0x67, 0xff, 0x30] => 53,
            [0x66, 0x0f, 0x74, 0xc9, 0x67, 0x66, 0x0f, 0xf7, 0xc1] => 54,
            _ => panic!("not a fixed address-size instruction"),
        };
        let inside = self.base() + 0x800;
        match op {
            50 | 51 => assert_eq!(state.gpr[3], inside),
            52 => assert_eq!(state.gpr[5], inside),
            53 => assert_eq!((state.gpr[3], state.gpr[6]), (inside, 0)),
            54 => assert_eq!(state.gpr[7], inside),
            _ => {}
        }
        let f = self.unchanged_fault(op, bytes, state, stack);
        assert_eq!(f.code, 0xc0000005, "not a data access violation");
        f
    }
    fn unchanged_fault(
        &mut self,
        op: u32,
        bytes: &[u8],
        state: &crate::X86State,
        stack: &[u8],
    ) -> HostFault {
        let regs = [0, 1, 6, 7].map(|i| state.gpr[i]);
        let mut page = [0; PAGE as usize];
        page[crate::STACK_LO..crate::STACK_HI].copy_from_slice(stack);
        let aux = (op >= 50).then(|| [state.xmm[0], state.xmm[1]]);
        let (f, after) = self.exchange_aux(op, bytes, regs, state.rflags, &page, aux);
        assert_eq!(after, page, "fixed fault changed native data");

        assert!(
            f.address != 0 && f.address == f.rip,
            "not the native subject EIP"
        );
        assert_eq!(f.cs & 3, 3, "not CPL 3");
        let mask = crate::state::STATE_FLAGS | 0x3202; // IF, IOPL and bit 1
        assert_eq!(
            u64::from(f.eflags) & mask,
            state.rflags & mask,
            "fixed fault changed native flags"
        );
        assert_eq!(
            [f.rax, f.rcx, f.rsi, f.rdi],
            regs,
            "fixed fault changed native registers"
        );
        f
    }
    // Each subject is a build-time constant. The wire carries four GPRs and
    // user arithmetic flags, never bytes to execute or pointers to install.
    pub(crate) fn scalar(
        &mut self,
        bytes: &[u8],
        regs: [u64; 4],
        flags: u64,
    ) -> (Option<HostFault>, u64) {
        let op = match bytes {
            [0xce] => 0,
            [0x64, 0x8d, 0x46, 8] => 1,
            [0x64, 0x67, 0x8d, 0x44, 8] => 2,
            _ => panic!("not a scalar subject"),
        };
        let id = u32::try_from(self.rows).unwrap();
        let [ax, cx, si, di] = regs.map(|x| u32::try_from(x).unwrap());
        let header = [MAGIC, id, op, ax, cx, si, di, u32::try_from(flags).unwrap()];
        let session = self.session.as_ref().unwrap();
        session
            .requests
            .as_ref()
            .unwrap()
            .send(header.into_iter().flat_map(u32::to_le_bytes).collect())
            .unwrap();
        let reply = session.receive();
        assert_eq!(reply.len(), 72);
        let v = |i: usize| {
            u64::from(u32::from_le_bytes(
                reply[4 * i..4 * i + 4].try_into().unwrap(),
            ))
        };
        assert_eq!(
            [v(0), v(1), v(2), v(3)],
            [
                u64::from(MAGIC),
                u64::from(id),
                u64::from(op),
                bytes.len() as u64
            ]
        );
        assert_eq!(
            &reply[64..64 + bytes.len()],
            bytes,
            "actual compiled scalar subject"
        );
        let start = v(4);
        assert!(start >= 65536);
        assert_eq!(v(6), start + bytes.len() as u64, "native continuation PC");
        assert_eq!(v(13), 0, "native stack changed");
        assert_eq!((v(14) & 3, v(15) & 3), (3, 3));
        assert_eq!([v(9), v(10), v(11)], [regs[1], regs[2], regs[3]]);
        assert_eq!(v(12) & 0x3ed7, flags & 0x3ed7);
        if op == 0 {
            assert_eq!(v(8), regs[0]);
        }
        self.rows += 1;
        if op == 0 && flags & crate::OF != 0 {
            assert_eq!(
                (v(5), v(7)),
                (start, 0xc0000095),
                "not overflow on the INTO byte"
            );
            let f = HostFault {
                code: v(7) as u32,
                in_stub: true,
                offset: 0,
                address: v(5),
                rip: v(6),
                rax: v(8),
                rcx: v(9),
                rsi: v(10),
                rdi: v(11),
                eflags: v(12) as u32,
                rsp: None,
                cs: v(14) as u16,
                ss: v(15) as u16,
                access: None,
            };
            (Some(f), v(8))
        } else {
            assert_eq!((v(5), v(7)), (0, 0));
            (None, v(8))
        }
    }

    pub(crate) fn branch_fault(
        &mut self,
        b: &[u8],
        state: &crate::X86State,
        base: u64,
        stack: &[u8],
    ) -> (HostFault, remu64::EmulatorError) {
        let op: u32 = match b {
            [0x66, k @ 0x70..=0x7f, 4] => 2 * u32::from(k - 0x70),
            [0x66, 0x0f, k @ 0x80..=0x8f, 4, 0] => 2 * u32::from(k - 0x80) + 1,
            [0x66, 0xe9, 4, 0] => 32,
            [0x66, 0xeb, 4] => 33,
            [0x66, 0xe8, 4, 0] => 34,
            [0x66, 0xff, 0xe0] => 35,
            [0x66, 0xff, 0xd0] => 36,
            [0x66, 0xc3] => 37,
            [0x66, 0xc2, 0, 0] => 38,
            [0x66, 0xe2, 4] => 39,
            [0x66, 0x67, 0xe2, 4] => 40,
            [0x66, 0xe1, 4] => 41,
            [0x66, 0x67, 0xe1, 4] => 42,
            [0x66, 0xe0, 4] => 43,
            [0x66, 0x67, 0xe0, 4] => 44,
            [0x66, 0xe3, 4] => 45,
            [0x66, 0x67, 0xe3, 4] => 46,
            _ => panic!("not a fixed branch {b:x?}"),
        };
        let id = u32::try_from(self.rows).unwrap();
        let mut input = Vec::with_capacity(36 + PAGE as usize);
        let regs = [0, 1, 6, 7].map(|i| u32::try_from(state.gpr[i]).unwrap());
        for v in [
            MAGIC,
            id,
            self.base,
            op,
            regs[0],
            regs[1],
            regs[2],
            regs[3],
            u32::try_from(state.rflags).unwrap(),
        ] {
            input.extend(v.to_le_bytes());
        }
        input.resize(36 + crate::STACK_LO, 0);
        input.extend(stack);
        assert_eq!(input.len(), 36 + PAGE as usize);
        let session = self.session.as_ref().unwrap();
        session.requests.as_ref().unwrap().send(input).unwrap();
        let raw = session.receive();
        assert_eq!(raw.len(), ROW_BYTES + 20);
        let v = |p: usize| u32::from_le_bytes(raw[p..p + 4].try_into().unwrap());
        assert_eq!([v(0), v(4), v(8)], [MAGIC, id, op]);
        let origin = u64::from(v(ROW_BYTES));
        let n = v(ROW_BYTES + 4) as usize;
        assert!(n <= 5);
        assert_eq!(
            b,
            &raw[ROW_BYTES + 12..ROW_BYTES + 12 + n],
            "measured branch opcode"
        );
        let delta = v(ROW_BYTES + 8) as i32;
        assert_eq!(
            delta,
            match op {
                34 | 36 => -2,
                37 | 38 => 2,
                _ => 0,
            }
        );
        let f = HostFault {
            in_stub: false,
            offset: 0,
            code: v(20),
            address: u64::from(v(16)),
            rip: u64::from(v(12)),
            access: Some(HostAccess {
                kind: u64::from(v(24)),
                address: u64::from(v(28)),
            }),
            rax: u64::from(v(32)),
            rcx: u64::from(v(36)),
            rsi: u64::from(v(40)),
            rdi: u64::from(v(44)),
            eflags: v(48),
            cs: v(52) as u16,
            ss: v(56) as u16,
            rsp: None,
        };
        let result = crate::remu::branch_refusal(
            b,
            state,
            base,
            stack,
            crate::remu::BranchWitness {
                ip: origin,
                delta,
                fault: &f,
                page: &raw[64..ROW_BYTES],
            },
        );
        self.rows += 1;
        (f, result)
    }
    fn exchange(
        &mut self,
        op: u32,
        b: &[u8],
        regs: [u64; 4],
        flags: u64,
        page: &[u8],
    ) -> (HostFault, Vec<u8>) {
        self.exchange_aux(op, b, regs, flags, page, None)
    }
    fn exchange_aux(
        &mut self,
        op: u32,
        b: &[u8],
        regs: [u64; 4],
        flags: u64,
        page: &[u8],
        aux: Option<[u128; 2]>,
    ) -> (HostFault, Vec<u8>) {
        let id = u32::try_from(self.rows).expect("PE32 row identifier");
        let [ax, cx, si, di] = regs.map(|n| u32::try_from(n).unwrap());
        let header = [
            MAGIC,
            id,
            self.base,
            op,
            ax,
            cx,
            si,
            di,
            u32::try_from(flags).unwrap(),
        ];
        assert_eq!(page.len(), PAGE as usize);
        let mut input = Vec::with_capacity(36 + page.len());
        for x in header {
            input.extend(x.to_le_bytes());
        }
        input.extend(page);
        if let Some(vector) = aux {
            for x in vector {
                input.extend(x.to_le_bytes());
            }
        }
        // No executable path or instruction bytes are accepted over the pipe.
        let session = self.session.as_ref().unwrap();
        session
            .requests
            .as_ref()
            .unwrap()
            .send(input)
            .expect("send PE32 observation");
        let raw = session.receive();
        assert_eq!(
            raw.len(),
            ROW_BYTES + if aux.is_some() { 20 } else { 0 },
            "incomplete/extra PE32 observation"
        );
        let mut words = [0u32; 16];
        for (x, chunk) in words.iter_mut().zip(raw[..64].as_chunks::<4>().0) {
            *x = u32::from_le_bytes(*chunk);
        }
        assert_eq!(&words[..3], &[header[0], id, op], "row identity");
        let offset = if aux.is_some() {
            let trailer = &raw[ROW_BYTES..];
            let length = u32::from_le_bytes(trailer[..4].try_into().unwrap()) as usize;
            let pos = u32::from_le_bytes(trailer[4..8].try_into().unwrap());
            assert!(pos < length as u32 && length <= 12);
            assert_eq!(b, &trailer[8..8 + length], "measured memory sequence");
            assert_eq!(
                pos,
                if op == 54 { 4 } else { 0 },
                "actual faulting instruction offset"
            );
            u64::from(pos)
        } else {
            let mut packed = [0u8; 4];
            packed[..b.len()].copy_from_slice(b);
            assert_eq!(
                words[15],
                u32::from_le_bytes(packed),
                "measured instruction bytes"
            );
            0
        };
        let v = |i: usize| u64::from(words[i]);
        let host = HostFault {
            in_stub: true,
            offset,
            code: words[5],
            address: v(4),
            rip: v(3),
            rcx: v(9),
            rsi: v(10),
            rdi: v(11),
            rax: v(8),
            rsp: None,
            eflags: words[12],
            cs: words[13] as u16,
            ss: words[14] as u16,
            access: (words[5] == 0xc0000005).then_some(HostAccess {
                kind: v(6),
                address: v(7),
            }),
        };
        self.rows += 1;
        (host, raw[64..ROW_BYTES].to_vec())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        drop(self.session.take());
        if let Err(e) = fs::remove_dir_all(&self.dir) {
            eprintln!("PE32 fixture cleanup {}: {e}", self.dir.display());
        }
    }
}
