//! A differential oracle for call stacks out of a dump and for module images
//! from disk — wave 6 task 8, VectRE items 19 and 21 — against the process
//! that wrote the dump.
//!
//! # What is compared
//!
//! 1. **The premise of item 19, measured first.** A `MiniDumpNormal` dump of
//!    this process holds no page of `ntdll.dll`: not its headers, not its
//!    `.pdata` — only a 256-byte instruction window around each thread parked
//!    in it (measured).
//! 2. **Module images from disk.** On that dump,
//!    `MinidumpLoader::module_image_from_disk` finds `ntdll.dll`, tags it
//!    `ImageSource::Disk`, maps it at the module's base (not its preferred
//!    one — every system DLL is ASLR-relocated, so the difference is live),
//!    and its `.pdata` equals `read_pe_exception_directory_from_memory` on a
//!    **full-memory** dump written at the same moment; its code section
//!    equals the full dump's bytes. Every module the normal dump lists is
//!    found, each at its own base.
//! 3. **Call stacks.** This test calls a four-deep chain of hand-assembled
//!    functions — a trampoline and three more, each with a different
//!    prologue (an `rbp` frame with a `SAVE_NONVOL`, two pushes, a bare
//!    allocation) — in one `VirtualAlloc`ed page whose `RUNTIME_FUNCTION`s
//!    are registered with `RtlAddFunctionTable`; the innermost calls back
//!    into Rust (`probe`). The probe takes `RtlCaptureContext`, then runs
//!    **the host's own walk** from that context — `RtlLookupFunctionEntry`
//!    and `RtlVirtualUnwind`, a leaf popping `[rsp]` when there is no
//!    entry, to a zero return address — recording every frame's `rip` and
//!    `rsp`, and asks `RtlCaptureStackBackTrace` for its answer too; then
//!    writes both dumps with that context as the exception record's. The
//!    loader's `call_stack_of(this thread)` must yield the host walk's
//!    frames exactly, `rip` and `rsp`, from the probe through the fixture,
//!    the test's own Rust frames, `kernel32` and `ntdll` to the end; its
//!    return addresses must be `RtlCaptureStackBackTrace`'s; the four
//!    fixture frames must carry the entries this test registered; and the
//!    thread's stack top in the dump must be the host's
//!    `GetCurrentThreadStackLimits` high end.
//! 4. **Every thread** of the full dump unwinds to the end of its stack.
//!
//! Host-free cases at the bottom pin the default walk's refusal to guess:
//! a pc nothing describes stops the walk by name, and only an asked-for scan
//! goes on.
//!
//! # Host requirements
//!
//! **Windows on x86-64.** `RDEX_REQUIRE_CALL_STACK_ORACLE=1` turns the skip
//! into a failure; `xtask`'s gate sets it. The same variable gates
//! `hidden_modules_test.rs`.
//!
//! # `unsafe`
//!
//! `rdex/src` stays `#![deny(unsafe_code)]`; `tests/` is a separate crate and
//! calling the host is the point of this file.

mod dump_fixture;

/// The strict-mode variable. `cargo xtask gate` sets it.
const REQUIRE_CALL_STACK_ORACLE: &str = "RDEX_REQUIRE_CALL_STACK_ORACLE";

/// Whether this machine can run the comparisons below at all.
#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    !dump_fixture::skip_unless_windows_x64(REQUIRE_CALL_STACK_ORACLE)
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_call_stack_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !host_can_run_the_oracle(),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Ties this module's `#[cfg]` to the gate; see the other oracles.
    pub(super) const COMPILED: () = ();

    use rdex::minidump_loader::MinidumpLoader;
    use rdex::{
        FrameKind, ImageSource, ModuleInfo, WalkStop, read_pe_exception_directory,
        read_pe_exception_directory_from_memory,
    };
    use remu64::memory::MemoryTrait as _;
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};

    use super::dump_fixture::{
        self, MINIDUMP_EXCEPTION_INFORMATION, MINIDUMP_NORMAL, MINIDUMP_WITH_FULL_MEMORY,
        MINIDUMP_WITH_FULL_MEMORY_INFO, write_dump_with_exception,
    };

    #[allow(non_snake_case)]
    mod win32 {
        use std::ffi::c_void;

        /// `RUNTIME_FUNCTION`.
        #[repr(C)]
        #[derive(Clone, Copy, Debug)]
        pub struct RuntimeFunction {
            pub begin: u32,
            pub end: u32,
            pub unwind_info: u32,
        }

        /// `CONTEXT` (x64): 0x4d0 bytes, 16-aligned. Only `Rsp` (0x98) and
        /// `Rip` (0xf8) are read by name.
        #[repr(C, align(16))]
        #[derive(Clone, Copy)]
        pub struct Context(pub [u8; 0x4d0]);

        impl Context {
            pub const RSP: usize = 0x98;
            pub const RIP: usize = 0xf8;
            pub fn get(&self, offset: usize) -> u64 {
                u64::from_le_bytes(self.0[offset..offset + 8].try_into().unwrap())
            }
            pub fn set(&mut self, offset: usize, value: u64) {
                self.0[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            }
        }

        /// `EXCEPTION_RECORD` (x64): 152 bytes.
        #[repr(C)]
        pub struct ExceptionRecord {
            pub code: u32,
            pub flags: u32,
            pub record: *mut ExceptionRecord,
            pub address: *mut c_void,
            pub number_parameters: u32,
            pub information: [u64; 15],
        }
        const _: () = assert!(std::mem::size_of::<ExceptionRecord>() == 152);

        /// `EXCEPTION_POINTERS`.
        #[repr(C)]
        pub struct ExceptionPointers {
            pub record: *mut ExceptionRecord,
            pub context: *mut Context,
        }

        pub const MEM_COMMIT: u32 = 0x1000;
        pub const MEM_RESERVE: u32 = 0x2000;
        pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;

        unsafe extern "system" {
            pub fn GetCurrentThreadId() -> u32;
            pub fn VirtualAlloc(
                address: *mut c_void,
                size: usize,
                kind: u32,
                protect: u32,
            ) -> *mut c_void;
            pub fn RtlAddFunctionTable(table: *const RuntimeFunction, count: u32, base: u64) -> u8;
            pub fn RtlCaptureContext(context: *mut Context);
            pub fn RtlCaptureStackBackTrace(
                skip: u32,
                count: u32,
                frames: *mut *mut c_void,
                hash: *mut u32,
            ) -> u16;
            pub fn RtlLookupFunctionEntry(
                pc: u64,
                base: *mut u64,
                history: *mut c_void,
            ) -> *const RuntimeFunction;
            pub fn RtlVirtualUnwind(
                handler_type: u32,
                base: u64,
                pc: u64,
                entry: *const RuntimeFunction,
                context: *mut Context,
                handler_data: *mut *mut c_void,
                establisher: *mut u64,
                pointers: *mut c_void,
            ) -> *mut c_void;
            pub fn GetCurrentThreadStackLimits(low: *mut u64, high: *mut u64);
        }
    }

    // =======================================================================
    // The fixture: four hand-assembled functions in one registered page.
    // =======================================================================

    /// Where each function starts in the page.
    const TRAMPOLINE: u32 = 0x000;
    const F1: u32 = 0x040;
    const F2: u32 = 0x080;
    const F3: u32 = 0x0c0;
    /// Where the `UNWIND_INFO`s and the `RUNTIME_FUNCTION` array sit.
    const UNWIND_AT: u32 = 0x200;
    const TABLE_AT: u32 = 0x300;
    /// The private exception code the dump's record carries.
    const EXCEPTION_CODE: u32 = 0xE0CA_11ED;

    /// `call rel32` from `from` (the instruction's address) to `to`.
    fn call(from: u32, to: u32) -> [u8; 5] {
        let rel = (to as i64 - (from as i64 + 5)) as i32;
        let r = rel.to_le_bytes();
        [0xe8, r[0], r[1], r[2], r[3]]
    }

    /// `(start, bytes, unwind info)` of each function, in call order.
    fn functions() -> Vec<(u32, Vec<u8>, Vec<u8>)> {
        // UNWIND_CODE slot: CodeOffset | (op | info << 4) << 8.
        let code =
            |offset: u8, op: u8, info: u8| u16::from(offset) | (u16::from(op | (info << 4)) << 8);
        let info = |prolog: u8, frame: u8, slots: &[u16]| {
            let mut bytes = vec![1, prolog, slots.len() as u8, frame];
            for slot in slots {
                bytes.extend_from_slice(&slot.to_le_bytes());
            }
            if slots.len() % 2 == 1 {
                bytes.extend_from_slice(&[0, 0]);
            }
            bytes
        };
        const PUSH: u8 = 0;
        const ALLOC_SMALL: u8 = 2;
        const SET_FPREG: u8 = 3;
        const SAVE_NONVOL: u8 = 4;

        // trampoline: sub rsp,28h; call f1; add rsp,28h; ret
        let mut trampoline = vec![0x48, 0x83, 0xec, 0x28];
        trampoline.extend_from_slice(&call(TRAMPOLINE + 4, F1));
        trampoline.extend_from_slice(&[0x48, 0x83, 0xc4, 0x28, 0xc3]);
        let trampoline_info = info(4, 0, &[code(4, ALLOC_SMALL, 4)]);

        // f1: push rbp; push rbx; sub rsp,38h; lea rbp,[rsp+20h];
        //     mov [rbp+8],rsi; call f2; nop; lea rsp,[rbp+18h]; pop rbx;
        //     pop rbp; ret
        let mut f1 = vec![
            0x55, 0x53, 0x48, 0x83, 0xec, 0x38, 0x48, 0x8d, 0x6c, 0x24, 0x20, 0x48, 0x89, 0x75,
            0x08,
        ];
        f1.extend_from_slice(&call(F1 + 15, F2));
        f1.extend_from_slice(&[0x90, 0x48, 0x8d, 0x65, 0x18, 0x5b, 0x5d, 0xc3]);
        let f1_info = info(
            15,
            5 | (2 << 4),
            &[
                code(15, SAVE_NONVOL, 6),
                5,
                code(11, SET_FPREG, 0),
                code(6, ALLOC_SMALL, 6),
                code(2, PUSH, 3),
                code(1, PUSH, 5),
            ],
        );

        // f2: push rsi; push rdi; sub rsp,28h; call f3; add rsp,28h;
        //     pop rdi; pop rsi; ret — the return address is an epilogue,
        //     which both unwinders take by its bytes.
        let mut f2 = vec![0x56, 0x57, 0x48, 0x83, 0xec, 0x28];
        f2.extend_from_slice(&call(F2 + 6, F3));
        f2.extend_from_slice(&[0x48, 0x83, 0xc4, 0x28, 0x5f, 0x5e, 0xc3]);
        let f2_info = info(
            6,
            0,
            &[code(6, ALLOC_SMALL, 4), code(2, PUSH, 7), code(1, PUSH, 6)],
        );

        // f3: sub rsp,28h; call rcx; nop; add rsp,28h; ret
        let f3 = vec![
            0x48, 0x83, 0xec, 0x28, 0xff, 0xd1, 0x90, 0x48, 0x83, 0xc4, 0x28, 0xc3,
        ];
        let f3_info = info(4, 0, &[code(4, ALLOC_SMALL, 4)]);

        vec![
            (TRAMPOLINE, trampoline, trampoline_info),
            (F1, f1, f1_info),
            (F2, f2, f2_info),
            (F3, f3, f3_info),
        ]
    }

    /// What the probe saw, recorded for the tests.
    struct Captured {
        thread_id: u32,
        page: u64,
        /// `(begin, end)` VAs of the four registered entries, call order.
        entries: Vec<(u64, u64)>,
        /// The context the dumps' exception record carries.
        context_rip: u64,
        /// The host's `RtlLookupFunctionEntry` + `RtlVirtualUnwind` walk
        /// from that context: `(rip, rsp)` per frame.
        host_walk: Vec<(u64, u64)>,
        /// `RtlCaptureStackBackTrace(0, ..)` from the probe.
        backtrace: Vec<u64>,
        /// `RtlCaptureStackBackTrace(0, ..)` in `build`, just before it calls
        /// the trampoline: the Rust frames below the fixture.
        outer_backtrace: Vec<u64>,
        /// `GetCurrentThreadStackLimits`' high end.
        stack_high: u64,
        normal: PathBuf,
        full: PathBuf,
    }

    /// Where the probe finds its instructions and leaves its answer.
    struct ProbeState {
        normal: PathBuf,
        full: PathBuf,
        result: Option<Result<ProbeAnswer, String>>,
    }
    /// What the probe hands back: the context's rip, the host walk, the
    /// backtrace, and the stack's high end.
    type ProbeAnswer = (u64, Vec<(u64, u64)>, Vec<u64>, u64);
    static PROBE: Mutex<Option<ProbeState>> = Mutex::new(None);

    /// The host's walk, as `RtlWalkFrameChain` runs it: lookup, unwind or
    /// pop, to a zero return address, at most 256 frames.
    fn host_walk(start: &win32::Context) -> Vec<(u64, u64)> {
        let mut context = *start;
        let mut frames = Vec::new();
        for _ in 0..256 {
            let rip = context.get(win32::Context::RIP);
            let rsp = context.get(win32::Context::RSP);
            if rip == 0 {
                break;
            }
            frames.push((rip, rsp));
            let mut base = 0u64;
            // SAFETY: host calls on a live CONTEXT copy of this thread's own
            // stack, whose frames are all still live below the probe.
            unsafe {
                let entry = win32::RtlLookupFunctionEntry(rip, &mut base, std::ptr::null_mut());
                if entry.is_null() {
                    let return_address = *(rsp as *const u64);
                    context.set(win32::Context::RIP, return_address);
                    context.set(win32::Context::RSP, rsp + 8);
                } else {
                    let mut data = std::ptr::null_mut();
                    let mut establisher = 0u64;
                    win32::RtlVirtualUnwind(
                        0,
                        base,
                        rip,
                        entry,
                        &mut context,
                        &mut data,
                        &mut establisher,
                        std::ptr::null_mut(),
                    );
                }
            }
        }
        frames
    }

    /// Called by the fixture's innermost function. Must not unwind: the
    /// work runs under `catch_unwind` and a failure is left as a string.
    #[inline(never)]
    extern "system" fn probe() {
        let mut context = win32::Context([0; 0x4d0]);
        // SAFETY: a live, 16-aligned CONTEXT-sized buffer.
        unsafe { win32::RtlCaptureContext(&mut context) };
        let outcome = std::panic::catch_unwind(move || {
            let walk = host_walk(&context);
            let mut frames = [std::ptr::null_mut::<c_void>(); 128];
            // SAFETY: a live array of the count passed.
            let count = unsafe {
                win32::RtlCaptureStackBackTrace(0, 128, frames.as_mut_ptr(), std::ptr::null_mut())
            };
            let backtrace: Vec<u64> = frames[..usize::from(count)]
                .iter()
                .map(|&frame| frame as u64)
                .collect();
            let (mut low, mut high) = (0u64, 0u64);
            // SAFETY: two live out-parameters.
            unsafe { win32::GetCurrentThreadStackLimits(&mut low, &mut high) };

            let (normal, full) = {
                let state = PROBE.lock().unwrap();
                let state = state.as_ref().expect("the probe runs with its state set");
                (state.normal.clone(), state.full.clone())
            };
            let mut context_copy = context;
            let mut record = win32::ExceptionRecord {
                code: EXCEPTION_CODE,
                flags: 0,
                record: std::ptr::null_mut(),
                address: context.get(win32::Context::RIP) as *mut c_void,
                number_parameters: 0,
                information: [0; 15],
            };
            let mut pointers = win32::ExceptionPointers {
                record: &mut record,
                context: &mut context_copy,
            };
            // SAFETY: a host call with no arguments.
            let thread_id = unsafe { win32::GetCurrentThreadId() };
            let mut information = MINIDUMP_EXCEPTION_INFORMATION {
                ThreadId: thread_id,
                ExceptionPointers: (&mut pointers as *mut win32::ExceptionPointers).cast(),
                ClientPointers: 0,
            };
            let page = context_page();
            write_dump_with_exception(
                &normal,
                MINIDUMP_NORMAL,
                vec![(page, 0x1000)],
                &mut information,
            );
            write_dump_with_exception(
                &full,
                MINIDUMP_WITH_FULL_MEMORY | MINIDUMP_WITH_FULL_MEMORY_INFO,
                Vec::new(),
                &mut information,
            );
            (context.get(win32::Context::RIP), walk, backtrace, high)
        });
        let result = outcome.map_err(|payload| {
            payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "the probe panicked".to_string())
        });
        if let Ok(mut state) = PROBE.lock()
            && let Some(state) = state.as_mut()
        {
            state.result = Some(result);
        }
    }

    /// The fixture page's address, set before the chain is called.
    static PAGE: OnceLock<u64> = OnceLock::new();
    fn context_page() -> u64 {
        *PAGE
            .get()
            .expect("the page is allocated before the probe runs")
    }

    #[inline(never)]
    fn build() -> Result<Captured, String> {
        // The process state the disk view must not invent (review I5): the
        // file says FILE_VALUE, the process says PROCESS_VALUE.
        PROCESS_STATE.store(PROCESS_VALUE, std::sync::atomic::Ordering::SeqCst);
        // SAFETY: host calls; the page is written before it is executed,
        // registered before it is called, and never freed (the dumps are
        // of a process that still has it).
        let page = unsafe {
            win32::VirtualAlloc(
                std::ptr::null_mut(),
                0x1000,
                win32::MEM_COMMIT | win32::MEM_RESERVE,
                win32::PAGE_EXECUTE_READWRITE,
            )
        } as u64;
        if page == 0 {
            return Err("VirtualAlloc of the fixture page failed".into());
        }
        PAGE.set(page).map_err(|_| "the fixture was built twice")?;
        let mut table = Vec::new();
        let mut entries = Vec::new();
        for (index, (start, code, info)) in functions().into_iter().enumerate() {
            let info_at = UNWIND_AT + 0x40 * index as u32;
            // SAFETY: both copies land inside the committed RWX page.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    code.as_ptr(),
                    (page + u64::from(start)) as *mut u8,
                    code.len(),
                );
                std::ptr::copy_nonoverlapping(
                    info.as_ptr(),
                    (page + u64::from(info_at)) as *mut u8,
                    info.len(),
                );
            }
            let end = start + code.len() as u32;
            table.push(win32::RuntimeFunction {
                begin: start,
                end,
                unwind_info: info_at,
            });
            entries.push((page + u64::from(start), page + u64::from(end)));
        }
        let table_at = (page + u64::from(TABLE_AT)) as *mut win32::RuntimeFunction;
        // SAFETY: the array lands inside the page; RtlAddFunctionTable keeps
        // the pointer, and the page is never freed.
        unsafe {
            std::ptr::copy_nonoverlapping(table.as_ptr(), table_at, table.len());
            if win32::RtlAddFunctionTable(table_at, table.len() as u32, page) == 0 {
                return Err("RtlAddFunctionTable refused the fixture's table".into());
            }
        }

        let directory = dump_fixture::dump_directory("rdex-call-stack-oracle-");
        let normal = directory.join("normal.dmp");
        let full = directory.join("full.dmp");
        *PROBE.lock().unwrap() = Some(ProbeState {
            normal: normal.clone(),
            full: full.clone(),
            result: None,
        });
        // SAFETY: the page holds the trampoline at offset 0, which takes the
        // probe in rcx and returns normally; every function it reaches is
        // registered above.
        let trampoline: extern "system" fn(extern "system" fn()) =
            unsafe { std::mem::transmute(page as *const c_void) };
        let mut outer = [std::ptr::null_mut::<c_void>(); 128];
        // SAFETY: a live array of the count passed.
        let outer_count = unsafe {
            win32::RtlCaptureStackBackTrace(0, 128, outer.as_mut_ptr(), std::ptr::null_mut())
        };
        let outer_backtrace: Vec<u64> = outer[..usize::from(outer_count)]
            .iter()
            .map(|&frame| frame as u64)
            .collect();
        trampoline(probe);
        // SAFETY: a host call with no arguments.
        let thread_id = unsafe { win32::GetCurrentThreadId() };
        let result = PROBE
            .lock()
            .unwrap()
            .take()
            .and_then(|state| state.result)
            .ok_or("the probe never ran")?;
        let (context_rip, host_walk, backtrace, stack_high) = result?;
        Ok(Captured {
            thread_id,
            page,
            entries,
            context_rip,
            host_walk,
            backtrace,
            outer_backtrace,
            stack_high,
            normal,
            full,
        })
    }

    fn fixture() -> &'static Captured {
        static FIXTURE: OnceLock<Result<Captured, String>> = OnceLock::new();
        match FIXTURE.get_or_init(build) {
            Ok(captured) => captured,
            Err(error) => panic!("the call-stack fixture could not be built: {error}"),
        }
    }

    fn load(path: &PathBuf) -> MinidumpLoader<'static> {
        MinidumpLoader::load(path)
            .map(|loader| {
                loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
            })
            .expect("the dump this test wrote must load")
    }

    fn ntdll(loader: &MinidumpLoader<'_>) -> ModuleInfo {
        let module = loader
            .get_module_by_name("ntdll.dll")
            .expect("ntdll is listed");
        ModuleInfo {
            name: "ntdll.dll".into(),
            base_address: module.raw.base_of_image,
            size: u64::from(module.raw.size_of_image),
            path: None,
        }
    }

    // =======================================================================
    // Item 19: the premise, then the disk image.
    // =======================================================================

    #[test]
    fn the_normal_dump_captured_no_page_of_ntdlls_image() {
        let captured = fixture();
        let loader = load(&captured.normal);
        let ntdll = ntdll(&loader);
        let end = ntdll.base_address + ntdll.size;
        let overlapping: Vec<(u64, u64)> = loader
            .captured_ranges()
            .into_iter()
            .filter(|&(start, stop)| start < end && ntdll.base_address < stop)
            .collect();
        // Measured 2026-09-21: what MiniDumpNormal does capture inside ntdll
        // is a 256-byte instruction window, `rip - 0x80 .. rip + 0x80`,
        // around the thread-list rip of each thread parked there — two
        // threads parked close together give one merged range (0x160 bytes
        // for two rips 0x60 apart) — and for the writing thread its
        // thread-list rip, which is not the exception context's. Not a page,
        // not the headers, not the .pdata: in all, at most one window per
        // thread.
        let threads = loader.thread_ids().len() as u64;
        let captured_inside: u64 = overlapping.iter().map(|&(start, stop)| stop - start).sum();
        assert!(
            captured_inside <= 0x100 * threads,
            "the premise of item 19 is that MiniDumpNormal writes no module pages beyond a 256-byte instruction window per thread, but the normal dump captured {captured_inside:#x} bytes of ntdll [{:#x}, {end:#x}) for {threads} threads: {overlapping:x?}",
            ntdll.base_address
        );
        let normal_memory = rdex::MinidumpMemory::new(loader.get_dump());
        assert!(
            read_pe_exception_directory_from_memory(&normal_memory, ntdll.base_address).is_err(),
            "the normal dump must not be able to answer ntdll's .pdata, or item 19 has no premise"
        );
        let headers_or_pdata = loader
            .captured_ranges()
            .into_iter()
            .any(|(start, stop)| start < ntdll.base_address + 0x1000 && ntdll.base_address < stop);
        assert!(
            !headers_or_pdata,
            "the normal dump holds ntdll's header page"
        );
        let full = load(&captured.full);
        assert!(
            full.captured_ranges()
                .iter()
                .any(|&(start, stop)| start <= ntdll.base_address && ntdll.base_address < stop),
            "the full dump must hold ntdll's headers, or it cannot be the reference"
        );
    }

    #[test]
    fn ntdlls_image_from_disk_has_the_pdata_and_code_the_full_dump_holds() {
        let captured = fixture();
        let normal = load(&captured.normal);
        let full = load(&captured.full);
        let module = ntdll(&normal);
        let image = normal
            .module_image_from_disk(&module)
            .expect("ntdll's file maps")
            .expect("ntdll's file on this host is the one the dump recorded");
        assert_eq!(image.source(), ImageSource::Disk);
        assert_eq!(
            image.base(),
            module.base_address,
            "the image must be mapped at the module's base, not at its preferred {:#x}",
            image.preferred_base()
        );
        assert_ne!(
            image.preferred_base(),
            module.base_address,
            "ntdll was not relocated in this process, so the base check above proves nothing"
        );
        let full_memory = rdex::MinidumpMemory::new(full.get_dump());
        let from_disk = read_pe_exception_directory(&image).expect("the disk image's .pdata");
        let from_dump = read_pe_exception_directory_from_memory(&full_memory, module.base_address)
            .expect("the full dump's .pdata");
        assert!(from_disk.len() > 1000, "ntdll has thousands of entries");
        assert_eq!(
            from_disk, from_dump,
            "the .pdata of ntdll from disk must be the table the process held"
        );
        // Every byte of every executable section, relocations applied.
        let mut compared = 0usize;
        for section in image.sections() {
            if !section.name.starts_with(".text") {
                continue;
            }
            let start = section.rva as usize;
            let length = section.virtual_size as usize;
            let mut in_dump = vec![0u8; length];
            full_memory
                .read(module.base_address + start as u64, &mut in_dump)
                .expect("the full dump holds ntdll's .text");
            let on_disk = &image.image().get(start..start + length).unwrap()[..];
            let differing = on_disk.iter().zip(&in_dump).filter(|(a, b)| a != b).count();
            assert_eq!(
                differing, 0,
                "{} bytes of ntdll's {} differ between the relocated disk image and the process",
                differing, section.name
            );
            compared += length;
        }
        assert!(
            compared > 0x10_0000,
            "compared only {compared} bytes of code"
        );
    }

    #[test]
    fn every_module_the_normal_dump_lists_is_found_on_disk_at_its_own_base() {
        let captured = fixture();
        let loader = load(&captured.normal);
        let mut missing = Vec::new();
        for module in loader.get_modules() {
            use minidump::Module as _;
            let info = ModuleInfo {
                name: module.code_file().to_string(),
                base_address: module.base_address(),
                size: module.size(),
                path: None,
            };
            match loader.module_image_from_disk_with(&info, &rdex::DiskImageOptions::searching()) {
                Ok((Some(image), _)) => {
                    assert_eq!(image.base(), info.base_address, "{}", info.name);
                    assert_eq!(image.size_of_image(), info.size, "{}", info.name);
                }
                Ok((None, diagnostics)) => missing.push(format!("{}: {diagnostics}", info.name)),
                Err(error) => missing.push(format!("{}: {error:#}", info.name)),
            }
        }
        assert!(
            missing.is_empty(),
            "modules of a dump of this very process with no matching file on disk: {missing:#?}"
        );
    }

    /// `DumpWithDiskImages::stretch_at` over every module of the normal dump
    /// (task R26.3, your R26.3). A `MiniDumpNormal` dump captures almost no
    /// module page, the header page included, so a stretch walk over a
    /// module used to stop at its first byte on `Unknown`. The oracle is the
    /// view's reads: from each module's base to its end, `stretch_at`
    /// answers `Held` or `Absent` and never `Unknown`; each stretch ends
    /// above where it began and the next begins there, so they tile the
    /// module exactly; every `Held` stretch reads whole in one read, and both
    /// edge bytes of every `Absent` one fail to read, so the truth is per
    /// byte at every boundary. An `Absent` stretch's interior is held to
    /// per-byte truth by the synthetic proptest in `minidump_modules.rs`
    /// (R26 fix round 1, M7: reading 17.5 MB a byte at a time cost 13 s of
    /// the gate). The writable sections and the
    /// IAT are the holes (`the_disk_view_serves_code_and_never_a_writable_global`),
    /// so every module with a writable section has an `Absent` stretch; the
    /// test asserts that some module does, so the walk crosses real holes.
    #[test]
    fn every_byte_of_every_module_agrees_with_the_disk_views_stretches() {
        use remu64::memory::Stretch;
        let captured = fixture();
        let loader = load(&captured.normal);
        #[expect(
            deprecated,
            reason = "the deprecated old view, held to what it answered (task ARCH-AUDIT-2a1)"
        )]
        let view = loader.memory_with_disk_images();
        let (mut held_bytes, mut absent_bytes, mut stretches) = (0u64, 0u64, 0usize);
        for module in loader.get_modules() {
            use minidump::Module as _;
            let (base, end) = (module.base_address(), module.base_address() + module.size());
            let mut at = base;
            while at < end {
                let (stop, held) = match view.stretch_at(at) {
                    Stretch::Held { end } => (end, true),
                    Stretch::Absent { end } => (end, false),
                    other => panic!(
                        "{}: {other:?} at {at:#x}; the view knows what it holds",
                        module.code_file()
                    ),
                };
                assert!(
                    stop > at,
                    "{}: an empty stretch at {at:#x}",
                    module.code_file()
                );
                // A held stretch is read whole, in one read: every byte of it
                // reads. An absent one is read at both edge bytes: the first
                // byte after a held stretch and the last before the next one
                // fail. Between them the tiling puts every byte in one stretch
                // or the next, and each boundary is checked from both sides
                // (R26 fix round 1, M7: a byte-by-byte read of 17.5 MB was
                // 13 s of the gate).
                let stretch_end = stop.min(end);
                if held {
                    let mut bytes = vec![0u8; (stretch_end - at) as usize];
                    assert!(
                        view.read(at, &mut bytes).is_ok(),
                        "{}: the held stretch {at:#x}..{stop:#x} does not read whole",
                        module.code_file()
                    );
                } else {
                    for address in [at, stretch_end - 1] {
                        assert!(
                            view.read(address, &mut [0u8; 1]).is_err(),
                            "{}: byte {address:#x} of the absent stretch {at:#x}..{stop:#x} reads",
                            module.code_file()
                        );
                    }
                }
                let bytes = stop.min(end) - at;
                if held {
                    held_bytes += bytes;
                } else {
                    absent_bytes += bytes;
                }
                stretches += 1;
                at = stop;
            }
        }
        eprintln!(
            "{} modules: {held_bytes:#x} held and {absent_bytes:#x} absent bytes in {stretches} stretches; each held stretch read whole, each absent one at both edges",
            loader.get_modules().len()
        );
        assert!(
            held_bytes > 0x10_0000 && absent_bytes > 0,
            "the walk crossed {held_bytes:#x} held and {absent_bytes:#x} absent bytes in {stretches} stretches"
        );
    }

    // =======================================================================
    // Item 21: call stacks.
    // =======================================================================

    fn assert_walk_is_the_hosts(path: &PathBuf, which: &str) {
        let captured = fixture();
        let loader = load(path);
        let frames = loader
            .call_stack_of(captured.thread_id, 256)
            .expect("the thread's walk starts");
        let ours: Vec<(u64, u64)> = frames.iter().map(|f| (f.rip, f.rsp)).collect();
        assert_eq!(
            ours,
            captured.host_walk,
            "{which} dump: the call stack must be the host's RtlVirtualUnwind walk, rip and rsp, frame for frame; last frame {:?}",
            frames.last()
        );
        assert_eq!(frames[0].rip, captured.context_rip);
        assert_eq!(frames[0].how, FrameKind::Context);
        assert_eq!(
            frames.last().and_then(|f| f.stop.clone()),
            Some(WalkStop::EndOfStack),
            "{which} dump: the walk must reach the end of the stack"
        );
        assert!(frames[..frames.len() - 1].iter().all(|f| f.stop.is_none()));

        // The four fixture frames, innermost first: f3, f2, f1, trampoline.
        let fixture_frames: Vec<_> = frames
            .iter()
            .filter(|f| f.rip >= captured.page && f.rip < captured.page + 0x1000)
            .collect();
        assert_eq!(
            fixture_frames.len(),
            4,
            "{which} dump: {fixture_frames:#x?}"
        );
        let expected: Vec<(u64, u64)> = captured.entries.iter().rev().copied().collect();
        let found: Vec<(u64, u64)> = fixture_frames
            .iter()
            .map(|f| f.function.expect("a registered entry"))
            .collect();
        assert_eq!(found, expected, "{which} dump: the registered entries");
        assert!(fixture_frames.iter().all(|f| f.module.is_none()));
        assert!(
            frames.len() >= 10,
            "{which} dump: the walk must go on into the test's own Rust frames and the thread start; it has {} frames",
            frames.len()
        );
        let last_modules: Vec<String> = frames
            .iter()
            .rev()
            .take(2)
            .filter_map(|f| f.module.as_ref().map(|m| m.name.to_ascii_lowercase()))
            .collect();
        assert_eq!(
            last_modules,
            ["ntdll.dll", "kernel32.dll"],
            "{which} dump: the outermost frames are RtlUserThreadStart and BaseThreadInitThunk"
        );

        // RtlCaptureStackBackTrace is called from inside the probe's
        // `catch_unwind` closure, so its list begins with that closure and
        // the frames `catch_unwind` puts between it and the probe (measured:
        // four, 2026-09-21), and it **ends at the first frame outside an
        // image**: measured the same day, its list holds the return into
        // `f3` and nothing past it — the walk behind it does not consult the
        // dynamic function tables `RtlLookupFunctionEntry` does, so it cannot
        // leave `f3`. So it is compared on both sides of the fixture: from
        // the return into the fixture, and — a second backtrace `build` took
        // just before calling the trampoline, whose first entry is `build`
        // at another call site — from `build`'s caller to the end.
        let into_fixture = frames[1].rip;
        let k = captured
            .backtrace
            .iter()
            .position(|&rip| rip == into_fixture)
            .unwrap_or_else(|| {
                panic!(
                    "{which} dump: RtlCaptureStackBackTrace never returns into the fixture at {into_fixture:#x}: {:x?}",
                    captured.backtrace
                )
            });
        let inner = &captured.backtrace[k..];
        let ours_inner: Vec<u64> = frames[1..=inner.len()].iter().map(|f| f.rip).collect();
        assert_eq!(
            ours_inner, inner,
            "{which} dump: the return addresses must be RtlCaptureStackBackTrace's inside the probe"
        );
        let trampoline = frames
            .iter()
            .rposition(|f| f.rip >= captured.page && f.rip < captured.page + 0x1000)
            .expect("the fixture frames are there");
        // frames[trampoline + 1] is `build`, returned into from the
        // trampoline; the outer backtrace's first entry is `build` too.
        let outer = &captured.outer_backtrace[1..];
        assert!(outer.len() >= 4, "{which} dump: {outer:x?}");
        let ours_outer: Vec<u64> = frames[trampoline + 2..].iter().map(|f| f.rip).collect();
        assert_eq!(
            ours_outer, outer,
            "{which} dump: below the fixture the return addresses must be RtlCaptureStackBackTrace's from build to the end"
        );
    }
    #[test]
    fn the_call_stack_of_the_normal_dump_is_the_hosts_walk_frame_for_frame() {
        assert_walk_is_the_hosts(&fixture().normal, "normal");
    }

    #[test]
    fn the_call_stack_of_the_full_dump_is_the_hosts_walk_frame_for_frame() {
        assert_walk_is_the_hosts(&fixture().full, "full");
    }

    /// A global of this test binary, in a writable section: the file holds
    /// `FILE_VALUE`, and `build` stores `PROCESS_VALUE` before the dumps.
    static PROCESS_STATE: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(FILE_VALUE);
    const FILE_VALUE: u64 = 0x1111_2222_3333_4444;
    const PROCESS_VALUE: u64 = 0x5555_6666_7777_8888;

    /// Review I5: the disk view answers for code and read-only data, never
    /// for a writable section. On the normal dump (which captured no page
    /// of this binary's `.data`) the global is unmapped — not the file's
    /// `FILE_VALUE`, which is what the process held before it ran — while
    /// this function's own code still reads, from the file, as the process
    /// has it. The full dump holds the process's value.
    #[test]
    fn the_disk_view_serves_code_and_never_a_writable_global() {
        let captured = fixture();
        let address = PROCESS_STATE.as_ptr() as u64;
        let normal = load(&captured.normal);
        #[expect(
            deprecated,
            reason = "the deprecated old view, held to what it answered (task ARCH-AUDIT-2a1)"
        )]
        let view = normal.memory_with_disk_images();
        assert!(
            view.dump().read_u64(address).is_err(),
            "the premise: the normal dump did not capture the global's page"
        );
        match view.read_u64(address) {
            Err(_) => {}
            Ok(value) => panic!(
                "the global at {address:#x} read {value:#x} through the disk view; the file's value is {FILE_VALUE:#x} and the process's {PROCESS_VALUE:#x}"
            ),
        }
        let code = the_disk_view_serves_code_and_never_a_writable_global as *const () as u64;
        let mut from_disk = [0u8; 16];
        view.read(code, &mut from_disk)
            .expect("code reads through the disk view");
        // SAFETY: sixteen bytes of this function's own code, mapped.
        let live: [u8; 16] = unsafe { std::ptr::read_unaligned(code as *const [u8; 16]) };
        assert_eq!(from_disk, live);
        assert!(
            view.permissions(code)
                .is_ok_and(|p| p.contains(remu64::Permission::EXEC))
        );
        // The IAT: the loader writes it whatever section holds it, so the
        // file's slot (a hint/name RVA) is not the process's (an address).
        let exe = normal
            .find_module_for_address(code)
            .expect("the test binary is listed");
        let image = view.disk_image(exe.base).expect("its file");
        let (iat, size) = image.data_directory(12).expect("an IAT");
        assert!(size >= 8);
        let slot = exe.base + u64::from(iat);
        assert!(
            view.read_u64(slot).is_err(),
            "the IAT slot at {slot:#x} must not read the file's value"
        );
        let full = load(&captured.full);
        #[expect(
            deprecated,
            reason = "the deprecated old view, held to what it answered (task ARCH-AUDIT-2a1)"
        )]
        let full_view = full.memory_with_disk_images();
        assert_eq!(full_view.read_u64(address).unwrap(), PROCESS_VALUE);
    }

    #[test]
    fn the_dumps_stack_top_is_the_hosts_stack_base() {
        let captured = fixture();
        for path in [&captured.normal, &captured.full] {
            let loader = load(path);
            let (low, high) = loader
                .thread_stack_range(captured.thread_id)
                .expect("the thread is listed");
            assert_eq!(
                high, captured.stack_high,
                "the thread's captured stack must end at the host's StackBase"
            );
            assert!(low < captured.host_walk[0].1);
        }
    }

    #[test]
    fn the_crash_summary_is_the_probes_record_and_its_walk() {
        let captured = fixture();
        let loader = load(&captured.normal);
        let summary = loader.crash_summary().expect("the dump carries a record");
        assert_eq!(summary.record.code, EXCEPTION_CODE);
        // The options door (review M3) is the same walk, and asking for a
        // scan changes nothing on a stack that unwinds to its end.
        let plain = loader.call_stack_of(captured.thread_id, 256).unwrap();
        for options in [
            rdex::CallStackOptions::new(256),
            rdex::CallStackOptions::new(256).scan(true),
        ] {
            assert_eq!(
                loader
                    .call_stack_of_with(captured.thread_id, &options)
                    .unwrap(),
                plain
            );
        }
        assert_eq!(summary.thread_id, captured.thread_id);
        assert_eq!(summary.record.address, captured.context_rip);
        assert_eq!(
            summary.frames,
            loader.call_stack_of(captured.thread_id, 4096).unwrap()
        );
        assert!(
            summary.faulting_module.is_some(),
            "the probe is in the test binary"
        );
        assert_eq!(summary.faulting_function, summary.frames[0].function);
        assert!(summary.faulting_function.is_some());
        assert_eq!(
            loader.crash_call_stack(4096).unwrap(),
            Some(summary.frames.clone())
        );
    }

    #[test]
    fn every_thread_of_the_full_dump_unwinds_to_the_end_of_its_stack() {
        let captured = fixture();
        let loader = load(&captured.full);
        let stacks = loader.thread_stacks_all(256);
        assert_eq!(stacks.len(), loader.thread_ids().len());
        let stopped: Vec<String> = stacks
            .iter()
            .filter(|(_, frames)| {
                frames.last().and_then(|f| f.stop.clone()) != Some(WalkStop::EndOfStack)
            })
            .map(|(id, frames)| format!("{id}: {:?}", frames.last()))
            .collect();
        assert!(
            stopped.is_empty(),
            "threads whose walk stopped short: {stopped:#?}"
        );
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
const _: () = oracle::COMPILED;

// ===========================================================================
// Host-free: the default walk never guesses.
// ===========================================================================

mod host_free {
    use rdex::{
        CallStackOptions, Frame, FrameKind, ModuleHit, ThreadContext, UnwindTables, WalkStop,
    };
    use remu64::Permission;
    use remu64::memory::{MemoryTrait, OwnedMemory};

    const MODULE: u64 = 0x1_0000;
    const STACK: u64 = 0x7_0000;
    const NOWHERE: u64 = 0x5000_0000;
    /// Just past the fixture module's `call rel32` at `MODULE + 0x10`.
    const RETURN: u64 = MODULE + 0x15;

    /// A "module" page whose instruction at `+0x10` is `call rel32`,
    /// so `RETURN` follows a call, and a stack page holding junk, that
    /// return address, then zero.
    fn memory() -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        memory
            .map(
                MODULE,
                0x1000,
                Permission::READ | Permission::WRITE | Permission::EXEC,
            )
            .unwrap();
        memory
            .write(MODULE + 0x10, &[0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3])
            .unwrap();
        memory
            .map(STACK, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        for (index, value) in [0x1234u64, RETURN, 0].iter().enumerate() {
            memory.write_u64(STACK + 8 * index as u64, *value).unwrap();
        }
        memory
    }

    fn modules(pc: u64) -> Option<ModuleHit> {
        (MODULE..MODULE + 0x1000).contains(&pc).then(|| ModuleHit {
            name: "fixture.dll".into(),
            base: MODULE,
            offset: pc - MODULE,
        })
    }

    fn context(rip: u64, rsp: u64) -> ThreadContext {
        let mut context = ThreadContext::new_x64(1, 0);
        context.rip = rip;
        context.gpr[4] = rsp;
        context
    }

    /// The fixture module has no `.pdata`: every pc in it is a leaf.
    fn walk(rip: u64, rsp: u64, options: &CallStackOptions) -> Vec<Frame> {
        let memory = memory();
        let tables = UnwindTables::new();
        tables
            .insert(MODULE, Vec::new())
            .expect("an empty table is sorted");
        rdex::call_stack_with(&memory, &modules, &context(rip, rsp), &tables, &[], options)
            .expect("an x64 context")
    }

    #[test]
    fn a_pc_nothing_describes_stops_the_default_walk_by_name() {
        let frames = walk(NOWHERE, STACK, &CallStackOptions::new(64));
        assert_eq!(frames.len(), 1, "{frames:#x?}");
        assert_eq!(frames[0].stop, Some(WalkStop::NoFunctionEntry));
        assert_eq!(WalkStop::NoFunctionEntry.code(), Some("PE0072"));
    }

    #[test]
    fn only_an_asked_for_scan_goes_past_it_and_the_frame_says_so() {
        let frames = walk(NOWHERE, STACK, &CallStackOptions::new(64).scan(true));
        assert_eq!(frames.len(), 2, "{frames:#x?}");
        assert_eq!(frames[1].rip, RETURN, "the slot after the junk");
        assert_eq!(frames[1].rsp, STACK + 16);
        assert_eq!(frames[1].how, FrameKind::ScannedReturnAddress);
        assert_eq!(frames[1].stop, Some(WalkStop::EndOfStack));
    }

    #[test]
    fn a_leaf_in_a_module_pops_its_return_address_and_zero_ends_the_stack() {
        let frames = walk(RETURN, STACK + 8, &CallStackOptions::new(64));
        assert_eq!(frames.len(), 2, "{frames:#x?}");
        assert_eq!(frames[1].how, FrameKind::LeafReturn);
        assert_eq!(frames[1].rip, RETURN);
        assert_eq!(frames[1].rsp, STACK + 16);
        assert_eq!(frames[1].stop, Some(WalkStop::EndOfStack));
        assert_eq!(WalkStop::EndOfStack.code(), None);
    }

    #[test]
    fn a_stack_bound_and_max_frames_are_named_stops() {
        let bounded = walk(
            RETURN,
            STACK + 8,
            &CallStackOptions::new(64).stack(Some((STACK, STACK + 0x10))),
        );
        assert_eq!(
            bounded[0].stop,
            Some(WalkStop::LeftTheStack {
                rsp: STACK + 16,
                stack: (STACK, STACK + 0x10)
            })
        );
        let one = walk(RETURN, STACK + 8, &CallStackOptions::new(1));
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].stop, Some(WalkStop::MaxFrames { max: 1 }));
    }

    #[test]
    fn the_process_trait_door_is_the_same_walk_and_x86_is_walked_apart() {
        let memory = memory();
        let frames = rdex::call_stack(
            &memory,
            &NoProcess,
            &context(RETURN, STACK + 8),
            &|_| Some(Vec::new()),
            &[],
            64,
        )
        .unwrap();
        assert_eq!(frames, walk(RETURN, STACK + 8, &CallStackOptions::new(64)));
        let unavailable = rdex::call_stack(
            &memory,
            &NoProcess,
            &context(RETURN, STACK + 8),
            &|_| None,
            &[],
            64,
        )
        .unwrap();
        assert!(matches!(
            unavailable[0].stop,
            Some(WalkStop::TableUnreadable {
                module_base: MODULE,
                ..
            })
        ));
        // x86 has no .pdata: its context is walked through the EBP chain
        // (`x86_call_stack_test.rs`) and the table source is never asked.
        let x86 = ThreadContext::new_x86(1, 0);
        let frames = rdex::call_stack(
            &memory,
            &NoProcess,
            &x86,
            &|_| panic!("an x86 walk asked for .pdata"),
            &[],
            8,
        )
        .expect("an x86 context is walked");
        assert!(
            matches!(
                frames[0].stop,
                Some(WalkStop::FramePointerInvalid { ebp: 0, .. })
            ),
            "{frames:#x?}"
        );
    }

    // -----------------------------------------------------------------------
    // Fix round 1: a real frame (I1), a stack that does not move (M2), the
    // cap at the natural end (M4).
    // -----------------------------------------------------------------------

    /// `sub rsp, 28h` at `MODULE + 0x300`, its `UNWIND_INFO` (version 1,
    /// prologue 4, `ALLOC_SMALL` 0x28) at `MODULE + 0x800`, and a frame on
    /// the stack at `STACK + 0x100`: junk at `[rsp]`, `RETURN` at
    /// `[rsp + 0x28]`, zero above it.
    fn framed_memory() -> OwnedMemory {
        let mut memory = memory();
        memory
            .write(MODULE + 0x300, &[0x48, 0x83, 0xec, 0x28, 0x90, 0x90, 0xc3])
            .unwrap();
        memory
            .write(MODULE + 0x800, &[1, 4, 1, 0, 0x04, 0x42, 0, 0])
            .unwrap();
        memory.write_u64(STACK + 0x100, 0x1234).unwrap();
        memory.write_u64(STACK + 0x128, RETURN).unwrap();
        memory.write_u64(STACK + 0x130, 0).unwrap();
        memory
    }

    fn entry(begin: u32, end: u32, unwind_info: u32) -> rdex::PeRuntimeFunction {
        rdex::PeRuntimeFunction {
            begin,
            end,
            unwind_info,
        }
    }

    /// The reviewer's probe (I1): the frame's entry first in a table that is
    /// not sorted. A binary search misses it and the walk used to take the
    /// frame for a leaf, popping the junk at `[rsp]` as a return address.
    /// Both doors now refuse the table by name; the sorted table unwinds.
    #[test]
    fn an_unsorted_caller_table_is_refused_by_name_at_both_doors() {
        let unsorted = vec![
            entry(0x300, 0x400, 0x800),
            entry(0x100, 0x200, 0x800),
            entry(0x500, 0x600, 0x800),
        ];
        let memory = framed_memory();
        let context = context(MODULE + 0x304, STACK + 0x100);

        let tables = UnwindTables::new();
        let error = tables
            .insert(MODULE, unsorted.clone())
            .unwrap_err()
            .to_string();
        assert!(error.contains("not sorted"), "{error}");

        let frames = rdex::call_stack(
            &memory,
            &NoProcess,
            &context,
            &|_| Some(unsorted.clone()),
            &[],
            64,
        )
        .unwrap();
        assert_eq!(frames.len(), 1, "{frames:#x?}");
        assert!(
            matches!(&frames[0].stop, Some(WalkStop::TableUnreadable { reason, .. }) if reason.contains("not sorted")),
            "{frames:#x?}"
        );

        let mut sorted = unsorted;
        sorted.sort_by_key(|e| e.begin);
        let frames = rdex::call_stack(
            &memory,
            &NoProcess,
            &context,
            &|_| Some(sorted.clone()),
            &[],
            64,
        )
        .unwrap();
        assert_eq!(frames[1].how, FrameKind::Unwound, "{frames:#x?}");
        assert_eq!((frames[1].rip, frames[1].rsp), (RETURN, STACK + 0x130));
        assert_eq!(frames[1].stop, Some(WalkStop::EndOfStack));
    }

    /// Overlapping entries give a pc two answers and are refused too.
    #[test]
    fn overlapping_entries_are_refused() {
        let error = rdex::check_table(&[entry(0x100, 0x280, 0x800), entry(0x200, 0x300, 0x800)])
            .unwrap_err();
        assert!(error.contains("past entry 1's begin"), "{error}");
        assert_eq!(
            rdex::check_table(&[entry(0x100, 0x200, 0x800), entry(0x200, 0x300, 0x800)]),
            Ok(())
        );
    }

    /// M2: an entry whose unwind leaves `rsp` where it was — a
    /// `PUSH_MACHFRAME` whose saved `RSP` is the frame's own — stops the
    /// walk by name instead of looping to the frame cap.
    #[test]
    fn a_frame_whose_unwind_does_not_move_the_stack_stops_the_walk() {
        let mut memory = framed_memory();
        // UNWIND_INFO at +0x900: version 1, no prologue, one code:
        // offset 0, UWOP_PUSH_MACHFRAME (10), no error code.
        memory
            .write(MODULE + 0x900, &[1, 0, 1, 0, 0x00, 0x0a, 0, 0])
            .unwrap();
        memory
            .write(MODULE + 0x600, &[0x90, 0x90, 0x90, 0x90])
            .unwrap();
        let rsp = STACK + 0x200;
        memory.write_u64(rsp, RETURN).unwrap(); // the machine frame's RIP
        memory.write_u64(rsp + 24, rsp).unwrap(); // its RSP: unchanged
        let frames = rdex::call_stack(
            &memory,
            &NoProcess,
            &context(MODULE + 0x600, rsp),
            &|_| Some(vec![entry(0x600, 0x610, 0x900)]),
            &[],
            64,
        )
        .unwrap();
        assert_eq!(frames.len(), 1, "{frames:#x?}");
        assert_eq!(
            frames[0].stop,
            Some(WalkStop::StackDidNotMoveUp { from: rsp, to: rsp })
        );
    }

    // -----------------------------------------------------------------------
    // A frame reconstructed from a register no unwind restores
    // -----------------------------------------------------------------------

    /// Where `framed_memory`'s function returns to in these fixtures: the
    /// body of a function at `MODULE + 0x600` whose frame register is the one
    /// under test.
    const SET_ON_REGISTER: u64 = MODULE + 0x640;
    /// `Rsp` in that body, once the frame at `MODULE + 0x300` has returned.
    const BODY_RSP: u64 = STACK + 0x130;
    /// A stale frame: a stack address a callee left in the register, holding
    /// a plausible return address at `+ 0x28`, as a real stack can.
    const STALE: u64 = STACK + 0x800;

    /// `framed_memory` with `sub rsp, 28h; mov <register>, rsp` at
    /// `MODULE + 0x600`, its info at `+ 0xa00` (`ALLOC_SMALL 0x28`, then
    /// `SET_FPREG` at 7, `FrameRegister` as given, `FrameOffset` 0), and an
    /// honest frame above: `RETURN` at `[BODY_RSP + 0x28]`, then zero. `STALE`
    /// is laid out the same way.
    fn frame_set_on(frame_register: u8) -> OwnedMemory {
        let mut memory = framed_memory();
        memory
            .write(
                MODULE + 0x600,
                &[0x48, 0x83, 0xec, 0x28, 0x48, 0x8b, 0xc4, 0x90],
            )
            .unwrap();
        memory.write(MODULE + 0x640, &[0x90; 8]).unwrap();
        memory
            .write(
                MODULE + 0xa00,
                &[1, 7, 2, frame_register, 0x07, 0x03, 0x04, 0x42],
            )
            .unwrap();
        memory.write_u64(STACK + 0x128, SET_ON_REGISTER).unwrap();
        memory.write_u64(BODY_RSP + 0x28, RETURN).unwrap();
        memory.write_u64(BODY_RSP + 0x30, 0).unwrap();
        memory.write_u64(STALE + 0x28, RETURN).unwrap();
        memory.write_u64(STALE + 0x30, 0).unwrap();
        memory
    }

    fn set_on_table() -> Vec<rdex::PeRuntimeFunction> {
        vec![entry(0x300, 0x310, 0x800), entry(0x600, 0x660, 0xa00)]
    }

    fn walk_set_on(memory: &OwnedMemory, context: &ThreadContext) -> Vec<Frame> {
        rdex::call_stack(
            memory,
            &NoProcess,
            context,
            &|_| Some(set_on_table()),
            &[],
            64,
        )
        .unwrap()
    }

    /// Two frames, the review's scenario: a callee left a stack address in
    /// `Rax`, and the frame above it is a `.setframe rax, 0`. The host would
    /// read `RETURN` off that stale value. The frame the return address led
    /// to is real and is reported; what lies past it is not vouched for.
    #[test]
    fn a_frame_set_on_rax_past_the_first_stops_by_name_on_a_stale_rax() {
        let mut context = context(MODULE + 0x308, STACK + 0x100);
        context.gpr[0] = STALE;
        let frames = walk_set_on(&frame_set_on(0), &context);
        assert_eq!(frames.len(), 2, "{frames:#x?}");
        assert_eq!(frames[0].how, FrameKind::Context);
        assert_eq!(frames[1].rip, SET_ON_REGISTER);
        assert_eq!(frames[1].rsp, BODY_RSP);
        assert_eq!(frames[1].how, FrameKind::Unwound);
        let stop = frames[1].stop.clone().expect("the walk says why it ended");
        assert_eq!(stop, WalkStop::VolatileFrameRegister { register: 0 });
        assert_eq!(stop.code(), Some("PE0072"));
        assert!(stop.to_string().contains("register 0"), "{stop}");
    }

    /// The dependent return-address read fails for stale RAX=0. The walk
    /// must still name the volatile dependency, not generic UnwindFailed.
    #[test]
    fn a_frame_set_on_rax_past_the_first_names_an_unreadable_stale_rax() {
        let mut context = context(MODULE + 0x308, STACK + 0x100);
        context.gpr[0] = 0;
        let frames = walk_set_on(&frame_set_on(0), &context);
        assert_eq!(frames.len(), 2, "{frames:#x?}");
        assert_eq!(frames[1].rip, SET_ON_REGISTER);
        assert_eq!(frames[1].how, FrameKind::Unwound);
        assert_eq!(
            frames[1].stop,
            Some(WalkStop::VolatileFrameRegister { register: 0 })
        );
    }

    /// The honest value is no better placed: past the first frame the walk
    /// cannot tell it from a stale one, so it stops all the same.
    #[test]
    fn a_frame_set_on_rax_past_the_first_stops_even_on_the_right_rax() {
        let mut context = context(MODULE + 0x308, STACK + 0x100);
        context.gpr[0] = BODY_RSP;
        let frames = walk_set_on(&frame_set_on(0), &context);
        assert_eq!(frames.len(), 2, "{frames:#x?}");
        assert_eq!(
            frames[1].stop,
            Some(WalkStop::VolatileFrameRegister { register: 0 })
        );
    }

    /// The first frame's `Rax` is the thread's own, so that frame unwinds as
    /// the host unwinds it, and an ordinary `Unwound` frame follows.
    #[test]
    fn the_first_frame_set_on_a_captured_rax_unwinds() {
        let mut context = context(SET_ON_REGISTER, BODY_RSP);
        context.gpr[0] = BODY_RSP;
        let frames = walk_set_on(&frame_set_on(0), &context);
        assert_eq!(frames.len(), 2, "{frames:#x?}");
        assert_eq!(frames[0].how, FrameKind::Context);
        assert_eq!(frames[0].stop, None);
        assert_eq!(frames[1].rip, RETURN);
        assert_eq!(frames[1].rsp, BODY_RSP + 0x30);
        assert_eq!(frames[1].how, FrameKind::Unwound);
        assert_eq!(frames[1].stop, Some(WalkStop::EndOfStack));
    }

    /// A return address before the `SET_FPREG` code replays nothing that reads
    /// the register, so nothing stops: the walk stops where the frame rests on
    /// the register, not where the function merely names it.
    #[test]
    fn a_pc_before_the_set_fpreg_reads_no_register_and_walks_on() {
        let mut memory = frame_set_on(0);
        memory.write_u64(STACK + 0x128, MODULE + 0x605).unwrap();
        let mut context = context(MODULE + 0x308, STACK + 0x100);
        context.gpr[0] = STALE;
        let frames = walk_set_on(&memory, &context);
        assert_eq!(frames.len(), 3, "{frames:#x?}");
        assert_eq!(frames[2].rip, RETURN);
        assert_eq!(frames[2].stop, Some(WalkStop::EndOfStack));
    }

    /// A frame past the first reached through a leaf is as far from the
    /// thread's own registers as one reached by an unwind.
    #[test]
    fn a_leaf_return_into_a_frame_set_on_rax_stops_by_name() {
        let mut memory = frame_set_on(0);
        memory.write_u64(STACK + 0x200, SET_ON_REGISTER).unwrap();
        let mut context = context(RETURN, STACK + 0x200);
        context.gpr[0] = STALE;
        let frames = walk_set_on(&memory, &context);
        assert_eq!(frames.len(), 2, "{frames:#x?}");
        assert_eq!(frames[1].how, FrameKind::LeafReturn);
        assert_eq!(
            frames[1].stop,
            Some(WalkStop::VolatileFrameRegister { register: 0 })
        );
    }

    /// The rule is the calling convention's, not `Rax`'s: every volatile
    /// frame register stops the walk, and no nonvolatile one does.
    #[test]
    fn only_a_volatile_frame_register_stops_the_walk() {
        for register in 1u8..16 {
            if register == 4 {
                continue;
            }
            let mut context = context(MODULE + 0x308, STACK + 0x100);
            context.gpr[usize::from(register)] = BODY_RSP;
            let frames = walk_set_on(&frame_set_on(register), &context);
            if matches!(register, 1 | 2 | 8..=11) {
                assert_eq!(frames.len(), 2, "register {register}: {frames:#x?}");
                assert_eq!(
                    frames[1].stop,
                    Some(WalkStop::VolatileFrameRegister { register }),
                    "register {register}"
                );
            } else {
                assert_eq!(frames.len(), 3, "register {register}: {frames:#x?}");
                assert_eq!(frames[2].rip, RETURN, "register {register}");
                assert_eq!(
                    frames[2].stop,
                    Some(WalkStop::EndOfStack),
                    "register {register}"
                );
            }
        }
    }

    /// `lea rsp, [rcx + 8]; ret` at a return address: the epilogue path reads
    /// the frame register too.
    #[test]
    fn an_epilogue_lea_off_a_volatile_frame_register_stops_the_walk() {
        let mut memory = frame_set_on(1);
        memory
            .write(MODULE + 0x650, &[0x48, 0x8d, 0x61, 0x08, 0xc3])
            .unwrap();
        memory.write_u64(STACK + 0x128, MODULE + 0x650).unwrap();
        let mut context = context(MODULE + 0x308, STACK + 0x100);
        context.gpr[1] = BODY_RSP;
        let frames = walk_set_on(&memory, &context);
        assert_eq!(frames.len(), 2, "{frames:#x?}");
        assert_eq!(
            frames[1].stop,
            Some(WalkStop::VolatileFrameRegister { register: 1 })
        );
    }

    /// A failing pop depends on the volatile LEA before it can complete.
    #[test]
    fn a_volatile_epilogue_lea_names_its_dependency_before_an_unreadable_pop() {
        let mut memory = frame_set_on(1);
        memory
            .write(MODULE + 0x650, &[0x48, 0x8d, 0x61, 0, 0x5b, 0xc3])
            .unwrap();
        memory.write_u64(STACK + 0x128, MODULE + 0x650).unwrap();
        let mut context = context(MODULE + 0x308, STACK + 0x100);
        context.gpr[1] = 0;
        let frames = walk_set_on(&memory, &context);
        assert_eq!(frames.len(), 2, "{frames:#x?}");
        assert_eq!(
            frames[1].stop,
            Some(WalkStop::VolatileFrameRegister { register: 1 })
        );
    }

    /// The captured context really owns RCX; its unreadable pop is a memory
    /// failure, not the later-frame stale-register refusal.
    #[test]
    fn a_captured_volatile_epilogue_lea_with_an_unreadable_pop_stays_an_unwind_failure() {
        let mut memory = frame_set_on(1);
        memory
            .write(MODULE + 0x650, &[0x48, 0x8d, 0x61, 0, 0x5b, 0xc3])
            .unwrap();
        let mut context = context(MODULE + 0x650, BODY_RSP);
        context.gpr[1] = 0;
        let frames = walk_set_on(&memory, &context);
        assert_eq!(frames.len(), 1, "{frames:#x?}");
        assert!(
            matches!(frames[0].stop, Some(WalkStop::UnwindFailed { .. })),
            "{frames:#x?}"
        );
    }

    /// A chained fragment with `rcx` as its frame register and no `SET_FPREG`
    /// of its own: its establisher frame comes from `rcx`, and a save read off
    /// that frame rests on it. Without a save nothing does.
    #[test]
    fn a_save_read_off_a_volatile_frame_stops_the_walk_and_no_save_does_not() {
        for (count, saves) in [(2u8, true), (0, false)] {
            let mut memory = frame_set_on(1);
            // Version 1, UNW_FLAG_CHAININFO, no prologue, `count` slots, rcx.
            let mut info = vec![0x21, 0, count, 1];
            if saves {
                // SAVE_NONVOL rbx at offset 0, slot 2 (16 bytes).
                info.extend_from_slice(&[0x00, 0x34, 0x02, 0x00]);
            }
            // The primary, the plain `sub rsp, 28h` at +0x300.
            for word in [0x300u32, 0x310, 0x800] {
                info.extend_from_slice(&word.to_le_bytes());
            }
            memory.write(MODULE + 0xb00, &info).unwrap();
            memory.write(MODULE + 0x680, &[0x90; 8]).unwrap();
            memory.write_u64(STACK + 0x128, MODULE + 0x684).unwrap();
            memory.write_u64(STALE + 0x10, 0x5151).unwrap();
            let mut context = context(MODULE + 0x308, STACK + 0x100);
            context.gpr[1] = STALE;
            let frames = rdex::call_stack(
                &memory,
                &NoProcess,
                &context,
                &|_| Some(vec![entry(0x300, 0x310, 0x800), entry(0x680, 0x690, 0xb00)]),
                &[],
                64,
            )
            .unwrap();
            if saves {
                assert_eq!(frames.len(), 2, "{frames:#x?}");
                assert_eq!(
                    frames[1].stop,
                    Some(WalkStop::VolatileFrameRegister { register: 1 })
                );
            } else {
                assert_eq!(frames.len(), 3, "{frames:#x?}");
                assert_eq!(frames[2].rip, RETURN);
            }
        }
    }

    /// The opt-in scan goes on from that stop as from any other, and its frame
    /// says what it is. `RETURN` sits on the honest stack above the frame.
    #[test]
    fn an_asked_for_scan_goes_past_the_stop_and_says_so() {
        let memory = frame_set_on(0);
        let mut context = context(MODULE + 0x308, STACK + 0x100);
        context.gpr[0] = STALE;
        let tables = UnwindTables::new();
        tables.insert(MODULE, set_on_table()).unwrap();
        let frames = rdex::call_stack_with(
            &memory,
            &modules,
            &context,
            &tables,
            &[],
            &CallStackOptions::new(64).scan(true),
        )
        .unwrap();
        assert_eq!(frames[2].rip, RETURN, "{frames:#x?}");
        assert_eq!(frames[2].how, FrameKind::ScannedReturnAddress);
    }

    /// M4: a stack that really ends at the `max`-th frame says so; the cap
    /// is named only when a next frame existed.
    #[test]
    fn a_walk_that_ends_exactly_at_the_cap_is_the_end_of_the_stack() {
        let ends = walk(RETURN, STACK + 16, &CallStackOptions::new(1));
        assert_eq!(ends.len(), 1);
        assert_eq!(ends[0].stop, Some(WalkStop::EndOfStack));
        let capped = walk(RETURN, STACK + 8, &CallStackOptions::new(1));
        assert_eq!(capped[0].stop, Some(WalkStop::MaxFrames { max: 1 }));
    }

    /// The `ProcessTrait` the `call_stack` door needs: only the module
    /// lookup is consulted.
    struct NoProcess;
    impl rdex::ProcessTrait for NoProcess {
        fn get_module_by_name(&self, _: &str) -> Option<rdex::ModuleInfo> {
            None
        }
        fn get_module_base_address(&self, _: &str) -> Option<u64> {
            None
        }
        fn list_modules(&self) -> Vec<rdex::ModuleInfo> {
            Vec::new()
        }
        fn find_module_for_address(&self, address: u64) -> Option<ModuleHit> {
            modules(address)
        }
        fn create_memory(&self) -> anyhow::Result<rdex::process_trait::VmMemory> {
            anyhow::bail!("not used")
        }
        fn get_teb_address(&self) -> anyhow::Result<u64> {
            anyhow::bail!("not used")
        }
        fn get_architecture(&self) -> rdex::ProcessArchitecture {
            rdex::ProcessArchitecture::X64
        }
    }
}
