//! Bounded scalar workload for comparing public data hooks, independently of timing.
use remu64::hooks::NoHooks;
use remu64::memory::MemoryTrait;
use remu64::{
    CowMemory, CpuState, Engine, EngineMode, HookManager, OwnedMemory, Permission, Register,
    RunStop,
};
use std::{
    io::{self, Write},
    sync::Arc,
};

const PAGE: usize = 4096;
const PC: u64 = 0x1000;
const SRC_PAGE: u64 = 0x3000;
const DST_PAGE: u64 = 0x6000;
const SRC: u64 = SRC_PAGE + 4093;
const DST: u64 = DST_PAGE + 4094;
const N: usize = 32;
const BIAS: u32 = 0xffff_fff8;
const CODE: [u8; 20] = [
    0x8b, 0x06, // mov eax,[rsi]
    0x01, 0xd0, // add eax,edx
    0x89, 0x07, // mov [rdi],eax
    0xff, 0xc2, // inc edx
    0x48, 0x83, 0xc6, 4, // add rsi,4
    0x48, 0x83, 0xc7, 4, // add rdi,4
    0xff, 0xc9, // dec ecx
    0x75, 0xec, // jnz PC
];
const END: u64 = PC + CODE.len() as u64;
const GPRS: [Register; 16] = {
    use Register::*;
    [
        RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8, R9, R10, R11, R12, R13, R14, R15,
    ]
};

fn input(i: usize) -> u32 {
    [0u32, 1, u32::MAX, 0x8000_0000, 0x7fff_ffff][i % 5].rotate_left(i as u32)
}

fn output(i: usize) -> u32 {
    input(i).wrapping_add(BIAS.wrapping_add(i as u32))
}

fn image() -> OwnedMemory {
    let mut m = OwnedMemory::new();
    m.map(PC, PAGE, Permission::READ | Permission::EXEC)
        .unwrap();
    m.write_code(PC, &CODE).unwrap();
    // Keep page seams observable in both backings; the first word is unaligned.
    for start in [SRC_PAGE, DST_PAGE] {
        for page in [start, start + PAGE as u64] {
            m.map(page, PAGE, Permission::READ | Permission::WRITE)
                .unwrap();
            m.write(page, &[0xa5; PAGE]).unwrap();
        }
    }
    for i in 0..N {
        m.write_u32(SRC + 4 * i as u64, input(i)).unwrap();
    }
    m
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Attempt(u64, usize),
    Read(u64, u32),
    Write(u64, u32),
}

#[derive(Default)]
struct Observer(Vec<Event>);

impl<M: MemoryTrait> HookManager<M> for Observer {
    fn on_mem_read(&mut self, _: &mut Engine<M>, address: u64, size: usize) -> remu64::Result<()> {
        self.0.push(Event::Attempt(address, size));
        Ok(())
    }
    fn on_mem_post_read(
        &mut self,
        _: &mut Engine<M>,
        address: u64,
        bytes: &[u8],
    ) -> remu64::Result<()> {
        self.0.push(Event::Read(
            address,
            u32::from_le_bytes(bytes.try_into().expect("guest reads a dword")),
        ));
        Ok(())
    }
    fn on_mem_write(
        &mut self,
        _: &mut Engine<M>,
        address: u64,
        bytes: &[u8],
    ) -> remu64::Result<()> {
        self.0.push(Event::Write(
            address,
            u32::from_le_bytes(bytes.try_into().expect("guest writes a dword")),
        ));
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Plain,
    Full,
    Prefix,
    Suffix,
}

fn check_memory<M: MemoryTrait>(m: &M, written: usize) {
    let mut expected_code = [0; PAGE];
    expected_code[..CODE.len()].copy_from_slice(&CODE);
    let mut code = [0; PAGE];
    m.read(PC, &mut code).unwrap();
    assert_eq!(code, expected_code);
    for (addr, offset, words, value) in [
        (
            SRC_PAGE,
            (SRC - SRC_PAGE) as usize,
            N,
            input as fn(usize) -> u32,
        ),
        (
            DST_PAGE,
            (DST - DST_PAGE) as usize,
            written,
            output as fn(usize) -> u32,
        ),
    ] {
        let mut expected = vec![0xa5; 2 * PAGE];
        for i in 0..words {
            expected[offset + 4 * i..offset + 4 * i + 4].copy_from_slice(&value(i).to_le_bytes());
        }
        let mut actual = vec![0; 2 * PAGE];
        m.read(addr, &mut actual).unwrap();
        assert_eq!(
            actual, expected,
            "mapped bytes at {addr:#x} after {written} stores"
        );
    }
}

fn one<M: MemoryTrait>(
    mut e: Engine<M>,
    mode: Mode,
    backing: &str,
    include_pause_state: bool,
    out: &mut impl Write,
) -> io::Result<CpuState> {
    let mut regs = std::array::from_fn(|i| 0x1234_0000_0000_0000u64 + i as u64);
    regs[2] = N as u64;
    regs[3] = u64::from(BIAS);
    regs[4] = SRC;
    regs[5] = DST;
    for (r, v) in GPRS.into_iter().zip(regs) {
        e.reg_write(r, v);
    }
    e.reg_write(Register::RFLAGS, 0x603);
    let mut hooks = Observer::default();
    let mut pause = None;
    let mut pause_state = None;
    let finish = match mode {
        Mode::Plain => e.emu_start_with_reason(PC, END, 0, N * 8, &mut NoHooks),
        Mode::Full => e.emu_start_with_reason(PC, END, 0, N * 8, &mut hooks),
        Mode::Prefix | Mode::Suffix => {
            let stop = if matches!(mode, Mode::Prefix) {
                e.emu_start_with_reason(PC, END, 0, 3, &mut hooks)
            } else {
                e.emu_start_with_reason(PC, END, 0, 3, &mut NoHooks)
            };
            assert_eq!(stop.unwrap(), RunStop::InstructionLimit);
            let next = e.cpu.rip;
            assert_eq!(next, PC + 6);
            // The first load, ADD and store have retired, but none of the
            // loop's pointer/counter updates have. Later iterations overwrite
            // EAX and the arithmetic flags, so a final-state check misses a
            // stale value returned to a client at this stop.
            let mut at_split = regs;
            at_split[0] = u64::from(output(0));
            assert_eq!(
                GPRS.map(|r| e.reg_read(r)),
                at_split,
                "{backing}: split GPRs"
            );
            // 0 + 0xfffffff8: SF set, odd low-byte parity, no carry or
            // overflow; the preexisting IF and DF are unchanged.
            assert_eq!(
                e.reg_read(Register::RFLAGS),
                0x682,
                "{backing}: split flags"
            );
            assert_eq!(
                e.budget_spent().unwrap().instructions,
                3,
                "{backing}: split work"
            );
            pause = Some(next);
            check_memory(&e.memory, 1);
            if include_pause_state {
                let gprs = GPRS.map(|r| e.reg_read(r));
                let rflags = e.reg_read(Register::RFLAGS);
                let spent = e.budget_spent().unwrap().instructions;
                let event_count = hooks.0.len();
                let first = e.memory.read_u32(DST).unwrap();
                let second = e.memory.read_u32(DST + 4).unwrap();
                pause_state = Some(format!(
                    r#"{{"rip":{next},"rflags":{rflags},"gprs":{gprs:?},"instructions":{spent},"events":{event_count},"destination_prefix":[{first},{second}]}}"#
                ));
            }
            if matches!(mode, Mode::Suffix) {
                e.emu_start_with_reason(next, END, 0, N * 8 - 3, &mut hooks)
            } else {
                e.emu_start_with_reason(next, END, 0, N * 8 - 3, &mut NoHooks)
            }
        }
    };
    assert_eq!(finish.unwrap(), RunStop::Until);
    assert_eq!(e.budget_spent().unwrap().instructions, (N * 8) as u64);
    check_memory(&e.memory, N);
    regs[0] = u64::from(output(N - 1));
    regs[2] = 0;
    regs[3] = u64::from(BIAS.wrapping_add(N as u32));
    regs[4] += 4 * N as u64;
    regs[5] += 4 * N as u64;
    let observed = GPRS.map(|r| e.reg_read(r));
    assert_eq!(observed, regs);
    let (rip, flags) = (e.cpu.rip, e.reg_read(Register::RFLAGS));
    // Last ADD of the destination pointer clears CF; DEC ECX sets ZF and PF,
    // preserving CF, IF and DF. JNZ does not alter flags.
    assert_eq!((rip, flags), (END, 0x646));
    let (name, range) = match mode {
        Mode::Plain => ("off", 0..0),
        Mode::Full => ("on", 0..N),
        Mode::Prefix => ("on-off", 0..1),
        Mode::Suffix => ("off-on", 1..N),
    };
    let expected: Vec<_> = range
        .flat_map(|i| {
            [
                Event::Attempt(SRC + 4 * i as u64, 4),
                Event::Read(SRC + 4 * i as u64, input(i)),
                Event::Write(DST + 4 * i as u64, output(i)),
            ]
        })
        .collect();
    assert_eq!(hooks.0, expected, "callback order/bytes: {backing} {name}");
    let destination: [u32; N] =
        std::array::from_fn(|i| e.memory.read_u32(DST + i as u64 * 4).unwrap());
    let pause = pause.map_or_else(|| "null".to_owned(), |ip| ip.to_string());
    write!(
        out,
        r#"{{"backing":"{backing}","observer":"{name}","rip":{rip},"rflags":{flags},"gprs":{observed:?},"destination":{destination:?},"pause_rip":{pause},"events":["#
    )?;
    for (i, ev) in hooks.0.iter().enumerate() {
        if i > 0 {
            out.write_all(b",")?;
        }
        match ev {
            Event::Attempt(a, n) => write!(out, r#"["attempt",{a},{n},null]"#)?,
            Event::Read(a, v) => write!(out, r#"["read",{a},4,{v}]"#)?,
            Event::Write(a, v) => write!(out, r#"["write",{a},4,{v}]"#)?,
        }
    }
    out.write_all(b"]")?;
    if include_pause_state {
        write!(
            out,
            r#","pause_state":{}"#,
            pause_state.as_deref().unwrap_or("null")
        )?;
    }
    writeln!(out, "}}")?;
    Ok(e.context_save())
}

/// Each restarts from the same deterministic memory image and register seed.
pub fn verify(out: impl Write) -> io::Result<()> {
    verify_options(out, false)
}

/// Include the actual state at the pause, without altering the legacy JSONL stream by default.
pub fn verify_options(mut out: impl Write, include_pause_state: bool) -> io::Result<()> {
    let base = Arc::new(image());
    let mut reference = None;
    for mode in [Mode::Plain, Mode::Full, Mode::Prefix, Mode::Suffix] {
        let owned = one(
            Engine::new_memory(EngineMode::Mode64, image()),
            mode,
            "owned",
            include_pause_state,
            &mut out,
        )?;
        let cow = one(
            Engine::new_memory(EngineMode::Mode64, CowMemory::new(Arc::clone(&base))),
            mode,
            "cow",
            include_pause_state,
            &mut out,
        )?;
        assert!(
            remu64::trace::diff(&owned, &cow).is_empty(),
            "backing changed CPU state"
        );
        if let Some(first) = &reference {
            assert!(
                remu64::trace::diff(first, &owned).is_empty(),
                "observer changed CPU state"
            );
        } else {
            reference = Some(owned);
        }
        check_memory(&*base, 0);
    }
    Ok(())
}
