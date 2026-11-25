//! Execute only the repository-authored, finite captured functions below.
//! Emit once, then reopen via the real public file-backed loader in a separate run.
#[path = "../../../rdex/tests/synth_dump/mod.rs"]
mod synth_dump;
use rdex::facts::MemoryTrait as _;
use rdex::{
    AccessKind, EmulatorError, FunctionExecutor, MinidumpLoader, ProcessArchitecture, ProcessTrait,
};
use std::{
    fs,
    io::{ErrorKind, Write},
    path::Path,
};
use synth_dump::{Dump, Info, MEM_COMMIT, MEM_PRIVATE, Thread};
const CODE: u64 = 0x0040_0000;
const TAIL: u64 = CODE + 4096;
const DATA: u64 = 0x0050_0000;
const TEB: u64 = 0x0070_0000;
const STACK: u64 = 0x0080_0000;
const PAGE: usize = 4096;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn capture(bits: u8, seed: u8, complete: bool) -> Vec<u8> {
    let mut first = vec![0x90; PAGE];
    // MOV EDX,DATA; MOVZX EAX,byte [EDX]; ADD EAX,35; INC byte [EDX]; RET.
    let mut code = vec![0xba];
    code.extend((DATA as u32).to_le_bytes());
    code.extend([0x0f, 0xb6, 0x02, 0x83, 0xc0, 35, 0xfe, 0x02, 0xc3]);
    first[..code.len()].copy_from_slice(&code);
    first[PAGE - 2..].copy_from_slice(&[0x31, 0xc0]); // XOR EAX,EAX. RET lives on the next page.
    let mut data = vec![0; PAGE];
    data[0] = seed;
    let mut teb = vec![0; PAGE];
    if bits == 64 {
        teb[0x30..0x38].copy_from_slice(&TEB.to_le_bytes());
    } else {
        teb[0x18..0x1c].copy_from_slice(&(TEB as u32).to_le_bytes());
    }
    let mut memory = vec![(CODE, first)];
    if complete {
        let mut tail = vec![0x90; PAGE];
        tail[0] = 0xc3;
        memory.push((TAIL, tail));
    }
    memory.extend([(DATA, data), (TEB, teb), (STACK, vec![0; PAGE])]);
    let ctx = if bits == 64 {
        synth_dump::context_x64(CODE, STACK + 2048)
    } else {
        let mut ctx = vec![0; 716];
        ctx[..4].copy_from_slice(&0x0001_0003u32.to_le_bytes());
        ctx[184..188].copy_from_slice(&(CODE as u32).to_le_bytes());
        ctx[196..200].copy_from_slice(&((STACK + 2048) as u32).to_le_bytes());
        ctx
    };
    // Both dumps describe the same committed, executable tail region; only the
    // bytes actually captured in Memory64List differ in the incomplete case.
    let info = [(CODE, 0x20), (TAIL, 0x20), (DATA, 4), (TEB, 4), (STACK, 4)]
        .into_iter()
        .map(|(base, protect)| Info {
            base,
            allocation_base: base,
            allocation_protect: protect,
            size: 4096,
            state: MEM_COMMIT,
            protect,
            kind: MEM_PRIVATE,
        })
        .collect();
    Dump {
        x86: bits == 32,
        memory,
        info: Some(info),
        threads: Some(vec![Thread {
            id: 1,
            teb: TEB,
            stack_start: STACK,
            stack_len: 4096,
            context: ctx,
        }]),
        ..Default::default()
    }
    .bytes()
}
fn check(path: &Path, bits: u8, seed: u8, full: bool) -> Result<()> {
    let dump = MinidumpLoader::load(path)?;
    assert_eq!(
        dump.get_architecture(),
        if bits == 32 {
            ProcessArchitecture::X86
        } else {
            ProcessArchitecture::X64
        }
    );
    let source = dump.create_memory()?;
    assert_eq!(source.read_u8(DATA)?, seed);
    assert_eq!(source.read_u8(TAIL).ok(), full.then_some(0xc3));
    let mut x = FunctionExecutor::new(&dump)?;
    x.enable_tracing(false);
    assert!(!x.is_zero_fill_enabled());
    x.execute_function(CODE, vec![])?;
    let first = x.get_return_value();
    let changed = x.vm_context.engine.memory.read_u8(DATA)?;
    x.reset_call_stack();
    x.execute_function(CODE, vec![])?;
    let second = x.get_return_value();
    assert_eq!(
        (first, changed, second),
        (35 + u64::from(seed), seed + 1, 36 + u64::from(seed))
    );
    x.reset_call_stack();
    // Captured but non-executable is not the same stop as missing code.
    let at_nx = x.budget_spent()?.instructions;
    let denied = x.execute_function(DATA, vec![]).unwrap_err();
    let Some(EmulatorError::PermissionDenied {
        kind: AccessKind::Fetch,
        address: nx,
        ..
    }) = denied.downcast_ref::<EmulatorError>()
    else {
        return Err(denied.into());
    };
    let nx_steps = x.budget_spent()?.instructions - at_nx;
    assert_eq!((*nx, nx_steps), (DATA, 0));
    x.reset_call_stack();
    let before = x.budget_spent()?.instructions;
    let result = x.execute_function(TAIL - 2, vec![]);
    let retired = x.budget_spent()?.instructions - before;
    let branch = if full {
        result?;
        assert_eq!((x.get_return_value(), retired), (0, 2));
        "returned:0".to_owned()
    } else {
        let error = result.unwrap_err();
        let Some(EmulatorError::UnmappedMemory {
            kind: AccessKind::Fetch,
            address,
            ..
        }) = error.downcast_ref::<EmulatorError>()
        else {
            return Err(error.into());
        };
        assert_eq!((*address, retired), (TAIL, 1));
        format!("missing-fetch:{address:#x}")
    };
    assert!(!x.requires_discard());
    x.reset_call_stack();
    x.execute_function(CODE, vec![])?;
    let reused = x.get_return_value();
    assert_eq!(reused, first + 2);
    drop(x);
    let mut fresh = FunctionExecutor::new(&dump)?;
    fresh.enable_tracing(false);
    fresh.execute_function(CODE, vec![])?;
    let clean = fresh.get_return_value();
    let unchanged = source.read_u8(DATA)?;
    assert_eq!((clean, unchanged), (first, seed));
    println!(
        "capture bits={bits} seed={seed} first={first} overlay={changed} second={second} nx={nx:#x}/{nx_steps} tail={branch} retired={retired} reuse={reused} fresh={clean} source={unchanged}"
    );
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 2 || (args[0] != "--emit" && args[0] != "--check") {
        return Err("expected --emit or --check followed by fixture directory".into());
    }
    let dir = Path::new(&args[1]);
    let emit = args[0] == "--emit";
    if emit {
        fs::create_dir_all(dir)?
    }
    for bits in [32, 64] {
        for (seed, full) in [(7, true), (19, true), (7, false)] {
            let name = format!(
                "capture-{bits}-{seed}-{}.dmp",
                if full { "full" } else { "partial" }
            );
            let path = dir.join(&name);
            let bytes = capture(bits, seed, full);
            if emit {
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                {
                    Ok(mut f) => f.write_all(&bytes)?,
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
                    Err(e) => return Err(e.into()),
                }
            }
            if fs::read(&path)? != bytes {
                return Err(format!("unexpected authored fixture bytes: {name}").into());
            }
            if emit {
                println!("fixture {name} bytes={}", bytes.len())
            } else {
                check(&path, bits, seed, full)?
            }
        }
    }
    Ok(())
}
