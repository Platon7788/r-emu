//! Call a string-decryption routine straight out of a process dump.
//!
//! This is the smallest end-to-end shape of what `rdex` is for: load a
//! minidump, stand up an emulated Windows around it, allocate an output buffer
//! the way the dumped code's own allocator would, call one function, and read
//! the answer back out of guest memory.
//!
//! # The dump
//!
//! The sample is `StringEncryptionFun_x64.dmp` from the public "String
//! Encryption Fun" malware-analysis exercise. It is **not** in this repository
//! and nothing here generates it — it is a third-party sample, and a synthetic
//! stand-in would not contain the routine this example calls. Run without it
//! and the program says so and stops; see [`missing_dump_message`].
//!
//! # What changed with Stage 2
//!
//! The first version of this example hand-mapped its output buffer with
//! `engine.memory.map` at an address it picked itself, and installed no
//! Windows at all. Both are now the wrong way round:
//!
//! - [`FunctionExecutor::install_windows_environment`] gives the guest a heap,
//!   an import trampoline page and the default API set, so a dumped function
//!   that calls `HeapAlloc`, `GetProcAddress` or `TlsGetValue` on its way
//!   through reaches something instead of running off into unmapped memory.
//! - The output buffer comes out of that same emulated process heap, so the
//!   pointer handed to the callee is one `HeapAlloc` really produced — a
//!   routine that calls `HeapSize` or `HeapFree` on its output buffer gets a
//!   consistent answer, which a privately mapped page could never give it.
//! - [`FunctionExecutor::enable_zero_fill_from_process`] covers the pages a
//!   *triage* dump never captured. It is opt-in because it invents data, and
//!   this example prints every page it invented for exactly that reason.

use anyhow::{Context, Result};
use rdex::{ArgumentType, DumpExec, FunctionExecutor};
use remu64::memory::MemoryTrait as _;
use std::path::{Path, PathBuf};

/// The dump this example was written against.
const DUMP_FILE_NAME: &str = "StringEncryptionFun_x64.dmp";

/// The decryption routine inside the dumped image: `decrypt(out, ciphertext)`.
const DECRYPT_ROUTINE: u64 = 0x1_4000_1000;

/// The encrypted blob the routine is pointed at, also inside the dumped image.
const ENCRYPTED_STRING: u64 = 0x1_4001_7000;

/// How much output buffer to ask the emulated `HeapAlloc` for. The routine
/// writes a NUL-terminated string; this is comfortably more than it needs.
const OUTPUT_BUFFER_BYTES: u64 = 256;

fn main() -> Result<()> {
    let path = match std::env::args().nth(1) {
        Some(argument) => PathBuf::from(argument),
        None => PathBuf::from(DUMP_FILE_NAME),
    };

    if !path.is_file() {
        eprintln!("{}", missing_dump_message(&path));
        std::process::exit(1);
    }

    let loader = DumpExec::load_minidump(&path)
        .with_context(|| format!("{} is not a minidump rdex can load", path.display()))?;
    let mut executor = DumpExec::create_executor(&loader)?;

    // Give the guest a Windows to call into *before* anything else: this is
    // what maps the heap the output buffer is about to come from.
    executor.install_windows_environment()?;

    // Answer a page the dump never captured with zeroes rather than failing the
    // run. Safe to ask for unconditionally — the ranges come from the dump, so
    // a page it really captured is never overwritten — but it does mean a
    // result may rest on invented data, which `report_invented_pages` prints.
    executor.enable_zero_fill_from_process();

    let output_buffer = heap_alloc(&mut executor, OUTPUT_BUFFER_BYTES)?;

    executor
        .execute_function(
            DECRYPT_ROUTINE,
            vec![
                ArgumentType::Pointer(output_buffer),    // out
                ArgumentType::Pointer(ENCRYPTED_STRING), // ciphertext
            ],
        )
        .with_context(|| format!("calling the routine at {DECRYPT_ROUTINE:#x} failed"))?;

    let decrypted = read_c_string(&mut executor, output_buffer, OUTPUT_BUFFER_BYTES as usize)?;
    println!("decrypted: '{decrypted}'");

    report_invented_pages(&executor);
    Ok(())
}

/// Take a block out of the emulated process heap — the same allocator the
/// guest's own `HeapAlloc` is serviced by, and the same handle
/// `GetProcessHeap` hands out.
///
/// The two field borrows are deliberate: the heap lives in the environment and
/// zeroes the block through the engine, and those are disjoint fields of the
/// executor. Going through `windows_environment()` would borrow the whole
/// executor and the engine would then be unreachable.
fn heap_alloc(executor: &mut FunctionExecutor<'_>, bytes: u64) -> Result<u64> {
    let environment = executor.environment.as_mut().context(
        "install_windows_environment() must run before there is a heap to allocate from",
    )?;
    let engine = &mut executor.vm_context.engine;

    // `true` is `HEAP_ZERO_MEMORY`: a fresh block otherwise holds whatever the
    // last owner left, exactly as on Windows, and a decrypted string read out
    // of a buffer that was never zeroed would have no reliable terminator.
    environment
        .state_mut()
        .heap
        .allocate(engine, bytes, true)?
        .with_context(|| format!("the emulated process heap could not satisfy {bytes} bytes"))
}

/// Read a NUL-terminated byte string out of guest memory, giving up at
/// `limit` bytes.
fn read_c_string(
    executor: &mut FunctionExecutor<'_>,
    address: u64,
    limit: usize,
) -> Result<String> {
    let mut buffer = vec![0u8; limit];
    executor
        .vm_context
        .engine
        .memory
        .read(address, &mut buffer)
        .with_context(|| format!("reading {limit} bytes back from {address:#x}"))?;

    let end = buffer.iter().position(|&byte| byte == 0).unwrap_or(limit);
    Ok(String::from_utf8_lossy(&buffer[..end]).into_owned())
}

/// Say which pages the run answered out of thin air.
///
/// Anything above rests on invented zeroes, and a reader who does not know that
/// cannot judge the result. A declined page is the more interesting report: it
/// means a fault hit bytes the dump really has, which points at something else
/// being wrong.
fn report_invented_pages(executor: &FunctionExecutor<'_>) {
    for &(base, size) in executor.synthesized_pages() {
        eprintln!("note: {size:#x} bytes at {base:#x} were not in the dump and read as zeroes");
    }
    for &base in executor.declined_pages() {
        eprintln!("warning: the page at {base:#x} faulted but overlaps captured dump bytes");
    }
}

/// What to print when the dump is not there — which, in a fresh checkout, is
/// always. It has to name the file, where this looked for it, what it is for
/// and why it cannot simply be committed; an `anyhow` chain ending in "The
/// system cannot find the file specified. (os error 2)" answers none of that.
fn missing_dump_message(path: &Path) -> String {
    // Relative paths are resolved against the current directory, because
    // `cargo run` sets that to the workspace root and "looked for
    // StringEncryptionFun_x64.dmp" on its own does not say where.
    let looked_for = match (path.is_absolute(), std::env::current_dir()) {
        (false, Ok(directory)) => directory.join(path),
        _ => path.to_path_buf(),
    };

    // Name what was actually looked for, which is not `DUMP_FILE_NAME` when the
    // command line named something else.
    let name = match path.file_name() {
        Some(name) => name.to_string_lossy().into_owned(),
        None => path.display().to_string(),
    };
    let complaint = if path.exists() {
        "is not a file this example can read"
    } else {
        "is missing"
    };

    format!(
        "{name} {complaint}, so there is nothing to run this example against.

  looked for  : {looked}
  what it is  : the 64-bit process dump from the public \"String Encryption Fun\"
                malware-analysis exercise, {DUMP_FILE_NAME}. Both
                halves of this example live inside it: the routine called at
                {DECRYPT_ROUTINE:#x} and the encrypted blob it is pointed at,
                {ENCRYPTED_STRING:#x}.
  not in repo : it is a third-party sample, not ours to redistribute, and a
                synthetic dump would not contain that routine — so nothing in
                this repository can produce it for you.
  what to do  : drop a copy at the path above, or name one on the command line:

                  cargo run -p rdex --example string_encryption_fun -- <dump>

                Any x86-64 minidump works if you also change {DECRYPT_ROUTINE:#x}
                and {ENCRYPTED_STRING:#x} to addresses that mean something in it.",
        looked = looked_for.display(),
    )
}
