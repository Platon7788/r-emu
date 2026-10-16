//! The child of `rdex/tests/import_terminator_host_oracle.rs` (task R38.2,
//! and its fix round 1 for PE32): one process that loads one importer
//! fixture with the host's own loader and says what the loader, and the OS's
//! delay-load resolver, did with its descriptors.
//!
//! The same source is built for both widths by one `rustc --target` call of
//! the parent (`x86_64-pc-windows-msvc` and `i686-pc-windows-msvc`, as
//! `exports32.rs` is): a 64-bit process cannot load a PE32 image, so the
//! 32-bit leg needs a WoW64 process of its own. It does no parsing — every
//! answer is the host's.
//!
//! # Protocol
//!
//! ```text
//! imports32.exe <dir> <normal|call|walk> <hex delay directory RVA> <slot>...
//! slot = <tag>:<hex slot RVA>:<hex slot value in the file>:<descriptor index>:<1 to call it, 0 not>
//! ```
//!
//! `<dir>` holds `r38imp.dll` (the importer), `r38b.dll` and `r38c.dll`.
//! `tag` is `a` (`KERNEL32.dll!GetTickCount`), `b` (`r38b.dll!R38Probe`) or
//! `z` (`r38c.dll!R38Probe`). One `R38 key=value` line per observation on
//! stdout — the keys the parent's doc lists.

#![allow(non_snake_case)]

use std::ffi::c_void;

type Handle = *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
    fn FreeLibrary(module: Handle) -> i32;
    fn GetLastError() -> u32;
}

const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x8;
const DONT_RESOLVE_DLL_REFERENCES: u32 = 0x1;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn say(key: &str, value: &str) {
    println!("R38 {key}={value}");
}

fn module(name: &str) -> Handle {
    // SAFETY: NUL-terminated by `wide`.
    unsafe { GetModuleHandleW(wide(name).as_ptr()) }
}

fn proc_address(module: Handle, name: &str) -> usize {
    let c = std::ffi::CString::new(name).unwrap();
    // SAFETY: a module handle this process holds; a NUL-terminated name.
    unsafe { GetProcAddress(module, c.as_ptr().cast()) as usize }
}

/// What a tag's slot holds once the loader or the resolver bound it; 0 when
/// its library is not loaded.
fn expected(tag: &str) -> usize {
    let (library, name) = match tag {
        "a" => ("kernel32.dll", "GetTickCount"),
        "b" => ("r38b.dll", "R38Probe"),
        _ => ("r38c.dll", "R38Probe"),
    };
    let handle = module(library);
    if handle.is_null() {
        0
    } else {
        proc_address(handle, name)
    }
}

/// The pointer-sized slot at `rva` of the image mapped at `base`.
fn slot(base: Handle, rva: u32) -> usize {
    // SAFETY: the slot lies inside the image, mapped for the process's life.
    unsafe { std::ptr::read_unaligned((base as usize + rva as usize) as *const usize) }
}

/// What `ResolveDelayLoadedAPI` calls when a DLL does not load: "no
/// address", so the resolver returns its failure.
unsafe extern "system" fn dll_failure(_reason: u32, _info: *const c_void) -> *const c_void {
    std::ptr::null()
}

/// What `ResolveDelayLoadedAPI` calls when no hook supplied an address.
unsafe extern "system" fn system_failure(_dll: *const u8, _proc: *const u8) -> *const c_void {
    std::ptr::null()
}

type ResolveDelayLoadedApi = unsafe extern "system" fn(
    base: Handle,
    descriptor: *const c_void,
    dll_hook: unsafe extern "system" fn(u32, *const c_void) -> *const c_void,
    system_hook: unsafe extern "system" fn(*const u8, *const u8) -> *const c_void,
    thunk: *mut usize,
    flags: u32,
) -> *const c_void;
type ResolveDelayLoadsFromDll =
    unsafe extern "system" fn(base: Handle, dll: *const u8, flags: u32) -> i32;

fn kernel32_export(name: &str) -> *const c_void {
    let address = proc_address(module("kernel32.dll"), name);
    assert_ne!(address, 0, "kernel32 exports {name}");
    address as *const c_void
}

struct Slot {
    tag: String,
    rva: u32,
    file_value: usize,
    descriptor: usize,
    call: bool,
}

fn hex(s: &str) -> usize {
    usize::from_str_radix(s, 16).expect("a hex field")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = std::path::Path::new(&args[1]);
    let mode = args[2].as_str();
    let directory_rva = hex(&args[3]);
    let slots: Vec<Slot> = args[4..]
        .iter()
        .map(|s| {
            let f: Vec<&str> = s.split(':').collect();
            Slot {
                tag: f[0].to_string(),
                rva: hex(f[1]) as u32,
                file_value: hex(f[2]),
                descriptor: f[3].parse().expect("an index"),
                call: f[4] == "1",
            }
        })
        .collect();

    let path = wide(&dir.join("r38imp.dll").to_string_lossy());
    // SAFETY: NUL-terminated; released at once.
    let mapped =
        unsafe { LoadLibraryExW(path.as_ptr(), std::ptr::null_mut(), DONT_RESOLVE_DLL_REFERENCES) };
    say("mapped", &(!mapped.is_null()).to_string());
    if !mapped.is_null() {
        // SAFETY: released once.
        unsafe { FreeLibrary(mapped) };
    }
    // SAFETY: NUL-terminated; the module stays loaded for the process.
    let loaded = unsafe {
        LoadLibraryExW(path.as_ptr(), std::ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH)
    };
    if loaded.is_null() {
        // SAFETY: no call in between.
        say("loaded", &format!("error {}", unsafe { GetLastError() }));
    } else {
        say("loaded", "ok");
    }
    say("b_loaded", &(!module("r38b.dll").is_null()).to_string());
    say("c_loaded", &(!module("r38c.dll").is_null()).to_string());
    if loaded.is_null() {
        return;
    }
    for s in &slots {
        let now = slot(loaded, s.rva);
        let state = if now == s.file_value {
            "unchanged"
        } else if now != 0 && now == expected(&s.tag) {
            "snapped"
        } else {
            "other"
        };
        say(&format!("{}_slot", s.tag), state);
    }
    match mode {
        "walk" => {
            // SAFETY: the documented signature of kernel32's export.
            let from_dll: ResolveDelayLoadsFromDll =
                unsafe { std::mem::transmute(kernel32_export("ResolveDelayLoadsFromDll")) };
            // SAFETY: the base of a loaded image; a NUL-terminated name.
            let status = unsafe { from_dll(loaded, c"r38b.dll".as_ptr().cast(), 0) };
            say("walk_status", &format!("{:#010x}", status as u32));
            let b = slots.iter().find(|s| s.tag == "b").expect("a b slot");
            let now = slot(loaded, b.rva);
            let state = if now == b.file_value {
                "unchanged".to_string()
            } else if now != 0 && now == expected("b") {
                "snapped".to_string()
            } else {
                format!("other {now:#x}")
            };
            say("walk_b_slot", &state);
            say("walk_b_loaded", &(!module("r38b.dll").is_null()).to_string());
        }
        "call" => {
            // SAFETY: the documented signature of kernel32's export.
            let resolve: ResolveDelayLoadedApi =
                unsafe { std::mem::transmute(kernel32_export("ResolveDelayLoadedAPI")) };
            // Each slot through its own descriptor: one call each, no walk —
            // what `__delayLoadHelper2` hands the OS.
            for s in slots.iter().filter(|s| s.call) {
                let descriptor = loaded as usize + directory_rva + 32 * s.descriptor;
                // SAFETY: a descriptor and a slot inside the loaded image;
                // the hooks have the signatures the API documents.
                let got = unsafe {
                    resolve(
                        loaded,
                        descriptor as *const c_void,
                        dll_failure,
                        system_failure,
                        (loaded as usize + s.rva as usize) as *mut usize,
                        0,
                    )
                } as usize;
                say(
                    &format!("call_{}_resolved", s.tag),
                    &(got != 0 && got == expected(&s.tag)).to_string(),
                );
            }
        }
        _ => {}
    }
}
