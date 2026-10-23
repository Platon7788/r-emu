//! Native register harness, also compiled as the WoW64 child. No rdex dependency.
#![allow(dead_code)]
use std::{
    ffi::{CString, c_void},
    path::Path,
};
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug)]
pub struct Frame {
    pub gpr: [u64; 16],
    pub xmm: [u128; 16],
}
impl Frame {
    const ZERO: Self = Self {
        gpr: [0; 16],
        xmm: [0; 16],
    };
}
pub const PLAIN: [u64; 16] = [
    0x5eed00005eed0000,
    0x5eed00005eed0100,
    0x5eed00005eed0200,
    0x5eed00005eed0300,
    0x5eed00005eed0400,
    0x5eed00005eed0500,
    0x5eed00005eed0600,
    0x5eed00005eed0700,
    0x5eed00005eed0800,
    0x5eed00005eed0900,
    0x5eed00005eed0a00,
    0x5eed00005eed0b00,
    0x5eed00005eed0c00,
    0x5eed00005eed0d00,
    0x5eed00005eed0e00,
    0x5eed00005eed0f00,
];
pub const XMM: [u128; 16] = [
    0x5eed00005eed10005eed00005eed1000,
    0x5eed00005eed11005eed00005eed1100,
    0x5eed00005eed12005eed00005eed1200,
    0x5eed00005eed13005eed00005eed1300,
    0x5eed00005eed14005eed00005eed1400,
    0x5eed00005eed15005eed00005eed1500,
    0x5eed00005eed16005eed00005eed1600,
    0x5eed00005eed17005eed00005eed1700,
    0x5eed00005eed18005eed00005eed1800,
    0x5eed00005eed19005eed00005eed1900,
    0x5eed00005eed1a005eed00005eed1a00,
    0x5eed00005eed1b005eed00005eed1b00,
    0x5eed00005eed1c005eed00005eed1c00,
    0x5eed00005eed1d005eed00005eed1d00,
    0x5eed00005eed1e005eed00005eed1e00,
    0x5eed00005eed1f005eed00005eed1f00,
];
#[derive(Clone, Copy, Debug)]
pub enum Arg {
    Int(u64),
    Buffer,
    Sentinel,
}
#[derive(Clone, Debug)]
pub struct Native {
    pub before: Frame,
    pub after: Frame,
    pub buffer: [u8; 8],
    pub arena: u64,
    pub stack: (u64, u64),
    pub image: u64,
    pub buffer_va: u64,
}
#[unsafe(no_mangle)]
static mut probe_native_before: Frame = Frame::ZERO;
#[unsafe(no_mangle)]
static mut probe_native_after: Frame = Frame::ZERO;
#[unsafe(no_mangle)]
static mut probe_native_host: Frame = Frame::ZERO;
#[unsafe(no_mangle)]
static mut probe_native_target: usize = 0;
#[unsafe(no_mangle)]
static mut probe_native_host_sp: usize = 0;
#[unsafe(no_mangle)]
static mut probe_native_host_flags: usize = 0;
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(include_str!("harness64.s"));
#[cfg(target_arch = "x86")]
core::arch::global_asm!(include_str!("harness32.s"));
unsafe extern "C" {
    fn probe_native_enter();
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(path: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const i8) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> i32;
    fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(address: *mut c_void, size: usize, kind: u32) -> i32;
    fn VirtualProtect(address: *mut c_void, size: usize, protect: u32, old: *mut u32) -> i32;
}
struct Mapping(*mut u8, usize);
impl Mapping {
    fn new(size: usize) -> Self {
        let p = unsafe { VirtualAlloc(std::ptr::null_mut(), size, 0x3000, 4) };
        assert!(!p.is_null(), "native allocation failed");
        Self(p.cast(), size)
    }
    fn base(&self) -> u64 {
        self.0 as usize as u64
    }
}
impl Drop for Mapping {
    fn drop(&mut self) {
        assert_ne!(unsafe { VirtualFree(self.0.cast(), 0, 0x8000) }, 0);
    }
}
struct Library(*mut c_void);
impl Drop for Library {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}
// Private stack bounds must be the native TEB's bounds while the assembly
// harness calls CRT probes or handles the fixture's deliberate SEH fault.
struct Bounds {
    teb: *mut usize,
    base: usize,
    limit: usize,
}
impl Bounds {
    unsafe fn enter(stack: &Mapping) -> Self {
        let teb: usize;
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::asm!("mov {}, gs:[0x30]",out(reg)teb,options(nostack,preserves_flags));
        }
        #[cfg(target_arch = "x86")]
        unsafe {
            core::arch::asm!("mov {}, fs:[0x18]",out(reg)teb,options(nostack,preserves_flags));
        }
        let teb = teb as *mut usize;
        unsafe {
            let result = Self {
                teb,
                base: *teb.add(1),
                limit: *teb.add(2),
            };
            *teb.add(1) = stack.0 as usize + stack.1;
            *teb.add(2) = stack.0 as usize;
            result
        }
    }
}
impl Drop for Bounds {
    fn drop(&mut self) {
        unsafe {
            *self.teb.add(1) = self.base;
            *self.teb.add(2) = self.limit;
        }
    }
}
pub fn run(path: &Path, name: &str, abi: &str, args: &[Arg], scratch: bool) -> Native {
    let wide = cfg!(target_arch = "x86_64");
    let width = if wide { 8 } else { 4 };
    let path: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let library = Library(unsafe { LoadLibraryW(path.as_ptr()) });
    assert!(!library.0.is_null(), "LoadLibraryW failed");
    let symbol = CString::new(name).unwrap();
    let target = unsafe { GetProcAddress(library.0, symbol.as_ptr()) };
    assert!(!target.is_null(), "missing native export {name}");
    let arena = Mapping::new(112 * 8192);
    for slot in 0..112 {
        let mut old = 0;
        assert_ne!(
            unsafe { VirtualProtect(arena.0.add(slot * 8192 + 4096).cast(), 4096, 1, &mut old) },
            0
        );
    }
    let stack = Mapping::new(2 * 1024 * 1024);
    let value = |slot: usize| {
        if scratch {
            arena.base() + slot as u64 * 8192 + 2048
        } else {
            let v = 0x5eed00005eed0000u64 | (slot as u64) << 8;
            if wide { v } else { v as u32 as u64 }
        }
    };
    let mut before = Frame {
        gpr: [0; 16],
        xmm: XMM,
    };
    for (n, plain) in PLAIN.iter().enumerate().take(if wide { 16 } else { 8 }) {
        before.gpr[n] = if scratch {
            value(n)
        } else if wide {
            *plain
        } else {
            *plain as u32 as u64
        };
    }
    let buffer_va = arena.base() + 80 * 8192 + 2048;
    if !wide && abi == "thiscall" {
        // Start a real C++ object's lifetime before invoking its member.
        let mut constructor = std::ptr::null_mut();
        for name in ["probe_construct_this", "_probe_construct_this"] {
            let name = CString::new(name).unwrap();
            constructor = unsafe { GetProcAddress(library.0, name.as_ptr()) };
            if !constructor.is_null() {
                break;
            }
        }
        assert!(!constructor.is_null(), "missing placement constructor");
        let construct: unsafe extern "C" fn(*mut c_void) =
            unsafe { std::mem::transmute(constructor) };
        unsafe {
            construct(buffer_va as *mut c_void);
        }
    }
    let actual: Vec<u64> = args
        .iter()
        .enumerate()
        .map(|(j, a)| match a {
            Arg::Int(v) => *v,
            Arg::Buffer => buffer_va,
            Arg::Sentinel => value(80 + j),
        })
        .collect();
    let mut stack_args = vec![];
    if wide {
        for (j, v) in actual.iter().enumerate() {
            if j < 4 {
                before.gpr[[1, 2, 8, 9][j]] = *v;
            } else {
                stack_args.push(*v);
            }
        }
    } else {
        let registers = match abi {
            "fastcall" => 2,
            "thiscall" => 1,
            _ => 0,
        };
        for (j, v) in actual.iter().enumerate() {
            if j < registers {
                before.gpr[[1, 2][j]] = *v as u32 as u64;
            } else {
                stack_args.push(*v as u32 as u64);
            }
        }
    }
    // Independently lay a legal caller frame: post-return SP is 16-aligned.
    let entry = stack.base() + stack.1 as u64 - 4096 - if wide { 8 } else { 4 };
    before.gpr[4] = entry;
    let words_at = entry + width + if wide { 32 } else { 0 } + stack_args.len() as u64 * width;
    let write = |at: u64, v: u64| unsafe {
        if wide {
            (at as *mut u64).write_unaligned(v);
        } else {
            (at as *mut u32).write_unaligned(v as u32);
        }
    };
    for (j, v) in stack_args.iter().enumerate() {
        write(
            entry + width + if wide { 32 } else { 0 } + j as u64 * width,
            *v,
        );
    }
    for k in 0..8 {
        write(words_at + k * width, value(16 + k as usize));
    }
    if wide {
        for h in 0..4 {
            write(entry + 8 + h * 8, 0x5eed00005eed0000 | (112 + h) << 8);
        }
    }
    let after;
    unsafe {
        probe_native_before = before;
        probe_native_after = Frame::ZERO;
        probe_native_target = target as usize;
        let bounds = Bounds::enter(&stack);
        probe_native_enter();
        drop(bounds);
        after = core::ptr::read(core::ptr::addr_of!(probe_native_after));
    }
    let mut buffer = [0; 8];
    unsafe {
        std::ptr::copy_nonoverlapping(buffer_va as *const u8, buffer.as_mut_ptr(), 8);
    }
    Native {
        before,
        after,
        buffer,
        arena: arena.base(),
        stack: (stack.base(), stack.base() + stack.1 as u64),
        image: library.0 as usize as u64,
        buffer_va,
    }
}
// The same source is a rustc-built i686 child. Its output is data only.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert!(args.len() >= 5);
    let values: Vec<Arg> = args[5..]
        .iter()
        .map(|s| match s.as_str() {
            "b" => Arg::Buffer,
            "s" => Arg::Sentinel,
            _ => Arg::Int(s.parse().unwrap()),
        })
        .collect();
    let r = run(
        Path::new(&args[1]),
        &args[2],
        &args[3],
        &values,
        args[4] == "scratch",
    );
    println!(
        "{:x} {:x} {:x} {:x} {:x}",
        r.arena, r.stack.0, r.stack.1, r.image, r.buffer_va
    );
    for f in [&r.before, &r.after] {
        println!(
            "{}",
            f.gpr
                .iter()
                .map(|v| format!("{v:x}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        println!(
            "{}",
            f.xmm
                .iter()
                .map(|v| format!("{v:x}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    println!(
        "{}",
        r.buffer
            .iter()
            .map(|v| format!("{v:02x}"))
            .collect::<String>()
    );
}
