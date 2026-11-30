//! Hardware side of the fixed 32-bit x87 register/window comparison.
//! The private data window replaces the negative ESP displacements of the
//! guest scaffold. All its accesses in native code are absolute relocations,
//! so not one of the seeded register values is ever used as a host address.
use super::{Observation, WindowInput};
use std::{arch::asm, mem::offset_of, sync::Mutex};

const WINDOW: usize = 3072;
const STATE_FLAGS: u32 = 0x0cd5; // CF/PF/AF/ZF/SF/OF + DF
const BASE_FLAGS: u32 = 0x0202;

#[repr(C, align(16))]
struct Frame {
    caller_fx: [u8; 512],
    before_fx: [u8; 512],
    after_fx: [u8; 512],
    xmm: [u128; 8],
    input: [u32; 8],
    before: [u32; 8],
    after: [u32; 8],
    flags: u32,
    flags_before: u32,
    flags_after: u32,
    mxcsr: u32,
    window: [u8; WINDOW],
}

// A single lock covers filling, executing and reading the entire row. Static
// storage here has one purpose: let the hardware genuinely hold *seven*
// arbitrary GPR inputs simultaneously, without dedicating an eighth register
// (or ESP) to an address. No pointer or callable target is stored in the row.
static SERIAL: Mutex<()> = Mutex::new(());
static mut FRAME: Frame = Frame {
    caller_fx: [0; 512],
    before_fx: [0; 512],
    after_fx: [0; 512],
    xmm: [0; 8],
    input: [0; 8],
    before: [0; 8],
    after: [0; 8],
    flags: 0,
    flags_before: 0,
    flags_after: 0,
    mxcsr: 0,
    window: [0; WINDOW],
};

const _: () = {
    assert!(offset_of!(Frame, caller_fx).is_multiple_of(16));
    assert!(offset_of!(Frame, before_fx).is_multiple_of(16));
    assert!(offset_of!(Frame, after_fx).is_multiple_of(16));
};

// GPR index order is x86 encoding order. MOV/FXSAVE don't change EFLAGS,
// x87 or XMM. In particular the slot for ESP is the real, balanced host
// stack position at the boundary, *not* the synthetic SP in the input.
macro_rules! store_gprs {
    ($field:literal) => {
        concat!(
            "mov dword ptr [{f}+{",
            $field,
            "}+0], eax\n",
            "mov dword ptr [{f}+{",
            $field,
            "}+4], ecx\n",
            "mov dword ptr [{f}+{",
            $field,
            "}+8], edx\n",
            "mov dword ptr [{f}+{",
            $field,
            "}+12], ebx\n",
            "mov dword ptr [{f}+{",
            $field,
            "}+16], esp\n",
            "mov dword ptr [{f}+{",
            $field,
            "}+20], ebp\n",
            "mov dword ptr [{f}+{",
            $field,
            "}+24], esi\n",
            "mov dword ptr [{f}+{",
            $field,
            "}+28], edi",
        )
    };
}

macro_rules! subject {
    ($a:literal,$b:literal,$drop_top:literal) => {{
        // SAFETY: caller holds SERIAL. All memory accesses are fixed offsets
        // in FRAME, except balanced PUSH/POP on the unmodified native stack.
        // All exceptions are masked, only predeclared x87 opcodes are used;
        // guest addresses, instruction buffers and an alternate SP cannot be
        // supplied. No calls (including Rust) occur with DF/FP state changed.
        // The caller's complete x87/SSE state, GPRs and flags are restored.
        unsafe {
            asm!(
                "pushfd", "pushad", "fxsave [{f}+{caller_fx}]", "fninit",
                "ldmxcsr [{f}+{mxcsr}]",
                "movdqu xmm0, [{f}+{xmm}]",
                "movdqu xmm1, [{f}+{xmm}+16]",
                "movdqu xmm2, [{f}+{xmm}+32]",
                "movdqu xmm3, [{f}+{xmm}+48]",
                "movdqu xmm4, [{f}+{xmm}+64]",
                "movdqu xmm5, [{f}+{xmm}+80]",
                "movdqu xmm6, [{f}+{xmm}+96]",
                "movdqu xmm7, [{f}+{xmm}+112]",
                "mov eax, [{f}+{input}]",    "mov ecx, [{f}+{input}+4]",
                "mov edx, [{f}+{input}+8]",  "mov ebx, [{f}+{input}+12]",
                "mov ebp, [{f}+{input}+20]", "mov esi, [{f}+{input}+24]",
                "mov edi, [{f}+{input}+28]",
                "push dword ptr [{f}+{flags}]", "popfd",
                store_gprs!("before"),
                "pushfd", "pop dword ptr [{f}+{flags_before}]", "fxsave [{f}+{before_fx}]",
                "mov word ptr [{f}+{window}+0x170], 0x027f", "fldcw word ptr [{f}+{window}+0x170]",
                "fld qword ptr [{f}+{window}+0x120]", "fld qword ptr [{f}+{window}+0x100]",
                ".byte {a}, {b}", ".if {drop_top}", "fstp st(0)", ".endif",
                "fstp qword ptr [{f}+{window}+0x140]",
                store_gprs!("after"),
                "pushfd", "pop dword ptr [{f}+{flags_after}]", "fxsave [{f}+{after_fx}]",
                "fxrstor [{f}+{caller_fx}]", "popad", "popfd",
                f=sym FRAME, caller_fx=const offset_of!(Frame,caller_fx),
                before_fx=const offset_of!(Frame,before_fx), after_fx=const offset_of!(Frame,after_fx),
                mxcsr=const offset_of!(Frame,mxcsr), xmm=const offset_of!(Frame,xmm),
                input=const offset_of!(Frame,input), before=const offset_of!(Frame,before), after=const offset_of!(Frame,after),
                flags=const offset_of!(Frame,flags), flags_before=const offset_of!(Frame,flags_before),
                flags_after=const offset_of!(Frame,flags_after), window=const offset_of!(Frame,window),
                a=const $a,b=const $b,drop_top=const ($drop_top as u8),
                options(preserves_flags)
            );
        }
    }}
}

fn captured_xmm(fx: &[u8; 512]) -> [u128; 8] {
    std::array::from_fn(|i| u128::from_le_bytes(fx[160 + 16 * i..176 + 16 * i].try_into().unwrap()))
}

fn captured_mxcsr(fx: &[u8; 512]) -> u32 {
    u32::from_le_bytes(fx[24..28].try_into().unwrap())
}

pub(super) fn observe(bytes: [u8; 2], drop_top: bool, input: &WindowInput) -> Observation {
    assert_eq!(
        input.flags & !STATE_FLAGS,
        BASE_FLAGS,
        "only arithmetic flags and DF are inputs"
    );
    assert_eq!(
        input.mxcsr & !0x603f,
        0x1f80,
        "exceptions must be masked; reserved bits must be clear"
    );
    let _lock = SERIAL.lock().expect("x87 witness lock poisoned");
    let frame = &raw mut FRAME;
    // SAFETY: the lock is held. No borrow of FRAME crosses the assembly.
    unsafe {
        (*frame).xmm = input.xmm;
        (*frame).input = input.gpr;
        (*frame).flags = input.flags;
        (*frame).mxcsr = input.mxcsr;
        (*frame).window = input.window;
    }
    macro_rules! select {
        ($(($a:literal,$b:literal,$drop_top:literal)),+ $(,)?) => {
            match (bytes,drop_top) {
                $(([$a,$b],$drop_top) => subject!($a,$b,$drop_top)),+,
                _ => panic!("not a fixed x87 window form: {bytes:02x?}, discard={drop_top}"),
            }
        };
    }
    select!(
        (0xd8, 0xc1, false),
        (0xd8, 0xe1, false),
        (0xd8, 0xe9, false),
        (0xd8, 0xc9, false),
        (0xd8, 0xf1, false),
        (0xd8, 0xf9, false),
        (0xdc, 0xc1, true),
        (0xdc, 0xe9, true),
        (0xdc, 0xe1, true),
        (0xdc, 0xc9, true),
        (0xdc, 0xf9, true),
        (0xdc, 0xf1, true),
        (0xde, 0xc1, false),
        (0xde, 0xe9, false),
        (0xde, 0xe1, false),
        (0xde, 0xc9, false),
        (0xde, 0xf9, false),
        (0xde, 0xf1, false),
        (0xd9, 0xfd, false),
    );
    // SAFETY: all output slots are written by the above fixed routine. Copy
    // before releasing SERIAL; observations never reference shared storage.
    unsafe {
        Observation {
            before: (*frame).before,
            after: (*frame).after,
            xmm_before: captured_xmm(&(*frame).before_fx),
            xmm: captured_xmm(&(*frame).after_fx),
            flags_before: (*frame).flags_before,
            flags: (*frame).flags_after,
            mxcsr_before: captured_mxcsr(&(*frame).before_fx),
            mxcsr: captured_mxcsr(&(*frame).after_fx),
            window: (*frame).window,
        }
    }
}
