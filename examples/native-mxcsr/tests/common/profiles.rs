use std::sync::atomic::{AtomicU16, Ordering};

#[path = "../../../../remu64/tests/common/mxcsr_mask.rs"]
mod mxcsr_mask;

#[link(name = "host_fp_probe", kind = "static")]
unsafe extern "C" {
    fn native_numeric_profiles(callback: extern "C" fn(u32) -> i32) -> i32;
}
static SEEN: AtomicU16 = AtomicU16::new(0);

pub(super) fn check_one(caller: u32, work: impl FnOnce() + std::panic::UnwindSafe) -> i32 {
    std::panic::catch_unwind(|| {
        let index = ((caller >> 13) & 3) | ((caller & 0x40) >> 4) | ((caller & 0x8000) >> 12);
        let bit = 1u16 << index;
        assert_eq!(
            SEEN.fetch_or(bit, Ordering::Relaxed) & bit,
            0,
            "duplicate caller profile"
        );
        work();
    })
    .map_or(-1, |()| 0)
}

pub(super) fn run(callback: extern "C" fn(u32) -> i32, matrices: u32) {
    let supported = mxcsr_mask::host_mxcsr_mask();
    let mut expected = 0u16;
    for index in 0..16 {
        let extra =
            (if index & 4 != 0 { 0x40 } else { 0 }) | (if index & 8 != 0 { 0x8000 } else { 0 });
        if extra & !supported == 0 {
            expected |= 1 << index;
        }
    }
    SEEN.store(0, Ordering::Relaxed);
    // SAFETY: the linked C++ driver calls back only with the default SSE
    // controls on this thread. No C++ exception or Rust panic crosses the ABI.
    let count = unsafe { native_numeric_profiles(callback) };
    assert_eq!(count, expected.count_ones() as i32);
    assert_eq!(SEEN.load(Ordering::Relaxed), expected);
    println!("normalized caller profiles={count} guest matrices={matrices}");
}
