#![no_std]
// Entire guest: eight bounded, safe array reads and writes, explicit wrapping u32 arithmetic.
#[unsafe(no_mangle)]
pub extern "C" fn remu_fold(src: &[u32; 8], dst: &mut [u32; 8], mut state: u32) -> u32 {
    for (x, y) in src.iter().zip(dst.iter_mut()) {
        let k = if x & 1 == 0 {
            x.rotate_left(11)
        } else {
            x.rotate_right(7)
        };
        state = state.wrapping_add(k).rotate_left(5) ^ 0xa511_e9b3;
        *y = state.wrapping_mul(37) ^ *x;
    }
    state
}
