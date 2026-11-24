#[path = "../benches/shape_contract/mod.rs"]
pub mod contract;
use contract::{
    Shape::{Cold, Hot, Straight},
    verify,
};

#[test]
fn hot_loop_charges_the_jump_and_keeps_registers_on_restart() {
    verify(Hot, &[1, 2, 3, 4, 5, 6], None);
    verify(Hot, &[1, 2, 3, 1], Some((i64::MAX as u64, u64::MAX)));
}

#[test]
fn straight_line_checks_both_sides_of_the_long_back_edge() {
    verify(Straight, &[1023, 1024, 1025, 1026, 2050], None);
    verify(Straight, &[1, 2], Some((u64::MAX, 0xdead_beef)));
}

#[test]
fn cold_line_can_straddle_a_page_and_stop_at_the_unmapped_end() {
    verify(Cold, &[1365, 1366, 4096, 4096], None);
    verify(Cold, &[1, 1, 1], Some((i64::MAX as u64 - 1, 7)));
}
