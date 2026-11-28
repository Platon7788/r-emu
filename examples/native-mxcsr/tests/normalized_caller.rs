//! Verify the guest arithmetic matrices through the documented native caller scope.
#[path = "common/profiles.rs"]
mod profiles;
#[path = "../../../remu64/tests/scalar_fp_test.rs"]
mod scalar;
extern "C" fn exercise(caller: u32) -> i32 {
    profiles::check_one(caller, || {
        scalar::nearest_scalar_mul_div_preserve_caller_status();
        scalar::exceptional_mul_div_use_guest_denormal_controls_only();
        scalar::min_max_order_subnormals_using_guest_daz_only();
        scalar::compare_masks_and_conditions_follow_guest_daz_only();
        scalar::scalar_square_root_preserves_caller_status();
        scalar::float_format_conversions_use_only_guest_controls();
    })
}
#[test]
fn native_caller_profiles_run_scalar_guest_matrices() {
    profiles::run(exercise, 6);
}
