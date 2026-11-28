//! Verify the guest arithmetic matrices through the documented native caller scope.
#[path = "../../../remu64/tests/fma_memory_test.rs"]
mod fma;
#[path = "common/profiles.rs"]
mod profiles;
extern "C" fn exercise(caller: u32) -> i32 {
    profiles::check_one(caller, || {
        fma::fused_memory_results_preserve_caller_status();
    })
}
#[test]
fn native_caller_profiles_run_fma_guest_matrices() {
    profiles::run(exercise, 1);
}
