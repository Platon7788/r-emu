// Both the workspace and the independently locked consumer compile this case.
#[path = "rep_trace_support.rs"]
mod rep_trace_support;

#[test]
fn rep_trace_separates_pause_fault_and_resume_at_the_same_rip() {
    rep_trace_support::check_rep_restart();
}
