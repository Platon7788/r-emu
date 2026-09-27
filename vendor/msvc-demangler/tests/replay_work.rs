//! rdex (task H1): Back-reference replay builds a tree linear in the name, and the
//! serializer's visits stay inside the visit budget. Inputs are built
//! here; nothing is read from disk.

use msvc_demangler::{demangle_work, DemangleFlags, MAX_OUTPUT, VISITS_PER_OUTPUT_BYTE};

fn replay(m: usize) -> String {
    let mut name = String::from("?f@@YAXPEAHP6AX");
    for _ in 0..m {
        name.push('0');
    }
    name.push_str("@ZP6AX");
    for _ in 0..m {
        name.push('1');
    }
    name.push_str("@Z@Z");
    name
}

#[test]
fn replay_nodes_stay_linear_in_the_input_and_visits_stay_inside_the_budget() {
    let mut rows = Vec::new();
    for target in [1024usize, 2048, 4095] {
        let name = replay((target - 25) / 2);
        let work = demangle_work(&name, DemangleFlags::COMPLETE, MAX_OUTPUT)
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(
            work.output_exceeded,
            "input {} rendered under the cap",
            name.len()
        );
        assert!(
            work.nodes <= name.len() * 20,
            "input {} built {} nodes",
            name.len(),
            work.nodes
        );
        assert!(
            work.visits <= MAX_OUTPUT * VISITS_PER_OUTPUT_BYTE,
            "input {} visited {} times",
            name.len(),
            work.visits
        );
        assert!(
            work.capacity <= MAX_OUTPUT + 64,
            "capacity {}",
            work.capacity
        );
        println!(
            "input={} nodes={} visits={} capacity={}",
            name.len(),
            work.nodes,
            work.visits,
            work.capacity
        );
        rows.push((name.len(), work.nodes));
    }
    let (len0, nodes0) = rows[0];
    let (len2, nodes2) = rows[2];
    assert!(
        nodes2 * len0 <= nodes0 * len2 * 2,
        "nodes grew faster than the input: {nodes0} at {len0}, {nodes2} at {len2}"
    );
}

#[test]
fn a_short_name_does_not_reserve_the_output_cap() {
    let work = demangle_work("?f@@YAXXZ", DemangleFlags::COMPLETE, MAX_OUTPUT)
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(!work.output_exceeded, "{work:?}");
    println!("short capacity={}", work.capacity);
    assert!(
        work.capacity <= 256,
        "capacity {} reserved the cap",
        work.capacity
    );
}
