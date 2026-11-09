//! `host_sample`'s two promises, on names made up here: the hash is the
//! published one, and one file more or less moves a sample by that file only.

mod host_sample;

use host_sample::{fnv1a64, takes};

/// 3,000 names, about the size of `System32`'s `*.dll`.
fn names() -> Vec<String> {
    let mut names: Vec<String> = (0..3_000).map(|n| format!("image{n:04}.dll")).collect();
    names.sort();
    names
}

fn sample(names: &[String], modulus: u64) -> Vec<String> {
    names
        .iter()
        .filter(|name| takes(name, modulus))
        .cloned()
        .collect()
}

/// The names in one list and not the other, both ways.
fn moved(a: &[String], b: &[String]) -> Vec<String> {
    let only = |x: &[String], y: &[String]| -> Vec<String> {
        x.iter().filter(|n| !y.contains(n)).cloned().collect()
    };
    [only(a, b), only(b, a)].concat()
}

#[test]
fn the_hash_is_fnv_1a_as_published() {
    assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);
}

#[test]
fn removing_a_name_moves_the_sample_by_at_most_that_name() {
    let all = names();
    let before = sample(&all, 19);
    assert!(
        (100..=220).contains(&before.len()),
        "a sample of one in 19 of 3,000 names has {} names",
        before.len()
    );
    for gone in 0..all.len() {
        let mut rest = all.clone();
        let name = rest.remove(gone);
        let change = moved(&before, &sample(&rest, 19));
        let allowed: &[String] = if takes(&name, 19) {
            std::slice::from_ref(&name)
        } else {
            &[]
        };
        assert_eq!(change, allowed, "removing {name}");
    }
}

#[test]
fn adding_a_name_moves_the_sample_by_at_most_that_name() {
    let all = names();
    let before = sample(&all, 19);
    // Before, among and after the others, so every place in the order is met.
    for added in (0..400).map(|n| format!("{}{n}.dll", ["a", "image1x", "z"][n % 3])) {
        let mut more = all.clone();
        more.push(added.clone());
        more.sort();
        let change = moved(&before, &sample(&more, 19));
        let allowed: &[String] = if takes(&added, 19) {
            std::slice::from_ref(&added)
        } else {
            &[]
        };
        assert_eq!(change, allowed, "adding {added}");
    }
}

/// The control: the property above is one the rule this replaced does not
/// have, so the two tests can tell them apart.
#[test]
fn every_nth_of_the_listing_moves_most_of_its_sample_for_one_name() {
    let all = names();
    let before: Vec<String> = all.iter().step_by(19).cloned().collect();
    let rest = &all[1..];
    let after: Vec<String> = rest.iter().step_by(19).cloned().collect();
    assert!(
        moved(&before, &after).len() > before.len(),
        "a positional pick was stable, so these tests would not notice one"
    );
}

#[test]
fn case_does_not_move_a_name_in_or_out() {
    for name in names() {
        let upper = name.to_ascii_uppercase();
        assert_eq!(takes(&name, 19), takes(&upper, 19), "{name}");
    }
}

#[test]
fn a_coarser_sample_is_inside_the_finer_one() {
    let all = names();
    let finer = sample(&all, 5);
    let coarser = sample(&all, 50);
    assert!(!coarser.is_empty());
    assert!(coarser.iter().all(|name| finer.contains(name)));
}
