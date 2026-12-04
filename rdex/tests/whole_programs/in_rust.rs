//! What an ordinary Rust program does.

use std::collections::HashMap;
use std::io::{Read, Write};

thread_local!(static OWN: std::cell::Cell<u32> = const { std::cell::Cell::new(7) });

fn main() {
    println!("Hello from Rust");
    let words = ["one", "two", "one"];
    let mut counts = HashMap::new();
    for word in words {
        *counts.entry(word).or_insert(0) += 1;
    }
    println!("{} {} {}", counts.len(), counts["one"], counts["two"]);
    OWN.set(OWN.get() + 1);
    println!("{} {:.3} {:?}", OWN.get(), 2.0f64.sqrt(), "text\n");
    println!("{:?}", std::env::args().count());
    println!("{:?}", std::env::var("No such variable"));

    std::fs::create_dir("folder").unwrap();
    std::fs::write("folder/a.txt", "first\nsecond").unwrap();
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open("folder/a.txt")
        .unwrap();
    file.write_all(b"\nthird").unwrap();
    drop(file);
    let mut text = String::new();
    let mut file = std::fs::File::open("folder/a.txt").unwrap();
    file.read_to_string(&mut text).unwrap();
    println!("{text:?} {}", file.metadata().unwrap().len());
    drop(file);
    std::fs::rename("folder/a.txt", "folder/b.txt").unwrap();
    for entry in std::fs::read_dir("folder").unwrap() {
        println!("{:?}", entry.unwrap().file_name());
    }
    println!("{:?}", std::fs::read("none").unwrap_err().kind());
    std::fs::remove_dir_all("folder").unwrap();
    println!("{}", std::path::Path::new("folder").exists());

    let start = std::time::Instant::now();
    std::thread::sleep(std::time::Duration::from_millis(5));
    println!("{}", start.elapsed().as_millis() >= 5);
    println!("{:?}", "12x".parse::<i32>());
    std::panic::set_hook(Box::new(|info| eprintln!("{:?}", info.payload_as_str())));
    let caught = std::panic::catch_unwind(|| panic!("a panic"));
    println!("{}", caught.is_err());
    std::process::exit(3);
}
