//! The map-only driver for the x86 discovery memory gate (task X86-RECALL
//! C1c): it loads one PE, builds its `FunctionMap` the way a consumer does
//! (`of_with_type_recovery`, default options), prints the start count, the
//! map's fingerprint and the build time, and exits. Nothing else is held, so
//! the process's peak private bytes, read by the caller after the process
//! exits, are the map build's own and the loaded image's.
//!
//!     cargo run --release -p rdex --example x86_map_peak -- <pe> [--without-x86-discovery]
//!
//! `--without-x86-discovery` builds the map with
//! `FunctionMapOptions::without_x86_discovery()`, for the same driver's
//! baseline.

use std::time::Instant;

use rdex::function_map::{FunctionMap, FunctionMapOptions};
use rdex::pe_image::PeImage;

fn main() {
    let mut path = None;
    let mut without_x86 = false;
    for arg in std::env::args().skip(1) {
        if arg == "--without-x86-discovery" {
            without_x86 = true;
        } else if path.is_none() {
            path = Some(arg);
        } else {
            eprintln!("usage: x86_map_peak <pe> [--without-x86-discovery]");
            std::process::exit(2);
        }
    }
    let Some(path) = path else {
        eprintln!("usage: x86_map_peak <pe> [--without-x86-discovery]");
        std::process::exit(2);
    };
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("{path}: {error}");
            std::process::exit(1);
        }
    };
    let image = match PeImage::load(&bytes) {
        Ok(image) => image,
        Err(error) => {
            eprintln!("{path}: the loader refused it: {error}");
            std::process::exit(1);
        }
    };
    let began = Instant::now();
    let map = if without_x86 {
        let options = FunctionMapOptions::new().without_x86_discovery();
        match FunctionMap::of_with_type_recovery_with(&image, &options) {
            Ok(map) => map,
            Err(error) => {
                eprintln!("{path}: {error}");
                std::process::exit(1);
            }
        }
    } else {
        FunctionMap::of_with_type_recovery(&image)
    };
    let took = began.elapsed();
    println!(
        "starts={} fingerprint={} map built in {:.2}s",
        map.functions().len(),
        map.fingerprint(),
        took.as_secs_f64()
    );
}
