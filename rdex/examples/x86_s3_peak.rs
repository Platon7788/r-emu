//! S3 peak driver: one image and one frozen laboratory variant per process.
#[path = "funcpeval/x86_recall.rs"]
#[allow(dead_code)]
mod x86_recall;
use rdex::{function_map::FunctionMap, pe_image::PeImage};
fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let path = args.next().expect("image path");
    let name = args.next().expect("variant");
    let bytes = std::fs::read(path)?;
    let image = PeImage::load(&bytes)?;
    let map = FunctionMap::of_with_type_recovery(&image);
    let variant = x86_recall::variants()
        .into_iter()
        .find(|v| v.name == name)
        .expect("variant");
    let began = std::time::Instant::now();
    let result = x86_recall::run(&image, &map, variant, &mut || false)?;
    println!(
        "variant={name} accepted={} seconds={:.2}",
        result.accepted.len(),
        began.elapsed().as_secs_f64()
    );
    Ok(())
}
