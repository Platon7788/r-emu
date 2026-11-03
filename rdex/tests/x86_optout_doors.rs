//! Task X86-REVIEWFIX (adversarial review Medium 1): a public door that
//! builds an x86 map for the caller honours `without_x86_discovery`. The
//! symbolizer builds one per module, through `FunctionMap::of_with_type_recovery`;
//! with the opt-out its map is the one `of_with_type_recovery_with` builds
//! under the opt-out, and none of PE0370..PE0376 is in it. The data map
//! built with no map handed in equals the one over the opt-out map handed
//! in. The census is held in `objects/tests/dump_wiring.rs` (its probe is
//! asked fewer times under the opt-out); `data_map/tests/sweep.rs` holds the
//! options builder alone.

use rdex::function_map::{FunctionMap, FunctionMapOptions};
use rdex::pe_symbolizer::PeSymbolizer;
use rdex::process_trait::VmMemory;
use rdex::symbolizer::Symbolizer;
use rdex::{ModuleInfo, PeImage, ProcessArchitecture, ProcessTrait};
use remu64::memory::OwnedMemory;

/// The x86 class witness, `/GR`, `/O2` (rdex/tests/class_witness).
const WITNESS_X86: &[u8] = include_bytes!("class_witness/bin/witness-x86-gr-o2.bin");

/// A process holding exactly one 32-bit module.
struct OneModule {
    base: u64,
    size: u64,
}

impl ProcessTrait for OneModule {
    fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
        None
    }
    fn get_module_base_address(&self, _name: &str) -> Option<u64> {
        None
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        vec![ModuleInfo {
            name: "witness-x86.exe".to_string(),
            base_address: self.base,
            size: self.size,
            path: None,
        }]
    }
    fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
        None
    }
    fn create_memory(&self) -> anyhow::Result<VmMemory> {
        Ok(std::sync::Arc::new(OwnedMemory::new()))
    }
    fn get_teb_address(&self) -> anyhow::Result<u64> {
        Ok(0)
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        ProcessArchitecture::X86
    }
}

/// The codes x86 discovery makes, which the opt-out never makes.
const DISCOVERY_CODES: [&str; 7] = [
    "PE0370", "PE0371", "PE0372", "PE0373", "PE0374", "PE0375", "PE0376",
];

fn discovery_codes(map: &FunctionMap) -> Vec<&'static str> {
    map.diagnostics()
        .iter()
        .map(|entry| entry.code)
        .filter(|code| DISCOVERY_CODES.contains(code))
        .collect()
}

/// The witness mapped into guest memory, a symbolizer over it (opted out
/// or not), and the map the symbolizer built for its module once an
/// address in it was resolved.
fn symbolizer_map(opt_out: bool) -> (FunctionMap, OwnedMemory, u64) {
    let image = PeImage::load(WITNESS_X86).expect("the witness loads");
    assert!(!image.is_64_bit());
    let mut memory = OwnedMemory::new();
    image.map_into(&mut memory).expect("the witness maps");
    let base = image.base();
    let mut symbolizer = PeSymbolizer::new(OneModule {
        base,
        size: image.size_of_image(),
    });
    if opt_out {
        symbolizer = symbolizer.without_x86_discovery();
    }
    assert_eq!(symbolizer.x86_discovery(), !opt_out);
    let entry = base + u64::from(image.entry_point_rva().expect("the witness has an entry"));
    let _ = symbolizer.resolve_address(&memory, entry);
    let map = symbolizer
        .function_map(base)
        .expect("resolving an address analyses its module")
        .clone();
    (map, memory, base)
}

#[test]
fn the_symbolizer_builds_its_module_maps_without_x86_discovery_when_asked() {
    let (map, memory, base) = symbolizer_map(true);
    let image = PeImage::from_mapped_memory(&memory, base).expect("the mapped witness reads");
    let expected = FunctionMap::of_with_type_recovery_with(
        &image,
        &FunctionMapOptions::new().without_x86_discovery(),
    )
    .expect("no probe");
    assert!(
        discovery_codes(&map).is_empty(),
        "the opted-out symbolizer's map carries {:?}",
        discovery_codes(&map)
    );
    assert_eq!(map.fingerprint(), expected.fingerprint());
    assert_eq!(map.diagnostics(), expected.diagnostics());

    // The door matters: by default the symbolizer's map is the
    // discovery-on map, which says PE0370.
    let (default_map, _, _) = symbolizer_map(false);
    let discovered = FunctionMap::of_with_type_recovery(&image);
    assert_eq!(default_map.fingerprint(), discovered.fingerprint());
    assert!(discovery_codes(&default_map).contains(&"PE0370"));
    assert_ne!(default_map.fingerprint(), map.fingerprint());
}

/// Review D's symbolizer-cache gap: `without_x86_discovery` asked of a
/// symbolizer that has already resolved an address in its PE32 module. The
/// module's map was built with discovery; after the move the symbolizer
/// says the opt-out, so it must not serve that map: the next resolution
/// builds the opt-out map, the one a symbolizer opted out from the start
/// builds.
#[test]
fn a_symbolizer_opted_out_after_resolving_serves_no_map_built_with_discovery() {
    let image = PeImage::load(WITNESS_X86).expect("the witness loads");
    let mut memory = OwnedMemory::new();
    image.map_into(&mut memory).expect("the witness maps");
    let base = image.base();
    let mut symbolizer = PeSymbolizer::new(OneModule {
        base,
        size: image.size_of_image(),
    });
    let entry = base + u64::from(image.entry_point_rva().expect("the witness has an entry"));
    let _ = symbolizer.resolve_address(&memory, entry);
    let discovered = symbolizer
        .function_map(base)
        .expect("resolving an address analyses its module")
        .fingerprint();
    let mut symbolizer = symbolizer.without_x86_discovery();
    assert!(!symbolizer.x86_discovery());
    let (opted_out, _, _) = symbolizer_map(true);
    assert_ne!(
        discovered,
        opted_out.fingerprint(),
        "the door must matter on this image"
    );
    if let Some(stale) = symbolizer.function_map(base) {
        assert_eq!(
            stale.fingerprint(),
            opted_out.fingerprint(),
            "the opted-out symbolizer serves the map it built with discovery"
        );
    }
    let _ = symbolizer.resolve_address(&memory, entry);
    let map = symbolizer
        .function_map(base)
        .expect("resolving an address analyses its module");
    assert_eq!(map.fingerprint(), opted_out.fingerprint());
    assert_eq!(map.diagnostics(), opted_out.diagnostics());
    assert!(
        discovery_codes(map).is_empty(),
        "{:?}",
        discovery_codes(map)
    );
}

/// Review LOW-2: the data map's own map follows its options. Built with no
/// map handed in, under `without_x86_discovery`, the data map is the one
/// built over the opt-out map handed in; by default, the one over the
/// discovery map; and the two differ on this image, so the door matters.
#[test]
fn the_data_map_builds_its_own_map_without_x86_discovery_when_asked() {
    use rdex::data_map::{DataMapInputs, DataMapOptions, data_map};
    use rdex::parsed_image::ParsedImage;
    let image = PeImage::load(WITNESS_X86).expect("the witness loads");
    let parsed = ParsedImage::new(&image);
    let plain = DataMapOptions::new().emulation_certificates(false);
    let off = DataMapOptions::new()
        .emulation_certificates(false)
        .without_x86_discovery();
    let optout = FunctionMap::of_parsed_with(
        &parsed,
        None,
        &FunctionMapOptions::new().without_x86_discovery(),
    )
    .expect("no probe");
    let discovered = FunctionMap::of_parsed(&parsed, None);
    let built_off = data_map(&parsed, &DataMapInputs::new(), &off).expect("no probe");
    let handed_off =
        data_map(&parsed, &DataMapInputs::new().functions(&optout), &plain).expect("no probe");
    let built_plain = data_map(&parsed, &DataMapInputs::new(), &plain).expect("no probe");
    let handed_plain = data_map(
        &parsed,
        &DataMapInputs::new().functions(&discovered),
        &plain,
    )
    .expect("no probe");
    assert_eq!(built_off, handed_off);
    assert_eq!(built_plain, handed_plain);
    assert_ne!(
        handed_off, handed_plain,
        "the witness's data map does not depend on x86 discovery, so this test cannot see the door"
    );
}
