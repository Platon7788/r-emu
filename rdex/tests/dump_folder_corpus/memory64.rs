//! Independent Memory64List oracle. Only synthetic fixtures live in git.

use super::*;

pub(super) fn num(v: &serde_json::Value) -> u64 {
    v.as_u64().unwrap_or_else(|| {
        u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    })
}

#[test]
fn every_memory64_range_matches_the_independent_minidump_reader() {
    let Some(local) = corpus() else { return };
    let mut folders = 0;
    for folder in local.opens() {
        let path = local.root.join(folder);
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path.join("dump_manifest.json")).unwrap())
                .unwrap();
        let has_ranges = manifest["memory64_ranges"]
            .as_array()
            .is_some_and(|r| !r.is_empty());
        assert_eq!(
            local.kind_of(folder) == Some(Kind::Memory64Unrecorded),
            has_ranges,
            "{folder}: taxonomy must match Memory64 content"
        );
        let Some(ranges) = manifest["memory64_ranges"]
            .as_array()
            .filter(|r| !r.is_empty())
        else {
            continue;
        };
        folders += 1;
        let dump_name = ranges.first().unwrap()["file"].as_str().unwrap();
        assert!(ranges.iter().all(|r| r["file"] == dump_name));
        let dump = minidump::Minidump::read_path(path.join(dump_name)).unwrap();
        let list = dump.get_stream::<minidump::MinidumpMemory64List>().unwrap();
        let stream = dump.get_raw_stream(9).unwrap();
        let mut offset = u64::from_le_bytes(stream[8..16].try_into().unwrap());
        let offsets: std::collections::BTreeMap<_, _> = list
            .iter()
            .map(|range| {
                let here = offset;
                offset = offset.checked_add(range.size).unwrap();
                (range.base_address, here)
            })
            .collect();
        let raw: std::collections::BTreeMap<_, _> =
            list.iter().map(|r| (r.base_address, r)).collect();
        assert_eq!(
            raw.len(),
            ranges.len(),
            "{folder}: every independent range is listed"
        );
        let loaded = DumpFolder::load(&path, &ReadOptions::new()).unwrap();
        let planned: u64 = loaded.pieces_for_oracle().iter().map(|p| p.1).sum();
        let s = loaded.into_snapshot(&files()).unwrap();
        let key = s.key(&ReadOptions::new()).unwrap().unwrap();
        println!("Memory64 local V3 {folder}: {}", key.hex());
        let memory = s.memory(OriginSet::CURRENT);
        let (mut samples, mut compared, mut absent, mut hole_bytes) = (0, 0, 0, 0u64);
        for row in ranges {
            let (base, size) = (num(&row["base"]), num(&row["size"]));
            let independent = raw[&base];
            assert_eq!(
                num(&row["file_offset"]),
                offsets[&base],
                "{folder}: independent Memory64List offset at {base:#x}"
            );
            assert_eq!(independent.size, size, "{folder}: range at {base:#x}");
            let mut holes: Vec<_> = row["holes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| {
                    let offset = num(&h["offset"]);
                    (offset, offset + num(&h["size"]))
                })
                .collect();
            holes.sort_unstable();
            let mut intervals = Vec::new();
            let mut at = 0;
            for (start, stop) in holes {
                if at < start {
                    intervals.push((at, start));
                }
                if stop > start && stop > at {
                    hole_bytes += stop - start.max(at);
                    for offset in [start, (start + stop) / 2, stop - 1] {
                        let mut byte = [0];
                        assert!(
                            memory.read(base + offset, &mut byte).is_err(),
                            "{folder}: hole {:#x} was filled",
                            base + offset
                        );
                        absent += 1;
                    }
                }
                at = at.max(stop);
            }
            if at < size {
                intervals.push((at, size));
            }
            for (start, stop) in intervals {
                let len = (stop - start).min(64) as usize;
                for offset in [
                    start,
                    start + (stop - start - len as u64) / 2,
                    stop - len as u64,
                ] {
                    let mut bytes = [0; 64];
                    memory
                        .read(base + offset, &mut bytes[..len])
                        .unwrap_or_else(|e| panic!("{folder}: {:#x}: {e}", base + offset));
                    assert_eq!(
                        &bytes[..len],
                        &independent.bytes[offset as usize..offset as usize + len],
                        "{folder}: {:#x}",
                        base + offset
                    );
                    samples += 1;
                    compared += len;
                }
            }
        }
        let raw_bytes: u64 = raw.values().map(|r| r.size).sum();
        assert_eq!(
            planned,
            raw_bytes - hole_bytes,
            "{folder}: only declared holes may be lost"
        );
        let mut mz = 0;
        let mut missing = 0;
        for module in s.modules() {
            let mut bytes = [0; 2];
            if memory.read(module.base, &mut bytes).is_ok() {
                assert_eq!(&bytes, b"MZ", "{folder}: module at {:#x}", module.base);
                mz += 1;
            } else {
                missing += 1;
            }
        }
        println!(
            "Memory64 {folder}: {} ranges, {raw_bytes} raw bytes, {hole_bytes} hole bytes, {planned} mapped bytes; {samples} samples / {compared} bytes; {absent} absent-hole probes; MZ {mz}, uncaptured module bases {missing}; {:?} {:?} {:?}",
            ranges.len(),
            s.architecture(),
            s.address_width(),
            s.worlds()
        );
        for (view, result) in [
            ("default", rdex::MinidumpLoader::load(path.join(dump_name))),
            (
                "native",
                rdex::MinidumpLoader::load_native_view_of_wow64(path.join(dump_name)),
            ),
        ] {
            match result {
                Err(e) => println!("Memory64 {folder}: minidump {view} loader refuses: {e:#}"),
                Ok(loader) => {
                    let captured = loader.captured_ranges();
                    let bytes: u64 = captured.iter().map(|r| r.1 - r.0).sum();
                    assert_eq!(bytes, raw_bytes, "the minidump maps the hole filler too");
                    match ProcessSnapshot::of_minidump(&loader, &files()) {
                        Ok(snapshot) => {
                            let dump_memory = snapshot.memory(OriginSet::CURRENT);
                            let (mut readable, mut denied) = (0, 0);
                            for range in raw.values() {
                                let mut byte = [0];
                                match dump_memory.read(range.base_address, &mut byte) {
                                    Ok(()) => {
                                        assert_eq!(byte[0], range.bytes[0]);
                                        readable += 1;
                                    }
                                    Err(remu64::EmulatorError::PermissionDenied { .. }) => {
                                        denied += 1
                                    }
                                    Err(e) => panic!(
                                        "{folder}: minidump {view} lost captured range {:#x}: {e}",
                                        range.base_address
                                    ),
                                }
                            }
                            println!(
                                "Memory64 {folder}: minidump {view} snapshot opens, {} ranges, {bytes} bytes (includes {hole_bytes} filler bytes), {} modules, {readable} readable range starts, {denied} denied by captured protections, {:?} {:?} {:?}",
                                captured.len(),
                                snapshot.modules().len(),
                                snapshot.architecture(),
                                snapshot.address_width(),
                                snapshot.worlds()
                            );
                        }
                        Err(e) => println!(
                            "Memory64 {folder}: minidump {view} loader maps {} ranges / {bytes} bytes, snapshot refuses: {e}",
                            captured.len()
                        ),
                    }
                }
            }
        }
    }
    assert_eq!(folders, 3, "Memory64 corpus population is pinned");
}
