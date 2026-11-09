//! Output allocation identity, checked through the real scanner.

use crate::parsed_image::pe_fixture::{Fixture, PREFERRED_BASE_64, Section, build_exception_blob};
use crate::pe_image::PeImage;
use crate::pointer_tables::{FunctionExtent, TableShape, pointer_tables_with_diagnostics};

#[test]
fn every_jump_site_of_one_unit_shares_its_extent_allocation() {
    let mut text = Vec::new();
    let mut rdata = Vec::new();
    let mut entries = Vec::new();
    for i in 0..64u32 {
        let at = 0x1000 + i * 32;
        let table = 0x3000 + i * 64;
        // cmp ecx,7; ja ret; lea rdx,[rip+table]; jmp [rdx+rcx*8]; ret.
        let mut code = vec![0x81, 0xf9, 7, 0, 0, 0, 0x0f, 0x87, 10, 0, 0, 0];
        code.extend_from_slice(&[0x48, 0x8d, 0x15]);
        code.extend_from_slice(&(table - (at + 19)).to_le_bytes());
        code.extend_from_slice(&[0xff, 0x24, 0xca, 0xc3]);
        code.resize(32, 0xcc);
        text.extend(code);
        for slot in 0..8 {
            let target = if slot == 7 {
                0
            } else {
                PREFERRED_BASE_64 + u64::from(at + 22)
            };
            rdata.extend_from_slice(&target.to_le_bytes());
        }
        entries.push((at, at + 32, if i == 0 { 0x4000 } else { 0x5001 }));
    }
    rdata.extend_from_slice(&[1, 0, 0, 0]);
    let file = Fixture::x64()
        .size_of_image(0x6000)
        .section(Section::text(text))
        .section(Section::new(".rdata", 0x3000, 0x4000_0040, rdata))
        .exception_directory(0x5000, &build_exception_blob(&entries))
        .build();
    let image = PeImage::load(&file).unwrap();
    let functions = crate::read_pe_exception_directory(&image).unwrap();
    let (tables, _) = pointer_tables_with_diagnostics(&image, None, &functions).unwrap();
    let mut first = None;
    let mut count = 0;
    for table in &tables {
        if let TableShape::JumpTable { sites, .. } = &table.shape {
            for site in sites {
                let FunctionExtent::Pdata { ranges } = &site.function else {
                    panic!("the shared unit lost its pdata extent");
                };
                assert_eq!(ranges.len(), 64);
                if let Some(first) = first {
                    assert!(
                        ranges.shares_allocation(first),
                        "site {count} copied the unit's allocation"
                    );
                } else {
                    first = Some(ranges);
                }
                count += 1;
            }
        }
    }
    assert_eq!(count, 64, "the identity pin must exercise every dispatch");
}
