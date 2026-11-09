//! The owned native BND-JMP witness shared by the two host-oracle tests.
//! Expectations below are hand-derived from src/bnd_epilogue.c, never from
//! epilogue_at: removing F2 recognition must reach a real host disagreement.

use rdex::facts::{MemoryTrait, PeImage, PeRuntimeFunction, read_pe_exception_directory};

/// (instruction offset, bytes still below entry RSP, RBX already popped).
/// The last three PCs are deliberately IN the epilogue, including F2 itself.
pub const PCS: &[(u32, u64, bool)] = &[
    (5, 40, false),
    (6, 40, false),
    (7, 40, false),
    (11, 8, false),
    (12, 0, true),
];

pub fn build(strict: &str) -> Option<super::cxx_fixture::Built> {
    match super::cxx_fixture::build("bnd_epilogue.c", super::cxx_fixture::Target::CLANG_GNU_X64) {
        Ok(built) => {
            eprintln!(
                "owned BND-JMP fixture: {} [{}]",
                built.dll.display(),
                built.compiler
            );
            eprintln!("owned BND-JMP build command: {}", built.command);
            Some(built)
        }
        Err(skip) => {
            skip.require(strict);
            None
        }
    }
}

pub fn entry(image: &PeImage) -> (usize, PeRuntimeFunction) {
    let exports = rdex::facts::read_pe_exports(image).expect("owned fixture exports");
    let exported_rva = |name| {
        exports
            .iter()
            .find_map(|export| {
                if export.name.as_deref() == Some(name)
                    && let rdex::facts::PeExportTarget::Address { rva } = export.target
                {
                    Some(rva)
                } else {
                    None
                }
            })
            .unwrap_or_else(|| panic!("owned fixture exports {name}"))
    };
    let begin = exported_rva("rdex_bnd_epilogue");
    let target = exported_rva("rdex_bnd_target");
    let table = read_pe_exception_directory(image).expect("owned fixture .pdata");
    let index = table
        .iter()
        .position(|entry| entry.begin == begin)
        .expect("BND function .pdata");
    let entry = table[index];
    assert_eq!(entry.end - entry.begin, 18);
    assert!(target >= entry.end, "tail jump leaves the function");
    assert!(
        table.iter().any(|entry| entry.begin == target),
        "target is a separate runtime function"
    );
    let mut displacement = [0u8; 4];
    rdex::pe_image::ImageMemory::new(image)
        .read(image.base() + u64::from(begin) + 14, &mut displacement)
        .expect("owned native jump displacement");
    assert_eq!(
        i64::from(entry.end) + i64::from(i32::from_le_bytes(displacement)),
        i64::from(target),
        "BND rel32 lands at the separately exported target"
    );
    (index, entry)
}

/// Validate the compiler emitted the owned instructions and matching unwind
/// record before asking either unwinder. This is fixture validation, NOT the
/// discriminator: the red control mutates the unwinder, leaving these intact.
pub fn check_layout(memory: &dyn MemoryTrait, base: u64, entry: &PeRuntimeFunction) {
    let mut code = [0u8; 18];
    memory
        .read(base + u64::from(entry.begin), &mut code)
        .expect("owned native instructions");
    assert_eq!(
        &code[..14],
        &[
            0x53, 0x48, 0x83, 0xec, 0x20, 0x90, 0x90, 0x48, 0x83, 0xc4, 0x20, 0x5b, 0xf2, 0xe9
        ]
    );
    let mut info = [0u8; 8];
    memory
        .read(base + u64::from(entry.unwind_info), &mut info)
        .expect("owned native unwind info");
    // V1, no flags, SizeOfProlog=5, two slots, no frame register;
    // UWOP_ALLOC_SMALL(32) at 5, UWOP_PUSH_NONVOL(RBX) at 1.
    assert_eq!(info, [1, 5, 2, 0, 5, 0x32, 1, 0x30]);
}
