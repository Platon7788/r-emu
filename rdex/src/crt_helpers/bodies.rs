//! Where a helper's body is: the `jmp rel32` thunks that lead to it (an
//! incremental link's ILT, a hot-patch stub), and the `jmp [IAT]` stubs that
//! are no body at all (the helper is the import they go through).

use crate::limits::MAX_JMP_STUBS;
use crate::pe_image::PeImage;
use crate::pe_imports::PeImport;

/// The body `rva` leads to and the thunks passed on the way: each `jmp
/// rel32` (`E9`) at the address is followed, at most [`MAX_JMP_STUBS`]
/// times, while its target is in the image's code. A cycle stops where it
/// closes. The thunks are in the order passed.
pub(super) fn follow_jumps(image: &PeImage, rva: u32) -> (u32, Vec<u32>) {
    let mut at = rva;
    let mut thunks: Vec<u32> = Vec::new();
    for _ in 0..MAX_JMP_STUBS {
        let Some(bytes) = crate::work_meter::image(image).get(at as usize..at as usize + 5) else {
            break;
        };
        if bytes[0] != 0xE9 {
            break;
        }
        let rel = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let Some(target) = u32::try_from(i64::from(at) + 5 + i64::from(rel))
            .ok()
            .filter(|&t| image.is_code_rva(t))
        else {
            break;
        };
        if target == rva || thunks.contains(&target) {
            break;
        }
        thunks.push(at);
        at = target;
    }
    (at, thunks)
}

/// The import a `jmp [slot]` stub at `rva` goes through (`FF 25`, or
/// `48 FF 25`; RIP-relative on x64, an absolute address on x86), when the
/// slot is one of `imports`.
pub(super) fn import_stub<'i>(
    image: &PeImage,
    rva: u32,
    imports: &'i [PeImport],
) -> Option<&'i PeImport> {
    let bytes = crate::work_meter::image(image).get(rva as usize..rva as usize + 7)?;
    let (prefix, length) = match bytes[..] {
        [0xFF, 0x25, ..] => (0usize, 6u32),
        [0x48, 0xFF, 0x25, ..] => (1, 7),
        _ => return None,
    };
    let field = &bytes[prefix + 2..prefix + 6];
    let value = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
    let slot = if image.is_64_bit() {
        rva.checked_add(length)?.checked_add(value)?
    } else {
        u32::try_from(u64::from(value).checked_sub(image.base())?).ok()?
    };
    imports.iter().find(|import| import.iat_rva == slot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::function_map::test_image::{self, CODE, RDATA};
    use crate::pe_imports::ImportName;

    fn text_image(text: Vec<u8>) -> PeImage {
        test_image::build(
            true,
            &[
                (".text", 0x1000, CODE, text),
                (".rdata", 0x2000, RDATA, vec![0u8; 0x100]),
            ],
            &[],
            0x1000,
        )
    }

    fn jmp(from: u32, to: u32) -> [u8; 5] {
        let rel = (i64::from(to) - i64::from(from) - 5) as i32;
        let r = rel.to_le_bytes();
        [0xE9, r[0], r[1], r[2], r[3]]
    }

    #[test]
    fn a_chain_of_thunks_is_followed_to_its_body_and_a_cycle_stops() {
        let mut text = vec![0xCCu8; 0x100];
        text[0..5].copy_from_slice(&jmp(0x1000, 0x1010));
        text[0x10..0x15].copy_from_slice(&jmp(0x1010, 0x1020));
        text[0x20] = 0xC3;
        text[0x40..0x45].copy_from_slice(&jmp(0x1040, 0x1050));
        text[0x50..0x55].copy_from_slice(&jmp(0x1050, 0x1040));
        let image = text_image(text);
        assert_eq!(follow_jumps(&image, 0x1000), (0x1020, vec![0x1000, 0x1010]));
        assert_eq!(follow_jumps(&image, 0x1020), (0x1020, vec![]));
        // Two stubs naming each other: stopped where the cycle closes.
        assert_eq!(follow_jumps(&image, 0x1040), (0x1050, vec![0x1040]));
        // A jump out of the code is no thunk.
        let mut text = vec![0xCCu8; 0x100];
        text[0..5].copy_from_slice(&jmp(0x1000, 0x2000));
        assert_eq!(follow_jumps(&text_image(text), 0x1000), (0x1000, vec![]));
    }

    #[test]
    fn a_jmp_through_an_import_slot_is_the_import_and_any_other_slot_is_not() {
        let mut text = vec![0xCCu8; 0x100];
        // jmp [rip + d] at 0x1000 to the slot 0x2008: d = 0x2008 - 0x1006.
        text[0..6].copy_from_slice(&[0xFF, 0x25, 0x02, 0x10, 0, 0]);
        text[0x10..0x17].copy_from_slice(&[0x48, 0xFF, 0x25, 0xF1, 0x0F, 0, 0]);
        let image = text_image(text);
        let imports = vec![PeImport {
            library: "ntdll.dll".to_string(),
            name: ImportName::Named("__chkstk".to_string()),
            iat_rva: 0x2008,
        }];
        assert_eq!(
            import_stub(&image, 0x1000, &imports).map(|i| i.iat_rva),
            Some(0x2008)
        );
        assert_eq!(
            import_stub(&image, 0x1010, &imports).map(|i| i.iat_rva),
            Some(0x2008)
        );
        assert!(import_stub(&image, 0x1000, &[]).is_none());
        assert!(import_stub(&image, 0x1020, &imports).is_none());
    }
}
