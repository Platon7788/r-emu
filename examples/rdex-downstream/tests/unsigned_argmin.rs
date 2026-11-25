//! Exercise the guest function through rdex's public Windows call APIs, not direct register access.
#[path = "../../../rdex/tests/pe_fixture/mod.rs"]
mod pe_fixture;
use pe_fixture::{Fixture, Section, TEXT_RVA};
use rdex::{Abi, ArgumentType, FunctionExecutor, PeProcess, ReturnKind, Win32Argument};

#[test]
fn pointer_to_eight_words_returns_unsigned_minimum_and_first_index() {
    for win64 in [false, true] {
        // uint32_t argmin8(const uint16_t *p). Win64 supplies RCX; cdecl supplies [ESP+4].
        let mut text = if win64 {
            Vec::new()
        } else {
            vec![0x8b, 0x4c, 0x24, 0x04]
        };
        text.extend([0xc4, 0xe2, 0x79, 0x41, 0x01]); // vphminposuw xmm0,[rcx/ecx]
        text.extend([0x66, 0x0f, 0x7e, 0xc0, 0xc3]); // movd eax,xmm0; ret
        const TABLE: usize = 65; // unaligned within the guest image
        text.resize(TABLE, 0);
        for words in [
            [
                0xf000u16, 0xffff, 0x8000, 0xabcd, 0xfffe, 0x8000, 0xf00d, 0xff00,
            ],
            [0xffff, 0x9000, 0xff00, 0xffff, 0xfffe, 0xfffd, 7, 7],
        ] {
            for word in words {
                text.extend(word.to_le_bytes());
            }
        }
        let image = if win64 {
            Fixture::x64()
        } else {
            Fixture::x86()
        };
        let pe = PeProcess::from_bytes(
            "unsigned-argmin.exe",
            &image.section(Section::text(text)).build(),
        )
        .unwrap();
        let mut exec = FunctionExecutor::new(&pe).unwrap();
        exec.enable_tracing(false);
        let entry = pe.base() + u64::from(TEXT_RVA);
        for (offset, expected) in [(0, 0x0002_8000u64), (16, 0x0006_0007), (0, 0x0002_8000)] {
            let array = entry + TABLE as u64 + offset;
            let observed = if win64 {
                exec.execute_function(entry, vec![ArgumentType::Integer(array)])
                    .unwrap();
                exec.get_return_value()
            } else {
                let arg = Win32Argument::Integer(u32::try_from(array).unwrap());
                let out = exec
                    .execute_win32_function(entry, Abi::Cdecl32, vec![arg], ReturnKind::InRegister)
                    .unwrap();
                assert_eq!(out.esp_after, out.entry_esp + 4);
                u64::from(out.eax)
            };
            assert_eq!(observed, expected);
        }
    }
}
