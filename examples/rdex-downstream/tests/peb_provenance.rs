#[path = "../../../rdex/tests/pe_fixture/mod.rs"]
mod pe_fixture;
use pe_fixture::{Fixture, Section, TEXT_RVA};
use rdex::{ArgumentType, FunctionExecutor, PeProcess, facts::MemoryTrait as _};
fn image() -> PeProcess {
    // Three ordinary Win64 accessors for an optional 32-bit value.
    let mut text = vec![0x8b, 0x01, 0xc3]; // read u32
    text.resize(16, 0x90);
    text.extend([0x0f, 0xb6, 0x01, 0xc3]); // read u8
    text.resize(32, 0x90);
    text.extend([0x89, 0x11, 0xc3]); // store the supplied u32
    PeProcess::from_bytes(
        "optional-field.exe",
        &Fixture::x64().section(Section::text(text)).build(),
    )
    .unwrap()
}
#[test]
fn explicit_zero_is_a_value_after_a_committed_guest_store() {
    let pe = image();
    let mut e = FunctionExecutor::new(&pe).unwrap();
    e.enable_tracing(false);
    let entry = pe.base() + u64::from(TEXT_RVA);
    let field = e.synthetic_peb().unwrap().base() + 0x380;
    let call = || vec![ArgumentType::Integer(field)];
    assert!(e.execute_function(entry, call()).is_err());
    e.execute_function(
        entry + 32,
        vec![ArgumentType::Integer(field), ArgumentType::Integer(0)],
    )
    .unwrap();
    e.execute_function(entry, call())
        .expect("four committed zero bytes must be readable");
    assert_eq!(e.get_return_value(), 0);
}
#[test]
fn a_write_establishes_only_the_bytes_it_supplies() {
    let pe = image();
    let mut e = FunctionExecutor::new(&pe).unwrap();
    e.enable_tracing(false);
    let entry = pe.base() + u64::from(TEXT_RVA);
    let field = e.synthetic_peb().unwrap().base() + 0x380;
    e.vm_context.engine.memory.write(field, &[37]).unwrap();
    e.execute_function(entry + 16, vec![ArgumentType::Integer(field)])
        .unwrap();
    assert_eq!(e.get_return_value(), 37);
    assert!(
        e.execute_function(entry, vec![ArgumentType::Integer(field)])
            .is_err(),
        "uninitialized tail is not a known value"
    );
    e.vm_context
        .engine
        .memory
        .write(field + 1, &[0; 3])
        .unwrap();
    e.execute_function(entry, vec![ArgumentType::Integer(field)])
        .unwrap();
    assert_eq!(e.get_return_value(), 37);
}
#[test]
fn public_known_byte_query_is_width_specific_and_does_not_sample_data() {
    use rdex::{ProcessArchitecture, SyntheticPeb};
    let base = 0x4000u64;
    for arch in [ProcessArchitecture::X86, ProcessArchitecture::X64] {
        let peb = SyntheticPeb::new(arch, base, 0x1000, 0x2000, false).unwrap();
        let at = base + 0x380;
        assert!(
            peb.refuse_read_with_provenance(base + 2, 1, |_| panic!("modelled zero"))
                .is_none()
        );
        assert!(
            peb.refuse_read_with_provenance(at, 0, |_| panic!("empty read"))
                .is_none()
        );
        assert!(
            peb.refuse_read_with_provenance(at, 3, |a| (at..at + 3).contains(&a))
                .is_none()
        );
        assert!(
            peb.refuse_read_with_provenance(at, 4, |a| (at..at + 3).contains(&a))
                .unwrap()
                .contains("PEB")
        );
        assert!(
            peb.refuse_read_with_provenance(peb.end(), 1, |_| panic!("outside"))
                .is_none()
        );
    }
    assert!(SyntheticPeb::new(ProcessArchitecture::X64, u64::MAX - 4095, 0, 0, false).is_err());
}
#[test]
fn win32_explicit_zero_survives_a_separate_cdecl_call() {
    use rdex::{Abi, ReturnKind, Win32Argument};
    // Two cdecl accessors: store zero to *p; read *p.
    let mut text = vec![0x8b, 0x4c, 0x24, 4, 0x31, 0xc0, 0x89, 0x01, 0xc3];
    text.resize(16, 0x90);
    text.extend([0x8b, 0x4c, 0x24, 4, 0x8b, 0x01, 0xc3]);
    let pe = PeProcess::from_bytes(
        "optional-field32.exe",
        &Fixture::x86().section(Section::text(text)).build(),
    )
    .unwrap();
    let mut e = FunctionExecutor::new(&pe).unwrap();
    e.enable_tracing(false);
    let base = pe.base() + u64::from(TEXT_RVA);
    let at = u32::try_from(e.synthetic_peb().unwrap().base() + 0x380).unwrap();
    let args = || vec![Win32Argument::Integer(at)];
    let err = e
        .execute_win32_function(base + 16, Abi::Cdecl32, args(), ReturnKind::InRegister)
        .unwrap_err();
    assert!(format!("{err:#}").contains("PEB"), "{err:#}");
    e.execute_win32_function(base, Abi::Cdecl32, args(), ReturnKind::InRegister)
        .unwrap();
    let out = e
        .execute_win32_function(base + 16, Abi::Cdecl32, args(), ReturnKind::InRegister)
        .unwrap();
    assert_eq!(out.eax, 0);
    assert_eq!(out.esp_after, out.entry_esp + 4);
}
