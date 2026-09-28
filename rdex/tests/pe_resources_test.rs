//! Reading a PE's resource directory from a hand-built image whose every
//! entry is known before the file exists, and the shims that answer from it.
//!
//! `read_pe_resources` is walked on `kernel32.dll` in its own unit test and
//! compared with the host's `FindResourceW`/`LoadResource`/`SizeofResource` in
//! `pe_resources_host_oracle.rs`; that proves it reads a real linker's tree.
//! What a real image cannot prove is the *negative* cases — a subdirectory
//! that is its own ancestor, an entry past the directory, a fourth level —
//! because a linker never emits them; nor the shapes a shipped system DLL
//! happens not to carry, such as a string-named type or a name in two
//! languages. The fixture puts each at a fixed RVA and the assertion names
//! the exact value.
//!
//! The shim half runs the fixture as a [`PeProcess`] and calls each API
//! through its trampoline, exactly as guest code would. What is pinned here is
//! what the host cannot be asked about: the refusals. The host's answers for
//! the same calls are compared in the oracle.

mod pe_fixture;

use anyhow::Result;
use iced_x86::IcedError;
use iced_x86::code_asm::*;
use pe_fixture::*;
use rdex::pe_resources::{LANG_ENGLISH_US, RT_MANIFEST, RT_STRING, RT_VERSION};
use rdex::{
    ArgumentType, FunctionExecutor, PeImage, PeProcess, PeResource, ProcessTrait as _, ResourceId,
    ResourceLanguages, ResourceMiss, find_resource, lookup_resource, read_pe_resources,
};
use remu64::Permission;
use remu64::memory::MemoryTrait as _;

const LANG_GERMAN: u16 = 0x0407;
const LANG_SWISS_GERMAN: u16 = 0x0807;

fn code() -> Vec<u8> {
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    code.finish()
}

fn image_with(blob: &ResourceBlob) -> Vec<u8> {
    Fixture::x64()
        .section(Section::text(code()))
        .resources(blob)
        .build()
}

fn id(value: u16) -> ResourceId {
    ResourceId::Id(value)
}

fn name(text: &str) -> ResourceId {
    ResourceId::Name(text.to_owned())
}

/// Three id-named resources of three types, one language each.
fn three_ids() -> Vec<Resource> {
    vec![
        Resource::new(
            ResName::Id(RT_VERSION),
            ResName::Id(1),
            LANG_ENGLISH_US,
            b"VS_VERSION_INFO",
        ),
        Resource::new(
            ResName::Id(RT_MANIFEST),
            ResName::Id(2),
            LANG_ENGLISH_US,
            b"<assembly/>",
        ),
        Resource::new(
            ResName::Id(RT_STRING),
            ResName::Id(7),
            LANG_ENGLISH_US,
            b"strings",
        ),
    ]
}

#[test]
fn three_id_named_resources_are_read_with_their_entries_where_the_fixture_put_them() {
    let resources = three_ids();
    let blob = build_resource_blob(RSRC_RVA, &resources);
    let image = PeImage::load(&image_with(&blob)).unwrap();
    let read = read_pe_resources(&image).unwrap();
    assert_eq!(read.len(), 3);
    for (index, wanted) in resources.iter().enumerate() {
        let (entry_rva, data_rva) = blob.placed[index];
        let found = read
            .iter()
            .find(|found| found.entry_rva == entry_rva)
            .unwrap_or_else(|| panic!("no resource read has its data entry at RVA {entry_rva:#x}"));
        let ResName::Id(kind) = wanted.kind else {
            unreachable!()
        };
        let ResName::Id(name) = wanted.name else {
            unreachable!()
        };
        assert_eq!(
            found,
            &PeResource {
                kind: id(kind),
                name: id(name),
                language: wanted.language,
                data_rva,
                size: wanted.data.len() as u32,
                code_page: 0,
                entry_rva,
            }
        );
        assert_eq!(
            &image
                .image()
                .get(data_rva as usize..data_rva as usize + wanted.data.len())
                .unwrap()[..],
            &wanted.data[..],
            "the bytes at data_rva are the resource's"
        );
    }
    // Tree order: types ascending, so RT_STRING (6) before RT_VERSION (16)
    // before RT_MANIFEST (24).
    assert_eq!(
        read.iter().map(|found| &found.kind).collect::<Vec<_>>(),
        vec![&id(RT_STRING), &id(RT_VERSION), &id(RT_MANIFEST)]
    );
}

#[test]
fn an_image_with_no_resource_directory_reads_as_empty() {
    let image = PeImage::load(&Fixture::x64().section(Section::text(code())).build()).unwrap();
    assert_eq!(read_pe_resources(&image).unwrap(), Vec::new());
}

#[test]
fn a_string_named_type_and_name_are_found_by_an_upper_cased_request_and_a_hash_string_is_an_id() {
    let resources = vec![
        Resource::new(
            ResName::Name("CUSTOM"),
            ResName::Name("HELLO"),
            LANG_ENGLISH_US,
            b"named",
        ),
        Resource::new(
            ResName::Name("CUSTOM"),
            ResName::Id(5),
            LANG_ENGLISH_US,
            b"numbered",
        ),
        // Stored in mixed case, as no resource compiler stores a name and as
        // the host finds under no spelling.
        Resource::new(
            ResName::Name("Mixed"),
            ResName::Id(1),
            LANG_ENGLISH_US,
            b"unreachable",
        ),
    ];
    let blob = build_resource_blob(RSRC_RVA, &resources);
    let image = PeImage::load(&image_with(&blob)).unwrap();
    let read = read_pe_resources(&image).unwrap();
    // Named types sort before id types, and "CUSTOM" before "Mixed".
    assert_eq!(read[0].kind, name("CUSTOM"), "the name is read as spelled");
    assert_eq!(read[0].name, name("HELLO"));
    assert_eq!(read[1].name, id(5));
    assert_eq!(read[2].kind, name("Mixed"));

    let found = find_resource(&read, &name("Custom"), &name("hello"), None)
        .expect("the request is upper-cased and compared with the stored name");
    assert_eq!(found.entry_rva, blob.placed[0].0);
    assert_eq!(
        find_resource(&read, &name("Custom"), &name("Hello2"), None),
        None
    );
    assert_eq!(
        find_resource(&read, &name("CUSTOM"), &id(5), None).map(|found| found.entry_rva),
        Some(blob.placed[1].0)
    );
    // `"#5"` from a guest is the id 5, not a name.
    assert_eq!(
        find_resource(
            &read,
            &name("Custom"),
            &ResourceId::from_guest_string("#5"),
            None
        )
        .map(|found| found.entry_rva),
        Some(blob.placed[1].0)
    );
    assert_eq!(
        lookup_resource(
            &read,
            &name("Custom"),
            &name("#5"),
            None,
            rdex::pe_resources::EMULATED_RESOURCE_LANGUAGES
        ),
        Err(ResourceMiss::Name),
        "a literal \"#5\" name is a string the directory does not have"
    );
    // The mixed-case type: there, read, and found by nothing — as measured.
    for asked in ["Mixed", "MIXED", "mixed"] {
        assert_eq!(
            lookup_resource(
                &read,
                &name(asked),
                &id(1),
                None,
                rdex::pe_resources::EMULATED_RESOURCE_LANGUAGES
            ),
            Err(ResourceMiss::Type),
            "{asked}: a name stored in mixed case is unreachable on Windows"
        );
    }
}

#[test]
fn a_name_in_two_languages_is_chosen_by_the_measured_fallback() {
    let resources = vec![
        Resource::new(
            ResName::Id(RT_VERSION),
            ResName::Id(1),
            LANG_GERMAN,
            b"deutsch",
        ),
        Resource::new(
            ResName::Id(RT_VERSION),
            ResName::Id(1),
            LANG_ENGLISH_US,
            b"english",
        ),
    ];
    let blob = build_resource_blob(RSRC_RVA, &resources);
    let image = PeImage::load(&image_with(&blob)).unwrap();
    let read = read_pe_resources(&image).unwrap();
    let (german, english) = (blob.placed[0].0, blob.placed[1].0);
    let pick = |language: Option<u16>| {
        find_resource(&read, &id(RT_VERSION), &id(1), language).map(|found| found.entry_rva)
    };
    // The emulated thread is en-US.
    assert_eq!(pick(None), Some(english));
    assert_eq!(pick(Some(0)), Some(english));
    assert_eq!(pick(Some(0x0400)), Some(english));
    assert_eq!(pick(Some(LANG_GERMAN)), Some(german));
    assert_eq!(pick(Some(LANG_ENGLISH_US)), Some(english));
    // en-GB: exact absent, English-neutral absent, neutral absent — and an
    // explicit language never falls further, en-US present or not.
    assert_eq!(pick(Some(0x0809)), None);
    assert_eq!(pick(Some(LANG_SWISS_GERMAN)), None);
    assert_eq!(
        lookup_resource(
            &read,
            &id(RT_VERSION),
            &id(1),
            Some(LANG_SWISS_GERMAN),
            rdex::pe_resources::EMULATED_RESOURCE_LANGUAGES
        ),
        Err(ResourceMiss::Language)
    );

    // A German thread on a German machine gets German for the request that
    // names no language, and English when it names English.
    let german_machine = ResourceLanguages {
        thread: LANG_GERMAN,
        user: LANG_GERMAN,
    };
    let pick_on = |language: Option<u16>| {
        lookup_resource(&read, &id(RT_VERSION), &id(1), language, german_machine)
            .map(|found| found.entry_rva)
    };
    assert_eq!(pick_on(None), Ok(german));
    assert_eq!(pick_on(Some(0x0400)), Ok(german));
    assert_eq!(pick_on(Some(LANG_ENGLISH_US)), Ok(english));
    // A Swiss-German thread: de-CH absent, German-neutral absent, then the
    // user's de-DE.
    assert_eq!(
        lookup_resource(
            &read,
            &id(RT_VERSION),
            &id(1),
            None,
            ResourceLanguages {
                thread: LANG_SWISS_GERMAN,
                user: LANG_GERMAN,
            }
        )
        .map(|found| found.entry_rva),
        Ok(german)
    );
    // A Russian thread on a Russian machine: neither present, so en-US.
    assert_eq!(
        lookup_resource(
            &read,
            &id(RT_VERSION),
            &id(1),
            None,
            ResourceLanguages {
                thread: 0x0419,
                user: 0x0419,
            }
        )
        .map(|found| found.entry_rva),
        Ok(english)
    );
}

/// The neutral entry, which the two requests that name no particular
/// language treat differently: `FindResourceW`'s request (0) takes it
/// **before** the thread's language, `SUBLANG_DEFAULT` (0x0400) only after
/// every language it names — and an explicit language reaches it last.
#[test]
fn a_name_in_three_languages_with_a_neutral_entry_is_chosen_by_the_measured_fallback() {
    let resources = vec![
        Resource::new(ResName::Id(RT_VERSION), ResName::Id(1), 0, b"neutral"),
        Resource::new(
            ResName::Id(RT_VERSION),
            ResName::Id(1),
            LANG_GERMAN,
            b"deutsch",
        ),
        Resource::new(
            ResName::Id(RT_VERSION),
            ResName::Id(1),
            LANG_ENGLISH_US,
            b"english",
        ),
    ];
    let blob = build_resource_blob(RSRC_RVA, &resources);
    let image = PeImage::load(&image_with(&blob)).unwrap();
    let read = read_pe_resources(&image).unwrap();
    let (neutral, german, english) = (blob.placed[0].0, blob.placed[1].0, blob.placed[2].0);
    let pick = |language: Option<u16>| {
        find_resource(&read, &id(RT_VERSION), &id(1), language).map(|found| found.entry_rva)
    };
    assert_eq!(pick(None), Some(neutral), "FindResourceW: neutral first");
    assert_eq!(pick(Some(0)), Some(neutral));
    assert_eq!(
        pick(Some(0x0400)),
        Some(english),
        "SUBLANG_DEFAULT: the thread's en-US before neutral"
    );
    assert_eq!(pick(Some(0x0800)), Some(english));
    assert_eq!(pick(Some(LANG_GERMAN)), Some(german));
    assert_eq!(
        pick(Some(LANG_SWISS_GERMAN)),
        Some(neutral),
        "de-CH: exact absent, German-neutral absent, then neutral"
    );
    assert_eq!(pick(Some(0x0809)), Some(neutral), "en-GB the same way");
    // A German thread: SUBLANG_DEFAULT is German; the plain request is still
    // neutral first.
    let german_machine = ResourceLanguages {
        thread: LANG_GERMAN,
        user: LANG_GERMAN,
    };
    let pick_on = |language: Option<u16>| {
        lookup_resource(&read, &id(RT_VERSION), &id(1), language, german_machine)
            .map(|found| found.entry_rva)
    };
    assert_eq!(pick_on(None), Ok(neutral));
    assert_eq!(pick_on(Some(0x0400)), Ok(german));
}

#[test]
fn a_subdirectory_that_is_its_own_ancestor_is_refused_naming_the_offset() {
    let blob = build_resource_blob(RSRC_RVA, &three_ids()).with_first_type_looping_to_the_root();
    let image = PeImage::load(&image_with(&blob)).unwrap();
    let error = read_pe_resources(&image)
        .expect_err("the first type's subdirectory is the root, which is a loop")
        .to_string();
    assert!(
        error.contains("loops")
            && error.contains("offset 0x0")
            && error.contains(&format!("RVA {RSRC_RVA:#x}")),
        "the refusal must say the tree loops and name the offset reached twice, but said: {error}"
    );
}

#[test]
fn an_entry_past_the_directory_is_refused_naming_the_size() {
    let blob =
        build_resource_blob(RSRC_RVA, &three_ids()).with_first_type_pointing_past_the_directory();
    let image = PeImage::load(&image_with(&blob)).unwrap();
    let error = read_pe_resources(&image)
        .expect_err("the first type's subdirectory is past the declared size")
        .to_string();
    let past = blob.directory_size + 0x10;
    assert!(
        error.contains("past its declared size")
            && error.contains(&format!("offset {past:#x}"))
            && error.contains(&format!("{:#x}", blob.directory_size)),
        "the refusal must name the offset and the declared size, but said: {error}"
    );
}

/// A well-formed tree whose first data entry points its bytes eight bytes
/// short of the end of the image with a longer size: the entry is inside the
/// directory, the data is not inside the image.
fn blob_with_data_past_the_image() -> ResourceBlob {
    let blob = build_resource_blob(RSRC_RVA, &three_ids());
    assert!(
        three_ids()[0].data.len() > 8,
        "the first resource must be longer than the eight bytes left in the image for this to run past it"
    );
    blob.with_data_of(0, SIZE_OF_IMAGE - 8)
}

#[test]
fn a_data_entry_whose_bytes_run_past_the_image_is_refused_naming_the_rva_size_and_image() {
    let blob = blob_with_data_past_the_image();
    let image = PeImage::load(&image_with(&blob)).unwrap();
    let size = three_ids()[0].data.len();
    let error = read_pe_resources(&image)
        .expect_err("the first entry's data ends past the image")
        .to_string();
    assert!(
        error.contains("runs past the mapped image")
            && error.contains(&format!(
                "{size} bytes of data at RVA {:#x}",
                SIZE_OF_IMAGE - 8
            ))
            && error.contains(&format!("({} bytes)", image.image().len()))
            && error.contains(&format!("at RVA {:#x}", blob.placed[0].0)),
        "the refusal must name the entry, the data RVA, the size and the image length, but said: {error}"
    );
}

#[test]
fn a_fourth_level_is_refused_naming_the_entry() {
    let resources = vec![Resource::new(
        ResName::Id(RT_VERSION),
        ResName::Id(1),
        LANG_ENGLISH_US,
        b"v",
    )];
    let mut blob = build_resource_blob(RSRC_RVA, &resources);
    // One type, one name: the root is 24 bytes at 0, the type directory 24
    // bytes at 24, the name directory at 48 with its single entry at 64;
    // that entry's OffsetToData is at 68. Setting its high bit turns the
    // data entry it names into a subdirectory — a fourth level.
    let offset_to_data = u32::from_le_bytes(blob.bytes[68..72].try_into().unwrap());
    assert_eq!(
        offset_to_data & 0x8000_0000,
        0,
        "the fixture's leaf is a data entry"
    );
    blob.bytes[68..72].copy_from_slice(&(offset_to_data | 0x8000_0000).to_le_bytes());
    let image = PeImage::load(&image_with(&blob)).unwrap();
    let error = read_pe_resources(&image)
        .expect_err("a subdirectory at the language level is a fourth level")
        .to_string();
    assert!(
        error.contains("below the language level") && error.contains("offset 0x40"),
        "the refusal must name the level and the entry, but said: {error}"
    );
}

// ---------------------------------------------------------------------------
// The shims, on the fixture as a process
// ---------------------------------------------------------------------------

/// Where the forwarding thunk is mapped: a page above the fixture's image.
const CODE: u64 = PREFERRED_BASE_64 + 0x10_0000;
/// A page for the strings a guest passes by pointer.
const DATA: u64 = CODE + 0x1000;

struct Guest {
    executor: FunctionExecutor<'static>,
    base: u64,
}

fn guest_of(file: Vec<u8>) -> Guest {
    let process: &'static PeProcess = Box::leak(Box::new(
        PeProcess::from_bytes("fixture.dll", &file).unwrap(),
    ));
    let mut executor = FunctionExecutor::new(process).unwrap();
    executor.install_windows_environment().unwrap();
    let memory = &mut executor.vm_context.engine.memory;
    memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    Guest {
        executor,
        base: process.base(),
    }
}

fn assemble(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut assembler = CodeAssembler::new(64).unwrap();
    build(&mut assembler).unwrap();
    assembler.assemble(CODE).unwrap()
}

impl Guest {
    fn call(&mut self, api: &str, args: Vec<ArgumentType>) -> Result<u64> {
        let target = self
            .executor
            .windows_environment()
            .unwrap()
            .trampoline(api)
            .unwrap_or_else(|| panic!("`{api}` should be registered by default"));
        let body = assemble(|a| {
            a.sub(rsp, 0x28)?;
            a.mov(rax, target)?;
            a.call(rax)?;
            a.add(rsp, 0x28)?;
            a.ret()
        });
        self.executor.vm_context.engine.memory.write(CODE, &body)?;
        self.executor.execute_function(CODE, args)?;
        Ok(self.executor.get_return_value())
    }

    fn write_wide(&mut self, address: u64, text: &str) {
        let mut bytes = Vec::new();
        for unit in text.encode_utf16().chain(std::iter::once(0)) {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        self.executor
            .vm_context
            .engine
            .memory
            .write(address, &bytes)
            .unwrap();
    }

    fn last_error(&mut self) -> u32 {
        let state = self.executor.windows_environment().unwrap().state();
        let at = state.teb_layout.last_error(state.teb);
        self.executor.vm_context.engine.memory.read_u32(at).unwrap()
    }
}

fn pointer(value: u64) -> ArgumentType {
    ArgumentType::Pointer(value)
}

#[test]
fn the_shims_answer_from_the_fixtures_tree_with_the_entry_address_as_the_hrsrc() {
    let resources = three_ids();
    let blob = build_resource_blob(RSRC_RVA, &resources);
    let mut guest = guest_of(image_with(&blob));
    let base = guest.base;
    let (entry_rva, data_rva) = blob.placed[0];

    let hrsrc = guest
        .call(
            "FindResourceW",
            vec![pointer(0), pointer(1), pointer(u64::from(RT_VERSION))],
        )
        .unwrap();
    assert_eq!(
        hrsrc,
        base + u64::from(entry_rva),
        "HRSRC is the guest address of the IMAGE_RESOURCE_DATA_ENTRY"
    );
    // `hModule` as the base, not NULL, and the Ex form with the type first.
    assert_eq!(
        guest
            .call(
                "FindResourceExW",
                vec![
                    pointer(base),
                    pointer(u64::from(RT_VERSION)),
                    pointer(1),
                    pointer(u64::from(LANG_ENGLISH_US)),
                ],
            )
            .unwrap(),
        hrsrc
    );
    // The ANSI forms with string ids.
    guest
        .executor
        .vm_context
        .engine
        .memory
        .write(DATA, b"#1\0")
        .unwrap();
    guest
        .executor
        .vm_context
        .engine
        .memory
        .write(DATA + 0x100, b"#16\0")
        .unwrap();
    assert_eq!(
        guest
            .call(
                "FindResourceA",
                vec![pointer(0), pointer(DATA), pointer(DATA + 0x100)],
            )
            .unwrap(),
        hrsrc
    );
    assert_eq!(
        guest
            .call(
                "FindResourceExA",
                vec![pointer(0), pointer(DATA + 0x100), pointer(DATA), pointer(0)],
            )
            .unwrap(),
        hrsrc
    );

    let size = guest
        .call("SizeofResource", vec![pointer(base), pointer(hrsrc)])
        .unwrap();
    assert_eq!(size, resources[0].data.len() as u64);
    let hglobal = guest
        .call("LoadResource", vec![pointer(base), pointer(hrsrc)])
        .unwrap();
    assert_eq!(hglobal, base + u64::from(data_rva));
    let locked = guest.call("LockResource", vec![pointer(hglobal)]).unwrap();
    assert_eq!(locked, hglobal, "LockResource returns its argument");
    let mut bytes = vec![0u8; size as usize];
    guest
        .executor
        .vm_context
        .engine
        .memory
        .read(locked, &mut bytes)
        .unwrap();
    assert_eq!(bytes, resources[0].data);
    assert_eq!(
        guest.call("FreeResource", vec![pointer(hglobal)]).unwrap(),
        0
    );
    // A NULL hModule to LoadResource means the process's own image.
    assert_eq!(
        guest
            .call("LoadResource", vec![pointer(0), pointer(hrsrc)])
            .unwrap(),
        hglobal
    );
}

#[test]
fn the_shims_report_each_miss_with_the_hosts_error_code() {
    let blob = build_resource_blob(RSRC_RVA, &three_ids());
    let mut guest = guest_of(image_with(&blob));
    let miss = |guest: &mut Guest, name: u64, kind: u64| {
        let result = guest
            .call(
                "FindResourceW",
                vec![pointer(0), pointer(name), pointer(kind)],
            )
            .unwrap();
        (result, guest.last_error())
    };
    assert_eq!(miss(&mut guest, 1, 17), (0, 1813), "no such type");
    assert_eq!(
        miss(&mut guest, 2, u64::from(RT_VERSION)),
        (0, 1814),
        "no such name"
    );
    let result = guest
        .call(
            "FindResourceExW",
            vec![
                pointer(0),
                pointer(u64::from(RT_VERSION)),
                pointer(1),
                pointer(u64::from(LANG_GERMAN)),
            ],
        )
        .unwrap();
    assert_eq!((result, guest.last_error()), (0, 1815), "no such language");
    guest.write_wide(DATA, "NoSuchName");
    assert_eq!(
        miss(&mut guest, DATA, u64::from(RT_VERSION)),
        (0, 1814),
        "a string name the type does not have"
    );
    assert_eq!(
        guest
            .call("SizeofResource", vec![pointer(0), pointer(0)])
            .unwrap(),
        0
    );
    assert_eq!(guest.last_error(), 87);
    assert_eq!(
        guest
            .call("LoadResource", vec![pointer(0), pointer(0)])
            .unwrap(),
        0
    );
    assert_eq!(guest.last_error(), 87);
    assert_eq!(guest.call("LockResource", vec![pointer(0)]).unwrap(), 0);

    // No resource directory at all.
    let mut bare = guest_of(Fixture::x64().section(Section::text(code())).build());
    assert_eq!(miss(&mut bare, 1, u64::from(RT_VERSION)), (0, 1812));
}

#[test]
fn the_shims_refuse_a_module_that_is_not_a_pe_image_and_an_hrsrc_from_elsewhere() {
    let blob = build_resource_blob(RSRC_RVA, &three_ids());
    let mut guest = guest_of(image_with(&blob));
    let base = guest.base;
    let hrsrc = guest
        .call(
            "FindResourceW",
            vec![pointer(0), pointer(1), pointer(u64::from(RT_VERSION))],
        )
        .unwrap();

    let error = guest
        .call(
            "FindResourceW",
            vec![pointer(DATA), pointer(1), pointer(u64::from(RT_VERSION))],
        )
        .expect_err("a mapped page that is not a PE image is not a module")
        .to_string();
    assert!(
        error.contains("FindResourceW")
            && error.contains("MZ")
            && error.contains(&format!("{DATA:#x}")),
        "the refusal must name the API and the handle, but said: {error}"
    );

    // An HRSRC that is not inside the module LoadResource is told about:
    // one whose address is a page of the fixture's own scratch data.
    let error = guest
        .call("LoadResource", vec![pointer(base), pointer(DATA)])
        .expect_err("an HRSRC outside the module would produce a pointer into the wrong image")
        .to_string();
    assert!(
        error.contains("LoadResource")
            && error.contains(&format!("{DATA:#x}"))
            && error.contains(&format!("{base:#x}")),
        "the refusal must name the HRSRC and the module, but said: {error}"
    );
    // And the genuine one still loads after the refusals.
    assert_eq!(
        guest
            .call("LoadResource", vec![pointer(base), pointer(hrsrc)])
            .unwrap(),
        base + u64::from(blob.placed[0].1)
    );
}

#[test]
fn a_looping_directory_fails_the_run_naming_the_offset() {
    let blob = build_resource_blob(RSRC_RVA, &three_ids()).with_first_type_looping_to_the_root();
    let mut guest = guest_of(image_with(&blob));
    let error = guest
        .call(
            "FindResourceW",
            vec![pointer(0), pointer(1), pointer(u64::from(RT_VERSION))],
        )
        .expect_err("a looping tree cannot be walked")
        .to_string();
    assert!(
        error.contains("loops") && error.contains(&format!("RVA {RSRC_RVA:#x}")),
        "the failure must carry the walker's message, but said: {error}"
    );
}

#[test]
fn load_resource_refuses_a_data_entry_whose_bytes_run_past_the_module() {
    let blob = blob_with_data_past_the_image();
    let mut guest = guest_of(image_with(&blob));
    let base = guest.base;
    // FindResource answers, as Windows' does: the entry is in the tree.
    let hrsrc = guest
        .call(
            "FindResourceW",
            vec![pointer(0), pointer(1), pointer(u64::from(RT_VERSION))],
        )
        .unwrap();
    assert_eq!(hrsrc, base + u64::from(blob.placed[0].0));
    let size = three_ids()[0].data.len();
    let error = guest
        .call("LoadResource", vec![pointer(base), pointer(hrsrc)])
        .expect_err("the data ends past SizeOfImage")
        .to_string();
    assert!(
        error.contains("LoadResource")
            && error.contains(&format!(
                "{size} bytes of data at RVA {:#x}",
                SIZE_OF_IMAGE - 8
            ))
            && error.contains(&format!("SizeOfImage {SIZE_OF_IMAGE:#x}"))
            && error.contains(&format!("HRSRC {hrsrc:#x}")),
        "the refusal must name the HRSRC, the data RVA, the size and SizeOfImage, but said: {error}"
    );
    // A well-formed sibling in the same tree still loads.
    let manifest = guest
        .call(
            "FindResourceW",
            vec![pointer(0), pointer(2), pointer(u64::from(RT_MANIFEST))],
        )
        .unwrap();
    assert_eq!(
        guest
            .call("LoadResource", vec![pointer(base), pointer(manifest)])
            .unwrap(),
        base + u64::from(blob.placed[1].1)
    );
}

// ---------------------------------------------------------------------------
// The shims on a 32-bit image: the PE32 optional header is a different shape
// ---------------------------------------------------------------------------

/// Where the 32-bit guest's body is mapped: inside the 32-bit address space,
/// below the fixture's image at `PREFERRED_BASE_32` and clear of every band
/// the 32-bit layout reserves above `0x7000_0000`.
const CODE32: u64 = 0x0060_0000;

struct Guest32 {
    executor: FunctionExecutor<'static>,
    base: u64,
}

fn guest32_of(file: Vec<u8>) -> Guest32 {
    let process: &'static PeProcess = Box::leak(Box::new(
        PeProcess::from_bytes("fixture32.dll", &file).unwrap(),
    ));
    assert_eq!(
        process.get_architecture(),
        rdex::ProcessArchitecture::X86,
        "a machine 0x14c image is a 32-bit process"
    );
    let mut executor = FunctionExecutor::new(process).unwrap();
    executor.install_windows_environment().unwrap();
    executor
        .vm_context
        .engine
        .memory
        .map(CODE32, 0x1000, Permission::ALL)
        .unwrap();
    Guest32 {
        executor,
        base: process.base(),
    }
}

impl Guest32 {
    /// Push `args` right to left as a 32-bit caller does, `call` the API's
    /// trampoline, and hand back EAX.
    fn call(&mut self, api: &str, args: &[u32]) -> Result<u32> {
        let target = self
            .executor
            .windows_environment()
            .unwrap()
            .trampoline(api)
            .unwrap_or_else(|| panic!("`{api}` should be registered by default"));
        let mut assembler = CodeAssembler::new(32).unwrap();
        for &argument in args.iter().rev() {
            assembler.push(argument as i32).unwrap();
        }
        assembler.call(target).unwrap();
        assembler.ret().unwrap();
        let body = assembler.assemble(CODE32).unwrap();
        self.executor
            .vm_context
            .engine
            .memory
            .write(CODE32, &body)?;
        let outcome = self.executor.execute_win32_function(
            CODE32,
            rdex::win32_call::Abi::Cdecl32,
            vec![],
            rdex::ReturnKind::InRegister,
        )?;
        Ok(outcome.eax)
    }
}

/// The same walk as the x64 case, on a PE32 image, where `NumberOfRvaAndSizes`
/// and the data directories sit sixteen bytes earlier in the optional header
/// than in a PE32+ one. A reader that used the PE32+ offsets on this image
/// takes the words after the real directory count for the count and the
/// directory slot, and finds no resource directory — or one that is not there.
#[test]
fn the_shims_walk_the_tree_of_a_32_bit_image_through_its_pe32_header() {
    let resources = three_ids();
    let blob = build_resource_blob(RSRC_RVA, &resources);
    let file = Fixture::x86()
        .section(Section::text(code()))
        .resources(&blob)
        .build();
    let mut guest = guest32_of(file);
    let base = u32::try_from(guest.base).expect("a 32-bit image base fits in 32 bits");
    let (entry_rva, data_rva) = blob.placed[0];

    let hrsrc = guest
        .call("FindResourceW", &[0, 1, u32::from(RT_VERSION)])
        .unwrap();
    assert_eq!(
        hrsrc,
        base + entry_rva,
        "HRSRC is the guest address of the IMAGE_RESOURCE_DATA_ENTRY, in a 32-bit guest too"
    );
    assert_eq!(
        guest
            .call(
                "FindResourceExW",
                &[base, u32::from(RT_VERSION), 1, u32::from(LANG_ENGLISH_US)],
            )
            .unwrap(),
        hrsrc
    );
    let size = guest.call("SizeofResource", &[base, hrsrc]).unwrap();
    assert_eq!(size as usize, resources[0].data.len());
    let hglobal = guest.call("LoadResource", &[base, hrsrc]).unwrap();
    assert_eq!(hglobal, base + data_rva);
    let locked = guest.call("LockResource", &[hglobal]).unwrap();
    assert_eq!(locked, hglobal);
    let mut bytes = vec![0u8; size as usize];
    guest
        .executor
        .vm_context
        .engine
        .memory
        .read(u64::from(locked), &mut bytes)
        .unwrap();
    assert_eq!(bytes, resources[0].data);
    assert_eq!(guest.call("FreeResource", &[hglobal]).unwrap(), 0);
    // A miss carries the host's code through the 32-bit TEB's LastErrorValue.
    assert_eq!(
        guest
            .call("FindResourceW", &[0, 1, u32::from(RT_MANIFEST)])
            .unwrap(),
        0
    );
    let state = guest.executor.windows_environment().unwrap().state();
    let at = state.teb_layout.last_error(state.teb);
    assert_eq!(
        guest
            .executor
            .vm_context
            .engine
            .memory
            .read_u32(at)
            .unwrap(),
        1814
    );
}
