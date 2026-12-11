//! The ceilings registry: every `MAX_*` this crate holds a reader to, in one
//! place, each with the reason it has the value it has and the reader that
//! enforces it.
//!
//! # Why a registry and not a constant beside each reader
//!
//! Wave 6, audit decision D7. A number read from a file or from guest memory
//! is never an allocation size in this crate: each reader names its cap and
//! refuses by name above it (item 25 of the consumer's request list). Until
//! this module the caps were scattered — nineteen `MAX_*` across twelve files,
//! `pe_image.rs` to `winapi/crt.rs` — and a ceilings census (Task 9)
//! that wants to refuse a reader naming none has to be able to enumerate them.
//! So they live here, and a unit test below walks `rdex/src` and refuses a
//! `const MAX_*` declared anywhere else: the registry is complete by
//! construction, not by memory.
//!
//! Every constant is re-exported from the path it had before this module
//! existed (`rdex::pe_image::MAX_IMAGE_SIZE`, `rdex::MAX_EXPORT_ENTRIES`, …),
//! so no caller moves. VectRE imports none of them (grep on 2026-09-18); the
//! old paths are kept anyway, because a path that once worked and stops is
//! the shape of change this crate has promised not to make.
//!
//! # What a ceiling is, and what it is not
//!
//! A ceiling bounds what a reader will *allocate or walk*; it is not a claim
//! that a legitimate image never exceeds it. Every value below is set well
//! above the largest real instance the oracles have seen, and each doc line
//! names that instance, so a legitimate image that outgrows a cap is
//! diagnosed in one line — the refusal names the constant and the number —
//! rather than by an allocator abort. The two `MAX_USER_ADDRESS_*` constants
//! are the exception: they are architectural bounds on an address, not
//! allocation caps, and are here because the registry's rule is "every
//! `MAX_*`", not "every allocation cap" — a rule with an exception list is a
//! rule the next reader has to remember.
//!
//! Two limits a guest can observe are **not** here, because they are
//! Windows facts copied from the host, not ceilings on what a reader
//! allocates, and each lives beside its handler (task H2-D):
//!
//! - Not an allocation cap: the process handle table's live-handle limit,
//!   [`PROCESS_HANDLE_TABLE_ENTRIES`](crate::winapi::object::PROCESS_HANDLE_TABLE_ENTRIES), in `winapi/object.rs`.
//! - Not an allocation cap: the per-process ETW registration pool,
//!   [`ETW_REGISTRATIONS_PER_PROCESS`](crate::winapi::etw::ETW_REGISTRATIONS_PER_PROCESS), in `winapi/etw.rs`.

/// The largest `SizeOfImage` [`PeImage::load`](crate::pe_image::PeImage::load)
/// will allocate for: 1 GiB.
///
/// A PE's `SizeOfImage` is a `u32` the file chooses, and allocating it before
/// checking anything is how a 4 GiB `Vec` gets requested by a 2 KiB file. The
/// cap is generous — the largest image in `remu64-coverage`'s sample is
/// `mshtml.dll` at about 25 MiB — and the refusal names the number.
///
/// Enforced by `pe_image.rs` (`PeImage::load_at`).
pub const MAX_IMAGE_SIZE: u64 = 1 << 30;

/// The largest exception directory either reader will read: 16 MiB, which
/// is 1,398,101 `RUNTIME_FUNCTION`s. The memory reader's alone until task
/// ARCH-AUDIT-3a (E1); both doors since they are one body.
///
/// `SizeOfImage` bounds the directory to the image, and [`MAX_IMAGE_SIZE`]
/// bounds the image to 1 GiB — which is still a 1 GiB `vec!` for a directory
/// that fills a hostile image. The largest table in the four-module oracle
/// sample (`esent.dll`) is under 200 KiB.
///
/// Enforced by `pe_exception.rs` (`read_table`, the body of
/// `read_pe_exception_directory` and `read_pe_exception_directory_from_memory`).
pub const MAX_EXCEPTION_DIRECTORY_SIZE: u32 = 16 << 20;

/// The most name-table entries either export reader will read: 1,000,000.
///
/// The address table is bounded first by the ordinals — 16-bit, so above
/// 65,536 entries it names ordinals no loader can look up and is refused on
/// that ground, which is below this. This is the bound on the *allocation*
/// for a name table the image size alone would let grow to a quarter of a
/// gigabyte. `ntdll.dll`, the largest of the reference modules, has about
/// 2,500 names; `Engine.dll` has 13,780.
///
/// Enforced by `pe_exports.rs` (`read_pe_exports_with_notes`,
/// `read_pe_exports_from_memory_with_notes`).
pub const MAX_EXPORT_ENTRIES: u32 = 1_000_000;

/// The longest export or forwarder name either export reader will read, in
/// bytes, NUL excluded: 4096.
///
/// The longest in the four reference DLLs is under 80 and `Engine.dll`'s
/// longest is 194; a hostile image's name that never ends is refused at this
/// many bytes naming the RVA rather than read to the end of the image.
///
/// Enforced by `pe_exports.rs` (the C-string reader both export readers
/// share).
pub const MAX_EXPORT_NAME_LENGTH: usize = 4096;

/// The most relocation blocks the walk will read before calling the table
/// malformed: `1 << 20`.
///
/// A block covers a 4 KiB page, so this many blocks is a 4 GiB image; the
/// corpus oracle (`tests/loader_parity_oracle.rs`) records the largest count
/// it saw.
///
/// Enforced by `pe_relocations.rs` (`relocation_blocks_of`).
pub const MAX_RELOCATION_BLOCKS: u32 = 1 << 20;

/// The most `IMAGE_DEBUG_DIRECTORY` entries the debug-directory reader will
/// read: 64.
///
/// A modern linker emits between two and seven (`CODEVIEW`, `VC_FEATURE`,
/// `POGO`, `ILTCG`, `MPX`, `REPRO`, `EX_DLLCHARACTERISTICS`); the four
/// reference DLLs carry at most six. A directory declaring more is refused
/// naming the count.
///
/// Enforced by `pe_debug.rs` (`read_pe_debug_directory`,
/// `read_pe_debug_directory_from_memory`).
pub const MAX_DEBUG_ENTRIES: usize = 64;

/// The largest debug payload the debug-directory reader will allocate for:
/// 64 KiB.
///
/// An `RSDS` record is 24 bytes and a path; a POGO table is one line per
/// section. A payload declaring more is refused naming the size and the
/// entry.
///
/// Enforced by `pe_debug.rs` (both debug-directory readers).
pub const MAX_DEBUG_PAYLOAD_SIZE: u32 = 64 * 1024;

/// The most TLS callbacks [`PeImage::tls_directory`](crate::pe_image::PeImage::tls_directory)
/// will walk before calling the array malformed: 4096.
///
/// Real images have one or two; the CRT registers one. The array is
/// NUL-terminated and lives in the image, so without a bound a hostile
/// image whose array never ends is walked to the end of the image. Wave 6
/// task 2 measured the largest real array it met at two (`shlwapi.dll`,
/// `dbghelp.dll`, the `seeds.c` fixture).
///
/// Enforced by `pe_image.rs` (`PeImage::tls_directory`, which
/// [`PeImage::tls_callbacks`](crate::pe_image::PeImage::tls_callbacks) and
/// `pe_seeds.rs` read through).
pub const MAX_TLS_CALLBACKS: usize = 4096;

/// The most truncated sections a lenient load names one entry each in its
/// diagnostics: 16, then one entry counting the rest —
/// [`PeImage::truncated_ranges`](crate::pe_image::PeImage::truncated_ranges)
/// lists every one. An entry is about a kilobyte, and 65,535 sections whose
/// raw data all lie past the end of the file held 70 MB of them (task
/// FUZZ-F1 fix round 2).
///
/// Enforced by `pe_image.rs` (`PeImage::load_with` under
/// `TruncatedFilePolicy::MapWhatIsThere`).
pub const MAX_TRUNCATED_ENTRIES: usize = 16;

/// The most entries any one of the load config's Guard tables — the CFG
/// function table, the EH-continuation table, the address-taken IAT entry
/// table, the long-jump target table — or the PE32 SafeSEH handler table
/// will be read with: 1,000,000.
///
/// A count is a `u64` (`u32` on PE32) the file chooses, and the CFG table
/// of a hostile image would otherwise be an allocation of the file's
/// choosing. The largest real table the wave-6 task-2 oracle walked is
/// `esent.dll`'s 3,392 CFG entries (`ntdll.dll` has 2,197); a million is
/// three orders of magnitude above that — a 5 MB read at the stride every
/// CFG image declares (5) and 19 MB at the widest the flags can name
/// (`0xF` extra bytes, stride 19).
///
/// Enforced by `pe_load_config.rs` (`read_guard_cf_function_table` and its
/// four siblings).
pub const MAX_GUARD_CF_ENTRIES: u64 = 1_000_000;

/// How many chained `UNWIND_INFO`s [`virtual_unwind`](crate::unwind::virtual_unwind)
/// follows before calling the chain a loop: 32.
///
/// Every real chain is one or two long; thirty-two is the same bound the
/// reader's callers in hardening wave 4 settled on for a walk over guest data
/// that could point at itself.
///
/// Enforced by `unwind.rs` (`virtual_unwind`) and, for the static reader,
/// `pe_exception.rs` (`chain_parent`'s callers).
pub const MAX_CHAIN_DEPTH: usize = 32;

/// The most `SCOPE_TABLE_AMD64` records the scope-table reader will read
/// out of a function's handler data: 65,536.
///
/// A scope table's `Count` is a `u32` the image chooses; a real function
/// has a handful of scopes (the `seh.c` fixture's widest has four, and the
/// widest in the four sample DLLs is under a hundred). Above this the
/// reader refuses the table naming the count rather than walking a hostile
/// image's data to its end. Wave 6 task 2's brief named this ceiling
/// `MAX_SCOPE_ENTRIES`; it is the same number for the same table, and one
/// registry line is kept rather than two.
///
/// Enforced by `pe_exception.rs` (`read_scope_table`, which the
/// `__C_specific_handler` shim in `winapi/exceptions.rs` calls since wave 6
/// task 2 — one reader, not two).
pub const MAX_SCOPE_RECORDS: u32 = 0x1_0000;

/// The most bytes a shim will read for a NUL-terminated guest string: 8 KiB.
///
/// `MAX_PATH` is 260 and the widest string a Win32 shim here reads is a
/// module path; a guest string that never terminates is refused at this
/// many bytes rather than read to the end of the mapped region.
///
/// Enforced by `winapi/mod.rs` (the guest C-string and wide-string readers).
pub const MAX_GUEST_STRING_BYTES: usize = 0x2000;

/// How many frames the `RtlUnwindEx` shim and the exception dispatcher walk
/// before calling the walk a loop: 64.
///
/// The deepest chain the SEH oracle's stubs build is three; a guest unwinding
/// through sixty-four frames without meeting its target is a guest whose
/// target frame is not on the stack.
///
/// Enforced by `winapi/unwind.rs` (`RtlUnwindEx`) and `winapi/exceptions.rs`
/// (the dispatcher's frame walk).
pub const MAX_UNWIND_FRAMES: usize = 64;

/// The most `EXCEPTION_REGISTRATION_RECORD`s the 32-bit dispatcher walks
/// through the `FS:[0]` chain before calling it a loop the cycle check did
/// not catch: 4096.
///
/// A chain of distinct records the guest never links to the end; a frame per
/// `__try` at a realistic depth is a few dozen.
///
/// Enforced by `winapi/exceptions.rs` (the `FS:[0]` chain walker).
pub const MAX_CHAIN_RECORDS: usize = 4096;

/// How deep guest calls nest inside the dispatcher before the recursion is
/// called a loop: 16.
///
/// A vectored handler that faults is dispatched to itself again, one depth
/// deeper each time, sixteen times, and the seventeenth call is the refusal.
/// The realistic depth of a `__try` inside a filter inside a handler is four.
///
/// Enforced by `winapi/exceptions.rs` (nested guest calls).
pub const MAX_GUEST_CALL_DEPTH: usize = 16;

/// The longest wide string the `wcscmp` shim will walk before deciding
/// neither pointer is a string: 4096 UTF-16 units.
///
/// Generous next to anything a real comparison sees, and small enough that a
/// bad pointer stops rather than walking the address space — the same bound,
/// and the same argument, as the guest string readers'
/// [`MAX_GUEST_STRING_BYTES`]. Left tighter than [`MAX_SCAN_UNITS`] because
/// nothing has hit it and changing a bound nothing has hit is churn.
///
/// Enforced by `winapi/crt.rs` (`wcscmp`).
pub const MAX_WIDE_COMPARE_UNITS: u64 = 0x1000;

/// How far the CRT string shims (`strlen`, `wcslen`, `strncmp`, `memchr`
/// and their siblings) will walk before deciding the pointer they were given
/// is not a string: a mebi-unit.
///
/// Generous next to any string a decryption routine produces and small
/// enough that a runaway pointer stops rather than walking the address space.
///
/// Enforced by `winapi/crt.rs` (every scanning shim).
pub const MAX_SCAN_UNITS: u64 = 0x10_0000;

/// How far the `VirtualQuery` shim will walk looking for the end of a free
/// region: 64 MiB.
///
/// Bounds only the *free* case in practice, because a reservation's own
/// extent bounds the others; see the divergence note at the head of
/// `winapi/virtual_memory.rs`.
///
/// Enforced by `winapi/virtual_memory.rs` (`query`).
pub const MAX_REGION_SCAN_BYTES: u64 = 0x0400_0000;

/// Top of the low canonical half on x86-64 — the highest address a user-mode
/// pointer can hold on the hardware this emulator models.
///
/// **Not an allocation cap**: an architectural bound the
/// [`AddressSpaceLayout`](crate::address_space::AddressSpaceLayout) asserts
/// every band it synthesises sits below. Here because the registry's rule is
/// "every `MAX_*`".
///
/// Enforced by `address_space.rs` (the layout's construction).
pub const MAX_USER_ADDRESS_64: u64 = 0x0000_7FFF_FFFF_FFFF;

/// Highest address a 32-bit pointer can hold at all.
///
/// **Not an allocation cap**: the 32-bit layout is held to
/// [`SHARED_USER_DATA_32`](crate::address_space::SHARED_USER_DATA_32), which
/// is far stricter; this is the constant the *truncation* argument is
/// actually about, and both are asserted.
///
/// Enforced by `address_space.rs` (the layout's construction).
pub const MAX_USER_ADDRESS_32: u64 = 0xFFFF_FFFF;

/// The most `(comp_id, count)` pairs the Rich header reader will decode:
/// 4096.
///
/// A real Rich header has between a handful and a few dozen entries (one
/// per toolset component that contributed objects; `ntdll.dll`'s has 20-odd),
/// and the block is bounded by `e_lfanew` besides. The cap is the
/// allocation bound for a hand-built stub that fills the space between the
/// DOS header and the PE signature with masked pairs.
///
/// Enforced by `pe_rich.rs` (`read_rich_header`).
pub const MAX_RICH_ENTRIES: usize = 4096;

/// The most bytes after the DOS header the Rich header reader will look
/// at for a `Rich` marker: 1 MiB.
///
/// The Microsoft linker writes the block at `0x80`, and `e_lfanew` in a
/// linked image is under `0x200`; a DOS stub that is a whole program is a
/// few KiB. An `e_lfanew` megabytes into a file is a header the loader
/// would map (it only requires the NT headers to fit), so the scan is
/// bounded here rather than refused: past the cap the answer is "no Rich
/// header", which is also what the checksum — a walk over every byte
/// before `DanS` — makes affordable.
///
/// Enforced by `pe_rich.rs` (`read_rich_header`, `rich_hash`).
pub const MAX_RICH_HEADER_SCAN: usize = 1 << 20;

/// The largest dynamic value relocation table the reader will walk:
/// 16 MiB, the same bound as [`MAX_EXCEPTION_DIRECTORY_SIZE`].
///
/// `ntoskrnl.exe`'s — the largest on this host, with the retpoline trio,
/// function overrides and a dozen absolute-symbol tables — is 0xFDF4 bytes
/// (measured 2026-09-19); `kernel32.dll`'s is 0x50. The table's own `Size`
/// is a `u32` and is also held to its section's raw data, so the cap is the
/// allocation bound for a section that is itself huge.
///
/// Enforced by `pe_dvrt.rs` (`read_dynamic_relocation_table`).
pub const MAX_DYNAMIC_RELOCATION_TABLE_SIZE: u32 = 16 << 20;

/// The largest `RT_STRING` block the string-table decoder will read:
/// 2,097,152 bytes, which is the format's own maximum — sixteen strings,
/// each a `u16` length in UTF-16 units followed by at most 65,535 units.
///
/// A block is one resource leaf, so its `Size` is a `u32` from the
/// directory and is already held to the image; the cap is the allocation
/// bound for a leaf that declares a size the format cannot fill. The
/// largest block on this host's System32 samples is under 64 KiB
/// (measured 2026-09-19, `tests/pe_resources_host_oracle.rs`).
///
/// Enforced by `pe_resources.rs` (`decode_string_block`, and so every
/// `string_table*` reader).
pub const MAX_STRING_TABLE_BLOCK_SIZE: u32 = 16 * (2 + 2 * 65_535);

/// The most resource-data bytes [`crate::pe_resources::embedded_images`]
/// will scan in one image: 256 MiB.
///
/// The scan is over every leaf's data — deduplicated by `(rva, size)`, so
/// a leaf shared by several languages is scanned once — and the sum is
/// bounded by the mapped image, itself under [`MAX_IMAGE_SIZE`]; the cap is
/// the bound on the *work*, refused by name before any of it is done. The
/// largest resource section on this host is `shell32.dll.mun`'s at 18 MB.
///
/// Enforced by `pe_resources.rs` (`embedded_images`).
pub const MAX_EMBEDDED_IMAGE_SCAN_BYTES: u64 = 256 << 20;

/// The most embedded images or archives [`crate::pe_resources::embedded_images`]
/// will report: 4,096.
///
/// A resource that is itself an archive of archives, or bytes that happen
/// to spell `PK\x03\x04` every few hundred bytes, is a list with no useful
/// bound; a dropper carries a handful. Above the cap the scan refuses by
/// name rather than returning a prefix.
///
/// Enforced by `pe_resources.rs` (`embedded_images`).
pub const MAX_EMBEDDED_IMAGES: usize = 4096;

/// The most directory entries one walk of a resource tree visits:
/// 1,048,576 (task R40).
///
/// Each entry is eight bytes the directory holds, and a directory is
/// visited once (a second visit is the `PE0292` loop), so the count is
/// already bounded by the directory's size; the cap bounds the *work* of a
/// directory that declares many megabytes of entries, refused as `PE0299`
/// rather than walked or cut short. The most entries on this host's
/// System32 and SysWOW64 are in the host oracle's printout
/// (`tests/pe_resource_facts_host_oracle.rs`), far under the cap.
///
/// Enforced by `pe_resources.rs` (`walk_resource_directory` and every door
/// over it).
pub const MAX_RESOURCE_ENTRIES: u32 = 1 << 20;

/// The most UTF-16 units of type and name strings one walk of a resource
/// tree decodes and hands out, summed over every leaf: 1,048,576 (task R40).
///
/// A leaf carries its type's and its name's string, and one string of up
/// to 65,535 units can be named by every entry of a directory, so the names
/// a walk hands out are not bounded by the directory's size: 16 leaves
/// under one 65,535-unit type name are a million units from a few
/// kilobytes. This cap is that memory and work bound, refused as `PE0299`.
/// The most any image of this host's System32 and SysWOW64 hands out is in
/// the host oracle's printout (`tests/pe_resource_facts_host_oracle.rs`).
///
/// Enforced by `pe_resources.rs` (`walk_resource_directory` and every door
/// over it).
pub const MAX_RESOURCE_NAME_UNITS: u64 = 1 << 20;
/// The most EH states (unwind-map entries) a C++ `FuncInfo` is read with:
/// 65,536.
///
/// `maxState` is a 32-bit count the image chooses (v3) or a varint (v4); a
/// real function has a handful of states — the widest in the four CRT
/// images the oracle loads (`ucrtbase.dll`, `msvcp140.dll`,
/// `vcruntime140.dll`, `vcruntime140_1.dll`) is under a hundred, and the
/// fixtures' widest is 4. Wave 6 task 3.
///
/// Enforced by `pe_cxx_eh.rs` (`read_func_info3`, `read_func_info4`).
pub const MAX_CXX_EH_STATES: u32 = 0x1_0000;

/// The most try blocks a C++ `FuncInfo` is read with: 65,536.
///
/// `nTryBlocks` (v3) / the try-block map's count (v4); the fixtures' widest
/// function has 2, the CRT images' under a hundred. Wave 6 task 3.
///
/// Enforced by `pe_cxx_eh.rs` (`read_func_info3`, `read_func_info4`).
pub const MAX_CXX_EH_TRY_BLOCKS: u32 = 0x1_0000;

/// The most catch handlers one try block is read with: 65,536.
///
/// `nCatches` (v3) / the handler map's count (v4); `rdex_catch_typed` has
/// five, the most any fixture or CRT function shows. Wave 6 task 3.
///
/// Enforced by `pe_cxx_eh.rs` (`read_func_info3`, `read_func_info4`).
pub const MAX_CXX_EH_HANDLERS: u32 = 0x1_0000;

/// The most IP-to-state entries one map is read with: 65,536.
///
/// `nIPMapEntries` (v3) / the map's count (v4, per segment); a function has
/// about as many as it has state changes. Wave 6 task 3.
///
/// Enforced by `pe_cxx_eh.rs` (`read_func_info3`, `read_func_info4`).
pub const MAX_CXX_EH_IP_ENTRIES: u32 = 0x1_0000;

/// The most separated code segments a v4 `FuncInfo` is read with: 65,536.
///
/// The `SepIPtoStateMap4` count under `isSeparated` — one per POGO/BBT
/// contribution of the function, a handful at most. Wave 6 task 3.
///
/// Enforced by `pe_cxx_eh.rs` (`read_func_info4`).
pub const MAX_CXX_EH_SEGMENTS: u32 = 0x1_0000;

/// The most catch handlers **one `FuncInfo` altogether** is read with,
/// across every one of its try blocks: 65,536.
///
/// [`MAX_CXX_EH_HANDLERS`] bounds one try block's array, but every try
/// block may name the **same** `dispHandlerArray`, so a ~1.3 MB pair of
/// tables can ask for `MAX_CXX_EH_TRY_BLOCKS` × `MAX_CXX_EH_HANDLERS` =
/// 4.29 × 10^9 `CatchHandler`s. Unlike every other reader in this crate,
/// the C++ EH readers read a table *per outer entry*, so the per-count
/// ceiling is not the allocation bound and a running total is needed (wave
/// 6 task 3 fix round 1, H2). The widest real function seen by the oracle
/// has five.
///
/// Enforced by `pe_cxx_eh.rs` (`read_func_info3`, `read_func_info4`).
pub const MAX_CXX_EH_HANDLERS_TOTAL: u64 = 0x1_0000;

/// The most IP-to-state entries **one `FuncInfo` altogether** is read with,
/// across every separated segment: 65,536.
///
/// The same shape as [`MAX_CXX_EH_HANDLERS_TOTAL`]: a `SepIPtoStateMap4`
/// may declare [`MAX_CXX_EH_SEGMENTS`] segments and every one of them may
/// name the same `dispOfIPMap`, so a 512 KiB segment table and a 128 KiB IP
/// map can ask for 4.29 × 10^9 `IpToState` values — about 34 GB — out of
/// ~640 KB of file (wave 6 task 3 fix round 1, H2).
///
/// Enforced by `pe_cxx_eh.rs` (`read_func_info4`).
pub const MAX_CXX_EH_IP_ENTRIES_TOTAL: u64 = 0x1_0000;

/// The most bytes of an x86 `__ehhandler$` thunk searched for its `mov eax,
/// imm32; jmp rel32` tail: 64.
///
/// The `/GS` form of the thunk is 24 bytes before the `mov` (measured on
/// `hierarchy.cpp` x86); the search is bounded so a non-thunk is refused
/// after one cache line rather than scanned to the end of the section.
/// Wave 6 task 3.
///
/// Enforced by `pe_cxx_eh.rs` (`x86_eh_thunk`).
pub const MAX_X86_EH_THUNK_BYTES: usize = 64;

/// The most bytes of a handler the shape identifier reads and matches
/// against [`HANDLER_SHAPES`](crate::pe_exception): 128.
///
/// The longest row in that table is 106 bytes (`__GSHandlerCheck_SEH`, the
/// 14.44 layout), and a shape is matched from the handler's first byte, so
/// the read window is the allocation and the walk bound in one. A bound
/// under a name the registry ratchet cannot see is the shape of ceiling
/// this crate has promised not to have (wave 6 task 3 fix round 1, M5 —
/// it was `SHAPE_WINDOW` beside its reader).
///
/// Enforced by `pe_exception.rs` (`identify_handler`, through
/// `read_window`).
pub const MAX_HANDLER_SHAPE_BYTES: usize = 128;

/// The most `__GSHandlerCheck_EH*` wrappers the shape identifier unwraps
/// before giving up: 1.
///
/// `__GSHandlerCheck_EH`/`_EH4` wrap `__CxxFrameHandler3`/`4`, and no CRT
/// wrapper wraps a wrapper — one level is the whole family. Without the
/// bound the identifier recurses through the tail jump of every body it
/// matches, and two `__GSHandlerCheck_EH`-shaped bodies whose tail `rel32`s
/// name each other overflow the stack: an abort, from bytes in a `.text`
/// section (wave 6 task 3 fix round 1, H1).
///
/// Enforced by `pe_exception.rs` (`identify_handler`).
pub const MAX_HANDLER_WRAP_DEPTH: usize = 1;

/// The most `jmp rel32` stubs the handler-shape identifier follows from a
/// handler address before giving up: 2.
///
/// `vcruntime140.dll`'s `__CxxFrameHandler`/`2` are one `E9` to
/// `__CxxFrameHandler3`; `vcruntime140_1.dll`'s own functions name an
/// `E9` stub to its exported `__CxxFrameHandler4`. A chain longer than two
/// is not a CRT shape, and a bound keeps a `jmp` cycle from walking forever.
/// Wave 6 task 3.
///
/// Enforced by `pe_exception.rs` (`identify_handler_by_code`,
/// `resolve_handler_kind`).
pub const MAX_JMP_STUBS: usize = 2;
/// The most `API_SET_NAMESPACE_ENTRY`s the API-set reader will read out of
/// a map: 65,536.
///
/// `Count` is a `u32` the map (a PE section, or a page of guest memory)
/// chooses. This host's `apisetschema.dll` carries 981 entries (measured
/// 2026-09-19, version 6); the ordinal-sized bound is two orders of
/// magnitude above that and refuses by name rather than allocating what a
/// hostile map declares.
///
/// Enforced by `apiset.rs` (`ApiSetMap::from_memory`,
/// `ApiSetMap::from_schema_file`).
pub const MAX_APISET_ENTRIES: u32 = 0x1_0000;

/// The most `API_SET_VALUE_ENTRY`s one API-set entry may name: 64.
///
/// An entry's values are the host DLL and, after it, one alternative per
/// importer that gets a different host; this host's schema has six entries
/// with two values and none with more (measured 2026-09-19). A count above
/// this is refused naming the entry.
///
/// Enforced by `apiset.rs` (both readers, per entry).
pub const MAX_APISET_VALUES: u32 = 64;

/// The largest API-set map the memory reader will read whole: 16 MiB.
///
/// `API_SET_NAMESPACE.Size` is a `u32` read from guest memory; this host's
/// map is 0x29984 bytes (measured 2026-09-19). The bound is what keeps a
/// PEB pointing at garbage from becoming a gigabyte read.
///
/// Enforced by `apiset.rs` (`ApiSetMap::from_memory`).
pub const MAX_APISET_MAP_SIZE: u32 = 16 << 20;

/// How many forwarders `resolve_forwarder` follows before calling the chain
/// a loop: 16.
///
/// Every real chain the wave-6 task-7 oracle measured is one or two hops
/// (`kernel32!HeapAlloc` → `ntdll!RtlAllocateHeap`; `advapi32` → an API-set
/// contract → `kernelbase`); a chain that is sixteen deep and still
/// forwarding is one that points at itself. Counted from zero: the
/// sixteenth hop is followed, the seventeenth is the refusal.
///
/// Enforced by `pe_exports.rs` (`resolve_forwarder`).
pub const MAX_FORWARDER_DEPTH: usize = 16;
/// The most import-address-table slots an import reader will read out of
/// one IAT range or one directory — all of its descriptors' tables
/// together: 1,048,576.
///
/// A slot is a pointer, so this is an 8 MiB read at 64 bits; the largest
/// linker-declared IAT on this host's `System32` is a few thousand slots
/// and `clmods.dll`'s stub IAT is under a hundred. A range declaring more
/// is refused naming the count.
///
/// Enforced by `pe_imports_rebuild.rs` (`rebuild_imports_from_memory`, per
/// range) and, since wave 6 task 11 (GW-1), by `pe_imports.rs`
/// (`read_pe_imports`, `read_pe_delay_imports`) over the whole directory's
/// slots — the reader the symbolizer and the function map read imports
/// through. Since task R2 the same count bounds
/// `read_pe_imports_from_memory` and `read_pe_delay_imports_from_memory`
/// (the one core both backings share), including the slots of a descriptor
/// with no lookup table that the memory reader counts but cannot name — so
/// it is the per-module thunk ceiling of every import reader, and no second
/// one was added.
///
/// **Per directory, not per descriptor** (task ARCH-AUDIT-3c, E3).
/// `rebuild_delay_imports_from_memory` bounded each delay-load descriptor's
/// table by this count alone, so its work was [`MAX_IMPORT_DESCRIPTORS`] ×
/// this: 2,048 descriptors over one table of 1,024 ordinals held 402.9 MB
/// and took 6.1 s (debug build) to answer. It now reads the directory
/// through the import walk, whose count runs over the whole directory, and
/// reads one slot of the IAT per import the walk gave; so its work is
/// linear in this count — the same input is refused at it, 70.3 MB and
/// 0.74 s (`fuzz_regressions::a_delay_directory_of_many_descriptors_over_one_table_is_bounded_per_directory`).
/// The count was kept rather than a second one added: the directory's
/// slots are what the walk already counts, and a real delay-load directory
/// holds a few hundred (14,648 over the 96 coverage samples together).
pub const MAX_IAT_SLOTS: u32 = 1 << 20;

/// The most candidate IAT runs `find_iat_candidates` will report: 65,536.
///
/// A candidate is a run of at least four pointer-sized slots resolving
/// into loaded modules' exports; a real image has one IAT and perhaps a
/// delay-load one per section, and the vtables of a large C++ image add a
/// few hundred. Above this the scan is refused naming the count rather
/// than growing a list the image's contents choose.
///
/// Enforced by `pe_imports_rebuild.rs` (`find_iat_candidates`).
pub const MAX_IAT_CANDIDATES: usize = 0x1_0000;

/// The most import descriptors the delay-load walker will read and the
/// import directory builder will emit: 65,536.
///
/// A descriptor is one library; the widest real image imports from a few
/// hundred. The walker's chain is NUL-terminated inside guest memory, so
/// without a bound a chain that never ends is walked to the end of the
/// image; the builder's bound keeps its descriptor array inside a `u32`
/// RVA by construction.
///
/// Enforced by `pe_imports_rebuild.rs` (`rebuild_delay_imports_from_memory`,
/// `ImportDirectoryBuilder::build`) and, since wave 6 task 11 (GW-1), by
/// `pe_imports.rs` (`read_pe_imports`, `read_pe_delay_imports`). Since task
/// R2 also by `read_pe_imports_from_memory` and
/// `read_pe_delay_imports_from_memory`, the same core. Since task
/// ARCH-AUDIT-3c `rebuild_delay_imports_from_memory` reads its chain
/// through that core too, so one rule holds for all three: a chain of
/// exactly this many descriptors and its terminator is read whole (the
/// rebuild refused it before, counting the terminator as one more).
pub const MAX_IMPORT_DESCRIPTORS: usize = 0x1_0000;

/// The longest library or hint/name string an import reader will read, in
/// bytes, NUL excluded: 4096.
///
/// The same number as [`MAX_EXPORT_NAME_LENGTH`] for the same reason: a
/// string that never ends is refused at this many bytes naming the
/// address rather than read to the end of the mapping.
///
/// Enforced by `pe_imports.rs` since task R2 (`read_pe_imports`,
/// `read_pe_delay_imports` and their `_from_memory` twins — one core, and
/// the file readers, which read names of any length through `object`
/// until then, now refuse the same name for the same reason), and through
/// that core by `pe_imports_rebuild.rs`, whose own C-string reader task
/// ARCH-AUDIT-3c removed (it read past `SizeOfImage` and knew no
/// unterminated string).
pub const MAX_IMPORT_NAME_LENGTH: usize = 4096;

/// The most name bytes one import or delay-load walk copies into what it
/// answers: 64 MiB, 64 bytes for each of the [`MAX_IAT_SLOTS`] slots a
/// directory may hold. Every import holds its own name and its library's name,
/// and every note its library's, so the bytes are counted once per import
/// or note that holds them. They are counted as read from the image: the
/// strings made from them are at most three times as long (UTF-8 repair
/// writes three bytes for a byte it replaces), so one walk's names hold at
/// most 192 MiB.
///
/// The value: a directory whose imports average at most 64 bytes of name
/// and library name, and that has no note, reaches [`MAX_IAT_SLOTS`]
/// first, so this ceiling adds no refusal there; real imports average 45
/// (`kernel32.dll`, below). What it refuses is the long name repeated: past
/// 64 bytes an import, a directory of 4,096-byte names is refused after
/// about 16,000 imports, and a delay-load directory of more than 16,384
/// descriptors left out with 4,096-byte library names (65,536 may be
/// read) is refused with no slot at all.
///
/// [`MAX_IAT_SLOTS`] and [`MAX_IMPORT_NAME_LENGTH`] alone let one walk copy
/// 2^20 × 2 × 4,096 bytes: a 4,096-byte name shared by every slot of an
/// 8 MiB file was 4.3 GB of import list, and `FunctionMap::of` peaked at
/// 8.8 GB on it, 13.1 GB with the long string as the library name (task
/// IMPNAME, from review P3-2 of task X86-RECALL C1e2; the `__imp_` name of
/// each slot is the other copy). Above this the walk is refused naming the
/// ceiling (`PeImportsError::NameBytesAboveCeiling`) before the next copy.
///
/// Measured 2026-10-30 over 7,244 images that load (System32, SysWOW64 and
/// the FuncPEval Chromium builds): the most one import walk copied was
/// 57,864 bytes (`kernel32.dll`, 1,273 imports), one delay-load walk
/// 79,134 (`shell32.dll`, 1,819 imports), so the ceiling is about 850
/// times the largest real walk
/// (`fuzz_regressions::measure_the_import_name_bytes`).
///
/// Enforced by `pe_imports.rs`, in the one core every import reader shares
/// (`read_pe_imports*`, `read_pe_delay_imports*`, their `_from_memory`
/// twins, and the delay-load walk `pe_imports_rebuild.rs` borrows). The
/// count-only walk keeps no name but charges the same lengths at the same
/// points, so both walks give one verdict on every directory, refused with
/// the same text (`pe_imports::tests::the_name_bytes_refusal_names_the_library_bounded_and_escaped`
/// holds both doors to it at the ceiling, `loader_written`'s
/// `count_only_equals_full_on_every_in_tree_pe` below it). So since task
/// IMPNAME a directory above the ceiling fails `loader_written`'s walk as
/// well, and x86 discovery loses what that walk gives it on such an image
/// (the IAT, delay-load handle and load-config ranges, and with them the
/// relocated-pointer source), as the function map had already lost the
/// imports themselves.
///
/// The same ceiling holds the names `pe_imports_rebuild.rs` copies per IAT
/// slot out of the export tables (task IMPNAME2): per slot in a loaded
/// module, its file name and every export name at the slot's address,
/// charged before the copies are made and refused past it
/// (`PeImportsRebuildError::NameBytesAboveCeiling`); its candidate scan
/// copies no name. A delay-load rebuild holds the walk's names and its own,
/// so at most twice the ceiling. Sixteen 4,096-byte names at one address
/// and 16,384 slots naming it were 1,083,362,584 bytes of rebuild before
/// (`fuzz_regressions::many_slots_of_one_long_named_export_are_bounded`).
/// Real exporters, measured 2026-10-30 over 6,273 System32 and SysWOW64
/// DLLs: the most names at one address is 14,692 bytes (146 names,
/// `migcore.dll`), so the ceiling admits at least 4,567 slots even were
/// every slot at that address; real import walks hold at most 1,819
/// imports (`fuzz_regressions::measure_the_rebuild_name_bytes_per_slot`).
///
/// Not covered: the description of a
/// read answered in part with zero fill (a truncated file read leniently),
/// which names the import's library and is kept once per such read: at
/// most one per import the ceiling admitted, so about as many bytes again
/// as the ceiling, and once more where `PE0016` copies it.
pub const MAX_IMPORT_NAME_BYTES: usize = MAX_IAT_SLOTS as usize * 64;
// ---------------------------------------------------------------------------
// Wave 6 task 6: type recovery (`rtti/`). The brief names the first four;
// seat 1's critique (items 51–58) names the rest.
// ---------------------------------------------------------------------------

/// The most class-like type descriptors type recovery will model in one
/// image: 200,000. The largest shipped image the oracle reads
/// (`Windows.UI.Xaml.dll`) has under 500; a hostile image whose every
/// `.?AV` string is a descriptor is refused whole naming the count
/// (`PeRttiError::TooManyClasses`).
///
/// Enforced by `rtti/scan.rs`.
pub const MAX_RTTI_CLASSES: usize = 200_000;

/// The most vtables type recovery will model in one image: 500,000.
///
/// Enforced by `rtti/scan.rs` (`PeRttiError::TooManyVTables`).
pub const MAX_RTTI_VTABLES: usize = 500_000;

/// The most base-class-array entries (MSVC) or `__base_info` entries
/// (Itanium) read for one class: 1,024. A class listing more is degraded by
/// name (`PE0042`) with the entries read so far.
///
/// It bounds the **transitive** list either way, which is one list read and
/// one list built: MSVC's base-class array is the whole closure in the
/// file, while Itanium's closure is walked from the direct `__base_info`
/// chains — and a walk of a diamond-rich graph is exponential in the
/// *answer* (a base reached by *k* paths is *k* subobject entries, as the
/// ABI and MSVC's own array have it), so the entry count is what bounds the
/// work. A well-formed 3 KB image of 24 stacked diamonds took 49.6 s to
/// scan without this (re-review R2); with it, milliseconds.
///
/// Enforced by `rtti/msvc.rs`, `rtti/itanium.rs`.
pub const MAX_RTTI_BASES_PER_CLASS: usize = 1024;

/// The longest type-descriptor name or `_ZTS` string read, in bytes, NUL
/// excluded: 4096 — the same bound the export readers apply
/// ([`MAX_EXPORT_NAME_LENGTH`]). An unterminated name is refused at this
/// many bytes naming the descriptor (`PE0040`).
///
/// Enforced by `rtti/scan.rs` (the C-string reader every scanner shares).
pub const MAX_RTTI_NAME_LENGTH: usize = 4096;

/// The deepest base-class-array tree, hierarchy-descriptor chain, or
/// Itanium base recursion followed: 64 — the cycle guard of seat 1's item
/// 10. A deeper walk is degraded by name (`PE0041`).
///
/// Enforced by `rtti/msvc.rs`, `rtti/itanium.rs`.
pub const MAX_RTTI_TREE_DEPTH: usize = 64;

/// The most slots read for one vtable: 65,536 (`VTableEnd::Ceiling`).
///
/// Enforced by `rtti/scan.rs` (the slot walk every ABI shares).
pub const MAX_VTABLE_SLOTS: usize = 65_536;

/// The most words walked backward from an Itanium address point for the
/// vcall and vbase offsets before `offset_to_top`: 4096 (seat 1, item 53).
///
/// Enforced by `rtti/itanium.rs`.
pub const MAX_ITANIUM_PRELUDE_WORDS: usize = 4096;

/// The most entries read for one VTT: 65,536 (seat 1, item 54).
///
/// Enforced by `rtti/itanium.rs`.
pub const MAX_VTT_ENTRIES: usize = 65_536;

/// The most candidate structures one scanner pass will examine in one
/// image — `.?A` strings, COL references, typeinfo-shaped words, Rust
/// headers — before the rest are counted rather than read: 1,000,000
/// (seat 1, item 58).
///
/// Enforced by `rtti/msvc.rs`, `rtti/itanium.rs` and `rtti/rust.rs`
/// (the import list type recovery reads is `pe_imports`' since wave 6 task
/// 11 fix round 1, bounded by `MAX_IAT_SLOTS`).
pub const MAX_RTTI_CANDIDATES: usize = 1_000_000;

/// The most [`crate::diagnostics::Diagnostics`] entries type recovery
/// writes under one code: 64, then one `…and N more` entry with the exact
/// count (seat 1, item 57) — so a packed image producing one refusal per
/// candidate cannot make the diagnostics the allocation.
///
/// Enforced by `rtti/scan.rs`.
pub const MAX_RTTI_DIAGNOSTICS_PER_CODE: usize = 64;

/// The deepest chain of direct bases
/// [`ClassHierarchy::paths_to`](crate::rtti::ClassHierarchy::paths_to)
/// will walk, and the deepest a class's base chain may be before the scan
/// names it: 64.
///
/// **This one exists because a well-formed file killed the process.** Seat
/// 3 of the review protocol hand-built a PE32+ with 60,000
/// `__si_class_type_info` objects chained head to tail — nothing malformed,
/// every per-class ceiling satisfied ([`MAX_RTTI_TREE_DEPTH`] bounds
/// `all_bases`, not the direct-base graph) — and the first call to
/// `paths_to` aborted with `STATUS_STACK_OVERFLOW`. A chain at or past this
/// depth is **named** at scan time with `PE0042` — named, not refused: the
/// classes are still reported, and the search stops at this depth whatever
/// the graph says (re-review R3(a)).
///
/// Enforced by `rtti/mod.rs` (`walk_paths`) and `rtti/scan.rs` (the
/// scan-time naming).
pub const MAX_HIERARCHY_PATH_DEPTH: usize = 64;

/// The most paths
/// [`ClassHierarchy::paths_to`](crate::rtti::ClassHierarchy::paths_to)
/// will return for one `(from, to)` pair: 4096.
///
/// A depth cap alone does not bound the answer: a class with *k* diamonds
/// above one base has 2^*k* paths to it, so 64 hops of a diamond-rich graph
/// is 2^32 paths at the same depth. The largest count any real image has
/// produced here is 2 (`Diamond` → `Base`, and `Rep` → `Base`); the largest
/// on the shipped sample is 1. Reaching this cap is `PE0042` naming the
/// constant, and [`ClassHierarchy::try_paths_to`](crate::rtti::ClassHierarchy::try_paths_to)
/// says which cap was hit rather than handing back a short answer that
/// looks complete.
///
/// It is a budget against an adversary rather than a measurement of benign
/// input, and it has an image behind it: `rtti_hostile_test`'s layered
/// diamond returns exactly 4,096 paths at 13 layers (2^12, one path per
/// choice of side per layer) and `Err(Paths { cap })` at 14 — the numbers
/// `rtti_hostile_test`'s own `LAYERS` uses (re-review R8; the numbers in
/// this sentence were 14 and 18 until re-review 2's N1 read the test). No shipped binary measured
/// here comes near it.
///
/// Enforced by `rtti/mod.rs` (`walk_paths`).
pub const MAX_HIERARCHY_PATHS: usize = 4096;

/// The most nodes
/// [`ClassHierarchy::paths_to`](crate::rtti::ClassHierarchy::paths_to)
/// will visit for one `(from, to)` pair: 1,000,000.
///
/// [`MAX_HIERARCHY_PATHS`] bounds the paths that *reach* `to`; it does not
/// bound the search, because a target that is rare or unreachable leaves
/// nothing incrementing while the walk enumerates the whole path space —
/// 797 ms on a 24-layer diamond image, ×4 per two further layers
/// (re-review R2). This is the work budget: a complete answer at the other
/// two caps costs at most 4,096 × 64 = 262,144 visits, so a million leaves
/// room above every answer this crate will return and still stops a
/// crafted graph in milliseconds. Reaching it is
/// [`PathSearchCap::Steps`](crate::rtti::PathSearchCap::Steps).
///
/// Enforced by `rtti/mod.rs` (`walk_paths`).
pub const MAX_HIERARCHY_PATH_STEPS: usize = 1_000_000;

/// The most [`Slot`](crate::rtti::Slot)s type recovery will build for one
/// image, across every vtable of every ABI: 4,000,000.
///
/// [`MAX_VTABLE_SLOTS`] bounds one table and [`MAX_RTTI_VTABLES`] bounds
/// the count, but their product is not a bound on the work: a crafted
/// image can hold hundreds of thousands of short runs, and the two
/// whole-image ceilings were checked only after everything was built — a
/// refusal to *report* rather than a bound on the allocation (review M7).
/// This is the joint budget, spent as the slots are walked and refused the
/// moment it runs out. The largest real population measured here is
/// `mfc140u.dll` x86 at about 7,800 slots.
///
/// Enforced by `rtti/scan.rs` (`walk_slots`, through `SlotBudget`).
pub const MAX_RTTI_SLOTS_PER_IMAGE: usize = 4_000_000;

/// The most bytes the data-reference scan of the code decodes for one
/// image (`rtti/code_scan.rs`'s `scan_data_references`, which the data map
/// asks) and the data map's CRT consumer search decodes: 256 MiB, the
/// figure of every other whole-image decode here
/// ([`MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE`]). Once reached the scan stops,
/// what it found stands, and the reader names the constant. Type
/// recovery's own code scan has its own, larger ceiling since task
/// ARCH-AUDIT-3d fix round 1: [`MAX_TYPE_CODE_SCAN_BYTES_PER_IMAGE`].
///
/// Enforced by `rtti/code_scan.rs`.
pub const MAX_CODE_SCAN_BYTES_PER_IMAGE: u64 = 256 << 20;

/// The most bytes type recovery's code scan (task P2, `rtti/code_scan.rs`'s
/// `scan_code`) decodes for one image: 1 GiB, [`MAX_IMAGE_SIZE`].
///
/// The scan decodes each code section's bytes once, straight through, so
/// its work is the image's code size, which no image can make larger than
/// the image itself: a ceiling of `MAX_IMAGE_SIZE` refuses no real module
/// (the largest measured, `msedge.dll` 154.0.4258.62, has 283,376,177 bytes
/// of code in a 351,526,912-byte image, measured 2026-10-13) and still
/// bounds a section table that claims the same bytes many times (an
/// aliased segment is decoded once; the decode budget is spent per byte
/// decoded). Until task ARCH-AUDIT-3d fix round 1 the scan ran under
/// [`MAX_CODE_SCAN_BYTES_PER_IMAGE`] (256 MiB), checked per segment before
/// it was decoded: `msedge.dll`'s one `.text` segment passed it, and the
/// scan found nothing at all — the ceiling erased the answer rather than
/// bounding the work. It is checked per instruction now: a segment that
/// would pass it is decoded up to it, what was found stands, and `PE0046`
/// names the constant in a `Degraded` entry. A segment's bytes are
/// borrowed from the module source, so its size holds no memory; what the
/// scan keeps is bounded by [`MAX_CODE_SCAN_STORES_PER_IMAGE`] and by the
/// rule of one store per 16 bytes decoded.
///
/// Enforced by `rtti/code_scan.rs`.
pub const MAX_TYPE_CODE_SCAN_BYTES_PER_IMAGE: u64 = MAX_IMAGE_SIZE;

/// The most stores of an image address the code scan records for one image:
/// 1,048,576. `measured:` 2026-09-29 — `mfc140u.dll` x64 records a few tens
/// of thousands. Once reached the scan stops, and `PE0046` names the
/// constant.
///
/// Enforced by `rtti/code_scan.rs`.
pub const MAX_CODE_SCAN_STORES_PER_IMAGE: usize = 1 << 20;

/// The longest demangled name type recovery will publish, in bytes:
/// 65,536 — and, since task H1, the longest any of the three demangling
/// wrappers returns.
///
/// [`MAX_RTTI_NAME_LENGTH`] bounds the *input* a demangler is handed, and
/// the three crates bound their own recursion — but rdex holds the
/// returned `String`, so its length is rdex's to bound and not the
/// dependency's (review M8; the critique's answer 33 defended the wrong
/// half). An output above this is dropped with `PE0040` naming the
/// descriptor and the length; the raw name stands.
///
/// **Reached** (task H1, G6-3, correcting re-review R6's "nothing on this
/// host reaches it"): a Rust v0 name's back-references expand
/// exponentially — the outside review printed 327,678 bytes from an
/// 86-byte name — and `rustc-demangle` stops only at its own 1,000,000 — and the ceiling was checked after rdex had allocated the
/// whole rendering. Now [`crate::demangle::rust`] and
/// [`crate::demangle::itanium`] render through a writer that stops at this
/// many bytes, and [`crate::demangle::msvc`] (whose crate returns a whole
/// `String`) checks it on return; each refuses with
/// `DemangleError::RenderingTooLong`.
///
/// Enforced by `demangle/mod.rs` (all three wrappers) and, as before, by
/// `rtti/msvc.rs` and `rtti/itanium.rs` at the demangle call sites.
pub const MAX_DEMANGLED_LEN: usize = 65_536;

// Wave 6 task 8 (dumps: call stacks, hidden modules, disk images, comment
// and misc-info streams — VectRE items 19, 20, 21, 23).

/// The most frames [`crate::call_stack::call_stack`] walks, whatever the
/// caller's `max_frames` asks for: 4,096.
///
/// A caller's `max_frames` above this is clamped, and the walk that reaches
/// it ends with [`crate::call_stack::WalkStop::MaxFrames`] naming the
/// number — it is a stop, never a truncation passed off as the stack's end.
/// The deepest real stack the oracle walks is a Rust test thread at a few
/// dozen frames; a recursion that blew an 8 MiB stack with 64-byte frames
/// would be about 131,000 deep, which is exactly the walk this cap exists
/// to refuse to materialise in full.
///
/// Enforced by `call_stack.rs` (`walk`).
pub const MAX_CALL_STACK_FRAMES: usize = 4096;

/// How many `pop`s in a row `unwind::epilogue_at` reads at a pc before it
/// refuses the bytes: 64.
///
/// The host's matcher has no such bound, and neither did this until task
/// HOST-ORACLES fix 2: a run of `58` costs a read per byte, for every frame of
/// every walk that lands in it, and a hostile image or dump chooses both the
/// run and the frames. So 64 is a measured work policy and not a rule of the
/// format: nothing stops a run popping one register twice, and the host unwinds
/// a run of 65 (`virtual_unwind_host_oracle.rs`). What was measured is the
/// longest run of `pop` encodings at any byte of `.pdata`-covered code in
/// System32, 13 (`msftedit.dll`, all 3,180 DLLs, 2026-11-06). Past the ceiling
/// this refuses where the host would go on, so it is a named difference and not
/// a wrong frame.
///
/// Enforced by `unwind.rs` (`epilogue_at`).
pub(crate) const MAX_EPILOGUE_POPS: usize = 64;

/// How many stack slots a return-address scan reads above the frame it
/// could not unwind, when the caller asked for a scan at all: 4,096 (32 KiB
/// of stack at x64's eight bytes a slot).
///
/// Only [`crate::call_stack::CallStackOptions::scan`] turns scanning on;
/// the default walk never scans. Enforced by `call_stack.rs` (`scan`).
pub const MAX_SCAN_SLOTS: usize = 4096;

/// How many entries a walk of one `PEB.Ldr` list follows before refusing
/// the list as a loop or a forgery: 4,096.
///
/// The plan's figure. A real process has a few hundred modules at most
/// (this test process has about fifty; a large game client a few hundred),
/// and a list whose `Flink` chain never returns to its head is a list an
/// anti-dump routine rewrote or a dump that captured half of it. The walk
/// also refuses a revisited entry before this, by address.
///
/// Enforced by `peb.rs` (`walk_ldr_list`).
pub const MAX_LDR_ENTRIES: usize = 4096;

/// The longest `UNICODE_STRING` a `LDR_DATA_TABLE_ENTRY` name is read at,
/// in bytes: 4,096 (2,048 UTF-16 units — `MAX_PATH` is 260, and the
/// extended-path limit is 32,767 units, which no loader entry this crate has
/// seen approaches). A longer `Length` is refused naming the entry.
///
/// Enforced by `peb.rs` (`read_unicode_string`).
pub const MAX_LDR_NAME_BYTES: usize = 4096;

/// How many `MZ`/`PE` header candidates a hidden-module sweep collects
/// before it stops and refuses: 65,536.
///
/// A candidate is a page-start `MZ` with `PE\0\0` at its `e_lfanew` that no
/// listed module covers — counted **before** the executable-allocation
/// filter, since that filter runs on the collected list. A full dump of
/// this test process has a handful (the MUI datafile mappings, which the
/// filter then drops) and a manual-mapping sample a few more. The count is
/// kept while the sweep runs, and the sweep stops at the 65,537th, so the
/// list never grows past the ceiling; a dump with more is a dump of
/// something that sprays headers on purpose, and the refusal says so.
///
/// Enforced by `minidump_modules.rs` (`header_sweep`).
pub const MAX_HIDDEN_MODULE_CANDIDATES: usize = 65_536;

/// The largest `CommentStreamA`/`CommentStreamW` read, in bytes: 1 MiB.
///
/// `MiniDumpWriteDump` never writes one on its own; a caller supplies it as
/// a user stream, and the ones in the wild are a sentence or a log excerpt.
/// A larger stream is refused naming its size.
///
/// Enforced by `minidump_streams.rs` (`parse_comment_stream_a`,
/// `parse_comment_stream_w`).
pub const MAX_COMMENT_STREAM_SIZE: usize = 1 << 20;

/// How large a module file [`crate::MinidumpLoader::module_image_from_disk`]
/// reads off disk before refusing: 1 GiB, the same ceiling
/// [`MAX_IMAGE_SIZE`] puts on the mapped image — a file is read whole before
/// `PeImage::load_at` maps it, so the file is the allocation this bounds.
///
/// Enforced by `minidump_modules.rs` (`read_candidate`).
pub const MAX_DISK_IMAGE_FILE_SIZE: u64 = MAX_IMAGE_SIZE;

/// How many `_NT_SYMBOL_PATH` / caller store directories
/// `module_image_from_disk` consults for one module: 64. A symbol path is a
/// handful of entries; a longer one is read up to this many, and the rest
/// are named in the miss diagnostic rather than silently skipped.
///
/// Enforced by `minidump_modules.rs` (`store_directories`).
pub const MAX_SYMBOL_STORES: usize = 64;

/// The most tokens one x86 frame-data program may hold: 256. The programs
/// MSVC writes are a few dozen tokens (one that restores four registers is
/// about 40); the ceiling is to be checked against the corpus measurement
/// (task x86-call-stack 1.5). A longer one is refused by name, not walked.
///
/// Enforced by `frame_program.rs` (`FrameProgram::parse`).
pub const MAX_FRAME_PROGRAM_TOKENS: usize = 256;

/// The deepest evaluation stack a frame-data program may build: 32. An MSVC
/// program holds a handful of values at once (a name, an address, an
/// operand); to be checked against the corpus like the token ceiling.
///
/// Enforced by `frame_program.rs` (`FrameProgram::evaluate`).
pub const MAX_FRAME_PROGRAM_STACK: usize = 32;

/// The most distinct names one evaluation may hold, inputs included: 32.
/// A frame has eight registers, five walker values and a handful of
/// temporaries.
///
/// Enforced by `frame_program.rs` (`FrameProgram::evaluate`).
pub const MAX_FRAME_PROGRAM_VARIABLES: usize = 32;

/// The most instructions one stack-height analysis decodes: 262,144. One
/// analysis serves a whole x86 stack walk and keeps every function it
/// decoded, callees included, so this bounds the walk's tier-2 work at
/// about one decode per instruction of every function it touches. Past
/// it, every later frame falls back to the frame-pointer chain (task
/// x86-call-stack 1.4).
///
/// Enforced by `stack_height.rs` (`HeightAnalysis::walk`).
pub const MAX_STACK_HEIGHT_STEPS: usize = 262_144;

/// The most instructions one frame's stack-height step decodes: 32,768,
/// within [`MAX_STACK_HEIGHT_STEPS`]. The step tries every return address
/// above the frame, and where none is proven it decodes the function of
/// each stale one: measured on 2026-12-10 on a 124-thread game dump, those
/// failed scans took 97% of the work and spent the whole walk's budget on
/// 71 threads, so the frames below lost tier 2. Past the slice the frame's
/// step gives up and the walk goes on (task x86-call-stack 1.4).
///
/// Enforced by `stack_height.rs` (`HeightAnalysis::with_slice`).
pub const MAX_STACK_HEIGHT_STEPS_PER_FRAME: usize = 32_768;

/// How deep callee summaries nest in one stack-height analysis: 4. A call
/// on a path needs its callee's `ret N`; that callee's own calls need theirs.
/// One level deeper a callee is summarised only when it makes no call (a
/// leaf such as `__SEH_prolog4`); past that, a call's effect is unknown.
///
/// Enforced by `stack_height.rs` (`HeightAnalysis::callee`).
pub const MAX_STACK_HEIGHT_CALLEE_DEPTH: usize = 4;

/// The largest MSF 7.00 block size a PDB's identity reader accepts: 4,096,
/// the largest of the four a superblock may name (512, 1024, 2048, 4096).
/// Every block is read into a fixed buffer of this size, never into one the
/// file sizes.
///
/// Enforced by `pdb_store.rs` (`read_identity`).
pub const MAX_PDB_BLOCK_SIZE: usize = 4096;

/// The most streams a PDB's stream directory may declare before the
/// identity reader calls it damaged: 2^20. Linked PDBs hold a few thousand.
///
/// Enforced by `pdb_store.rs` (`read_identity`).
pub const MAX_PDB_STREAMS: u32 = 1 << 20;
/// The most tables [`crate::pointer_tables::pointer_tables`] will report for
/// one image: 1,000,000 (the brief's number). Charged as each table is
/// formed, before its slots are held; above it the image is refused whole
/// (`PointerTablesError::TooManyTables`) rather than reported in part.
///
/// Enforced by `pointer_tables/scan.rs`.
pub const MAX_POINTER_TABLES: usize = 1_000_000;

/// The most slots [`crate::pointer_tables::pointer_tables`] will hold for
/// one image, across every table it reports — vtables, jump tables, data-scan
/// runs: 4,000,000 (32 MiB of addresses), the number type recovery's own
/// joint budget ([`MAX_RTTI_SLOTS_PER_IMAGE`]) already uses.
///
/// [`MAX_POINTER_TABLES`] bounds the count and [`MAX_JUMP_TABLE_ENTRIES`]
/// one table, but their product is not a bound on the allocation: review
/// C-1 built a 2 MiB file in which every one of N dispatch sites read one
/// 65,536-entry table, and the result grew by 512 KiB per site (about 21 GiB
/// at the per-function decode cap). Sites reading one table now share it,
/// and every slot is charged against this budget **before** it is read; the
/// image is refused whole above it (`PointerTablesError::TooManySlots`).
/// The largest real image measured here holds under 60,000 slots
/// (`kernelbase.dll`, before length-1 runs stopped being tables).
///
/// Enforced by `pointer_tables/scan.rs` and `pointer_tables/jump.rs`.
pub const MAX_POINTER_TABLE_SLOTS_PER_IMAGE: usize = 4_000_000;

/// The most slots one data-scan run holds: 65,536 (the brief's number, the
/// same as [`MAX_VTABLE_SLOTS`]). A run that reaches it ends with
/// `TableEnd::Ceiling` and `PE0063` names it.
///
/// Enforced by `pointer_tables/scan.rs`.
pub const MAX_POINTER_TABLE_SLOTS: usize = 65_536;

/// The largest jump table read: 65,536 entries — the `cmp` bound plus one,
/// and a byte index table's length (critique item 55). A dispatch whose
/// bound is above it is named (`PE0062`) and not read.
///
/// Enforced by `pointer_tables/jump.rs`.
pub const MAX_JUMP_TABLE_ENTRIES: usize = 65_536;

/// The most bytes of one function the jump-table decoder decodes: 1 MiB. A
/// `RUNTIME_FUNCTION` is two RVAs the file chooses; a hostile one spans the
/// whole image. A longer range is decoded up to the cap and `PE0063` names
/// it.
///
/// Enforced by `pointer_tables/jump.rs`.
pub const MAX_FUNCTION_DECODE_BYTES: u32 = 1 << 20;

/// The longest run of `int3` at a `.pdata` `BeginAddress` that the function
/// map reads to decide whether the run is alignment filler (wave 6 task PAD,
/// fix round 1, I1): 64 bytes. `EndAddress` is the file's word, so without a
/// ceiling an image of `int3` with many overlapping entries ending at
/// `SizeOfImage` costs every entry a scan of the whole image. The longest run
/// in front of code measured anywhere is 5 bytes (Chromium x64), and
/// alignment filler is at most 15 bytes to a 16-byte boundary; an entry whose
/// run reaches its own `EndAddress` inside the ceiling is filler end to end
/// (Chromium x64's `0x091411bc..0x091411c4`: 8 bytes of a 68-byte run), and
/// a run still `int3` at the ceiling keeps the table's `BeginAddress`.
///
/// Enforced by `function_map/discovery.rs` (`pdata_start`).
pub const MAX_PDATA_FILLER_RUN: u32 = 64;

/// The most bytes the jump-table decoder decodes for one image: 256 MiB —
/// [`MAX_FUNCTION_DECODE_BYTES`] bounds one function, not the product with
/// the entry count (the lesson of Task 6's review M7). Once spent, the
/// functions after it are not decoded and `PE0063` says how many. An image
/// smaller than 64 MiB has a smaller budget,
/// [`MAX_DECODE_BYTES_PER_IMAGE_BYTE`] × `SizeOfImage` (task R13).
/// `msedge.dll` (349,876,224 bytes) reaches this one: it decodes 256 MiB of
/// the 282,397,233 bytes its scan would, and `PE0063` says so (measured
/// 2026-09-27, task R13).
///
/// Enforced by `pointer_tables/jump.rs`.
pub const MAX_DECODE_BYTES_PER_IMAGE: u64 = 256 << 20;

/// The jump-table decoder's image budget in bytes per byte of `SizeOfImage`:
/// 4. The decoder decodes at most `min(`[`MAX_DECODE_BYTES_PER_IMAGE`]`,
/// 4 × SizeOfImage)` bytes of one image (task R13, VectRE R13).
///
/// The absolute ceiling alone let a small file make the work its table's
/// sum rather than its code's size: VectRE's fuzz inputs are 245,768-byte
/// images whose 1,064 sorted `.pdata` entries each run to the end of
/// `.text`, 143 MB of ranges, below 256 MiB, 2.6–3.9 s a call. Overlapping
/// entries are now decoded once (`PE0068`): a nested entry in the unit its
/// "nested in, fragment of" path resolves to — a cycle to one member — with
/// the chains on the path folded in (fix rounds 1 and 2), and on a partial
/// overlap the earlier entry clipped to the later begin; a unit whose
/// ranges overlap is decoded as their union (fix round 3). So a byte is
/// decoded once per distinct unit whose ranges cover it, and several units
/// cover it only through a nested entry that is a **fragment** whose chain
/// resolves to a unit other than the unit of the entry containing it (its
/// primary lies outside that entry, or is nested in another): its chain's
/// unit decodes those bytes again, once per such distinct unit, because
/// folding it would move its primary's own extent. So on an honest table the
/// `.pdata` doors decode each byte of a code section once (at most
/// 1 × `SizeOfImage`), and this multiple is what bounds both the repeats a
/// hostile table can still ask for and the ranges a caller passes, which are
/// the caller's and may overlap.
///
/// `measured:` 2026-09-27 (task R13, `tests/pointer_tables_decode_digest.rs`,
/// release, decoded bytes / `SizeOfImage`): `msedge.dll` 153.0.4234.48
/// (EdgeWebView) **0.8071** with the absolute ceiling lifted (282,397,233 of
/// 349,876,224; under it the scan stops at 256 MiB, 0.7672), System32
/// `mshtml.dll` 0.7384 (no functions) and 0.6886 (its `.pdata`), SysWOW64
/// `mshtml.dll` 0.7218 over the function map's ranges. The largest is
/// 0.8071; 4 is five times that, the same multiple function discovery
/// allows (`4 × the image's executable bytes + 1 MiB`). Once spent, the
/// ranges after it are not decoded and `PE0063` names this constant.
///
/// Enforced by `pointer_tables/jump.rs`.
pub const MAX_DECODE_BYTES_PER_IMAGE_BYTE: u64 = 4;

/// The most jump-table entries the decoder reads for one image, counting
/// every decode — an entry checked against a function, an entry held as a
/// target, a byte of a two-level table's index — whether the table is kept
/// or refused: 16,777,216 (2^24, 256 tables of [`MAX_JUMP_TABLE_ENTRIES`]).
///
/// The per-`(table, kind, function)` check bounds the work of many sites in
/// one function, and [`MAX_POINTER_TABLE_SLOTS_PER_IMAGE`] bounds what is
/// held, but neither bounds how many functions read one table: re-review 3
/// (N-1) built a 1.19 MB file of 16,000 functions each reading one shared
/// 65,536-entry table and refused by it — refused tables hold no slot, so
/// nothing was charged — for 1,048,576,000 decodes (8.3 s release, 53 s
/// debug); nested `.pdata` entries do the same with every check passing.
/// `measured:` 2026-09-22 (fix round 5, this counter — index-table bytes
/// included — release build): the most on a System32 x64 image is 12,484
/// (`chakra.dll`; then `dbghelp.dll` 5,494, `edgehtml.dll` 5,241, and 24
/// more DLLs under 4,400), and the most anywhere is an x86 image scanned
/// with the caller's Guard CF ranges, 39,677 (SysWOW64 `chakra.dll`; its
/// `mshtml.dll` 17,487, `jscript9.dll` 15,920). The ceiling is some 420
/// times the largest. Once reached, the dispatch sites after it are not
/// read and `PE0063` says how many.
///
/// Enforced by `pointer_tables/jump.rs`.
pub const MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE: u64 = 1 << 24;

// Wave 6 task H1 (the host process must not die on hostile input).

/// How many `MINIDUMP_MEMORY_INFO` rows the hidden-module pass walks
/// before refusing the list: 1,048,576.
///
/// `NumberOfEntries` is the file's number. The `minidump` crate will not
/// allocate past the stream's bytes, but the pass built on those rows (the
/// `MEM_IMAGE` aggregation by `AllocationBase`, the executable-allocation
/// lookup for every header candidate) is work that follows the count, and
/// a 48 MiB stream is a million rows. A process has one row per
/// `VirtualQuery` region: measured over the 307 processes of this host on
/// 2026-09-22, the largest was `Explorer.EXE` at 23,877 (then `rustc.exe`
/// at 21,029 and `firefox.exe` at 10,714), so this is 44 times the largest
/// real list seen, and the pass over it is `O(n log n)`. A longer list is
/// refused with `PE0080` naming the count: the header sweep and the
/// `MEM_IMAGE` evidence are not run, and the strict door refuses.
///
/// Enforced by `minidump_modules.rs` (`hidden_modules_with_diagnostics`).
pub const MAX_MEMORY_INFO_ROWS: usize = 1 << 20;

/// How many hidden modules one hidden-module check returns before it
/// refuses: 65,536.
///
/// [`MAX_HIDDEN_MODULE_CANDIDATES`] bounds the header sweep only; the
/// `MEM_IMAGE` evidence adds one finding per uncovered image allocation,
/// which is bounded by [`MAX_MEMORY_INFO_ROWS`] and nothing tighter, and
/// the `Ldr` evidence by three lists of [`MAX_LDR_ENTRIES`]. A clean
/// process has none; a manual-mapping sample a handful. A dump with more
/// than this many is a dump built to exhaust the reader, and the check
/// refuses it by name (both doors) rather than returning the list.
///
/// Enforced by `minidump_modules.rs` (`hidden_modules_with_diagnostics`).
pub const MAX_HIDDEN_MODULES: usize = 65_536;

/// How many exception dispatches the SEH emulation keeps in flight on the
/// host's stack before refusing the next one: 34, twice
/// `MAX_GUEST_CALL_DEPTH + 1`.
///
/// Every guest-call depth, the run itself included, can hold one dispatch
/// and the one re-dispatch of `STATUS_NONCONTINUABLE_EXCEPTION` a frame
/// handler's continue of a noncontinuable record earns — the host was
/// measured making exactly one (`tests/seh_host_oracle.rs`: the filter
/// continues, is called again with `STATUS_NONCONTINUABLE_EXCEPTION`, and
/// executes the handler). A handler that continues **every** record makes
/// that chain endless, and the re-dispatch happens after the handler's guest
/// call returned, so [`MAX_GUEST_CALL_DEPTH`] never sees it: before task H1
/// it was a host recursion of about 11 KiB a level in a debug build, and a
/// 2 MiB test thread died (`0xC00000FD`) between 150 and 200 levels in. At
/// this ceiling the dispatch frames take about 380 KiB of a debug build's
/// stack.
///
/// Enforced by `winapi/exceptions.rs` (`dispatch`), which refuses by name,
/// saying that Windows would instead grow the guest's stack.
pub const MAX_DISPATCH_NESTING: usize = 2 * (MAX_GUEST_CALL_DEPTH + 1);

/// The longest MSVC-decorated name [`crate::demangle::msvc`] (and
/// [`crate::demangle::any`] for a `?` or `.?A` name) hands to its
/// demangler, in bytes: 4,096.
///
/// MSVC's own ceiling on a decorated name: the compiler replaces a longer
/// one with a hash (`??@…@`, warning C4503), so no linker output carries a
/// longer one. Measured on the largest PDB on this host (`combase.pdb`):
/// every name longer than 4,096 bytes is an undecorated procedure name, not
/// a mangled one. The vendored demangler refuses a nesting deeper than its
/// `MAX_DEPTH` (64) by name, so this length is no longer what bounds the
/// stack; it is still the longest name `msvc` and `any` will hand over.
/// A longer name is refused (`DemangleError::TooLong`) without being demangled.
///
/// Enforced by `demangle/mod.rs` (`msvc`, `any`).
pub const MAX_MSVC_MANGLED_LENGTH: usize = 4096;

/// The longest Itanium or Rust mangled name [`crate::demangle::itanium`],
/// [`crate::demangle::rust`] and [`crate::demangle::any`] hand to their
/// demanglers, in bytes: 65,536.
///
/// A PDB symbol record's length is a `u16`, so no name the symbolizer
/// reads is longer; the export and RTTI readers stop at 4,096 before this.
/// Both crates bound their own recursion by a counter (`cpp_demangle`:
/// parse 96, print 128; `rustc-demangle`: 500), so the stack they need is
/// flat in the length — measured the same at 4,096 and 65,536 bytes — and
/// this bounds only the parse's linear work and allocation. A longer name
/// is refused (`DemangleError::TooLong`) without being demangled.
///
/// Enforced by `demangle/mod.rs` (`itanium`, `rust`, `any`).
pub const MAX_MANGLED_LENGTH: usize = 65_536;

/// The stack every call into the three demangling crates runs on, in
/// bytes: 128 MiB, **reserved** — a thread commits only the pages its
/// deepest call touches.
///
/// Measured 2026-09-22 on this host (the least stack each shape returned
/// on, found by a child process per probe, `.claude/scratch/h1measure`),
/// **debug** build, at each entry point's length ceiling:
///
/// | crate | worst shape measured | debug | release |
/// |---|---|---:|---:|
/// | `msvc-demangler` 0.11.0 (replaced) | `P` pointer chain, 4,116 bytes | 41.0 MiB | 5.4 MiB |
/// | `rdex-undname` 0.1.0 | `P` pointer chain, 30,007 bytes, refused at depth 128 | < 384 KiB | not measured |
/// | `cpp_demangle` 0.5.1 | `decltype` expression chain, at its counter | 3.7 MiB | 0.4 MiB |
/// | `rustc-demangle` 0.1.28 | nested `N` paths, at its counter | 0.5 MiB | < 64 KiB |
///
/// That 41 MiB figure is the unguarded msvc-demangler: one pointer letter a
/// frame, the whole 4,096-byte cap. `rdex-undname` (task DEMANGLE-UNDNAME)
/// refuses past 128 parse levels and bounds its output walk by the stack it
/// uses (256 KiB), which is what bounds the stack now; this reservation is the second line
/// under it, still sized for the unguarded measurement. What the reservation costs is
/// address space — one helper thread per calling thread — which a 64-bit
/// process has to spare.
///
/// **A 64-bit host is assumed, and is what this project supports** (an
/// x86-64 host with AVX; "32-bit" in rdex means a 32-bit *guest* — a PE32
/// or a WoW64 dump — not a 32-bit host). On a 32-bit host a few of these
/// helpers would exhaust the 2–4 GiB address space; the result is a named
/// [`DemangleError::NoStack`](crate::demangle::DemangleError::NoStack)
/// refusal — the helper thread fails to start and no name is demangled —
/// never a crash or a fallback to the caller's stack. Cap the helper count
/// or lower this constant if a 32-bit host is ever in scope.
///
/// Used by `demangle/own_stack.rs`.
pub const DEMANGLER_STACK_SIZE: usize = 128 << 20;

// ---------------------------------------------------------------------------
// Wave 6 task 12: the .NET metadata tables (`clr_metadata/mod.rs`).
// ---------------------------------------------------------------------------

/// The most stream headers the metadata root may declare: 16.
///
/// The root's `Streams` field is a `u16` the file chooses; every header is a
/// read and a name. ECMA-335 names five streams (`#~` or `#-`, `#Strings`,
/// `#US`, `#GUID`, `#Blob`); the runtime knows three more (`#Pdb`, `#JTD`,
/// `#Schema`). Every managed image this task's oracle read carries five
/// (the shipped Framework and .NET assemblies and the fixture, 2026-09-22).
/// A root declaring more is refused naming the count.
///
/// Enforced by `clr_metadata/mod.rs` (`read_clr_metadata`).
pub const MAX_CLR_STREAMS: u16 = 16;

/// The most bytes the metadata root may allot to its version string: 256.
///
/// ECMA-335 II.24.2.1: the string with its terminator is at most 255 bytes,
/// and the allotted `Length` is that rounded up to four. A root allotting
/// more is refused naming the length, rather than read as a string that
/// runs into the stream headers.
///
/// Enforced by `clr_metadata/mod.rs` (`read_clr_metadata`).
pub const MAX_CLR_VERSION_LENGTH: u32 = 256;

/// The most rows one metadata table may declare: `0x00FF_FFFF`.
///
/// Architectural, not measured: a metadata token is a table byte and a
/// 24-bit row number, so a row past this one has no token that can name
/// it. The table-stream header's row counts are `u32`s the file chooses.
///
/// Enforced by `clr_metadata/mod.rs` (the table-stream reader).
pub const MAX_CLR_TABLE_ROWS: u32 = 0x00FF_FFFF;

/// The most rows all the metadata tables together may declare: 1,000,000.
///
/// What the reader walks and keeps is proportional to the rows (each named
/// row is a string read and a struct in the result, each list a range
/// check), and the rows are bounded by the table stream's size only at two
/// bytes a row. The largest image the host oracle read is
/// `System.Private.CoreLib` at 202,187 rows (2026-09-22,
/// `tests/clr_metadata_host_oracle.rs`'s printout); this is five times it.
///
/// **Memory per row, measured** (fix round 1, 2026-09-22): the heap a read
/// holds at its peak, per row, for a synthetic root of one walked table —
/// `TypeDef` 243 bytes, `MethodDef` 169, `AssemblyRef` 113, `GenericParam`
/// 68, `TypeRef` 66, `Field` 57, `MemberRef` 57, `CustomAttribute` 40,
/// `Param` 33 (60,000 rows each, names one short string) — taken by a
/// counting allocator with
/// `cargo test -p rdex --test clr_metadata_memory -- --nocapture`, which
/// also holds each figure under a cap. At this ceiling the worst of them
/// is `TypeDef`'s: 243 bytes times 1,000,000 rows, 231 MiB. (It was 4,000,000 until the review measured
/// 1,166 MB resident for 3,999,000 `TypeDef` rows.)
///
/// Enforced by `clr_metadata/mod.rs` (the table-stream reader), before any row
/// is sized or walked.
pub const MAX_CLR_TOTAL_ROWS: u64 = 1_000_000;

/// The longest name the `#Strings` heap may hand the reader, in bytes, the
/// terminator excluded: 4,096.
///
/// A name is read from its offset to the next NUL; a heap with no NUL
/// would make every row's name a walk to the end of the heap. The CLR
/// refuses a type name above `MAX_CLASSNAME_LENGTH` (1,024) at load; a
/// method or field name has no such rule, so the cap is four times that.
/// Longer is refused naming the offset.
///
/// Enforced by `clr_metadata/mod.rs` (the `#Strings` reader).
pub const MAX_CLR_NAME_LENGTH: usize = 4096;

/// The most heap bytes — names, signature blobs, custom-attribute values,
/// public keys — one metadata read may copy into its result: 64 MiB.
///
/// Rows may share a heap offset, so the heaps' sizes do not bound what a
/// read that copies per row copies; this does, for work and for memory
/// alike. Exceeding it is a refusal naming the constant.
///
/// Enforced by `clr_metadata/mod.rs` (every heap read goes through one budget).
pub const MAX_CLR_HEAP_BYTES_COPIED: u64 = 64 << 20;

/// The most **enclosing types** one type may have: 64 — so a full name
/// (`Ns.Outer+…+Inner`) has at most 65 parts, the type's own included.
///
/// `NestedClass` rows are a graph the file chooses, and a cycle (A inside
/// B inside A) is expressible. The walk is a loop, not a recursion, and
/// stops here: a type with a 65th enclosing type, or on a cycle, is
/// refused naming the type. The deepest the host oracle read is 5
/// (`System.Net.Sockets`, 2026-09-22); `clr_metadata_test.rs` pins 64
/// read and 65 refused.
///
/// Enforced by `clr_metadata/mod.rs` (the nesting pass).
pub const MAX_CLR_NESTING_DEPTH: usize = 64;

// Task R9 slice T1: the ECMA-335 signature decoder (`clr_metadata/sig.rs`).

/// The deepest a signature's types may nest: 64 levels.
///
/// A type in a signature blob (ECMA-335 II.23.2.12) is a tree the file
/// chooses: `PTR`, `BYREF`, `PINNED`, `SZARRAY`, `ARRAY`, `GENERICINST`, a
/// custom modifier and `FNPTR` each hold another type, and nothing in the
/// format bounds the chain. The decoder recurses once per level, so this is
/// also what bounds its stack. A level is one type read: a field of type
/// `int` is one level, `int*` two, and a function pointer's return and
/// parameter types sit one level below the `FNPTR`. A type at level 64 is
/// read; one at level 65 is refused naming this constant (`PE0107`).
/// `System.Reflection.Metadata`'s `SignatureDecoder` has no such bound, so
/// the host oracle pins the 65-level blob as a measured divergence.
/// **Measured** (2026-09-24, `tests/clr_metadata_host_oracle.rs`'s
/// printout): the deepest type in any signature of the fixture, the host's
/// 481 shipped managed assemblies and both pinned winmd files is 7 levels
/// (`Microsoft.VisualBasic.Activities.Compiler.dll`); the winmd files reach
/// 4.
///
/// Enforced by `clr_metadata/sig.rs` (every type read).
pub const MAX_CLR_SIG_DEPTH: usize = 64;

/// The most entries one list inside a signature may declare: 1,024.
///
/// The lists are a method's parameters, a generic instantiation's type
/// arguments, and an array shape's sizes and lower bounds (ECMA-335
/// II.23.2.1, II.23.2.12, II.23.2.13). Each count is a compressed integer
/// the file chooses, up to 0x1FFF_FFFF, and each entry is a decoded type or
/// number kept in the tree. A count above this is refused naming this
/// constant (`PE0107`) before any entry is read, and the decoder never
/// reserves more entries than the blob has bytes left. The CLR's own array
/// rank limit is 32. **Measured** (2026-09-24, the same printout): the
/// longest list in any signature of the same population is 64 (the winmd
/// files: 21 parameters).
///
/// Enforced by `clr_metadata/sig.rs` (every list count).
pub const MAX_CLR_SIG_PARAMS: u32 = 1024;

/// The longest signature blob the decoder reads: 65,536 bytes.
///
/// [`MAX_CLR_SIG_DEPTH`] and [`MAX_CLR_SIG_PARAMS`] bound each dimension of
/// a signature's tree, not their product. A blob is bounded otherwise only
/// by [`MAX_CLR_HEAP_BYTES_COPIED`] (64 MiB). A method of 1,024 parameters,
/// each a `GENERICINST` of 1,024 `GENERICINST`s of 64 arguments, is about
/// 71 MB of blob and some 67 million tree nodes of 64 bytes each: over 4 GB
/// from one call (task R9 slice T1 review, I2). Every node consumes at least
/// one blob byte, so this ceiling bounds the tree to 65,536 nodes, and it is
/// judged on the blob's length before a byte is read. A longer blob is
/// refused naming this constant (`PE0107`), and nothing is allocated.
/// **Measured** (2026-09-24):
/// * the longest signature blob of the fixture, the host's 481 shipped
///   managed assemblies and both pinned winmd files (1.8 million
///   signatures, `tests/clr_metadata_host_oracle.rs`'s printout) is 124
///   bytes (`mscorlib.dll`); the winmd files reach 69;
/// * the dearest tree a blob at this ceiling can hold (1,024 parameters of
///   60 generic arguments, 64,516 bytes, 63,489 nodes) holds 4.1 MiB at
///   the decode's peak, about 67 bytes a blob byte (3.9 MiB before task R9
///   slice T2 fix round 2, when lists still reserved from their counts; a
///   list now grows as it decodes, so a signature that fails holds what it
///   read: 63 nested lists each declaring 1,024 entries held 3.9 MiB at the
///   failure then, 156 bytes now). `tests/clr_metadata_memory.rs` holds
///   both under caps.
///
/// **Why 64 KiB and not closer to 124 bytes:** the ceiling must not refuse
/// what [`MAX_CLR_SIG_PARAMS`] admits. A 1,024-parameter signature whose
/// parameters are small generic instantiations needs tens of kilobytes. At
/// 64 KiB, one decode holds at most about 4.1 MiB, against more than 4 GB
/// without it, and the margin over the measured maximum is 528 times. SRM
/// has no such bound, so the host oracle pins a blob one byte over the
/// ceiling as a measured divergence.
///
/// Enforced by `clr_metadata/sig.rs` (every decode, before it reads).
pub const MAX_CLR_SIG_BYTES: usize = 65_536;

/// The longest custom-attribute value blob the value decoder reads: 65,536
/// bytes (task R9 slice T2).
///
/// A value blob (ECMA-335 II.23.3, II.22.9) is bounded otherwise only by
/// [`MAX_CLR_HEAP_BYTES_COPIED`]. Its tree is one node per argument, array
/// element and named argument, and each consumes at least one blob byte (an
/// array's count is held to the bytes left before anything is reserved, and
/// an array's elements are values under its one element type, never a copy
/// of the type per element), so this ceiling bounds the tree's nodes and
/// memory, judged on the blob's length before a byte is read. No list is
/// reserved from a count the file declares, so a value that fails holds no
/// more than what it read (fix round 1: sixteen nested arrays each claiming
/// every byte left held 32 MiB at the failure before). A longer blob
/// is refused naming this constant (`PE0131`), and nothing is allocated.
/// SRM has no such bound. A `Constant` blob has no ceiling of its own: its
/// value is at most its bytes (`clr_metadata::attributes::decode_constant`).
/// **Measured** (2026-09-27, `tests/clr_metadata_host_oracle.rs`'s
/// printout):
/// * the longest custom-attribute value of the host's 481 shipped managed
///   assemblies is 2,282 bytes (`System.Security.Cryptography.Xml.dll`);
///   both pinned winmd files (156,509 attributes) reach 233; the interop
///   fixture's 16,392-byte one is written to cross the four-byte string
///   length;
/// * the dearest value a blob at this ceiling can hold, an `object[]` of
///   boxed booleans (two bytes an element, each a boxed argument), holds
///   3.0 MiB at the decode's peak, 48 bytes a blob byte; a hostile value
///   that fails holds no more (`tests/clr_metadata_memory.rs` holds both
///   under one cap).
///
/// **Why 64 KiB and not closer to 2,282 bytes:** the margin (28 times) is
/// for real attributes that carry data (a byte array, a long schema string),
/// and at 64 KiB one decode holds at most about 3 MiB.
///
/// Enforced by `clr_metadata/attributes.rs` (every decode, before it reads).
pub const MAX_CLR_ATTR_BLOB_BYTES: usize = 65_536;

/// The most boxed values (`object` arguments, II.23.3 `0x51`) one
/// custom-attribute value may nest: 16 (task R9 slice T2).
///
/// A boxed value may be an `object[]` whose elements are boxed values, and
/// so on: the file chooses the nesting, and the decoder recurses once per
/// box, so this bounds its stack. A box at level 17 is refused naming this
/// constant (`PE0131`); SRM has no such bound. **Measured** (2026-09-27,
/// the same printout): the deepest boxing in any attribute of the shipped
/// assemblies is 1 (`DataSvcUtil.exe`), of the winmd files 0, of the
/// interop fixture 2 (an `object[]` holding a boxed array). A level holds
/// two frames of the decoder, so 16 is far from the stack's reach and far
/// above any compiler's output.
///
/// Enforced by `clr_metadata/attributes.rs` (every boxed value).
pub const MAX_CLR_ATTR_DEPTH: usize = 16;
// Wave 6 task 11b (function discovery II).

/// The most `SCOPE_TABLE_AMD64` records the SEH reader reads for one image,
/// summed over every function whose handler names a scope table (or whose
/// handler data is tested as one): 4,194,304 (2^22).
///
/// [`MAX_SCOPE_RECORDS`] bounds one table; it does not bound the product
/// with the function count, and a nameless handler is *tested* as a scope
/// table in every function that names it — a hostile image of 100,000
/// functions each claiming 65,536 plausible records would be 6.5·10⁹ reads.
/// `measured:` 2026-09-22 (`tests/pe_seh_host_oracle.rs`): the most on the
/// reference DLLs is ntdll's, a few hundred records. Once spent, the tables
/// after it are not read and `PE0113` says how many functions lost theirs.
///
/// Enforced by `pe_seh.rs` (`read_pe_seh_targets`).
pub const MAX_SCOPE_RECORDS_PER_IMAGE: u64 = 1 << 22;

/// The most bytes function discovery decodes for one image — the call walk
/// of every `.pdata` extent on x64 and the straight-line descent on x86,
/// together: 256 MiB, the jump-table decoder's figure
/// ([`MAX_DECODE_BYTES_PER_IMAGE`]) for the same reason. Each function's
/// walk is also held to [`MAX_FUNCTION_DECODE_BYTES`]. Every byte is decoded
/// at most once per walk (instruction starts are remembered), so the work is
/// linear in the ranges `.pdata` states; the ceiling bounds what a hostile
/// table of overlapping ranges could make of it. Once spent, the walks after
/// it are not made and `PE0115` says how many.
///
/// Enforced by `function_map/discovery.rs`.
pub const MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE: u64 = 256 << 20;

/// The most unproven x86 call-target candidates one map holds: 1,048,576.
/// `measured:` 2026-09-22 — `clmods.dll`, the largest x86 image in the
/// corpus, yields a few thousand. Once reached, no further candidate is
/// recorded and `PE0115` names the ceiling.
///
/// New proposals count table roots too: admission requires fewer than this
/// many retained nodes in total. Independently proved roots remain retained
/// even when their tables alone exceed this allowance; no new candidate is
/// admitted then. PE0115 and PE0370 name a refused admission and root count.
/// Enforced by `function_map/discovery.rs` and `function_map/x86.rs`.
pub const MAX_FUNCTION_CANDIDATES: usize = 1 << 20;

/// Per x86 dispatch table. The frozen discovery experiment reads 1,024
/// entries; longer tables are explicitly cut, never silently widened.
pub const MAX_X86_JUMP_TABLE_ENTRIES: usize = 1024;
/// EH4 has no count: stop after 64 validated records, also charging the
/// image-wide scope budget. This is the frozen x86 reader's bound.
pub const MAX_X86_SCOPE_RECORDS: u32 = 64;
/// Discovery requires an unchanged round as its convergence witness.
/// Sixty-four rounds preserve the measured experiment's work bound.
pub const MAX_X86_PROMOTION_ROUNDS: usize = 64;
/// The largest caller work scale x86 discovery takes
/// ([`crate::function_map::FunctionMapOptions::with_x86_work_scale`]): 64.
/// The scale multiplies, as a set, the work limits of `function_map/x86.rs`:
/// instruction visits, relation visits, relation entries, proposals,
/// dispatch-slot reads (each after its constant and its shares are taken,
/// so the `MAX_`-style constants scale with them) and the SCC allowance.
/// Everything that bounds memory or a shape stays what it is: the
/// retained-bytes ceiling, the decode-cache allowance, the shared decode
/// budget, [`MAX_FUNCTION_CANDIDATES`], [`MAX_FUNCTION_DECODE_BYTES`],
/// [`MAX_X86_JUMP_TABLE_ENTRIES`], [`MAX_X86_SCOPE_RECORDS`] and
/// [`MAX_X86_PROMOTION_ROUNDS`]. So a scaled run that would hold more refuses
/// by name, and the memory statement below stays the bound.
///
/// `measured:` 2026-11-06. 64 is the largest scale anything was measured
/// at: on the largest module of the dump corpus 64 times the work limits
/// took 6,388 s on a loaded host and peaked at 2.55 GB, and the map was
/// still cut, so more is hours per map for a caller who has no figure to
/// plan by. Relation visits at the scale are at most 64 * 2,966,000,000,
/// which fits a `u64` counter many times over.
pub const MAX_X86_WORK_SCALE: u32 = 64;

// -- x86 discovery: the memory statement (review P3 r6b; H1, M1 r6b2) -------
//
// Every structure x86 discovery retains: its bytes per unit, what bounds its
// count, and the worst case as a multiple of B, the image's decode budget
// (`4 * code + 1 MiB`, at most 256 MiB), and at the 256 MiB cap. X is the
// executable bytes the image backs; below the cap X <= (B - 1 MiB) / 4. The
// library-only bounds below the cap are V = 2.96875 B instruction visits,
// E = 0.296875 B relation entries, P = 0.140625 B proposals and S = B / 64
// dispatch slot reads (task X86-DUMP-BOUNDS; 1.25 B, 0.265625 B and
// 0.0625 B before); at the cap they are the constants (V 465,000,000,
// E 70,000,000) and P 37,748,736, S 4,194,304. C is MAX_FUNCTION_CANDIDATES
// (1,048,576 nodes). For scale: the single-threaded chrome.dll x86 map
// build, through a driver that builds the map and nothing else
// (`examples/x86_map_peak.rs`), peaks at 2.64-2.66 GB private, read exactly
// after the process exits, where the same driver without x86 discovery
// peaks at 0.43 GB (task X86-RECALL C1c, 2026-10-27; it was 3.92-3.94 GB at
// C1b). At its last round x86 discovery holds 2.21-2.23 GB of live heap (a
// counting allocator, `tests/x86_counted_bytes.rs`), about 8.3 B, with
// 42.3M decode entries, 513k pages, 550k bodies, 3.5M proposals and
// 17,417,993 relation entries.
//
// Charged to E (owner geometry, chains and conflicts); the per-unit bytes
// below are the stage-C1 estimates, and the weights the ceiling counts
// (derived in `function_map/x86.rs` and `x86/relations.rs` from the types'
// sizes, at the worst instant) are larger:
// - chain row, 8 B per strong instruction of an indexed owner, plus that
//   owner's strong copy, 5 B in the index's pools (C1c);
// - span, 12 B and a 4 B prefix maximum, plus the owner's 8 B range copy in
//   the pools, held twice while a merge into the base runs;
// - conflict, its owner's map entry and a reverse link in `back`: 81 to
//   832 B as B-tree elements (C1b), not the 48 B C1 used.
//
// Bounded by their own allowances or by quantities already bounded:
// - decode entry, 16 B (C1c), and its chain head, 4 B: 20 B, at most
//   2 X + 65,536 (the decode-cache allowance; table roots and R4's start
//   entries, at most one per node, come on top), with at most 15 ids per
//   page unused: 10 B; at the cap also at most V + C, 9.3 GB (chrome.dll's X
//   allows 5.3 GB, it holds 0.93 GB);
// - decode page, about 0.53 KiB (its 200 B record, its 272 B place map and
//   its index slot; C1c), at most 4 ceil(X / 256) + 1,024: 2.1 B, 8.3 B per
//   backed byte at any size (chrome.dll's X allows 1.1 GB, it holds
//   0.27 GB); and the current walk's state, a 512 B block per page quarter
//   it meets, at most one per fresh instruction of a walk: 512 MiB, a
//   constant;
// - relocation bits, 1 bit per byte of X: 0.03 B; the relocation set, about
//   16 B per HIGHLOW site of .reloc, follows the file's .reloc, not B;
// - body arena, 12 B per owner run and 5 B per instruction start, each at
//   most one per instruction visit, in fixed blocks (C1c): 17 V = 50.5 B;
//   7.9 GB at the cap; and a 72 B record per walked node, counted per node
//   below;
// - proposals, 12 B each (C1c), and their support adjacency, 8 B per edge:
//   20 P = 2.8 B; 0.75 GB at the cap;
// - dispatch cache, 16 B per distinct indirect jump visited (each is at least
//   two backed bytes, so at most X / 2): 2 B; and about 32 B per slot read
//   (the slot cache, the consumed-slot mark, its data interval): 0.5 B;
//   chrome.dll's X allows 1.2 GB at the cap;
// - per node, at most C of them: the node row and its address index (about
//   56 B; C1c), support and reach state (about 60 B), views (about 48 B),
//   the cached local judgement (16 B), the R3 row (32 B), the R4 row
//   (12 B), the first proposing site (4 B), the body record (72 B); and in
//   one phase at a time (C1d: charged as the largest, not their sum) a
//   full containment pass's sets and counts or the sparse cache's, about
//   400 B, or the output's row, about 350 B: 0.42 GB at C, a constant;
//   the sparse components cache's adjacency and plans, O(live), counted
//   when made;
// - walk buffers, reused across walks: the stack keeps at most 4096 entries
//   (32 KiB) between walks, and the geometry buffer one 8 B row per fresh
//   instruction of the largest walk, at most 2 * MAX_FUNCTION_DECODE_BYTES
//   rows: 16 MiB, a constant;
// - EH metadata and anchor caches: an entry per table, thunk, FS start,
//   target and collision met, and a scope anchor per anchoring instruction
//   (C1c: one per visit before), all counted when made.
//
// Total: at most about 88 B + 0.45 GB below the cap; at the cap, for an
// image backing chrome.dll's 131.8 MB of code, about 28 GB (55 B and 23 GB
// until task X86-DUMP-BOUNDS raised V, E and P below the cap and V at it:
// the body arena, the decode entries and the proposals follow them, and
// the entry terms scale by 19/17; a caller's work scale multiplies V, E, P
// and S, so these totals grow with it and MAX_X86_RETAINED_BYTES alone
// bounds such a run). Every structure now follows the image,
// but the target of 9 B (2.3 GB at the cap) is not met: each bound is four
// times the largest development row (chrome.dll, which itself peaks at
// 7.6 B) or twice the largest dump module, so their sum is well above 9 B
// before the structural slack above (entries and pages per backed byte, run
// and start rows per visit). Meeting 9 B would need margins near 1.2x over
// chrome.dll on every counter, which its own padding variants already
// approach (6% apart on visits). MAX_X86_RETAINED_BYTES, below, is what
// bounds the sum absolutely.
//
// The absolute ceiling (task X86-RECALL C1 part 2, C1b part 2, C1c part 3):
// every structure that grows with the input is counted where it grows, by
// capacity or by a weight that bounds it at the worst instant (a growing
// buffer's old and new blocks together, a B-tree's least-filled nodes, a
// hash table mid-resize, heap block rounding and headers), as one current
// value per kind, and the sum is checked against MAX_X86_RETAINED_BYTES
// before anything grows: admitted, then made, never made and then counted.
// That includes, since C1c, the scope anchors, the EH metadata and anchor
// caches (C1d: a FuncInfo's records admitted before they are read, from its
// header's counts each held to its ceiling, an EH4 table's from its record
// bound), a full containment pass's DFS stacks (a row per logical edge),
// its per-node sets, the sparse components cache (its adjacency and each
// plan, with what making it holds), the reused per-owner run buffers, the
// walk state's pool, and the relocation facts, admitted from sizes known
// before they are read (the image's runs counted first, the .reloc read
// bounded by its declared size). A sync's staging lists are counted while
// it runs; a rebuilt containment index's old one stays counted until it is
// freed, or handed to the reaper as below. The unbacked decode entries the
// allowance admits are charged only at RVAs the image does not back (C1
// finding 2), so the cache holds at most 3 X + 65,536 entries, all inside
// the ceiling. Worst case, whatever the input: MAX_X86_RETAINED_BYTES plus
// X86_UNCOUNTED_BYTES, the constant term below, with or without a probe. The
// IAT read validates names without retaining them; its interval rows and
// sorting scratch are admitted before allocation.
//
// Freed later is not freed. A call with a probe hands large blocks to the
// reaper thread so that a free is not a stretch without an ask (task
// X86-DUMP-BOUNDS fix round 5), and the growing thread goes on while they
// wait. Four kinds leave a count that way while discovery still grows: a
// list's old block (`cancel::grow_under`), a sync's staging lists (`HeavyList`),
// a span level a merge replaced (`Spans::add`) and a whole index a replay gave
// up (`Relations::release`). Each is settled **before** the count comes down:
// `Checkpoint::settle_frees` waits, asking, until the reaper has freed what
// this call handed it, and those bytes stay counted for as long as that
// takes. No charge moves, so the admissions, the counters and their peaks are
// those of a call that freed inline; only the time of the subtraction does,
// and a cancel still lands, because the wait asks. So a free deferred during
// growth is never memory the count does not see. A block under 1 MiB is
// freed inline.
//
// A cancel is not accounted for: it ends allocation. From the ask that says
// true every `Work::hold` answers no and moves nothing, a release included,
// so what the reaper still holds stays counted, and nothing admitted through
// a count is made. What no count admits stops by a plain check, because a
// stride asks only every so often and a pass entered after a cancel would run
// on. Each of these is passed by a cancel, unentered: a span merge's lists
// (`Spans::add`, paid for by weight), the walk after a replay's release, the
// round's other walks, the node order and everything after a data merge, each
// refresh of the sources, `Judgement::prepare`, the support passes, R4, both
// view refreshes of a judgement, so the selection's lists, the sync and the
// next walks' list, the rollback of a cut round and the next publication, the
// witness pass's next target, the output rows and the trace's copy of the
// rules. Every population-sized list a cancelled round could reach is on that
// list or behind a count; the rounds' path was read for them, and swept below.
//
// What still runs after a cancel, all of it transient or small: the residue
// count, and any pass of relation queries that holds no such check, as far as
// its next ask, making and freeing one list a query, a query stopping at its
// own next ask; `Nodes::order` already entered, which has no ask and allocates
// as it always does, since a cancel cannot land inside it; and the way out:
// the output's empty lists, the trace, the diagnostics' text and the
// graveyard's boxes. Measured on synthetic inputs: at **every** ask of three
// shapes, a rise of at most 24,128 B in the live bytes (2,048 owners sharing
// runs, 1,024 mutual pairs, 4,096 thunks beside a table; the same on the
// 1,024 and the 2,048, so no list of the build), and with the reaper held back
// 9,943 B handed out from a cancel in a wait, 6,430 B from one in a locally cut
// sync's release (`a_cancel_in_the_data_merge_ends_allocation`,
// `a_cancel_in_a_relation_query_ends_the_pass`,
// `a_cancel_at_any_ask_ends_allocation`, `a_cancel_in_a_wait_ends_allocation`,
// `a_cancel_in_a_cut_sync_s_release_ends_allocation`, 32 KiB each). Those
// are shapes, not a proof over inputs, and no real module was swept. A panic
// ends growth too, by unwinding: nothing waits and no probe is asked on the
// way, and what a list held goes to the reaper as it drops.
//
// Three things stand outside the sentence above, and none grows the worst
// case: what a cancelled or unwound call handed over outlives the call, and
// its count, by as long as the reaper takes; the last of a build goes
// unweighed too (`free_counted` and the engine's tail), once nothing in
// discovery grows, where it can overlap only what the caller and the map's
// own output hold; and a free returns a block to the allocator, which may
// keep it. Measured
// (C1d, `tests/x86_counted_bytes.rs`,
// a counting allocator, at every boundary and per interval's peak): on
// chrome.dll x86 the counted peak is 1.48 times the live one; on every
// in-tree image, four host DLLs and four development rows the counted bytes
// are at least the live ones; and on five synthetic inputs, each dominated
// by one kind (nodes walked, nodes alone, the decode cache, the containment
// index, the EH caches), the live bytes are at most the counted ones plus
// 1 MiB, where a halved weight of that kind shows.

/// What x86 discovery holds without counting it, because it does not grow
/// with the input (task X86-RECALL C1c part 3, C1d, C1e2): 4 MiB, the sum
/// of what can be live at once, about 2.39 MiB, and a stated slack:
/// - the export address table used to validate the IAT read: at most
///   65,536 entries of 4 B, and its read buffer beside it while it is
///   converted (the buffer's own last growth, 128 KiB beside 256 KiB, is
///   less): 512 KiB and two blocks' slack (4,160 B each);
/// - the count-only import walk's one string page, reused for every name
///   (C1e2): 4 KiB and a block's slack;
/// - the targets of one FuncInfo handed to a walk step, a list of exactly
///   its records, at most MAX_CXX_EH_STATES + MAX_CXX_EH_HANDLERS_TOTAL
///   rows of 4 B: 512 KiB and a block's slack (one EH4 table's: under
///   1 KiB). The records themselves are admitted before they are read
///   (C1d), from the header's counts, each held to its ceiling;
/// - the chain arena's last chunk beyond its rows and the first chunk's
///   doubling: 1 MiB;
/// - the walk stack kept between walks: 32 KiB; hash tables under 32
///   buckets and vectors under their first growth: under 64 KiB;
/// - the R9 journal's two lists, reused from walk to walk and charged by
///   the room a list made for the walk would have (X86-NOCF-PERF): what
///   they hold beyond that room, at most 1,024 targets of 4 B and 256
///   violation rows of 24 B, 10 KiB and two blocks' slack;
/// - the block slack (rounding and header) of a node's lists, which the
///   node weight counts by element (C1d): at most 64 lists live at once,
///   4,160 bytes each: 260 KiB;
///
/// rounded up to a whole MiB (3 MiB), and 1 MiB of slack: the walk stack's
/// and the small tables' terms are stated sizes, not derived per block,
/// and the count-only walk's other loader legs hold small bounded
/// structures they do not list, the largest of them the TLS callback list:
/// at most [`MAX_TLS_CALLBACKS`] (4,096) entries of 8 B, 32 KiB, about
/// 48 KiB with its doubling; 1 MiB is also the allowance at which the synthetic
/// inputs of `tests/x86_counted_bytes.rs` show a halved weight. Until C1e2
/// this was 34 MiB, about 31 MiB above its terms once the IAT intervals
/// were counted. That test holds the counted bytes plus this to what a
/// counting allocator sees; `function_map/x86.rs` asserts the sum.
pub(crate) const X86_UNCOUNTED_BYTES: u64 = 4 << 20;

/// Per-image decoder visits, including auxiliary calls and round memo hits.
/// `measured:` 2026-10-27 at commit 02b55dd2, over all 138 development x86
/// rows (Chromium, ByteWeight, Conti): peak 83,217,474 visits, on
/// `chromium/random-padding/x86/chrome.dll`. Four times that peak, rounded
/// up to a whole million, leaves a measured margin without changing shared
/// decode charges. A cut preserves completed decisions and names unfinished
/// work NotJudged (PE0370). Enforced by `function_map/x86.rs`.
///
/// Task X86-DUMP-BOUNDS: 333,000,000 until then. `measured:` 2026-11-03
/// over the 32-bit modules of the local dump-folder corpus
/// (`tests/x86_dump_headroom.rs`), with every x86 work limit lifted but not
/// the SCC allowance, which stopped the largest module early (see
/// [`MAX_X86_RELATION_VISITS`]): peak 232,433,482 visits, and 232,433,550 in
/// the last sweep of the corpus. Twice that peak, the headroom rule's one
/// half, rounded up to a whole million.
pub(crate) const MAX_X86_DISCOVERY_VISITS: u64 = 465_000_000;
/// Per-image relation-entry visits through implicit adjacency, dispatch
/// slots and pushed funclet targets. `measured:` 2026-10-27 at commit
/// 02b55dd2, over all 138 development x86 rows: peak 70,277,339 visits, on
/// `chromium/random-padding/x86/chrome.dll`. Four times that peak, rounded
/// up to a whole million, bounds repeated queries independently of decoded
/// bytes. A cut is local and named (PE0370). Enforced by
/// `function_map/x86.rs` and its `relations` module.
///
/// Task X86-DUMP-BOUNDS: 282,000,000 until then. `measured:` 2026-11-03
/// over the dump corpus, every x86 work limit lifted but not the SCC
/// allowance: peak 1,482,953,296 visits, 27 per byte of that module's code.
/// The units are the containment graph's queries during component selection
/// (`cause`'s conflict loop, `incoming_from`'s pass over the live owners,
/// `incoming`'s back links): an owner whose body many others overlap is
/// asked about once per querying owner. Twice that peak, rounded up to a
/// whole million.
///
/// Neither this peak nor [`MAX_X86_DISCOVERY_VISITS`]' is a finished build's
/// (corrected 2026-11-06). The SCC allowance stops that one module after a
/// few rounds, so both are a few rounds' work on it, and its map is
/// incomplete. With the allowance lifted the module meets this limit one
/// round later, and with 64 times these limits it was still cut on relation
/// visits, after about 80 times the time on a loaded host. The largest
/// relation figure of a build no SCC cut stopped is about 906 million, and
/// that build is itself short by its jump-table cuts: see
/// [`X86_RELATION_VISITS_PER_64_BUDGET_BYTES`].
/// `tests/x86_dump_headroom.rs` has the argument.
pub(crate) const MAX_X86_RELATION_VISITS: u64 = 2_966_000_000;
/// Peak stored containment rows: owner geometry, chain rows, spans and
/// conflicts (review M3: support storage and walk buffers are not counted;
/// see the memory statement above). `measured:` 2026-10-27 at commit
/// 02b55dd2, over all 138 development x86 rows: peak 17,417,993 entries, on
/// `chromium/random-padding/x86/chrome.dll`. Four times that peak, rounded
/// up to a whole million; units are retained entries, never decode bytes or
/// expanded pairs. Admission is checked before allocation, an owner's
/// chain rows together and then its spans together (C1c part 1), so a cut
/// falls before an owner's rows or before its spans, never among them; a
/// cut preserves prior
/// judgements and is named (PE0370). The counters PE0370 prints at such a
/// cut are owner-granular too (controller ruling, C1d): the entries' peak,
/// the relation visits and the bytes' peak stop at the last owner admitted
/// whole, which can leave the peak below this bound. Enforced by
/// `function_map/x86/relations.rs`.
pub(crate) const MAX_X86_RELATION_ENTRIES: u64 = 70_000_000;

/// The three library-only limits above follow the image (review H1, S2b
/// r6b2): each applies as `min(CONST, ceil(k * byte_limit))`, where
/// `byte_limit` is the decode budget the image already gets (`4 * code +
/// 1 MiB`, at most [`MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE`]) and `k`, in
/// 64ths, is four times the largest `counter / byte_limit` over the 138
/// development x86 rows, rounded up to a 64th. At the 256 MiB cap every
/// relative value lies above its constant, so the limits there are the
/// constants (chrome.dll's are unchanged), and no development row binds.
/// A small image gets small limits: an image of a few hundred KB can no
/// longer spend the 333M visits a 256 MiB budget earns.
/// Enforced by `function_map/x86.rs` (`Work::for_budget`).
///
/// Task X86-BOUNDS-M2 (adversarial review C, Medium 2): the limits are
/// also taken over the code the image backs, so they follow the bytes
/// present, not the code size the headers declare
/// ([`x86_work_limit`]). The shared decode budget itself is unchanged.
pub(crate) const fn x86_relative_limit(cap: u64, per_64: u64, byte_limit: u64) -> u64 {
    let relative = byte_limit.saturating_mul(per_64).div_ceil(64);
    if relative < cap { relative } else { cap }
}
/// A production-only x86 work limit (tasks X86-BOUNDS-M2 and
/// X86-DUMP-BOUNDS): the smallest of `cap`, `per_64_budget` 64ths of the
/// shared decode budget `byte_limit`, and `per_64_held` 64ths of the held
/// basis [`x86_held_basis`] of the `backed` executable bytes. Each term is
/// rounded up to a whole unit. Every bound the trace calls production-only
/// is made here: instruction visits, relation visits, relation entries,
/// proposals, dispatch-slot reads, and through the relation limit the
/// lookahead row's `relation_limit / 1024`. It never exceeds its
/// budget-relative term, and it follows the bytes present: a file of a few
/// KB declaring 64 MiB of `.text` gets a small file's limits.
///
/// The two `k`s of a row are separate since task X86-DUMP-BOUNDS. Until
/// then one `k` was taken over `min(byte_limit, held)` (M2), the same as
/// `min` over two terms with equal `k`s. On an image that holds the code it
/// declares the held basis is about five times the budget, so the budget
/// term binds there, and on real dump modules it bound at a work density
/// the development rows never reached (the figures are at each `k`). The
/// budget-relative `k`s were raised to cover those modules; the held `k`s
/// stay what M2 set except relation visits', so a file that holds little
/// code keeps M2's small limits, and the per-byte statement at
/// [`x86_held_basis`] stays the bound whatever the sections declare.
pub(crate) const fn x86_work_limit(
    cap: u64,
    per_64_budget: u64,
    per_64_held: u64,
    byte_limit: u64,
    backed: u64,
) -> u64 {
    let budget = x86_relative_limit(cap, per_64_budget, byte_limit);
    let held = x86_held_basis(backed)
        .saturating_mul(per_64_held)
        .div_ceil(64);
    if held < budget { held } else { budget }
}
/// The held basis of x86 discovery's production-only work bounds (task
/// X86-BOUNDS-M2, adversarial review C, Medium 2, remedy (a)):
/// `X86_WORK_BYTES_PER_BACKED_BYTE * backed + X86_WORK_BASE_BYTES`, where
/// `backed` is the executable bytes the image holds (a file's raw data, a
/// dump's captured non-zero pages; never declared zero fill), what the
/// decode-cache allowance already follows. Each bound takes its own `k` of
/// it, in 64ths ([`x86_work_limit`]).
///
/// It is the decode budget's own formula, four times the code plus 1 MiB,
/// over the code the decode cache can hold for `X` backed bytes: the `X`
/// bytes themselves and at most `2X + 65,536` entries at unbacked RVAs (the
/// allowance, [`X86_DECODE_ENTRIES_PER_BACKED_BYTE`] and
/// [`MAX_X86_UNBACKED_DECODE_ENTRIES`]), each counted as a two-byte
/// `add [eax],al` of zero fill: `4 * (X + 2 * (2X + 65,536)) + 1 MiB =
/// 20X + 1,572,864`. So a packed image whose roots lie in the zero fill it
/// declares, or a dump whose uncaptured pages read as zero fill, has the
/// work room for every entry its allowance admits (the tests
/// `a_packed_image_with_roots_in_zero_fill_keeps_its_backed_decisions` and
/// `a_partially_captured_dump_keeps_its_backed_decisions`, which `4X + 1 MiB`
/// cut).
///
/// The resulting bound on production work, for `X` backed bytes (at most
/// the file's length, unless section headers map one raw range at several
/// RVAs, when each mapping counts), whatever the sections declare, each
/// figure rounded up to a whole unit:
/// - instruction visits at most `80/64` of the held basis, `25X + 1,966,080`;
/// - relation visits at most `228/64` of it, `71.25X + 5,603,328` (task
///   X86-DUMP-BOUNDS; `21.25X + 1,671,168` at M2);
/// - retained relation entries at most `5.3125X + 417,792`;
/// - proposals at most `1.25X + 98,304`;
/// - dispatch-slot reads at most `0.3125X + 24,576`, and lookahead reads
///   at most a 1,024th of the relation visits;
/// - shared decode charges at most 15 per instruction visit (each charge
///   follows one visit and is at most 15 bytes, the closed-form R4 pass
///   included), so at most `375X + 29,491,200` bytes, and never above the
///   shared decode budget.
///
/// `measured:` 2026-11-02 (task X86-BOUNDS-M2) over the x86 equality sets
/// (development 138, C2 40, D1 100, qjs 24, SysWOW64 6; the sixth set, G4,
/// is x64 and has no x86 work bounds): on every row the held term is above
/// the budget term, so every limit was what it had been. The rows that
/// declare the most code beyond what they back, `msvs_whatever_32_Od_gvim`
/// and `_Od_vim` (both paddings: 2,818,560 backed bytes against 4,204,497
/// declared), have a held basis over three times their budget. The largest
/// ratio of any row's counter to its limit, after M2, was 0.372 (relation
/// visits, `clang-cl-22_o1_qjs.exe`: 1,325,223 of 3,566,464, 0.316 before
/// the pre-read took a relation unit per slot iteration); on chrome.dll it
/// was 0.310 (instruction visits, random padding). X86-DUMP-BOUNDS only
/// raises limits, so no ratio there can rise.
///
/// `measured:` 2026-11-03 (task X86-DUMP-BOUNDS) over 2,574 32-bit modules
/// of the local dump-folder corpus (`tests/x86_dump_headroom.rs`), with
/// every work limit lifted: the largest `counter / held basis` is 0.3241
/// instruction visits, 1.7771 relation visits, 0.0567 relation entries,
/// 0.0131 proposals and 0.0011 dispatch-slot reads. Twice each, rounded up
/// to a 64th, is at or under the held `k`s above.
/// Enforced by `function_map/x86.rs` (`Work::for_image`).
pub(crate) const fn x86_held_basis(backed: u64) -> u64 {
    backed
        .saturating_mul(X86_WORK_BYTES_PER_BACKED_BYTE)
        .saturating_add(X86_WORK_BASE_BYTES)
}
/// Work-basis bytes per backed executable byte: 20, the decode budget's
/// four per code byte over the backed byte and the two two-byte zero-fill
/// entries the allowance admits for it ([`x86_held_basis`]).
pub(crate) const X86_WORK_BYTES_PER_BACKED_BYTE: u64 =
    4 * (1 + 2 * X86_DECODE_ENTRIES_PER_BACKED_BYTE);
/// The held basis's constant term: 1,572,864, the decode budget's 1 MiB
/// floor and four times the 2 bytes of each of the allowance's 65,536
/// unbacked entries ([`x86_held_basis`]).
pub(crate) const X86_WORK_BASE_BYTES: u64 = (1 << 20) + 4 * 2 * MAX_X86_UNBACKED_DECODE_ENTRIES;
/// `k` for [`MAX_X86_DISCOVERY_VISITS`] over the decode budget: 190/64 =
/// 2.96875. `measured:` 2026-10-27 at commit 02b55dd2 (the stage-B
/// calibration run, 138 rows): largest ratio 0.310009, 83,217,474 visits
/// over a 268,435,456-byte budget, on `chromium/random-padding/x86/chrome.dll`;
/// four times that is 1.2400, and the value was 80/64 until task
/// X86-DUMP-BOUNDS. `measured:` 2026-11-03 over the dump corpus, every work
/// limit lifted: largest ratio 1.4808, on a module with every code page
/// captured; twice that, the headroom rule's one half, rounded up to a 64th.
pub(crate) const X86_DISCOVERY_VISITS_PER_64_BUDGET_BYTES: u64 = 190;
/// `k` for [`MAX_X86_DISCOVERY_VISITS`] over the held basis: 80/64, M2's
/// (dump corpus: largest ratio 0.3241, see [`x86_held_basis`]).
pub(crate) const X86_DISCOVERY_VISITS_PER_64_HELD_BYTES: u64 = 80;
/// `k` for [`MAX_X86_RELATION_VISITS`] over the decode budget: 1130/64 =
/// 17.65625. `measured:` 2026-10-27 at commit 02b55dd2: largest ratio
/// 0.261803, 70,277,339 visits over 268,435,456 bytes, on
/// `chromium/random-padding/x86/chrome.dll`; four times that is 1.0472, and
/// the value was 68/64 until task X86-DUMP-BOUNDS. `measured:` 2026-11-03
/// over the dump corpus, every work limit lifted: largest ratio 8.8222, on
/// a module with every code page captured; twice that, rounded up to a 64th.
///
/// That ratio rests on a cut build (corrected 2026-11-06): the module's jump
/// tables are cut at 1,024 entries, which stops their owners' walks, and
/// about 10% of its functions are short. Its build with the tables read
/// whole spends 951.4 million relation visits, 9.27 per budget byte and
/// 0.5248 of the limit in force, so the clean half of margin would need
/// about 1187/64. No map is wrong for it, and `tests/x86_dump_headroom.rs`
/// goes red on a rise past one half, so a rule that lets those walks go on
/// re-derives this share.
pub(crate) const X86_RELATION_VISITS_PER_64_BUDGET_BYTES: u64 = 1130;
/// `k` for [`MAX_X86_RELATION_VISITS`] over the held basis: 228/64 =
/// 3.5625 (68/64 until task X86-DUMP-BOUNDS). `measured:` 2026-11-03 over
/// the dump corpus, every work limit lifted: largest ratio 1.7771; twice
/// that, rounded up to a 64th.
pub(crate) const X86_RELATION_VISITS_PER_64_HELD_BYTES: u64 = 228;
/// `k` for [`MAX_X86_RELATION_ENTRIES`] over the decode budget: 19/64 =
/// 0.296875. `measured:` 2026-10-27 at commit 02b55dd2: largest ratio
/// 0.064887, 17,417,993 entries over 268,435,456 bytes, on
/// `chromium/random-padding/x86/chrome.dll`; four times that is 0.2595, and
/// the value was 17/64 until task X86-DUMP-BOUNDS. `measured:` 2026-11-03
/// over the dump corpus, every work limit lifted: largest ratio 0.1413, on
/// a module about half of whose code pages are captured non-zero; twice
/// that, rounded up to a 64th.
pub(crate) const X86_RELATION_ENTRIES_PER_64_BUDGET_BYTES: u64 = 19;
/// `k` for [`MAX_X86_RELATION_ENTRIES`] over the held basis: 17/64, M2's
/// (dump corpus: largest ratio 0.0567).
pub(crate) const X86_RELATION_ENTRIES_PER_64_HELD_BYTES: u64 = 17;
/// `k` for the stored DirectCall proposals, in 64ths of the decode budget:
/// 9/64 = 0.140625, with no constant (review H1 r6b2: a proposal and its
/// support edges hold 36 B, one per call visit, so the instruction-work
/// bound alone would allow 45 B per budget byte). `measured:` 2026-10-27 on
/// the 138 development rows (stage-B2 run, branch at 11fc0010 plus this
/// change at non-binding values): largest ratio 0.014092, 3,782,782
/// proposals over 268,435,456 bytes, on
/// `chromium/random-padding/x86/chrome.dll`; four times that is 0.0564, and
/// the value was 4/64 until task X86-DUMP-BOUNDS. `measured:` 2026-11-03
/// over the dump corpus, every work limit lifted: largest ratio 0.0648;
/// twice that, rounded up to a 64th. A refused proposal is a local named cut
/// (PE0370). Enforced by `function_map/x86.rs` (`propose`).
pub(crate) const X86_PROPOSALS_PER_64_BUDGET_BYTES: u64 = 9;
/// `k` for the proposals over the held basis: 4/64, M2's (dump corpus:
/// largest ratio 0.0131).
pub(crate) const X86_PROPOSALS_PER_64_HELD_BYTES: u64 = 4;
/// `k` for the dispatch slots read and cached, in 64ths of the decode
/// budget: 1/64, with no constant. Each read holds a slot-cache entry and, for
/// a code pointer, a consumed-slot mark and a data interval; the relation
/// visit bound alone would allow one per visit. `measured:` 2026-10-27, same
/// run: largest ratio 0.000708, 190,157 reads over 268,435,456 bytes, on
/// `chromium/random-padding/x86/chrome.dll`; four times that is 0.0028,
/// rounded up to a 64th. `measured:` 2026-11-03 over the dump corpus, every
/// work limit lifted: largest ratio 0.0035, under half of it. Enforced by
/// `function_map/x86.rs` (`dispatch`).
pub(crate) const X86_DISPATCH_SLOTS_PER_64_BUDGET_BYTES: u64 = 1;
/// `k` for the dispatch slots over the held basis: 1/64, M2's (dump corpus:
/// largest ratio 0.0011).
pub(crate) const X86_DISPATCH_SLOTS_PER_64_HELD_BYTES: u64 = 1;
/// The decode-cache allowance (review M1, r6b2), separate from the shared
/// decode budget, which follows declared section sizes and stays as the
/// laboratory defines it: at most `2 * backed + 65,536` entries and
/// `4 * ceil(backed / 256) + 1,024` pages, where `backed` is the executable
/// bytes the image actually holds (a file's raw data, a dump's captured
/// pages; never declared zero fill). `measured:` 2026-10-27, same run: the
/// largest entries/backed is 0.3214 (42,345,823 entries over 131,752,960
/// bytes, `chromium/random-padding/x86/chrome.dll`), and no row holds more
/// entries than backed bytes (smallest margin 1,993, on
/// `byteweight/normal-padding/x86/msvs_whatever_32_O1_pbc`); four times
/// 0.3214 is 1.29, rounded up to a whole multiple. Four development rows
/// declare executable zero fill (`msvs_whatever_32_Od_gvim` and `_Od_vim`,
/// both paddings: one section of 1,385,937 or 1,307,353 virtual bytes and no
/// raw data, 49% above the backed bytes); their entries stay below 1% of the
/// allowance. A refusal is a local named cut (PE0370). Enforced by
/// `function_map/x86.rs` (`entry_id`) and `function_map/x86/cache.rs`.
pub(crate) const X86_DECODE_ENTRIES_PER_BACKED_BYTE: u64 = 2;
/// Decode entries allowed beyond the backed multiple: 65,536 (2.2 MB of
/// entries), for a small image's entries outside its backed bytes; no
/// development row has any beyond them.
pub(crate) const MAX_X86_UNBACKED_DECODE_ENTRIES: u64 = 1 << 16;
/// Decode pages per 256 backed executable bytes: 4. `measured:` 2026-10-27,
/// same run: the largest pages / ceil(backed / 256) is exactly 1.0
/// (`byteweight/normal-padding/x86/msvs_whatever_32_O1_hidapi`, 22 pages);
/// four times that.
pub(crate) const X86_DECODE_PAGES_PER_BACKED_PAGE: u64 = 4;
/// Decode pages allowed beyond the backed multiple: 1,024 (1.2 MB).
pub(crate) const MAX_X86_UNBACKED_DECODE_PAGES: u64 = 1 << 10;
/// The absolute ceiling on the bytes x86 discovery retains (task
/// X86-RECALL C1 part 2, C1b part 2, C1c part 3): a sum over every
/// structure that grows with the input, which the memory statement above
/// names, each counted where it grows, by capacity or by a weight that
/// bounds it at the worst instant, admitted before it is made. What it
/// bounds is absolute: x86 discovery holds at most this plus
/// [`X86_UNCOUNTED_BYTES`]. A refusal is a local cut, named in PE0370; completed
/// decisions stand. The weights (derived in `function_map/x86.rs`,
/// `x86/relations.rs`, `x86/components.rs` and per module for a node):
/// chain row 8 B, span 32 B, conflict 81 to 832 B and owner record 183 B
/// (912 B the first) as B-tree elements, node 1,468 B (C1d: what it keeps,
/// one list's growth and its largest phase; 2,017 B as a sum before),
/// proposal support 96 B, dispatch slot 118 B, jump row 132 B, decode page
/// 332 B beyond its record; the decode cache, its walk-state pool, the body
/// arena, the index's heads, pools and buffers, walk buffers, proposals,
/// relocation sites, a containment pass's DFS stacks and the components
/// cache's adjacency and plans by capacity or by element as they are made.
/// 4,969,177,298 = max(1.5 x the largest weighted peak, 3 GiB), rounded up
/// (5,422,769,075 before C1d's node weight). `measured:` 2026-10-27 at
/// commit 044558b6, all 138 development x86 rows in equality mode (0
/// differences, only `jump_entries_per_table` binding, as in the lab):
/// largest weighted peak 3,312,784,865 bytes, on
/// `chromium/random-padding/x86/chrome.dll` (normal padding 3,271,220,074;
/// every other row below 25 MB). Against a counting allocator
/// (`tests/x86_counted_bytes.rs`) the counted bytes cover the live ones at
/// every boundary and each interval's counted peak its live peak; on
/// chrome.dll x86 the counted peak is 1.48 times the live one, and on five
/// synthetic inputs, each dominated by one kind, within 1 MiB. (C1b's
/// figure against the process meter, the default run's peak private bytes
/// less the opt-out run's, is a differential estimate: when the two runs
/// peak in different phases it under-states the x86 share.) At the peak on
/// chrome.dll x86, by kind: decode cache 1.02 GB, nodes 0.81 GB,
/// containment index 0.56 GB, proposals 0.41 GB, body arena 0.34 GB,
/// dispatch and EH caches 0.12 GB, relocation sites 0.04 GB, walk buffers
/// 0.6 MB, component plans 0.2 MB. Headroom on chrome.dll: 1.50.
/// Enforced by `function_map/x86.rs` (`Work::hold`).
pub(crate) const MAX_X86_RETAINED_BYTES: u64 = 4_969_177_298;

// -- The virtual-call query (task P4) ----------------------------------------

/// The most incremental-link jump stubs followed from one vtable slot: 2.
/// An ILT entry points at the function or at a thunk the table also routes,
/// so two hops reach any shape the linker emits; a ring of stubs (a hostile
/// image) stops here, and the slot is answered as a function at the last
/// stub reached.
///
/// Enforced by `virtual_calls.rs` (`decode_slot`).
pub const MAX_STUB_HOPS: usize = 2;

/// The longest receiver key the virtual-call query reads: RTTI's own
/// ceiling on a name, [`MAX_RTTI_NAME_LENGTH`] (4,096). No class of an index
/// has a longer name, so a longer key is refused as
/// `OpenReason::ReceiverUnreadable` before the demangler sees it.
///
/// Enforced by `virtual_calls.rs` (`VirtualCallIndex::roots`).
pub const MAX_KEY_TEXT: usize = MAX_RTTI_NAME_LENGTH;

/// The most characters of caller-supplied text an `OpenReason` echoes:
/// 160. An answer names the key it could not find; it does not carry a copy
/// of an arbitrarily long input (task P4 fix round 1).
///
/// Enforced by `virtual_calls.rs` (`echo`).
pub const MAX_ECHO: usize = 160;

// -- The heaps of a dump (task K1) -------------------------------------------

/// The most heaps one dump walk reports, both worlds together: 4,096.
/// `measured:` 2026-10-02 — the owner's two game dumps list 15 and 16
/// 32-bit heaps; this host's processes list a few dozen at most. A heap list
/// or scan past it stops, and the walk says `LimitReached`.
///
/// Enforced by `dump_heap/discover.rs`.
pub const MAX_HEAPS: usize = 4096;

/// The most segments one NT heap's `SegmentList` is followed for: 4,096.
/// A heap's segments grow by doubling reservations, so a real heap has
/// tens (41 across the 16 heaps of the larger owner dump).
///
/// Enforced by `dump_heap/nt.rs`.
pub const MAX_HEAP_SEGMENTS: usize = 4096;

/// The most nodes any one heap list (`SegmentList`, a segment's
/// uncommitted ranges, `VirtualAllocdBlocks`, the heap list) is followed
/// for: 1,048,576. Each node is distinct captured memory (a revisit is
/// refused as a broken list), so the walk is linear in captured bytes; the
/// ceiling bounds it on a dump whose list is long but acyclic.
///
/// Enforced by `dump_heap/nt.rs` (`walk_list`).
pub const MAX_HEAP_LIST_NODES: usize = 1 << 20;

/// The most heap blocks one dump walk reports: 16,777,216. Each block
/// occupies at least one 8-byte unit of captured heap, so a walk is linear
/// in the captured bytes anyway; this bounds the result's memory (about a
/// gigabyte at the ceiling). Reached, the walk stops reporting blocks, and
/// what is left is a gap with `LimitReached`.
///
/// Enforced by `dump_heap/nt.rs` and `dump_heap/lfh.rs`.
pub const MAX_HEAP_BLOCKS: usize = 1 << 24;

/// The most bytes of one writable section of `ntdll` searched for the heap
/// list's head: 16 MiB. `ntdll`'s `.data` is tens of kilobytes; the cap
/// stops a hostile section header from naming a gigabyte. A section past it
/// is searched up to it, and when no list is found the world's refusal is
/// `LimitReached` with this limit, not `HeapListNotFound`.
///
/// Enforced by `dump_heap/discover.rs`.
pub const MAX_HEAP_LIST_SEARCH_BYTES: u64 = 16 << 20;

/// The most candidate LFH keys a segment heap's key derivation enumerates
/// from its most constrained subsegment: 65,536. `measured:` 2026-10-02 — a
/// one-page subsegment of the witness admits a few dozen; the cap stops a
/// world whose every subsegment is a large, sparse one, and the walk then
/// says `LimitReached` with this limit and the candidates it would have
/// tried (`LfhKeyNotProven` until task K1 fix round 1).
///
/// Enforced by `dump_heap/segment.rs`.
pub const MAX_LFH_KEY_CANDIDATES: u64 = 1 << 16;

/// The most section headers of `ntdll`'s in-memory image read when the heap
/// list is searched for: 96. `ntdll` has about ten; the PE format allows
/// 65,535, and a header naming more than this is refused by name
/// (`LimitReached` with this limit and the count the header declares)
/// rather than searched in part (task K1 fix round 1).
///
/// Enforced by `dump_heap/discover.rs`.
pub const MAX_HEAP_IMAGE_SECTIONS: u64 = 96;

// ── The object census (task K2) ─────────────────────────────────────────

/// The most modules one object census analyses: 1,024. A dump's module list
/// is the dump's own, and the heavy per-module work (RTTI recovery and the
/// function map) is bounded *per module* by [`MAX_IMAGE_SIZE`] and its
/// neighbours — so without a ceiling across modules the total is
/// `records × per-module ceiling`, and a hostile dump declaring thousands of
/// records pointing at one large image multiplies it without limit (the
/// security review of 73f70865; the per-module caps being intact is why it
/// hid). The corpus's largest cells list **125** modules (`notepad`, every
/// writer, 2026-10-05), so this sits 8× above what is measured.
///
/// It is a termination guarantee and nothing else: it does not depend on any
/// classification of the input. What decides *which* modules are analysed is
/// the order — `objects/dump.rs` ranks the records by the evidence the dump
/// itself holds that types are there (a PE that parses at the declared base,
/// with an exception or export directory; then one that parses; then a base
/// the dump holds bytes at; then one it holds nothing at), deduplicated by
/// base, so this cuts the tail rather than the head and a hostile prefix of
/// empty records cannot starve the module that has the RTTI.
///
/// Enforced by `objects/dump.rs` (`module_types`, `analysis_order`).
pub const MAX_CENSUS_MODULES: usize = 1 << 10;

/// The most bytes of mapped image one object census analyses, summed over the
/// modules it analyses: 4 GiB. The companion of [`MAX_CENSUS_MODULES`]: 1,024
/// records of 1 GiB each (the per-module [`MAX_IMAGE_SIZE`]) would be a
/// terabyte, and the module count alone does not bound the work. The corpus's
/// largest cells declare **354.2 MiB** of `SizeOfImage` over their 125 modules
/// (`notepad`, 2026-10-05), so this sits 11× above what is measured.
///
/// Enforced by `objects/dump.rs` (`analysis_order`).
pub const MAX_CENSUS_IMAGE_BYTES: u64 = 1 << 32;

/// The most candidate words one object census keeps: 2,000,000. Past it
/// the scan stops, the status is `refused:cap` and a `PE0193` says so,
/// rather than growing with a hostile dump. The corpus's largest census
/// (`notepad`) keeps 25,231.
///
/// Enforced by `objects/mod.rs` (`census_under`).
pub const MAX_CANDIDATE_WORDS: u64 = 2_000_000;

/// The most stores of a vftable head the census's preparation keeps
/// ([`Prepared::stores`](crate::objects::Prepared::stores)): 1,048,576. A
/// real image has a few per class with a vftable (its constructors' and its
/// destructor's); the corpus's largest process has 10,602 (2026-10-03). A section a hostile
/// image fills with one of the three patterns matches at every byte, and
/// every match is a flow to follow. Past it the scan stops with a
/// `PE0194`, and no construction or destruction is judged.
///
/// Enforced by `objects/prepare.rs` (`find_stores`).
pub const MAX_VPTR_STORES: usize = 1 << 20;

/// The most bytes of code the census's store scan reads, over every
/// section of every module: 2 GiB. A section listed under many modules, or
/// many overlapping sections of one, is read once each, and this bounds
/// them together; the scan reads a MiB at a time, so it is time, not
/// memory, that this caps. The corpus's processes hold tens of MiB of code.
/// Past it the scan stops with a `PE0194`, and no construction or
/// destruction is judged.
///
/// Enforced by `objects/prepare.rs` (`find_stores`).
pub const MAX_STORE_SCAN_BYTES: u64 = 1 << 31;

/// The code-analysis steps one phase of the object census spends:
/// 16,777,216. Preparation (the destructor walk, each store's destructor)
/// has this many, and the census (the frames of the threads' stacks)
/// another. A step is an instruction decoded, or an entry or a store
/// examined; a flow begun costs 64. Each flow is decoded once and kept at
/// two bytes an instruction, so the steps bound the memory as well: 32 MiB
/// of flows at most, about a second of decoding. The corpus's largest
/// phase spent 167,239 in preparation and 41,439 in the census
/// (2026-10-03): a hundred times under. Past it the phase stops
/// with a `PE0194`, and what rested on it is `object.lifecycle.unknown`.
///
/// Enforced by `objects/prepare.rs` (`Budget`, `flow_from`) and
/// `objects/mod.rs` (`Lifecycle::new`).
pub const MAX_FLOW_STEPS: u64 = 1 << 24;

/// The most distinct code words the object census asks whether a call
/// precedes, over every stack: 262,144. Each is decoded once and kept. A
/// stack holds a few hundred return addresses (the corpus's largest census
/// asked about 148, 2026-10-03); a hostile one a code
/// pointer in every word. Past it the frames are not analysed (`PE0194`),
/// and an object their threads hold is `object.lifecycle.unknown`.
///
/// Enforced by `objects/mod.rs` (`Analysis::sites`).
pub const MAX_CODE_ADDRESSES: usize = 1 << 18;

/// The most entries tried for one return address, nearest first: 32.
///
/// Enforced by `objects/mod.rs` (`Analysis::identify`).
pub(crate) const MAX_ENTRY_TRIES: usize = 32;

/// The most words the object census reads from one thread's stack in one
/// world: 262,144, a 1 MiB 32-bit stack whole, 2 MiB of a 64-bit one. A
/// stack read in part is a `PE0194`, and then no construction or
/// destruction is judged.
///
/// Enforced by `objects/mod.rs` (`read_stacks`).
pub(crate) const MAX_STACK_WORDS: u64 = 1 << 18;

/// The most words the object census reads from every stack together:
/// 8,388,608 (128 MiB of `(slot, value)` pairs). A thread list can name
/// many threads with one stack, and [`MAX_STACK_WORDS`] bounds each alone.
/// The corpus's largest census read 24,771 (2026-10-03). Past it a stack
/// is read in part (`PE0194`), and no construction or destruction is
/// judged.
///
/// Enforced by `objects/mod.rs` (`read_stacks`).
pub(crate) const MAX_TOTAL_STACK_WORDS: u64 = 1 << 23;

/// The most stack slots one function's data flow tracks while it reads what
/// that function stores through its incoming `this` (task K2, ruling R1):
/// 64. A function that spills to more than that forgets its oldest slot
/// instead of growing, and a forgotten spill is a store the flow cannot
/// prove: the object's lifecycle is then `unknown`, never guessed.
///
/// Enforced by `objects/dataflow.rs` (`State::set_slot`).
pub(crate) const MAX_TRACKED_SLOTS: usize = 64;

/// The most `(stack slot, head)` frame entries the object census keeps over
/// every stack: 4,194,304. Each return-address word of a stack keeps one
/// entry per held head its function stores, so a hostile stack of one
/// return address repeated, into a function that stores many heads, grew
/// them as `words × heads` (task K2 fix round G4, M-7b). Past it the frames
/// are not analysed (`PE0194`) and an object their threads hold is
/// `object.lifecycle.unknown`.
///
/// Enforced by `objects/mod.rs` (`Analysis::stack`).
pub(crate) const MAX_FRAME_ENTRIES: u64 = 1 << 22;

/// The code-analysis steps the object census's search for deleting
/// destructors may spend, apart from the rest of the preparation: 16,777,216
/// (task K2 fix round G4, M-4: every vftable slot is tried, and on the
/// shared budget a large module's search could reach the ceiling that cuts
/// every lifecycle short). Past it the classes not reached have no seed, and
/// each of their objects' lifecycles is unknown by itself (`PE0194`, subject
/// `deleting-destructor search`).
///
/// Enforced by `objects/prepare.rs` (`destructors`).
pub(crate) const MAX_SEED_STEPS: u64 = 1 << 24;

/// The import address table slots the object census reads, over every
/// module with no vftable of its own, to find one that imports a vftable it
/// knows: 1,048,576 (task K2 fix round G5 — a `__declspec(dllimport)`
/// class's constructor inlined in such a module stores the imported head).
/// Past it every module not yet read counts as importing one: its code is
/// unread, a frame in it an uncertain boundary, an instruction pointer in
/// it an incomplete lifecycle certificate (`ip_not_read`).
///
/// Enforced by `objects/prepare.rs` (`imports_a_head`).
pub(crate) const MAX_IMPORT_SLOTS: u64 = 1 << 20;

/// The most words the object census's pool test reads from heap blocks'
/// headers, over the census: 4,194,304. Only captured words are read; heap
/// blocks a hostile walk lets overlap would read them again for each. The
/// pools past it are not reported (`PE0194`): a free slot cannot be told
/// from a live one without its header.
///
/// Enforced by `objects/mod.rs` (`header_slots`).
pub(crate) const MAX_HEADER_WORDS: u64 = 1 << 22;

/// The most words the object census reads from the modules' writable data
/// to say an object is reached from a global: 67,108,864 positions, each
/// read as a 64-bit and a 32-bit word, over the captured bytes only. **It is
/// the only bound there is** — over every writable section together, which a
/// hostile module list can repeat — and each hop over a range the dump does
/// not hold spends one of it, so a sparse section's walk is not free either
/// (task K2 stage GREEN part 2, A5). There was a share of
/// [`MAX_STACK_WORDS`] positions a section as well; it is gone, because a
/// real `.data` reached it on every corpus cell and the `PE0194` saying so
/// would have excused two of the comparator's violation checks on every
/// dump. Past this one, a `PE0194` says the `object.reach.global` proofs are
/// not all given: a proof left out lowers a tier, it never names a state.
///
/// Enforced by `objects/mod.rs` (`pointers_in`).
pub(crate) const MAX_GLOBAL_WORDS: u64 = 1 << 26;

/// The most functions the object census's destructor walk visits, over
/// every module: 65,536. Past it the walk stops with a `PE0194`, and no
/// construction or destruction is judged.
///
/// Enforced by `objects/prepare.rs` (`destructors`).
pub(crate) const MAX_DESTRUCTOR_FUNCTIONS: usize = 1 << 16;

/// The most pages of one module the object census asks whether the dump
/// holds, to name a scanned section it lacks: 65,536.
///
/// Enforced by `objects/dump.rs` (`unread_scanned`).
pub(crate) const MAX_PAGES_ASKED: u64 = 1 << 16;

// ── The module set (task MODSRC) ────────────────────────────────────────

/// The most bytes of an `IMAGE_EXPORT_DIRECTORY.Name` string the module set
/// reads when it asks an unnamed image what it calls itself: 256.
///
/// A DLL name is a file name — `MAX_PATH` is 260 and the longest in `System32`
/// on this host is under 50 — and the string is read out of guest memory, where
/// an image built to exhaust the reader can declare a `Name` RVA pointing at a
/// megabyte with no NUL. A string this reader does not finish inside the cap is
/// no name, and the image is reported by address with a `PE0220` (task MODSRC).
///
/// **Not** [`MAX_EXPORT_NAME_LENGTH`] (4096), which is the cap on an exported
/// *symbol's* name in `pe_exports.rs`: this one is the cap on the directory's
/// single `Name` field, a file name rather than a C++ mangling, so it is far
/// tighter.
///
/// Enforced by `minidump_modules/module_set.rs`.
pub const MAX_MODULE_SET_NAME: usize = 256;

/// The most `Ldr` names the module set keeps for one base when it compares the
/// sources' names (`PE0233`, task MODSRC fix round M-FINAL): an entry is in
/// three lists and two worlds, with a full and a base name each — twelve
/// spellings, of which a real process has two distinct ones — and a hostile
/// list is free to repeat one base a million times. Names past the cap are not
/// compared; the ones kept still are.
///
/// Enforced by `minidump_modules/module_set.rs`.
pub const MAX_MODULE_SET_NAMES_PER_BASE: usize = 8;

/// The most claims the data map gathers from its sources for one image
/// (task K3b): 4 Mi. Every relocated data word is a claim, so this is the
/// ceiling a hostile `.reloc` meets; the largest real figure the plan names
/// is in the hundreds of thousands (a browser DLL's relocations), and the
/// value is a first guess that task K3h sets from measurement. Claims past it
/// are not gathered, a `PE0259` names the count reached, and the map's
/// status is partial.
///
/// Enforced by `data_map.rs`.
pub const MAX_DATA_CLAIMS_PER_IMAGE: usize = 1 << 22;

/// The most items the data map holds for one image, at every level of
/// nesting (task K3b): 2 Mi. One item is about 200 bytes with its proofs, so
/// this bounds the map near 400 MiB on a hostile image. A first guess, set
/// from measurement in task K3h. Claims the arbiter would place past it are
/// not placed, the unknown gaps past it are not filled, a `PE0259` names the
/// count reached, and the map's status is partial.
///
/// Enforced by `data_map.rs`.
pub const MAX_DATA_ITEMS_PER_IMAGE: usize = 1 << 21;

/// The deepest the data map nests one item inside another (task K3b): 16
/// levels. Real nesting is two deep (an import slot in the import address
/// table, a table in a CRT group); the ceiling bounds the arbiter's descent
/// and its recursion on hostile claims nested inside each other. A claim
/// that would nest deeper is not placed, and a `PE0259` counts them.
///
/// Enforced by `data_map/arbiter.rs`.
pub const MAX_DATA_NESTING_DEPTH: usize = 16;

/// The most contested claims the data map keeps on one item (task K3b): 64.
/// A real item loses to at most a handful of rival readers; past the
/// ceiling the rivals are counted in a `PE0259`, not kept.
///
/// Enforced by `data_map/arbiter.rs`.
pub const MAX_DATA_CONTESTED_PER_ITEM: usize = 64;

/// The most contested claims the data map keeps in all (task K3b): 1 Mi,
/// half the item ceiling. Past it they are counted in a `PE0259`, not kept.
///
/// Enforced by `data_map/arbiter.rs`.
pub const MAX_DATA_CONTESTED_PER_IMAGE: usize = 1 << 20;

/// The most proofs the data map keeps on one item (task K3b): 64. An item
/// merges the claims of every reader that saw it, a handful in practice;
/// a vtable found without RTTI carries one proof per store, which a hostile
/// image can multiply. Past the ceiling proofs are counted in a `PE0259`.
///
/// Enforced by `data_map/arbiter.rs`.
pub const MAX_DATA_PROOFS_PER_ITEM: usize = 64;

/// The most proofs of one rule the data map keeps on one item (task
/// K3h-g): 8. Past it a proof of that rule is counted on the item
/// (`DataItem::repeated_proofs`, per rule id), not kept, and is no ceiling
/// reached. Measured 2026-10-10 on the K3h-d corpus's system DLLs: every
/// item that reached [`MAX_DATA_PROOFS_PER_ITEM`] was a vtable whose
/// `vptr.store` proofs, one per function storing it (constructors,
/// destructors, inlined copies), ran to 101 on `shell32.dll`, 144 on a GPU
/// driver's user-mode DLL and over a thousand on `mshtml.dll`: one rule
/// repeated, not 64 kinds of evidence. Eight keep every rule's first sites
/// and leave [`MAX_DATA_PROOFS_PER_ITEM`] the hostile-input bound it was
/// meant to be.
///
/// Enforced by `data_map/arbiter.rs`.
pub const MAX_DATA_PROOFS_PER_RULE: usize = 8;

/// The most findings the data map's arbiter records (task K3b): 4096
/// `PE0257`s. A compiler's own output has none; past the ceiling they are
/// counted in a `PE0259`, not kept.
///
/// Enforced by `data_map/arbiter.rs`.
pub const MAX_DATA_DIAGNOSTICS_PER_IMAGE: usize = 4096;

/// The arbiter's step budget for one image (task K3b): 2^28 steps, each a
/// node visited, moved, merged or a proof compared — 64 per claim at the
/// claim ceiling. Placing a real claim costs a few steps (a lookup in a
/// sorted map); overlapping or nested hostile claims cost more, and the
/// budget bounds the total whatever their pattern. Past it the remaining
/// claims are not placed, a `PE0259` names the steps spent, and the map is
/// partial. A first guess, set from measurement in task K3h.
///
/// Enforced by `data_map/arbiter.rs`.
pub const MAX_DATA_ARBITER_STEPS: u64 = 1 << 28;

/// The most calls of the CRT's `_initterm` and `_initterm_e` imports the
/// data map reads arguments from in one image (task K3c, design D2's T1):
/// 64. A CRT startup makes two (one per table), a DLL's attach path the same
/// two; past the ceiling the further calls are not read, a `PE0259` names
/// the count reached, and the map is partial. The decode that finds them is
/// bounded by [`MAX_CODE_SCAN_BYTES_PER_IMAGE`].
///
/// Enforced by `data_map/crt.rs`.
pub const MAX_CRT_CONSUMER_CALLS: usize = 64;

/// The most slots the data map reads in one CRT table (task K3c): 64 Ki. A
/// real table holds one slot per initializer of the image, tens to a few
/// thousand; a POGO record or a call argument can state any range, and a
/// table past the ceiling is refused with a `PE0259` naming the count and a
/// partial map, never read in part.
///
/// Enforced by `data_map/crt.rs`.
pub const MAX_CRT_TABLE_SLOTS: u32 = 1 << 16;

/// The most words the data map's table-shape check reads in one image (task
/// K3d): 1 Mi, sixteen tables of [`MAX_CRT_TABLE_SLOTS`] slots. The check
/// runs, before any per-image ceiling, on every direct call of a local
/// function whose two constant arguments frame a run of words, reading
/// the two null brackets and each word between them; a hostile image can
/// repeat such a call at every 19 bytes of code. A real static CRT frames
/// its tables in two to four calls of tens to a few thousand words. Past it
/// the remaining calls are not checked, a `PE0259` names the words read,
/// and the map is partial.
///
/// Enforced by `data_map/crt.rs`.
pub const MAX_CRT_SHAPE_WORDS_PER_IMAGE: u64 = 1 << 20;

/// The most functions the data map certifies by emulation in one image
/// (task K3d, design D2's T2, the K3 design's figure): 16. A static CRT has
/// one `_initterm`, one `_initterm_e`, one `__dyn_tls_init` (each TLS
/// callback is a candidate for it) and one `atexit` wrapper; the rest of
/// the budget is for images that link a CRT twice. The candidates are tried
/// in that order, and those past the ceiling are not run: a `PE0259` names
/// the count met, and the map is partial.
///
/// Enforced by `data_map/crt.rs`.
pub const MAX_CRT_CERTIFICATES: usize = 16;

/// The most instructions one certificate run executes (task K3d, the K3
/// design's figure): 4096. On the K3d globals witness (x86 and x64, `/MD`
/// and `/MT`, 2026-10-09) the static CRT's `_initterm` and `_initterm_e`
/// take 97 to 108 over their two runs, `__dyn_tls_init` 30 to 45, and the
/// `atexit` wrapper 9 or 10 before it reaches its import: the budget is
/// forty times the largest run. A run that reaches the budget is no certificate:
/// a `PE0250` names the instructions executed, and the map is partial.
///
/// Enforced by `data_map/certificate.rs`'s runs, in `sandbox.rs` (moved
/// there by task R22 S1).
pub const MAX_CERTIFICATE_STEPS: u64 = 4096;

/// The most 4 KiB pages one certificate run maps (task K3d): 512, 2 MiB —
/// the sandbox's own 20 (sentinels, table, thread block, TLS array, a
/// 64 KiB stack), the copy of the image's TLS template, and the image's
/// pages, paged in on first touch (a witness run touches under ten), and
/// the zeroed process block's page when a run reads it (task R22 S1). A
/// run that reaches it is no certificate: a `PE0250` names the pages
/// mapped, and the map is partial.
///
/// Enforced by `data_map/certificate.rs`'s runs, in `sandbox.rs` (moved
/// there by task R22 S1).
pub const MAX_CERTIFICATE_PAGES: usize = 512;

/// The most candidate bodies one anchor shape proposes for certification
/// in one image (task R22 §4.1): 32 (the `/Gs0` small-size shape, ranked
/// last, gets a quarter). A real image calls one body per role: the 25
/// System32 and SysWOW64 images of the oracle propose at most a handful
/// per shape. A hostile one can call a new decoy at every site; the
/// candidates are ranked (sizes of a page or more first, then the number
/// of sites), those past the cap are not run, a `PE0334` names the shape
/// and the count, and the answer is partial.
///
/// Enforced by `crt_helpers/answer.rs`.
pub const MAX_CRT_HELPER_CANDIDATES_PER_SHAPE: usize = 32;

/// The most instructions the CRT helper certificates of one image execute
/// in all (task R22 §4.3): 2^20. One certificate makes at most eight runs
/// of at most [`MAX_CERTIFICATE_STEPS`] each (`StackProbe` 3 + 4 anchor
/// sizes, `AllocaProbe` 4 + 4, `AllocaProbeAligned` 3 + 4, the cookie check
/// 3, the report 1), and one alloca-family body is tried as up to three
/// roles, 22 runs (fix round 1, review M3). A real body takes tens to a few
/// hundred instructions a run. Before each certificate the steps spent are
/// compared with it, so the last certificate may overshoot it by at most
/// eight runs' steps; past it the bodies left are not run, a `PE0334` names
/// the steps spent and the bodies left, and the answer is partial.
///
/// Enforced by `crt_helpers/answer.rs`.
pub const MAX_CRT_HELPER_STEPS_PER_IMAGE: u64 = 1 << 20;

/// The most sentinels one certificate run lays in its sandbox (task K3d;
/// a constant of `data_map/certificate.rs` until task K3h moved it here):
/// 192, the sandbox's one page of 16-byte stubs less the 64 tripwires that
/// follow them. A `__dyn_tls_init` candidate is run on the `__xd` table's
/// own slots, one sentinel each; a table of more slots is not run, and the
/// candidate is refused with a `PE0250` naming the slots counted.
///
/// Enforced by `data_map/certificate.rs` (the `__dyn_tls_init` refusal);
/// the sentinels are laid by `sandbox.rs` (task R22 S1).
pub const MAX_CERTIFICATE_SENTINELS: usize = 192;

/// The most distinct data addresses the data map keeps from the code (task
/// K3f): 1 Mi. Each is an address an instruction names through a fixed
/// operand, with its access widths, about 64 bytes held. A real image names
/// a few per KiB of code; a hostile one can name a new address every seven
/// bytes. Namings of new addresses past it are not kept, a `PE0259` names
/// the count reached, and the map's status is partial. A first guess, set
/// from measurement in task K3h.
///
/// Enforced by `data_map/references.rs` (through `rtti/code_scan.rs`).
pub const MAX_DATA_REFERENCED_ADDRESSES: usize = 1 << 20;

/// The longest string the data map reads at a referenced address (task
/// K3f, the K3 design's figure): 4096 bytes, its terminator excluded. A run
/// of valid characters that has not ended by then is not a string of the
/// map: a `PE0258` names it with the bytes read, a `PE0259` names how far
/// the longest such run goes (to its terminator, its section's end or the
/// scan budget; task K3h-g, it named the cap), and the map's status is
/// partial. Measured 2026-10-10 (task K3h-g): an embedded-browser DLL of
/// 127 MiB has 53 referenced runs past it, the longest 54,436 bytes to its
/// terminator; `mshtml.dll` one, of 5,710. The figure stays the design's:
/// those runs are not in the map, and the `PE0259` says how long they are.
///
/// Enforced by `data_map/references.rs`.
pub const MAX_DATA_STRING_BYTES: usize = 4096;

/// The most bytes the data map's string reader examines for one image (task
/// K3f): 64 MiB. Each referenced address costs at most
/// [`MAX_DATA_STRING_BYTES`] twice (a narrow and a wide reading), and a
/// hostile image can reference every byte of a long run of string-looking
/// bytes; this bounds the sum. Past it no further address is read as a
/// string, a `PE0259` names the bytes examined, and the map's status is
/// partial.
///
/// **What is charged** (task K3h-g): the bytes each reading looks at, up to
/// its terminator or the first unit no string holds, a chunk of 256 charged
/// before it is looked at and the rest given back. Until then each address
/// was charged its whole window, `MAX_DATA_STRING_BYTES + 2` twice, so the
/// budget ran out after about 16 Ki references however short their strings:
/// 178 modules of the K3h-d dump corpus reached it. **Measured 2026-10-10**
/// with the ceiling lifted: the embedded-browser DLL of 127 MiB (320,510
/// referenced addresses) looks at 7.1 MB, a GPU driver's user-mode DLL of
/// 65 MiB at 0.2 MB, `mshtml.dll` at 0.7 MB, `shell32.dll` at 0.3 MB. The
/// largest is a ninth of the ceiling, so the ceiling stays at 64 MiB, the
/// hostile-input bound.
///
/// Enforced by `data_map/references.rs`.
pub const MAX_DATA_STRING_SCAN_BYTES: u64 = 64 << 20;

/// The most distinct dynamic initializers the data map reads for the class
/// of a global in one image (task K3e, design D3): 16 Ki. They are the
/// targets of the `__xc` and `__xi` tables found at `Inferred` or better: a
/// real image has one per dynamically initialized global, tens to a few
/// thousand (the witness's static CRT has under forty). Past it the
/// remaining initializers are not read, a `PE0259` names the count met,
/// and the map is partial.
///
/// Enforced by `data_map/globals.rs`.
pub const MAX_DATA_INITIALIZERS: usize = 1 << 14;

/// The most bytes of one function the data map decodes for the class of a
/// global (task K3e): 4096, an initializer, the constructor it calls, the
/// `atexit` destructor it registers, or the destructor that one calls. The
/// witness's longest is under 0x100 bytes (the `/Od` virtual-base
/// constructor). A function longer than that is decoded only that far,
/// and what it would have said is open (`PE0251`). The CRT search's look
/// for the function an initializer hands on (`data_map/crt.rs`) decodes at
/// most this far too; until task K3h it kept its own copy of the figure.
///
/// Enforced by `data_map/globals.rs` (through `rtti/code_scan.rs`) and
/// `data_map/crt.rs`.
pub const MAX_INITIALIZER_BYTES: u32 = 4096;

/// The most instructions the data map decodes for the classes of the
/// globals of one image, over every initializer, constructor and
/// destructor it reads (task K3e, the K3 design's `MAX_INITIALIZER_FLOW_STEPS`):
/// 1 Mi, each instruction one step charged as it is decoded. A function's
/// summary is decoded once and kept, so many initializers calling one
/// constructor cost it once; a hostile table of distinct initializers costs
/// at most this. Past it no further function is read, a `PE0259` names the
/// steps spent, and the map is partial.
///
/// Enforced by `data_map/globals.rs`.
pub const MAX_INITIALIZER_FLOW_STEPS: u64 = 1 << 20;

/// The most units of work the data map spends on the classes of the globals
/// of one image past decoding their code (task K3e, its security review):
/// 16 Mi. A unit is a store compared with a global (each `atexit`
/// destructor's stores against each global its initializer constructs), a
/// proof merged or recorded when several initializers construct one global,
/// a store, write or array call an initializer's S1 reads, or a relocated
/// word read for a vptr. The decode itself is
/// [`MAX_INITIALIZER_FLOW_STEPS`]'s; this bounds the products of what it
/// found, which a hostile image can make quadratic (many class arrays in one
/// initializer times many destructor stores). The witness spends under
/// 10 Ki. Past it nothing further is compared or merged, the globals left
/// undecided are not claimed, a `PE0259` names the units spent, and the map
/// is partial.
///
/// Enforced by `data_map/globals.rs`.
pub const MAX_DATA_GLOBALS_WORK: u64 = 1 << 24;

/// The most bytes a class-typed global's lower bound grows by the writes
/// its initializer and its constructor make into it (task K3e): 64 KiB.
/// The item's end is the end of the run of written bytes from its start,
/// gaps of at most a pointer allowed; the witness's largest object is 40
/// bytes. A run longer than this is cut there, and the item says `AtLeast`.
///
/// Enforced by `data_map/globals.rs`.
pub const MAX_GLOBAL_EXTENT_BYTES: u32 = 1 << 16;

/// The most local functions the data map certifies by emulation as the
/// vector constructor iterator in one image (task K3e): 8. MSVC links one
/// or two (`eh vector constructor iterator`, `__ehvec_ctor`); each run is
/// bounded by [`MAX_CERTIFICATE_STEPS`] and [`MAX_CERTIFICATE_PAGES`].
/// Candidates past it are not run, a `PE0259` names the count met, and the
/// map is partial.
///
/// Enforced by `data_map/globals.rs`.
pub const MAX_VECTOR_ITERATOR_CERTIFICATES: usize = 8;

/// The most bytes of a module's data the dump door compares between the
/// dump and the image file to tell each item's [`ValueOrigin`] (task K3g):
/// 256 MiB. Every item at every level is read once, its children again, so a
/// module costs its data sections times the nesting depth at most; the
/// witness's modules cost under 64 KiB. Each 4 KiB read is charged before it
/// is made; past the ceiling the items left keep
/// [`ValueOrigin::Memory`](crate::data_map::ValueOrigin::Memory) (not told
/// apart), a `PE0259` names the bytes compared, and the map is partial.
///
/// Enforced by `data_map/dump.rs`.
///
/// [`ValueOrigin`]: crate::data_map::ValueOrigin
pub const MAX_DATA_DUMP_COMPARE_BYTES: u64 = 1 << 28;

/// The most bytes of its current value one item carries from a dump (task
/// K3g): 256. A word, a vtable head, a short string; the item's range says
/// where the rest is, and [`DumpValue::truncated`](crate::data_map::DumpValue)
/// says it was cut.
///
/// Enforced by `data_map/dump.rs`.
pub const MAX_DATA_ITEM_VALUE_BYTES: usize = 256;

/// The most census objects the dump door examines when it joins the census
/// to the class globals of one module (task K3g): 64 Ki. A census holds at
/// most one object of each width at a start, so a well-formed one costs a
/// global at most two; a hostile census with many objects at one global is
/// charged object by object before each is compared. Past it the globals
/// left keep their static tier, a `PE0259` names the objects examined, and
/// the map is partial.
///
/// Enforced by `data_map/dump.rs`.
pub const MAX_DATA_CENSUS_JOIN_OBJECTS: u64 = 1 << 16;

/// The most entries of one module-local onexit table the dump door decodes
/// (task K3g, the K3 design's `MAX_ONEXIT_ENTRIES`): 64 Ki. The count is
/// what the table's own decoded bounds declare, so it is never trusted for
/// an allocation; each entry is charged before it is read. A table that
/// declares more is decoded up to the ceiling, a `PE0259` names the count it
/// declared, and the map is partial.
///
/// Enforced by `data_map/dump.rs`.
pub const MAX_ONEXIT_ENTRIES: u64 = 1 << 16;

/// The most pieces one [`PieceMemory`](crate::piece_memory::PieceMemory) maps
/// (task ARCH-AUDIT-2a1, VectRE request R37.1): 2^18 = 262,144.
///
/// Sized (2026-10-16) from VectRE's big-dump track, BD-1..BD-9: a process of
/// 10^5 memory regions, each a piece; the ceiling is 2.6 times that. A
/// dumper folder seen so far (AdenLand, 3,930 regions and 154 modules) is
/// 1.5% of it. Cost per piece before any is opened: the `Piece` the caller
/// built (`size_of::<Piece>()` is 64 bytes on x64, plus its path's heap bytes)
/// and 16 bytes of index; at the ceiling about 30 MB with 40-byte paths. Per distinct file, two
/// open handles (ours, and the one `memmap2` duplicates into the map) and one mapped view on a local fixed disk, whose bytes are page cache, not this
/// process's (a file elsewhere: one handle, and each piece copied into private memory on its first touch). The count comes from the caller, so it is held to the ceiling
/// before anything is reserved or opened (`PieceRefusal::TooMany`, `PE0276`).
pub const MAX_SNAPSHOT_PIECES: usize = 1 << 18;

/// The most modules one `ProcessSnapshot` lists (task ARCH-AUDIT-2a1): 2^17
/// = 131,072.
///
/// Sized (2026-10-16) from VectRE's big-dump track, whose stated figure is
/// 10^5 regions (BD-1..BD-9); a module count for those dumps was not handed
/// over (an open question to VectRE in the task's report). Every module is at
/// least one region, so the count is bounded by the regions; the ceiling is
/// above 10^5, and 851 times AdenLand's 154 modules.
/// Cost per module before its file is searched: its `SnapshotModule` (about
/// 200 bytes and its name and path) and a slot for the one search; a found
/// file is loaded lazily, one search per module, each bounded by
/// `MAX_DISK_IMAGE_FILE_SIZE`; at the ceiling about 40 MB before any search. Refused past it (`SnapshotRefusal::TooManyModules`).
pub const MAX_SNAPSHOT_MODULES: usize = 1 << 17;

/// The most threads one `ProcessSnapshot` lists (task ARCH-AUDIT-2a1): 2^16
/// = 65,536.
///
/// Sized (2026-10-16) from VectRE's big-dump track, whose stated figure is
/// 10^5 regions (BD-1..BD-9); a thread count for those dumps was not handed
/// over (an open question to VectRE in the task's report). Every thread owns a
/// stack and a TEB, two regions at least, so 10^5 regions bound it near 5 *
/// 10^4; the ceiling is above that. Cost per thread:
/// its `SnapshotThread`, up to 0x4d0 bytes of `CONTEXT` and a few words, so
/// about 85 MB at the ceiling. Refused past it (`SnapshotRefusal::TooManyThreads`).
pub const MAX_SNAPSHOT_THREADS: usize = 1 << 16;

/// The largest dumper manifest `dump_folder::DumpFolder::load` reads (task
/// ARCH-AUDIT-2a2): 256 MiB, refused by its size before a byte is read.
///
/// Sized (2026-10-19) from the corpus: 1,011 to 1,099 bytes per listed
/// region, everything included; the largest seen is 13,876,172 bytes for
/// 13,628 rows (the local corpus's largest v2 folder). VectRE's big-dump track's
/// 10^5 regions are about 110 MB, so the cap is a 2.3x margin over it, and it
/// is VectRE's own cap. Cost: the manifest is streamed (64 KiB buffer), so
/// the memory a read takes is what it keeps, not the file.
pub const MAX_DUMP_MANIFEST_BYTES: u64 = 256 << 20;

/// The most region rows one dumper manifest lists (task ARCH-AUDIT-2a2):
/// 2^18 = 262,144, refused past it (`PE0280`).
///
/// Sized (2026-10-19): 2.6 times VectRE's big-dump track's 10^5 regions; the
/// largest seen is 13,628. Cost per row: its record (about 300 bytes with its
/// strings), then a `SnapshotRegion` (about 56 bytes) and a `FolderRegion`
/// (about 120 bytes and its strings).
pub const MAX_DUMP_REGION_ROWS: usize = 1 << 18;

/// The most holes all of one manifest's entries declare together (task
/// ARCH-AUDIT-2a2): 2^18, refused past it (`PE0280`).
///
/// Sized (2026-10-19): the largest seen is 403 in one folder; a hole splits
/// a piece, so this bounds the pieces the holes add (each 16 bytes as read).
pub const MAX_DUMP_HOLES: usize = 1 << 18;

/// The most artifacts one manifest lists (task ARCH-AUDIT-2a2): 2^19,
/// refused past it (`PE0280`).
///
/// Sized (2026-10-19): about one per file of the folder; the largest seen
/// is 9,804. About 200 bytes each with their strings.
pub const MAX_DUMP_ARTIFACTS: usize = 1 << 19;

/// The most module observations one manifest lists (task ARCH-AUDIT-2a2):
/// 2^18, refused past it (`PE0280`).
///
/// Sized (2026-10-19): twice `MAX_SNAPSHOT_MODULES` (the loader lists a
/// module twice at most, seen: the main image at one base); the largest seen is
/// 170. About 64 bytes each and their strings.
pub const MAX_DUMP_OBSERVATIONS: usize = 1 << 18;

/// The most distinct producer warning codes one folder's `PE0287` note
/// keeps apart (task ARCH-AUDIT-2a2): 256; warnings of further codes are
/// counted together.
///
/// Sized (2026-10-19): 4 to 6 distinct codes per folder seen. Cost: a count
/// and four examples per code.
pub const MAX_DUMP_PRODUCER_WARNING_CODES: usize = 256;

/// The most bytes of one module's producer appendix (`.idata2`, the
/// derived image extension) kept off the address space (task
/// ARCH-AUDIT-2a2): 16 MiB; a longer one is not kept (`PE0284`).
///
/// Sized (2026-10-19): the largest seen is 100 KiB (one module), 1.9 MB for
/// all 152 of the largest v1 folder's together, so 160 times the largest. Held in
/// memory, per module.
pub const MAX_PRODUCER_APPENDIX_BYTES: usize = 16 << 20;

/// The deepest nesting of objects and arrays the dumper manifest reader
/// (`dump_folder/json.rs`) follows (task ARCH-AUDIT-2a2, design §4.4); a
/// deeper manifest is refused (`PE0280`).
///
/// Sized (2026-10-19): the deepest path seen is 7 levels over the corpus's
/// manifests, so 16 is a margin of more than two. Cost: one stack frame of
/// the reader per level.
pub(crate) const MAX_DUMP_JSON_DEPTH: u32 = 16;

/// The most elements a dumper manifest list with no ceiling of its own may
/// hold (hints, header changes, the holes of one entry, a context's groups),
/// enforced by `dump_folder/json.rs` (task ARCH-AUDIT-2a2); past it the
/// manifest is refused (`PE0280`).
///
/// Sized (2026-10-19): the region rows' ceiling, 2^18. Each element is at
/// least two bytes of the manifest, so the manifest's own size bounds it far
/// below this; the ceiling is the guarantee.
pub(crate) const MAX_DUMP_SMALL_LIST: usize = 1 << 18;

/// How many ranges `loader_written::loader_written_ranges_with` derives from one image at
/// most (review 2a1 A I9). Sized 2026-10-16: a module's ranges are its IAT
/// and delay-IAT slots (each held to `MAX_IAT_SLOTS`, 2^20, already), a
/// handful of load-config slots, and one per DVRT `rel32` site, which no other
/// ceiling bounds (2 bytes of file each, so a 1 GiB image could declare 5 x
/// 10^8). The Q1 corpus (124 dumps, 4,112 modules) had 1,660 `rel32` sites in
/// all, and its largest IAT a few thousand slots; 2^21 is two IATs at their
/// own ceiling. Cost: 12 bytes a range, 24 MiB at the ceiling, plus the
/// origin table's spans (one per range at most). Crate-private: it bounds an
/// internal table, and a module past it is named by its `PE0278` note.
pub(crate) const MAX_LOADER_WRITTEN_RANGES: usize = 1 << 21;

// Task R21: `rdex::function_probe` (behind the `oracle` feature). The
// defaults of the probe's caller-set limits, each with the ceiling above
// which a caller's value is refused (`ProbeRefusal::LimitAboveCeiling`,
// before any run), and the probe's fixed bounds. Not `MAX_*`-named because
// they are a probe's work bounds, not reader allocation caps; they live here
// so the ceilings census can enumerate them all the same. Dated 2026-10-23
// (the R21 design, revision 4).

/// The default instruction budget of one probe run: 20,000, VectRE's own
/// summary fuel (`VECTRE_SUMMARY_FUEL`), so the reach rdex reports compares
/// like with like with the consumer's 2,603 of 9,546 runs. A run that
/// reaches it ends `StepLimit`, which is no verdict on the function.
///
/// Enforced by `function_probe` (the probe's `on_code`).
pub const PROBE_MAX_STEPS: u64 = 20_000;

/// The highest `max_steps` a caller may set: 10,000,000, 500 times the
/// default. The probe's per-run model log grows at most one entry per step,
/// so this ceiling is what bounds it, and with it the report's memory.
pub const PROBE_MAX_STEPS_CEILING: u64 = 10_000_000;

/// The default bound on bytes one probe run writes: 1 MiB. A REP string
/// instruction counts as one step however many elements it writes, so the
/// step budget alone does not bound REP work; a function that writes more
/// than a mebibyte on synthetic inputs is not a summary case. Reaching it
/// ends the run `WorkLimit { bound: BytesWritten }`.
///
/// Counts completed guest stores and metered shim writes. Committing zeroed
/// pages spends accesses only. Enforced by the probe hooks and shim work bridge.
pub const PROBE_MAX_BYTES_WRITTEN: u64 = 1 << 20;

/// The highest `max_bytes_written` a caller may set: 1 GiB.
pub const PROBE_MAX_BYTES_WRITTEN_CEILING: u64 = 1 << 30;

/// The default bound on data accesses (reads and writes, one per element of
/// a REP form) of one probe run: 2^20. It counts iterations, not bytes: the
/// read-only forms (`repne scasb` with `rcx = -1`, the classic `strlen`)
/// write nothing, so only this bound stops them. 20,000 ordinary steps make
/// a few tens of thousands of accesses, so it bites only on REP work.
/// Reaching it ends the run `WorkLimit { bound: Accesses }`.
///
/// Enforced by `function_probe` (the probe's `on_mem_read` and
/// `on_mem_write`).
pub const PROBE_MAX_ACCESSES: u64 = 1 << 20;

/// The highest `max_accesses` a caller may set: 2^30.
pub const PROBE_MAX_ACCESSES_CEILING: u64 = 1 << 30;

/// The memory a guest may have committed through `VirtualAlloc` at once: 512
/// MiB. Every committed page is this process's memory, and running out of that
/// ends the process. Past the limit the call fails as the host's does when it
/// cannot back a commit. Larger than any image's unpacking buffer seen here.
pub const MAX_GUEST_COMMIT: u64 = 512 << 20;

/// The defaults of one `rdex::emulate` run. The ceilings are the probe's, and
/// [`MAX_GUEST_COMMIT`]. Instructions: 1,000,000, far above the pilot's longest
/// decryptor (under 200,000).
pub const EMULATE_MAX_STEPS: u64 = 1_000_000;
/// Data accesses: 2^24, one per byte of [`EMULATE_MAX_BYTES_WRITTEN`].
pub const EMULATE_MAX_ACCESSES: u64 = 1 << 24;
/// Bytes written: 16 MiB, an unpacked image.
pub const EMULATE_MAX_BYTES_WRITTEN: u64 = 16 << 20;
/// Bytes committed through `VirtualAlloc`: 128 MiB.
pub const EMULATE_MAX_COMMIT: u64 = 128 << 20;
/// Written bytes returned to the caller: 16 MiB.
pub const EMULATE_MAX_RETURNED: usize = 16 << 20;
/// The highest `max_returned` a caller may set: 64 MiB. The buffer arguments
/// are bounded by it too, and each is copied in one piece between two asks of
/// the cancel probe.
pub const EMULATE_MAX_RETURNED_CEILING: usize = 64 << 20;
/// The step records one trace holds: 64 MiB. Past it they are counted.
pub const EMULATE_MAX_TRACE: usize = 64 << 20;
/// Bytes whose origin one call asks for: 4,096. Each may have a record.
pub const EMULATE_MAX_ORIGIN: u64 = 4096;
/// The largest section alignment of an image that `EmulationEnvironment::program_file`
/// writes: 1 MiB. The file says it, and up to that much is added to it twice.
#[cfg(feature = "emulate")]
pub(crate) const MAX_PROGRAM_FILE_ALIGNMENT: usize = 1 << 20;

/// The default number of coalesced write ranges one report lists: 4,096;
/// past it the report counts them (`writes_truncated`, `PE0340`), so the
/// report's size stays linear in the cap.
pub const PROBE_MAX_WRITES_RECORDED: usize = 4_096;

/// The highest `max_writes_recorded` a caller may set: 2^20.
pub const PROBE_MAX_WRITES_RECORDED_CEILING: usize = 1 << 20;

/// The default number of calls one report lists: 1,024; past it the report
/// counts them (`calls_truncated`, `PE0341`).
pub const PROBE_MAX_CALLS_RECORDED: usize = 1_024;

/// The highest `max_calls_recorded` a caller may set: 2^20.
pub const PROBE_MAX_CALLS_RECORDED_CEILING: usize = 1 << 20;

/// The most unmodelled imports one run continues past with a placeholder
/// under `ContinueUnchecked`: 16. The 17th ends the run (`PE0339`), which
/// bounds how far a run built on placeholders can go.
pub const PROBE_MAX_UNCHECKED_CALLS: u32 = 16;

/// The most argument slots a probe input may carry: 32. Above it the probe
/// refuses (`TooManyArguments`); the argument slots also index the probe
/// arena's scratch pages (slot `80 + j`), so the bound sizes the arena.
pub const PROBE_MAX_ARG_SLOTS: usize = 32;

/// The most sentinel stack words a probe input may ask for: 64. It keeps
/// the plain sentinel formula collision-free and sizes the arena's stack
/// slots (`16 + k`).
pub const PROBE_MAX_STACK_WORDS: u16 = 64;

/// The most forwarder steps and own-IAT stub hops followed when naming a
/// dump's IAT slot or deriving an x86 import's pop: 4. A chain past it is
/// `ExportRedirected` (naming) or an unknown pop (derivation).
pub const PROBE_MAX_FORWARD_HOPS: u8 = 4;

/// The most instructions the bounded decode of one export walks when it
/// derives an x86 import's stack pop: 4,096, each address once. A hostile
/// export costs at most this; the bound reached makes the pop unknown.
pub const PROBE_POP_DECODE_MAX_INSTRUCTIONS: usize = 4_096;

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    /// Every `const MAX_*` declared under `rdex/src`, as `(file, name)`,
    /// excluding this module.
    fn max_constants_outside_the_registry() -> Vec<(String, String)> {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&src, &mut files);
        let mut found = Vec::new();
        for path in files {
            if path.file_name().and_then(|n| n.to_str()) == Some("limits.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a source file under rdex/src");
            for line in text.lines() {
                if let Some(name) = declared_max_constant(line) {
                    let rel = path
                        .strip_prefix(&src)
                        .expect("under src")
                        .to_string_lossy()
                        .replace('\\', "/");
                    found.push((rel, name.to_string()));
                }
            }
        }
        found
    }

    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("readable directory") {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    /// `const MAX_FOO: T = …;` with or without `pub`/`pub(…)` in front — the
    /// name, or `None` for a line that declares no such constant. A `use` of
    /// one, a re-export, and a mention in prose are not declarations.
    fn declared_max_constant(line: &str) -> Option<&str> {
        let mut rest = line.trim_start();
        if let Some(after_pub) = rest.strip_prefix("pub") {
            let after_pub = match after_pub.strip_prefix('(') {
                Some(inside) => &inside[inside.find(')')? + 1..],
                None => after_pub,
            };
            if !after_pub.starts_with(char::is_whitespace) {
                return None;
            }
            rest = after_pub.trim_start();
        }
        let after = rest.strip_prefix("const ")?.trim_start();
        if !after.starts_with("MAX_") {
            return None;
        }
        let end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        Some(&after[..end])
    }

    /// The ratchet behind D7: a `MAX_*` declared beside its reader instead of
    /// here is a ceiling the census cannot enumerate.
    #[test]
    fn every_max_constant_under_rdex_src_lives_in_the_registry() {
        let outside = max_constants_outside_the_registry();
        assert!(
            outside.is_empty(),
            "{} `const MAX_*` declaration(s) under rdex/src live outside limits.rs. Move each into rdex/src/limits.rs with a one-line reason and the reader that enforces it, and `pub use` it from the old path:\n{}",
            outside.len(),
            outside
                .iter()
                .map(|(file, name)| format!("  {file}: {name}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// The detector reads a declaration, not a mention — otherwise every
    /// `pub use limits::MAX_IMAGE_SIZE;` re-export would fail the ratchet.
    #[test]
    fn a_re_export_or_a_mention_is_not_a_declaration() {
        assert_eq!(
            declared_max_constant("pub const MAX_X: u32 = 1;"),
            Some("MAX_X")
        );
        assert_eq!(
            declared_max_constant("    pub(crate) const MAX_Y_2: usize = 2;"),
            Some("MAX_Y_2")
        );
        assert_eq!(
            declared_max_constant("const MAX_Z: u64 = 3;"),
            Some("MAX_Z")
        );
        assert_eq!(declared_max_constant("pub use crate::limits::MAX_X;"), None);
        assert_eq!(declared_max_constant("/// bounded by MAX_X above"), None);
        assert_eq!(declared_max_constant("const MIN_X: u32 = 1;"), None);
        assert_eq!(declared_max_constant("publicconst MAX_X: u32 = 1;"), None);
    }

    /// Every ceiling the data map runs under, by the `Enforced by` line
    /// of its documentation: `(name, enforced by a data_map reader)`.
    fn data_map_ceilings() -> Vec<String> {
        let text = include_str!("limits.rs");
        let mut out = Vec::new();
        let mut data_map = false;
        for line in text.lines() {
            let trimmed = line.trim_start();
            if let Some(doc) = trimmed.strip_prefix("///") {
                if doc.contains("Enforced by `data_map") {
                    data_map = true;
                }
                continue;
            }
            if let Some(name) = declared_max_constant(line)
                && data_map
            {
                out.push(name.to_string());
            }
            data_map = false;
        }
        out
    }

    /// VectRE's sign-off condition for the data map (2026-10-09): "limits
    /// are constants in `rdex::limits`" — every one the map runs under is
    /// re-exported by the facade, so a ceiling a `PE0259` names is one
    /// VectRE can read (task K3h). A new ceiling whose documentation says
    /// it is enforced by a `data_map` reader and that `facts.rs` does not
    /// re-export is red here.
    #[test]
    fn every_data_map_ceiling_is_a_facade_constant() {
        let ceilings = data_map_ceilings();
        assert!(
            ceilings.len() >= 28,
            "only {} data-map ceilings were found by their `Enforced by` lines: the parse is not reading limits.rs",
            ceilings.len()
        );
        let facts = include_str!("facts.rs");
        let code: String = facts
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let missing: Vec<&String> = ceilings
            .iter()
            .filter(|name| {
                !code
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .any(|word| word == name.as_str())
            })
            .collect();
        assert!(
            missing.is_empty(),
            "{} data-map ceiling(s) are not re-exported by rdex::facts: {missing:?}. Add each to a `pub use crate::limits::{{…}}` in rdex/src/facts.rs and to the open block of rdex/facts.recorded",
            missing.len()
        );
    }

    /// The registry is not empty and holds what the crate started with — a
    /// walk that found no files would make the ratchet above pass for the
    /// wrong reason.
    #[test]
    fn the_registry_holds_the_constants_this_crate_started_with() {
        let text = include_str!("limits.rs");
        for name in [
            "MAX_IMAGE_SIZE",
            "MAX_EXCEPTION_DIRECTORY_SIZE",
            "MAX_EXPORT_ENTRIES",
            "MAX_EXPORT_NAME_LENGTH",
            "MAX_RELOCATION_BLOCKS",
            "MAX_DEBUG_ENTRIES",
            "MAX_DEBUG_PAYLOAD_SIZE",
            "MAX_TLS_CALLBACKS",
            "MAX_CHAIN_DEPTH",
            "MAX_SCOPE_RECORDS",
            "MAX_GUEST_STRING_BYTES",
            "MAX_USER_ADDRESS_64",
            "MAX_USER_ADDRESS_32",
            "MAX_UNWIND_FRAMES",
            "MAX_CHAIN_RECORDS",
            "MAX_GUEST_CALL_DEPTH",
            "MAX_WIDE_COMPARE_UNITS",
            "MAX_SCAN_UNITS",
            "MAX_REGION_SCAN_BYTES",
            "MAX_RICH_ENTRIES",
            "MAX_RICH_HEADER_SCAN",
            "MAX_DYNAMIC_RELOCATION_TABLE_SIZE",
            "MAX_STRING_TABLE_BLOCK_SIZE",
            "MAX_EMBEDDED_IMAGE_SCAN_BYTES",
            "MAX_EMBEDDED_IMAGES",
            // Task R40: the resource walk's work and name ceilings.
            "MAX_RESOURCE_ENTRIES",
            "MAX_RESOURCE_NAME_UNITS",
            // Wave 6 task 7 (imports out of a dump, forwarders, the API
            // set). Appended for the convention's sake rather than for a
            // ratchet: this list is an anti-vacuity floor, and
            // `every_max_constant_under_rdex_src_lives_in_the_registry` is
            // what actually holds the registry complete.
            "MAX_APISET_ENTRIES",
            "MAX_APISET_VALUES",
            "MAX_APISET_MAP_SIZE",
            "MAX_FORWARDER_DEPTH",
            "MAX_IAT_SLOTS",
            "MAX_IAT_CANDIDATES",
            "MAX_IMPORT_DESCRIPTORS",
            "MAX_IMPORT_NAME_LENGTH",
            "MAX_IMPORT_NAME_BYTES",
            // Wave 6 task 6 (review M9): the positive half of the ratchet
            // has to grow with the registry, or a constant deleted here
            // is only caught when its reader stops compiling.
            "MAX_RTTI_CLASSES",
            "MAX_RTTI_VTABLES",
            "MAX_RTTI_BASES_PER_CLASS",
            "MAX_RTTI_NAME_LENGTH",
            "MAX_RTTI_TREE_DEPTH",
            "MAX_VTABLE_SLOTS",
            "MAX_ITANIUM_PRELUDE_WORDS",
            "MAX_VTT_ENTRIES",
            "MAX_RTTI_CANDIDATES",
            "MAX_RTTI_DIAGNOSTICS_PER_CODE",
            "MAX_HIERARCHY_PATH_DEPTH",
            "MAX_HIERARCHY_PATHS",
            "MAX_HIERARCHY_PATH_STEPS",
            "MAX_RTTI_SLOTS_PER_IMAGE",
            "MAX_CODE_SCAN_BYTES_PER_IMAGE",
            "MAX_TYPE_CODE_SCAN_BYTES_PER_IMAGE",
            "MAX_CODE_SCAN_STORES_PER_IMAGE",
            "MAX_DEMANGLED_LEN",
            // Wave 6 task 8 (dumps).
            "MAX_CALL_STACK_FRAMES",
            "MAX_SCAN_SLOTS",
            "MAX_LDR_ENTRIES",
            "MAX_LDR_NAME_BYTES",
            "MAX_HIDDEN_MODULE_CANDIDATES",
            "MAX_COMMENT_STREAM_SIZE",
            "MAX_DISK_IMAGE_FILE_SIZE",
            "MAX_SYMBOL_STORES",
            // PDB-STORE: the identity reader's two ceilings.
            "MAX_PDB_BLOCK_SIZE",
            "MAX_PDB_STREAMS",
            // x86-call-stack tier 1: the frame-data program evaluator.
            "MAX_FRAME_PROGRAM_TOKENS",
            "MAX_FRAME_PROGRAM_STACK",
            "MAX_FRAME_PROGRAM_VARIABLES",
            // x86-call-stack tier 2: stack height from code.
            "MAX_STACK_HEIGHT_STEPS",
            "MAX_STACK_HEIGHT_STEPS_PER_FRAME",
            "MAX_STACK_HEIGHT_CALLEE_DEPTH",
            // Wave 6 task 6b (pointer tables).
            "MAX_POINTER_TABLES",
            "MAX_POINTER_TABLE_SLOTS_PER_IMAGE",
            "MAX_POINTER_TABLE_SLOTS",
            "MAX_JUMP_TABLE_ENTRIES",
            "MAX_FUNCTION_DECODE_BYTES",
            "MAX_DECODE_BYTES_PER_IMAGE",
            "MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE",
            // Task R13 (VectRE R13).
            "MAX_DECODE_BYTES_PER_IMAGE_BYTE",
            // Wave 6 task H1 (hostile input).
            "MAX_MEMORY_INFO_ROWS",
            "MAX_HIDDEN_MODULES",
            "MAX_DISPATCH_NESTING",
            "MAX_MSVC_MANGLED_LENGTH",
            "MAX_MANGLED_LENGTH",
            // Wave 6 task 12 (the .NET metadata tables).
            "MAX_CLR_STREAMS",
            "MAX_CLR_VERSION_LENGTH",
            "MAX_CLR_TABLE_ROWS",
            "MAX_CLR_TOTAL_ROWS",
            "MAX_CLR_NAME_LENGTH",
            "MAX_CLR_HEAP_BYTES_COPIED",
            "MAX_CLR_NESTING_DEPTH",
            // Task R9 slice T1 (the signature decoder).
            "MAX_CLR_SIG_DEPTH",
            "MAX_CLR_SIG_PARAMS",
            "MAX_CLR_SIG_BYTES",
            // Task R9 slice T2 (interop tables and attribute values).
            "MAX_CLR_ATTR_BLOB_BYTES",
            "MAX_CLR_ATTR_DEPTH",
            // Wave 6 task 11b (function discovery II).
            "MAX_SCOPE_RECORDS_PER_IMAGE",
            "MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE",
            "MAX_FUNCTION_CANDIDATES",
            "MAX_X86_JUMP_TABLE_ENTRIES",
            "MAX_X86_SCOPE_RECORDS",
            "MAX_X86_PROMOTION_ROUNDS",
            "MAX_X86_WORK_SCALE",
            "MAX_X86_DISCOVERY_VISITS",
            "MAX_X86_RELATION_VISITS",
            "MAX_X86_RELATION_ENTRIES",
            "MAX_X86_UNBACKED_DECODE_ENTRIES",
            "MAX_X86_UNBACKED_DECODE_PAGES",
            "MAX_X86_RETAINED_BYTES",
            // Task P4 (the virtual-call query).
            "MAX_STUB_HOPS",
            "MAX_KEY_TEXT",
            "MAX_ECHO",
            // Task MODSRC (the authoritative module set).
            "MAX_MODULE_SET_NAME",
            "MAX_MODULE_SET_NAMES_PER_BASE",
            // Task R22 S2 (the CRT helpers' anchors and step budget).
            "MAX_CRT_HELPER_CANDIDATES_PER_SHAPE",
            "MAX_CRT_HELPER_STEPS_PER_IMAGE",
        ] {
            assert!(
                text.lines().any(|l| declared_max_constant(l) == Some(name)),
                "limits.rs no longer declares {name}"
            );
        }
        let mut files = Vec::new();
        walk(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        assert!(
            files.len() > 20,
            "the walk saw only {} source files, so it is not walking rdex/src",
            files.len()
        );
    }
}
