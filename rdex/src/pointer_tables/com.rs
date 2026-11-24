//! The known-interface table, and the code-derived rule that recognises a
//! `QueryInterface` (see [`crate::pointer_tables`](mod@crate::pointer_tables) for the rule and its measurement).
//!
//! Each row is an interface the Windows SDK declares with
//! `MIDL_INTERFACE("…")`, its IID in `GUID` byte order, and its method names
//! **in slot order, inherited ones first** — the order the SDK's own C
//! `<Name>Vtbl` struct lists them. `tests/pointer_tables_host_oracle.rs`
//! holds every row to the SDK headers on the host (the GUID string and the
//! `Vtbl` struct's members), so a row cannot drift from what the compiler
//! lays.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};

use crate::rtti::scan::Module;

/// One interface the table knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KnownInterface {
    /// The interface's name (`IUnknown`).
    pub name: &'static str,
    /// Its IID, in `GUID` byte order (`Data1` little-endian, `Data2`,
    /// `Data3` little-endian, `Data4` as written).
    pub iid: [u8; 16],
    /// Every method in slot order, the inherited ones first.
    pub methods: &'static [&'static str],
}

/// A `GUID` as its sixteen bytes.
const fn guid(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> [u8; 16] {
    let a = data1.to_le_bytes();
    let b = data2.to_le_bytes();
    let c = data3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], data4[0], data4[1], data4[2], data4[3],
        data4[4], data4[5], data4[6], data4[7],
    ]
}

/// `{xxxxxxxx-0000-0000-C000-000000000046}`: the classic COM range.
const fn classic(data1: u32) -> [u8; 16] {
    guid(data1, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46])
}

const IUNKNOWN: &[&str] = &["QueryInterface", "AddRef", "Release"];

/// The interfaces this crate can name by IID: a [`super::ComIid`] whose
/// constant is one of these carries the name; any other IID a
/// `QueryInterface` compares is reported with `interface: None`. The table
/// names IIDs — it is not the COM rule, which is code-derived (the module
/// doc of [`crate::pointer_tables`](mod@crate::pointer_tables)).
pub const KNOWN_INTERFACES: &[KnownInterface] = &[
    KnownInterface {
        name: "IUnknown",
        iid: classic(0x0000_0000),
        methods: IUNKNOWN,
    },
    KnownInterface {
        name: "IClassFactory",
        iid: classic(0x0000_0001),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "CreateInstance",
            "LockServer",
        ],
    },
    KnownInterface {
        name: "IMalloc",
        iid: classic(0x0000_0002),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "Alloc",
            "Realloc",
            "Free",
            "GetSize",
            "DidAlloc",
            "HeapMinimize",
        ],
    },
    KnownInterface {
        name: "IMarshal",
        iid: classic(0x0000_0003),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "GetUnmarshalClass",
            "GetMarshalSizeMax",
            "MarshalInterface",
            "UnmarshalInterface",
            "ReleaseMarshalData",
            "DisconnectObject",
        ],
    },
    KnownInterface {
        name: "IStorage",
        iid: classic(0x0000_000B),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "CreateStream",
            "OpenStream",
            "CreateStorage",
            "OpenStorage",
            "CopyTo",
            "MoveElementTo",
            "Commit",
            "Revert",
            "EnumElements",
            "DestroyElement",
            "RenameElement",
            "SetElementTimes",
            "SetClass",
            "SetStateBits",
            "Stat",
        ],
    },
    KnownInterface {
        name: "IStream",
        iid: classic(0x0000_000C),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "Read",
            "Write",
            "Seek",
            "SetSize",
            "CopyTo",
            "Commit",
            "Revert",
            "LockRegion",
            "UnlockRegion",
            "Stat",
            "Clone",
        ],
    },
    KnownInterface {
        name: "IActivationFactory",
        iid: classic(0x0000_0035),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "GetIids",
            "GetRuntimeClassName",
            "GetTrustLevel",
            "ActivateInstance",
        ],
    },
    KnownInterface {
        name: "IWeakReference",
        iid: classic(0x0000_0037),
        methods: &["QueryInterface", "AddRef", "Release", "Resolve"],
    },
    KnownInterface {
        name: "IWeakReferenceSource",
        iid: classic(0x0000_0038),
        methods: &["QueryInterface", "AddRef", "Release", "GetWeakReference"],
    },
    KnownInterface {
        name: "IEnumUnknown",
        iid: classic(0x0000_0100),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "Next",
            "Skip",
            "Reset",
            "Clone",
        ],
    },
    KnownInterface {
        name: "IPersistStream",
        iid: classic(0x0000_0109),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "GetClassID",
            "IsDirty",
            "Load",
            "Save",
            "GetSizeMax",
        ],
    },
    KnownInterface {
        name: "IPersistFile",
        iid: classic(0x0000_010B),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "GetClassID",
            "IsDirty",
            "Load",
            "Save",
            "SaveCompleted",
            "GetCurFile",
        ],
    },
    KnownInterface {
        name: "IPersist",
        iid: classic(0x0000_010C),
        methods: &["QueryInterface", "AddRef", "Release", "GetClassID"],
    },
    KnownInterface {
        name: "IDispatch",
        iid: classic(0x0002_0400),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "GetTypeInfoCount",
            "GetTypeInfo",
            "GetIDsOfNames",
            "Invoke",
        ],
    },
    KnownInterface {
        name: "ISequentialStream",
        iid: guid(
            0x0c73_3a30,
            0x2a1c,
            0x11ce,
            [0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d],
        ),
        methods: &["QueryInterface", "AddRef", "Release", "Read", "Write"],
    },
    KnownInterface {
        name: "IErrorInfo",
        iid: guid(
            0x1cf2_b120,
            0x547d,
            0x101b,
            [0x8e, 0x65, 0x08, 0x00, 0x2b, 0x2b, 0xd1, 0x19],
        ),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "GetGUID",
            "GetSource",
            "GetDescription",
            "GetHelpFile",
            "GetHelpContext",
        ],
    },
    KnownInterface {
        name: "ISupportErrorInfo",
        iid: guid(
            0xdf0b_3d60,
            0x548f,
            0x101b,
            [0x8e, 0x65, 0x08, 0x00, 0x2b, 0x2b, 0xd1, 0x19],
        ),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "InterfaceSupportsErrorInfo",
        ],
    },
    KnownInterface {
        name: "IProvideClassInfo",
        iid: guid(
            0xb196_b283,
            0xbab4,
            0x101a,
            [0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07],
        ),
        methods: &["QueryInterface", "AddRef", "Release", "GetClassInfo"],
    },
    KnownInterface {
        name: "IConnectionPointContainer",
        iid: guid(
            0xb196_b284,
            0xbab4,
            0x101a,
            [0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07],
        ),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "EnumConnectionPoints",
            "FindConnectionPoint",
        ],
    },
    KnownInterface {
        name: "IRestrictedErrorInfo",
        iid: guid(
            0x82ba_7092,
            0x4c88,
            0x427d,
            [0xa7, 0xbc, 0x16, 0xdd, 0x93, 0xfe, 0xb6, 0x7e],
        ),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "GetErrorDetails",
            "GetReference",
        ],
    },
    KnownInterface {
        name: "IAgileObject",
        iid: guid(
            0x94ea_2b94,
            0xe9cc,
            0x49e0,
            [0xc0, 0xff, 0xee, 0x64, 0xca, 0x8f, 0x5b, 0x90],
        ),
        methods: IUNKNOWN,
    },
    KnownInterface {
        name: "IInspectable",
        iid: guid(
            0xaf86_e2e0,
            0xb12d,
            0x4c6a,
            [0x9c, 0x5a, 0xd7, 0xaa, 0x65, 0x10, 0x1e, 0x90],
        ),
        methods: &[
            "QueryInterface",
            "AddRef",
            "Release",
            "GetIids",
            "GetRuntimeClassName",
            "GetTrustLevel",
        ],
    },
];

/// The known interface with this IID.
pub fn known_interface(iid: &[u8; 16]) -> Option<&'static KnownInterface> {
    KNOWN_INTERFACES.iter().find(|known| &known.iid == iid)
}

// ===========================================================================
// The code-derived COM rule: a `QueryInterface` recognised by what it does
// ===========================================================================

/// How many `this`-adjusting thunks are followed from a vtable slot to the
/// body (MSVC emits one; a rule constant, not an allocation cap).
const QI_THUNK_HOPS: usize = 4;
/// How many bytes of a candidate body are decoded (the longest
/// `QueryInterface` compare chain measured on `combase.dll` ends well inside
/// 1 KiB; a rule constant).
const QI_WINDOW_BYTES: usize = 1024;
/// How many instructions of a candidate body are read before giving up.
const QI_WINDOW_INSNS: usize = 400;

/// A `QueryInterface` recognised from its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QueryInterface {
    /// The body, after the thunks.
    pub body: u64,
    /// The `this` adjustment the thunks make.
    pub subobject_offset: i64,
    /// The IID constants compared, in code order, deduplicated.
    pub iids: Vec<(u64, [u8; 16])>,
}

/// Whether the function `slot` points at answers `QueryInterface` by
/// comparing its second argument's two 8-byte halves against IID constants
/// (x64 only; see the module doc of [`crate::pointer_tables`](mod@crate::pointer_tables)). `None` for
/// anything else — which includes every WRL `QueryInterface` that answers
/// through a helper call.
/// The function a vtable slot reaches through `this`-adjusting thunks
/// (`sub/add rcx, imm; jmp` or a bare `jmp`, at most [`QI_THUNK_HOPS`]),
/// and the adjustment they make. x64 only.
pub(crate) fn thunk_body(module: &Module<'_>, slot: u64) -> Option<(u64, i64)> {
    if !module.is_64 {
        return None;
    }
    let mut at = slot;
    let mut subobject_offset: i64 = 0;
    for _ in 0..QI_THUNK_HOPS {
        let bytes = module.bytes_at(at, 16).or_else(|| module.bytes_at(at, 8))?;
        let mut decoder = Decoder::with_ip(64, &bytes, at, DecoderOptions::NONE);
        let first = decoder.decode();
        let (adjust, jump) = if matches!(first.mnemonic(), Mnemonic::Sub | Mnemonic::Add)
            && first.op0_kind() == OpKind::Register
            && first.op0_register() == Register::RCX
            && first.op1_kind() != OpKind::Register
            && first.op1_kind() != OpKind::Memory
        {
            let value = first.immediate(1) as i64;
            let adjust = if first.mnemonic() == Mnemonic::Sub {
                value
            } else {
                value.checked_neg()?
            };
            (adjust, decoder.decode())
        } else {
            (0, first)
        };
        if jump.flow_control() == FlowControl::UnconditionalBranch
            && jump.op0_kind() == OpKind::NearBranch64
        {
            subobject_offset = subobject_offset.checked_add(adjust)?;
            at = jump.near_branch_target();
            continue;
        }
        break;
    }
    Some((at, subobject_offset))
}

pub(crate) fn query_interface(module: &Module<'_>, slot: u64) -> Option<QueryInterface> {
    let (at, subobject_offset) = thunk_body(module, slot)?;
    let body = scan_body(module, at)?;
    let iids: Vec<(u64, [u8; 16])> = body
        .halves
        .iter()
        .filter(|(_, mask)| *mask == 3)
        .filter_map(|&(va, _)| {
            let section = module.section_of(va)?;
            if section.is_code {
                return None;
            }
            let bytes: [u8; 16] = module.bytes_at(va, 16)?[..].try_into().ok()?;
            Some((va, bytes))
        })
        .collect();
    if iids.is_empty() {
        return None;
    }
    // COM's identity rule: `QueryInterface` for `IUnknown` succeeds on every
    // interface of an object, so slot 0 compares the requested IID with
    // IID_IUnknown — as a constant, as `InlineIsEqualUnknown`'s immediates,
    // or in the `QueryInterface` it hands the request on to (a base
    // class's). A method that merely takes a REFIID does not:
    // `FindConnectionPoint`, `SetIID` and `GetClass` compare one, and a
    // vtable run split at them was five false claims on `combase.dll` and
    // `ole32.dll` (fix round 1, measured against their PDBs).
    let unknown = |scan: &Body, iids: &[(u64, [u8; 16])]| {
        scan.unknown_immediate || iids.iter().any(|(_, iid)| *iid == IID_IUNKNOWN)
    };
    let answers = unknown(&body, &iids)
        || body.hands_on.iter().take(QI_HAND_ON_CALLS).any(|&target| {
            scan_body(module, target).is_some_and(|callee| {
                let callee_iids: Vec<(u64, [u8; 16])> = callee
                    .halves
                    .iter()
                    .filter(|(_, mask)| *mask == 3)
                    .filter_map(|&(va, _)| {
                        let section = module.section_of(va)?;
                        if section.is_code {
                            return None;
                        }
                        Some((va, module.bytes_at(va, 16)?[..].try_into().ok()?))
                    })
                    .collect();
                unknown(&callee, &callee_iids)
            })
        });
    answers.then_some(QueryInterface {
        body: at,
        subobject_offset,
        iids,
    })
}

/// `IID_IUnknown`, `{00000000-0000-0000-C000-000000000046}`.
const IID_IUNKNOWN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
/// `InlineIsEqualUnknown`'s compare of the IID's second half, as the
/// 64-bit immediate MSVC materialises it.
const IUNKNOWN_HIGH_HALF: u64 = 0x4600_0000_0000_00C0;
/// How many of a body's outgoing calls are looked into for the IUnknown
/// compare it hands the request on to (a rule constant).
const QI_HAND_ON_CALLS: usize = 8;

/// What one function's body compares: the requested IID's halves against
/// constants, `InlineIsEqualUnknown`'s immediates, and where it hands on.
struct Body {
    /// `(constant VA, halves compared: bit 1 the first, bit 2 the second)`.
    halves: Vec<(u64, u8)>,
    unknown_immediate: bool,
    /// Direct calls and jumps out of the body.
    hands_on: Vec<u64>,
}

/// Where the function at `va` ends: its `RUNTIME_FUNCTION`'s end when one
/// begins there, else [`QI_WINDOW_BYTES`] on, and in either case the end
/// of its section.
fn body_end(module: &Module<'_>, va: u64) -> Option<u64> {
    let section = module.section_of(va)?;
    let section_end = module.base.checked_add(u64::from(section.end_rva()))?;
    let rva = u32::try_from(va.checked_sub(module.base)?).ok()?;
    let pdata_end = module
        .functions
        .binary_search_by_key(&rva, |f| f.begin)
        .ok()
        .and_then(|i| module.base.checked_add(u64::from(module.functions[i].end)));
    let end = pdata_end.unwrap_or(va.saturating_add(QI_WINDOW_BYTES as u64));
    Some(
        end.min(section_end)
            .min(va.saturating_add(QI_WINDOW_BYTES as u64)),
    )
}

/// Read only reachable blocks of the bounded body. Returns, padding and
/// indirect jumps end a block; a direct branch may reach another block
/// inside the same bound, including one after return/padding. An address is
/// revisited for new IID evidence; one instruction budget bounds all visits.
fn scan_body(module: &Module<'_>, va: u64) -> Option<Body> {
    if !module.is_code_va(va) {
        return None;
    }
    let end = body_end(module, va)?;
    let bytes = module.bytes_at(va, usize::try_from(end.checked_sub(va)?).ok()?)?;
    // Every pending block carries the IID-pointer/half state at its edge.
    // A conditional branch's fallthrough and target must not mutate each
    // other's state while being decoded.
    let mut pending = vec![(va, vec![Register::RDX], Vec::<(Register, u64)>::new())];
    let mut seen = std::collections::HashSet::new();
    let mut first_comparisons = std::collections::HashMap::new();
    let mut outgoing = Vec::new();
    let mut decoded = 0usize;
    let mut body = Body {
        halves: Vec::new(),
        unknown_immediate: false,
        hands_on: Vec::new(),
    };
    while let Some((start, mut riid, mut loaded)) = pending.pop() {
        if decoded == QI_WINDOW_INSNS {
            break;
        }
        let offset = usize::try_from(start.checked_sub(va)?).ok()?;
        let mut decoder = Decoder::with_ip(64, &bytes[offset..], start, DecoderOptions::NONE);
        while decoder.can_decode() && decoded < QI_WINDOW_INSNS {
            // Evidence is a set: ordering of equivalent incoming edges
            // must not spend the shared budget or suppress a different state.
            riid.sort_unstable_by_key(|register| *register as u32);
            loaded.sort_unstable_by_key(|(register, half)| (*register as u32, *half));
            if !seen.insert((decoder.ip(), riid.clone(), loaded.clone())) {
                break;
            }
            decoded += 1;
            let i = decoder.decode();
            if i.is_invalid()
                || i.mnemonic() == Mnemonic::Int3
                || matches!(
                    i.flow_control(),
                    FlowControl::IndirectBranch | FlowControl::Return
                )
            {
                break;
            }
            if (0..i.op_count()).any(|op| {
                matches!(i.op_kind(op), OpKind::Immediate64 | OpKind::Immediate32to64)
                    && i.immediate(op) == IUNKNOWN_HIGH_HALF
            }) {
                body.unknown_immediate = true;
            }
            if matches!(
                i.flow_control(),
                FlowControl::Call
                    | FlowControl::UnconditionalBranch
                    | FlowControl::ConditionalBranch
            ) && i.op0_kind() == OpKind::NearBranch64
            {
                let target = i.near_branch_target();
                let inside = va <= target && target < end;
                if i.flow_control() != FlowControl::Call && inside {
                    pending.push((target, riid.clone(), loaded.clone()));
                }
                if !inside && i.flow_control() != FlowControl::ConditionalBranch {
                    outgoing.push((i.ip(), target));
                }
                // A direct jump has no fallthrough, whether it stays in
                // this body or hands the request to another function.
                if i.flow_control() == FlowControl::UnconditionalBranch {
                    break;
                }
            }
            let dst = (i.op0_kind() == OpKind::Register).then(|| i.op0_register().full_register());
            let mem_from_riid = i.op1_kind() == OpKind::Memory
                && riid.contains(&i.memory_base())
                && i.memory_index() == Register::None
                && i.memory_size().size() == 8;
            match i.mnemonic() {
                Mnemonic::Mov
                    if dst.is_some()
                        && i.op1_kind() == OpKind::Register
                        && riid.contains(&i.op1_register().full_register()) =>
                {
                    if !riid.contains(&dst.unwrap()) {
                        riid.push(dst.unwrap());
                    }
                    continue;
                }
                Mnemonic::Mov if dst.is_some() && mem_from_riid => {
                    let d = i.memory_displacement64();
                    let dst = dst.unwrap();
                    loaded.retain(|(r, _)| *r != dst);
                    riid.retain(|r| *r != dst);
                    if d == 0 || d == 8 {
                        loaded.push((dst, d));
                    }
                    continue;
                }
                Mnemonic::Sub | Mnemonic::Cmp
                    if dst.is_some()
                        && i.op1_kind() == OpKind::Memory
                        && i.memory_base() == Register::RIP
                        && i.memory_size().size() == 8 =>
                {
                    if let Some(&(_, d)) = loaded.iter().find(|(r, _)| Some(*r) == dst) {
                        let key = i.ip_rel_memory_address().wrapping_sub(d);
                        let bit = if d == 0 { 1 } else { 2 };
                        first_comparisons
                            .entry(key)
                            .and_modify(|at: &mut u64| *at = (*at).min(i.ip()))
                            .or_insert(i.ip());
                        match body.halves.iter_mut().find(|(k, _)| *k == key) {
                            Some((_, mask)) => *mask |= bit,
                            None => body.halves.push((key, bit)),
                        }
                    }
                    if i.mnemonic() == Mnemonic::Sub
                        && let Some(dst) = dst
                    {
                        loaded.retain(|(r, _)| *r != dst);
                    }
                    continue;
                }
                _ => {}
            }
            // Any other write to a tracked register ends what it held.
            if let Some(dst) = dst
                && i.op0_access_is_write()
            {
                loaded.retain(|(r, _)| *r != dst);
                riid.retain(|r| *r != dst);
            }
        }
    }
    // Block traversal order must not change the public code-order lists,
    // nor which first QI_HAND_ON_CALLS outgoing calls are examined.
    body.halves.sort_by_key(|(key, _)| first_comparisons[key]);
    outgoing.sort_unstable();
    // Revisiting a block must not count the same call site twice against
    // the separate hand-on-call bound.
    outgoing.dedup();
    body.hands_on = outgoing.into_iter().map(|(_, target)| target).collect();
    Some(body)
}

/// How many instructions of an `AddRef`/`Release` candidate are read.
const THIS_ONLY_WINDOW: usize = 64;

/// Whether the function a vtable slot reaches takes only `this`: through
/// its thunks, its code reads none of `rdx`, `r8`, `r9` — the second to
/// fourth Win64 arguments — before writing it. `AddRef` and `Release` are
/// `ULONG (this)`; a method that uses a second argument is neither (fix
/// round 2: a `combase.dll` run whose slot 0 is `SerializableQueryInterface`
/// and whose slot 1 is `ModernSTAThreadWaitForHandles(DWORD, DWORD, …)`
/// was claimed as COM). A call clobbers the three (they are volatile);
/// `xor r, r` only writes. A decoded return must also have a result in
/// `rax` (its low 32 bits are the ULONG); a void method that merely returns
/// is neither AddRef nor Release. A call may supply that result. This is
/// a contradiction check, not a proof of a callee's return type: code that
/// cannot be read, or a tail forward whose result is not inspected, is not
/// refused by this rule.
pub(crate) fn takes_only_this(module: &Module<'_>, slot: u64) -> bool {
    let Some((at, _)) = thunk_body(module, slot) else {
        return true;
    };
    if !module.is_code_va(at) {
        return true;
    }
    let Some(section) = module.section_of(at) else {
        return true;
    };
    let end = module.base.saturating_add(u64::from(section.end_rva()));
    let len = end.saturating_sub(at).min(QI_WINDOW_BYTES as u64) as usize;
    let Some(bytes) = module.bytes_at(at, len) else {
        return true;
    };
    let argument = |register: Register| match register.full_register() {
        Register::RDX => Some(0usize),
        Register::R8 => Some(1),
        Register::R9 => Some(2),
        _ => None,
    };
    let mut decoder = Decoder::with_ip(64, &bytes, at, DecoderOptions::NONE);
    let mut info = iced_x86::InstructionInfoFactory::new();
    let mut written = [false; 3];
    let mut result_written = false;
    for _ in 0..THIS_ONLY_WINDOW {
        if !decoder.can_decode() {
            break;
        }
        let i = decoder.decode();
        if i.is_invalid() || i.mnemonic() == Mnemonic::Int3 {
            break;
        }
        // A write whose result does not depend on the register's value, which
        // iced reports as a read: `or r, -1` (all ones — ole32's `Release`:
        // `or edx, -1; lock xadd [rax+78h], edx`) and `and r, 0`. `xor r, r`
        // and `sub r, r` need no case: iced already reports their register
        // as written only (re-review 3, A3).
        let constant_write = i.op_count() == 2
            && i.op0_kind() == OpKind::Register
            && match i.mnemonic() {
                Mnemonic::Or => is_immediate_value(&i, -1),
                Mnemonic::And => is_immediate_value(&i, 0),
                _ => false,
            };
        for used in info.info(&i).used_registers() {
            if used.register().full_register() == Register::RAX
                && matches!(
                    used.access(),
                    iced_x86::OpAccess::Write
                        | iced_x86::OpAccess::CondWrite
                        | iced_x86::OpAccess::ReadWrite
                        | iced_x86::OpAccess::ReadCondWrite
                )
            {
                result_written = true;
            }
            let Some(index) = argument(used.register()) else {
                continue;
            };
            let reads = matches!(
                used.access(),
                iced_x86::OpAccess::Read
                    | iced_x86::OpAccess::CondRead
                    | iced_x86::OpAccess::ReadWrite
                    | iced_x86::OpAccess::ReadCondWrite
            );
            if reads && !constant_write && !written[index] {
                return false;
            }
            if matches!(
                used.access(),
                iced_x86::OpAccess::Write | iced_x86::OpAccess::ReadWrite
            ) {
                written[index] = true;
            }
        }
        if i.flow_control() == FlowControl::Call {
            written = [true; 3];
        }
        if matches!(
            i.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            // The callee may return the count. Do not require a redundant
            // EAX move in a wrapper, or claim to know its return type.
            result_written = true;
        }
        if i.flow_control() == FlowControl::Return {
            return result_written;
        }
        if matches!(
            i.flow_control(),
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
        ) {
            break;
        }
    }
    true
}

/// How many instructions of a forwarding stub are read.
const FORWARD_WINDOW: usize = 16;

/// The byte offset into another object's vtable that the function a slot
/// reaches forwards to, when it is a forwarding stub: it loads a vtable
/// pointer (`mov a, [b]`), then a method out of it (`mov c, [a+d]`), then
/// jumps or calls. A delegating IUnknown forwards its three methods to
/// offsets 0, 8 and 16: combase's
/// `ExtensionActivationContextProperties::QueryInterface` is
/// `mov r9, [rcx+10h]; mov rax, [r9]; mov rax, [rax]; jmp` through the
/// guard stub, its `AddRef` the same at `+8` (fix round 2, review N-2).
/// One slot alone says little: twinapi.appcore's `AddRef`s forward to
/// offset 0 of a helper object.
pub(crate) fn forwards_to(module: &Module<'_>, slot: u64) -> Option<u64> {
    let (at, _) = thunk_body(module, slot)?;
    if !module.is_code_va(at) {
        return None;
    }
    let section = module.section_of(at)?;
    let end = module.base.saturating_add(u64::from(section.end_rva()));
    let len = end.saturating_sub(at).min(256) as usize;
    let bytes = module.bytes_at(at, len)?;
    let mut decoder = Decoder::with_ip(64, &bytes, at, DecoderOptions::NONE);
    let mut vptrs: Vec<Register> = Vec::new();
    let mut method: Option<(Register, u64)> = None;
    for _ in 0..FORWARD_WINDOW {
        if !decoder.can_decode() {
            return None;
        }
        let i = decoder.decode();
        let loads = i.mnemonic() == Mnemonic::Mov
            && i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Memory
            && i.memory_index() == Register::None
            && i.memory_size().size() == 8
            && !matches!(i.memory_base(), Register::RIP | Register::None);
        if loads {
            let dst = i.op0_register().full_register();
            let base = i.memory_base().full_register();
            let displacement = i.memory_displacement64();
            if vptrs.contains(&base) {
                method = Some((dst, displacement));
            } else if displacement == 0 {
                vptrs.retain(|r| *r != dst);
                vptrs.push(dst);
                continue;
            }
            vptrs.retain(|r| *r != dst);
            continue;
        }
        match i.flow_control() {
            FlowControl::Call
            | FlowControl::UnconditionalBranch
            | FlowControl::IndirectBranch
            | FlowControl::IndirectCall => return method.map(|(_, d)| d),
            FlowControl::Return => return None,
            _ => {}
        }
    }
    None
}

/// Whether operand 1 is an immediate equal to `value` (sign-extended).
fn is_immediate_value(i: &iced_x86::Instruction, value: i64) -> bool {
    matches!(
        i.op1_kind(),
        OpKind::Immediate8
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate32to64
    ) && {
        let bits = i.op0_register().size() * 8;
        let mask = if bits >= 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        };
        i.immediate(1) & mask == (value as u64) & mask
    }
}

/// Whether an instruction's first operand is written (a `cmp`/`test` only
/// reads it).
trait WritesOp0 {
    fn op0_access_is_write(&self) -> bool;
}

impl WritesOp0 for iced_x86::Instruction {
    fn op0_access_is_write(&self) -> bool {
        !matches!(
            self.mnemonic(),
            Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push | Mnemonic::Bt
        ) && !self.is_jcc_short_or_near()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iunknown_is_the_bytes_every_com_header_writes() {
        assert_eq!(
            known_interface(&[0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46])
                .map(|k| k.name),
            Some("IUnknown")
        );
    }

    #[test]
    fn every_known_interface_begins_with_iunknown_and_is_listed_once() {
        for (i, known) in KNOWN_INTERFACES.iter().enumerate() {
            assert_eq!(&known.methods[..3], IUNKNOWN, "{}", known.name);
            assert!(
                KNOWN_INTERFACES[i + 1..]
                    .iter()
                    .all(|other| other.iid != known.iid && other.name != known.name),
                "{} is listed twice",
                known.name
            );
        }
    }

    /// The GUID constructor lays `Data1`..`Data3` little-endian: the
    /// `ISequentialStream` row is `0c733a30-2a1c-11ce-ade5-00aa0044773d`.
    #[test]
    fn a_guid_is_laid_in_guid_byte_order() {
        let sequential = known_interface(&[
            0x30, 0x3a, 0x73, 0x0c, 0x1c, 0x2a, 0xce, 0x11, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44,
            0x77, 0x3d,
        ]);
        assert_eq!(sequential.map(|k| k.name), Some("ISequentialStream"));
    }
}
