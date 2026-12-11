use super::*;
use remu64::Permission;
use remu64::memory::OwnedMemory;

const CODE: u32 = 0x1_0000;

/// A code page with `pieces` written at their offsets.
fn code(pieces: &[(u32, &[u8])]) -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    memory
        .map(u64::from(CODE), 0x1000, Permission::READ | Permission::EXEC)
        .unwrap();
    for (offset, bytes) in pieces {
        memory.write_code(u64::from(CODE + offset), bytes).unwrap();
    }
    memory
}

/// `call rel32` from `at` to `target`.
fn call(at: u32, target: u32) -> Vec<u8> {
    let rel = target.wrapping_sub(at + 5);
    let mut bytes = vec![0xE8];
    bytes.extend_from_slice(&rel.to_le_bytes());
    bytes
}

fn height(memory: &OwnedMemory, point: u32) -> Option<u32> {
    HeightAnalysis::new(memory)
        .height_at(CODE, point)
        .and_then(|at| at.height)
}

/// A framed prologue, a register save and locals, then a call: the height
/// at the call is everything pushed since the entry.
#[test]
fn the_height_at_a_call_counts_every_push_since_the_entry() {
    // push ebp; mov ebp, esp; push esi; sub esp, 8; call +0x100; ret
    let mut body = vec![0x55, 0x8B, 0xEC, 0x56, 0x83, 0xEC, 0x08];
    let at = CODE + body.len() as u32;
    body.extend(call(at, CODE + 0x100));
    body.push(0xC3);
    let memory = code(&[(0, &body), (0x100, &[0xC3])]);
    let answer = HeightAnalysis::new(&memory).height_at(CODE, at).unwrap();
    assert_eq!(answer.height, Some(16));
    assert_eq!(answer.ebp, Ebp::Height(4));
    assert_eq!(answer.entry_ebp_saved_at, Some(0));
}

#[test]
fn a_callee_summary_is_its_ret_count_and_every_ret_must_agree() {
    let memory = code(&[
        // ret 8
        (0x00, &[0xC2, 0x08, 0x00]),
        // push esi; pop esi; ret
        (0x10, &[0x56, 0x5E, 0xC3]),
        // jz +3; ret 4; ret 8  (two returns that disagree)
        (0x20, &[0x74, 0x03, 0xC2, 0x04, 0x00, 0xC2, 0x08, 0x00]),
        // jmp $  (never returns)
        (0x30, &[0xEB, 0xFE]),
        // push esi; ret  (returns at the wrong height)
        (0x40, &[0x56, 0xC3]),
        // push ebp; mov ebp, esp; sub esp, 0x20; leave; ret 4
        (
            0x50,
            &[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x20, 0xC9, 0xC2, 0x04, 0x00],
        ),
        // jmp eax  (a jump it cannot read: not "never returns")
        (0x60, &[0xFF, 0xE0]),
    ]);
    let mut analysis = HeightAnalysis::new(&memory);
    assert_eq!(analysis.callee(CODE).pops(), Some(8));
    assert_eq!(analysis.callee(CODE + 0x10).pops(), Some(0));
    assert_eq!(analysis.callee(CODE + 0x20).esp_pops(), None);
    assert_eq!(analysis.callee(CODE + 0x30), Callee::NeverReturns);
    assert_eq!(analysis.callee(CODE + 0x40).esp_pops(), None);
    assert_eq!(analysis.callee(CODE + 0x50).pops(), Some(4));
    assert_eq!(analysis.callee(CODE + 0x60).esp_pops(), None);
}

/// A stdcall callee pops its arguments: the height after it is the height
/// before the pushes. A callee that never returns ends the path; one with
/// no summary makes the height after it unknown.
#[test]
fn a_path_through_a_call_takes_the_callees_summary() {
    // push 1; push 2; call callee; nop (point); ret
    let mut body = vec![0x6A, 0x01, 0x6A, 0x02];
    let at = CODE + body.len() as u32;
    body.extend(call(at, CODE + 0x100));
    let point = CODE + body.len() as u32;
    body.extend([0x90, 0xC3]);
    let memory = code(&[(0, &body), (0x100, &[0xC2, 0x08, 0x00])]);
    assert_eq!(height(&memory, point), Some(0));
    let memory = code(&[(0, &body), (0x100, &[0xEB, 0xFE])]);
    assert_eq!(height(&memory, point), None);
    let memory = code(&[(0, &body), (0x100, &[0xFF, 0xE0])]);
    assert_eq!(height(&memory, point), None);
}

#[test]
fn two_paths_that_disagree_on_the_height_are_no_answer() {
    // jz +1; push esi; nop (join, point); ret
    let memory = code(&[(0, &[0x74, 0x01, 0x56, 0x90, 0xC3])]);
    assert_eq!(height(&memory, CODE + 3), None);
    // jz +1; nop; nop (join, point): both paths at height 0.
    let memory = code(&[(0, &[0x74, 0x01, 0x90, 0x90, 0xC3])]);
    assert_eq!(height(&memory, CODE + 3), Some(0));
}

/// `if (c) p = alloca(n); g();` — the path through the `alloca` has an
/// unknown height. It reaches the call, so the call has no answer: the
/// path is carried, not dropped, and cannot vanish from "every path
/// agrees".
#[test]
fn a_path_with_an_unknown_height_poisons_the_point_it_reaches() {
    // jz +2; sub esp, eax; nop (point); ret
    let memory = code(&[(0, &[0x74, 0x02, 0x2B, 0xE0, 0x90, 0xC3])]);
    assert_eq!(height(&memory, CODE + 4), None);
    // The same through a call that has no summary (`call eax`).
    let memory = code(&[(0, &[0x74, 0x02, 0xFF, 0xD0, 0x90, 0xC3])]);
    assert_eq!(height(&memory, CODE + 4), None);
    // `and esp, -16` and `enter` are unknown too.
    let memory = code(&[(0, &[0x83, 0xE4, 0xF0, 0x90, 0xC3])]);
    assert_eq!(height(&memory, CODE + 3), None);
    let memory = code(&[(0, &[0xC8, 0x10, 0x00, 0x00, 0x90, 0xC3])]);
    assert_eq!(height(&memory, CODE + 4), None);
}

/// A realigned or `alloca` frame rebuilds ESP from EBP: the unknown height
/// is restored by `mov esp, ebp`, `lea esp, [ebp-d]` or `leave`.
#[test]
fn an_unknown_height_is_restored_from_a_known_ebp() {
    // push ebp; mov ebp, esp; and esp, -16; mov esp, ebp; pop ebp; ret 4
    let memory = code(&[(
        0,
        &[
            0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF0, 0x8B, 0xE5, 0x5D, 0xC2, 0x04, 0x00,
        ],
    )]);
    let mut analysis = HeightAnalysis::new(&memory);
    assert_eq!(analysis.callee(CODE).pops(), Some(4));
    assert_eq!(
        analysis.height_at(CODE, CODE + 8).unwrap().height.unwrap(),
        4
    );
    // push ebp; mov ebp, esp; push esi; sub esp, eax; lea esp, [ebp-4];
    // nop (point); pop esi; leave; ret
    let memory = code(&[(
        0,
        &[
            0x55, 0x8B, 0xEC, 0x56, 0x2B, 0xE0, 0x8D, 0x65, 0xFC, 0x90, 0x5E, 0xC9, 0xC3,
        ],
    )]);
    let mut analysis = HeightAnalysis::new(&memory);
    assert_eq!(
        analysis.height_at(CODE, CODE + 9).unwrap().height.unwrap(),
        8
    );
    assert_eq!(analysis.callee(CODE).pops(), Some(0));
}

/// Two paths meet with one height and different EBP: from the join EBP is
/// unknown, and a `leave` after it gives no height, whichever path the
/// analysis happened to decode first.
#[test]
fn a_join_of_two_ebps_is_unknown_in_either_order() {
    // Path A writes EBP from ESP, path B from EAX; both then `leave`.
    // 0: push ebp
    // 1: jz +4          -> 7
    // 3: mov ebp, esp   (A)
    // 5: jmp +2         -> 9
    // 7: mov ebp, eax   (B)
    // 9: leave; ret
    let a_first: &[u8] = &[
        0x55, 0x74, 0x04, 0x8B, 0xEC, 0xEB, 0x02, 0x8B, 0xE8, 0xC9, 0xC3,
    ];
    // The same with the two arms swapped.
    let b_first: &[u8] = &[
        0x55, 0x74, 0x04, 0x8B, 0xE8, 0xEB, 0x02, 0x8B, 0xEC, 0xC9, 0xC3,
    ];
    for body in [a_first, b_first] {
        let memory = code(&[(0, body)]);
        let mut analysis = HeightAnalysis::new(&memory);
        let at = analysis.height_at(CODE, CODE + 9).unwrap();
        assert_eq!(at.ebp, Ebp::Unknown);
        assert_eq!(analysis.callee(CODE).esp_pops(), None);
    }
}

#[test]
fn esp_and_ebp_writes_are_read_from_the_instructions_register_use() {
    // push esp; cmp esp, 4; test esp, esp; nop (point); pop eax; ret
    let memory = code(&[(0, &[0x54, 0x83, 0xFC, 0x04, 0x85, 0xE4, 0x90, 0x58, 0xC3])]);
    assert_eq!(height(&memory, CODE + 6), Some(4));
    // push ebp; mov ebp, esp; xchg eax, ebp; leave; ret: the xchg writes
    // EBP, so the `leave` is not a known height.
    let memory = code(&[(0, &[0x55, 0x8B, 0xEC, 0x95, 0xC9, 0xC3])]);
    assert_eq!(HeightAnalysis::new(&memory).callee(CODE).esp_pops(), None);
    // xchg eax, esp; nop (point)
    let memory = code(&[(0, &[0x94, 0x90, 0xC3])]);
    assert_eq!(height(&memory, CODE + 1), None);
    // pop esp; nop (point)
    let memory = code(&[(0, &[0x5C, 0x90, 0xC3])]);
    assert_eq!(height(&memory, CODE + 1), None);
}

#[test]
fn the_saved_ebp_is_known_until_the_stack_is_popped_past_it() {
    // push ebp; nop (point 1); add esp, 4; nop (point 2); push eax;
    // nop (point 3); pop eax; ret
    let memory = code(&[(
        0,
        &[0x55, 0x90, 0x83, 0xC4, 0x04, 0x90, 0x50, 0x90, 0x58, 0xC3],
    )]);
    let mut analysis = HeightAnalysis::new(&memory);
    assert_eq!(
        analysis
            .height_at(CODE, CODE + 1)
            .unwrap()
            .entry_ebp_saved_at,
        Some(0)
    );
    assert_eq!(
        analysis
            .height_at(CODE, CODE + 5)
            .unwrap()
            .entry_ebp_saved_at,
        None
    );
    let third = analysis.height_at(CODE, CODE + 7).unwrap();
    assert_eq!((third.height, third.entry_ebp_saved_at), (Some(4), None));
}

#[test]
fn call_next_is_a_push_and_lea_esp_moves_by_its_displacement() {
    // call $+5; lea esp, [esp+4]; sub esp, 0x10; add esp, 0x10; nop; ret
    let memory = code(&[(
        0,
        &[
            0xE8, 0, 0, 0, 0, 0x8D, 0x64, 0x24, 0x04, 0x83, 0xEC, 0x10, 0x83, 0xC4, 0x10, 0x90,
            0xC3,
        ],
    )]);
    let mut analysis = HeightAnalysis::new(&memory);
    assert_eq!(
        analysis.height_at(CODE, CODE + 5).unwrap().height.unwrap(),
        4
    );
    assert_eq!(
        analysis.height_at(CODE, CODE + 9).unwrap().height.unwrap(),
        0
    );
    assert_eq!(
        analysis.height_at(CODE, CODE + 12).unwrap().height.unwrap(),
        16
    );
    assert_eq!(analysis.callee(CODE).pops(), Some(0));
}

/// A loop whose body keeps the height: the back edge joins at the same
/// height, and the point inside the loop has an answer. A loop that pushes
/// on every turn has none.
#[test]
fn a_loop_is_followed_to_a_fixed_point() {
    // 0: push esi; 1: nop (point); 2: dec ecx; 3: jnz -4 (-> 1); 5: pop esi; ret
    let memory = code(&[(0, &[0x56, 0x90, 0x49, 0x75, 0xFC, 0x5E, 0xC3])]);
    assert_eq!(height(&memory, CODE + 1), Some(4));
    // 0: push esi; 1: dec ecx; 2: jnz -3 (-> 0)
    let memory = code(&[(0, &[0x56, 0x49, 0x75, 0xFC, 0x90, 0xC3])]);
    assert_eq!(height(&memory, CODE + 4), None);
}

/// The WoW64 system-call stub: `mov eax, n; mov edx, transition; call edx;
/// ret 0xC`, the transition a `jmp [Wow64Transition]` to a far jump into
/// 64-bit code, which returns to the 32-bit caller like a `ret`.
#[test]
fn the_wow64_system_call_stub_is_summarised_through_the_transition() {
    let pointer = CODE + 0x200;
    let far = CODE + 0x300;
    let mut stub = vec![0xB8, 0x04, 0x00, 0x00, 0x00, 0xBA];
    stub.extend_from_slice(&(CODE + 0x100).to_le_bytes());
    stub.extend([0xFF, 0xD2, 0xC2, 0x0C, 0x00]);
    let mut transition = vec![0xFF, 0x25];
    transition.extend_from_slice(&pointer.to_le_bytes());
    let memory = code(&[
        (0, &stub),
        (0x100, &transition),
        (0x200, &far.to_le_bytes()),
        // jmp far 0033:00000000
        (0x300, &[0xEA, 0, 0, 0, 0, 0x33, 0x00]),
    ]);
    let mut analysis = HeightAnalysis::new(&memory);
    assert_eq!(analysis.callee(CODE + 0x100).pops(), Some(0));
    assert_eq!(analysis.callee(CODE).pops(), Some(0x0C));
}

#[test]
fn the_call_before_a_return_address_and_its_target_are_read() {
    let mut body = vec![0x90; 0x10];
    body.extend(call(CODE + 0x10, CODE + 0x80));
    let pointer = CODE + 0x200;
    // call [abs32] at 0x20
    let mut indirect = vec![0xFF, 0x15];
    indirect.extend_from_slice(&pointer.to_le_bytes());
    let memory = code(&[
        (0, &body),
        (0x20, &indirect),
        (0x200, &(CODE + 0x90).to_le_bytes()),
    ]);
    assert_eq!(
        call_before(&memory, CODE + 0x15),
        Some(CallSite {
            at: CODE + 0x10,
            target: Some(CODE + 0x80)
        })
    );
    assert_eq!(
        call_before(&memory, CODE + 0x26),
        Some(CallSite {
            at: CODE + 0x20,
            target: Some(CODE + 0x90)
        })
    );
    // `call edx` has no target the bytes give; a nop run has no call.
    let memory = code(&[(0, &[0x90, 0x90, 0x90, 0x90, 0x90, 0xFF, 0xD2])]);
    assert_eq!(
        call_before(&memory, CODE + 7),
        Some(CallSite {
            at: CODE + 5,
            target: None
        })
    );
    assert_eq!(call_before(&memory, CODE + 5), None);
}

#[test]
fn the_step_budget_is_a_refusal() {
    // A nop sled the budget runs out in.
    let sled = vec![0x90u8; 0xFF0];
    let memory = code(&[(0, &sled)]);
    let mut analysis = HeightAnalysis::new(&memory);
    analysis.steps = MAX_STACK_HEIGHT_STEPS - 4;
    assert_eq!(analysis.height_at(CODE, CODE + 1), None);
}

/// `83 /0 ib` sign-extends its byte: `add esp, -8` grows the stack by 8,
/// and `sub esp, -128` shrinks it by 128 (review finding 1: read raw, both
/// were off by 256).
#[test]
fn a_negative_byte_immediate_on_esp_is_sign_extended() {
    // sub esp, 0x100; add esp, -4; nop (point); ret
    let memory = code(&[(
        0,
        &[
            0x81, 0xEC, 0x00, 0x01, 0x00, 0x00, 0x83, 0xC4, 0xFC, 0x90, 0xC3,
        ],
    )]);
    assert_eq!(height(&memory, CODE + 9), Some(0x104));
    // sub esp, 0x100; sub esp, -128; nop (point)
    let memory = code(&[(
        0,
        &[
            0x81, 0xEC, 0x00, 0x01, 0x00, 0x00, 0x83, 0xEC, 0x80, 0x90, 0xC3,
        ],
    )]);
    assert_eq!(height(&memory, CODE + 9), Some(0x80));
}

/// Only the 32-bit `push ebp`/`pop ebp`/`leave` save and restore the
/// entry EBP; the 16-bit forms move two bytes.
#[test]
fn sixteen_bit_ebp_forms_do_not_save_or_restore_the_entry_ebp() {
    // push bp; push bp; nop (point)
    let memory = code(&[(0, &[0x66, 0x55, 0x66, 0x55, 0x90, 0xC3])]);
    let at = HeightAnalysis::new(&memory)
        .height_at(CODE, CODE + 4)
        .unwrap();
    assert_eq!((at.height, at.entry_ebp_saved_at), (Some(4), None));
    // push ebp; mov ebp, esp; leave (16-bit); nop (point)
    let memory = code(&[(0, &[0x55, 0x8B, 0xEC, 0x66, 0xC9, 0x90, 0xC3])]);
    assert_eq!(height(&memory, CODE + 5), None);
}

/// `int3` returns under a debugger: a function whose only exit is one is
/// not "never returns".
#[test]
fn int3_is_not_proof_that_a_callee_never_returns() {
    let memory = code(&[(0, &[0xCC])]);
    assert_eq!(HeightAnalysis::new(&memory).callee(CODE).esp_pops(), None);
    // ud2 is.
    let memory = code(&[(0, &[0x0F, 0x0B])]);
    assert_eq!(
        HeightAnalysis::new(&memory).callee(CODE),
        Callee::NeverReturns
    );
}

/// MSVC's `__SEH_prolog4` and `__SEH_epilog4`, byte for byte (the
/// `_except_handler4` and cookie addresses aside): the prologue sets its
/// caller's frame pointer and saves the caller's EBP in the slot of the
/// size the caller pushed, then moves ESP by that size; the epilogue
/// rebuilds ESP from the caller's EBP and reloads EBP from the caller's
/// frame. Neither is recognised by name: their summaries come from the code.
const SEH_PROLOG4: &[u8] = &[
    0x68, 0x00, 0x00, 0x00, 0x00, // push offset _except_handler4
    0x64, 0xFF, 0x35, 0x00, 0x00, 0x00, 0x00, // push dword ptr fs:[0]
    0x8B, 0x44, 0x24, 0x10, // mov eax, [esp+10h]
    0x89, 0x6C, 0x24, 0x10, // mov [esp+10h], ebp
    0x8D, 0x6C, 0x24, 0x10, // lea ebp, [esp+10h]
    0x2B, 0xE0, // sub esp, eax
    0x53, 0x56, 0x57, // push ebx; push esi; push edi
    0xA1, 0x00, 0x08, 0x01, 0x00, // mov eax, [__security_cookie]
    0x31, 0x45, 0xFC, // xor [ebp-4], eax
    0x33, 0xC5, // xor eax, ebp
    0x50, // push eax
    0x89, 0x65, 0xE8, // mov [ebp-18h], esp
    0xFF, 0x75, 0xF8, // push dword ptr [ebp-8]
    0x8B, 0x45, 0xFC, // mov eax, [ebp-4]
    0xC7, 0x45, 0xFC, 0xFE, 0xFF, 0xFF, 0xFF, // mov dword ptr [ebp-4], -2
    0x89, 0x45, 0xF8, // mov [ebp-8], eax
    0x8D, 0x45, 0xF0, // lea eax, [ebp-10h]
    0x64, 0xA3, 0x00, 0x00, 0x00, 0x00, // mov fs:[0], eax
    0xC3, // ret
];
const SEH_EPILOG4: &[u8] = &[
    0x8B, 0x4D, 0xF0, // mov ecx, [ebp-10h]
    0x64, 0x89, 0x0D, 0x00, 0x00, 0x00, 0x00, // mov fs:[0], ecx
    0x59, 0x5F, 0x5F, 0x5E, 0x5B, // pop ecx; pop edi; pop edi; pop esi; pop ebx
    0x8B, 0xE5, // mov esp, ebp
    0x5D, // pop ebp
    0x51, // push ecx
    0xC3, // ret
];

#[test]
fn the_seh4_helpers_are_summarised_from_their_code() {
    // The caller (0x000): push 54h; push scope; call prolog; nop (point A);
    // push 1; call F (0x300, ret 4); nop (point B); call epilog; ret 0Ch.
    let mut caller = vec![0x6A, 0x54, 0x68, 0x00, 0x00, 0x00, 0x00];
    caller.extend(call(CODE + 7, CODE + 0x100));
    let point_a = CODE + caller.len() as u32;
    caller.extend([0x90, 0x6A, 0x01]);
    let f_call = CODE + caller.len() as u32;
    caller.extend(call(f_call, CODE + 0x300));
    let point_b = CODE + caller.len() as u32;
    caller.push(0x90);
    let epilog_call = CODE + caller.len() as u32;
    caller.extend(call(epilog_call, CODE + 0x200));
    caller.extend([0xC2, 0x0C, 0x00]);
    let memory = code(&[
        (0, &caller),
        (0x100, SEH_PROLOG4),
        (0x200, SEH_EPILOG4),
        (0x300, &[0xC2, 0x04, 0x00]),
    ]);
    let mut analysis = HeightAnalysis::new(&memory);
    // The prologue: ESP unknown (moved by a size read from the stack), the
    // caller's EBP a frame pointer 16 bytes into it, the caller's EBP saved
    // there.
    assert_eq!(
        analysis.callee(CODE + 0x100),
        Callee::Returns(Summary {
            esp: EspOut::Unknown,
            ebp: EbpOut::Height(-8),
            saved: Some(-12),
        })
    );
    // The epilogue: ESP four above the caller's EBP, EBP the caller's saved.
    assert_eq!(
        analysis.callee(CODE + 0x200),
        Callee::Returns(Summary {
            esp: EspOut::AboveEntryEbp(4),
            ebp: EbpOut::CallersSaved,
            saved: None,
        })
    );
    // In the caller, between them: ESP unknown, EBP the frame pointer at
    // height 4 (`[ebp+4]` is the return address), the entry EBP at [ebp].
    for point in [point_a, f_call, point_b] {
        let at = analysis.height_at(CODE, point).unwrap();
        assert_eq!(
            (at.height, at.ebp, at.entry_ebp_saved_at),
            (None, Ebp::Height(4), Some(0)),
            "{point:#x}"
        );
    }
    // And the caller as a whole is an ordinary `ret 0Ch` that keeps EBP.
    assert_eq!(analysis.callee(CODE).pops(), Some(0x0C));
}

/// `mov ecx, [ebp-18h]; push eax; push ecx; call eax`: its last five bytes
/// also decode as `call rel32`, to an address nothing maps. The call that
/// ends at the return address is the two-byte one (review finding 8).
#[test]
fn a_call_rel32_to_nowhere_inside_a_longer_sequence_is_not_the_call() {
    let memory = code(&[(0x100, &[0x8B, 0x4D, 0xE8, 0x50, 0x51, 0xFF, 0xD0])]);
    assert_eq!(
        call_before(&memory, CODE + 0x107),
        Some(CallSite {
            at: CODE + 0x105,
            target: None
        })
    );
}

/// A store over the slot the entry EBP was pushed to ends what the slot is
/// known to hold (review finding 5).
#[test]
fn a_store_over_the_saved_ebp_forgets_it() {
    // push ebp; mov [esp], eax; nop
    let memory = code(&[(0, &[0x55, 0x89, 0x04, 0x24, 0x90])]);
    let mut analysis = HeightAnalysis::new(&memory);
    let before = analysis.height_at(CODE, CODE + 1).unwrap();
    assert_eq!(before.entry_ebp_saved_at, Some(0));
    let after = analysis.height_at(CODE, CODE + 4).unwrap();
    assert_eq!((after.height, after.entry_ebp_saved_at), (Some(4), None));
}

/// A leaf that sets its caller's EBP (`lea ebp, [esp+4]; ret`) at the end of
/// a chain of calls. One level past the callee depth a callee is still
/// decoded, with the calls it makes taken as unresolved: the leaf is exact
/// there, so the chain's head is shown to change EBP. One level deeper the
/// leaf is not decoded, and its call is taken as the calling convention
/// has it, EBP kept: the head is then an ordinary callee whose `ret` count
/// is not known (review findings 2 and 3).
#[test]
fn a_frame_helper_at_the_depth_limit_is_still_summarised() {
    const LEAF: &[u8] = &[0x8D, 0x6C, 0x24, 0x04, 0xC3];
    let chain = |links: u32| {
        let mut pieces: Vec<(u32, Vec<u8>)> = (0..links)
            .map(|k| {
                let at = 0x100 + 0x20 * k;
                let mut bytes = call(CODE + at, CODE + at + 0x20);
                bytes.push(0xC3);
                (at, bytes)
            })
            .collect();
        pieces.push((0x100 + 0x20 * links, LEAF.to_vec()));
        pieces
    };
    let depth = MAX_STACK_HEIGHT_CALLEE_DEPTH as u32;
    let reached = chain(depth);
    let memory = code(
        &reached
            .iter()
            .map(|(at, bytes)| (*at, bytes.as_slice()))
            .collect::<Vec<_>>(),
    );
    let head = HeightAnalysis::new(&memory).callee(CODE + 0x100);
    assert!(head.is_frame_helper(), "{head:?}");

    let beyond = chain(depth + 1);
    let memory = code(
        &beyond
            .iter()
            .map(|(at, bytes)| (*at, bytes.as_slice()))
            .collect::<Vec<_>>(),
    );
    let head = HeightAnalysis::new(&memory).callee(CODE + 0x100);
    assert_eq!(head.pops(), None, "{head:?}");
    assert!(!head.is_frame_helper(), "{head:?}");
    assert_eq!(
        head,
        Callee::Returns(Summary {
            esp: EspOut::Unknown,
            ebp: EbpOut::Unknown,
            saved: None,
        })
    );
}

/// The cache keeps only answers about the code: whatever was asked before,
/// a function's answer is the one a fresh analysis gives (review finding
/// 3). A chain past the callee depth, with a recursive call in it, asked
/// from its middle first and from its head second.
#[test]
fn an_answer_does_not_depend_on_what_was_asked_before() {
    // f_k at 0x100 + 0x20k: push ebx; call f_{k+1}; pop ebx; ret; the last
    // one calls f_0 (recursion) and returns `ret 4`.
    let links = MAX_STACK_HEIGHT_CALLEE_DEPTH as u32 + 3;
    let mut pieces = Vec::new();
    for k in 0..links {
        let at = 0x100 + 0x20 * k;
        let mut bytes = vec![0x53];
        let target = if k + 1 == links { 0x100 } else { at + 0x20 };
        bytes.extend(call(CODE + at + 1, CODE + target));
        bytes.push(0x5B);
        if k + 1 == links {
            bytes.extend([0xC2, 0x04, 0x00]);
        } else {
            bytes.push(0xC3);
        }
        pieces.push((at, bytes));
    }
    let memory = code(
        &pieces
            .iter()
            .map(|(at, bytes)| (*at, bytes.as_slice()))
            .collect::<Vec<_>>(),
    );
    let ask = |analysis: &mut HeightAnalysis<'_>| {
        (0..links)
            .map(|k| {
                let entry = CODE + 0x100 + 0x20 * k;
                (analysis.callee(entry), analysis.height_at(entry, entry + 6))
            })
            .collect::<Vec<_>>()
    };
    let fresh: Vec<_> = (0..links)
        .map(|k| {
            let entry = CODE + 0x100 + 0x20 * k;
            let mut analysis = HeightAnalysis::new(&memory);
            (analysis.callee(entry), analysis.height_at(entry, entry + 6))
        })
        .collect();
    let mut warmed = HeightAnalysis::new(&memory);
    for k in (0..links).rev() {
        warmed.callee(CODE + 0x100 + 0x20 * k);
    }
    assert_eq!(ask(&mut warmed), fresh);
    let mut forwards = HeightAnalysis::new(&memory);
    assert_eq!(ask(&mut forwards), fresh);
}

/// A callee decoded to its `ret` whose effect cannot be stated (`mov ebp,
/// eax; and esp, -16; ret`) leaves its caller's EBP unknown: only a call
/// the bytes do not resolve keeps EBP by the calling convention (review
/// finding 2).
#[test]
fn a_decoded_callee_with_no_stated_effect_does_not_keep_ebp() {
    let mut caller = call(CODE, CODE + 0x40);
    caller.push(0x90);
    let memory = code(&[(0, &caller), (0x40, &[0x8B, 0xE8, 0x83, 0xE4, 0xF0, 0xC3])]);
    let at = HeightAnalysis::new(&memory)
        .height_at(CODE, CODE + 5)
        .unwrap();
    assert_eq!((at.height, at.ebp), (None, Ebp::Unknown));
}

/// `lea ebp, [esp+4]; ret`: a helper that sets its caller's EBP.
const SETS_EBP: &[u8] = &[0x8D, 0x6C, 0x24, 0x04, 0xC3];

/// `push ebp; call S; leave; ret`: keeps the convention only through what
/// `S` does to EBP.
fn through_helper(at: u32, helper: u32) -> Vec<u8> {
    let mut g = vec![0x55];
    g.extend(call(at + 1, helper));
    g.extend([0xC9, 0xC3]);
    g
}

#[test]
fn a_level_that_does_not_summarise_a_helper_knows_nothing_after_it() {
    // F: push ebp; mov ebp,esp; sub esp,8; call G; push 1; push 2; point.
    let mut f = vec![0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x08];
    f.extend(call(CODE + 6, CODE + 0x100));
    f.extend([0x6A, 0x01, 0x6A, 0x02]);
    let point = CODE + u32::try_from(f.len()).unwrap();
    f.extend([0x90, 0xC3]);
    let g = through_helper(CODE + 0x100, CODE + 0x140);
    let memory = code(&[(0, &f), (0x100, &g), (0x140, SETS_EBP)]);
    let mut analysis = HeightAnalysis::new(&memory);
    // At level 0 G's call to the helper is not summarised: G says nothing.
    assert_eq!(
        analysis.callee_at(CODE + 0x100, 0),
        Callee::Returns(Summary {
            esp: EspOut::Unknown,
            ebp: EbpOut::Unknown,
            saved: Some(0)
        })
    );
    assert_eq!(analysis.callee_at(CODE + 0x100, 1).pops(), Some(0));
    let at = analysis.height_at(CODE, point).unwrap();
    assert_eq!((at.height, at.ebp), (Some(20), Ebp::Height(4)));
}

#[test]
fn a_forward_walk_does_not_take_a_helper_it_did_not_summarise_as_kept() {
    // F: call K (the active call); call G; ret.
    let mut f = call(CODE, CODE + 0x180);
    f.extend(call(CODE + 5, CODE + 0x100));
    f.push(0xC3);
    let g = through_helper(CODE + 0x100, CODE + 0x140);
    let memory = code(&[(0, &f), (0x100, &g), (0x140, SETS_EBP), (0x180, &[0xC3])]);
    let returns = HeightAnalysis::new(&memory).returns_from(CODE).unwrap();
    assert_eq!(returns.len(), 1);
    assert_eq!(returns[0].esp, ReturnEsp::BelowPointEsp(0));
    assert_eq!(returns[0].ebp, Ebp::Entry);
}

#[test]
fn a_callee_with_no_answer_leaves_ebp_unknown() {
    // H: jz +1; push eax; lea ebp,[esp+4]; ret (two heights meet: Opaque).
    // F: mov esi,esp; call H; mov esp,esi; point.
    let mut f = vec![0x8B, 0xF4];
    f.extend(call(CODE + 2, CODE + 0x140));
    f.extend([0x8B, 0xE6, 0x90, 0xC3]);
    let memory = code(&[
        (0, &f),
        (0x140, &[0x74, 0x01, 0x50, 0x8D, 0x6C, 0x24, 0x04, 0xC3]),
    ]);
    let mut analysis = HeightAnalysis::new(&memory);
    assert_eq!(analysis.callee(CODE + 0x140), Callee::Opaque);
    let at = analysis.height_at(CODE, CODE + 9).unwrap();
    assert_eq!((at.height, at.ebp), (Some(0), Ebp::Unknown));
}

#[test]
fn an_answer_the_budget_cut_is_none() {
    // mov esi,esp; call eax; jz B; jmp C; B: call S; C: mov esp,esi; point.
    let mut f = vec![0x8B, 0xF4, 0xFF, 0xD0, 0x74, 0x02, 0xEB, 0x05];
    f.extend(call(CODE + 8, CODE + 0x140));
    f.extend([0x8B, 0xE6, 0x90, 0xC3]);
    let point = CODE + 0x0F;
    let memory = code(&[(0, &f), (0x140, SETS_EBP)]);
    let fresh = HeightAnalysis::new(&memory).height_at(CODE, point).unwrap();
    assert_eq!((fresh.height, fresh.ebp), (Some(0), Ebp::Unknown));
    for limit in 1..40 {
        let mut cut = HeightAnalysis::new(&memory);
        cut.limit = limit;
        if let Some(at) = cut.height_at(CODE, point) {
            assert_eq!(
                (at.height, at.ebp),
                (fresh.height, fresh.ebp),
                "limit {limit}"
            );
        }
    }
}

#[test]
fn the_lowest_level_that_knows_the_most_answers() {
    // F: call G; point. G: push ebp; call S; leave; ret. At level 1 the
    // height after G is unknown; at level 2 it is 0 with EBP kept.
    let mut f = call(CODE, CODE + 0x100);
    let point = CODE + 5;
    f.extend([0x90, 0xC3]);
    let g = through_helper(CODE + 0x100, CODE + 0x140);
    let memory = code(&[(0, &f), (0x100, &g), (0x140, SETS_EBP)]);
    let mut analysis = HeightAnalysis::new(&memory);
    let at = analysis.height_at(CODE, point).unwrap();
    assert_eq!((at.height, at.ebp), (Some(0), Ebp::Entry));
    // Asking again, and asking a fresh analysis, gives the same.
    assert_eq!(analysis.height_at(CODE, point), Some(at));
}

#[test]
fn a_wow64_system_call_stub_returns_as_its_ret_says() {
    // mov eax,19h; call dword ptr fs:[0C0h]; ret 14h.
    let stub = [
        0xB8, 0x19, 0, 0, 0, 0x64, 0xFF, 0x15, 0xC0, 0, 0, 0, 0xC2, 0x14, 0,
    ];
    let memory = code(&[(0, &stub)]);
    assert_eq!(HeightAnalysis::new(&memory).callee(CODE).pops(), Some(0x14));
}

#[test]
fn a_shared_fastfail_block_is_reached_at_any_height() {
    // push esi; test eax,eax; jz FAIL; push edi; test ecx,ecx; jz FAIL;
    // pop edi; pop esi; ret; FAIL: push 3; pop ecx; int 29h.
    let f = [
        0x56, 0x85, 0xC0, 0x74, 0x08, 0x57, 0x85, 0xC9, 0x74, 0x03, 0x5F, 0x5E, 0xC3, 0x6A, 0x03,
        0x59, 0xCD, 0x29,
    ];
    let memory = code(&[(0, &f)]);
    assert_eq!(HeightAnalysis::new(&memory).callee(CODE).pops(), Some(0));
    // Without the `int 29h` the two heights meeting are a refusal.
    let mut g = f;
    g[16] = 0x90;
    g[17] = 0x90;
    let memory = code(&[(0, &g)]);
    assert_eq!(HeightAnalysis::new(&memory).callee(CODE), Callee::Opaque);
}

#[test]
fn an_unsummarised_callee_that_frames_itself_keeps_ebp() {
    // F (asked at level 1): push ebp; mov ebp,esp; call G; mov esp,ebp; pop ebp; point.
    // G: push ebp; mov ebp,esp; call H; leave; ret. At level 1 G's call to H is
    // not summarised; G writes EBP only as a frame does, so the convention holds.
    let mut f = vec![0x55, 0x8B, 0xEC];
    f.extend(call(CODE + 3, CODE + 0x100));
    f.extend([0x8B, 0xE5, 0x5D]);
    let point = CODE + u32::try_from(f.len()).unwrap();
    f.extend([0x90, 0xC3]);
    let mut g = vec![0x55, 0x8B, 0xEC];
    g.extend(call(CODE + 0x103, CODE + 0x140));
    g.extend([0xC9, 0xC3]);
    let memory = code(&[(0, &f), (0x100, &g), (0x140, &[0xFF, 0xE0])]);
    let mut analysis = HeightAnalysis::new(&memory);
    assert_eq!(analysis.callee_at(CODE + 0x100, 0).pops(), Some(0));
    let at = analysis.height_at(CODE, point).unwrap();
    assert_eq!((at.height, at.ebp), (Some(0), Ebp::Entry));
}
