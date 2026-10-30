//! The anchor shapes (task R22 S2, fix round 1 review I7): each rule of the
//! module doc on code written here, and the bound of each, pinned from both
//! sides. Every test was seen red once against a deliberate break of the
//! rule it pins (the fix-round report names the breaks).

use iced_x86::code_asm::*;

use super::*;
use crate::cancel::CancelProbe;
use crate::function_map::test_image::{self, CODE, RDATA};

const B64: u64 = 0x1_4000_0000;
const B32: u64 = 0x1000_0000;
/// `.rdata` first (the cookie, `.pdata`, the unwind infos), `.text` last,
/// so a prologue can reach past the image's end.
const RDATA_RVA: u32 = 0x1000;
const TEXT_RVA: u32 = 0x2000;
const COOKIE_RVA: u32 = 0x1100;
const PDATA_RVA: u32 = 0x1200;
const UNWIND_RVA: u32 = 0x1400;
/// The probe every site calls.
const X: u32 = 0x2800;

fn base(wide: bool) -> u64 {
    if wide { B64 } else { B32 }
}

fn cookie(wide: bool) -> u64 {
    base(wide) + u64::from(COOKIE_RVA)
}

/// An image under construction.
struct Img {
    wide: bool,
    text: Vec<u8>,
    rdata: Vec<u8>,
    pdata: Vec<(u32, u32, u32)>,
    unwinds: u32,
}

impl Img {
    fn new(wide: bool) -> Self {
        Self::sized(wide, 0x1000)
    }

    fn sized(wide: bool, text_len: usize) -> Self {
        let mut img = Img {
            wide,
            text: vec![0xCC; text_len],
            rdata: vec![0; 0x1000],
            pdata: Vec::new(),
            unwinds: 0,
        };
        img.put(X, &[0xC3]);
        img
    }

    /// Bytes at a `.text` RVA.
    fn put(&mut self, rva: u32, bytes: &[u8]) {
        let at = (rva - TEXT_RVA) as usize;
        self.text[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// Bytes at an `.rdata` RVA.
    fn put_rdata(&mut self, rva: u32, bytes: &[u8]) {
        let at = (rva - RDATA_RVA) as usize;
        self.rdata[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// Code assembled at `rva`; returns where it ends.
    fn asm(
        &mut self,
        rva: u32,
        f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) -> u32 {
        let mut a = CodeAssembler::new(if self.wide { 64 } else { 32 }).expect("bitness");
        f(&mut a).expect("assembles");
        let bytes = a
            .assemble(base(self.wide) + u64::from(rva))
            .expect("encodes");
        self.put(rva, &bytes);
        rva + bytes.len() as u32
    }

    /// A `.pdata` function `[begin, end)` with this `UNWIND_INFO`.
    fn function(&mut self, begin: u32, end: u32, unwind: &[u8]) {
        let rva = UNWIND_RVA + 0x40 * self.unwinds;
        self.unwinds += 1;
        self.put_rdata(rva, unwind);
        self.pdata.push((begin, end, rva));
    }

    /// A `.pdata` entry naming an `UnwindInfoAddress` as given.
    fn raw_function(&mut self, begin: u32, end: u32, unwind_info: u32) {
        self.pdata.push((begin, end, unwind_info));
    }

    fn build(&mut self) -> PeImage {
        let pdata = test_image::pdata(&self.pdata);
        let len = pdata.len() as u32;
        self.put_rdata(PDATA_RVA, &pdata);
        let directories: Vec<(usize, u32, u32)> = if len > 0 {
            vec![(3, PDATA_RVA, len)]
        } else {
            vec![]
        };
        test_image::build(
            self.wide,
            &[
                (".rdata", RDATA_RVA, RDATA, self.rdata.clone()),
                (".text", TEXT_RVA, CODE, self.text.clone()),
            ],
            &directories,
            TEXT_RVA,
        )
    }
}

/// One linear pass, of the sweep given.
fn scan_one(
    image: &PeImage,
    known: &[u32],
    cookie_va: Option<u64>,
    collect: bool,
    max_bytes: u64,
    sweep: Sweep,
) -> Scan {
    let parsed = ParsedImage::new(image);
    scan_from(
        &parsed,
        known,
        cookie_va,
        collect,
        max_bytes,
        sweep,
        &Checkpoint::new(None),
    )
    .expect("not cancelled")
}

/// The prefiltered pass, held to the whole sweep on the same input (task
/// R22 S4b): the same sites, the same budget spent and reached, the same
/// handlers. Every test of this module that scans goes through here.
fn scan_with(
    image: &PeImage,
    known: &[u32],
    cookie_va: Option<u64>,
    collect: bool,
    max_bytes: u64,
) -> Scan {
    let whole = scan_one(image, known, cookie_va, collect, max_bytes, Sweep::Whole);
    let pre = scan_one(
        image,
        known,
        cookie_va,
        collect,
        max_bytes,
        Sweep::Prefiltered,
    );
    assert_eq!(pre.sites, whole.sites, "the prefilter changed the sites");
    assert_eq!(
        (pre.decoded, pre.capped, &pre.handlers),
        (whole.decoded, whole.capped, &whole.handlers)
    );
    pre
}

fn scan(image: &PeImage, known: &[u32], cookie_va: Option<u64>) -> Scan {
    scan_with(
        image,
        known,
        cookie_va,
        false,
        MAX_CODE_SCAN_BYTES_PER_IMAGE,
    )
}

/// (shape, family, call RVA, target, size) of every site.
fn sites(scan: &Scan) -> Vec<(AnchorShape, Family, u32, u32, Option<u64>)> {
    scan.sites
        .iter()
        .map(|s| (s.shape, s.family, s.at, s.target, s.size))
        .collect()
}

// ----- x64: the prologue bound to its unwind code -----

/// One unwind code slot.
fn slot(offset: u8, op: u8, info: u8) -> u16 {
    u16::from(offset) | (u16::from(op | (info << 4)) << 8)
}

fn alloc_large(offset: u8, size: u32) -> Vec<u16> {
    vec![slot(offset, 1, 0), (size / 8) as u16]
}

fn alloc_small(offset: u8, size: u32) -> Vec<u16> {
    vec![slot(offset, 2, ((size - 8) / 8) as u8)]
}

/// An `UNWIND_INFO`: version 1, `flags`, `SizeOfProlog`, the code slots,
/// then `trailer` at the even slot.
fn unwind(flags: u8, prolog: u8, codes: &[u16], trailer: &[u8]) -> Vec<u8> {
    let mut bytes = vec![1 | (flags << 3), prolog, codes.len() as u8, 0];
    for code in codes {
        bytes.extend(code.to_le_bytes());
    }
    if codes.len() % 2 == 1 {
        bytes.extend([0, 0]);
    }
    bytes.extend_from_slice(trailer);
    bytes
}

/// x64 at `rva`: `mov eax, size; call X; sub rsp, rax; add rsp, rax; ret`.
/// The `sub` ends 13 bytes in.
fn probe_prologue(img: &mut Img, rva: u32, size: u32) -> u32 {
    img.asm(rva, |a| {
        a.mov(eax, size)?;
        a.call(B64 + u64::from(X))?;
        a.sub(rsp, rax)?;
        a.add(rsp, rax)?;
        a.ret()
    })
}

const F: u32 = 0x2000;
const PAST_SUB: u8 = 13;

#[test]
fn an_x64_probe_call_bound_to_its_unwind_allocation_is_one_alloc_large_site() {
    // Case 1.
    let mut img = Img::new(true);
    let end = probe_prologue(&mut img, F, 0x2000);
    img.function(
        F,
        end,
        &unwind(0, PAST_SUB, &alloc_large(PAST_SUB, 0x2000), &[]),
    );
    let got = scan(&img.build(), &[], None);
    assert_eq!(
        sites(&got),
        vec![(
            AnchorShape::AllocLarge,
            Family::Balanced,
            F + 5,
            X,
            Some(0x2000)
        )]
    );
}

#[test]
fn an_unwind_allocation_off_by_eight_binds_no_site() {
    // Case 2 (mutation probe 4).
    let mut img = Img::new(true);
    let end = probe_prologue(&mut img, F, 0x2000);
    img.function(
        F,
        end,
        &unwind(0, PAST_SUB, &alloc_large(PAST_SUB, 0x2008), &[]),
    );
    assert!(scan(&img.build(), &[], None).sites.is_empty());
}

#[test]
fn an_unwind_code_offset_off_by_one_either_way_binds_no_site() {
    // Case 3.
    for offset in [PAST_SUB - 1, PAST_SUB + 1] {
        let mut img = Img::new(true);
        let end = probe_prologue(&mut img, F, 0x2000);
        img.function(
            F,
            end,
            &unwind(0, PAST_SUB + 1, &alloc_large(offset, 0x2000), &[]),
        );
        let got = scan(&img.build(), &[], None);
        assert!(got.sites.is_empty(), "CodeOffset {offset}: {:?}", got.sites);
    }
}

#[test]
fn a_triple_whose_sub_lies_past_the_prolog_is_no_site() {
    // Case 4: the prolog ends after the `call`.
    let mut img = Img::new(true);
    let end = probe_prologue(&mut img, F, 0x2000);
    img.function(F, end, &unwind(0, 10, &alloc_large(PAST_SUB, 0x2000), &[]));
    assert!(scan(&img.build(), &[], None).sites.is_empty());
}

#[test]
fn a_small_allocation_binds_a_small_n_site() {
    // Case 5: UWOP_ALLOC_SMALL, N < 0x1000.
    let mut img = Img::new(true);
    let end = probe_prologue(&mut img, F, 0x48);
    img.function(
        F,
        end,
        &unwind(0, PAST_SUB, &alloc_small(PAST_SUB, 0x48), &[]),
    );
    assert_eq!(
        sites(&scan(&img.build(), &[], None)),
        vec![(AnchorShape::SmallN, Family::Balanced, F + 5, X, Some(0x48))]
    );
}

#[test]
fn a_chained_info_and_an_indirect_entry_are_skipped() {
    // Case 6: both would bind a site if read as primaries.
    let mut img = Img::new(true);
    let end = probe_prologue(&mut img, F, 0x2000);
    let parent = test_image::pdata(&[(0x2400, 0x2410, UNWIND_RVA + 0x80)]);
    // UNW_FLAG_CHAININFO, then the parent's RUNTIME_FUNCTION.
    img.function(
        F,
        end,
        &unwind(4, PAST_SUB, &alloc_large(PAST_SUB, 0x2000), &parent),
    );
    let second = 0x2100;
    let end2 = probe_prologue(&mut img, second, 0x2000);
    let info = UNWIND_RVA + 0x40;
    img.put_rdata(
        info,
        &unwind(0, PAST_SUB, &alloc_large(PAST_SUB, 0x2000), &[]),
    );
    img.unwinds += 1;
    img.raw_function(second, end2, info | RUNTIME_FUNCTION_INDIRECT);
    img.put_rdata(UNWIND_RVA + 0x80, &unwind(0, 0, &[], &[]));
    assert!(scan(&img.build(), &[], None).sites.is_empty());
}

#[test]
fn a_prolog_reaching_past_the_image_is_skipped() {
    // Case 7: `.text` is the last section; the function's prolog runs past
    // its end.
    let mut img = Img::new(true);
    probe_prologue(&mut img, 0x2FE8, 0x2000);
    img.function(
        0x2FE8,
        0x3000,
        &unwind(0, 0x40, &alloc_large(PAST_SUB, 0x2000), &[]),
    );
    assert!(scan(&img.build(), &[], None).sites.is_empty());
}

#[test]
fn the_handler_census_counts_each_handlers_records() {
    // Case 8: EHANDLER and UHANDLER records count for their handler; a
    // record with neither does not; a chained one carries no handler.
    let (h1, h2) = (0x2700u32, 0x2780u32);
    let mut img = Img::new(true);
    let handler = |rva: u32| {
        let mut t = rva.to_le_bytes().to_vec();
        t.extend([0u8; 8]);
        t
    };
    for (k, (flags, trailer)) in [
        (1u8, handler(h1)),
        (2, handler(h1)),
        (3, handler(h1)),
        (1, handler(h2)),
        (0, Vec::new()),
    ]
    .into_iter()
    .enumerate()
    {
        let begin = 0x2000 + 0x40 * k as u32;
        img.put(begin, &[0xC3]);
        img.function(begin, begin + 1, &unwind(flags, 0, &[], &trailer));
    }
    let got = scan(&img.build(), &[], None);
    assert_eq!(got.handlers, vec![(h1, 3), (h2, 1)]);
}

// ----- x86: the probe shapes in a prologue window -----

/// `n` one-byte `nop`s from `rva`; returns where they end.
fn nops(img: &mut Img, rva: u32, n: u32) -> u32 {
    img.put(rva, &vec![0x90; n as usize]);
    rva + n
}

/// `mov eax, size; call X` at `rva`, then `then` (`sub esp, eax`, or `ret`).
fn mov_call(img: &mut Img, rva: u32, size: u32, then_sub: bool) -> u32 {
    img.asm(rva, |a| {
        a.mov(eax, size)?;
        a.call(B32 + u64::from(X))?;
        if then_sub {
            a.sub(esp, eax)?;
        }
        a.ret()
    })
}

fn x86_sites(img: &mut Img, known: &[u32]) -> Vec<(AnchorShape, Family, u32, u32, Option<u64>)> {
    sites(&scan(&img.build(), known, None))
}

#[test]
fn a_site_at_a_function_start_is_alloca_no_sub() {
    // Case 9.
    let mut img = Img::new(false);
    mov_call(&mut img, F, 0x2000, false);
    assert_eq!(
        x86_sites(&mut img, &[F]),
        vec![(
            AnchorShape::AllocaNoSub,
            Family::Alloca,
            F + 5,
            X,
            Some(0x2000)
        )]
    );
}

#[test]
fn the_frame_window_ends_32_bytes_after_the_frame_is_set() {
    // Case 10: the frame is set past the entry's own window.
    for (gap, inside) in [(31u32, true), (32, false)] {
        let mut img = Img::new(false);
        let at = nops(&mut img, F, 40);
        let frame_end = img.asm(at, |a| {
            a.push(ebp)?;
            a.mov(ebp, esp)
        });
        let mov = nops(&mut img, frame_end, gap);
        mov_call(&mut img, mov, 0x2000, false);
        let got = x86_sites(&mut img, &[F]);
        assert_eq!(got.len(), usize::from(inside), "{gap}: {got:?}");
    }
}

#[test]
fn the_entry_window_ends_32_bytes_after_the_entry() {
    // Case 11.
    for (gap, inside) in [(31u32, true), (32, false)] {
        let mut img = Img::new(false);
        let mov = nops(&mut img, F, gap);
        mov_call(&mut img, mov, 0x2000, false);
        let got = x86_sites(&mut img, &[F]);
        assert_eq!(got.len(), usize::from(inside), "{gap}: {got:?}");
    }
}

#[test]
fn push_ebp_lea_ebp_opens_a_window_and_push_ebx_mov_ebp_does_not() {
    // Case 12.
    for (lea, inside) in [(true, true), (false, false)] {
        let mut img = Img::new(false);
        let at = nops(&mut img, F, 40);
        let mov = img.asm(at, |a| {
            if lea {
                a.push(ebp)?;
                a.lea(ebp, ptr(esp + 8))
            } else {
                a.push(ebx)?;
                a.mov(ebp, esp)
            }
        });
        mov_call(&mut img, mov, 0x2000, false);
        let got = x86_sites(&mut img, &[F]);
        assert_eq!(got.len(), usize::from(inside), "lea {lea}: {got:?}");
    }
}

#[test]
fn a_sub_after_the_call_is_probe_then_sub_and_a_small_size_is_small_n() {
    // Case 13.
    for (size, then_sub, shape, family) in [
        (0x2000, true, AnchorShape::ProbeThenSub, Family::Balanced),
        (0x800, true, AnchorShape::SmallN, Family::Balanced),
        (0x800, false, AnchorShape::SmallN, Family::Alloca),
    ] {
        let mut img = Img::new(false);
        mov_call(&mut img, F, size, then_sub);
        assert_eq!(
            x86_sites(&mut img, &[F]),
            vec![(shape, family, F + 5, X, Some(u64::from(size)))],
            "{size:#x} sub {then_sub}"
        );
    }
}

#[test]
fn the_size_filters_hold_at_their_bounds() {
    // Case 14: 0, not a multiple of 4, 16 MiB: none; 16 MiB - 4: a site.
    for (size, wanted) in [
        (0u32, 0usize),
        (0x2001, 0),
        (16 << 20, 0),
        ((16 << 20) - 4, 1),
    ] {
        let mut img = Img::new(false);
        mov_call(&mut img, F, size, false);
        assert_eq!(x86_sites(&mut img, &[F]).len(), wanted, "{size:#x}");
    }
}

#[test]
fn only_the_alloca_shape_asks_for_a_multiple_of_four() {
    // Review M10 (design §4.1): `N % 4 == 0` is AllocaNoSub's filter, not
    // ProbeThenSub's or SmallN's.
    for (size, then_sub, shape) in [
        (0x2001u32, true, Some(AnchorShape::ProbeThenSub)),
        (0x801, true, Some(AnchorShape::SmallN)),
        (0x801, false, Some(AnchorShape::SmallN)),
        (0x2001, false, None),
    ] {
        let mut img = Img::new(false);
        mov_call(&mut img, F, size, then_sub);
        let got: Vec<AnchorShape> = x86_sites(&mut img, &[F]).iter().map(|s| s.0).collect();
        assert_eq!(
            got,
            shape.into_iter().collect::<Vec<_>>(),
            "{size:#x} sub {then_sub}"
        );
    }
}

#[test]
fn a_mov_call_pair_that_ends_a_run_is_judged() {
    // Case 15 (review M9): the next start follows the `call` at once; the
    // pair is judged as not followed by `sub esp, eax`.
    let mut img = Img::new(false);
    let end = img.asm(F, |a| {
        a.mov(eax, 0x2000)?;
        a.call(B32 + u64::from(X))
    });
    img.put(end, &[0xC3]);
    assert_eq!(
        x86_sites(&mut img, &[F, end]),
        vec![(
            AnchorShape::AllocaNoSub,
            Family::Alloca,
            F + 5,
            X,
            Some(0x2000)
        )]
    );
}

#[test]
fn no_window_opens_inside_a_function_after_a_jmp_a_ret_an_int3_or_a_nop() {
    // Case 16 (review I6): past the entry's window, a block after an
    // unconditional `jmp`, after `ret; int3` or after a `nop` is no entry.
    for opener in 0..3 {
        let mut img = Img::new(false);
        let at = nops(&mut img, F, 40);
        let mov = img.asm(at, |a| {
            let mut join = a.create_label();
            match opener {
                0 => {
                    a.jmp(join)?;
                    a.set_label(&mut join)?;
                    a.nop()
                }
                1 => {
                    a.ret()?;
                    a.int3()
                }
                _ => a.nop(),
            }
        });
        mov_call(&mut img, mov, 0x2000, false);
        let got = x86_sites(&mut img, &[F]);
        assert!(got.is_empty(), "opener {opener}: {got:?}");
    }
}

// ----- the cookie slot -----

/// x64 `/GS` prologue and epilogue with the cookie read from `read` and
/// stored to `[rsp + store]`, the epilogue loading `[rsp + load]`.
fn gs64(img: &mut Img, read: u64, store: u8, load: u8) {
    let va = B64 + u64::from(F);
    let mut code = vec![0x48, 0x83, 0xEC, 0x48]; // sub rsp, 48h
    // mov rax, [rip + d], ending 11 bytes in.
    let d = (read as i64 - (va + 11) as i64) as i32;
    code.extend([0x48, 0x8B, 0x05]);
    code.extend(d.to_le_bytes());
    code.extend([0x48, 0x33, 0xC4]); // xor rax, rsp
    code.extend([0x48, 0x89, 0x44, 0x24, store]); // mov [rsp + store], rax
    code.push(0x90);
    code.extend([0x48, 0x8B, 0x4C, 0x24, load]); // mov rcx, [rsp + load]
    code.extend([0x48, 0x33, 0xCC]); // xor rcx, rsp
    // call X, ending 33 bytes in.
    let rel = (B64 as i64 + i64::from(X) - (va + 33) as i64) as i32;
    code.push(0xE8);
    code.extend(rel.to_le_bytes());
    code.extend([0x48, 0x83, 0xC4, 0x48, 0xC3]); // add rsp, 48h; ret
    img.put(F, &code);
}

fn cookie_sites(scan: &Scan) -> Vec<(u32, u32)> {
    scan.sites
        .iter()
        .filter(|s| s.shape == AnchorShape::CookieSlot && s.family == Family::Cookie)
        .map(|s| (s.at, s.target))
        .collect()
}

#[test]
fn an_x64_slot_paired_from_the_cookie_read_to_the_check_call_is_one_site() {
    // Case 17.
    let mut img = Img::new(true);
    gs64(&mut img, cookie(true), 0x28, 0x28);
    let got = scan(&img.build(), &[F], Some(cookie(true)));
    assert_eq!(cookie_sites(&got), vec![(F + 28, X)]);
}

#[test]
fn a_read_of_another_global_is_no_cookie_site() {
    // Case 18 (mutation probe 5).
    let mut img = Img::new(true);
    gs64(&mut img, cookie(true) + 8, 0x28, 0x28);
    let got = scan(&img.build(), &[F], Some(cookie(true)));
    assert!(cookie_sites(&got).is_empty(), "{:?}", got.sites);
}

#[test]
fn an_epilogue_slot_other_than_the_prologues_is_no_site() {
    // Case 19.
    let mut img = Img::new(true);
    gs64(&mut img, cookie(true), 0x28, 0x30);
    let got = scan(&img.build(), &[F], Some(cookie(true)));
    assert!(cookie_sites(&got).is_empty(), "{:?}", got.sites);
}

/// x86 `/GS` with an `ebp` frame: `fill` instructions between the cookie
/// read and its `xor`, and `between` between the epilogue's load and its
/// `xor`.
fn gs32_ebp(
    img: &mut Img,
    fill: usize,
    between: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) {
    img.asm(F, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 8)?;
        a.mov(eax, dword_ptr(cookie(false)))?;
        for _ in 0..fill {
            a.nop()?;
        }
        a.xor(eax, ebp)?;
        a.mov(dword_ptr(ebp - 4), eax)?;
        a.nop()?;
        a.mov(ecx, dword_ptr(ebp - 4))?;
        between(a)?;
        a.xor(ecx, ebp)?;
        a.call(B32 + u64::from(X))?;
        a.leave()?;
        a.ret()
    });
}

#[test]
fn an_x86_ebp_slot_is_one_site() {
    // Case 20.
    let mut img = Img::new(false);
    gs32_ebp(&mut img, 0, |_| Ok(()));
    let got = scan(&img.build(), &[F], Some(cookie(false)));
    assert_eq!(cookie_sites(&got).len(), 1, "{:?}", got.sites);
    assert_eq!(cookie_sites(&got)[0].1, X);
}

/// x86 `/GS` with an `esp`-based slot `[esp + 10h]`, `pushes` registers
/// pushed after the store, the epilogue's load named from the pushed
/// stack and `pops` popped before the `xor` (`pop ecx` when `ecx`).
fn gs32_esp(img: &mut Img, pushes: u32, pops: &[AsmRegister32]) {
    let pops = pops.to_vec();
    img.asm(F, |a| {
        a.sub(esp, 0x14)?;
        a.mov(eax, dword_ptr(cookie(false)))?;
        a.xor(eax, esp)?;
        a.mov(dword_ptr(esp + 0x10), eax)?;
        for _ in 0..pushes {
            a.push(esi)?;
        }
        a.mov(ecx, dword_ptr(esp + (0x10 + 4 * pushes as i32)))?;
        for register in pops {
            a.pop(register)?;
        }
        a.xor(ecx, esp)?;
        a.call(B32 + u64::from(X))?;
        a.add(esp, 0x14)?;
        a.ret()
    });
}

#[test]
fn an_x86_esp_slot_is_named_through_the_pops_up_to_four_and_never_through_pop_ecx() {
    // Case 21.
    for (pushes, pops, wanted) in [
        (2u32, vec![edi, esi], 1usize),
        (2, vec![ecx, esi], 0),
        (4, vec![edi, esi, ebx, edx], 1),
        (5, vec![edi, esi, ebx, edx, eax], 0),
    ] {
        let mut img = Img::new(false);
        gs32_esp(&mut img, pushes, &pops);
        let got = scan(&img.build(), &[F], Some(cookie(false)));
        assert_eq!(
            cookie_sites(&got).len(),
            wanted,
            "{pops:?}: {:?}",
            got.sites
        );
    }
}

#[test]
fn the_cookie_read_and_its_xor_are_at_most_three_instructions_apart() {
    // Case 22: two fillers (3 apart) in, three (4 apart) out.
    for (fill, wanted) in [(2usize, 1usize), (3, 0)] {
        let mut img = Img::new(false);
        gs32_ebp(&mut img, fill, |_| Ok(()));
        let got = scan(&img.build(), &[F], Some(cookie(false)));
        assert_eq!(cookie_sites(&got).len(), wanted, "{fill} fillers");
    }
}

#[test]
fn anything_but_a_pop_between_the_load_and_the_xor_ends_the_shape() {
    // Case 23.
    let mut img = Img::new(false);
    gs32_ebp(&mut img, 0, |a| a.mov(edx, edx));
    let got = scan(&img.build(), &[F], Some(cookie(false)));
    assert!(cookie_sites(&got).is_empty(), "{:?}", got.sites);
}

#[test]
fn no_security_cookie_no_cookie_site() {
    // Case 24.
    let mut img = Img::new(false);
    gs32_ebp(&mut img, 0, |_| Ok(()));
    let got = scan(&img.build(), &[F], None);
    assert!(cookie_sites(&got).is_empty(), "{:?}", got.sites);
}

// ----- the linear pass -----

#[test]
fn the_byte_budget_caps_the_linear_pass() {
    // Case 25: four runs of 0x100 bytes under a budget of 0x280.
    let mut img = Img::new(false);
    let known = [F, F + 0x100, F + 0x200, F + 0x300];
    let got = scan_with(&img.build(), &known, None, false, 0x280);
    assert!(got.capped);
    assert!(got.decoded <= 0x280, "{}", got.decoded);
    assert_eq!(got.decoded, 0x200);
}

/// Fuzz finding (task R22 S4, `crt_helpers`): a code section whose virtual
/// size runs past its raw data. The zero fill holds no anchor (`mov
/// eax,N; call X` is not zeros), so the linear pass reads and decodes the
/// held bytes only, not the section's declared size.
#[test]
fn the_linear_pass_reads_only_the_bytes_the_image_holds() {
    let mut text = vec![0xCCu8; 0x200];
    // `mov eax, 0x2000; call +0x10; ret` at the entry.
    text[..11].copy_from_slice(&[0xB8, 0, 0x20, 0, 0, 0xE8, 0x10, 0, 0, 0, 0xC3]);
    let mut file = test_image::build_file(false, &[(".text", 0x1000, CODE, text)], &[], 0x1000);
    // `.text`'s VirtualSize: 1 MiB, of which 0x200 bytes are held.
    let table = test_image::OPTIONAL_HEADER + 0xE0;
    file[table + 8..table + 12].copy_from_slice(&0x10_0000u32.to_le_bytes());
    let size_of_image = test_image::OPTIONAL_HEADER + 56;
    file[size_of_image..size_of_image + 4].copy_from_slice(&0x10_1000u32.to_le_bytes());
    let image = PeImage::load(&file).expect("loads");
    let (got, work) = crate::work_meter::measure(|| {
        scan_one(
            &image,
            &[0x1000],
            None,
            false,
            MAX_CODE_SCAN_BYTES_PER_IMAGE,
            Sweep::Prefiltered,
        )
    });
    assert_eq!(
        sites(&got),
        vec![(
            AnchorShape::AllocaNoSub,
            Family::Alloca,
            0x1005,
            0x101A,
            Some(0x2000)
        )]
    );
    assert!(got.decoded <= 0x200, "{}", got.decoded);
    assert!(work.bytes_read <= 0x200, "{work:?}");
}

#[test]
fn a_start_outside_every_executable_section_is_skipped() {
    // Case 26: the probe shape written into `.rdata`, at a start there.
    let mut img = Img::new(false);
    let mut a = CodeAssembler::new(32).expect("bitness");
    a.mov(eax, 0x2000).expect("mov");
    a.call(B32 + u64::from(X)).expect("call");
    let bytes = a
        .assemble(B32 + u64::from(RDATA_RVA + 0x800))
        .expect("encodes");
    img.put_rdata(RDATA_RVA + 0x800, &bytes);
    let got = x86_sites(&mut img, &[RDATA_RVA + 0x800]);
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn the_entries_are_collected_only_when_asked_and_never_at_padding() {
    // Case 27.
    let mut img = Img::new(false);
    let mut marks = Vec::new();
    img.asm(F, |a| {
        let mut after_jmp = a.create_label();
        a.mov(eax, 1)?;
        a.ret()?;
        a.int3()?;
        a.int3()?;
        a.push(ebp)?;
        a.jmp(after_jmp)?;
        a.nop()?;
        a.set_label(&mut after_jmp)?;
        a.pop(ebp)?;
        a.ret()
    });
    // F: mov eax,1 (5); ret (1); int3 int3; push ebp at +8; jmp short at
    // +9 (2); nop at +11; pop ebp at +12.
    marks.extend([F, F + 8, F + 12]);
    let image = img.build();
    let whole = scan_one(
        &image,
        &[F],
        None,
        true,
        MAX_CODE_SCAN_BYTES_PER_IMAGE,
        Sweep::Whole,
    );
    let near_f = |entries: &[u32]| -> Vec<u32> {
        entries.iter().copied().filter(|&e| e < F + 0x20).collect()
    };
    assert_eq!(near_f(&whole.entries), marks);
    let not_asked = scan_with(&image, &[F], None, false, MAX_CODE_SCAN_BYTES_PER_IMAGE);
    assert!(not_asked.entries.is_empty());
    // F's run can hold no site, so the prefilter alone would decode none of
    // it; asked for the entries, the pass decodes it whole all the same
    // (the controller's ruling on S4b).
    let asked = scan_with(&image, &[F], None, true, MAX_CODE_SCAN_BYTES_PER_IMAGE);
    assert_eq!(near_f(&asked.entries), marks);
}

#[test]
fn a_cancel_mid_scan_ends_it() {
    // Case 28: 300 KiB of code, past the stride of 256 KiB.
    let mut img = Img::sized(false, 300 << 10);
    let image = img.build();
    let parsed = ParsedImage::new(&image);
    let probe: CancelProbe = std::sync::Arc::new(|| true);
    for sweep in [Sweep::Whole, Sweep::Prefiltered] {
        let got = scan_from(
            &parsed,
            &[F],
            None,
            false,
            MAX_CODE_SCAN_BYTES_PER_IMAGE,
            sweep,
            &Checkpoint::new(Some(&probe)),
        );
        assert!(got.is_err(), "{sweep:?}");
    }
}

// ----- the x86 prefilter (task R22 S4b) -----

/// SplitMix64: the inputs below are a pure function of the seed.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len() as u64) as usize]
    }
}

/// One fragment of x86 code at `at` (an offset in `.text`), in the
/// encodings each byte condition of [`site_limit_x86`] names, and around
/// them: probe pairs with and without prefixes and `sub esp, eax`, every
/// frame setter, cookie prologues and epilogues in both `xor` encodings and
/// both reads, with pops between, and filler, breaks and stray bytes.
fn fragment(d: &mut Draws, at: u32, cookie: [u8; 4]) -> Vec<u8> {
    let call = |d: &mut Draws, at: usize, out: &mut Vec<u8>| {
        if d.below(4) == 0 {
            out.extend(std::iter::repeat_n(0xF2, d.below(3) as usize + 1));
        }
        out.push(0xE8);
        let next = (TEXT_RVA as usize + at + out.len() + 4) as i64;
        let rel = i64::from(X) - next;
        out.extend((rel as i32).to_le_bytes());
    };
    let mut out = Vec::new();
    let at = at as usize;
    match d.below(9) {
        0 | 1 => {
            if d.below(5) == 0 {
                out.push(*d.pick(&[0x3E, 0x66, 0x2E]));
            }
            out.push(0xB8);
            let size = *d.pick(&[0x10, 0x800, 0x1000, 0x2000, 0x2001, 0x10_0000, 0x100_0000]);
            out.extend((size as u32).to_le_bytes());
            call(d, at, &mut out);
            if d.below(2) == 0 {
                out.extend(d.pick(&[[0x2B, 0xE0], [0x29, 0xC4]]));
            }
        }
        2 => out.extend(*d.pick(&[
            &[0x55, 0x8B, 0xEC][..],
            &[0x55, 0x89, 0xE5],
            &[0x55, 0x8D, 0x6C, 0x24, 0x08],
            &[0x55, 0x8D, 0x2C, 0x24],
            &[0x55, 0x8D, 0xAC, 0x24, 0x00, 0x01, 0x00, 0x00],
            &[0x53, 0x8B, 0xEC],
        ])),
        3 => {
            // The prologue: the read, filler, the `xor`, the store.
            let (read, xor, store): (&[u8], &[u8], &[u8]) = *d.pick(&[
                (&[0xA1][..], &[0x33, 0xC5][..], &[0x89, 0x45, 0xFC][..]),
                (&[0x8B, 0x0D], &[0x31, 0xE9], &[0x89, 0x4D, 0xFC]),
                (&[0xA1], &[0x31, 0xE0], &[0x89, 0x44, 0x24, 0x10]),
            ]);
            // `push imm8` of the address's first byte before the read, so a
            // bordered address can overlap itself there (review I-1).
            if d.below(3) == 0 {
                out.extend([0x6A, cookie[0]]);
            }
            out.extend(read);
            out.extend(cookie);
            if d.below(2) == 0 {
                out.extend(std::iter::repeat_n(0x90, d.below(4) as usize * 7));
            } else {
                // Up to two `lea`s of up to 15 bytes, the `xor` prefixed: the
                // window's far end.
                // Half the time at the very end: two 15-byte `lea`s and a
                // `xor` with 13 prefixes.
                let far = d.below(2) == 0;
                let leas = if far { 2 } else { d.below(3) };
                for _ in 0..leas {
                    let p = if far { 8 } else { d.below(9) };
                    out.extend(std::iter::repeat_n(0x3E, p as usize));
                    out.extend([0x8D, 0x84, 0x24, 0, 0, 0, 0]);
                }
                let p = if far { 13 } else { d.below(14) };
                out.extend(std::iter::repeat_n(0x3E, p as usize));
            }
            out.extend(xor);
            out.extend(store);
        }
        4 => {
            // The epilogue: the load, pops, the `xor ecx`, the call.
            out.extend(d.pick(&[[0x8B, 0x4D, 0xFC], [0x8B, 0x4C, 0x24]]));
            if out.len() == 3 && out[1] == 0x4C {
                out.push(0x10);
            }
            out.extend(std::iter::repeat_n(0x5E, d.below(3) as usize));
            out.extend(d.pick(&[[0x33, 0xCD], [0x31, 0xE9], [0x33, 0xCC], [0x31, 0xE1]]));
            call(d, at, &mut out);
        }
        5 => out.extend(std::iter::repeat_n(0xCC, d.below(6) as usize + 1)),
        6 => out.push(*d.pick(&[0xC3, 0x90, 0xC9])),
        7 => out.extend([0xEB, d.below(16) as u8]),
        _ => out.extend((0..d.below(12)).map(|_| d.next() as u8)),
    }
    out
}

/// The prefilter decides no site: over random code built from the
/// fragments its conditions name, at random starts, with and without the
/// cookie, the prefiltered pass's sites are the whole sweep's (held in
/// [`scan_with`]). The inputs are counted, and must have held sites of
/// every shape the x86 pass finds.
#[test]
fn the_prefilter_changes_no_site_over_random_code() {
    let mut d = Draws(0x5EED_4B22);
    let mut shapes: HashMap<AnchorShape, usize> = HashMap::new();
    let mut with_sites = 0;
    for _ in 0..1500 {
        // The cookie's address, drawn (review I-1): random, or a pattern
        // that overlaps itself next to a read's own bytes.
        let x = d.next() as u8;
        let cookie_bytes: [u8; 4] = match d.below(5) {
            0 => [x, 0x8B, 0x0D, x],
            1 => [0x8B, 0x0D, 0x8B, 0x0D],
            2 => [0xA1; 4],
            3 => [x, x, x, x],
            _ => (d.next() as u32).to_le_bytes(),
        };
        let drawn = u64::from(u32::from_le_bytes(cookie_bytes));
        let mut img = Img::new(false);
        let mut at = 0u32;
        let mut known = vec![F];
        let end = X - TEXT_RVA - 0x20;
        while at < end {
            let bytes = fragment(&mut d, at, cookie_bytes);
            if at as usize + bytes.len() > end as usize {
                break;
            }
            img.put(TEXT_RVA + at, &bytes);
            if d.below(12) == 0 {
                known.push(TEXT_RVA + at);
            }
            at += bytes.len() as u32;
        }
        let cookie_va = (d.below(4) != 0).then_some(drawn);
        let image = img.build();
        let got = scan_with(
            &image,
            &known,
            cookie_va,
            false,
            MAX_CODE_SCAN_BYTES_PER_IMAGE,
        );
        with_sites += usize::from(!got.sites.is_empty());
        for site in &got.sites {
            *shapes.entry(site.shape).or_default() += 1;
        }
    }
    eprintln!("{with_sites} of 1500 inputs held sites; sites by shape {shapes:?}");
    assert!(with_sites > 1000, "{with_sites}");
    for shape in [
        AnchorShape::ProbeThenSub,
        AnchorShape::AllocaNoSub,
        AnchorShape::SmallN,
        AnchorShape::CookieSlot,
    ] {
        let n = shapes.get(&shape).copied().unwrap_or(0);
        assert!(n >= 100, "{n} {shape:?} sites among {shapes:?}");
    }
}

/// Review I-1 (task R22 fix round 2): a cookie address whose four bytes
/// overlap themselves (`10 8B 0D 10`) occurs once in `push 10h; mov ecx,
/// [cookie]` ending inside the real read's displacement. The prefilter must
/// see the overlapping occurrence too: a search that skips it finds no
/// prologue, since the real `xor` lies past the first occurrence's window.
#[test]
fn a_cookie_address_that_overlaps_itself_hides_no_prologue() {
    let cookie_va: u64 = 0x100D_8B10;
    let le = (cookie_va as u32).to_le_bytes();
    let rel = |next: u32| (i64::from(X) - i64::from(next)) as i32;
    let mut img = Img::new(false);
    let mut code = vec![0x55, 0x8B, 0xEC, 0x6A, 0x10, 0x8B, 0x0D];
    code.extend(le);
    for _ in 0..2 {
        code.extend([0x3E; 8]);
        code.extend([0x8D, 0x84, 0x24, 0, 0, 0, 0]);
    }
    code.extend([0x3E; 13]);
    code.extend([
        0x33, 0xCD, 0x89, 0x4D, 0xFC, 0x90, 0x8B, 0x4D, 0xFC, 0x33, 0xCD, 0xE8,
    ]);
    let next = F + code.len() as u32 + 4;
    code.extend(rel(next).to_le_bytes());
    code.extend([0xC9, 0xC3]);
    img.put(F, &code);
    let got = scan_with(
        &img.build(),
        &[F],
        Some(cookie_va),
        false,
        MAX_CODE_SCAN_BYTES_PER_IMAGE,
    );
    assert_eq!(cookie_sites(&got).len(), 1, "{:?}", got.sites);
}

/// The prefilter at the far edge of every window, with each instruction at
/// the 15-byte limit where the edge is reached through prefixes: each site
/// is the whole sweep's ([`scan_with`]) and is found.
#[test]
fn the_prefilter_holds_at_the_far_edge_of_every_window() {
    let rel = |next: u32| (i64::from(X) - i64::from(next)) as i32;
    // `mov eax, 0x2000` with ten `3E` prefixes (15 bytes), then a call with
    // ten `F2` prefixes (15 bytes), at `at`; returns the bytes.
    let probe = |at: u32| {
        let mut b = vec![0x3E; 10];
        b.push(0xB8);
        b.extend(0x2000u32.to_le_bytes());
        b.extend([0xF2; 10]);
        b.push(0xE8);
        b.extend(rel(at + b.len() as u32 + 4).to_le_bytes());
        b
    };
    let frames: [&[u8]; 3] = [
        &[0x55, 0x8B, 0xEC],
        &[0x55, 0x89, 0xE5],
        &[0x55, 0x8D, 0xAC, 0x24, 0x00, 0x01, 0x00, 0x00],
    ];
    for frame in frames {
        // The frame window: the `mov` 31 bytes after the frame is set, far
        // from the entry's window.
        let mut img = Img::new(false);
        let mut code = vec![0xC3; 0x40];
        code.extend(frame);
        code.extend([0x90; 31]);
        let at = F + code.len() as u32;
        code.extend(probe(at));
        code.push(0xC3);
        img.put(F, &code);
        let got = scan_with(
            &img.build(),
            &[F],
            None,
            false,
            MAX_CODE_SCAN_BYTES_PER_IMAGE,
        );
        assert_eq!(got.sites.len(), 1, "{frame:x?}: {:?}", got.sites);
    }
    // The entry window: the `mov` 31 bytes after the entry.
    let mut img = Img::new(false);
    let mut code = vec![0x90; 31];
    code.extend(probe(F + 31));
    img.put(F, &code);
    let got = scan_with(
        &img.build(),
        &[F],
        None,
        false,
        MAX_CODE_SCAN_BYTES_PER_IMAGE,
    );
    assert_eq!(got.sites.len(), 1, "{:?}", got.sites);
    // The cookie: its `xor` three instructions after the read, the two
    // between at 15 bytes (`lea eax, [esp + d32]` with eight `3E`s), the
    // `xor` with thirteen.
    let mut img = Img::new(false);
    let mut code = vec![0x55, 0x8B, 0xEC, 0xA1];
    code.extend((cookie(false) as u32).to_le_bytes());
    for _ in 0..2 {
        code.extend([0x3E; 8]);
        code.extend([0x8D, 0x84, 0x24, 0, 0, 0, 0]);
    }
    code.extend([0x3E; 13]);
    code.extend([
        0x33, 0xC5, 0x89, 0x45, 0xFC, 0x90, 0x8B, 0x4D, 0xFC, 0x33, 0xCD, 0xE8,
    ]);
    let next = F + code.len() as u32 + 4;
    code.extend(rel(next).to_le_bytes());
    code.extend([0xC9, 0xC3]);
    img.put(F, &code);
    let got = scan_with(
        &img.build(),
        &[F],
        Some(cookie(false)),
        false,
        MAX_CODE_SCAN_BYTES_PER_IMAGE,
    );
    assert_eq!(cookie_sites(&got).len(), 1, "{:?}", got.sites);
}

/// What the prefilter is for (falsifier 3): a run that can hold no site is
/// not decoded, and a run is decoded only as far as its last possible site.
#[test]
fn the_prefilter_decodes_only_as_far_as_a_site_can_end() {
    // 16 KiB of frames and returns, no probe and no cookie read.
    let mut img = Img::sized(false, 0x5000);
    let body = [0x55, 0x8B, 0xEC, 0x33, 0xC0, 0x5D, 0xC3];
    let mut at = 0x1000u32;
    while at + 7 < 0x5000 {
        img.put(TEXT_RVA + at, &body);
        at += 7;
    }
    let image = img.build();
    let decoded = |img: &PeImage, sweep| {
        crate::work_meter::measure(|| {
            scan_one(
                img,
                &[F + 0x1000],
                Some(cookie(false)),
                false,
                MAX_CODE_SCAN_BYTES_PER_IMAGE,
                sweep,
            )
        })
        .1
        .decoded
    };
    assert!(decoded(&image, Sweep::Whole) > 4000);
    assert_eq!(decoded(&image, Sweep::Prefiltered), 0);
    // A probe site at the run's entry: the pass stops a few instructions
    // past it, not at the run's end.
    mov_call(&mut img, F + 0x1000, 0x2000, false);
    let image = img.build();
    let got = scan_with(
        &image,
        &[F + 0x1000],
        Some(cookie(false)),
        false,
        MAX_CODE_SCAN_BYTES_PER_IMAGE,
    );
    assert_eq!(got.sites.len(), 1, "{:?}", got.sites);
    // The limit is one past the `call`'s end: `mov`, `call`, and the `ret`
    // after them, which the shape reads.
    let prefiltered = decoded(&image, Sweep::Prefiltered);
    assert_eq!(prefiltered, 3);
}

/// The filter is used only where its byte conditions are the decoder's: on
/// x86, with no cookie or one a 16-bit displacement cannot spell.
#[test]
fn the_prefilter_is_used_only_where_its_bytes_are_the_decoders() {
    assert!(SiteFilter::for_x86(true, None).is_none());
    assert!(SiteFilter::for_x86(false, None).is_some_and(|f| f.cookie.is_none()));
    assert_eq!(
        SiteFilter::for_x86(false, Some(0x1000_1100)).and_then(|f| f.cookie),
        Some([0x00, 0x11, 0x00, 0x10])
    );
    for va in [0x0, 0xFFFF, 0xFFFF_0000, 0xFFFF_FFFF, 0x1_0000_0000] {
        assert!(SiteFilter::for_x86(false, Some(va)).is_none(), "{va:#x}");
    }
    assert!(SiteFilter::for_x86(false, Some(0x1_0000)).is_some());
}

/// Task X86-SUITE: a candidate x86 discovery judged and refused (a scope
/// funclet, an address inside another body, a continuation no Guard CF
/// table names, ...) opens no run, so it cannot split a cookie check's
/// prologue from its epilogue; a candidate it did not judge (FACTS 29's
/// unproven call targets, a capped or a skipped discovery) still does. On
/// MSVC 14.44, 14.51 and 14.52's `crt_helpers.cpp` x86 `/O2` builds a catch
/// funclet and its continuation split both GS frames, and the blind pass
/// lost `__security_check_cookie` and `__report_gsfailure` there. On x64
/// every candidate opens a run, as before.
#[test]
fn a_candidate_discovery_refused_opens_no_run_and_an_unjudged_one_does() {
    use crate::function_map::CandidateReason as R;
    let opens_on = |reason, wide| {
        opens_a_run(
            &Candidate {
                start: 0x1000,
                evidence: Vec::new(),
                reason,
            },
            wide,
        )
    };
    let opens = |reason| opens_on(reason, false);
    for reason in [
        R::Unproven,
        R::NotJudged,
        R::NoRelocations,
        R::MachineNotI386,
    ] {
        assert!(opens(reason), "{reason:?}");
    }
    for reason in [
        R::InsideBody { owner: 1 },
        R::ProposerDemoted { proposer: 1 },
        R::ScopeFunclet { owner: 1 },
        R::JumpThunkTarget { target: 1 },
        R::ImportThunk { iat_rva: 1 },
        R::Overlap { instruction: 1 },
        R::BodyInconsistent { at: 1 },
        R::NotInGuardTable,
        R::Data,
    ] {
        assert!(!opens(reason), "{reason:?}");
        // x64 has no x86 discovery: every candidate is FACTS 29's.
        assert!(opens_on(reason, true), "x64 {reason:?}");
    }
}
