//! Which world a dump's TEB belongs to, and the PEB of each world (task
//! PEB-TEB64).
//!
//! # The defect this module removes
//!
//! A WOW64 process has two TEBs per thread and two PEBs: the 32-bit ones its
//! program reads through `FS`, and the 64-bit ones `ntdll` and the WOW64 layer
//! keep. A dump's thread list carries one TEB per thread, and **which one is
//! the writer's choice, not the system-info stream's**: `dbghelp` lists the
//! TEB of its own width, and an owner's dump of a WOW64 game reports x86 in
//! its system-info stream while listing every thread's TEB64. Reading that
//! TEB with the layout the system-info stream names put
//! `TEB.ProcessEnvironmentBlock` at `+0x30`, which in a TEB64 is
//! `NtTib.Self` — so `MinidumpLoader::peb_address` answered the TEB's own
//! address as the PEB, and nothing failed.
//!
//! # The rule
//!
//! **A TEB says what it is.** `NT_TIB.Self` holds the TEB's own address, at
//! `+0x18` in a TEB32 and `+0x30` in a TEB64 (the offsets of
//! [`TebLayout::self_pointer`], each measured on this host by the TEB
//! probes). A listed TEB whose word at one of those offsets is its own address
//! is a TEB of that width; the other width's TEB of a WOW64 thread sits
//! [`WOW64_TEB_DISTANCE`] away (above a TEB64, below a TEB32) and is proven
//! the same way, by its own self-pointer. A world's PEB is read out of a TEB
//! proven to be of that world's width, at that width's offset, and nowhere
//! else. Whatever cannot be proven is a [`TebRefusal`], never a pointer.
//!
//! `rdex/tests/peb_teb_host_oracle.rs` holds every answer here to the host
//! OS's own `ProcessBasicInformation`, `ProcessWow64Information` and
//! `ThreadBasicInformation`, for every writer shape this host can produce.

use std::fmt;

use remu64::memory::MemoryTrait;

use crate::process_trait::ProcessArchitecture;
use crate::winapi::TebLayout;

/// How far apart a WOW64 thread's two TEBs are: the TEB32 sits this many
/// bytes above the TEB64. Measured on this host by
/// `rdex/tests/peb_teb_host_oracle.rs` (the OS's `ThreadBasicInformation`
/// asked from both widths) and the same in both owner dumps; `dump_heap`
/// uses the same distance.
pub const WOW64_TEB_DISTANCE: u64 = 0x2000;

/// The width of a TEB, a PEB and the world they belong to.
///
/// Exhaustive on purpose: Windows has exactly these two x86 worlds, and a
/// match over them is how a caller says what it does for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TebWidth {
    /// The 32-bit world: a TEB32 (`FS`), a PEB32.
    Bits32,
    /// The 64-bit world: a TEB64 (`GS`), a PEB64.
    Bits64,
}

impl TebWidth {
    /// The TEB layout of this width.
    pub const fn layout(self) -> TebLayout {
        match self {
            TebWidth::Bits32 => TebLayout::X86,
            TebWidth::Bits64 => TebLayout::X64,
        }
    }

    /// The other width.
    pub const fn other(self) -> TebWidth {
        match self {
            TebWidth::Bits32 => TebWidth::Bits64,
            TebWidth::Bits64 => TebWidth::Bits32,
        }
    }

    /// The width of an architecture's world: `None` for ARM64, which has
    /// neither x86 TEB.
    pub const fn of(architecture: ProcessArchitecture) -> Option<TebWidth> {
        match architecture {
            ProcessArchitecture::X86 => Some(TebWidth::Bits32),
            ProcessArchitecture::X64 => Some(TebWidth::Bits64),
            ProcessArchitecture::Arm64 => None,
        }
    }

    /// `32` or `64`, for messages.
    pub const fn bits(self) -> u32 {
        match self {
            TebWidth::Bits32 => 32,
            TebWidth::Bits64 => 64,
        }
    }
}

/// How a TEB was proven to be a TEB of its width. Both are a self-pointer
/// check: the word at the width's `NtTib.Self` offset is the TEB's own
/// address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum TebProof {
    /// The thread list names this TEB, and its own `NtTib.Self` names it.
    Listed,
    /// The thread list names `listed`, the other width's TEB of the same
    /// thread (proven by its own self-pointer), and this TEB sits
    /// [`WOW64_TEB_DISTANCE`] from it — above a TEB64, below a TEB32 — with
    /// its own `NtTib.Self` naming it.
    Wow64Sibling {
        /// The TEB the thread list names.
        listed: u64,
    },
}

/// A TEB proven to be of its width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ProvenTeb {
    /// The thread it is the TEB of, as the thread list names it.
    pub thread_id: u32,
    /// Its width.
    pub width: TebWidth,
    /// Its address.
    pub address: u64,
    /// How it was proven.
    pub proof: TebProof,
}

/// A world's PEB: `TEB.ProcessEnvironmentBlock` of a TEB proven to be of the
/// world's width, read at that width's offset and width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ProvenPeb {
    /// The PEB's address (never zero).
    pub address: u64,
    /// The TEB it was read out of, and how that TEB was proven.
    pub teb: ProvenTeb,
}

/// Why a world's TEB, or its PEB, could not be proven. Each names the thread
/// and the address it is about, so the caller can say which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum TebRefusal {
    /// The dump lists no thread, so it names no TEB.
    NoThreads,
    /// The dump is of an architecture with no x86 TEB (ARM64).
    UnsupportedArchitecture,
    /// The listed TEB's self-pointer words are not in the dump (a
    /// `MiniDumpNormal` dump does not capture TEBs): neither width can be
    /// checked.
    NotCaptured {
        /// The thread.
        thread_id: u32,
        /// The TEB the thread list names.
        teb: u64,
    },
    /// The listed TEB is captured and neither width's `NtTib.Self` names it:
    /// whatever is there, it is not a TEB this dump proves.
    NotATeb {
        /// The thread.
        thread_id: u32,
        /// The TEB the thread list names.
        teb: u64,
    },
    /// Both widths' `NtTib.Self` name the listed TEB, so its width is not
    /// decided by it.
    Ambiguous {
        /// The thread.
        thread_id: u32,
        /// The TEB the thread list names.
        teb: u64,
    },
    /// The listed TEB is the other width's, and this width's TEB of the same
    /// thread, [`WOW64_TEB_DISTANCE`] from it, is not captured or its
    /// `NtTib.Self` does not name it.
    SiblingNotProven {
        /// The thread.
        thread_id: u32,
        /// The TEB the thread list names.
        listed: u64,
        /// Its width, as its own self-pointer proves.
        listed_width: TebWidth,
        /// Where this width's TEB would be (`None`: past the address space,
        /// or a TEB32 above 4 GiB).
        sibling: Option<u64>,
    },
    /// The TEB is proven and its `ProcessEnvironmentBlock` word is not in the
    /// dump.
    PebNotCaptured {
        /// The proven TEB.
        teb: ProvenTeb,
        /// Where the word is.
        at: u64,
    },
    /// The TEB is proven and its `ProcessEnvironmentBlock` is zero.
    PebZero {
        /// The proven TEB.
        teb: ProvenTeb,
    },
    /// No thread proves a TEB of this width, and the dump's module list names
    /// no WOW64 support module: the process is not WOW64, so it has no world
    /// of this width.
    NoSuchWorld {
        /// The width.
        width: TebWidth,
    },
}

impl fmt::Display for TebRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TebRefusal::NoThreads => write!(f, "the dump lists no thread, so it names no TEB"),
            TebRefusal::UnsupportedArchitecture => write!(
                f,
                "the dump is of an ARM64 process, which has neither an x86 TEB32 nor an x86-64 TEB64"
            ),
            TebRefusal::NotCaptured { thread_id, teb } => write!(
                f,
                "thread {thread_id}'s TEB at {teb:#x} is not captured in the dump (its NtTib.Self words are absent), so neither its width nor its PEB can be proven"
            ),
            TebRefusal::NotATeb { thread_id, teb } => write!(
                f,
                "thread {thread_id}'s TEB at {teb:#x} is captured, and neither a TEB32's NtTib.Self (+0x18) nor a TEB64's (+0x30) holds its address, so the dump does not prove it is a TEB"
            ),
            TebRefusal::Ambiguous { thread_id, teb } => write!(
                f,
                "thread {thread_id}'s TEB at {teb:#x} has its own address at both a TEB32's NtTib.Self (+0x18) and a TEB64's (+0x30), so its width is not decided"
            ),
            TebRefusal::SiblingNotProven {
                thread_id,
                listed,
                listed_width,
                sibling,
            } => {
                let width = listed_width.other().bits();
                match sibling {
                    Some(sibling) => write!(
                        f,
                        "thread {thread_id}'s listed TEB at {listed:#x} is a {}-bit TEB, and the {width}-bit TEB of the same WOW64 thread at {sibling:#x} is not captured or its NtTib.Self does not name it",
                        listed_width.bits()
                    ),
                    None => write!(
                        f,
                        "thread {thread_id}'s listed TEB at {listed:#x} is a {}-bit TEB, and no {width}-bit TEB can sit {WOW64_TEB_DISTANCE:#x} from it",
                        listed_width.bits()
                    ),
                }
            }
            TebRefusal::PebNotCaptured { teb, at } => write!(
                f,
                "the {}-bit TEB at {:#x} (thread {}) is proven, and its ProcessEnvironmentBlock at {at:#x} is not captured in the dump",
                teb.width.bits(),
                teb.address,
                teb.thread_id
            ),
            TebRefusal::PebZero { teb } => write!(
                f,
                "the {}-bit TEB at {:#x} (thread {}) is proven, and its ProcessEnvironmentBlock is zero",
                teb.width.bits(),
                teb.address,
                teb.thread_id
            ),
            TebRefusal::NoSuchWorld { width } => write!(
                f,
                "no thread proves a {}-bit TEB, and the dump's module list names no WOW64 support module: the process is not WOW64, so it has no {}-bit world",
                width.bits(),
                width.bits()
            ),
        }
    }
}

impl std::error::Error for TebRefusal {}

/// The PEB of each world of a dumped process, each proven or refused.
///
/// A native process has one world; the other is refused
/// ([`TebRefusal::NoSuchWorld`] when the module list says the process is not
/// WOW64). A WOW64 process has both, whichever width its writer listed.
/// Each world's answer comes from the first thread, in the thread list's
/// order, whose TEB proves it; a world no thread proves carries the first
/// thread's refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ProcessEnvironmentBlocks {
    /// The 32-bit world's PEB.
    pub bits32: Result<ProvenPeb, TebRefusal>,
    /// The 64-bit world's PEB.
    pub bits64: Result<ProvenPeb, TebRefusal>,
}

impl ProcessEnvironmentBlocks {
    /// The answer for `width`'s world.
    pub fn of_width(&self, width: TebWidth) -> &Result<ProvenPeb, TebRefusal> {
        match width {
            TebWidth::Bits32 => &self.bits32,
            TebWidth::Bits64 => &self.bits64,
        }
    }

    /// The 32-bit PEB's address, when proven.
    pub fn peb32(&self) -> Option<u64> {
        self.bits32.as_ref().ok().map(|peb| peb.address)
    }

    /// The 64-bit PEB's address, when proven.
    pub fn peb64(&self) -> Option<u64> {
        self.bits64.as_ref().ok().map(|peb| peb.address)
    }
}

/// The word at `teb`'s `NtTib.Self` for `width`, or `None` when it is not
/// readable (or, for a TEB32, when the TEB is above 4 GiB, where no TEB32
/// can be).
fn self_pointer<M: MemoryTrait + ?Sized>(memory: &M, teb: u64, width: TebWidth) -> Option<u64> {
    let at = teb.checked_add(width.layout().self_pointer(0))?;
    match width {
        TebWidth::Bits32 => (teb <= u64::from(u32::MAX))
            .then(|| memory.read_u32(at).ok().map(u64::from))
            .flatten(),
        TebWidth::Bits64 => memory.read_u64(at).ok(),
    }
}

/// Whether `teb` is a TEB of `width` by its own self-pointer.
fn is_teb<M: MemoryTrait + ?Sized>(memory: &M, teb: u64, width: TebWidth) -> bool {
    self_pointer(memory, teb, width) == Some(teb)
}

/// The width of the TEB a thread list names, by its self-pointer.
pub(crate) fn classify<M: MemoryTrait + ?Sized>(
    memory: &M,
    thread_id: u32,
    teb: u64,
) -> Result<TebWidth, TebRefusal> {
    let narrow = self_pointer(memory, teb, TebWidth::Bits32);
    let wide = self_pointer(memory, teb, TebWidth::Bits64);
    match (narrow == Some(teb), wide == Some(teb)) {
        (true, true) => Err(TebRefusal::Ambiguous { thread_id, teb }),
        (true, false) => Ok(TebWidth::Bits32),
        (false, true) => Ok(TebWidth::Bits64),
        (false, false) if narrow.is_none() && wide.is_none() => {
            Err(TebRefusal::NotCaptured { thread_id, teb })
        }
        (false, false) => Err(TebRefusal::NotATeb { thread_id, teb }),
    }
}

/// `width`'s TEB of the thread whose listed TEB is `listed`: the listed TEB
/// itself when it proves to be of `width`, else its WOW64 sibling when that
/// proves.
pub(crate) fn teb_of_width<M: MemoryTrait + ?Sized>(
    memory: &M,
    thread_id: u32,
    listed: u64,
    width: TebWidth,
) -> Result<ProvenTeb, TebRefusal> {
    let listed_width = classify(memory, thread_id, listed)?;
    if listed_width == width {
        return Ok(ProvenTeb {
            thread_id,
            width,
            address: listed,
            proof: TebProof::Listed,
        });
    }
    let sibling = match width {
        TebWidth::Bits32 => listed.checked_add(WOW64_TEB_DISTANCE),
        TebWidth::Bits64 => listed.checked_sub(WOW64_TEB_DISTANCE),
    };
    match sibling {
        Some(address) if is_teb(memory, address, width) => Ok(ProvenTeb {
            thread_id,
            width,
            address,
            proof: TebProof::Wow64Sibling { listed },
        }),
        _ => Err(TebRefusal::SiblingNotProven {
            thread_id,
            listed,
            listed_width,
            sibling,
        }),
    }
}

/// The PEB a proven TEB names.
pub(crate) fn peb_of<M: MemoryTrait + ?Sized>(
    memory: &M,
    teb: ProvenTeb,
) -> Result<ProvenPeb, TebRefusal> {
    let layout = teb.width.layout();
    let Some(at) = teb.address.checked_add(layout.peb(0)) else {
        return Err(TebRefusal::PebNotCaptured {
            teb,
            at: teb.address,
        });
    };
    let address = match teb.width {
        TebWidth::Bits32 => memory.read_u32(at).map(u64::from),
        TebWidth::Bits64 => memory.read_u64(at),
    }
    .map_err(|_| TebRefusal::PebNotCaptured { teb, at })?;
    if address == 0 {
        return Err(TebRefusal::PebZero { teb });
    }
    Ok(ProvenPeb { address, teb })
}

/// Both worlds' PEBs from `threads` (`(thread id, listed TEB)`, in the thread
/// list's order). `absent` is the width the process has no world of when the
/// dump says it is not WOW64; it is reported only when no thread proves that
/// width (a proof wins over the module list).
pub(crate) fn environment_blocks<M: MemoryTrait + ?Sized>(
    memory: &M,
    threads: &[(u32, u64)],
    absent: Option<TebWidth>,
) -> ProcessEnvironmentBlocks {
    let world = |width: TebWidth| -> Result<ProvenPeb, TebRefusal> {
        let mut first: Option<TebRefusal> = None;
        for &(thread_id, listed) in threads {
            match teb_of_width(memory, thread_id, listed, width).and_then(|teb| peb_of(memory, teb))
            {
                Ok(peb) => return Ok(peb),
                Err(refusal) => {
                    first.get_or_insert(refusal);
                }
            }
        }
        if absent == Some(width) && !threads.is_empty() {
            return Err(TebRefusal::NoSuchWorld { width });
        }
        Err(first.unwrap_or(TebRefusal::NoThreads))
    };
    ProcessEnvironmentBlocks {
        bits32: world(TebWidth::Bits32),
        bits64: world(TebWidth::Bits64),
    }
}

/// The TEB a guest of `width` uses for the thread whose listed TEB is
/// `listed`: the proven one, or — when the listed TEB is not captured at all,
/// so nothing can be checked — the listed address as the writer recorded it
/// (what every caller had before this module, for a dump that does not carry
/// TEBs). Every other unproven case is the refusal.
pub(crate) fn presented_teb<M: MemoryTrait + ?Sized>(
    memory: &M,
    thread_id: u32,
    listed: u64,
    width: TebWidth,
) -> Result<u64, TebRefusal> {
    match teb_of_width(memory, thread_id, listed, width) {
        Ok(teb) => Ok(teb.address),
        Err(TebRefusal::NotCaptured { .. }) => Ok(listed),
        Err(refusal) => Err(refusal),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use remu64::Permission;
    use remu64::memory::OwnedMemory;

    const TEB64: u64 = 0x0037_4000;
    const TEB32: u64 = TEB64 + WOW64_TEB_DISTANCE;
    const PEB64: u64 = 0x0037_1000;
    const PEB32: u64 = 0x0037_0000;

    /// A WOW64 thread's two TEBs, each naming itself and its PEB.
    fn wow64() -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        memory
            .map(TEB64, 0x3000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory.write_u64(TEB64 + 0x30, TEB64).unwrap();
        memory.write_u64(TEB64 + 0x60, PEB64).unwrap();
        memory.write_u32(TEB32 + 0x18, TEB32 as u32).unwrap();
        memory.write_u32(TEB32 + 0x30, PEB32 as u32).unwrap();
        memory
    }

    #[test]
    fn a_listed_teb64_gives_both_worlds_and_never_its_own_address_as_a_peb() {
        let blocks = environment_blocks(&wow64(), &[(7, TEB64)], None);
        assert_eq!(blocks.peb32(), Some(PEB32));
        assert_eq!(blocks.peb64(), Some(PEB64));
        let narrow = blocks.bits32.unwrap();
        assert_eq!(narrow.teb.address, TEB32);
        assert_eq!(narrow.teb.proof, TebProof::Wow64Sibling { listed: TEB64 });
        assert_eq!(blocks.bits64.unwrap().teb.proof, TebProof::Listed);
    }

    #[test]
    fn a_listed_teb32_gives_both_worlds() {
        let blocks = environment_blocks(&wow64(), &[(7, TEB32)], None);
        assert_eq!(blocks.peb32(), Some(PEB32));
        assert_eq!(blocks.peb64(), Some(PEB64));
        assert_eq!(blocks.bits32.unwrap().teb.proof, TebProof::Listed);
        assert_eq!(
            blocks.bits64.unwrap().teb.proof,
            TebProof::Wow64Sibling { listed: TEB32 }
        );
    }

    #[test]
    fn a_native_process_has_one_world_and_the_other_is_named_absent() {
        let mut memory = wow64();
        // No TEB32 above the TEB64.
        memory.write_u32(TEB32 + 0x18, 0).unwrap();
        let blocks = environment_blocks(&memory, &[(7, TEB64)], Some(TebWidth::Bits32));
        assert_eq!(blocks.peb64(), Some(PEB64));
        assert_eq!(
            blocks.bits32,
            Err(TebRefusal::NoSuchWorld {
                width: TebWidth::Bits32
            })
        );
        // Without the module list's word, the refusal is what was found.
        let blocks = environment_blocks(&memory, &[(7, TEB64)], None);
        assert_eq!(
            blocks.bits32,
            Err(TebRefusal::SiblingNotProven {
                thread_id: 7,
                listed: TEB64,
                listed_width: TebWidth::Bits64,
                sibling: Some(TEB32),
            })
        );
    }

    #[test]
    fn a_proof_wins_over_the_module_list() {
        let blocks = environment_blocks(&wow64(), &[(7, TEB64)], Some(TebWidth::Bits32));
        assert_eq!(blocks.peb32(), Some(PEB32));
    }

    #[test]
    fn an_uncaptured_teb_is_refused_and_the_next_thread_answers() {
        let blocks = environment_blocks(&wow64(), &[(1, 0x9000_0000), (7, TEB64)], None);
        assert_eq!(blocks.peb32(), Some(PEB32));
        assert_eq!(blocks.bits32.unwrap().teb.thread_id, 7);
        let blocks = environment_blocks(&wow64(), &[(1, 0x9000_0000)], None);
        assert_eq!(
            blocks.bits32,
            Err(TebRefusal::NotCaptured {
                thread_id: 1,
                teb: 0x9000_0000
            })
        );
    }

    #[test]
    fn a_captured_page_that_names_no_teb_is_refused() {
        let mut memory = wow64();
        memory.write_u64(TEB64 + 0x30, 0x1234).unwrap();
        assert_eq!(
            classify(&memory, 7, TEB64),
            Err(TebRefusal::NotATeb {
                thread_id: 7,
                teb: TEB64
            })
        );
        assert_eq!(
            presented_teb(&memory, 7, TEB64, TebWidth::Bits64),
            Err(TebRefusal::NotATeb {
                thread_id: 7,
                teb: TEB64
            })
        );
    }

    #[test]
    fn a_teb_naming_itself_at_both_widths_is_ambiguous() {
        let mut memory = wow64();
        memory.write_u32(TEB64 + 0x18, TEB64 as u32).unwrap();
        assert_eq!(
            classify(&memory, 7, TEB64),
            Err(TebRefusal::Ambiguous {
                thread_id: 7,
                teb: TEB64
            })
        );
    }

    #[test]
    fn a_teb32_cannot_sit_above_4_gib() {
        let mut memory = OwnedMemory::new();
        let teb = 0x1_0000_0000u64;
        memory
            .map(teb, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory.write_u32(teb + 0x18, 0).unwrap();
        memory.write_u64(teb + 0x30, teb).unwrap();
        assert_eq!(classify(&memory, 1, teb), Ok(TebWidth::Bits64));
        // The +0x18 word of a TEB64 above 4 GiB is never read as a TEB32's.
        assert_eq!(self_pointer(&memory, teb, TebWidth::Bits32), None);
    }

    #[test]
    fn a_zero_or_uncaptured_peb_is_refused() {
        let mut memory = wow64();
        memory.write_u64(TEB64 + 0x60, 0).unwrap();
        let blocks = environment_blocks(&memory, &[(7, TEB64)], None);
        assert!(matches!(blocks.bits64, Err(TebRefusal::PebZero { .. })));
        let mut memory = OwnedMemory::new();
        memory
            .map(TEB64, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory.write_u64(TEB64 + 0x30, TEB64).unwrap();
        // The TEB page is mapped and its +0x60 word is there; a PEB word past
        // the mapped page is what PebNotCaptured is about.
        let teb = ProvenTeb {
            thread_id: 7,
            width: TebWidth::Bits64,
            address: TEB64 + 0xFFC,
            proof: TebProof::Listed,
        };
        assert_eq!(
            peb_of(&memory, teb),
            Err(TebRefusal::PebNotCaptured {
                teb,
                at: TEB64 + 0xFFC + 0x60
            })
        );
    }

    /// A captured page above 4 GiB (where no TEB32 can be, so only the TEB64
    /// word is read) that does not name itself is not a TEB, and is not
    /// "not captured": the presented-TEB door must refuse it rather than
    /// hand it on as recorded.
    #[test]
    fn a_captured_page_above_4_gib_that_names_nothing_is_not_a_teb() {
        let mut memory = OwnedMemory::new();
        let teb = 0x1_0000_0000u64;
        memory
            .map(teb, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        let refused = TebRefusal::NotATeb { thread_id: 1, teb };
        assert_eq!(classify(&memory, 1, teb), Err(refused));
        assert_eq!(
            presented_teb(&memory, 1, teb, TebWidth::Bits64),
            Err(refused)
        );
    }

    /// A refusal's sentence names the width it is about and what was
    /// found, so a consumer that shows it says which world and why.
    #[test]
    fn every_refusal_says_which_width_and_why() {
        assert_eq!((TebWidth::Bits32.bits(), TebWidth::Bits64.bits()), (32, 64));
        let sibling = TebRefusal::SiblingNotProven {
            thread_id: 7,
            listed: TEB64,
            listed_width: TebWidth::Bits64,
            sibling: Some(TEB32),
        }
        .to_string();
        assert!(
            sibling.contains("is a 64-bit TEB") && sibling.contains("the 32-bit TEB"),
            "{sibling}"
        );
        let absent = TebRefusal::NoSuchWorld {
            width: TebWidth::Bits64,
        }
        .to_string();
        assert!(absent.contains("no 64-bit world"), "{absent}");
        let uncaptured = TebRefusal::NotCaptured {
            thread_id: 7,
            teb: TEB32,
        }
        .to_string();
        assert!(
            uncaptured.contains("thread 7") && uncaptured.contains("not captured"),
            "{uncaptured}"
        );
    }

    #[test]
    fn no_threads_is_its_own_refusal() {
        let blocks = environment_blocks(&wow64(), &[], Some(TebWidth::Bits32));
        assert_eq!(blocks.bits32, Err(TebRefusal::NoThreads));
        assert_eq!(blocks.bits64, Err(TebRefusal::NoThreads));
    }

    #[test]
    fn an_uncaptured_listed_teb_is_presented_as_the_writer_recorded_it() {
        assert_eq!(
            presented_teb(&wow64(), 1, 0x9000_0000, TebWidth::Bits32),
            Ok(0x9000_0000)
        );
        assert_eq!(
            presented_teb(&wow64(), 1, TEB64, TebWidth::Bits32),
            Ok(TEB32)
        );
    }
}
