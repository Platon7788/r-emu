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

use crate::thread_context::ProcessArchitecture;

/// How far apart a WOW64 thread's two TEBs are: the TEB32 sits this many
/// bytes above the TEB64. Measured on this host by
/// `rdex/tests/peb_teb_host_oracle.rs` (the OS's `ThreadBasicInformation`
/// asked from both widths) and the same in both owner dumps; `dump_heap`
/// uses the same distance.
pub const WOW64_TEB_DISTANCE: u64 = 0x2000;

/// `TLS_MINIMUM_AVAILABLE`: the number of slots in `TEB.TlsSlots` itself,
/// before the expansion array at `TEB.TlsExpansionSlots` is involved.
pub const TLS_MINIMUM_AVAILABLE: u32 = 64;

/// Where the TEB fields this layer touches sit, for one guest architecture.
///
/// Build one with [`for_architecture`](Self::for_architecture), or take one
/// from [`AddressSpaceLayout::teb_fields`](crate::AddressSpaceLayout::teb_fields)
/// — which is the route that cannot disagree with the band the TEB was mapped
/// in, because both come from the same architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TebLayout {
    architecture: ProcessArchitecture,
    self_pointer: u64,
    client_id_process: u64,
    client_id_thread: u64,
    peb: u64,
    last_error: u64,
    tls_slots: u64,
    stack_base: u64,
    stack_limit: u64,
    pointer_bytes: u64,
}

/// The x86-64 TEB, as `winapi_host_oracle.rs` measures it on the host.
const X64: TebLayout = TebLayout {
    architecture: ProcessArchitecture::X64,
    self_pointer: 0x30,
    client_id_process: 0x40,
    client_id_thread: 0x48,
    peb: 0x60,
    last_error: 0x68,
    tls_slots: 0x1480,
    stack_base: 0x08,
    stack_limit: 0x10,
    pointer_bytes: 8,
};

/// The 32-bit TEB, as `wow64_host_oracle.rs` measures it in a real WoW64
/// process on the host.
const X86: TebLayout = TebLayout {
    architecture: ProcessArchitecture::X86,
    self_pointer: 0x18,
    client_id_process: 0x20,
    client_id_thread: 0x24,
    peb: 0x30,
    last_error: 0x34,
    tls_slots: 0xE10,
    stack_base: 0x04,
    stack_limit: 0x08,
    pointer_bytes: 4,
};

impl TebLayout {
    /// The x86-64 TEB shape, as a constant.
    ///
    /// [`for_architecture`](Self::for_architecture) is the route a caller with
    /// an architecture in hand takes; these two exist so that a *constant* can
    /// be derived from this module rather than copied out of it — a test that
    /// needs `0x68` at compile time writes `TebLayout::X64.last_error(0)` and
    /// is then checking this file rather than agreeing with itself.
    pub const X64: TebLayout = X64;

    /// The 32-bit TEB shape. See [`X64`](Self::X64).
    pub const X86: TebLayout = X86;

    /// The TEB layout for `architecture`.
    ///
    /// `Arm64` is an error and not a default, for the reason
    /// [`AddressSpaceLayout::for_architecture`](crate::AddressSpaceLayout::for_architecture)
    /// gives: answering with the x64 offsets would hand back a plausible TEB
    /// for a guest whose first instruction cannot be decoded.
    pub fn for_architecture(architecture: ProcessArchitecture) -> anyhow::Result<Self> {
        match architecture {
            ProcessArchitecture::X64 => Ok(X64),
            ProcessArchitecture::X86 => Ok(X86),
            ProcessArchitecture::Arm64 => anyhow::bail!(
                "rdex has no TEB layout for ARM64: this emulator executes x86 and x86-64 only, \
                 and an ARM64 thread's TEB has neither of these shapes"
            ),
        }
    }

    /// Which guest this layout is for.
    pub const fn architecture(&self) -> ProcessArchitecture {
        self.architecture
    }

    /// How wide a pointer — and a TLS slot — is in this guest.
    pub const fn pointer_bytes(&self) -> u64 {
        self.pointer_bytes
    }

    /// `TEB.NtTib.Self`: the TEB's own address, stored inside itself.
    pub const fn self_pointer(&self, teb: u64) -> u64 {
        teb + self.self_pointer
    }

    /// `TEB.ClientId.UniqueProcess`.
    pub const fn client_id_process(&self, teb: u64) -> u64 {
        teb + self.client_id_process
    }

    /// `TEB.ClientId.UniqueThread`.
    pub const fn client_id_thread(&self, teb: u64) -> u64 {
        teb + self.client_id_thread
    }

    /// `TEB.ProcessEnvironmentBlock`.
    pub const fn peb(&self, teb: u64) -> u64 {
        teb + self.peb
    }

    /// `TEB.LastErrorValue`. A `ULONG` at both widths — what moves is *where*
    /// it is, not how big it is.
    pub const fn last_error(&self, teb: u64) -> u64 {
        teb + self.last_error
    }

    /// The base of `TEB.TlsSlots`.
    pub const fn tls_slots(&self, teb: u64) -> u64 {
        teb + self.tls_slots
    }

    /// `TEB.NtTib.StackBase`: the **top** of the thread's stack (the higher
    /// address). The second pointer of the TIB, right after
    /// `ExceptionList` — which is offset zero at both widths and so is not
    /// a field this layout chooses (`crate::peb::teb_link` states it).
    /// Not measured by the TEB probes, which move a field through an API
    /// and look for it; these two are `winnt.h`'s `NT_TIB` and are
    /// exercised by the 32-bit dispatcher's chain-bounds check in
    /// `tests/seh32_host_oracle.rs`.
    pub const fn stack_base(&self, teb: u64) -> u64 {
        teb + self.stack_base
    }

    /// `TEB.NtTib.StackLimit`: the lowest committed address of the stack.
    pub const fn stack_limit(&self, teb: u64) -> u64 {
        teb + self.stack_limit
    }

    /// The address of TLS slot `index`, which is the base plus `index` strides.
    ///
    /// The caller is responsible for rejecting an index at or above
    /// [`TLS_MINIMUM_AVAILABLE`]; [`tls::slot_address`](crate::winapi::tls::slot_address)
    /// is the one that does, and this is the arithmetic under it.
    pub const fn tls_slot(&self, teb: u64, index: u32) -> u64 {
        self.tls_slots(teb) + self.pointer_bytes * index as u64
    }

    /// One past the last byte of the TEB this layer will read or write.
    ///
    /// The TLS array is the highest field here at both widths, so this is where
    /// it ends. [`PeProcess`](crate::PeProcess) maps a synthetic TEB and needs
    /// to know it is big enough; asking is better than a second constant that
    /// has to be kept in step by hand.
    pub const fn highest_field_end(&self, teb: u64) -> u64 {
        self.tls_slot(teb, TLS_MINIMUM_AVAILABLE)
    }
}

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

/// How a TEB was proven to be a TEB of its width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum TebProof {
    /// The thread list names this TEB, and its own `NtTib.Self` names it.
    Listed,
    /// This TEB's own `NtTib.Self` names it, and it sits
    /// [`WOW64_TEB_DISTANCE`] from `listed` — above a TEB64, below a TEB32 —
    /// the other width's TEB of the same thread, which the thread list
    /// names. `listed`'s width is proven by its own self-pointer, or, when
    /// its page is not captured, by the other threads' listed TEBs
    /// ([`ListedWidthProvenByOtherThreads`](Self::ListedWidthProvenByOtherThreads)'s
    /// rule).
    Wow64Sibling {
        /// The TEB the thread list names.
        listed: u64,
    },
    /// The thread list names this TEB and its page is **not captured**, so
    /// its own self-pointer cannot be read; the width of the dump's listed
    /// TEBs is proven by the other threads (every listed TEB the dump carries
    /// that proves is of this width, and `by` is the first), and this is the
    /// width asked for. The address is the writer's, of a TEB this dump does
    /// not hold: the weakest tier, and the one a caller that needs the TEB's
    /// bytes should treat as "where it was", not "what it holds".
    ListedWidthProvenByOtherThreads {
        /// The first thread whose listed TEB proves the list's width.
        by: u32,
    },
    /// **Nothing proves anything either way** — no listed TEB of any thread
    /// is captured (a `MiniDumpNormal` dump carries none) — and the thread
    /// list's address is taken by **convention**: a standard writer
    /// (`dbghelp`'s `MiniDumpWriteDump`) lists the TEBs of the world its
    /// system-info stream names — a 64-bit writer reports AMD64 and lists
    /// TEB64s, a 32-bit writer reports x86 and lists TEB32s (measured by
    /// `rdex/tests/peb_teb_host_oracle.rs` and `wow64_host_oracle.rs`) — and
    /// the world rdex presents is the system-info stream's, so the listed
    /// TEB is taken as the presented world's. A list whose TEBs disagree with
    /// the system-info stream has been seen only from a non-standard writer
    /// (the owner's L2Reborn dump, Vex0r); such a dump with no TEB page
    /// captured at all is the **residual risk** this tier carries, which is
    /// why it is a tier: the lowest, never used silently. Every use records
    /// the note [`PE0180`](crate::diagnostics::TEB_UNVERIFIED)
    /// ([`ProvenTeb::unverified_note`]), and any thread that proves the list
    /// holds the other world refuses instead.
    Unverified,
    /// **Declared by the producer**, not proven: a process snapshot whose
    /// producer read the PEB itself (a dumper folder's `process.peb`, the
    /// cross-capture oracle's `NtQueryInformationProcess`) and no captured
    /// TEB proves the world either way (task ARCH-AUDIT-2a1). The weakest
    /// tier, below [`Unverified`](Self::Unverified) in trust: nothing in the
    /// capture checked it. A captured TEB that proves the world wins over a
    /// declaration, and a disagreement is a `PE0278` finding. The declaration
    /// stands only where the capture neither proves nor refuses the world
    /// (no thread, a TEB or PEB word not captured, a sibling not proven, an
    /// ambiguous TEB); a proof that refuses it (`NoSuchWorld`, `PebZero`,
    /// `NotATeb`, `ListedWidthsDisagree`) keeps its refusal. No TEB proved
    /// it, so the [`ProvenTeb`] it comes in names none: its `thread_id` and
    /// `address` are 0 for this tier and carry no meaning.
    DeclaredByProducer,
}

/// A TEB proven to be of its width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ProvenTeb {
    /// The thread it is the TEB of, as the thread list names it. **0, and
    /// meaningless, for [`TebProof::DeclaredByProducer`]**: no TEB proved
    /// the world, so none is named (a `PE0278` note says so where the
    /// declaration is used).
    pub thread_id: u32,
    /// Its width.
    pub width: TebWidth,
    /// Its address. **0, and meaningless, for
    /// [`TebProof::DeclaredByProducer`]** (see `thread_id`).
    pub address: u64,
    /// How it was proven.
    pub proof: TebProof,
}

impl ProvenTeb {
    /// Whether this TEB is the [`TebProof::Unverified`] tier: an address by
    /// convention, nothing in the dump checked.
    pub fn is_unverified(&self) -> bool {
        self.proof == TebProof::Unverified
    }

    /// The `PE0180` note ([`TEB_UNVERIFIED`](crate::diagnostics::TEB_UNVERIFIED),
    /// severity `Note`) every use of an [`Unverified`](TebProof::Unverified)
    /// TEB records; `None` for every other tier.
    pub fn unverified_note(&self) -> Option<crate::diagnostics::Refusal> {
        self.is_unverified().then(|| {
            crate::diagnostics::Refusal::note(
                format!("TEB of thread {}", self.thread_id),
                format!(
                    "the {}-bit TEB at {:#x} is the thread list's address, unverified: no listed TEB of any thread is captured in the dump, so it is taken by the standard writers' convention (the thread list holds the TEBs of the world the system-info stream names); a non-standard writer can list the other world's TEB",
                    self.width.bits(),
                    self.address
                ),
                crate::diagnostics::TEB_UNVERIFIED,
            )
        })
    }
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
/// and the address it is about, so the caller can say which; each has a
/// stable registry code ([`code`](Self::code), `PE0170`..`PE0179`, in
/// [`crate::diagnostics::REGISTRY`]), which its `Display` leads with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum TebRefusal {
    /// The dump has no thread list, or lists no thread, so it names no TEB.
    NoThreads,
    /// The dump is of an architecture with no x86 TEB (ARM64).
    UnsupportedArchitecture,
    /// The listed TEB's self-pointer words are not in the dump (a
    /// `MiniDumpNormal` dump does not capture TEBs): its width cannot be
    /// checked and its PEB cannot be read. (`MinidumpLoader::thread_teb`
    /// answers such a TEB as [`TebProof::Unverified`] when no other thread
    /// proves the list's width either.)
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
    /// The listed TEB is the other width's — by its own self-pointer, or,
    /// when its page is not captured, by the other threads' — and this
    /// width's TEB of the same thread, [`WOW64_TEB_DISTANCE`] from it, is not
    /// captured or its `NtTib.Self` does not name it.
    SiblingNotProven {
        /// The thread.
        thread_id: u32,
        /// The TEB the thread list names.
        listed: u64,
        /// Its width.
        listed_width: TebWidth,
        /// Where this width's TEB would be; `None` when that address would
        /// be past either end of the 64-bit address space.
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
    /// No thread proves a TEB of `width`, and the dump shows there is none:
    /// thread `thread_id`'s listed TEB is proven to be of the other width,
    /// and the place its `width` sibling would be is captured and holds no
    /// TEB, or is an address no TEB of `width` can have (a TEB32 above
    /// 4 GiB). The process has no world of that width.
    NoSuchWorld {
        /// The width.
        width: TebWidth,
        /// The thread whose TEBs show it.
        thread_id: u32,
        /// That thread's listed TEB.
        listed: u64,
    },
    /// The dump's listed TEBs prove both widths: thread `bits32` lists a
    /// TEB32 and thread `bits64` a TEB64. A writer lists one world's TEBs,
    /// so which world an uncaptured listed TEB belongs to is not decided.
    ListedWidthsDisagree {
        /// The first thread listing a proven TEB32.
        bits32: u32,
        /// The first thread listing a proven TEB64.
        bits64: u32,
    },
}

impl TebRefusal {
    /// The refusal's registry code, one per variant, never renumbered.
    #[must_use]
    pub fn code(&self) -> &'static str {
        use crate::diagnostics as d;
        match self {
            TebRefusal::NoThreads => d::TEB_NO_THREADS,
            TebRefusal::UnsupportedArchitecture => d::TEB_UNSUPPORTED_ARCHITECTURE,
            TebRefusal::NotCaptured { .. } => d::TEB_NOT_CAPTURED,
            TebRefusal::NotATeb { .. } => d::TEB_NOT_A_TEB,
            TebRefusal::Ambiguous { .. } => d::TEB_AMBIGUOUS,
            TebRefusal::SiblingNotProven { .. } => d::TEB_SIBLING_NOT_PROVEN,
            TebRefusal::PebNotCaptured { .. } => d::TEB_PEB_NOT_CAPTURED,
            TebRefusal::PebZero { .. } => d::TEB_PEB_ZERO,
            TebRefusal::NoSuchWorld { .. } => d::TEB_NO_SUCH_WORLD,
            TebRefusal::ListedWidthsDisagree { .. } => d::TEB_LISTED_WIDTHS_DISAGREE,
        }
    }
}

impl fmt::Display for TebRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.code())?;
        match self {
            TebRefusal::NoThreads => write!(
                f,
                "the dump has no thread list or lists no thread, so it names no TEB"
            ),
            TebRefusal::UnsupportedArchitecture => write!(
                f,
                "the dump is of an ARM64 process, which has neither an x86 TEB32 nor an x86-64 TEB64"
            ),
            TebRefusal::NotCaptured { thread_id, teb } => write!(
                f,
                "thread {thread_id}'s TEB at {teb:#x} is not captured in the dump (its NtTib.Self words are absent), so its width cannot be checked and its PEB cannot be read"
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
                        "thread {thread_id}'s listed TEB at {listed:#x} is a {}-bit TEB, and no {width}-bit TEB can sit {WOW64_TEB_DISTANCE:#x} from it inside the address space",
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
            TebRefusal::NoSuchWorld {
                width,
                thread_id,
                listed,
            } => write!(
                f,
                "no thread proves a {w}-bit TEB, and thread {thread_id}'s listed TEB at {listed:#x} is a {o}-bit TEB whose {w}-bit sibling's place is captured and holds no TEB (or is an address no {w}-bit TEB can have): the process has no {w}-bit world",
                w = width.bits(),
                o = width.other().bits()
            ),
            TebRefusal::ListedWidthsDisagree { bits32, bits64 } => write!(
                f,
                "the dump's thread list holds a proven TEB32 (thread {bits32}) and a proven TEB64 (thread {bits64}), so the width of a listed TEB whose page is not captured is not decided"
            ),
        }
    }
}

impl std::error::Error for TebRefusal {}

/// The PEB of each world of a dumped process, each proven or refused.
///
/// A native process has one world, and the other is
/// [`TebRefusal::NoSuchWorld`] when the dump shows it (see the variant) and
/// otherwise the refusal that was met. A WOW64 process has both, whichever
/// width its writer listed. Each world's answer comes from the first thread,
/// in the thread list's order, whose TEB proves it; a world no thread proves
/// carries the first thread's refusal.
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

/// The words the rule reads: a 32-bit and a 64-bit little-endian word at an
/// address, or `None` when any byte of it is not captured. One trait so the
/// loader's memory and the heap walk's bytes share the one rule (task
/// PEB-TEB64 fix round 1, M5).
pub(crate) trait TebWords {
    /// The `u32` at `address`.
    fn u32_at(&self, address: u64) -> Option<u32>;
    /// The `u64` at `address`.
    fn u64_at(&self, address: u64) -> Option<u64>;
}

/// A [`MemoryTrait`] as [`TebWords`].
pub(crate) struct MemoryWords<'a, M: ?Sized>(pub &'a M);

impl<M: MemoryTrait + ?Sized> TebWords for MemoryWords<'_, M> {
    fn u32_at(&self, address: u64) -> Option<u32> {
        self.0.read_u32(address).ok()
    }
    fn u64_at(&self, address: u64) -> Option<u64> {
        self.0.read_u64(address).ok()
    }
}

/// The word at `teb`'s `NtTib.Self` for `width`, or `None` when it is not
/// readable (or, for a TEB32, when the TEB is above 4 GiB, where no TEB32
/// can be).
fn self_pointer<W: TebWords + ?Sized>(words: &W, teb: u64, width: TebWidth) -> Option<u64> {
    let at = teb.checked_add(width.layout().self_pointer(0))?;
    match width {
        TebWidth::Bits32 => (teb <= u64::from(u32::MAX))
            .then(|| words.u32_at(at).map(u64::from))
            .flatten(),
        TebWidth::Bits64 => words.u64_at(at),
    }
}

/// Whether `teb` is a TEB of `width` by its own self-pointer.
fn is_teb<W: TebWords + ?Sized>(words: &W, teb: u64, width: TebWidth) -> bool {
    self_pointer(words, teb, width) == Some(teb)
}

/// Where `listed`'s sibling of `width` would be.
fn sibling_of(listed: u64, width: TebWidth) -> Option<u64> {
    match width {
        TebWidth::Bits32 => listed.checked_add(WOW64_TEB_DISTANCE),
        TebWidth::Bits64 => listed.checked_sub(WOW64_TEB_DISTANCE),
    }
}

/// The width of the TEB a thread list names, by its self-pointer.
pub(crate) fn classify<W: TebWords + ?Sized>(
    words: &W,
    thread_id: u32,
    teb: u64,
) -> Result<TebWidth, TebRefusal> {
    let narrow = self_pointer(words, teb, TebWidth::Bits32);
    let wide = self_pointer(words, teb, TebWidth::Bits64);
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

/// `width`'s TEB of the thread whose listed TEB is `listed`, from that TEB
/// alone: the listed TEB itself when it proves to be of `width`, else its
/// WOW64 sibling when that proves.
pub(crate) fn teb_of_width<W: TebWords + ?Sized>(
    words: &W,
    thread_id: u32,
    listed: u64,
    width: TebWidth,
) -> Result<ProvenTeb, TebRefusal> {
    let listed_width = classify(words, thread_id, listed)?;
    if listed_width == width {
        return Ok(ProvenTeb {
            thread_id,
            width,
            address: listed,
            proof: TebProof::Listed,
        });
    }
    sibling_teb(words, thread_id, listed, listed_width)
}

/// The sibling of `listed` (whose width is `listed_width`), when its own
/// self-pointer proves it.
fn sibling_teb<W: TebWords + ?Sized>(
    words: &W,
    thread_id: u32,
    listed: u64,
    listed_width: TebWidth,
) -> Result<ProvenTeb, TebRefusal> {
    let width = listed_width.other();
    let sibling = sibling_of(listed, width);
    match sibling {
        Some(address) if is_teb(words, address, width) => Ok(ProvenTeb {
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

/// The width of the dump's listed TEBs, decided once from every thread whose
/// listed TEB proves: `Ok(Some((width, first thread)))` when they all agree,
/// `Ok(None)` when none proves, [`TebRefusal::ListedWidthsDisagree`] when
/// both widths are listed.
pub(crate) fn listed_width<W: TebWords + ?Sized>(
    words: &W,
    threads: &[(u32, u64)],
) -> Result<Option<(TebWidth, u32)>, TebRefusal> {
    let mut first32: Option<u32> = None;
    let mut first64: Option<u32> = None;
    for &(thread_id, listed) in threads {
        match classify(words, thread_id, listed) {
            Ok(TebWidth::Bits32) => {
                first32.get_or_insert(thread_id);
            }
            Ok(TebWidth::Bits64) => {
                first64.get_or_insert(thread_id);
            }
            Err(_) => {}
        }
    }
    match (first32, first64) {
        (Some(bits32), Some(bits64)) => Err(TebRefusal::ListedWidthsDisagree { bits32, bits64 }),
        (Some(by), None) => Ok(Some((TebWidth::Bits32, by))),
        (None, Some(by)) => Ok(Some((TebWidth::Bits64, by))),
        (None, None) => Ok(None),
    }
}

/// `width`'s TEB of thread `thread_id` (listed TEB `listed`) in a dump whose
/// threads are `threads`: [`teb_of_width`] when the listed TEB is captured;
/// when it is not, the list's width decides — the listed address when the
/// list is proven to hold `width` (by the other threads), its sibling when
/// the list is proven to hold the other width and the sibling proves, the
/// listed address as [`TebProof::Unverified`] when no thread proves anything
/// either way, and a refusal otherwise. Never a TEB the dump proves is of the
/// other width.
pub(crate) fn thread_teb<W: TebWords + ?Sized>(
    words: &W,
    threads: &[(u32, u64)],
    thread_id: u32,
    listed: u64,
    width: TebWidth,
) -> Result<ProvenTeb, TebRefusal> {
    match teb_of_width(words, thread_id, listed, width) {
        Err(TebRefusal::NotCaptured { .. }) => match listed_width(words, threads)? {
            // Nothing proves anything either way: the standard writers'
            // convention, as the lowest tier (see `TebProof::Unverified`).
            None => Ok(ProvenTeb {
                thread_id,
                width,
                address: listed,
                proof: TebProof::Unverified,
            }),
            Some((proven, by)) if proven == width => Ok(ProvenTeb {
                thread_id,
                width,
                address: listed,
                proof: TebProof::ListedWidthProvenByOtherThreads { by },
            }),
            Some((proven, _)) => sibling_teb(words, thread_id, listed, proven),
        },
        answer => answer,
    }
}

/// The PEB a proven TEB names.
pub(crate) fn peb_of<W: TebWords + ?Sized>(
    words: &W,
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
        TebWidth::Bits32 => words.u32_at(at).map(u64::from),
        TebWidth::Bits64 => words.u64_at(at),
    }
    .ok_or(TebRefusal::PebNotCaptured { teb, at })?;
    if address == 0 {
        return Err(TebRefusal::PebZero { teb });
    }
    Ok(ProvenPeb { address, teb })
}

/// Whether thread `thread_id`'s listed TEB shows that the process has no
/// world of `width`: the listed TEB is proven to be of the other width, and
/// the place its `width` sibling would be is captured and holds no TEB, or
/// is an address no TEB of `width` can have.
fn shows_no_world<W: TebWords + ?Sized>(
    words: &W,
    thread_id: u32,
    listed: u64,
    width: TebWidth,
) -> bool {
    if classify(words, thread_id, listed) != Ok(width.other()) {
        return false;
    }
    let Some(sibling) = sibling_of(listed, width) else {
        return true;
    };
    if width == TebWidth::Bits32 && sibling > u64::from(u32::MAX) {
        return true;
    }
    matches!(self_pointer(words, sibling, width), Some(word) if word != sibling)
}

/// Both worlds' PEBs from `threads` (`(thread id, listed TEB)`, in the thread
/// list's order).
pub(crate) fn environment_blocks<W: TebWords + ?Sized>(
    words: &W,
    threads: &[(u32, u64)],
) -> ProcessEnvironmentBlocks {
    let world = |width: TebWidth| -> Result<ProvenPeb, TebRefusal> {
        let mut first: Option<TebRefusal> = None;
        let mut a_teb_proved = false;
        for &(thread_id, listed) in threads {
            match teb_of_width(words, thread_id, listed, width) {
                Ok(teb) => {
                    a_teb_proved = true;
                    match peb_of(words, teb) {
                        Ok(peb) => return Ok(peb),
                        Err(refusal) => {
                            first.get_or_insert(refusal);
                        }
                    }
                }
                Err(refusal) => {
                    first.get_or_insert(refusal);
                }
            }
        }
        if !a_teb_proved
            && let Some(&(thread_id, listed)) = threads
                .iter()
                .find(|&&(thread_id, listed)| shows_no_world(words, thread_id, listed, width))
        {
            return Err(TebRefusal::NoSuchWorld {
                width,
                thread_id,
                listed,
            });
        }
        Err(first.unwrap_or(TebRefusal::NoThreads))
    };
    ProcessEnvironmentBlocks {
        bits32: world(TebWidth::Bits32),
        bits64: world(TebWidth::Bits64),
    }
}

/// Whether the dump's TEBs show a WOW64 process: some thread's listed TEB
/// proves, and so does its sibling of the other width.
pub(crate) fn wow64_by_tebs<W: TebWords + ?Sized>(words: &W, threads: &[(u32, u64)]) -> bool {
    threads.iter().any(|&(thread_id, listed)| {
        classify(words, thread_id, listed)
            .is_ok_and(|width| sibling_teb(words, thread_id, listed, width).is_ok())
    })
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

    fn w(memory: &OwnedMemory) -> MemoryWords<'_, OwnedMemory> {
        MemoryWords(memory)
    }

    #[test]
    fn a_listed_teb64_gives_both_worlds_and_never_its_own_address_as_a_peb() {
        let memory = wow64();
        let blocks = environment_blocks(&w(&memory), &[(7, TEB64)]);
        assert_eq!(blocks.peb32(), Some(PEB32));
        assert_eq!(blocks.peb64(), Some(PEB64));
        let narrow = blocks.bits32.unwrap();
        assert_eq!(narrow.teb.address, TEB32);
        assert_eq!(narrow.teb.proof, TebProof::Wow64Sibling { listed: TEB64 });
        assert_eq!(blocks.bits64.unwrap().teb.proof, TebProof::Listed);
        assert!(wow64_by_tebs(&w(&memory), &[(7, TEB64)]));
    }

    #[test]
    fn a_listed_teb32_gives_both_worlds() {
        let memory = wow64();
        let blocks = environment_blocks(&w(&memory), &[(7, TEB32)]);
        assert_eq!(blocks.peb32(), Some(PEB32));
        assert_eq!(blocks.peb64(), Some(PEB64));
        assert_eq!(blocks.bits32.unwrap().teb.proof, TebProof::Listed);
        assert_eq!(
            blocks.bits64.unwrap().teb.proof,
            TebProof::Wow64Sibling { listed: TEB32 }
        );
        assert!(wow64_by_tebs(&w(&memory), &[(7, TEB32)]));
    }

    #[test]
    fn a_native_process_has_one_world_and_the_other_is_named_absent_on_evidence() {
        let mut memory = wow64();
        // The TEB32's place above the TEB64 is captured and holds no TEB.
        memory.write_u32(TEB32 + 0x18, 0).unwrap();
        let blocks = environment_blocks(&w(&memory), &[(7, TEB64)]);
        assert_eq!(blocks.peb64(), Some(PEB64));
        assert_eq!(
            blocks.bits32,
            Err(TebRefusal::NoSuchWorld {
                width: TebWidth::Bits32,
                thread_id: 7,
                listed: TEB64
            })
        );
        assert!(!wow64_by_tebs(&w(&memory), &[(7, TEB64)]));
    }

    #[test]
    fn a_sibling_slot_that_is_not_captured_is_no_evidence_of_absence() {
        let mut memory = OwnedMemory::new();
        memory
            .map(TEB64, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory.write_u64(TEB64 + 0x30, TEB64).unwrap();
        memory.write_u64(TEB64 + 0x60, PEB64).unwrap();
        let blocks = environment_blocks(&w(&memory), &[(7, TEB64)]);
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
    fn a_teb64_above_4_gib_shows_there_is_no_32_bit_world() {
        let mut memory = OwnedMemory::new();
        let teb = 0x1_0000_0000u64;
        memory
            .map(teb, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory.write_u64(teb + 0x30, teb).unwrap();
        memory.write_u64(teb + 0x60, PEB64).unwrap();
        let blocks = environment_blocks(&w(&memory), &[(3, teb)]);
        assert_eq!(
            blocks.bits32,
            Err(TebRefusal::NoSuchWorld {
                width: TebWidth::Bits32,
                thread_id: 3,
                listed: teb
            })
        );
    }

    /// The 4 GiB bound is inclusive: a TEB32 can sit at `0xFFFF_FFFF` by
    /// [`self_pointer`]'s rule, so a sibling's place there that is not
    /// captured is no evidence of absence.
    #[test]
    fn a_sibling_place_at_the_last_32_bit_address_is_no_evidence_of_absence() {
        let mut memory = OwnedMemory::new();
        let teb = 0xFFFF_DFFFu64;
        memory
            .map(0xFFFF_D000, 0x2000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory.write_u64(teb + 0x30, teb).unwrap();
        memory.write_u64(teb + 0x60, PEB64).unwrap();
        let blocks = environment_blocks(&w(&memory), &[(3, teb)]);
        assert_eq!(
            blocks.bits32,
            Err(TebRefusal::SiblingNotProven {
                thread_id: 3,
                listed: teb,
                listed_width: TebWidth::Bits64,
                sibling: Some(0xFFFF_FFFF),
            })
        );
    }

    #[test]
    fn an_uncaptured_teb_is_refused_and_the_next_thread_answers() {
        let memory = wow64();
        let blocks = environment_blocks(&w(&memory), &[(1, 0x9000_0000), (7, TEB64)]);
        assert_eq!(blocks.peb32(), Some(PEB32));
        assert_eq!(blocks.bits32.unwrap().teb.thread_id, 7);
        let blocks = environment_blocks(&w(&memory), &[(1, 0x9000_0000)]);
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
        let refused = TebRefusal::NotATeb {
            thread_id: 7,
            teb: TEB64,
        };
        assert_eq!(classify(&w(&memory), 7, TEB64), Err(refused));
        assert_eq!(
            thread_teb(&w(&memory), &[(7, TEB64)], 7, TEB64, TebWidth::Bits64),
            Err(refused)
        );
    }

    #[test]
    fn a_teb_naming_itself_at_both_widths_is_ambiguous() {
        let mut memory = wow64();
        memory.write_u32(TEB64 + 0x18, TEB64 as u32).unwrap();
        assert_eq!(
            classify(&w(&memory), 7, TEB64),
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
        assert_eq!(classify(&w(&memory), 1, teb), Ok(TebWidth::Bits64));
        // The +0x18 word of a TEB64 above 4 GiB is never read as a TEB32's.
        assert_eq!(self_pointer(&w(&memory), teb, TebWidth::Bits32), None);
    }

    #[test]
    fn a_zero_or_uncaptured_peb_is_refused() {
        let mut memory = wow64();
        memory.write_u64(TEB64 + 0x60, 0).unwrap();
        let blocks = environment_blocks(&w(&memory), &[(7, TEB64)]);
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
            peb_of(&w(&memory), teb),
            Err(TebRefusal::PebNotCaptured {
                teb,
                at: TEB64 + 0xFFC + 0x60
            })
        );
    }

    /// A captured page above 4 GiB (where no TEB32 can be, so only the TEB64
    /// word is read) that does not name itself is not a TEB, and is not
    /// "not captured": the presented-TEB door must refuse it rather than
    /// hand it on.
    #[test]
    fn a_captured_page_above_4_gib_that_names_nothing_is_not_a_teb() {
        let mut memory = OwnedMemory::new();
        let teb = 0x1_0000_0000u64;
        memory
            .map(teb, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        let refused = TebRefusal::NotATeb { thread_id: 1, teb };
        assert_eq!(classify(&w(&memory), 1, teb), Err(refused));
        assert_eq!(
            thread_teb(&w(&memory), &[(1, teb)], 1, teb, TebWidth::Bits64),
            Err(refused)
        );
    }

    /// A refusal's sentence leads with its code and names the width it is
    /// about and what was found.
    #[test]
    fn every_refusal_says_its_code_which_width_and_why() {
        assert_eq!((TebWidth::Bits32.bits(), TebWidth::Bits64.bits()), (32, 64));
        let sibling = TebRefusal::SiblingNotProven {
            thread_id: 7,
            listed: TEB64,
            listed_width: TebWidth::Bits64,
            sibling: Some(TEB32),
        }
        .to_string();
        assert!(
            sibling.starts_with("PE0175: ")
                && sibling.contains("is a 64-bit TEB")
                && sibling.contains("the 32-bit TEB"),
            "{sibling}"
        );
        let absent = TebRefusal::NoSuchWorld {
            width: TebWidth::Bits64,
            thread_id: 7,
            listed: TEB32,
        }
        .to_string();
        assert!(
            absent.contains("no 64-bit world") && absent.contains("is a 32-bit TEB"),
            "{absent}"
        );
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

    /// Every variant has its own registered code.
    #[test]
    fn every_refusal_has_its_own_registered_code() {
        let teb = ProvenTeb {
            thread_id: 1,
            width: TebWidth::Bits32,
            address: TEB32,
            proof: TebProof::Listed,
        };
        let all = [
            TebRefusal::NoThreads,
            TebRefusal::UnsupportedArchitecture,
            TebRefusal::NotCaptured {
                thread_id: 1,
                teb: 0,
            },
            TebRefusal::NotATeb {
                thread_id: 1,
                teb: 0,
            },
            TebRefusal::Ambiguous {
                thread_id: 1,
                teb: 0,
            },
            TebRefusal::SiblingNotProven {
                thread_id: 1,
                listed: 0,
                listed_width: TebWidth::Bits32,
                sibling: None,
            },
            TebRefusal::PebNotCaptured { teb, at: 0 },
            TebRefusal::PebZero { teb },
            TebRefusal::NoSuchWorld {
                width: TebWidth::Bits32,
                thread_id: 1,
                listed: 0,
            },
            TebRefusal::ListedWidthsDisagree {
                bits32: 1,
                bits64: 2,
            },
        ];
        let codes: Vec<&str> = all.iter().map(TebRefusal::code).collect();
        let expected: Vec<String> = (170..180).map(|n| format!("PE{n:04}")).collect();
        assert_eq!(codes, expected);
        for code in codes {
            assert_eq!(crate::diagnostics::known_code(code), Some(code));
        }
    }

    #[test]
    fn no_threads_is_its_own_refusal() {
        let memory = wow64();
        let blocks = environment_blocks(&w(&memory), &[]);
        assert_eq!(blocks.bits32, Err(TebRefusal::NoThreads));
        assert_eq!(blocks.bits64, Err(TebRefusal::NoThreads));
    }

    /// Fix round 1, I1: an uncaptured listed TEB is accepted only on the
    /// other threads' proof that the list holds the width asked for.
    #[test]
    fn an_uncaptured_listed_teb_takes_its_width_from_the_other_threads() {
        let memory = wow64();
        let uncaptured = 0x9000_0000u64;
        // Nothing proves anything either way: the convention's lowest tier,
        // with its note.
        let unverified = thread_teb(
            &w(&memory),
            &[(1, uncaptured)],
            1,
            uncaptured,
            TebWidth::Bits32,
        )
        .unwrap();
        assert_eq!(
            unverified,
            ProvenTeb {
                thread_id: 1,
                width: TebWidth::Bits32,
                address: uncaptured,
                proof: TebProof::Unverified,
            }
        );
        assert!(unverified.is_unverified());
        let note = unverified
            .unverified_note()
            .expect("an unverified TEB has its note");
        assert_eq!(note.code, crate::diagnostics::TEB_UNVERIFIED);
        assert_eq!(note.severity, crate::diagnostics::Severity::Note);
        // Every other tier has none.
        let listed = thread_teb(&w(&memory), &[(7, TEB32)], 7, TEB32, TebWidth::Bits32).unwrap();
        assert!(!listed.is_unverified());
        assert!(listed.unverified_note().is_none());
        // The list is proven to hold TEB32s: the listed address, named so.
        let threads = [(7, TEB32), (1, uncaptured)];
        assert_eq!(
            thread_teb(&w(&memory), &threads, 1, uncaptured, TebWidth::Bits32),
            Ok(ProvenTeb {
                thread_id: 1,
                width: TebWidth::Bits32,
                address: uncaptured,
                proof: TebProof::ListedWidthProvenByOtherThreads { by: 7 },
            })
        );
        // The list is proven to hold TEB64s: an x86 guest does not get it.
        let threads = [(7, TEB64), (1, uncaptured)];
        assert_eq!(
            thread_teb(&w(&memory), &threads, 1, uncaptured, TebWidth::Bits32),
            Err(TebRefusal::SiblingNotProven {
                thread_id: 1,
                listed: uncaptured,
                listed_width: TebWidth::Bits64,
                sibling: Some(uncaptured + WOW64_TEB_DISTANCE),
            })
        );
        // Both widths listed: not decided.
        let threads = [(7, TEB64), (8, TEB32), (1, uncaptured)];
        assert_eq!(
            thread_teb(&w(&memory), &threads, 1, uncaptured, TebWidth::Bits32),
            Err(TebRefusal::ListedWidthsDisagree {
                bits32: 8,
                bits64: 7
            })
        );
    }
}
