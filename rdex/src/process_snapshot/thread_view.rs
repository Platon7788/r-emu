//! A checked thread/world binding for consumers of snapshot memory.
use super::{
    MemoryWords, OriginSet, ProcessSnapshot, ProcessWorlds, ProvenTeb, SnapshotMemory, TebProof,
    TebRefusal, TebWidth, teb_worlds,
};
use crate::ProcessArchitecture;
use std::fmt;

/// Why a snapshot cannot supply a directly verified thread/world binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ThreadViewRefusal {
    /// The guest is not x86 or x86-64.
    UnsupportedArchitecture(ProcessArchitecture),
    /// The snapshot does not hold the requested x86 world.
    WorldNotHeld(TebWidth),
    /// No captured thread record has this id.
    UnknownThread(u32),
    /// The thread record has no nonzero TEB address to check.
    MissingTeb {
        /// The requested thread id.
        thread_id: u32,
        /// The world for which the record lacks an address.
        world: TebWidth,
    },
    /// The listed address identifies a TEB of the other width.
    WrongWidth {
        /// Thread that listed the address.
        thread_id: u32,
        /// Listed TEB whose self-pointer was read.
        address: u64,
        /// Width requested by the caller.
        requested: TebWidth,
        /// Width established by the captured bytes.
        found: TebWidth,
    },
    /// The captured bytes do not uniquely establish the width of the listed TEB.
    Unproven(TebRefusal),
}

impl fmt::Display for ThreadViewRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedArchitecture(a) => write!(f, "no x86 thread view for {a:?}"),
            Self::WorldNotHeld(w) => write!(f, "snapshot does not hold the {w:?} world"),
            Self::UnknownThread(id) => write!(f, "snapshot has no thread {id}"),
            Self::MissingTeb { thread_id, world } => {
                write!(f, "thread {thread_id} lists no TEB for {world:?}")
            }
            Self::WrongWidth {
                thread_id,
                address,
                requested,
                found,
            } => write!(
                f,
                "thread {thread_id}: listed TEB at {address:#x} is {found:?}, not {requested:?}"
            ),
            Self::Unproven(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for ThreadViewRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unproven(e) => Some(e),
            _ => None,
        }
    }
}

impl ProcessSnapshot {
    /// Bind one thread's **listed** TEB to a memory view of the requested world.
    ///
    /// The self-pointer must be captured, even when `accept` permits restored
    /// or file-derived bytes for subsequent reads. Never substitutes a sibling
    /// TEB, another thread, or a producer's unverified declaration. This is an
    /// address-space view: it does not restore registers or start execution.
    pub fn thread_memory(
        &self,
        thread_id: u32,
        world: TebWidth,
        accept: OriginSet,
    ) -> Result<(ProvenTeb, SnapshotMemory), ThreadViewRefusal> {
        let native = TebWidth::of(self.architecture()).ok_or(
            ThreadViewRefusal::UnsupportedArchitecture(self.architecture()),
        )?;
        if self.worlds() != ProcessWorlds::Wow64Both && world != native {
            return Err(ThreadViewRefusal::WorldNotHeld(world));
        }
        let thread = self
            .threads()
            .iter()
            .find(|t| t.id == thread_id)
            .ok_or(ThreadViewRefusal::UnknownThread(thread_id))?;
        let listed = match world {
            TebWidth::Bits64 if self.worlds() == ProcessWorlds::Wow64Both => {
                thread.teb64.or(thread.teb)
            }
            _ => thread.teb,
        }
        .filter(|&address| address != 0)
        .ok_or(ThreadViewRefusal::MissingTeb { thread_id, world })?;
        let current = self.memory_in(world, OriginSet::CURRENT);
        let found = teb_worlds::classify(&MemoryWords(&current), thread_id, listed)
            .map_err(ThreadViewRefusal::Unproven)?;
        if found != world {
            return Err(ThreadViewRefusal::WrongWidth {
                thread_id,
                address: listed,
                requested: world,
                found,
            });
        }
        Ok((
            ProvenTeb {
                thread_id,
                width: world,
                address: listed,
                proof: TebProof::Listed,
            },
            self.memory_in(world, accept),
        ))
    }
}
