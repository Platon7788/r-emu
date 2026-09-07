//! A downward stack-building cursor that **nothing in this workspace uses.**
//!
//! Measured, not assumed: `StackManager` is named in exactly two places — its
//! definition here and the `pub use` in [`crate`] — and no code in `rdex`, the
//! other five crates, the tests or the examples ever constructs one. It is the
//! superseded predecessor of the two things that do the job today:
//! [`VMContext::push_bytes_to_stack`](crate::vm_context::VMContext::push_bytes_to_stack)
//! for the data area, and
//! [`CallingConvention::setup_fastcall`](crate::fastcall::CallingConvention::setup_fastcall)
//! for the frame itself, which computes the entry `RSP` in one step because
//! the Win64 entry invariant (`RSP % 16 == 8`, shadow space above it) is a
//! property of the whole frame rather than something a cursor arrives at by
//! pushing.
//!
//! Kept public and documented rather than removed, because removing it is an
//! API decision rather than a documentation one — but a reader looking for the
//! stack machinery wants the two functions above, and a reviewer looking for
//! surface to drop should start here.
//!
//! Nothing below is covered by a test, and it shows:
//! [`StackManager::align_to`] does not do what its name says. See its doc.

use anyhow::Result;
use remu64::memory::MemoryTrait;
use remu64::{Engine, Register};

/// A cursor descending from a fixed stack top, tracking where the next item
/// goes. See the module documentation: nothing uses it.
pub struct StackManager {
    /// The stack top this cursor started from, kept so a caller can measure
    /// how far down it has come. Never read after construction.
    pub base: u64,
    /// Where the next item will be written. Every method below moves it down.
    pub current: u64,
}

impl StackManager {
    /// Start a cursor 8 bytes below `base`, as if a return address were
    /// already on the stack.
    pub fn new(base: u64) -> Self {
        Self {
            base,
            current: base - 8,
        }
    }

    /// Push eight little-endian bytes and leave the cursor on them.
    ///
    /// The write goes through [`MemoryTrait::write`], so it obeys guest page
    /// permissions and fails on a stack page mapped without `WRITE`.
    pub fn push_u64<M: MemoryTrait>(&mut self, engine: &mut Engine<M>, value: u64) -> Result<()> {
        self.current -= 8;
        let bytes = value.to_le_bytes();
        engine.memory.write(self.current, &bytes)?;
        Ok(())
    }

    /// Push `data` verbatim and hand back the guest address it landed at.
    ///
    /// No padding and no alignment: the caller gets whatever address falls out
    /// of the running subtraction, which is why an aggregate that the ABI
    /// requires to be aligned needs an [`align_to`](Self::align_to) first.
    pub fn push_bytes<M: MemoryTrait>(
        &mut self,
        engine: &mut Engine<M>,
        data: &[u8],
    ) -> Result<u64> {
        self.current -= data.len() as u64;
        let addr = self.current;
        engine.memory.write(addr, data)?;
        Ok(addr)
    }

    /// Reserve `size` bytes without writing them, yielding the base of the
    /// reservation. The bytes hold whatever the guest's stack page already
    /// held.
    pub fn allocate(&mut self, size: u64) -> u64 {
        self.current -= size;
        self.current
    }

    /// Move the cursor down to an `alignment` boundary — **and always down by
    /// at least one full `alignment`, even when it is already aligned.**
    ///
    /// `(current - alignment + 1) & !(alignment - 1)` is not the round-down
    /// `current & !(alignment - 1)`: at `current = 0x1000` and `alignment =
    /// 16` it yields `0xFF0`, discarding sixteen bytes that were already
    /// correctly aligned. That is wasteful rather than unsound — the result is
    /// aligned, and stack space is not scarce here — but it is not what the
    /// name promises, and it is recorded rather than fixed because this module
    /// is dead code and a silent behavioural change inside one is exactly the
    /// kind of edit a reviewer cannot see. `alignment` must be a power of two;
    /// nothing checks it.
    pub fn align_to(&mut self, alignment: u64) {
        self.current = (self.current - alignment + 1) & !(alignment - 1);
    }

    /// Point the guest's `RSP` at the cursor, which is what turns a built
    /// frame into the machine state a callee starts from.
    pub fn set_stack_pointer<M: MemoryTrait>(&self, engine: &mut Engine<M>) {
        engine.reg_write(Register::RSP, self.current);
    }

    /// Reserve the 32 bytes of Win64 home space the caller owes the callee.
    ///
    /// See
    /// [`CallingConvention::SHADOW_SPACE_SIZE`](crate::fastcall::CallingConvention::SHADOW_SPACE_SIZE)
    /// for what the callee is entitled to do with them; the 32 here is that
    /// constant, spelled out separately.
    pub fn reserve_shadow_space(&mut self) {
        self.current -= 32;
    }
}
