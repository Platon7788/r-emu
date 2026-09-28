// Copyright 2026 rdex contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! rdex: the bounds a demangling call runs under, and what a call used.
//!
//! Every bound is a property of the crate, not of its caller: a name that
//! would pass one is refused by name ([`Error::DepthLimit`] and its
//! siblings) before the work that would pass it is done.

use crate::Error;
use std::cell::Cell;

// The default budgets. README.md says how they were measured.
const MEMORY_PER_BYTE: usize = 256;
const MEMORY_BASE: usize = 64 << 10;
const WORK_PER_BYTE: usize = 128;
const WORK_BASE: usize = 16 << 10;
const NODES_PER_BYTE: usize = 2;
const NODES_BASE: usize = 2048;

/// The bounds one demangling call runs under. [`Limits::default`] is what
/// [`demangle`](crate::demangle) and [`demangle_into`](crate::demangle_into)
/// use; README.md says how each default was measured.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Limits {
    /// The deepest the parser may nest: every type, symbol and template name
    /// inside another counts one level. Past it: [`Error::DepthLimit`].
    pub max_depth: usize,
    /// The most stack the output walk may use, in bytes, measured from where
    /// the walk starts. Past it: [`Error::OutputStackLimit`]. The walk is bounded
    /// by its stack rather than by a node count because a counter needs a
    /// decrement after every node, which cost 6% of the corpus time; the
    /// stack extent needs one comparison before each node.
    pub max_output_stack: usize,
    /// The most bytes one rendering may have: the demangled name, and each
    /// name the parser renders to remember as a back-reference. The writer
    /// refuses the write that would pass it: [`Error::OutputLimit`].
    pub max_output: usize,
    /// The arena budget: every node and every rendering the parser keeps lives
    /// in one arena, which may hold at most `memory_per_byte` bytes per byte
    /// of the mangled name plus `memory_base`. The arena refuses the chunk
    /// that would pass it, before growing: [`Error::MemoryLimit`].
    pub memory_per_byte: usize,
    /// See [`Limits::memory_per_byte`].
    pub memory_base: usize,
    /// The work budget: every parse production, every node created, every
    /// node the output walk visits, every byte written and every byte
    /// compared while remembering a back-reference is one step, and a call
    /// may take at most `work_per_byte` steps per byte of the mangled name
    /// plus `work_base`. Past it: [`Error::WorkLimit`].
    pub work_per_byte: usize,
    /// See [`Limits::work_per_byte`].
    pub work_base: usize,
    /// The node limit: a call may create at most `nodes_per_byte` AST nodes
    /// per byte of the mangled name plus `nodes_base`. Past it:
    /// [`Error::NodeLimit`]. Upstream had a fixed cap of 2,048.
    pub nodes_per_byte: usize,
    /// See [`Limits::nodes_per_byte`].
    pub nodes_base: usize,
}

impl Limits {
    /// The defaults.
    pub const DEFAULT: Self = Self {
        max_depth: 128,
        max_output_stack: 256 << 10,
        max_output: 65_536,
        memory_per_byte: MEMORY_PER_BYTE,
        memory_base: MEMORY_BASE,
        work_per_byte: WORK_PER_BYTE,
        work_base: WORK_BASE,
        nodes_per_byte: NODES_PER_BYTE,
        nodes_base: NODES_BASE,
    };

    /// The arena budget for a name of `len` bytes.
    #[must_use]
    pub fn memory_budget(&self, len: usize) -> usize {
        self.memory_per_byte
            .saturating_mul(len)
            .saturating_add(self.memory_base)
    }

    /// The most heap one call can hold for a name of `len` bytes (review M4):
    /// the arena budget, plus the result (at most `max_output` bytes, in a
    /// `String` that may have grown to twice that), plus the node lists being
    /// built outside the arena. A list holds one 8-byte handle per node or per
    /// back-reference digit it takes, so the lists alive at once hold at most
    /// `node_limit(len) + len` handles, in vectors grown to at most twice that.
    ///
    /// Not in the formula, and inside the 224 KiB base: bumpalo's chunk
    /// footers, which `allocated_bytes` and the arena budget leave out. A
    /// footer is 48 bytes (plus about 16 of the system allocator's own), and
    /// chunks double from bumpalo's first size, so a budget below 256 MiB
    /// spans at most 21 chunks: under 1.4 KiB of footers (review R2).
    #[must_use]
    pub fn whole_call_bound(&self, len: usize) -> usize {
        let lists = self.node_limit(len).saturating_add(len).saturating_mul(16);
        self.memory_budget(len)
            .saturating_add(self.max_output.saturating_mul(2))
            .saturating_add(lists)
    }

    /// The node limit for a name of `len` bytes.
    #[must_use]
    pub fn node_limit(&self, len: usize) -> usize {
        self.nodes_per_byte
            .saturating_mul(len)
            .saturating_add(self.nodes_base)
    }

    /// The work budget for a name of `len` bytes.
    #[must_use]
    pub fn work_budget(&self, len: usize) -> usize {
        self.work_per_byte
            .saturating_mul(len)
            .saturating_add(self.work_base)
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// What one demangling call used, measured against its [`Limits`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct Usage {
    /// The deepest the parser nested.
    pub depth: usize,
    /// The most stack the output walk used, in bytes, over every rendering of
    /// the call (back-reference names and local scopes are rendered while
    /// parsing). It depends on the build: frames are larger without
    /// optimisation.
    pub output_stack: usize,
    /// The longest rendering, in bytes.
    pub output_bytes: usize,
    /// The bytes the arena held at the end (it never frees before then).
    pub arena_bytes: usize,
    /// The steps taken, as [`Limits::work_per_byte`] counts them.
    pub work: usize,
    /// The AST nodes created.
    pub nodes: usize,
}

/// The call's counters. Shared by reference between the parser and every
/// writer it creates, hence the cells.
pub(crate) struct Meter {
    limits: Limits,
    // Whether the caller asked for `Usage::output_stack` (`demangle_into_measured`):
    // keeping the maximum costs a store per node, which the plain entry points
    // do not pay.
    measure: bool,
    work_limit: usize,
    node_limit: usize,
    nodes: Cell<usize>,
    depth: Cell<usize>,
    stack_base: Cell<usize>,
    work: Cell<usize>,
    // The high-water marks, each its own cell: the hot paths touch one word.
    max_depth: Cell<usize>,
    max_output_stack: Cell<usize>,
    max_output_bytes: Cell<usize>,
    arena_bytes: Cell<usize>,
}

impl Meter {
    pub(crate) fn new(limits: Limits, len: usize, measure: bool) -> Self {
        Self {
            limits,
            measure,
            work_limit: limits.work_budget(len),
            node_limit: limits.node_limit(len),
            nodes: Cell::new(0),
            depth: Cell::new(0),
            stack_base: Cell::new(0),
            work: Cell::new(0),
            max_depth: Cell::new(0),
            max_output_stack: Cell::new(0),
            max_output_bytes: Cell::new(0),
            arena_bytes: Cell::new(0),
        }
    }

    pub(crate) fn usage(&self) -> Usage {
        Usage {
            depth: self.max_depth.get(),
            output_stack: self.max_output_stack.get(),
            output_bytes: self.max_output_bytes.get(),
            arena_bytes: self.arena_bytes.get(),
            work: self.work.get(),
            nodes: self.nodes.get(),
        }
    }

    pub(crate) fn record_arena(&self, bytes: usize) {
        self.arena_bytes.set(self.arena_bytes.get().max(bytes));
    }

    /// The call is about to hold `count` nodes.
    #[inline]
    pub(crate) fn node(&self, count: usize) -> Result<(), Error> {
        if count > self.node_limit {
            return Err(self.node_limit_reached());
        }
        self.nodes.set(count);
        Ok(())
    }

    #[cold]
    pub(crate) fn node_limit_reached(&self) -> Error {
        Error::NodeLimit {
            limit: self.node_limit,
        }
    }

    /// Charges `steps` to the work budget without checking it; the next
    /// [`Meter::work`] does.
    #[inline]
    pub(crate) fn charge(&self, steps: usize) {
        self.work.set(self.work.get().saturating_add(steps));
    }

    /// Charges `steps` to the work budget.
    #[inline]
    pub(crate) fn work(&self, steps: usize) -> Result<(), Error> {
        let work = self.work.get().saturating_add(steps);
        self.work.set(work);
        if work > self.work_limit {
            return Err(self.work_limit_reached());
        }
        Ok(())
    }

    #[cold]
    fn refusal(&self, depth: usize, max_depth: usize) -> Error {
        if depth > max_depth {
            Error::DepthLimit { limit: max_depth }
        } else {
            self.work_limit_reached()
        }
    }

    #[cold]
    fn work_limit_reached(&self) -> Error {
        Error::WorkLimit {
            limit: self.work_limit,
        }
    }

    /// The parser enters one recursive production.
    #[inline]
    pub(crate) fn descend(&self) -> Result<(), Error> {
        let depth = self.depth.get() + 1;
        let work = self.work.get() + 1;
        self.work.set(work);
        // One branch for both bounds; the cold path says which was passed.
        if depth > self.limits.max_depth || work > self.work_limit {
            return Err(self.refusal(depth, self.limits.max_depth));
        }
        self.depth.set(depth);
        self.max_depth.set(self.max_depth.get().max(depth));
        Ok(())
    }

    /// The parser leaves the production it last entered.
    #[inline]
    pub(crate) fn ascend(&self) {
        self.depth.set(self.depth.get().saturating_sub(1));
    }

    /// An output walk starts here: the stack it uses is measured from this
    /// frame.
    #[inline]
    pub(crate) fn start_walk(&self) {
        self.stack_base.set(stack_address());
    }

    /// The output walk enters one node: a step of work, and the stack used
    /// so far checked against the limit. Nothing is undone on the way out.
    #[inline]
    pub(crate) fn enter(&self) -> Result<(), Error> {
        let used = self.stack_base.get().abs_diff(stack_address());
        let work = self.work.get() + 1;
        self.work.set(work);
        if used > self.limits.max_output_stack || work > self.work_limit {
            return Err(self.output_refusal(used));
        }
        if self.measure && used > self.max_output_stack.get() {
            self.max_output_stack.set(used);
        }
        Ok(())
    }

    #[cold]
    fn output_refusal(&self, used: usize) -> Error {
        if used > self.limits.max_output_stack {
            Error::OutputStackLimit {
                limit: self.limits.max_output_stack,
            }
        } else {
            self.work_limit_reached()
        }
    }

    /// The most bytes one rendering may hold.
    #[inline]
    pub(crate) fn max_output(&self) -> usize {
        self.limits.max_output
    }

    /// A writer's rendering is now `len` bytes long.
    #[inline]
    pub(crate) fn rendered(&self, len: usize) {
        self.max_output_bytes
            .set(self.max_output_bytes.get().max(len));
    }
}

/// Where the stack is now: the address of a local of this frame. A pointer
/// converted to an integer, which needs no `unsafe`.
#[inline]
fn stack_address() -> usize {
    let marker = 0u8;
    std::ptr::from_ref(&marker).addr()
}
