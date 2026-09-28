// Copyright 2024 Ryan McKenzie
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

use crate::{Error, Result};
use bumpalo::{Bump, collections::Vec as BumpVec};
use std::mem;

/// rdex (A3): the refusal an arena at its budget answers with.
pub(crate) fn memory_limit(allocator: &Bump) -> Error {
    Error::MemoryLimit {
        limit: allocator.allocation_limit().unwrap_or(usize::MAX),
    }
}

// rdex (A3): every arena allocation is fallible. The arena carries the
// call's budget (`Bump::set_allocation_limit`), and bumpalo checks it before
// it takes a new chunk, so a refused allocation never grows the arena.
pub(crate) fn allocate<T>(allocator: &Bump, val: T) -> Result<&mut T> {
    debug_assert!(!mem::needs_drop::<T>());
    allocator
        .try_alloc(val)
        .map_err(|_| memory_limit(allocator))
}

pub(crate) fn allocate_slice<'alloc, T>(allocator: &'alloc Bump, src: &[T]) -> Result<&'alloc [T]>
where
    T: Copy,
{
    debug_assert!(!mem::needs_drop::<T>());
    allocator
        .try_alloc_slice_copy(src)
        .map(|slice| &*slice)
        .map_err(|_| memory_limit(allocator))
}

#[must_use]
pub(crate) fn new_vec<T>(allocator: &Bump) -> BumpVec<'_, T> {
    debug_assert!(!mem::needs_drop::<T>());
    BumpVec::new_in(allocator)
}
