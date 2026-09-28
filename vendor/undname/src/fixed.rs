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

//! rdex: a list of at most `N` copies, stored inline. It replaces the
//! `arrayvec` dependency, which this crate used for exactly this: the ten
//! back-reference slots of each kind, and a template argument's up to three
//! thunk offsets. `Option<T>` per slot keeps it free of `unsafe`; the back-
//! reference handles have a niche, so for them the `Option` costs nothing.

#[derive(Clone, Copy)]
pub(crate) struct FixedList<T: Copy, const N: usize> {
    items: [Option<T>; N],
    len: usize,
}

impl<T: Copy, const N: usize> Default for FixedList<T, N> {
    fn default() -> Self {
        Self {
            items: [None; N],
            len: 0,
        }
    }
}

impl<T: Copy, const N: usize> FixedList<T, N> {
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub(crate) fn is_full(&self) -> bool {
        self.len == N
    }

    /// The item at `index`, if the list holds that many.
    #[must_use]
    pub(crate) fn get(&self, index: usize) -> Option<T> {
        self.items.get(..self.len)?.get(index).copied().flatten()
    }

    /// Appends `item`, or hands it back when the list is full.
    pub(crate) fn try_push(&mut self, item: T) -> Result<(), T> {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(item);
                self.len += 1;
                Ok(())
            }
            None => Err(item),
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = T> + '_ {
        self.items[..self.len].iter().flatten().copied()
    }
}
