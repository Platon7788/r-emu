//! Shared guest/shim work counters. The scoped shim bridge never outlives invoke.
use super::GuestEngine;
use super::probe_trail::{Trail, Writer, pieces, read_any};
use crate::cancel::CancelProbe;
use remu64::{EmulatorError, Result, memory::MemoryTrait};
use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "emulate"), expect(dead_code, reason = "read by probe"))]
pub(crate) enum Stop {
    Cancelled,
    Bytes { count: u64, at: u64 },
    Accesses { count: u64, at: u64 },
}
pub(crate) struct Counter(AtomicU64);
impl Counter {
    fn new(value: u64) -> Self {
        Self(AtomicU64::new(value))
    }
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
    pub fn set(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }
}
pub(crate) struct StopCell {
    present: AtomicBool,
    value: Mutex<Option<Stop>>,
}
impl StopCell {
    fn new() -> Self {
        Self {
            present: AtomicBool::new(false),
            value: Mutex::new(None),
        }
    }
    pub fn get(&self) -> Option<Stop> {
        if !self.present.load(Ordering::Acquire) {
            return None;
        }
        *self
            .value
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
    pub fn set(&self, value: Option<Stop>) {
        *self
            .value
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = value;
        self.present.store(value.is_some(), Ordering::Release);
    }
}
pub(crate) struct Work {
    pub bytes: Counter,
    pub accesses: Counter,
    pub stop: StopCell,
    pub site: Counter,
    pub step: Counter,
    pub unchecked_step: Counter,
    /// The last step the API layer ran in, and the last that raised an exception.
    pub api_step: Counter,
    pub raised_step: Counter,
    max_bytes: u64,
    max_accesses: u64,
    cancel: Mutex<Option<CancelProbe>>,
    next_ask: Counter,
    /// Set by `rdex::emulate` only.
    pub trail: OnceLock<Mutex<Trail>>,
    /// The steps that were a return from a call-back the world made into the
    /// guest: a step at a trampoline that is no API call. In step order.
    pub back_returns: Mutex<Vec<u64>>,
}
impl Work {
    pub fn trail(&self) -> Option<MutexGuard<'_, Trail>> {
        let trail = self.trail.get()?;
        Some(trail.lock().unwrap_or_else(|poison| poison.into_inner()))
    }
    /// An API call ended: keep what it gave back while the bytes are there.
    pub(super) fn settle(&self, engine: &GuestEngine) -> Result<()> {
        let Some(mut trail) = self.trail() else {
            return Ok(());
        };
        while let Some(&(start, end)) = trail.freed.front() {
            self.access(1)?;
            trail.take(&engine.memory, start, end);
            trail.freed.pop_front();
        }
        Ok(())
    }
    #[cfg_attr(not(feature = "emulate"), expect(dead_code, reason = "built by probe"))]
    pub fn new(max_bytes: u64, max_accesses: u64, cancel: Option<CancelProbe>) -> Arc<Self> {
        Arc::new(Self {
            bytes: Counter::new(0),
            accesses: Counter::new(0),
            stop: StopCell::new(),
            site: Counter::new(0),
            step: Counter::new(0),
            unchecked_step: Counter::new(0),
            api_step: Counter::new(0),
            raised_step: Counter::new(0),
            max_bytes,
            max_accesses,
            cancel: Mutex::new(cancel),
            next_ask: Counter::new(4096),
            trail: OnceLock::new(),
            back_returns: Mutex::new(Vec::new()),
        })
    }
    fn fail(&self, stop: Stop) -> EmulatorError {
        if self.stop.get().is_none() {
            self.stop.set(Some(stop));
        }
        EmulatorError::HookError("function probe memory stop".into())
    }
    pub fn access(&self, count: u64) -> Result<()> {
        if let Some(stop) = self.stop.get() {
            return Err(self.fail(stop));
        }
        let count = self
            .accesses
            .get()
            .saturating_add(count)
            .min(self.max_accesses.saturating_add(1));
        self.accesses.set(count);
        if count >= self.next_ask.get() {
            self.next_ask.set(count.saturating_add(4096));
            let cancel = self
                .cancel
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .clone();
            if cancel.as_ref().is_some_and(|cancel| cancel()) {
                return Err(self.fail(Stop::Cancelled));
            }
        }
        if count > self.max_accesses {
            return Err(self.fail(Stop::Accesses {
                count,
                at: self.site.get(),
            }));
        }
        Ok(())
    }
    pub fn check_write(&self, size: u64) -> Result<()> {
        let count = self.bytes.get().saturating_add(size);
        if count > self.max_bytes {
            return Err(self.fail(Stop::Bytes {
                count,
                at: self.site.get(),
            }));
        }
        Ok(())
    }
    /// Cut a bulk byte operation before the budget or next cancel checkpoint.
    fn chunk(&self, requested: usize, write: bool) -> Result<usize> {
        let available = self.max_accesses.saturating_sub(self.accesses.get());
        let available = if write {
            available.min(self.max_bytes.saturating_sub(self.bytes.get()))
        } else {
            available
        };
        let until_ask = self.next_ask.get().saturating_sub(self.accesses.get());
        let step = (requested as u64)
            .min(available)
            .min(until_ask.saturating_sub(1).max(1))
            .max(1);
        self.access(step)?;
        if write {
            self.check_write(step)?;
        }
        Ok(step as usize)
    }
    pub fn complete(&self, size: u64) {
        self.bytes.set(self.bytes.get().saturating_add(size));
    }
}
thread_local! { static ACTIVE: RefCell<Option<Arc<Work>>> = const { RefCell::new(None) }; }
pub(super) struct Scope(Option<Arc<Work>>);
impl Scope {
    pub fn enter(work: Arc<Work>) -> Self {
        Self(ACTIVE.with(|active| active.replace(Some(work))))
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        ACTIVE.with(|active| active.replace(self.0.take()));
    }
}
fn active() -> Option<Arc<Work>> {
    ACTIVE.with(|active| active.borrow().clone())
}
pub(super) fn access(count: u64) -> Result<()> {
    if let Some(work) = active() {
        work.access(count)?;
    }
    Ok(())
}
pub(super) fn read(engine: &GuestEngine, address: u64, bytes: &mut [u8]) -> Result<()> {
    let Some(work) = active() else {
        return engine.memory.read(address, bytes);
    };
    let mut done = 0;
    while done < bytes.len() {
        let n = work.chunk(bytes.len() - done, false)?;
        engine
            .memory
            .read(address + done as u64, &mut bytes[done..done + n])?;
        done += n;
    }
    Ok(())
}
pub(super) fn write(engine: &mut GuestEngine, address: u64, bytes: &[u8]) -> Result<()> {
    let Some(work) = active() else {
        return engine.memory.write(address, bytes);
    };
    let mut done = 0;
    while done < bytes.len() {
        let n = work.chunk(bytes.len() - done, true)?;
        let (at, new) = (address + done as u64, &bytes[done..done + n]);
        if let Some(mut trail) = work.trail() {
            let mut old = new.to_vec();
            read_any(&engine.memory, at, &mut old);
            engine.memory.write(at, new)?;
            let by = Writer {
                step: work.step.get(),
                element: 0,
                api: true,
            };
            trail.wrote(at, &old, new, by);
        } else {
            engine.memory.write(at, new)?;
        }
        work.complete(n as u64);
        done += n;
    }
    Ok(())
}
pub(super) fn read_u8(engine: &GuestEngine, address: u64) -> Result<u8> {
    let mut b = [0];
    read(engine, address, &mut b)?;
    Ok(b[0])
}
pub(super) fn read_u16(engine: &GuestEngine, address: u64) -> Result<u16> {
    let mut b = [0; 2];
    read(engine, address, &mut b)?;
    Ok(u16::from_le_bytes(b))
}

pub(super) fn map_page(
    engine: &mut GuestEngine,
    page: u64,
    permission: remu64::Permission,
) -> Result<()> {
    // Committing pages is allocation work, not a guest/shim store. The
    // caller charges one access per page; its zero backing spends no bytes.
    engine.memory.map(page, 4096, permission)?;
    Ok(())
}

/// The page is about to be unmapped by a free.
pub(super) fn unmapping(engine: &GuestEngine, page: u64) {
    if let Some(work) = active()
        && let Some(mut trail) = work.trail()
    {
        trail.take(&engine.memory, page, page + 4096);
        trail.unmapped(page);
    }
}

/// The heap took the block back. Its bytes stay until the next allocation.
pub(super) fn freed(start: u64, size: u64) {
    if let Some(work) = active()
        && let Some(mut trail) = work.trail()
    {
        trail.freed.extend(pieces(start, start + size));
    }
}

/// The heap handed the block out cleared.
pub(super) fn cleared(engine: &GuestEngine, start: u64, size: u64) -> Result<()> {
    if let Some(work) = active()
        && let Some(mut trail) = work.trail()
    {
        for (start, end) in pieces(start, start + size) {
            work.access(1)?;
            trail.forget(&engine.memory, start, end);
        }
    }
    Ok(())
}

pub(super) fn is_active() -> bool {
    ACTIVE.with(|active| active.borrow().is_some())
}
