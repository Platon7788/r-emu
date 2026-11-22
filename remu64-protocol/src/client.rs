//! The consuming half of the protocol: a [`MemoryTrait`] backed by another
//! process.
//!
//! [`remu64::Engine`] is generic over its memory, so a backing that answers
//! `read` and `write` over a socket is enough to run a guest whose address
//! space lives somewhere else entirely — the TUI's `ProtocolServer`, a stub in
//! front of a live process, anything that speaks [`ProtocolMessage`].
//!
//! # What this type refuses to invent
//!
//! Everything below is one decision applied four times, and it is the decision
//! this module exists to get right: **a remote answer that did not arrive is
//! never replaced by a plausible one.** `rdex`'s `enable_zero_fill` once
//! manufactured an all-zero address space out of a truncated dump and every
//! consumer downstream believed it; a memory client that pads a short read,
//! swallows a refused write, or guesses at a permission it was never told is
//! that same defect one layer out, and harder to see because the bytes come off
//! a socket looking like data.
//!
//! 1. **A refused write is an error, never `Ok(())`.** The only server in this
//!    workspace answers every `WriteRequest` with
//!    `"Write operations not supported in TUI mode"`. A client that mapped that
//!    onto `Ok(())` would let a guest run on stores that never happened, and
//!    the divergence would surface hundreds of instructions later as a wrong
//!    branch. See [`RemoteMemory::write`].
//! 2. **A refused read is an error, and a *non-repairable* one.** See
//!    [`peer_refused`] for why it is deliberately not
//!    [`EmulatorError::UnmappedMemory`].
//! 3. **A short read is an error.** If the peer returns fewer bytes than were
//!    asked for, the tail is not zero-filled and the prefix is not accepted —
//!    the caller asked for `n` bytes and there is no honest way to produce
//!    them.
//! 4. **Permissions come from what the caller declared, never from a guess.**
//!    The wire format carries no permission query, so [`RemoteMemory`] starts
//!    with an *empty* map and the caller states what it believes the peer has
//!    with [`RemoteMemory::declare_region`]. An undeclared address is unmapped.
//!    A default of "everything is readable, writable and executable" would be
//!    a claim about another process's address space that nothing checked.
//!
//! # There is no cache
//!
//! Every [`RemoteMemory::read`] is one round trip, and
//! [`RemoteMemory::remote_reads`] counts them so a test can prove it. This is
//! not an oversight waiting to be optimised away: the bytes belong to another
//! process which is free to change them, and the protocol carries no
//! invalidation message, so a cache here could only be a cache that never
//! learns it is stale. `tests/remote_memory_test.rs` pins the property by
//! changing the peer's bytes between two reads of the same address and
//! requiring the second read to see the change.
//!
//! A caller that *knows* its peer is frozen — a minidump served over the wire,
//! say — gets caching for free and correctly by wrapping this in
//! [`remu64::CowMemory`], which already has the fault-in semantics and, being
//! part of the engine, is invalidated by the same `reset_to_base` everything
//! else uses.
//!
//! # Running a guest against a peer that refuses writes
//!
//! Which the only server in this workspace does, so it is the ordinary case.
//! Wrap the client in [`remu64::CowMemory`]: it copies each page in on first
//! touch and applies guest stores to its own overlay, never calling
//! `base.write` at all, so the run proceeds and the peer stays untouched.
//! That is copy-on-write doing what it is for, not a workaround — and it is a
//! *different* thing from a client that pretends the write landed, because the
//! bytes really are stored and really are read back.
//!
//! Using a bare `RemoteMemory` as the engine's memory says the opposite: that
//! guest stores are meant to reach the peer. Against a refusing server such a
//! run stops at the first store, which is the honest outcome for that request.

use crate::{
    MAX_READ_BYTES, MAX_WRITE_BYTES, ProtocolMessage, read_message_from_stream,
    write_message_to_stream,
};
use remu64::error::{AccessKind, EmulatorError, Result};
use remu64::memory::{
    MaterializedRun, MemoryRegionMut, MemoryRegionRef, MemoryTrait, Permission, PermissionSpan,
};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::num::NonZeroUsize;
use std::time::Duration;

/// Page size the engine uses unless told otherwise.
///
/// Restated here rather than imported because `remu64` does not re-export
/// `DEFAULT_PAGE_SIZE` from its root; it is the same constant and the
/// `declare_region` alignment checks are written against whichever `PS` the
/// caller instantiates.
pub const DEFAULT_PAGE_SIZE: u64 = 0x1000;

/// How long a single request/response exchange may take before the link is
/// declared dead.
///
/// A ceiling rather than a blocking wait because a peer that stops answering
/// must not become a hung test or a hung TUI. The TUI's server, for one, only
/// serves while its event loop is calling `process_requests`, and it answers an
/// unrecognised message type by *not replying at all* — so "wait forever" is a
/// reachable state, not a theoretical one.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// A remote failure, or a transport failure, reported as an engine error.
///
/// Deliberately **not** [`EmulatorError::UnmappedMemory`] or
/// [`EmulatorError::PermissionDenied`], and that is the load-bearing choice in
/// this file. Two reasons, in order of how sure of them one can be.
///
/// **The classification would be unsubstantiated.** Those two variants are not
/// descriptions, they are *instructions*: the engine routes the first to
/// `on_mem_fault`, whose documented repair is to map a page, and the second to
/// `on_prot_fault`, whose repair is to re-protect one. The protocol hands us a
/// `String` — prose one program wrote for a human — and nothing else.
/// Reconstructing a fault class from it means parsing another process's
/// `Display` impl, so that a peer which rewords its error silently changes
/// which repair the engine attempts. And the peer's own words are *destroyed*
/// in the process: what reaches the consumer reads "Memory not mapped for
/// 8-byte read at 0x…" when what actually happened was a dropped connection or
/// a refusal by name. `tests/protocol_client_against_real_server.rs` fails on
/// exactly that when this is mis-classified.
///
/// **And the fabrication risk is real, even though this tree happens to block
/// it.** Traced, rather than assumed: a mis-classified `UnmappedMemory` reaches
/// `rdex`'s `ZeroPageFiller`, whose whole job is to answer `on_mem_fault` by
/// mapping a zeroed page — `enable_zero_fill`, one layer out. Today it would
/// decline, because it maps through [`remu64::CowMemory::map`], which refuses
/// to lay an overlay over a page the base says it has, and a *declared*
/// `RemoteMemory` page says exactly that. Likewise a mis-classified
/// `PermissionDenied` would send `on_prot_fault` at
/// [`RemoteMemory::protect`], which refuses.
///
/// So the invented-bytes path is currently closed by two overlap checks in
/// somebody else's file. That is not a reason to make the claim; it is a
/// reason not to depend on it. The client's job is to not say something it
/// cannot know.
///
/// What it says instead is a variant the engine's fault paths do not try to
/// repair — `mem_read_with_hooks` and its siblings end in `Err(e) => Err(e)` —
/// carrying the peer's own words.
///
/// Where the *local* declaration already answers — an address the caller never
/// declared, or one declared without the permission being asked for — the
/// honest `UnmappedMemory`/`PermissionDenied` **is** raised, and no request goes
/// out. That taxonomy comes from the caller's own declaration, which the caller
/// is answerable for, rather than from a sentence off a socket.
fn peer_refused(what: &str, address: u64, size: usize, message: &str) -> EmulatorError {
    EmulatorError::InternalError(format!(
        "remote peer refused a {size}-byte {what} at {address:#x}: {message}"
    ))
}

/// A transport-level failure: the socket, the framing, or a reply that was not
/// the reply to the question asked.
fn link_failed(detail: String) -> EmulatorError {
    EmulatorError::InternalError(format!("remote memory link failed: {detail}"))
}

/// What the caller says the peer has at some address.
///
/// No bytes: every byte comes off the wire. Only the extent and the
/// permissions, which the protocol has no way to ask for.
#[derive(Debug, Clone, Copy)]
struct Declared {
    size: u64,
    perms: Permission,
}

/// The socket, plus the counters and the poison flag that go with it.
struct Link {
    stream: TcpStream,
    /// Set once a request or reply goes wrong at the transport level.
    ///
    /// A timed-out or truncated exchange leaves an unknown number of bytes of a
    /// half-read frame in the socket, so the *next* request would parse
    /// whatever follows as its own reply — silently answering one address with
    /// another address's bytes. Once the framing is in doubt the link is dead;
    /// it does not resynchronise on garbage.
    poison: Option<String>,
    reads: u64,
    writes: u64,
    bytes_fetched: u64,
    bytes_stored: u64,
}

impl Link {
    /// One request, one reply, with the poison rule applied around it.
    fn exchange(&mut self, request: &ProtocolMessage) -> Result<ProtocolMessage> {
        if let Some(reason) = &self.poison {
            return Err(link_failed(format!("link previously failed: {reason}")));
        }

        match self.exchange_inner(request) {
            Ok(reply) => Ok(reply),
            Err(e) => {
                let detail = e.to_string();
                self.poison = Some(detail.clone());
                Err(link_failed(detail))
            }
        }
    }

    /// The two halves are reported separately on purpose: "the request never
    /// went out" and "the peer never answered" are different faults with
    /// different causes, and a single "link failed" would send whoever reads it
    /// looking in the wrong place.
    fn exchange_inner(&mut self, request: &ProtocolMessage) -> io::Result<ProtocolMessage> {
        write_message_to_stream(&mut self.stream, request)
            .map_err(|e| io::Error::new(e.kind(), format!("while sending the request: {e}")))?;
        read_message_from_stream(&mut self.stream)
            .map_err(|e| io::Error::new(e.kind(), format!("while awaiting the reply: {e}")))
    }
}

/// An address space that lives in another process, reached over
/// [`ProtocolMessage`].
///
/// Read the module documentation before changing anything here; the four
/// refusals listed there are the point of the type.
///
/// # Shape
///
/// - `read`/`write` go to the peer, one request each.
/// - `permissions` and `is_mapped` answer from [`declare_region`] declarations.
/// - `find_region`/`find_region_mut` always answer `None`. They are documented
///   on the trait as an optimisation only, and this backing holds no local
///   bytes to lend out, so declining sends every access down the `read`/`write`
///   path where it belongs.
/// - `map`/`unmap`/`protect` are refused. See their documentation.
///
/// [`declare_region`]: RemoteMemory::declare_region
pub struct RemoteMemory<const PS: u64 = DEFAULT_PAGE_SIZE> {
    /// `MemoryTrait::read` takes `&self`, and talking to a socket needs `&mut`.
    /// `RefCell` rather than `Mutex` for the same reason `MinidumpMemory` uses
    /// one for its region memo: a `MemoryTrait` implementation is single-owner
    /// and does not need to be `Sync`.
    link: RefCell<Link>,
    declared: BTreeMap<u64, Declared>,
}

impl<const PS: u64> RemoteMemory<PS> {
    /// Connect to a peer and hand back a client with no regions declared yet.
    ///
    /// Nothing is mapped until [`declare_region`](Self::declare_region) says
    /// so, which means a freshly connected client faults every access rather
    /// than assuming the peer's layout.
    pub fn connect<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
        Self::with_stream(TcpStream::connect(addr)?)
    }

    /// Wrap an already-connected stream.
    ///
    /// Sets read and write timeouts to [`DEFAULT_TIMEOUT`] and disables Nagle;
    /// the exchange is strictly request/reply and a 40 ms delayed ACK on every
    /// instruction fetch is the difference between usable and not.
    pub fn with_stream(stream: TcpStream) -> io::Result<Self> {
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(DEFAULT_TIMEOUT))?;
        stream.set_write_timeout(Some(DEFAULT_TIMEOUT))?;
        Ok(Self {
            link: RefCell::new(Link {
                stream,
                poison: None,
                reads: 0,
                writes: 0,
                bytes_fetched: 0,
                bytes_stored: 0,
            }),
            declared: BTreeMap::new(),
        })
    }

    /// Replace the per-exchange timeout.
    ///
    /// `None` means block indefinitely, which is supported and is the wrong
    /// choice for anything with a test around it.
    pub fn set_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        let link = self.link.borrow();
        link.stream.set_read_timeout(timeout)?;
        link.stream.set_write_timeout(timeout)
    }

    /// State that the peer has `size` bytes at `addr` with `perms`.
    ///
    /// This is a claim about *extent and permission only* — never about
    /// content. Every byte still comes off the wire on every access, so the
    /// worst a wrong declaration can do is send a request the peer refuses;
    /// it can never conjure a byte. That asymmetry is why the map is allowed
    /// to be caller-supplied at all.
    ///
    /// Page alignment is required, as it is everywhere else in
    /// [`MemoryTrait`], and overlapping declarations are rejected rather than
    /// merged: two answers to "what may I do here" is not a state this type
    /// will hold.
    pub fn declare_region(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        if size == 0 {
            return Err(EmulatorError::InvalidArgument(format!(
                "declare_region() size must be > 0: {addr:#x}"
            )));
        }
        if addr & (PS - 1) != 0 {
            return Err(EmulatorError::InvalidArgument(format!(
                "declare_region() addr must be page-aligned: {addr:#x}"
            )));
        }
        if size as u64 & (PS - 1) != 0 {
            return Err(EmulatorError::InvalidArgument(format!(
                "declare_region() size must be page-aligned: {size:#x}"
            )));
        }
        let size = size as u64;
        let end = addr.checked_add(size).ok_or_else(|| {
            EmulatorError::InvalidArgument(format!(
                "declare_region() range wraps the address space: {addr:#x}+{size:#x}"
            ))
        })?;

        for (&start, other) in &self.declared {
            if addr < start + other.size && start < end {
                return Err(EmulatorError::InvalidArgument(format!(
                    "declare_region() overlaps an existing declaration at {start:#x}"
                )));
            }
        }

        self.declared.insert(addr, Declared { size, perms });
        Ok(())
    }

    /// Drop a declaration made by [`declare_region`](Self::declare_region).
    ///
    /// Local bookkeeping, and it says so: this changes what *this client*
    /// believes, and sends nothing to the peer.
    pub fn undeclare_region(&mut self, addr: u64) -> bool {
        self.declared.remove(&addr).is_some()
    }

    /// How many `ReadRequest`s have actually gone out.
    ///
    /// Public because a test needs a floor under it: a client that answered
    /// everything out of a cache after one fetch would pass a
    /// state-comparison test perfectly, and this is the counter that catches
    /// it.
    pub fn remote_reads(&self) -> u64 {
        self.link.borrow().reads
    }

    /// How many `WriteRequest`s have actually gone out.
    pub fn remote_writes(&self) -> u64 {
        self.link.borrow().writes
    }

    /// Bytes received in successful `ReadResponse`s.
    pub fn bytes_fetched(&self) -> u64 {
        self.link.borrow().bytes_fetched
    }

    /// Bytes acknowledged by successful `WriteResponse`s.
    pub fn bytes_stored(&self) -> u64 {
        self.link.borrow().bytes_stored
    }

    /// Why the link is dead, if it is.
    pub fn poisoned(&self) -> Option<String> {
        self.link.borrow().poison.clone()
    }

    fn declared_containing(&self, addr: u64) -> Option<(u64, Declared)> {
        self.declared
            .range(..=addr)
            .next_back()
            .and_then(|(&start, decl)| (addr - start < decl.size).then_some((start, *decl)))
    }

    /// Check `[addr, addr + len)` against the declarations before anything
    /// goes on the wire.
    ///
    /// Faults follow [`MemoryTrait::read`]'s contract exactly — the first byte
    /// that could not be satisfied and how many bytes were still wanted from
    /// there — so a fault hook is told a page it can actually act on, the same
    /// as it would be by `OwnedMemory`.
    fn check_span(&self, addr: u64, len: usize, need: Permission, kind: AccessKind) -> Result<()> {
        let mut offset = 0usize;
        let mut current = addr;

        while offset < len {
            let (start, decl) =
                self.declared_containing(current)
                    .ok_or_else(|| EmulatorError::UnmappedMemory {
                        address: current,
                        size: len - offset,
                        kind,
                    })?;

            if !decl.perms.contains(need) {
                return Err(EmulatorError::PermissionDenied {
                    address: current,
                    size: len - offset,
                    kind,
                });
            }

            let available = (start + decl.size - current) as usize;
            let step = available.min(len - offset);
            offset += step;
            current += step as u64;
        }

        Ok(())
    }

    /// The single place a `WriteRequest` is issued, shared by `write` and
    /// `write_code` so the refusal handling cannot drift between them.
    fn send_write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        // `u32::MAX` was the only bound here, and it is the wrong one: a frame
        // that long is one the peer is required to refuse, so sending it just
        // moves the failure onto the wire and poisons the link on the way back.
        // Fail locally, name the number.
        if data.len() > MAX_WRITE_BYTES {
            return Err(EmulatorError::InvalidArgument(format!(
                "remote write of {} bytes exceeds the protocol's {MAX_WRITE_BYTES}-byte frame limit",
                data.len()
            )));
        }

        let request = ProtocolMessage::WriteRequest {
            address: addr,
            data: data.to_vec(),
        };

        let mut link = self.link.borrow_mut();
        let reply = link.exchange(&request)?;

        match reply {
            // The peer said it stored the bytes. This is the *only* path to
            // `Ok(())`; there is deliberately no arm below that reaches it.
            ProtocolMessage::WriteResponse { result: Ok(()) } => {
                link.writes += 1;
                link.bytes_stored += data.len() as u64;
                Ok(())
            }
            // The peer said no. The only server in this tree says no to every
            // write, and the whole value of this client is that the caller
            // hears it.
            ProtocolMessage::WriteResponse { result: Err(msg) } => {
                Err(peer_refused("write", addr, data.len(), &msg))
            }
            other => {
                let detail = format!("expected a WriteResponse, got {other:?}");
                link.poison = Some(detail.clone());
                Err(link_failed(detail))
            }
        }
    }
}

impl<const PS: u64> MemoryTrait<PS> for RemoteMemory<PS> {
    /// Always `None`.
    ///
    /// The trait documents this as an optimisation that may decline for any
    /// address, and this backing holds no local bytes: the only thing it could
    /// return is a slice of something it made up. Declining routes every access
    /// through `read`/`write`, which is where the peer is.
    fn find_region(&self, _addr: u64) -> Option<MemoryRegionRef<'_>> {
        None
    }

    /// Always `None`, for the same reason as
    /// [`find_region`](RemoteMemory::find_region). A mutable local slice would
    /// additionally let a caller write bytes that never reached the peer.
    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    /// Answered from the caller's declarations, because the wire format has no
    /// permission query and inventing one is the thing this module refuses to
    /// do.
    ///
    /// A miss is a 1-byte [`AccessKind::Read`], the convention `OwnedMemory`
    /// and `MinidumpMemory` both use; the engine's executability check
    /// relabels it.
    fn permissions(&self, addr: u64) -> Result<Permission> {
        // Built on the miss only, as `remu64::OwnedMemory::permissions` says
        // why: the engine asks this twice per instruction (task PERFREG).
        let Some((_, decl)) = self.declared_containing(addr) else {
            return Err(EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: AccessKind::Read,
            });
        };
        Ok(decl.perms)
    }

    /// The caller's local map gives exact extents and rights, not byte
    /// contents. No wire operation is needed; a later `read` still has to
    /// get its bytes from the peer and can fail there.
    fn permission_span(&self, addr: u64) -> PermissionSpan {
        if let Some((start, decl)) = self.declared_containing(addr) {
            // declare_region checked both the exclusive end and nonzero size.
            return PermissionSpan::Mapped {
                end: start + decl.size,
                permissions: decl.perms,
            };
        }
        let end = self
            .declared
            .range(addr..)
            .next()
            .map_or(u64::MAX, |(&start, _)| start);
        if end > addr {
            PermissionSpan::Unmapped { end }
        } else {
            // There is no representable exclusive end above u64::MAX.
            PermissionSpan::Unknown
        }
    }

    /// Select a local declaration and fetch this prefix from the same peer.
    /// The declaration map cannot change through `&self`; no fallback source
    /// or cached bytes can supply the result. The wire format is unchanged.
    fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> Result<MaterializedRun> {
        if dst.is_empty() {
            return Ok(MaterializedRun::Unsupported);
        }
        let end = addr.checked_add(dst.len() as u64).ok_or_else(|| {
            EmulatorError::InvalidArgument(format!(
                "remote materialization at {addr:#x} exceeds the address space"
            ))
        })?;
        if let Some((start, declaration)) = self.declared_containing(addr) {
            if !declaration.perms.contains(Permission::READ) {
                return Err(EmulatorError::PermissionDenied {
                    address: addr,
                    size: dst.len(),
                    kind: AccessKind::Read,
                });
            }
            if !Permission::ALL.contains(declaration.perms) {
                return Err(EmulatorError::InternalError(format!(
                    "remote materialization at {addr:#x}: invalid declared rights {:?}",
                    declaration.perms
                )));
            }
            let boundary = (start + declaration.size).min(end);
            let size = ((boundary - addr) as usize).min(MAX_READ_BYTES);
            let len = NonZeroUsize::new(size).ok_or_else(|| {
                EmulatorError::InternalError(format!(
                    "remote materialization at {addr:#x}: declaration made no progress"
                ))
            })?;

            // Preserve the actual peer read, including refusal, short response
            // and poison detection. A declaration is not a byte cache.
            self.read(addr, &mut dst[..size])?;
            return Ok(MaterializedRun::Mapped {
                len,
                permissions: declaration.perms,
            });
        }
        let boundary = self
            .declared
            .range(addr..)
            .next()
            .map_or(end, |(&start, _)| start.min(end));
        let len = NonZeroUsize::new((boundary - addr) as usize).ok_or_else(|| {
            EmulatorError::InternalError(format!(
                "remote materialization at {addr:#x}: gap made no progress"
            ))
        })?;
        Ok(MaterializedRun::Unmapped { len })
    }

    /// One `ReadRequest`, every time. See the module docs on why there is no
    /// cache.
    ///
    /// Three ways this returns without bytes, and none of them fabricate any:
    /// the local declaration does not cover the span (an ordinary
    /// `UnmappedMemory`/`PermissionDenied` fault, nothing sent), the peer
    /// refused, or the peer returned a length other than the one asked for.
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        self.check_span(addr, buf.len(), Permission::READ, AccessKind::Read)?;

        // See `send_write` on why the bound is the frame limit and not
        // `u32::MAX`: a reply this big is one no peer may send.
        if buf.len() > MAX_READ_BYTES {
            return Err(EmulatorError::InvalidArgument(format!(
                "remote read of {} bytes exceeds the protocol's {MAX_READ_BYTES}-byte frame limit",
                buf.len()
            )));
        }
        let size = buf.len() as u32;

        let mut link = self.link.borrow_mut();
        let reply = link.exchange(&ProtocolMessage::ReadRequest {
            address: addr,
            size,
        })?;

        match reply {
            ProtocolMessage::ReadResponse { result: Ok(data) } => {
                // A short read is a failure, not a partial success. Copying the
                // prefix and leaving the rest as whatever `buf` held — usually
                // zeros — is precisely the `enable_zero_fill` shape: the caller
                // gets a full buffer back and an `Ok`, and cannot tell which
                // bytes are real.
                if data.len() != buf.len() {
                    let detail = format!(
                        "peer answered a {}-byte read at {addr:#x} with {} bytes",
                        buf.len(),
                        data.len()
                    );
                    link.poison = Some(detail.clone());
                    return Err(link_failed(detail));
                }
                buf.copy_from_slice(&data);
                link.reads += 1;
                link.bytes_fetched += data.len() as u64;
                Ok(())
            }
            ProtocolMessage::ReadResponse { result: Err(msg) } => {
                Err(peer_refused("read", addr, buf.len(), &msg))
            }
            other => {
                let detail = format!("expected a ReadResponse, got {other:?}");
                link.poison = Some(detail.clone());
                Err(link_failed(detail))
            }
        }
    }

    /// One `WriteRequest`, and the peer's answer is the answer.
    ///
    /// A peer that refuses produces an `Err` the engine does not try to repair.
    /// The alternative — reporting `Ok(())` for a store that never landed, or
    /// buffering it locally and calling that a write — would let a guest run on
    /// memory only this process believes in, and the first symptom would be a
    /// wrong branch a long way downstream.
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.check_span(addr, data.len(), Permission::WRITE, AccessKind::Write)?;
        self.send_write(addr, data)
    }

    /// Loading code: the same request, with the declaration's `WRITE`
    /// permission not required — matching the trait's `write_code`, which
    /// exists to bypass exactly that check.
    ///
    /// Presence is still required. Bypassing the permission check is not a
    /// licence to write to an address the caller never said the peer has.
    fn write_code(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.check_span(addr, data.len(), Permission::NONE, AccessKind::Write)?;
        self.send_write(addr, data)
    }

    /// Refused.
    ///
    /// The protocol has no message that changes the peer's address space, so
    /// the only thing `map` could do is add a local declaration and report
    /// success — a claim that a region now exists in another process, made by
    /// this one, checked by nobody. A fault hook would then "repair" an
    /// unmapped access by creating a region the peer has never heard of, and
    /// the retry would fail with a stranger error than the original.
    ///
    /// A caller who genuinely knows the peer's layout says so with
    /// [`RemoteMemory::declare_region`], which is a separate, explicitly local
    /// operation and is named so it cannot be mistaken for one.
    fn map(&mut self, addr: u64, _size: usize, _perms: Permission) -> Result<()> {
        Err(EmulatorError::InvalidArgument(format!(
            "RemoteMemory cannot map {addr:#x}: the protocol has no mapping operation; \
             use declare_region() to state what the peer already has"
        )))
    }

    /// Refused, for the reason [`RemoteMemory::map`] gives.
    fn unmap(&mut self, addr: u64, _size: usize) -> Result<()> {
        Err(EmulatorError::InvalidArgument(format!(
            "RemoteMemory cannot unmap {addr:#x}: the protocol has no unmapping operation"
        )))
    }

    /// Refused, for the reason [`RemoteMemory::map`] gives.
    ///
    /// Succeeding locally would be worse here than for `map`: a guest could
    /// grant itself `WRITE` on a page the peer will still refuse, turning a
    /// clean `PermissionDenied` raised before any traffic into a peer refusal
    /// raised after it, for no gain.
    fn protect(&mut self, addr: u64, _size: usize, _perms: Permission) -> Result<()> {
        Err(EmulatorError::InvalidArgument(format!(
            "RemoteMemory cannot protect {addr:#x}: the protocol has no protection operation"
        )))
    }
}
