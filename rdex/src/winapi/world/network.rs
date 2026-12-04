//! The network a program finds: itself, and the servers its user gave an answer for.
//!
//! Nothing leaves the emulator. What was sent, and to whom, is kept for the result.

use std::collections::{BTreeMap, VecDeque};

use remu64::Result;

use super::addresses::{self, Address};
use super::disk::answer;
use super::tree::{Done, Failure, issue, plainly};
use super::{Row, allocate, encode, grow, text, web, world_of};
use crate::winapi::object::{CloseOutcome, close_own, deadline, unsatisfied_wait};
use crate::winapi::record::Record;
use crate::winapi::threads::For;
use crate::winapi::{ApiCall, ShimAbi, clock, last_error_api, probe_work};

const INVALID_ARGUMENT: Failure = Failure::Code(10022);
const WOULD_BLOCK: u32 = 10035;
const NOT_A_SOCKET: u32 = 10038;
const TOO_LONG: u32 = 10040;
const NOT_SUPPORTED: u32 = 10045;
const NO_SUCH_FAMILY: u32 = 10047;
const IN_USE: u32 = 10048;
const NOT_HERE: u32 = 10049;
const UNREACHABLE: u32 = 10051;
const ALREADY_CONNECTED: u32 = 10056;
const NOT_CONNECTED: u32 = 10057;
const SHUT_DOWN: u32 = 10058;
const TIMED_OUT: u32 = 10060;
const REFUSED: u32 = 10061;
const WRONG_VERSION: u32 = 10092;
const NOT_STARTED: u32 = 10093;
const NO_SUCH_SERVICE: u32 = 10109;
const NO_SUCH_HOST: u32 = 11001;

/// `SOCKET_ERROR`.
const ERROR: u64 = 0xFFFF_FFFF;
const STREAM: u32 = 1;
const DATAGRAM: u32 = 2;
/// `MSG_PEEK`, `MSG_WAITALL`.
const PEEK: u32 = 2;
const WAIT_FOR_ALL: u32 = 8;
const SET_NONBLOCKING: u32 = 0x8004_667E;
const BYTES_TO_READ: u32 = 0x4004_667F;

const LOOPBACK: u32 = 0x7F00_0001;
/// This machine, as others see it.
const OWN: u32 = 0xC0A8_0164;
const OWN_NAME: &str = "DESKTOP";
/// The first server with a name: addresses nobody has (RFC 2544).
const SERVERS: u32 = 0xC612_0001;
const FIRST_PORT: u16 = 49700;
/// How long Windows tries to reach a machine that does not answer.
const PATIENCE: u32 = 21_000;
/// Who waits for the network waits here.
pub(super) const ACTIVITY: u64 = u64::MAX - 0xFFF;

/// Somebody a run spoke to, or asked for the address of.
#[cfg(feature = "emulate")]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldConnection {
    /// The name the address was asked for, or the address.
    pub host: String,
    /// The port, or `None` when only the address was asked for.
    pub port: Option<u16>,
    /// What the program sent there.
    pub sent: Vec<u8>,
    /// Somebody answers there: the world was given a server.
    pub answered: bool,
}

#[derive(Clone)]
#[cfg_attr(
    not(feature = "emulate"),
    expect(dead_code, reason = "read by the run's result (feature emulate)")
)]
struct Contact {
    host: String,
    port: Option<u16>,
    sent: Vec<u8>,
    answered: bool,
}

#[derive(Clone, Default)]
struct Socket {
    kind: u32,
    nonblocking: bool,
    local: Option<Address>,
    remote: Option<Address>,
    /// Who connected and was not accepted yet, when this one listens.
    waiting: Option<VecDeque<u32>>,
    /// What came, and from whom.
    incoming: VecDeque<(Address, VecDeque<u8>)>,
    /// The socket on the other side, when it is the program's own.
    peer: Option<u32>,
    /// The other side sends nothing more.
    ended: bool,
    /// It does not receive, or send, any more.
    shut: [bool; 2],
    /// Who it speaks to, in the list of contacts.
    contact: Option<usize>,
    /// Why a connection that was not waited for failed.
    failed: u32,
    options: BTreeMap<(u32, u32), Vec<u8>>,
}

/// What a server sends: the same to everybody, or a page by its path.
#[derive(Clone, Default)]
struct Server {
    sends: Option<Vec<u8>>,
    pages: BTreeMap<String, Vec<u8>>,
}

impl Server {
    /// The answer to a web request.
    fn answer(&self, request: &[u8]) -> Vec<u8> {
        let line = request.split(|byte| *byte == b'\r').next();
        let mut parts = line.unwrap_or_default().split(|byte| *byte == b' ');
        let path = String::from_utf8_lossy(parts.nth(1).unwrap_or_default());
        let page = self.pages.get(&*path);
        let page = page.or_else(|| self.pages.get(path.split('?').next()?));
        page.or(self.sends.as_ref()).cloned().unwrap_or_default()
    }
}

/// What came of a web request.
pub(super) enum Answer {
    Data(Vec<u8>),
    NoSuchName,
    Nobody,
}

#[derive(Clone, Default)]
pub(super) struct Network {
    started: u32,
    /// By name and port.
    servers: BTreeMap<(String, u16), Server>,
    sockets: BTreeMap<u32, Socket>,
    contacts: Vec<Contact>,
    ports: u16,
    /// Connections nobody accepted yet.
    unnamed: u32,
    /// When the calls that wait give up, by their stack pointer.
    until: BTreeMap<u64, u64>,
}

impl Network {
    #[cfg(feature = "emulate")]
    pub fn new(servers: &BTreeMap<String, Vec<u8>>) -> std::result::Result<Self, String> {
        let mut own = Network::default();
        for (place, data) in servers {
            let (place, path) = match place.find('/') {
                Some(at) => (&place[..at], Some(&place[at..])),
                None => (place.as_str(), None),
            };
            let parts = place.rsplit_once(':');
            let parts = parts.and_then(|(host, port)| Some((host, port.parse().ok()?)));
            let Some((host, port)) = parts.filter(|(host, _)| !host.is_empty()) else {
                return Err(format!("{place:?} is not a server's name and port"));
            };
            let host = match host.to_ascii_lowercase() {
                own if own == "localhost" => addresses::written(LOOPBACK),
                other => other,
            };
            let server = own.servers.entry((host, port)).or_default();
            match path {
                Some(path) => _ = server.pages.insert(path.into(), data.clone()),
                None => server.sends = Some(data.clone()),
            }
        }
        Ok(own)
    }

    #[cfg(feature = "emulate")]
    pub fn named(self) -> Vec<WorldConnection> {
        let all = self.contacts.into_iter().map(|contact| WorldConnection {
            host: contact.host,
            port: contact.port,
            sent: contact.sent,
            answered: contact.answered,
        });
        all.collect()
    }

    pub fn closed(&mut self, object: u32) {
        let Some(socket) = self.sockets.remove(&object) else {
            return;
        };
        for other in socket.waiting.into_iter().flatten() {
            self.closed(other);
        }
        let peer = socket.peer.and_then(|peer| self.sockets.get_mut(&peer));
        if let Some(peer) = peer {
            (peer.peer, peer.ended) = (None, true);
        }
    }

    /// The servers' names, each with its address.
    fn hosts(&self) -> impl Iterator<Item = (&str, u32)> {
        let mut names = Vec::from_iter(self.servers.keys().map(|(host, _)| host.as_str()));
        names.dedup();
        let names = names.into_iter().zip(SERVERS..);
        names.map(|(name, other)| (name, addresses::v4(name).unwrap_or(other)))
    }

    /// The address of a name, if there is one.
    fn address(&self, name: &str) -> Option<u32> {
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "localhost" => return Some(LOOPBACK),
            _ if lower.eq_ignore_ascii_case(OWN_NAME) => return Some(OWN),
            _ => {}
        }
        let mut hosts = self.hosts();
        let host = hosts.find(|(host, _)| *host == lower);
        host.map(|(_, address)| address)
    }

    fn name(&self, address: u32) -> String {
        let host = self.hosts().find(|(_, own)| *own == address);
        host.map_or_else(|| addresses::written(address), |(host, _)| host.to_string())
    }

    fn free_port(&mut self) -> u16 {
        self.ports = (self.ports + 1) % 10_000;
        FIRST_PORT + self.ports
    }

    /// The socket of the program itself that is at an address.
    fn bound(&self, to: Address, kind: u32) -> Option<u32> {
        if to.0 != OWN && to.0 >> 24 != LOOPBACK >> 24 {
            return None;
        }
        let mut sockets = self.sockets.iter();
        let found = sockets.find(|(_, socket)| {
            let local = socket.local.filter(|local| [0, to.0].contains(&local.0));
            let ready = kind == DATAGRAM || socket.waiting.is_some();
            socket.kind == kind && ready && local.is_some_and(|local| local.1 == to.1)
        });
        found.map(|(id, _)| *id)
    }

    pub fn is_there(&self) -> bool {
        !self.servers.is_empty()
    }

    /// Send a web request. The program's own servers do not answer it.
    pub fn ask(&mut self, host: &str, port: u16, request: Vec<u8>) -> Answer {
        let Some(address) = addresses::v4(host).or_else(|| self.address(host)) else {
            self.contacts.push(Contact {
                host: host.into(),
                port: Some(port),
                sent: request,
                answered: false,
            });
            return Answer::NoSuchName;
        };
        let (number, there) = self.contact((address, port));
        let contact = &mut self.contacts[number];
        contact.sent = request;
        match there {
            true => {
                let server = &self.servers[&(contact.host.clone(), port)];
                Answer::Data(server.answer(&contact.sent))
            }
            false => Answer::Nobody,
        }
    }

    /// Whether a web request can be sent there, and else its error.
    pub fn reaches(&mut self, host: &str, port: u16) -> std::result::Result<(), u32> {
        let address = addresses::v4(host).or_else(|| self.address(host));
        let name = address.map(|address| self.name(address));
        if name.is_some_and(|name| self.servers.contains_key(&(name, port))) {
            return Ok(());
        }
        match self.ask(host, port, Vec::new()) {
            Answer::NoSuchName => Err(web::NO_SUCH_NAME),
            _ => Err(web::CANNOT_CONNECT),
        }
    }

    /// Keep whom the program speaks to: its number, and whether somebody is there.
    fn contact(&mut self, to: Address) -> (usize, bool) {
        let host = self.name(to.0);
        let answered = self.servers.contains_key(&(host.clone(), to.1));
        self.contacts.push(Contact {
            host,
            port: Some(to.1),
            sent: Vec::new(),
            answered,
        });
        (self.contacts.len() - 1, answered)
    }

    /// Connect a stream to an address, or say why it cannot be.
    fn connect(&mut self, id: u32, to: Address) -> std::result::Result<(), u32> {
        let own = [OWN, 0].contains(&to.0) || to.0 >> 24 == LOOPBACK >> 24;
        let at = if to.0 == OWN { OWN } else { LOOPBACK };
        let local = (if own { at } else { OWN }, self.free_port());
        let listener = self.bound(to, STREAM);
        let (mut contact, mut incoming, mut peer) = (None, VecDeque::new(), None);
        if let Some(listener) = listener {
            self.unnamed += 1;
            let other = u32::MAX - self.unnamed;
            peer = Some(other);
            let nonblocking = self.sockets[&listener].nonblocking;
            let socket = Socket {
                kind: STREAM,
                nonblocking,
                local: Some(to),
                remote: Some(local),
                peer: Some(id),
                ..Socket::default()
            };
            self.sockets.insert(other, socket);
            let listener = self.sockets.get_mut(&listener).expect("just found");
            listener.waiting.get_or_insert_default().push_back(other);
        } else {
            let (number, answered) = self.contact(to);
            contact = Some(number);
            if !answered {
                let known = own || self.hosts().any(|(_, address)| address == to.0);
                return Err(match known {
                    true => REFUSED,
                    false if self.servers.is_empty() => UNREACHABLE,
                    false => TIMED_OUT,
                });
            }
            let server = &self.servers[&(self.name(to.0), to.1)];
            incoming.extend(server.sends.clone().map(|data| (to, data.into())));
        }
        let socket = self.sockets.get_mut(&id).expect("it is the caller's");
        socket.local = Some(match socket.local {
            Some((0, port)) => (local.0, port),
            Some(bound) => bound,
            None => local,
        });
        let local = socket.local;
        socket.remote = Some(to);
        (socket.contact, socket.incoming, socket.peer) = (contact, incoming, peer);
        socket.ended = peer.is_none() && !socket.incoming.is_empty();
        if let Some(peer) = peer {
            self.sockets.get_mut(&peer).expect("just made").remote = local;
        }
        Ok(())
    }

    /// Whether a call that reads would not wait, one that writes would not, and whether
    /// the socket failed.
    fn ready(&self, id: u32) -> [bool; 3] {
        let socket = &self.sockets[&id];
        let connected = socket.remote.is_some();
        let reads = match &socket.waiting {
            Some(waiting) => !waiting.is_empty(),
            None => !self.is_silent(id) || connected && (socket.ended || socket.shut[0]),
        };
        let writes = socket.kind == DATAGRAM || connected;
        [reads, writes, socket.failed != 0]
    }

    fn is_silent(&self, id: u32) -> bool {
        let incoming = &self.sockets[&id].incoming;
        match self.sockets[&id].kind {
            STREAM => incoming.iter().all(|(_, data)| data.is_empty()),
            _ => incoming.is_empty(),
        }
    }
}

fn network<'a>(call: &'a mut ApiCall<'_>) -> Done<&'a mut Network> {
    let network = &mut world_of(call).network;
    match network.started {
        0 => Err(Failure::Code(NOT_STARTED)),
        _ => Ok(network),
    }
}

/// The socket at argument 0.
fn id(call: &mut ApiCall<'_>) -> Done<u32> {
    let handle = call.arg(0)?;
    id_of(call, handle)
}

fn id_of(call: &mut ApiCall<'_>, handle: u64) -> Done<u32> {
    let id = call.state().objects.foreign_object(handle);
    let sockets = &network(call)?.sockets;
    let id = id.filter(|id| sockets.contains_key(id));
    id.ok_or(Failure::Code(NOT_A_SOCKET))
}

fn socket<'a>(call: &'a mut ApiCall<'_>, id: u32) -> &'a mut Socket {
    let sockets = &mut world_of(call).network.sockets;
    sockets.get_mut(&id).expect("just found")
}

/// Let who waits for the network look again.
pub(super) fn stir(call: &mut ApiCall<'_>) {
    call.wake(ACTIVITY, true);
}

/// The call that may have waited is answered.
pub(super) fn waited(call: &mut ApiCall<'_>) {
    call.woken();
    let key = call.entry_rsp;
    world_of(call).network.until.remove(&key);
}

/// Wait until something happens. `false`: the time is over.
pub(super) fn wait(call: &mut ApiCall<'_>, timeout: u32, what: &str) -> Done<bool> {
    let key = call.entry_rsp;
    if timeout != 0 && call.has_company() {
        let until = deadline(call, timeout);
        let until = *world_of(call).network.until.entry(key).or_insert(until);
        if call.woken() != Some(None) {
            call.wait(For::Wake(ACTIVITY), until, None)?;
            return Ok(true);
        }
    } else {
        unsatisfied_wait(call, timeout, what)?;
    }
    world_of(call).network.until.remove(&key);
    Ok(false)
}

/// An address the program wrote down.
fn address_at(call: &ApiCall<'_>, at: u64, size: u32) -> Done<Address> {
    if at == 0 || size < 16 {
        return Err(Failure::Code(10014));
    }
    let mut bytes = [0; 8];
    probe_work::read(call.engine_ref(), at, &mut bytes)?;
    let [family, high, port, low, a, b, c, d] = bytes;
    if [family, high] != [2, 0] {
        return Err(Failure::Code(NO_SUCH_FAMILY));
    }
    let port = u16::from_be_bytes([port, low]);
    Ok((u32::from_be_bytes([a, b, c, d]), port))
}

fn bytes_of((host, port): Address) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[0] = 2;
    bytes[2..4].copy_from_slice(&port.to_be_bytes());
    bytes[4..8].copy_from_slice(&host.to_be_bytes());
    bytes
}

/// Write an address, and how long it is.
fn give_address(call: &mut ApiCall<'_>, to: u64, size: u64, address: Address) -> Done<()> {
    if to != 0 && size != 0 {
        if call.read_u32(size)? < 16 {
            return Err(Failure::Code(10014));
        }
        probe_work::write(call.engine(), to, &bytes_of(address))?;
        call.write_u32(size, 16)?;
    }
    Ok(())
}

/// `int WSAStartup(WORD, LPWSADATA)`: an error is its answer.
fn startup(call: &mut ApiCall<'_>) -> Result<u64> {
    let (wanted, to) = (call.arg_u32(0)? as u16, call.arg(1)?);
    let [major, minor] = wanted.to_le_bytes();
    if major == 0 {
        return Ok(WRONG_VERSION.into());
    }
    let version = match major {
        1 if minor > 1 => 0x101,
        1 => wanted,
        2 if minor < 2 => wanted,
        _ => 0x202,
    };
    let mut texts = [0; 257 + 129];
    texts[..11].copy_from_slice(b"WinSock 2.0");
    texts[257..264].copy_from_slice(b"Running");
    let limits: u32 = if major == 1 { 0xFFBB_7FFF } else { 0 };
    let mut record = Record::new(&call.teb_layout());
    record.numbers(&[u32::from(version) | 0x202 << 16]);
    if record.width == 8 {
        record.numbers(&[limits]);
        record.pointers(&[0]);
        record.bytes.extend(texts);
    } else {
        record.bytes.extend(texts);
        record.bytes.extend([0; 2]);
        let at = record.bytes.len() - 2;
        record.bytes.truncate(at);
        record.bytes.extend(limits.to_le_bytes());
        record.pointers(&[0]);
    }
    probe_work::write(call.engine(), to, &record.bytes)?;
    world_of(call).network.started += 1;
    Ok(0)
}

/// `int WSACleanup(void)`.
fn cleanup(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        let network = network(call)?;
        network.started -= 1;
        if network.started == 0 {
            network.sockets.clear();
        }
        Ok(0)
    })
}

/// `SOCKET socket(int family, int kind, int protocol)`, and `WSASocket`.
fn make(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, u64::MAX, |call| {
        let (family, kind, protocol) = (call.arg_u32(0)?, call.arg_u32(1)?, call.arg_u32(2)?);
        network(call)?;
        if family != 2 && family != 0 {
            return Err(Failure::Code(NO_SUCH_FAMILY));
        }
        let kind = match (kind, protocol) {
            (0, 6) => STREAM,
            (0, 17) => DATAGRAM,
            _ => kind,
        };
        match (kind, protocol) {
            (STREAM, 0 | 6) | (DATAGRAM, 0 | 17) => {}
            (STREAM | DATAGRAM, _) => return Err(Failure::Code(10043)),
            (0, _) => return Err(INVALID_ARGUMENT),
            _ => {
                return Err(call
                    .fail(format!("a socket of kind {kind} is not modelled"))
                    .into());
            }
        }
        let (handle, id) = issue(call, "Socket")?;
        let own = Socket {
            kind,
            ..Socket::default()
        };
        network(call)?.sockets.insert(id, own);
        Ok(handle)
    })
}

/// `int closesocket(SOCKET)`.
fn close(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        id(call)?;
        let handle = call.arg(0)?;
        match close_own(call.state_mut(), handle) {
            CloseOutcome::Closed => stir(call),
            _ => return Err(Failure::Code(NOT_A_SOCKET)),
        }
        Ok(0)
    })
}

/// `int bind(SOCKET, const sockaddr *, int)`.
fn bind(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        let (id, at, size) = (id(call)?, call.arg(1)?, call.arg_u32(2)?);
        let (host, port) = address_at(call, at, size)?;
        let network = network(call)?;
        let own = &network.sockets[&id];
        if own.local.is_some() {
            return Err(INVALID_ARGUMENT);
        }
        if ![0, OWN].contains(&host) && host >> 24 != LOOPBACK >> 24 {
            return Err(Failure::Code(NOT_HERE));
        }
        let mut sockets = network.sockets.values();
        let taken = sockets.any(|other| {
            let local = other
                .local
                .filter(|local| [local.0, 0].contains(&host) || local.0 == 0);
            other.kind == own.kind && other.peer.is_none() && local.is_some_and(|l| l.1 == port)
        });
        if taken && port != 0 {
            return Err(Failure::Code(IN_USE));
        }
        let port = if port == 0 { network.free_port() } else { port };
        socket(call, id).local = Some((host, port));
        Ok(0)
    })
}

/// `int listen(SOCKET, int)`.
fn listen(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        let id = id(call)?;
        let own = socket(call, id);
        match (own.kind, own.remote, own.local) {
            (DATAGRAM, ..) => Err(Failure::Code(NOT_SUPPORTED)),
            (_, Some(_), _) => Err(Failure::Code(ALREADY_CONNECTED)),
            (_, _, None) => Err(INVALID_ARGUMENT),
            _ => {
                own.waiting.get_or_insert_default();
                Ok(0)
            }
        }
    })
}

/// `SOCKET accept(SOCKET, sockaddr *, int *)`.
fn accept(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, u64::MAX, |call| {
        let (id, to, size) = (id(call)?, call.arg(1)?, call.arg(2)?);
        let own = socket(call, id);
        let nonblocking = own.nonblocking;
        let Some(waiting) = &mut own.waiting else {
            return Err(INVALID_ARGUMENT);
        };
        let Some(unnamed) = waiting.pop_front() else {
            if nonblocking {
                return Err(Failure::Code(WOULD_BLOCK));
            }
            wait(call, u32::MAX, "a connection")?;
            return Ok(0);
        };
        let (handle, id) = issue(call, "Socket")?;
        let network = network(call)?;
        let own = network.sockets.remove(&unnamed).expect("it waits");
        if let Some(peer) = own.peer.and_then(|peer| network.sockets.get_mut(&peer)) {
            peer.peer = Some(id);
        }
        let remote = own.remote.unwrap_or_default();
        network.sockets.insert(id, own);
        give_address(call, to, size, remote)?;
        Ok(handle)
    })
}

/// `int connect(SOCKET, const sockaddr *, int)`, and `WSAConnect`.
fn connect(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        let (id, at, size) = (id(call)?, call.arg(1)?, call.arg_u32(2)?);
        let to = address_at(call, at, size)?;
        let own = socket(call, id);
        if own.kind == DATAGRAM {
            own.remote = Some(to);
            return Ok(0);
        }
        if own.waiting.is_some() {
            return Err(INVALID_ARGUMENT);
        }
        if own.remote.is_some() {
            return Err(Failure::Code(ALREADY_CONNECTED));
        }
        let nonblocking = own.nonblocking;
        if to.0 == 0 || to.1 == 0 {
            return Err(Failure::Code(NOT_HERE));
        }
        let outcome = network(call)?.connect(id, to);
        stir(call);
        match outcome {
            Err(error) if nonblocking => socket(call, id).failed = error,
            Err(error) => {
                if error == TIMED_OUT {
                    clock::sleep(call.engine(), PATIENCE);
                }
                return Err(Failure::Code(error));
            }
            Ok(()) if !nonblocking => return Ok(0),
            Ok(()) => {}
        }
        Err(Failure::Code(WOULD_BLOCK))
    })
}

/// `int shutdown(SOCKET, int)`.
fn shut(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        let (id, how) = (id(call)?, call.arg_u32(1)?);
        if how > 2 {
            return Err(INVALID_ARGUMENT);
        }
        let own = socket(call, id);
        if own.kind == STREAM && own.remote.is_none() {
            return Err(Failure::Code(NOT_CONNECTED));
        }
        own.shut[0] |= how != 1;
        own.shut[1] |= how != 0;
        let peer = own.peer.filter(|_| how != 0);
        if let Some(peer) = peer {
            socket(call, peer).ended = true;
            stir(call);
        }
        Ok(0)
    })
}

/// Where the parts of a message are: one buffer, or a list of `WSABUF`.
fn parts(call: &mut ApiCall<'_>, many: bool) -> Done<Vec<(u64, u32)>> {
    let (at, count) = (call.arg(1)?, call.arg_u32(2)?);
    if !many {
        return Ok(vec![(at, count)]);
    }
    let width = call.teb_layout().pointer_bytes();
    let mut parts = Vec::new();
    for index in 0..u64::from(count) {
        let at = at + 2 * width * index;
        parts.push((call.read_pointer(at + width)?, call.read_u32(at)?));
    }
    Ok(parts)
}

/// Read what a program sends.
pub(super) fn taken(call: &mut ApiCall<'_>, parts: &[(u64, u32)]) -> Done<Vec<u8>> {
    let mut data = Vec::new();
    for &(at, size) in parts {
        grow(call, size.into())?;
        let mut chunk = [0; 4096];
        for from in (0..size).step_by(chunk.len()) {
            let part = &mut chunk[..(size - from).min(4096) as usize];
            probe_work::read(call.engine_ref(), at + u64::from(from), part)?;
            data.extend_from_slice(part);
        }
    }
    Ok(data)
}

fn deliver(call: &mut ApiCall<'_>, id: u32, to: Option<Address>, data: Vec<u8>) -> Done<()> {
    let network = network(call)?;
    let own = &network.sockets[&id];
    if own.shut[1] {
        return Err(Failure::Code(SHUT_DOWN));
    }
    if own.kind == STREAM {
        let remote = own.remote.ok_or(Failure::Code(NOT_CONNECTED))?;
        let local = own.local.unwrap_or(remote);
        if let Some(contact) = own.contact {
            let contact = &mut network.contacts[contact];
            contact.sent.extend(data);
            // A web server waits for the whole head.
            if !own.ended && contact.sent.windows(4).any(|part| part == b"\r\n\r\n") {
                let server = &network.servers[&(contact.host.clone(), remote.1)];
                let answer = server.answer(&contact.sent);
                let own = network.sockets.get_mut(&id).expect("just found");
                own.incoming.push_back((remote, answer.into()));
                own.ended = true;
            }
        } else if let Some(peer) = own.peer.and_then(|peer| network.sockets.get_mut(&peer)) {
            peer.incoming.push_back((local, data.into()));
        }
    } else {
        let to = to.or(own.remote).ok_or(Failure::Code(NOT_CONNECTED))?;
        let local = match own.local {
            Some(local) => local,
            None => (0, network.free_port()),
        };
        let seen = match local.0 {
            0 if to.0 == OWN => OWN,
            0 => LOOPBACK,
            host => host,
        };
        let own = network.sockets.get_mut(&id).expect("just found");
        own.local = Some(local);
        if let Some(other) = network.bound(to, DATAGRAM) {
            let other = network.sockets.get_mut(&other).expect("just found");
            other.incoming.push_back(((seen, local.1), data.into()));
        } else {
            let (number, answered) = network.contact(to);
            let contact = &mut network.contacts[number];
            contact.sent = data;
            if answered {
                let server = &network.servers[&(contact.host.clone(), to.1)];
                let answer = server.sends.clone().map(|answer| (to, answer.into()));
                let own = network.sockets.get_mut(&id).expect("just found");
                own.incoming.extend(answer);
            }
        }
    }
    stir(call);
    Ok(())
}

fn no_overlap(call: &mut ApiCall<'_>, index: usize) -> Done<()> {
    if call.arg(index)? != 0 {
        return Err(call.fail("an overlapped transfer is not modelled").into());
    }
    Ok(())
}

/// `int send(SOCKET, const char *, int, int flags)`.
fn send(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        let (id, parts) = (id(call)?, parts(call, false)?);
        let data = taken(call, &parts)?;
        let size = data.len() as u64;
        deliver(call, id, None, data)?;
        Ok(size)
    })
}

/// `int sendto(SOCKET, const char *, int, int flags, const sockaddr *, int)`.
fn send_to(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        let (id, parts) = (id(call)?, parts(call, false)?);
        let (at, size) = (call.arg(4)?, call.arg_u32(5)?);
        let to = match at {
            0 => None,
            _ => Some(address_at(call, at, size)?),
        };
        let data = taken(call, &parts)?;
        let size = data.len() as u64;
        deliver(call, id, to, data)?;
        Ok(size)
    })
}

/// `int WSASend(SOCKET, LPWSABUF, DWORD, LPDWORD sent, DWORD flags, LPWSAOVERLAPPED,
/// LPWSAOVERLAPPED_COMPLETION_ROUTINE)`.
fn send_parts(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        no_overlap(call, 5)?;
        let (id, parts, to) = (id(call)?, parts(call, true)?, call.arg(3)?);
        let data = taken(call, &parts)?;
        let size = data.len() as u32;
        deliver(call, id, None, data)?;
        call.write_u32(to, size)?;
        Ok(0)
    })
}

/// What a call that receives got: how much, and from whom. `None`: it waits.
fn received(
    call: &mut ApiCall<'_>,
    id: u32,
    parts: &[(u64, u32)],
    flags: u32,
) -> Done<Option<(u32, Address)>> {
    if flags & !(PEEK | WAIT_FOR_ALL) != 0 {
        return Err(Failure::Code(NOT_SUPPORTED));
    }
    let room = parts.iter().map(|part| u64::from(part.1)).sum::<u64>() as usize;
    let network = network(call)?;
    let silent = network.is_silent(id);
    let own = network.sockets.get_mut(&id).expect("just found");
    let stream = own.kind == STREAM;
    match (stream, own.remote, own.local) {
        _ if own.shut[0] => return Err(Failure::Code(SHUT_DOWN)),
        (true, None, _) => return Err(Failure::Code(NOT_CONNECTED)),
        (false, None, None) => return Err(INVALID_ARGUMENT),
        _ => {}
    }
    let held = own
        .incoming
        .iter()
        .map(|(_, data)| data.len())
        .sum::<usize>();
    let short = flags & WAIT_FOR_ALL != 0 && held < room;
    if (silent || stream && short) && !own.ended && room != 0 {
        if own.nonblocking {
            return Err(Failure::Code(WOULD_BLOCK));
        }
        // `SO_RCVTIMEO`.
        let timeout = own.options.get(&(0xFFFF, 0x1006));
        let timeout = timeout.and_then(|bytes| bytes.first_chunk());
        let timeout = timeout.map_or(0, |bytes| u32::from_le_bytes(*bytes));
        let timeout = if timeout == 0 { u32::MAX } else { timeout };
        return match wait(call, timeout, "something to receive")? {
            true => Ok(None),
            false => Err(Failure::Code(TIMED_OUT)),
        };
    }
    let mut data = Vec::new();
    let mut from = own.remote.unwrap_or_default();
    let mut lost = false;
    let mut rest = own.incoming.clone();
    while data.len() < room
        && let Some((sender, mut chunk)) = rest.pop_front()
    {
        from = sender;
        let count = chunk.len().min(room - data.len());
        data.extend(chunk.drain(..count));
        if !stream {
            lost = !chunk.is_empty();
            break;
        }
        if !chunk.is_empty() {
            rest.push_front((sender, chunk));
        }
    }
    if flags & PEEK == 0 {
        own.incoming = rest;
    }
    let mut left = &data[..];
    for &(at, size) in parts {
        let (part, others) = left.split_at(left.len().min(size as usize));
        probe_work::write(call.engine(), at, part)?;
        left = others;
    }
    if lost {
        return Err(Failure::Code(TOO_LONG));
    }
    let key = call.entry_rsp;
    world_of(call).network.until.remove(&key);
    Ok(Some((data.len() as u32, from)))
}

/// `int recv(SOCKET, char *, int, int flags)`.
fn receive(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        let (id, parts, flags) = (id(call)?, parts(call, false)?, call.arg_u32(3)?);
        let got = received(call, id, &parts, flags)?;
        Ok(got.map_or(0, |(size, _)| size.into()))
    })
}

/// `int recvfrom(SOCKET, char *, int, int flags, sockaddr *, int *)`.
fn receive_from(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        let (id, parts, flags) = (id(call)?, parts(call, false)?, call.arg_u32(3)?);
        let (to, size) = (call.arg(4)?, call.arg(5)?);
        let Some((count, from)) = received(call, id, &parts, flags)? else {
            return Ok(0);
        };
        if socket(call, id).kind == DATAGRAM {
            give_address(call, to, size, from)?;
        }
        Ok(count.into())
    })
}

/// `int WSARecv(SOCKET, LPWSABUF, DWORD, LPDWORD received, LPDWORD flags,
/// LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE)`.
fn receive_parts(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        no_overlap(call, 5)?;
        let (id, parts) = (id(call)?, parts(call, true)?);
        let (to, flags) = (call.arg(3)?, call.arg(4)?);
        let wanted = call.read_u32(flags)?;
        if let Some((count, _)) = received(call, id, &parts, wanted)? {
            call.write_u32(to, count)?;
            call.write_u32(flags, 0)?;
        }
        Ok(0)
    })
}

/// `int getsockname(SOCKET, sockaddr *, int *)`, and `getpeername`.
fn name_of(call: &mut ApiCall<'_>, other: bool) -> Result<u64> {
    answer(call, ERROR, |call| {
        let (id, to, size) = (id(call)?, call.arg(1)?, call.arg(2)?);
        let own = socket(call, id);
        let address = match other {
            true => own.remote.ok_or(Failure::Code(NOT_CONNECTED))?,
            false => own.local.ok_or(INVALID_ARGUMENT)?,
        };
        give_address(call, to, size, address)?;
        Ok(0)
    })
}

/// `int ioctlsocket(SOCKET, long, u_long *)`.
fn control(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        let (id, what, at) = (id(call)?, call.arg_u32(1)?, call.arg(2)?);
        match what {
            SET_NONBLOCKING => {
                let value = call.read_u32(at)?;
                socket(call, id).nonblocking = value != 0;
            }
            BYTES_TO_READ => {
                let incoming = &socket(call, id).incoming;
                let held = incoming.iter().map(|(_, data)| data.len() as u32).sum();
                call.write_u32(at, held)?;
            }
            _ => {
                return Err(call
                    .fail(format!("control {what:#x} is not modelled"))
                    .into());
            }
        }
        Ok(0)
    })
}

/// `int setsockopt(SOCKET, int level, int name, const char *, int)`.
fn set_option(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        let (id, key) = (id(call)?, (call.arg_u32(1)?, call.arg_u32(2)?));
        let (at, size) = (call.arg(3)?, call.arg_u32(4)?);
        let mut bytes = [0; 16];
        let Some(bytes) = bytes.get_mut(..size as usize) else {
            return Err(call
                .fail(format!("an option of {size} bytes is not modelled"))
                .into());
        };
        probe_work::read(call.engine_ref(), at, bytes)?;
        let bytes = bytes.to_vec();
        socket(call, id).options.insert(key, bytes);
        Ok(0)
    })
}

/// `int getsockopt(SOCKET, int level, int name, char *, int *)`.
fn get_option(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        let (id, key) = (id(call)?, (call.arg_u32(1)?, call.arg_u32(2)?));
        let (to, size) = (call.arg(3)?, call.arg(4)?);
        let own = socket(call, id);
        let number = match key {
            // `SO_ERROR`: it is told once.
            (0xFFFF, 0x1007) => std::mem::take(&mut own.failed),
            (0xFFFF, 0x1008) => own.kind,
            // `SO_ACCEPTCONN`.
            (0xFFFF, 2) => own.waiting.is_some().into(),
            _ => match (own.options.get(&key), key) {
                (Some(bytes), _) => {
                    let mut own = [0; 4];
                    let count = bytes.len().min(4);
                    own[..count].copy_from_slice(&bytes[..count]);
                    u32::from_le_bytes(own)
                }
                (None, (0xFFFF, 0x1001 | 0x1002)) => 0x1_0000,
                (None, (0xFFFF, 4 | 8 | 0x20 | 0x1005 | 0x1006) | (6, 1)) => 0,
                _ => return Err(call.fail(format!("option {key:x?} is not modelled")).into()),
            },
        };
        let room = call.read_u32(size)?.min(4);
        probe_work::write(call.engine(), to, &number.to_le_bytes()[..room as usize])?;
        call.write_u32(size, room)?;
        Ok(0)
    })
}

/// The handles in an `fd_set`.
fn set_at(call: &mut ApiCall<'_>, at: u64) -> Result<Vec<u64>> {
    let mut handles = Vec::new();
    if at != 0 {
        let width = call.teb_layout().pointer_bytes();
        for index in 1..=u64::from(call.read_u32(at)?) {
            handles.push(call.read_pointer(at + width * index)?);
        }
    }
    Ok(handles)
}

/// `int __WSAFDIsSet(SOCKET, fd_set *)`.
fn is_set(call: &mut ApiCall<'_>) -> Result<u64> {
    let (handle, at) = (call.arg(0)?, call.arg(1)?);
    Ok(set_at(call, at)?.contains(&handle).into())
}

/// `int select(int, fd_set *read, fd_set *write, fd_set *except, const timeval *)`.
fn select(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        network(call)?;
        let places = [call.arg(1)?, call.arg(2)?, call.arg(3)?];
        let limit = call.arg(4)?;
        let (mut chosen, mut any) = ([const { Vec::new() }; 3], false);
        for (kind, at) in places.into_iter().enumerate() {
            for handle in set_at(call, at)? {
                any = true;
                let id = id_of(call, handle)?;
                if network(call)?.ready(id)[kind] {
                    chosen[kind].push(handle);
                }
            }
        }
        if !any {
            return Err(INVALID_ARGUMENT);
        }
        let count = chosen.iter().map(Vec::len).sum::<usize>();
        if count == 0 {
            let timeout = match limit {
                0 => u32::MAX,
                _ => {
                    let (seconds, micros) = (call.read_u32(limit)?, call.read_u32(limit + 4)?);
                    let seconds = seconds.saturating_mul(1000);
                    seconds.saturating_add(micros.div_ceil(1000))
                }
            };
            if wait(call, timeout, "a socket")? {
                return Ok(0);
            }
        }
        let width = call.teb_layout().pointer_bytes();
        for (at, handles) in places.into_iter().zip(chosen) {
            if at != 0 {
                call.write_u32(at, handles.len() as u32)?;
            }
            for (handle, index) in handles.into_iter().zip(1..) {
                call.write_pointer(at + width * index, handle)?;
            }
        }
        let key = call.entry_rsp;
        world_of(call).network.until.remove(&key);
        Ok(count as u64)
    })
}

/// `int gethostname(char *, int)`.
fn host_name(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, ERROR, |call| {
        network(call)?;
        let (to, size) = (call.arg(0)?, call.arg_u32(1)?);
        let name = encode(&format!("{OWN_NAME}\0"), false);
        if (size as usize) < name.len() {
            return Err(Failure::Code(10014));
        }
        probe_work::write(call.engine(), to, &name)?;
        Ok(0)
    })
}

/// The address of `name`. Whoever asks for one is kept.
fn look_up(call: &mut ApiCall<'_>, name: &str) -> Done<u32> {
    let network = network(call)?;
    let address = network.address(name);
    let asked = |contact: &Contact| contact.port.is_none() && contact.host == name;
    let own = [Some(LOOPBACK), Some(OWN)].contains(&address);
    if !own && !network.contacts.iter().any(asked) {
        network.contacts.push(Contact {
            host: name.to_string(),
            port: None,
            sent: Vec::new(),
            answered: address.is_some(),
        });
        grow(call, name.len() as u64)?;
    }
    address.ok_or(Failure::Code(NO_SUCH_HOST))
}

/// `hostent *gethostbyname(const char *)`.
fn host_by_name(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let name = match call.arg(0)? {
            0 => String::new(),
            _ => text(call, 0, false)?,
        };
        let name = if name.is_empty() { OWN_NAME } else { &name };
        let address = match addresses::v4(name) {
            Some(address) => address,
            None => look_up(call, name)?,
        };
        let mut record = Record::new(&call.teb_layout());
        let width = record.width as u64;
        let (engine, state) = call.split();
        let at = allocate(engine, state, 8 * width + name.len() as u64 + 1)?;
        // The structure, the list of addresses, which ends the list of other names
        // too, the address, and the name.
        let list = at + 4 * width;
        record.pointers(&[at + 7 * width, list + width]);
        record.numbers(&[2 | 4 << 16]);
        record.pointers(&[list, list + 2 * width, 0]);
        record.bytes.extend(address.to_be_bytes());
        record.pointers(&[]);
        record.bytes.extend(encode(&format!("{name}\0"), false));
        probe_work::write(call.engine(), at, &record.bytes)?;
        Ok(at)
    })
}

/// `int getaddrinfo(PCTSTR name, PCTSTR service, const ADDRINFO *hints, PADDRINFO *)`: an
/// error is its answer.
fn address_info(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    world_of(call);
    let outcome = find_address(call, wide);
    let error = match outcome {
        Ok(()) => 0,
        Err(Failure::Code(error)) => error,
        Err(Failure::Stop(error)) => return Err(error),
    };
    call.set_last_error(error)?;
    Ok(error.into())
}

fn find_address(call: &mut ApiCall<'_>, wide: bool) -> Done<()> {
    network(call)?;
    let (name, service) = (call.arg(0)?, call.arg(1)?);
    let (hints, to) = (call.arg(2)?, call.arg(3)?);
    let mut wanted = [0; 4];
    if hints != 0 {
        for (index, number) in wanted.iter_mut().enumerate() {
            *number = call.read_u32(hints + 4 * index as u64)?;
        }
    }
    let [flags, family, mut kind, protocol] = wanted;
    call.write_pointer(to, 0)?;
    if name == 0 && service == 0 {
        return Err(Failure::Code(NO_SUCH_HOST));
    }
    if ![0, 2].contains(&family) {
        return Err(Failure::Code(if family == 23 {
            11004
        } else {
            NO_SUCH_FAMILY
        }));
    }
    let port = match service {
        0 => 0,
        _ => {
            let service = text(call, 1, wide)?;
            let number = service.parse().ok();
            match number {
                Some(number) => number,
                None => {
                    let wanted = [None, Some("tcp"), Some("udp")];
                    let wanted = wanted.get(kind as usize).copied().flatten();
                    let found = addresses::service(&service, wanted);
                    let (_, port, protocol) = found.ok_or(Failure::Code(NO_SUCH_SERVICE))?;
                    kind = if protocol == "tcp" { STREAM } else { DATAGRAM };
                    port
                }
            }
        }
    };
    let name = match name {
        0 => None,
        _ => Some(text(call, 0, wide)?),
    };
    let address = match &name {
        // `AI_PASSIVE`: to listen at.
        None if flags & 1 != 0 => 0,
        None => LOOPBACK,
        Some(name) => match addresses::any_v4(name) {
            Some(address) => address,
            // `AI_NUMERICHOST`.
            None if flags & 4 != 0 => return Err(Failure::Code(NO_SUCH_HOST)),
            None if name.is_empty() => OWN,
            None => look_up(call, name)?,
        },
    };
    // `AI_CANONNAME`.
    let numeric = name
        .as_ref()
        .is_some_and(|name| addresses::any_v4(name).is_some());
    let canonical = name.filter(|_| flags & 2 != 0);
    let canonical = canonical.map(|name| match numeric && port != 0 {
        true => format!("{name}:{port}"),
        false => name,
    });
    let canonical = canonical.map(|name| encode(&format!("{name}\0"), wide));
    let length = canonical.as_ref().map_or(0, Vec::len);
    let mut record = Record::new(&call.teb_layout());
    let width = record.width as u64;
    let (engine, state) = call.split();
    let size = 16 + 4 * width;
    let at = allocate(engine, state, size + 16 + length as u64)?;
    record.numbers(&[if numeric { 4 } else { 0 }, 2, kind, protocol]);
    let name = if length == 0 { 0 } else { at + size + 16 };
    record.pointers(&[16, name, at + size, 0]);
    record.bytes.extend(bytes_of((address, port)));
    record.bytes.extend(canonical.unwrap_or_default());
    probe_work::write(call.engine(), at, &record.bytes)?;
    call.write_pointer(to, at)?;
    Ok(())
}

/// `void freeaddrinfo(PADDRINFO)`.
fn free_info(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    if at != 0 && !call.state_mut().heap.free(at) {
        return Err(call.fail(format!("{at:#x} was not allocated")));
    }
    Ok(0)
}

/// `int getnameinfo(const sockaddr *, int, PTSTR host, DWORD, PTSTR service, DWORD, int)`:
/// an error is its answer.
fn name_info(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    world_of(call);
    let outcome = (|| {
        network(call)?;
        let (at, size, flags) = (call.arg(0)?, call.arg_u32(1)?, call.arg_u32(6)?);
        let (host, port) = address_at(call, at, size)?;
        // `NI_NUMERICHOST`, `NI_NUMERICSERV`.
        let host = match host {
            _ if flags & 2 != 0 => addresses::written(host),
            LOOPBACK | OWN => OWN_NAME.to_string(),
            _ => network(call)?.name(host),
        };
        let service = addresses::service_at(port).filter(|_| flags & 8 == 0);
        let service = service.map_or_else(|| port.to_string(), str::to_string);
        for (index, text) in [(2, host), (4, service)] {
            let (to, room) = (call.arg(index)?, call.arg_u32(index + 1)?);
            if to != 0 && room != 0 {
                if room as usize <= text.len() {
                    return Err(Failure::Code(122));
                }
                let text = encode(&format!("{text}\0"), wide);
                probe_work::write(call.engine(), to, &text)?;
            }
        }
        Ok(())
    })();
    let error = match outcome {
        Ok(()) => 0,
        Err(Failure::Code(error)) => error,
        Err(Failure::Stop(error)) => return Err(error),
    };
    call.set_last_error(error)?;
    Ok(error.into())
}

/// `servent *getservbyname(const char *name, const char *protocol)`.
fn service_by_name(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        network(call)?;
        let name = text(call, 0, false)?;
        let protocol = match call.arg(1)? {
            0 => None,
            _ => Some(text(call, 1, false)?),
        };
        let found = addresses::service(&name, protocol.as_deref());
        let (name, port, protocol) = found.ok_or(Failure::Code(11004))?;
        let mut record = Record::new(&call.teb_layout());
        let width = record.width as u64;
        let (engine, state) = call.split();
        let at = allocate(engine, state, 5 * width + 32)?;
        let texts = at + 5 * width;
        record.pointers(&[texts + 8, at + 4 * width]);
        let port = u32::from(port.swap_bytes());
        // The two last fields are the other way round in 64-bit programs.
        if width == 8 {
            record.pointers(&[texts]);
            record.numbers(&[port]);
        } else {
            record.numbers(&[port]);
            record.pointers(&[texts]);
        }
        record.pointers(&[0]);
        record
            .bytes
            .extend(format!("{protocol}\0\0\0\0\0{name}\0").bytes());
        probe_work::write(call.engine(), at, &record.bytes)?;
        Ok(at)
    })
}

/// `PCTSTR inet_ntop(int, const void *, PTSTR, size_t)`.
fn write_address(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    plainly(call, 0, |call| {
        let (family, at, to) = (call.arg_u32(0)?, call.arg(1)?, call.arg(2)?);
        let room = call.arg(3)?;
        let mut bytes = [0; 16];
        let text = match family {
            2 => {
                probe_work::read(call.engine_ref(), at, &mut bytes[..4])?;
                addresses::written(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            }
            23 => {
                probe_work::read(call.engine_ref(), at, &mut bytes)?;
                addresses::written_v6(&bytes)
            }
            _ => return Err(Failure::Code(NO_SUCH_FAMILY)),
        };
        if room <= text.len() as u64 {
            return Err(INVALID_ARGUMENT);
        }
        let text = encode(&format!("{text}\0"), wide);
        probe_work::write(call.engine(), to, &text)?;
        Ok(to)
    })
}

/// `INT inet_pton(INT, PCTSTR, PVOID)`.
fn parse_address(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    plainly(call, ERROR, |call| {
        let (family, text, to) = (call.arg_u32(0)?, text(call, 1, wide)?, call.arg(2)?);
        let bytes = match family {
            2 => addresses::v4(&text).map(|address| address.to_be_bytes().to_vec()),
            23 => addresses::v6(&text).map(|address| address.to_vec()),
            _ => return Err(Failure::Code(NO_SUCH_FAMILY)),
        };
        let Some(bytes) = bytes else {
            return Ok(0);
        };
        probe_work::write(call.engine(), to, &bytes)?;
        Ok(1)
    })
}

/// `unsigned long inet_addr(const char *)`.
fn old_parse(call: &mut ApiCall<'_>) -> Result<u64> {
    let text = text(call, 0, false)?;
    let address = addresses::any_v4(&text).unwrap_or(u32::MAX);
    Ok(address.swap_bytes().into())
}

/// `char *inet_ntoa(in_addr)`.
fn old_write(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg_u32(0)?.swap_bytes();
    let text = format!("{}\0", addresses::written(address));
    let (engine, state) = call.split();
    super::place(engine, state, &text, false)
}

/// `u_short htons(u_short)`, and `ntohs`.
fn swap_short(call: &mut ApiCall<'_>) -> Result<u64> {
    Ok((call.arg_u32(0)? as u16).swap_bytes().into())
}

/// `u_long htonl(u_long)`, and `ntohl`.
fn swap_long(call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(call.arg_u32(0)?.swap_bytes().into())
}

/// What needs no world.
pub(in crate::winapi) const HANDLERS: &[Row] = &[
    ("htons", ShimAbi::stdcall(1), swap_short),
    ("ntohs", ShimAbi::stdcall(1), swap_short),
    ("htonl", ShimAbi::stdcall(1), swap_long),
    ("ntohl", ShimAbi::stdcall(1), swap_long),
    ("inet_addr", ShimAbi::stdcall(1), old_parse),
    ("inet_ntoa", ShimAbi::stdcall(1), old_write),
    ("inet_pton", ShimAbi::stdcall(3), |call| {
        parse_address(call, false)
    }),
    ("InetPtonW", ShimAbi::stdcall(3), |call| {
        parse_address(call, true)
    }),
    ("inet_ntop", ShimAbi::stdcall(4), |call| {
        write_address(call, false)
    }),
    ("InetNtopW", ShimAbi::stdcall(4), |call| {
        write_address(call, true)
    }),
    ("freeaddrinfo", ShimAbi::stdcall(1), free_info),
    ("FreeAddrInfoW", ShimAbi::stdcall(1), free_info),
    ("__WSAFDIsSet", ShimAbi::stdcall(2), is_set),
    ("WSAGetLastError", ShimAbi::stdcall(0), last_error_api::get),
    ("WSASetLastError", ShimAbi::stdcall(1), last_error_api::set),
];

pub(super) const PAIRS: &[Row] = pairs! {
    "getaddrinfo" "GetAddrInfoW" 4 address_info;
    "getnameinfo" "GetNameInfoW" 7 name_info;
};

pub(super) const ROWS: &[Row] = &[
    ("WSAStartup", ShimAbi::stdcall(2), startup),
    ("WSACleanup", ShimAbi::stdcall(0), cleanup),
    ("socket", ShimAbi::stdcall(3), make),
    ("WSASocketA", ShimAbi::stdcall(6), make),
    ("WSASocketW", ShimAbi::stdcall(6), make),
    ("closesocket", ShimAbi::stdcall(1), close),
    ("bind", ShimAbi::stdcall(3), bind),
    ("listen", ShimAbi::stdcall(2), listen),
    ("accept", ShimAbi::stdcall(3), accept),
    ("connect", ShimAbi::stdcall(3), connect),
    ("WSAConnect", ShimAbi::stdcall(7), connect),
    ("shutdown", ShimAbi::stdcall(2), shut),
    ("send", ShimAbi::stdcall(4), send),
    ("sendto", ShimAbi::stdcall(6), send_to),
    ("WSASend", ShimAbi::stdcall(7), send_parts),
    ("recv", ShimAbi::stdcall(4), receive),
    ("recvfrom", ShimAbi::stdcall(6), receive_from),
    ("WSARecv", ShimAbi::stdcall(7), receive_parts),
    ("getsockname", ShimAbi::stdcall(3), |call| {
        name_of(call, false)
    }),
    ("getpeername", ShimAbi::stdcall(3), |call| {
        name_of(call, true)
    }),
    ("ioctlsocket", ShimAbi::stdcall(3), control),
    ("setsockopt", ShimAbi::stdcall(5), set_option),
    ("getsockopt", ShimAbi::stdcall(5), get_option),
    ("select", ShimAbi::stdcall(5), select),
    ("gethostname", ShimAbi::stdcall(2), host_name),
    ("gethostbyname", ShimAbi::stdcall(1), host_by_name),
    ("getservbyname", ShimAbi::stdcall(2), service_by_name),
];
