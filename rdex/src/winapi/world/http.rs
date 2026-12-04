//! `winhttp.dll`, `wininet.dll` and `urlmon.dll`: a program asks web servers.
//!
//! A server of `https` answers like any other: nothing is encrypted here. Cookies are
//! not kept.

use std::collections::BTreeMap;

use remu64::Result;

use super::disk::{self, answer};
use super::network::taken;
use super::tree::{Done, Failure, issue};
use super::web::{self, Request, Response, Url};
use super::{Row, encode, grow, text, world_of};
use crate::winapi::object::{CloseOutcome, close_own};
use crate::winapi::{ApiCall, ShimAbi, probe_work};

const INVALID_HANDLE: u32 = 6;
const INSUFFICIENT_BUFFER: u32 = 122;
const INVALID_PARAMETER: u32 = 87;
const WRONG_KIND: u32 = 12018;
const WRONG_STATE: u32 = 12019;
const NO_SUCH_HEADER: u32 = 12150;

/// `WINHTTP_FLAG_REFRESH` and `INTERNET_FLAG_PRAGMA_NOCACHE`, `WINHTTP_FLAG_SECURE` and
/// `INTERNET_FLAG_SECURE`, and flags of `wininet.dll`.
const REFRESH: u32 = 0x100;
const SECURE: u32 = 0x80_0000;
const RELOAD: u32 = 0x8000_0000;
const KEEP_CONNECTION: u32 = 0x40_0000;
const NO_REDIRECT: u32 = 0x20_0000;

/// What `HttpQueryInfo` is asked for.
const CUSTOM: u32 = 65535;
const AS_NUMBER: u32 = 0x2000_0000;
const NAMES: &[(u32, &str)] = &[
    (1, "Content-Type"),
    (5, "Content-Length"),
    (9, "Date"),
    (10, "Expires"),
    (11, "Last-Modified"),
    (17, "Pragma"),
    (23, "Connection"),
    (29, "Content-Encoding"),
    (33, "Location"),
    (37, "Server"),
    (43, "Set-Cookie"),
    (49, "Cache-Control"),
    (54, "ETag"),
    (63, "Transfer-Encoding"),
];

/// What a handle of these libraries is.
#[derive(Clone)]
enum Thing {
    /// The program's name for itself.
    Session(String),
    /// The same, and who it speaks to.
    Server(String, Url),
    Request(Box<Request>, State),
}

#[derive(Clone)]
enum State {
    New,
    /// The headers are sent; so much of the body is still to come.
    Sent,
    Answered(Response),
    Failed,
}

#[derive(Clone, Default)]
pub(super) struct Http(BTreeMap<u32, Thing>);

impl Http {
    pub fn closed(&mut self, object: u32) {
        self.0.remove(&object);
    }
}

/// What the handle at argument 0 is.
fn thing<'a>(call: &'a mut ApiCall<'_>) -> Done<&'a mut Thing> {
    let handle = call.arg(0)?;
    let id = call.state().objects.foreign_object(handle);
    let things = &mut world_of(call).http.0;
    let found = id.and_then(|id| things.get_mut(&id));
    found.ok_or(Failure::Code(INVALID_HANDLE))
}

fn request<'a>(call: &'a mut ApiCall<'_>) -> Done<(&'a mut Request, &'a mut State)> {
    match thing(call)? {
        Thing::Request(request, state) => Ok((request, state)),
        _ => Err(Failure::Code(WRONG_KIND)),
    }
}

fn response<'a>(call: &'a mut ApiCall<'_>) -> Done<&'a mut Response> {
    match request(call)?.1 {
        State::Answered(response) => Ok(response),
        _ => Err(Failure::Code(WRONG_STATE)),
    }
}

fn give(call: &mut ApiCall<'_>, thing: Thing) -> Done<u64> {
    let (handle, object) = issue(call, "Internet")?;
    world_of(call).http.0.insert(object, thing);
    Ok(handle)
}

fn maybe(call: &mut ApiCall<'_>, index: usize, wide: bool) -> Result<String> {
    match call.arg(index)? {
        0 => Ok(String::new()),
        _ => text(call, index, wide),
    }
}

/// `HINTERNET WinHttpOpen(LPCWSTR agent, …)`, and `InternetOpen`.
fn open(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let agent = maybe(call, 0, wide)?;
        give(call, Thing::Session(agent))
    })
}

/// `HINTERNET WinHttpConnect(HINTERNET, LPCWSTR host, INTERNET_PORT, DWORD)`, and
/// `InternetConnect`, which has more arguments.
fn connect(call: &mut ApiCall<'_>, modern: bool, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let Thing::Session(agent) = thing(call)? else {
            return Err(Failure::Code(WRONG_KIND));
        };
        let agent = agent.clone();
        let (host, port) = (maybe(call, 1, wide)?, call.arg_u32(2)? as u16);
        if host.is_empty() {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        if host.contains(['/', ' ', ':']) {
            return Err(Failure::Code(web::INVALID_URL));
        }
        if !modern && call.arg_u32(5)? != 3 {
            return Err(call.fail("only web servers are modelled").into());
        }
        let url = Url {
            host,
            port,
            ..Url::default()
        };
        give(call, Thing::Server(agent, url))
    })
}

/// `HINTERNET WinHttpOpenRequest(HINTERNET, LPCWSTR verb, LPCWSTR path, LPCWSTR version,
/// LPCWSTR referrer, LPCWSTR *accepts, DWORD flags)`, and `HttpOpenRequest`.
fn open_request(call: &mut ApiCall<'_>, modern: bool, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let Thing::Server(agent, url) = thing(call)? else {
            return Err(Failure::Code(WRONG_KIND));
        };
        let (agent, mut url) = (agent.clone(), url.clone());
        let (verb, path) = (maybe(call, 1, wide)?, maybe(call, 2, wide)?);
        let (version, referrer) = (maybe(call, 3, wide)?, maybe(call, 4, wide)?);
        let (mut accepts, flags) = (call.arg(5)?, call.arg_u32(6)?);
        let mut kinds = Vec::new();
        while accepts != 0 {
            let at = call.read_pointer(accepts)?;
            if at == 0 {
                break;
            }
            kinds.push(match wide {
                true => call.read_wide_string(at)?,
                false => call.read_c_string(at)?,
            });
            accepts += call.teb_layout().pointer_bytes();
        }
        url.secure = flags & SECURE != 0;
        if url.port == 0 {
            url.port = if url.secure { 443 } else { 80 };
        }
        url.path = web::rooted(&path);
        let mut headers = Vec::new();
        if !referrer.is_empty() {
            headers.push(("Referer".to_string(), referrer));
        }
        if !kinds.is_empty() {
            headers.push(("Accept".to_string(), kinds.join(", ")));
        }
        let or = |text: String, usual: &str| if text.is_empty() { usual.into() } else { text };
        let request = Request {
            modern,
            url,
            agent,
            verb: or(verb.to_ascii_uppercase(), "GET"),
            version: or(version, "HTTP/1.1"),
            headers,
            fresh: flags & (REFRESH | if modern { 0 } else { RELOAD }) != 0,
            keeps_connection: flags & KEEP_CONNECTION != 0,
            stays: !modern && flags & NO_REDIRECT != 0,
            body: Vec::new(),
        };
        give(call, Thing::Request(request.into(), State::New))
    })
}

/// The lines of headers at two arguments: where they are, and how long.
fn lines(call: &mut ApiCall<'_>, wide: bool) -> Done<String> {
    let mut lines = maybe(call, 1, wide)?;
    let length = call.arg_u32(2)?;
    if length != u32::MAX {
        let end = lines.char_indices().nth(length as usize);
        lines.truncate(end.map_or(lines.len(), |(at, _)| at));
    }
    Ok(lines)
}

/// `BOOL WinHttpAddRequestHeaders(HINTERNET, LPCWSTR, DWORD, DWORD how)`, and
/// `HttpAddRequestHeaders`.
fn add_headers(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (lines, how) = (lines(call, wide)?, call.arg_u32(3)?);
        web::add(&mut request(call)?.0.headers, &lines, how & RELOAD != 0);
        Ok(1)
    })
}

/// The start of a request: headers, and a body at arguments 3 and 4.
fn start(call: &mut ApiCall<'_>, wide: bool) -> Done<()> {
    let lines = lines(call, wide)?;
    let body = match call.arg(3)? {
        0 => Vec::new(),
        at => {
            let size = call.arg_u32(4)?;
            taken(call, &[(at, size)])?
        }
    };
    let (request, state) = request(call)?;
    web::add(&mut request.headers, &lines, false);
    request.body = body;
    *state = State::Sent;
    Ok(())
}

/// Ask the server.
fn ask(call: &mut ApiCall<'_>) -> Done<()> {
    let mut own = request(call)?.0.clone();
    grow(call, own.bytes().len() as u64)?;
    let outcome = own.ask(&mut world_of(call).network);
    let (request, state) = request(call)?;
    *request = own;
    let (outcome, after) = match outcome {
        Ok(response) => (Ok(()), State::Answered(response)),
        Err(error) => (Err(Failure::Code(error)), State::Failed),
    };
    *state = after;
    outcome
}

/// `BOOL WinHttpSendRequest(HINTERNET, LPCWSTR headers, DWORD, LPVOID body, DWORD, DWORD
/// total, DWORD_PTR)`.
fn send(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        start(call, true)?;
        let url = request(call)?.0.url.clone();
        let reached = world_of(call).network.reaches(&url.host, url.port);
        reached.map_err(Failure::Code)?;
        Ok(1)
    })
}

/// `BOOL HttpSendRequest(HINTERNET, LPCTSTR headers, DWORD, LPVOID body, DWORD)`.
fn send_old(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        start(call, wide)?;
        ask(call)?;
        Ok(1)
    })
}

/// `BOOL WinHttpWriteData(HINTERNET, LPCVOID, DWORD, LPDWORD)`.
fn write(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (from, size, to) = (call.arg(1)?, call.arg_u32(2)?, call.arg(3)?);
        let data = taken(call, &[(from, size)])?;
        match request(call)? {
            (request, State::Sent) => request.body.extend(data),
            _ => return Err(Failure::Code(WRONG_STATE)),
        }
        call.write_u32(to, size)?;
        Ok(1)
    })
}

/// `BOOL WinHttpReceiveResponse(HINTERNET, LPVOID)`.
fn receive(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        match request(call)?.1 {
            State::Sent => ask(call)?,
            State::Answered(_) => {}
            _ => return Err(Failure::Code(WRONG_STATE)),
        }
        Ok(1)
    })
}

/// What a program asks of an answer: what, which one of those, a buffer and its size.
struct Query {
    what: u32,
    name: String,
    to: u64,
    size: u64,
    index: u64,
    wide: bool,
}

fn tell(call: &mut ApiCall<'_>, query: &Query) -> Done<u64> {
    let &Query { to, size, wide, .. } = query;
    let response = response(call)?.clone();
    let (what, flags) = (query.what & 0xFFFF, query.what & !0xFFFF);
    if flags & !AS_NUMBER != 0 {
        let what = query.what;
        return Err(call.fail(format!("query {what:#x} is not modelled")).into());
    }
    let place = match query.index {
        0 => 0,
        at => call.read_u32(at)?,
    };
    let named = NAMES.iter().find(|(number, _)| *number == what);
    let name = named.map(|(_, name)| *name);
    let name = name.or((what == CUSTOM).then_some(query.name.as_str()));
    let found = match (what, name) {
        (18, _) => response.version.clone(),
        (19, _) => response.status.to_string(),
        (20, _) => response.reason.clone(),
        (21, _) => response.head().join("\0") + "\0",
        (22, _) => response.head().join("\r\n") + "\r\n\r\n",
        (_, Some(name)) => {
            let all = response.headers.iter();
            let mut all = all.filter(|(own, _)| own.eq_ignore_ascii_case(name));
            let found = all.nth(place as usize);
            found.ok_or(Failure::Code(NO_SUCH_HEADER))?.1.clone()
        }
        _ => return Err(call.fail(format!("query {what} is not modelled")).into()),
    };
    if flags & AS_NUMBER != 0 {
        let number: u32 = found.parse().map_err(|_| Failure::Code(12151))?;
        call.write_u32(to, number)?;
        // The status leaves the size alone.
        if what != 19 {
            call.write_u32(size, 4)?;
        }
    } else {
        let bytes = encode(&format!("{found}\0"), wide);
        let width = if wide { 2 } else { 1 };
        let room = call.read_u32(size)?;
        if to == 0 || (room as usize) < bytes.len() {
            call.write_u32(size, bytes.len() as u32)?;
            return Err(Failure::Code(INSUFFICIENT_BUFFER));
        }
        probe_work::write(call.engine(), to, &bytes)?;
        call.write_u32(size, (bytes.len() - width) as u32)?;
    }
    if name.is_some() && query.index != 0 {
        call.write_u32(query.index, place + 1)?;
    }
    Ok(1)
}

/// `BOOL WinHttpQueryHeaders(HINTERNET, DWORD what, LPCWSTR name, LPVOID, LPDWORD size,
/// LPDWORD index)`.
fn query(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let query = Query {
            what: call.arg_u32(1)?,
            name: maybe(call, 2, true)?,
            to: call.arg(3)?,
            size: call.arg(4)?,
            index: call.arg(5)?,
            wide: true,
        };
        tell(call, &query)
    })
}

/// `BOOL HttpQueryInfo(HINTERNET, DWORD what, LPVOID, LPDWORD size, LPDWORD index)`. The
/// name of a header is in the buffer.
fn query_old(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let what = call.arg_u32(1)?;
        let name = match what & 0xFFFF {
            CUSTOM => maybe(call, 2, wide)?,
            _ => String::new(),
        };
        let query = Query {
            what,
            name,
            to: call.arg(2)?,
            size: call.arg(3)?,
            index: call.arg(4)?,
            wide,
        };
        tell(call, &query)
    })
}

/// `BOOL WinHttpQueryDataAvailable(HINTERNET, LPDWORD)`, and `InternetQueryDataAvailable`.
fn available(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (count, to) = (response(call)?.available(), call.arg(1)?);
        if to != 0 {
            call.write_u32(to, count as u32)?;
        }
        Ok(1)
    })
}

/// `BOOL WinHttpReadData(HINTERNET, LPVOID, DWORD, LPDWORD)`, and `InternetReadFile`.
fn read(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (to, room, count) = (call.arg(1)?, call.arg_u32(2)?, call.arg(3)?);
        let data = response(call)?.read(room as usize).to_vec();
        probe_work::write(call.engine(), to, &data)?;
        call.write_u32(count, data.len() as u32)?;
        Ok(1)
    })
}

/// `HINTERNET InternetOpenUrl(HINTERNET, LPCTSTR url, LPCTSTR headers, DWORD, DWORD flags,
/// DWORD_PTR)`.
fn open_url(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let Thing::Session(agent) = thing(call)? else {
            return Err(Failure::Code(WRONG_KIND));
        };
        let agent = agent.clone();
        let (url, headers) = (text(call, 1, wide)?, maybe(call, 2, wide)?);
        let flags = call.arg_u32(4)?;
        let mut request = Request {
            url: Url::parse(&url).map_err(Failure::Code)?,
            agent,
            verb: "GET".into(),
            fresh: flags & (REFRESH | RELOAD) != 0,
            keeps_connection: flags & KEEP_CONNECTION != 0,
            stays: flags & NO_REDIRECT != 0,
            ..Request::default()
        };
        web::add(&mut request.headers, &headers, false);
        grow(call, request.bytes().len() as u64)?;
        let response = request.ask(&mut world_of(call).network);
        let response = response.map_err(Failure::Code)?;
        let own = Thing::Request(request.into(), State::Answered(response));
        give(call, own)
    })
}

/// `BOOL WinHttpCloseHandle(HINTERNET)`, and `InternetCloseHandle`.
fn close(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        thing(call)?;
        let handle = call.arg(0)?;
        match close_own(call.state_mut(), handle) {
            CloseOutcome::Closed => Ok(1),
            _ => Err(Failure::Code(INVALID_HANDLE)),
        }
    })
}

/// `BOOL WinHttpSetOption(HINTERNET, DWORD, LPVOID, DWORD)`, `InternetSetOption` and
/// `WinHttpSetTimeouts`: nothing here takes time, or is encrypted.
fn set(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        if call.arg(0)? != 0 {
            thing(call)?;
        }
        Ok(1)
    })
}

/// `BOOL InternetGetConnectedState(LPDWORD, DWORD)`.
fn connected(call: &mut ApiCall<'_>) -> Result<u64> {
    let to = call.arg(0)?;
    let is = world_of(call).network.is_there();
    if to != 0 {
        // `INTERNET_CONNECTION_LAN`, and `…_CONFIGURED`.
        call.write_u32(to, if is { 0x42 } else { 0x40 })?;
    }
    Ok(is.into())
}

/// `HRESULT URLDownloadToFile(LPUNKNOWN, LPCTSTR url, LPCTSTR file, DWORD,
/// LPBINDSTATUSCALLBACK)`.
fn download(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    const FAILED: u32 = 0x800C_0000;
    let (url, file) = (text(call, 1, wide)?, text(call, 2, wide)?);
    world_of(call);
    let Ok(url) = Url::parse(&url) else {
        // `INET_E_UNKNOWN_PROTOCOL`.
        return Ok(u64::from(FAILED | 0xD));
    };
    let wider = call.teb_layout().pointer_bytes() == 8;
    let mut headers = vec![("Accept".to_string(), "*/*".to_string())];
    if wider {
        headers.push(("UA-CPU".into(), "AMD64".into()));
    }
    headers.push(("Accept-Encoding".into(), "gzip, deflate".into()));
    let system = if wider { "Win64; x64" } else { "WOW64" };
    let mut request = Request {
        url,
        agent: format!(
            "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.2; {system}; Trident/7.0; .NET4.0C; .NET4.0E)"
        ),
        verb: "GET".into(),
        headers,
        keeps_connection: true,
        ..Request::default()
    };
    grow(call, request.bytes().len() as u64)?;
    let response = match request.ask(&mut world_of(call).network) {
        Ok(response) if response.status < 400 => response,
        // `INET_E_OBJECT_NOT_FOUND`, `INET_E_RESOURCE_NOT_FOUND`.
        Ok(_) => return Ok(u64::from(FAILED | 6)),
        Err(_) => return Ok(u64::from(FAILED | 5)),
    };
    match disk::store(call, &file, &response.body) {
        Ok(()) => Ok(0),
        // `INET_E_DOWNLOAD_FAILURE`.
        Err(Failure::Code(_)) => Ok(u64::from(FAILED | 8)),
        Err(Failure::Stop(error)) => Err(error),
    }
}

pub(super) const PAIRS: &[Row] = pairs! {
    "InternetOpenA" "InternetOpenW" 5 open;
    "InternetConnectA" "InternetConnectW" 8 |call: &mut _, wide| connect(call, false, wide);
    "InternetOpenUrlA" "InternetOpenUrlW" 6 open_url;
    "HttpOpenRequestA" "HttpOpenRequestW" 8 |call: &mut _, wide| open_request(call, false, wide);
    "HttpAddRequestHeadersA" "HttpAddRequestHeadersW" 4 add_headers;
    "HttpSendRequestA" "HttpSendRequestW" 5 send_old;
    "HttpQueryInfoA" "HttpQueryInfoW" 5 query_old;
    "URLDownloadToFileA" "URLDownloadToFileW" 5 download;
};

pub(super) const ROWS: &[Row] = &[
    ("WinHttpOpen", ShimAbi::stdcall(5), |call| open(call, true)),
    ("WinHttpConnect", ShimAbi::stdcall(4), |call| {
        connect(call, true, true)
    }),
    ("WinHttpOpenRequest", ShimAbi::stdcall(7), |call| {
        open_request(call, true, true)
    }),
    ("WinHttpAddRequestHeaders", ShimAbi::stdcall(4), |call| {
        add_headers(call, true)
    }),
    ("WinHttpSendRequest", ShimAbi::stdcall(7), send),
    ("WinHttpWriteData", ShimAbi::stdcall(4), write),
    ("WinHttpReceiveResponse", ShimAbi::stdcall(2), receive),
    ("WinHttpQueryHeaders", ShimAbi::stdcall(6), query),
    ("WinHttpQueryDataAvailable", ShimAbi::stdcall(2), available),
    ("WinHttpReadData", ShimAbi::stdcall(4), read),
    ("WinHttpCloseHandle", ShimAbi::stdcall(1), close),
    ("WinHttpSetOption", ShimAbi::stdcall(4), set),
    ("WinHttpSetTimeouts", ShimAbi::stdcall(5), set),
    ("InternetQueryDataAvailable", ShimAbi::stdcall(4), available),
    ("InternetReadFile", ShimAbi::stdcall(4), read),
    ("InternetCloseHandle", ShimAbi::stdcall(1), close),
    ("InternetSetOptionA", ShimAbi::stdcall(4), set),
    ("InternetSetOptionW", ShimAbi::stdcall(4), set),
    ("InternetGetConnectedState", ShimAbi::stdcall(2), connected),
];
