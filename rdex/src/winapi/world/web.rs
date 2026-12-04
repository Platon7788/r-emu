//! Requests to web servers and what they answer, as bytes. What is written here is
//! what Windows' two libraries send.

use super::network::{Answer, Network};

/// `ERROR_INTERNET_…` and `ERROR_WINHTTP_…`.
pub(super) const INVALID_URL: u32 = 12005;
pub(super) const UNKNOWN_SCHEME: u32 = 12006;
pub(super) const NO_SUCH_NAME: u32 = 12007;
pub(super) const CANNOT_CONNECT: u32 = 12029;
pub(super) const WRONG_ANSWER: u32 = 12152;

/// How often a request is sent elsewhere.
const MOST_MOVES: u32 = 10;
/// The headers `winhttp.dll` writes first, in this order, and those of an answer.
const FIRST: [&str; 13] = [
    "Cache-Control",
    "Connection",
    "Date",
    "Keep-Alive",
    "Pragma",
    "Transfer-Encoding",
    "Upgrade",
    "Via",
    "Content-Length",
    "Content-Type",
    "Content-Encoding",
    "Expires",
    "Last-Modified",
];
const ASKED: [&str; 10] = [
    "Accept",
    "Accept-Encoding",
    "Accept-Language",
    "Authorization",
    "Cookie",
    "Host",
    "If-Modified-Since",
    "Referer",
    "Range",
    "User-Agent",
];
const ANSWERED: [&str; 9] = [
    "Accept-Ranges",
    "Age",
    "ETag",
    "Location",
    "Retry-After",
    "Server",
    "Set-Cookie",
    "Vary",
    "WWW-Authenticate",
];

pub(super) type Headers = Vec<(String, String)>;

/// Where a page is.
#[derive(Clone, Default)]
pub(super) struct Url {
    pub secure: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Url {
    pub fn parse(text: &str) -> Result<Self, u32> {
        let (scheme, rest) = text.split_once("://").ok_or(UNKNOWN_SCHEME)?;
        let secure = match scheme.to_ascii_lowercase().as_str() {
            "http" => false,
            "https" => true,
            _ => return Err(UNKNOWN_SCHEME),
        };
        let rest = rest.split('#').next().unwrap_or_default();
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (place, path) = rest.split_at(end);
        let place = place.rsplit('@').next().unwrap_or_default();
        let usual = if secure { 443 } else { 80 };
        let (host, port) = match place.rsplit_once(':') {
            Some((host, port)) => (host, port.parse().map_err(|_| INVALID_URL)?),
            None => (place, usual),
        };
        if host.is_empty() {
            return Err(INVALID_URL);
        }
        Ok(Url {
            secure,
            host: host.into(),
            port,
            path: rooted(path),
        })
    }

    /// Where `text` leads from here.
    fn moved(&self, text: &str) -> Result<Self, u32> {
        if text.contains("://") {
            return Url::parse(text);
        }
        let path = match text.starts_with('/') {
            true => text.to_string(),
            false => {
                let own = self.path.split('?').next().unwrap_or_default();
                let folder = own.rfind('/').map_or(0, |at| at + 1);
                format!("{}{text}", &own[..folder])
            }
        };
        Ok(Url {
            path,
            ..self.clone()
        })
    }

    fn authority(&self) -> String {
        match (self.secure, self.port) {
            (false, 80) | (true, 443) => self.host.clone(),
            _ => format!("{}:{}", self.host, self.port),
        }
    }
}

pub(super) fn rooted(path: &str) -> String {
    match path.starts_with('/') {
        true => path.to_string(),
        false => format!("/{path}"),
    }
}

#[derive(Clone, Default)]
pub(super) struct Request {
    /// It is `winhttp.dll`'s, and not `wininet.dll`'s.
    pub modern: bool,
    pub url: Url,
    pub agent: String,
    pub verb: String,
    pub version: String,
    pub headers: Headers,
    pub body: Vec<u8>,
    /// Keep nothing that a proxy has.
    pub fresh: bool,
    /// `wininet.dll` says so only when asked to.
    pub keeps_connection: bool,
    /// A page that has moved is not followed.
    pub stays: bool,
}

/// Add lines of headers.
pub(super) fn add(headers: &mut Headers, lines: &str, replace: bool) {
    for line in lines.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let (name, value) = (name.trim().to_string(), value.trim().to_string());
        if replace {
            headers.retain(|(own, _)| !own.eq_ignore_ascii_case(&name));
        }
        headers.push((name, value));
    }
}

fn find<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    let mut all = headers.iter();
    let found = all.find(|(own, _)| own.eq_ignore_ascii_case(name));
    found.map(|(_, value)| value.as_str())
}

/// The place of a header among those that have one.
fn place(name: &str, others: &[&str]) -> usize {
    let mut known = FIRST.iter().chain(others);
    let place = known.position(|own| own.eq_ignore_ascii_case(name));
    place.unwrap_or(usize::MAX)
}

impl Request {
    /// What goes to the server.
    pub fn bytes(&self) -> Vec<u8> {
        let mut headers = self.headers.clone();
        let mut more = |name: &str, value: &str, wanted: bool| {
            if wanted && find(&headers, name).is_none() {
                headers.push((name.into(), value.into()));
            }
        };
        let length = self.body.len().to_string();
        let sends = !self.body.is_empty() || ["POST", "PUT"].contains(&self.verb.as_str());
        let host = self.url.authority();
        more("User-Agent", &self.agent, !self.agent.is_empty());
        if self.modern {
            more("Connection", "Keep-Alive", true);
            more("Cache-Control", "no-cache", self.fresh);
            more("Pragma", "no-cache", self.fresh);
            headers.sort_by_key(|(name, _)| place(name, &ASKED));
            if sends {
                headers.push(("Content-Length".into(), length));
            }
            if find(&headers, "Host").is_none() {
                headers.push(("Host".into(), host));
            }
        } else {
            more("Host", &host, true);
            more("Content-Length", &length, sends);
            more("Connection", "Keep-Alive", self.keeps_connection);
            more("Cache-Control", "no-cache", self.fresh || sends);
        }
        let version = if self.modern {
            &self.version
        } else {
            "HTTP/1.1"
        };
        let mut text = format!("{} {} {version}\r\n", self.verb, self.url.path);
        for (name, value) in &headers {
            text += &format!("{name}: {value}\r\n");
        }
        text += "\r\n";
        let mut bytes = text.into_bytes();
        bytes.extend(&self.body);
        bytes
    }

    /// Ask, also where the page has moved to. An error is Windows' code.
    pub fn ask(&mut self, network: &mut Network) -> Result<Response, u32> {
        for _ in 0..MOST_MOVES {
            let answer = network.ask(&self.url.host, self.url.port, self.bytes());
            let bytes = match answer {
                Answer::Data(bytes) => bytes,
                Answer::NoSuchName => return Err(NO_SUCH_NAME),
                Answer::Nobody => return Err(CANNOT_CONNECT),
            };
            let response = Response::parse(&bytes, self.modern, self.verb == "HEAD");
            let response = response.ok_or(WRONG_ANSWER)?;
            let there = response.header("Location");
            let Some(there) = there.filter(|_| response.moves() && !self.stays) else {
                return Ok(response);
            };
            self.url = self.url.moved(there)?;
            if self.verb == "POST" && response.status < 307 {
                self.verb = "GET".into();
                self.body.clear();
            }
        }
        // `ERROR_INTERNET_REDIRECT_FAILED`.
        Err(12156)
    }
}

#[derive(Clone, Default)]
pub(super) struct Response {
    pub status: u32,
    pub reason: String,
    pub version: String,
    pub headers: Headers,
    pub body: Vec<u8>,
    /// Where each part ends that came by itself.
    ends: Vec<usize>,
    /// How much was read.
    pub at: usize,
}

impl Response {
    fn parse(bytes: &[u8], modern: bool, only_head: bool) -> Option<Self> {
        let end = bytes.windows(4).position(|part| part == b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&bytes[..end]).into_owned();
        let (first, lines) = head.split_once("\r\n").unwrap_or((&head, ""));
        let mut parts = first.splitn(3, ' ');
        let version = parts.next().filter(|own| own.starts_with("HTTP/"))?;
        let status = parts.next()?.parse().ok()?;
        let mut own = Response {
            status,
            version: version.into(),
            reason: parts.next().unwrap_or_default().into(),
            ..Response::default()
        };
        add(&mut own.headers, lines, false);
        if modern {
            own.headers.sort_by_key(|(name, _)| place(name, &ANSWERED));
        }
        let body = &bytes[end + 4..];
        if only_head {
            return Some(own);
        }
        let coding = own.header("Transfer-Encoding").unwrap_or_default();
        if coding.eq_ignore_ascii_case("chunked") {
            own.chunks(body);
        } else {
            let length = own
                .header("Content-Length")
                .and_then(|own| own.parse().ok());
            let length = length.unwrap_or(body.len()).min(body.len());
            own.body = body[..length].to_vec();
            own.ends.push(length);
        }
        Some(own)
    }

    fn chunks(&mut self, mut rest: &[u8]) {
        while let Some(end) = rest.windows(2).position(|part| part == b"\r\n") {
            let size = String::from_utf8_lossy(&rest[..end]).into_owned();
            let size = size.split(';').next().unwrap_or_default().trim();
            let size = usize::from_str_radix(size, 16).unwrap_or(0);
            rest = &rest[end + 2..];
            if size == 0 {
                return;
            }
            let chunk = &rest[..size.min(rest.len())];
            self.body.extend_from_slice(chunk);
            self.ends.push(self.body.len());
            rest = rest.get(size + 2..).unwrap_or_default();
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        find(&self.headers, name)
    }

    fn moves(&self) -> bool {
        [301, 302, 303, 307, 308].contains(&self.status)
    }

    /// The first line and the headers, each line with its end.
    pub fn head(&self) -> Vec<String> {
        let first = format!("{} {} {}", self.version, self.status, self.reason);
        let mut lines = vec![first];
        let headers = self.headers.iter();
        lines.extend(headers.map(|(name, value)| format!("{name}: {value}")));
        lines
    }

    /// How much can be read without waiting for more.
    pub fn available(&self) -> usize {
        let end = self.ends.iter().find(|end| **end > self.at);
        end.map_or(0, |end| end - self.at)
    }

    pub fn read(&mut self, room: usize) -> &[u8] {
        let from = self.at;
        self.at += room.min(self.body.len() - from);
        &self.body[from..self.at]
    }
}
