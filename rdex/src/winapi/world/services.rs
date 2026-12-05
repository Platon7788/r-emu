//! Services and the event log of a simulated world. What the program installs is in the
//! registry, as on Windows, and what it starts is among the started programs. What the
//! log is told is not kept.

use std::collections::BTreeMap;

use remu64::Result;

use super::disk::answer;
use super::tree::{Done, Failure, issue};
use super::{ApiCall, Row, ShimAbi, encode, grow, processes, registry, text, world_of};
use crate::winapi::object::close_own;
use crate::winapi::probe_work;
use crate::winapi::record::Record;

const ACCESS_DENIED: u32 = 5;
const INVALID_HANDLE: u32 = 6;
const INVALID_PARAMETER: u32 = 87;
const INSUFFICIENT_BUFFER: u32 = 122;
const INVALID_NAME: u32 = 123;
const MORE_DATA: u32 = 234;
const ALREADY_RUNNING: u32 = 1056;
const DISABLED: u32 = 1058;
const NO_SUCH_SERVICE: u32 = 1060;
const NOT_ACTIVE: u32 = 1062;
/// Windows did not start this program as a service.
const NO_SERVICE: u32 = 1063;
const DOOMED: u32 = 1072;
const EXISTS: u32 = 1073;
const NOT_IN_PROGRAM: u32 = 1083;

/// What a handle allows: `SERVICE_…` and `SC_MANAGER_…`.
const READ_CONFIG: u32 = 1;
const CHANGE: u32 = 2;
const READ_STATUS: u32 = 4;
const START: u32 = 0x10;
const STOP: u32 = 0x20;
const DELETE: u32 = 0x1_0000;
const MAKE: u32 = 2;
const LIST: u32 = 4;

const STOPPED: u32 = 1;
const STOP_PENDING: u32 = 3;
const RUNNING: u32 = 4;

const DEMAND: u32 = 3;
/// `SERVICE_NO_CHANGE`.
const SAME: u32 = u32::MAX;
const KEY: &str = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services";
const HOST: &str = r"C:\Windows\System32\svchost.exe -k netsvcs -p";
/// The process of Windows' own services.
const HOST_ID: u32 = 884;

/// Services every Windows has, and whether they run.
const OWN: [(&str, &str, bool); 20] = [
    ("BFE", "Base Filtering Engine", true),
    ("BITS", "Background Intelligent Transfer Service", false),
    ("CryptSvc", "Cryptographic Services", true),
    ("Dhcp", "DHCP Client", true),
    ("Dnscache", "DNS Client", true),
    ("EventLog", "Windows Event Log", true),
    ("LanmanServer", "Server", true),
    ("LanmanWorkstation", "Workstation", true),
    ("mpssvc", "Windows Defender Firewall", true),
    ("RpcSs", "Remote Procedure Call (RPC)", true),
    ("Schedule", "Task Scheduler", true),
    ("Spooler", "Print Spooler", true),
    ("swprv", "Microsoft Software Shadow Copy Provider", false),
    ("TermService", "Remote Desktop Services", false),
    ("VSS", "Volume Shadow Copy", false),
    ("WinDefend", "Microsoft Defender Antivirus Service", true),
    ("Winmgmt", "Windows Management Instrumentation", true),
    ("WinRM", "Windows Remote Management (WS-Management)", false),
    ("wscsvc", "Security Center", true),
    ("wuauserv", "Windows Update", false),
];
/// Those that nobody but Windows stops.
const PROTECTED: [&str; 5] = ["BFE", "mpssvc", "RpcSs", "WinDefend", "wscsvc"];

#[derive(Clone)]
struct Service {
    name: String,
    shown: String,
    path: String,
    account: String,
    kind: u32,
    start: u32,
    error: u32,
    state: u32,
    process: u32,
    doomed: bool,
}

/// What a handle is of: a service, or all of them.
#[derive(Clone)]
struct Open {
    service: Option<String>,
    access: u32,
}

#[derive(Clone)]
pub(super) struct Services {
    all: BTreeMap<String, Service>,
    open: BTreeMap<u32, Open>,
}

impl Default for Services {
    fn default() -> Self {
        let own = OWN.map(|(name, shown, runs)| {
            let service = Service {
                name: name.into(),
                shown: shown.into(),
                path: HOST.into(),
                account: "LocalSystem".into(),
                kind: 0x20,
                start: if runs { 2 } else { DEMAND },
                error: 1,
                state: if runs { RUNNING } else { STOPPED },
                process: if runs { HOST_ID } else { 0 },
                doomed: false,
            };
            (key(name), service)
        });
        Self {
            all: own.into(),
            open: BTreeMap::new(),
        }
    }
}

impl Services {
    pub fn closed(&mut self, object: u32) {
        let Some(open) = self.open.remove(&object) else {
            return;
        };
        // A deleted service goes with its last handle.
        if let Some(name) = open.service
            && !self
                .open
                .values()
                .any(|own| own.service.as_ref() == Some(&name))
            && self.all.get(&name).is_some_and(|own| own.doomed)
        {
            self.all.remove(&name);
        }
    }
}

fn key(name: &str) -> String {
    name.to_uppercase()
}

fn services_of<'a>(call: &'a mut ApiCall<'_>) -> &'a mut Services {
    &mut world_of(call).services
}

/// Give a handle to a service or to all, with what was asked of it.
fn hand(call: &mut ApiCall<'_>, service: Option<String>, asked: u32) -> Done<u64> {
    let mut access = asked & 0xF_FFFF;
    for (bit, means) in [
        (0x8000_0000, 0x2_000D),
        (0x4000_0000, 0x2_0002),
        (0x2000_0000, 0x2_0180),
        (0x1200_0000, 0xF_FFFF),
    ] {
        if asked & bit != 0 {
            access |= means;
        }
    }
    let (handle, object) = issue(call, "Services")?;
    services_of(call)
        .open
        .insert(object, Open { service, access });
    Ok(handle)
}

/// What the handle at argument 0 is of; it must allow `access`.
fn opened(call: &mut ApiCall<'_>, access: u32) -> Done<Open> {
    let handle = call.arg(0)?;
    let object = call.state().objects.foreign_object(handle);
    let open = object.and_then(|object| services_of(call).open.get(&object).cloned());
    let open = open.ok_or(Failure::Code(INVALID_HANDLE))?;
    if open.access & access != access {
        return Err(Failure::Code(ACCESS_DENIED));
    }
    Ok(open)
}

/// The service at argument 0.
fn service<'a>(call: &'a mut ApiCall<'_>, access: u32) -> Done<&'a mut Service> {
    let name = opened(call, access)?.service;
    let name = name.ok_or(Failure::Code(INVALID_HANDLE))?;
    let service = services_of(call).all.get_mut(&name);
    service.ok_or(Failure::Code(NO_SUCH_SERVICE))
}

fn manager(call: &mut ApiCall<'_>, access: u32) -> Done<()> {
    match opened(call, access)?.service {
        None => Ok(()),
        Some(_) => Err(Failure::Code(INVALID_HANDLE)),
    }
}

/// The text at argument `index`, or none for a null pointer.
fn maybe(call: &mut ApiCall<'_>, index: usize, wide: bool) -> Result<Option<String>> {
    Ok(match call.arg(index)? {
        0 => None,
        _ => Some(text(call, index, wide)?),
    })
}

/// `SC_HANDLE OpenSCManager(LPCTSTR machine, LPCTSTR database, DWORD)`.
fn open_manager(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        if let Some(machine) = maybe(call, 0, wide)?.filter(|own| !own.is_empty()) {
            let machine = format!("the services of {machine:?} are not modelled");
            return Err(call.fail(machine).into());
        }
        let database = maybe(call, 1, wide)?;
        if database.is_some_and(|own| !own.eq_ignore_ascii_case("ServicesActive")) {
            return Err(Failure::Code(INVALID_NAME));
        }
        let asked = call.arg_u32(2)?;
        hand(call, None, asked)
    })
}

/// A service's name at argument `index`.
fn name(call: &mut ApiCall<'_>, index: usize, wide: bool) -> Done<String> {
    let name = text(call, index, wide)?;
    if name.contains(['/', '\\']) || name.is_empty() || name.len() > 256 {
        return Err(Failure::Code(INVALID_NAME));
    }
    Ok(name)
}

/// `SC_HANDLE OpenService(SC_HANDLE, LPCTSTR name, DWORD)`.
fn open(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        manager(call, 0)?;
        let name = key(&name(call, 1, wide)?);
        if !services_of(call).all.contains_key(&name) {
            return Err(Failure::Code(NO_SUCH_SERVICE));
        }
        let asked = call.arg_u32(2)?;
        hand(call, Some(name), asked)
    })
}

/// Put what a service is made of into the registry.
fn keep(call: &mut ApiCall<'_>, service: &Service) -> Done<()> {
    let path = format!(r"{KEY}\{}", service.name);
    let wide = |text: &str| encode(&format!("{text}\0"), true);
    let number = |value: u32| value.to_le_bytes().to_vec();
    for (name, kind, data) in [
        ("Type", 4, number(service.kind)),
        ("Start", 4, number(service.start)),
        ("ErrorControl", 4, number(service.error)),
        ("ImagePath", 2, wide(&service.path)),
        ("DisplayName", 1, wide(&service.shown)),
        ("ObjectName", 1, wide(&service.account)),
    ] {
        registry::store(call, &path, name, kind, data)?;
    }
    Ok(())
}

/// `SC_HANDLE CreateService(SC_HANDLE, LPCTSTR name, LPCTSTR shown, DWORD access, DWORD
/// kind, DWORD start, DWORD error, LPCTSTR path, LPCTSTR group, LPDWORD tag, LPCTSTR
/// needs, LPCTSTR account, LPCTSTR password)`.
fn create(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        manager(call, MAKE)?;
        let name = name(call, 1, wide)?;
        let (kind, start, error) = (call.arg_u32(4)?, call.arg_u32(5)?, call.arg_u32(6)?);
        let path = maybe(call, 7, wide)?.ok_or(Failure::Code(INVALID_PARAMETER))?;
        if start > 4 || error > 3 {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        match services_of(call).all.get(&key(&name)) {
            Some(own) if own.doomed => return Err(Failure::Code(DOOMED)),
            Some(_) => return Err(Failure::Code(EXISTS)),
            None => {}
        }
        let account = maybe(call, 11, wide)?;
        let shown = maybe(call, 2, wide)?;
        let service = Service {
            shown: shown.unwrap_or_else(|| name.clone()),
            account: account.unwrap_or_else(|| "LocalSystem".into()),
            name: name.clone(),
            path,
            kind,
            start,
            error,
            state: STOPPED,
            process: 0,
            doomed: false,
        };
        grow(call, 1024)?;
        keep(call, &service)?;
        let asked = call.arg_u32(3)?;
        services_of(call).all.insert(key(&name), service);
        hand(call, Some(key(&name)), asked)
    })
}

/// `BOOL ChangeServiceConfig(SC_HANDLE, DWORD kind, DWORD start, DWORD error, LPCTSTR path,
/// LPCTSTR group, LPDWORD tag, LPCTSTR needs, LPCTSTR account, LPCTSTR password, LPCTSTR
/// shown)`.
fn change(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let mut own = service(call, CHANGE)?.clone();
        for (n, place) in [&mut own.kind, &mut own.start, &mut own.error]
            .into_iter()
            .enumerate()
        {
            match call.arg_u32(1 + n)? {
                SAME => {}
                value => *place = value,
            }
        }
        for (index, place) in [
            (4, &mut own.path),
            (8, &mut own.account),
            (10, &mut own.shown),
        ] {
            if let Some(text) = maybe(call, index, wide)? {
                *place = text;
            }
        }
        keep(call, &own)?;
        *service(call, CHANGE)? = own;
        Ok(1)
    })
}

/// `BOOL ChangeServiceConfig2(SC_HANDLE, DWORD, LPVOID)`: its description, and what to do
/// when it fails. Only the description can be seen later.
fn describe(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let own = service(call, CHANGE)?.name.clone();
        let (class, about) = (call.arg_u32(1)?, call.arg(2)?);
        if class == 1 && about != 0 {
            let at = call.read_pointer(about)?;
            if at != 0 {
                let text = super::text_at(call, at, wide)?;
                let data = encode(&format!("{text}\0"), true);
                registry::store(call, &format!(r"{KEY}\{own}"), "Description", 1, data)?;
            }
        }
        Ok(1)
    })
}

/// `BOOL StartService(SC_HANDLE, DWORD, LPCTSTR *)`.
fn start(call: &mut ApiCall<'_>, _wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let own = service(call, START)?.clone();
        if own.state == RUNNING {
            return Err(Failure::Code(ALREADY_RUNNING));
        }
        if own.start == 4 {
            return Err(Failure::Code(DISABLED));
        }
        let process = match own.kind & 0x30 {
            // A driver has no process.
            0 => 0,
            _ if own.path == HOST => HOST_ID,
            _ => processes::start(call, &own.path)?,
        };
        let own = service(call, START)?;
        (own.state, own.process) = (RUNNING, process);
        Ok(1)
    })
}

/// `SERVICE_STATUS`, and with `process` the process it runs in and no flags.
fn status(own: &Service, process: bool) -> Vec<u8> {
    let accepts = if own.state == RUNNING { 5 } else { 0 };
    let never = if own.state == STOPPED && own.process == 0 {
        1077
    } else {
        0
    };
    let mut values = vec![own.kind, own.state, accepts, never, 0, 0, 0];
    if process {
        values.extend([own.process, 0]);
    }
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

/// `BOOL ControlService(SC_HANDLE, DWORD, LPSERVICE_STATUS)`.
fn control(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (what, to) = (call.arg_u32(1)?, call.arg(2)?);
        let own = service(call, if what == 1 { STOP } else { 0 })?;
        if own.state != RUNNING {
            return Err(Failure::Code(NOT_ACTIVE));
        }
        if PROTECTED.contains(&&*own.name) {
            return Err(Failure::Code(ACCESS_DENIED));
        }
        let mut shown = own.clone();
        if what == 1 {
            own.state = STOPPED;
            shown.state = STOP_PENDING;
        }
        probe_work::write(call.engine(), to, &status(&shown, false))?;
        Ok(1)
    })
}

/// `BOOL QueryServiceStatus(SC_HANDLE, LPSERVICE_STATUS)`.
fn query(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let bytes = status(service(call, READ_STATUS)?, false);
        let to = call.arg(1)?;
        probe_work::write(call.engine(), to, &bytes)?;
        Ok(1)
    })
}

/// `BOOL QueryServiceStatusEx(SC_HANDLE, SC_STATUS_TYPE, LPBYTE, DWORD, LPDWORD)`.
fn query_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let bytes = status(service(call, READ_STATUS)?, true);
        let (to, room, needed) = (call.arg(2)?, call.arg_u32(3)?, call.arg(4)?);
        probe_work::write(call.engine(), needed, &(bytes.len() as u32).to_le_bytes())?;
        if (room as usize) < bytes.len() {
            return Err(Failure::Code(INSUFFICIENT_BUFFER));
        }
        probe_work::write(call.engine(), to, &bytes)?;
        Ok(1)
    })
}

/// `BOOL QueryServiceConfig(SC_HANDLE, LPQUERY_SERVICE_CONFIG, DWORD, LPDWORD)`.
fn config(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let own = service(call, READ_CONFIG)?.clone();
        let (to, room, needed) = (call.arg(1)?, call.arg_u32(2)?, call.arg(3)?);
        let width = call.teb_layout().pointer_bytes();
        let mut texts = Vec::new();
        let mut next = to + if width == 8 { 64 } else { 36 };
        let mut place = |text: &str| {
            let bytes = encode(&format!("{text}\0"), wide);
            let at = next;
            next += bytes.len() as u64;
            texts.extend(bytes);
            at
        };
        let [path, group, account, shown] =
            [&*own.path, "", &*own.account, &*own.shown].map(&mut place);
        let mut record = Record::new(&call.teb_layout());
        record.numbers(&[own.kind, own.start, own.error]);
        record.pointers(&[path, group]);
        record.numbers(&[0]);
        record.pointers(&[group, account, shown]);
        record.bytes.extend(texts);
        let size = record.bytes.len() as u32;
        probe_work::write(call.engine(), needed, &size.to_le_bytes())?;
        if room < size {
            return Err(Failure::Code(INSUFFICIENT_BUFFER));
        }
        probe_work::write(call.engine(), to, &record.bytes)?;
        Ok(1)
    })
}

/// `BOOL DeleteService(SC_HANDLE)`. It is there until its last handle is closed.
fn delete(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let own = service(call, DELETE)?;
        if own.doomed {
            return Err(Failure::Code(DOOMED));
        }
        own.doomed = true;
        let path = format!(r"{KEY}\{}", own.name);
        registry::forget(call, &path)?;
        Ok(1)
    })
}

/// `BOOL EnumServicesStatusEx(SC_HANDLE, SC_ENUM_TYPE, DWORD kinds, DWORD states, LPBYTE,
/// DWORD, LPDWORD needed, LPDWORD count, LPDWORD next, LPCTSTR group)`.
fn each(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        manager(call, LIST)?;
        let (kinds, states) = (call.arg_u32(2)?, call.arg_u32(3)?);
        let (to, room) = (call.arg(4)?, u64::from(call.arg_u32(5)?));
        let next = call.arg(8)?;
        let first = match next {
            0 => 0,
            at => call.read_u32(at)?,
        };
        let layout = call.teb_layout();
        let size = if layout.pointer_bytes() == 8 { 56 } else { 44 };
        let all = services_of(call).all.values().filter(|own| {
            let state = if own.state == STOPPED { 2 } else { 1 };
            own.kind & kinds != 0 && state & states != 0
        });
        let all = Vec::from_iter(all.skip(first as usize).cloned());
        let cost = |own: &Service| {
            let letters = own.name.len() + own.shown.len() + 2;
            size + letters as u64 * if wide { 2 } else { 1 }
        };
        // As many as fit; the others are left for the next call.
        let mut used = 0;
        let fits = |own: &&Service| {
            used += cost(own);
            used <= room
        };
        let given = all.iter().take_while(fits).count();
        let left = all[given..].iter().map(cost).sum::<u64>();
        let mut record = Record::new(&layout);
        let mut texts = Vec::new();
        let start = to + given as u64 * size;
        for own in &all[..given] {
            let mut places = [0; 2];
            for (place, text) in places.iter_mut().zip([&own.name, &own.shown]) {
                *place = start + texts.len() as u64;
                texts.extend(encode(&format!("{text}\0"), wide));
            }
            record.pointers(&places);
            record.bytes.extend(status(own, true));
            record.pointers(&[]);
        }
        record.bytes.extend(texts);
        probe_work::write(call.engine(), to, &record.bytes)?;
        let resume = if left == 0 { 0 } else { first + given as u32 };
        for (index, value) in [(6, left as u32), (7, given as u32), (8, resume)] {
            let to = call.arg(index)?;
            if to != 0 {
                probe_work::write(call.engine(), to, &value.to_le_bytes())?;
            }
        }
        if left != 0 {
            return Err(Failure::Code(MORE_DATA));
        }
        Ok(1)
    })
}

/// `BOOL GetServiceKeyName(SC_HANDLE, LPCTSTR shown, LPTSTR, LPDWORD)`, and the other way
/// round `GetServiceDisplayName`.
fn other_name(call: &mut ApiCall<'_>, wide: bool, shows: bool) -> Result<u64> {
    answer(call, 0, |call| {
        manager(call, 0)?;
        let asked = key(&text(call, 1, wide)?);
        let all = services_of(call).all.values();
        let mut names = all.map(|own| match shows {
            true => (&own.name, &own.shown),
            false => (&own.shown, &own.name),
        });
        let found = names.find(|(name, _)| key(name) == asked);
        let name = found.ok_or(Failure::Code(NO_SUCH_SERVICE))?.1.clone();
        let (to, size) = (call.arg(2)?, call.arg(3)?);
        let room = call.read_u32(size)?;
        let letters = name.len() as u32;
        probe_work::write(call.engine(), size, &letters.to_le_bytes())?;
        if room <= letters {
            return Err(Failure::Code(INSUFFICIENT_BUFFER));
        }
        probe_work::write(call.engine(), to, &encode(&format!("{name}\0"), wide))?;
        Ok(1)
    })
}

/// `HANDLE RegisterEventSource(LPCTSTR machine, LPCTSTR source)`.
fn open_log(call: &mut ApiCall<'_>, _wide: bool) -> Result<u64> {
    answer(call, 0, |call| Ok(issue(call, "EventSource")?.0))
}

/// `BOOL CloseServiceHandle(SC_HANDLE)` and `BOOL DeregisterEventSource(HANDLE)`.
fn close(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let handle = call.arg(0)?;
        if call.state().objects.foreign_object(handle).is_none() {
            return Err(Failure::Code(INVALID_HANDLE));
        }
        close_own(call.state_mut(), handle);
        Ok(1)
    })
}

/// `BOOL ReportEvent(HANDLE, WORD, WORD, DWORD, PSID, WORD, DWORD, LPCTSTR *, LPVOID)`.
fn report(call: &mut ApiCall<'_>, _wide: bool) -> Result<u64> {
    world_of(call);
    Ok(1)
}

pub(super) const PAIRS: &[Row] = pairs! {
    "OpenSCManagerA" "OpenSCManagerW" 3 open_manager;
    "OpenServiceA" "OpenServiceW" 3 open;
    "CreateServiceA" "CreateServiceW" 13 create;
    "ChangeServiceConfigA" "ChangeServiceConfigW" 11 change;
    "ChangeServiceConfig2A" "ChangeServiceConfig2W" 3 describe;
    "StartServiceA" "StartServiceW" 3 start;
    "QueryServiceConfigA" "QueryServiceConfigW" 4 config;
    "EnumServicesStatusExA" "EnumServicesStatusExW" 10 each;
    "GetServiceKeyNameA" "GetServiceKeyNameW" 4 (|call: &mut ApiCall<'_>, wide| other_name(call, wide, false));
    "GetServiceDisplayNameA" "GetServiceDisplayNameW" 4 (|call: &mut ApiCall<'_>, wide| other_name(call, wide, true));
    // The program is not a service: Windows did not start it as one.
    "StartServiceCtrlDispatcherA" "StartServiceCtrlDispatcherW" 1 (|call: &mut ApiCall<'_>, _| {
        answer(call, 0, |_| Err(Failure::Code(NO_SERVICE)))
    });
    "RegisterServiceCtrlHandlerA" "RegisterServiceCtrlHandlerW" 2 no_service;
    "RegisterServiceCtrlHandlerExA" "RegisterServiceCtrlHandlerExW" 3 no_service;
    "RegisterEventSourceA" "RegisterEventSourceW" 2 open_log;
    "ReportEventA" "ReportEventW" 9 report;
};

/// The program has no such service.
fn no_service(call: &mut ApiCall<'_>, _wide: bool) -> Result<u64> {
    answer(call, 0, |_| Err(Failure::Code(NOT_IN_PROGRAM)))
}

pub(super) const ROWS: &[Row] = &[
    ("ControlService", ShimAbi::stdcall(3), control),
    ("DeleteService", ShimAbi::stdcall(1), delete),
    ("QueryServiceStatus", ShimAbi::stdcall(2), query),
    ("QueryServiceStatusEx", ShimAbi::stdcall(5), query_ex),
    ("SetServiceStatus", ShimAbi::stdcall(2), |call| {
        answer(call, 0, |_| Err(Failure::Code(INVALID_HANDLE)))
    }),
    ("CloseServiceHandle", ShimAbi::stdcall(1), close),
    ("DeregisterEventSource", ShimAbi::stdcall(1), close),
];
