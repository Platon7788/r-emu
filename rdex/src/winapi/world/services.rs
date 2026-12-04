//! Services and the event log of a simulated world. No program installed a service there,
//! and what the log is told is not kept.

use remu64::Result;

use super::disk::answer;
use super::tree::{Failure, issue};
use super::{ApiCall, Row, ShimAbi, text, world_of};
use crate::winapi::object::close_own;

const INVALID_HANDLE: u32 = 6;
const INVALID_NAME: u32 = 123;
const NO_SUCH_SERVICE: u32 = 1060;

/// Services every Windows has.
const OWN: [&str; 14] = [
    "BFE",
    "BITS",
    "CryptSvc",
    "Dhcp",
    "Dnscache",
    "EventLog",
    "LanmanServer",
    "LanmanWorkstation",
    "RpcSs",
    "Schedule",
    "Spooler",
    "WinDefend",
    "Winmgmt",
    "wuauserv",
];

/// `SC_HANDLE OpenSCManager(LPCTSTR machine, LPCTSTR database, DWORD)`.
fn open_manager(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        if call.arg(0)? != 0 {
            let machine = text(call, 0, wide)?;
            let machine = format!("the services of {machine:?} are not modelled");
            return Err(call.fail(machine).into());
        }
        Ok(issue(call, "Services")?.0)
    })
}

/// `SC_HANDLE OpenService(SC_HANDLE, LPCTSTR name, DWORD)`.
fn open(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let name = text(call, 1, wide)?;
        if name.contains(['/', '\\']) || name.is_empty() {
            return Err(Failure::Code(INVALID_NAME));
        }
        if OWN.iter().any(|own| own.eq_ignore_ascii_case(&name)) {
            let name = format!("the service {name:?} is not modelled");
            return Err(call.fail(name).into());
        }
        Err(Failure::Code(NO_SUCH_SERVICE))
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
    "RegisterEventSourceA" "RegisterEventSourceW" 2 open_log;
    "ReportEventA" "ReportEventW" 9 report;
};

pub(super) const ROWS: &[Row] = &[
    ("CloseServiceHandle", ShimAbi::stdcall(1), close),
    ("DeregisterEventSource", ShimAbi::stdcall(1), close),
];
