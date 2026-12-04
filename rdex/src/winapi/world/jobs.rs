//! Jobs: groups of processes with limits. What the limits are is kept; nothing here
//! takes time or memory from another process, so none is reached.

use std::collections::{BTreeMap, BTreeSet};

use remu64::Result;

use super::disk::answer;
use super::network::taken;
use super::tree::{Done, Failure, issue};
use super::{ApiCall, Row, ShimAbi, probe_work, processes, text, world_of};
use crate::winapi::environment;

const NOT_FOUND: u32 = 2;
const ACCESS_DENIED: u32 = 5;
const INVALID_HANDLE: u32 = 6;
const BAD_LENGTH: u32 = 24;
const MORE_DATA: u32 = 234;
const ALREADY_EXISTS: u32 = 183;
/// `STILL_ACTIVE`.
const RUNS: u32 = 259;

/// Kinds of facts: `JobObjectBasicAccountingInformation` and the like.
const ACCOUNTS: u32 = 1;
const BASIC_LIMITS: u32 = 2;
const PROCESSES: u32 = 3;
const SCREEN: u32 = 4;
const ACCOUNTS_AND_IO: u32 = 8;
const LIMITS: u32 = 9;

#[derive(Clone, Default)]
struct Job {
    name: String,
    /// The facts the program set, by their kind. The basic limits are the beginning of
    /// the others.
    set: BTreeMap<u32, Vec<u8>>,
    /// The processes in it, by a handle that names them, and their ids.
    members: BTreeSet<(u64, u64)>,
}

#[derive(Clone, Default)]
pub(super) struct Jobs(BTreeMap<u32, Job>);

impl Jobs {
    pub fn closed(&mut self, object: u32) {
        self.0.remove(&object);
    }
}

/// `HANDLE CreateJobObject(LPSECURITY_ATTRIBUTES, LPCTSTR name)`, and `OpenJobObject`, where
/// the name is argument 2.
fn create(call: &mut ApiCall<'_>, index: usize, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let name = match call.arg(index)? {
            0 => String::new(),
            _ => text(call, index, wide)?,
        };
        let name = name.strip_prefix("Local\\").unwrap_or(&name).to_string();
        let mut jobs = world_of(call).jobs.0.iter();
        let known = jobs.find(|(_, job)| !name.is_empty() && job.name == name);
        if let Some(object) = known.map(|(object, _)| *object) {
            let handle = call.state_mut().objects.issue_again(object);
            let full = || call.fail("the handle table is full");
            let handle = handle.ok_or_else(full)?;
            call.set_last_error(if index == 1 { ALREADY_EXISTS } else { 0 })?;
            return Ok(handle);
        }
        if index != 1 {
            return Err(Failure::Code(NOT_FOUND));
        }
        let (handle, object) = issue(call, "Job")?;
        let job = Job {
            name,
            ..Job::default()
        };
        world_of(call).jobs.0.insert(object, job);
        call.set_last_error(0)?;
        Ok(handle)
    })
}

/// The job at argument `index`. A null one is the program's own.
fn job<'a>(call: &'a mut ApiCall<'_>, index: usize) -> Done<&'a mut Job> {
    let handle = call.arg_handle(index)?;
    if handle == 0 {
        return Err(call
            .fail("the job a program was started in is not modelled")
            .into());
    }
    let object = call.state().objects.foreign_object(handle);
    let jobs = &mut world_of(call).jobs.0;
    object
        .and_then(|object| jobs.get_mut(&object))
        .ok_or(Failure::Code(INVALID_HANDLE))
}

/// The process at argument `index`: the handle, and its id.
fn process(call: &mut ApiCall<'_>, index: usize) -> Done<(u64, u64)> {
    let handle = call.arg_handle(index)?;
    if handle == environment::CURRENT_PROCESS_HANDLE {
        return Ok((handle, environment::get_current_process_id(call)?));
    }
    let known = processes::facts(call, handle, false);
    let (id, _) = known.ok_or(Failure::Code(INVALID_HANDLE))?;
    Ok((handle, id))
}

/// `BOOL AssignProcessToJobObject(HANDLE job, HANDLE process)`.
fn assign(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        job(call, 0)?;
        let process = process(call, 1)?;
        if runs(call, process) == Some(false) {
            return Err(Failure::Code(ACCESS_DENIED));
        }
        let members = &mut job(call, 0)?.members;
        if members.iter().all(|(_, id)| *id != process.1) {
            members.insert(process);
        }
        Ok(1)
    })
}

/// Whether a process in a job still runs; `None` when its handle is closed.
fn runs(call: &mut ApiCall<'_>, (handle, id): (u64, u64)) -> Option<bool> {
    if handle == environment::CURRENT_PROCESS_HANDLE {
        return Some(true);
    }
    let (now, code) = processes::facts(call, handle, false)?;
    (now == id).then_some(code == RUNS)
}

/// `BOOL IsProcessInJob(HANDLE process, HANDLE job, PBOOL)`.
fn is_in(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (_, id) = process(call, 0)?;
        let is_in = |job: &Job| job.members.iter().any(|(_, member)| *member == id);
        let found = match call.arg_handle(1)? {
            0 => world_of(call).jobs.0.values().any(is_in),
            _ => is_in(job(call, 1)?),
        };
        let to = call.arg(2)?;
        call.write_u32(to, found.into())?;
        Ok(1)
    })
}

/// `BOOL TerminateJobObject(HANDLE, UINT code)`.
fn terminate(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let members = job(call, 0)?.members.clone();
        let code = call.arg_u32(1)?;
        for (handle, _) in members {
            if handle == environment::CURRENT_PROCESS_HANDLE {
                return Err(call
                    .fail("a program that ends its own job is not modelled")
                    .into());
            }
            processes::terminate(call, handle, code)?;
        }
        Ok(1)
    })
}

/// How long the facts of a kind are.
fn size_of(call: &mut ApiCall<'_>, kind: u32) -> Done<usize> {
    let wide = call.teb_layout().pointer_bytes() == 8;
    Ok(match kind {
        ACCOUNTS => 48,
        ACCOUNTS_AND_IO => 96,
        BASIC_LIMITS if wide => 64,
        BASIC_LIMITS => 48,
        SCREEN => 4,
        LIMITS if wide => 144,
        LIMITS => 112,
        _ => {
            return Err(call
                .fail(format!("facts {kind} of a job are not modelled"))
                .into());
        }
    })
}

/// `BOOL SetInformationJobObject(HANDLE, JOBOBJECTINFOCLASS, LPVOID, DWORD)`.
fn set(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        job(call, 0)?;
        let (kind, at, size) = (call.arg_u32(1)?, call.arg(2)?, call.arg_u32(3)?);
        if [ACCOUNTS, ACCOUNTS_AND_IO].contains(&kind) {
            return Err(Failure::Code(87));
        }
        if size as usize != size_of(call, kind)? {
            return Err(Failure::Code(BAD_LENGTH));
        }
        let facts = taken(call, &[(at, size)])?;
        let job = job(call, 0)?;
        if kind == BASIC_LIMITS {
            job.set.remove(&LIMITS);
        }
        job.set
            .insert(if kind == BASIC_LIMITS { LIMITS } else { kind }, facts);
        Ok(1)
    })
}

/// `BOOL QueryInformationJobObject(HANDLE, JOBOBJECTINFOCLASS, LPVOID, DWORD, LPDWORD)`.
fn get(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (kind, to, room) = (call.arg_u32(1)?, call.arg(2)?, call.arg_u32(3)?);
        let members = job(call, 0)?.members.clone();
        let mut active = Vec::new();
        for member in &members {
            match runs(call, *member) {
                Some(true) => active.push(member.1),
                Some(false) => {}
                None => return Err(call.fail("a job's process without a handle").into()),
            }
        }
        let mut facts = if kind == PROCESSES {
            let width = call.teb_layout().pointer_bytes() as usize;
            let count = (active.len() as u32).to_le_bytes();
            let mut facts = [count, count].concat();
            for id in &active {
                facts.extend(&id.to_le_bytes()[..width]);
            }
            facts
        } else {
            let size = size_of(call, kind)?;
            let key = if kind == BASIC_LIMITS { LIMITS } else { kind };
            let mut facts = [0; 144];
            if let Some(set) = job(call, 0)?.set.get(&key) {
                facts[..set.len()].copy_from_slice(set);
            }
            facts[..size].to_vec()
        };
        if [ACCOUNTS, ACCOUNTS_AND_IO].contains(&kind) {
            let counts = [members.len() as u32, active.len() as u32];
            facts[36..44].copy_from_slice(counts.map(u32::to_le_bytes).as_flattened());
        }
        if (room as usize) < facts.len() {
            let code = if kind == PROCESSES {
                MORE_DATA
            } else {
                BAD_LENGTH
            };
            return Err(Failure::Code(code));
        }
        probe_work::write(call.engine(), to, &facts)?;
        let written = call.arg(4)?;
        if written != 0 {
            call.write_u32(written, facts.len() as u32)?;
        }
        Ok(1)
    })
}

pub(super) const PAIRS: &[Row] = pairs! {
    "CreateJobObjectA" "CreateJobObjectW" 2 (|call: &mut ApiCall<'_>, wide| create(call, 1, wide));
    "OpenJobObjectA" "OpenJobObjectW" 3 (|call: &mut ApiCall<'_>, wide| create(call, 2, wide));
};

pub(super) const ROWS: &[Row] = &[
    ("AssignProcessToJobObject", ShimAbi::stdcall(2), assign),
    ("IsProcessInJob", ShimAbi::stdcall(3), is_in),
    ("TerminateJobObject", ShimAbi::stdcall(2), terminate),
    ("SetInformationJobObject", ShimAbi::stdcall(4), set),
    ("QueryInformationJobObject", ShimAbi::stdcall(5), get),
];
