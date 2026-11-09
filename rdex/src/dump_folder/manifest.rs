//! The two manifests as records (task ARCH-AUDIT-2a2, design §4): read
//! without inference, every value as the file gave it (a bad address or a
//! negative count is kept as `Some(Err(raw))` for the loader to name). What
//! follows from them is `super::plan`'s.

use std::io::Read;
use std::path::Path;

use serde::de::MapAccess;

use super::json::{
    Cx, Failure, Num, Record, address, boolean, join, list, number, object, string, strings,
};
use crate::limits::{
    MAX_DUMP_ARTIFACTS, MAX_DUMP_MANIFEST_BYTES, MAX_DUMP_OBSERVATIONS, MAX_DUMP_REGION_ROWS,
    MAX_SNAPSHOT_MODULES, MAX_SNAPSHOT_THREADS,
};

use super::json::MAX_SMALL_LIST;

/// `dump_manifest.json`, both schemas.
#[derive(Debug, Default)]
pub(crate) struct DumpManifest {
    pub(crate) schema_version: Num,
    pub(crate) dump_status: Option<String>,
    pub(crate) image_base_main: Num,
    pub(crate) process: Option<Process>,
    pub(crate) main: Option<V1Module>,
    pub(crate) sidecars: Vec<V1Module>,
    pub(crate) loose_regions_manifest: Option<String>,
    pub(crate) dumper: Option<Dumper>,
    pub(crate) capture: Option<Capture>,
    pub(crate) modules: Option<Vec<V2Module>>,
    pub(crate) module_observations: Vec<Observation>,
    pub(crate) regions: Option<Vec<Region>>,
    pub(crate) threads: Vec<Thread>,
    pub(crate) artifacts: Vec<Artifact>,
    pub(crate) memory64_ranges: Vec<Memory64Range>,
}

impl Record for DumpManifest {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "schema_version" => self.schema_version = number(cx, path, key, map)?,
            "memory64_ranges" => {
                self.memory64_ranges =
                    list(cx, path, key, "Memory64 ranges", MAX_DUMP_REGION_ROWS, map)?
            }
            "dump_status" => self.dump_status = string(cx, path, key, map)?,
            "image_base_main" => self.image_base_main = address(cx, path, key, map)?,
            "process" => self.process = object(cx, path, key, map)?,
            "main" => self.main = object(cx, path, key, map)?,
            "sidecars" => {
                self.sidecars = list(cx, path, key, "modules", MAX_SNAPSHOT_MODULES, map)?
            }
            "loose_regions_manifest" => self.loose_regions_manifest = string(cx, path, key, map)?,
            "dumper" => self.dumper = object(cx, path, key, map)?,
            "capture" => self.capture = object(cx, path, key, map)?,
            "modules" => {
                self.modules = Some(list(cx, path, key, "modules", MAX_SNAPSHOT_MODULES, map)?)
            }
            "module_observations" => {
                self.module_observations = list(
                    cx,
                    path,
                    key,
                    "module observations",
                    MAX_DUMP_OBSERVATIONS,
                    map,
                )?
            }
            "regions" => {
                self.regions = Some(list(
                    cx,
                    path,
                    key,
                    "region rows",
                    MAX_DUMP_REGION_ROWS,
                    map,
                )?)
            }
            "threads" => self.threads = list(cx, path, key, "threads", MAX_SNAPSHOT_THREADS, map)?,
            "artifacts" => {
                self.artifacts = list(cx, path, key, "artifacts", MAX_DUMP_ARTIFACTS, map)?
            }
            "warnings" => warnings(cx, path, key, "process", map)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `warnings[]` of any entry, aggregated into `cx` by code as it streams.
fn warnings<'de, A: MapAccess<'de>>(
    cx: &Cx,
    path: &str,
    key: &str,
    owner: &str,
    map: &mut A,
) -> Result<(), A::Error> {
    let list: Vec<Warning> = list(cx, path, key, "warnings", MAX_SMALL_LIST, map)?;
    let mut tally = cx.warnings.borrow_mut();
    for warning in list {
        let code = warning.code.unwrap_or_else(|| "(no code)".into());
        let message = warning.message.unwrap_or_default();
        tally.push(&code, format!("{owner}: {message}"));
    }
    Ok(())
}

/// `warnings[]` entries.
#[derive(Debug, Default)]
pub(crate) struct Warning {
    pub(crate) code: Option<String>,
    pub(crate) message: Option<String>,
}

impl Record for Warning {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "code" => self.code = string(cx, path, key, map)?,
            "message" => self.message = string(cx, path, key, map)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `process`.
#[derive(Debug, Default)]
pub(crate) struct Process {
    pub(crate) pid: Num,
    pub(crate) name: Option<String>,
    pub(crate) bitness: Num,
    pub(crate) wow64: Option<bool>,
    pub(crate) os: Option<Os>,
    pub(crate) peb: Num,
    pub(crate) peb64: Num,
    pub(crate) command_line: Option<String>,
    pub(crate) created_at_ftime: Num,
}

impl Record for Process {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "pid" => self.pid = number(cx, path, key, map)?,
            "name" => self.name = string(cx, path, key, map)?,
            "bitness" => self.bitness = number(cx, path, key, map)?,
            "wow64" => self.wow64 = boolean(cx, path, key, map)?,
            "os" => self.os = object(cx, path, key, map)?,
            "peb" => self.peb = address(cx, path, key, map)?,
            "peb64" => self.peb64 = address(cx, path, key, map)?,
            "command_line" => self.command_line = string(cx, path, key, map)?,
            "created_at_ftime" => self.created_at_ftime = number(cx, path, key, map)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `process.os`.
#[derive(Debug, Default)]
pub(crate) struct Os {
    pub(crate) major: Num,
    pub(crate) minor: Num,
    pub(crate) build: Num,
}

impl Record for Os {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "major" => self.major = number(cx, path, key, map)?,
            "minor" => self.minor = number(cx, path, key, map)?,
            "build" => self.build = number(cx, path, key, map)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `dumper` (v2).
#[derive(Debug, Default)]
pub(crate) struct Dumper {
    pub(crate) name: Option<String>,
    pub(crate) version: Option<String>,
    pub(crate) captured_utc: Option<String>,
    pub(crate) capture_ms: Num,
    pub(crate) process_suspended: Option<bool>,
}

impl Record for Dumper {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "name" => self.name = string(cx, path, key, map)?,
            "version" => self.version = string(cx, path, key, map)?,
            "captured_utc" => self.captured_utc = string(cx, path, key, map)?,
            "capture_ms" => self.capture_ms = number(cx, path, key, map)?,
            "process_suspended" => self.process_suspended = boolean(cx, path, key, map)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `capture` (v2).
#[derive(Debug, Default)]
pub(crate) struct Capture {
    pub(crate) context_arch: Option<String>,
    pub(crate) generation_id: Option<String>,
    pub(crate) release_state: Option<String>,
    /// `modules`, `regions`, `threads`, `memory`: the producer's own claims.
    pub(crate) claims: Vec<(String, String)>,
}

impl Record for Capture {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "context_arch" => self.context_arch = string(cx, path, key, map)?,
            "generation_id" => self.generation_id = string(cx, path, key, map)?,
            "release_state" => self.release_state = string(cx, path, key, map)?,
            "modules" | "regions" | "threads" | "memory" => {
                if let Some(claim) = string(cx, path, key, map)? {
                    self.claims.push((key.to_string(), claim));
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// Memory captured inside a container file rather than separate region files.
#[derive(Debug, Default)]
pub(crate) struct Memory64Range {
    pub(crate) file: Option<String>,
    pub(crate) base: Num,
    pub(crate) size: Num,
    pub(crate) file_offset: Num,
    pub(crate) holes: Vec<Hole>,
}

impl Record for Memory64Range {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "file" => self.file = string(cx, path, key, map)?,
            "base" => self.base = address(cx, path, key, map)?,
            "size" => self.size = number(cx, path, key, map)?,
            "file_offset" => self.file_offset = number(cx, path, key, map)?,
            "holes" => self.holes = holes(cx, path, key, map)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `main` and `sidecars[]` (v1; the compatibility view in v2).
#[derive(Debug, Default)]
pub(crate) struct V1Module {
    pub(crate) name: Option<String>,
    pub(crate) file: Option<String>,
    pub(crate) bytes: Num,
    pub(crate) status: Option<String>,
    pub(crate) skip_reason: Option<String>,
}

impl Record for V1Module {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "name" => self.name = string(cx, path, key, map)?,
            "file" => self.file = string(cx, path, key, map)?,
            "bytes" => self.bytes = number(cx, path, key, map)?,
            "status" => self.status = string(cx, path, key, map)?,
            "skip_reason" => self.skip_reason = string(cx, path, key, map)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// A hole: `capture_holes[]`, `holes[]`, a segment's `holes[]`.
#[derive(Debug, Default, Clone)]
pub(crate) struct Hole {
    pub(crate) offset: Num,
    pub(crate) size: Num,
}

impl Record for Hole {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "offset" => self.offset = number(cx, path, key, map)?,
            "size" => self.size = number(cx, path, key, map)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

fn holes<'de, A: MapAccess<'de>>(
    cx: &Cx,
    path: &str,
    key: &str,
    map: &mut A,
) -> Result<Vec<Hole>, A::Error> {
    let holes: Vec<Hole> = list(cx, path, key, "holes", MAX_SMALL_LIST, map)?;
    for _ in &holes {
        cx.count_hole()?;
    }
    Ok(holes)
}

/// `synthetic_ranges[]`.
#[derive(Debug, Default, Clone)]
pub(crate) struct Synthetic {
    pub(crate) rva: Num,
    pub(crate) size: Num,
    pub(crate) reason: Option<String>,
}

impl Record for Synthetic {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "rva" => self.rva = number(cx, path, key, map)?,
            "size" => self.size = number(cx, path, key, map)?,
            "reason" => self.reason = string(cx, path, key, map)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `codeview`.
#[derive(Debug, Default, Clone)]
pub(crate) struct Codeview {
    pub(crate) guid: Option<String>,
    pub(crate) age: Num,
    pub(crate) pdb: Option<String>,
}

impl Record for Codeview {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "guid" => self.guid = string(cx, path, key, map)?,
            "age" => self.age = number(cx, path, key, map)?,
            "pdb" => self.pdb = string(cx, path, key, map)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `iat_repair`.
#[derive(Debug, Default, Clone)]
pub(crate) struct IatRepair {
    pub(crate) requested: Option<bool>,
    pub(crate) status: Option<String>,
    pub(crate) resolved: Num,
    pub(crate) unresolved: Num,
    pub(crate) refusal_reason: Option<String>,
}

impl Record for IatRepair {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "requested" => self.requested = boolean(cx, path, key, map)?,
            "status" => self.status = string(cx, path, key, map)?,
            "resolved" => self.resolved = number(cx, path, key, map)?,
            "unresolved" => self.unresolved = number(cx, path, key, map)?,
            "refusal_reason" => self.refusal_reason = string(cx, path, key, map)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `modules[]` (v2).
#[derive(Debug, Default, Clone)]
pub(crate) struct V2Module {
    pub(crate) name: Option<String>,
    pub(crate) base: Num,
    pub(crate) size: Num,
    pub(crate) bitness: Num,
    pub(crate) file: Option<String>,
    pub(crate) capture_file: Option<String>,
    pub(crate) file_role: Option<String>,
    pub(crate) file_size: Num,
    pub(crate) analysis_file: Option<String>,
    pub(crate) layout: Option<String>,
    pub(crate) status: Option<String>,
    pub(crate) skip_reason: Option<String>,
    pub(crate) capture_holes: Vec<Hole>,
    pub(crate) synthetic_ranges: Vec<Synthetic>,
    pub(crate) derived_image_size: Num,
    pub(crate) header_changes: Vec<String>,
    pub(crate) time_date_stamp: Num,
    pub(crate) codeview: Option<Codeview>,
    pub(crate) disk_path: Option<String>,
    pub(crate) sha256: Option<String>,
    pub(crate) preferred_base: Num,
    pub(crate) original_header_size: Num,
    pub(crate) checksum: Num,
    pub(crate) iat_repair: Option<IatRepair>,
    pub(crate) is_kernel: Option<bool>,
}

impl Record for V2Module {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "name" => self.name = string(cx, path, key, map)?,
            "base" => self.base = address(cx, path, key, map)?,
            "size" => self.size = number(cx, path, key, map)?,
            "bitness" => self.bitness = number(cx, path, key, map)?,
            "file" => self.file = string(cx, path, key, map)?,
            "capture_file" => self.capture_file = string(cx, path, key, map)?,
            "file_role" => self.file_role = string(cx, path, key, map)?,
            "file_size" => self.file_size = number(cx, path, key, map)?,
            "analysis_file" => self.analysis_file = string(cx, path, key, map)?,
            "layout" => self.layout = string(cx, path, key, map)?,
            "status" => self.status = string(cx, path, key, map)?,
            "skip_reason" => self.skip_reason = string(cx, path, key, map)?,
            "capture_holes" => self.capture_holes = holes(cx, path, key, map)?,
            "synthetic_ranges" => {
                self.synthetic_ranges =
                    list(cx, path, key, "synthetic ranges", MAX_SMALL_LIST, map)?
            }
            "derived_image_size" => self.derived_image_size = number(cx, path, key, map)?,
            "header_changes" => self.header_changes = strings(cx, path, key, map)?,
            "time_date_stamp" => self.time_date_stamp = address(cx, path, key, map)?,
            "codeview" => self.codeview = object(cx, path, key, map)?,
            "disk_path" => self.disk_path = string(cx, path, key, map)?,
            "sha256" => self.sha256 = string(cx, path, key, map)?,
            "preferred_base" => self.preferred_base = address(cx, path, key, map)?,
            "original_header_size" => self.original_header_size = number(cx, path, key, map)?,
            "checksum" => self.checksum = address(cx, path, key, map)?,
            "iat_repair" => self.iat_repair = object(cx, path, key, map)?,
            "is_kernel" => self.is_kernel = boolean(cx, path, key, map)?,
            "warnings" => {
                let owner = self.name.clone().unwrap_or_else(|| "a module".into());
                warnings(cx, path, key, &owner, map)?
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `module_observations[]` (v2).
#[derive(Debug, Default, Clone)]
pub(crate) struct Observation {
    pub(crate) base: Num,
    pub(crate) size: Num,
    pub(crate) entry_point: Num,
    pub(crate) name: Option<String>,
    pub(crate) path: Option<String>,
    pub(crate) is_kernel: Option<bool>,
}

impl Record for Observation {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "base" => self.base = address(cx, path, key, map)?,
            "size" => self.size = number(cx, path, key, map)?,
            "entry_point" => self.entry_point = address(cx, path, key, map)?,
            "name" => self.name = string(cx, path, key, map)?,
            "path" => self.path = string(cx, path, key, map)?,
            "is_kernel" => self.is_kernel = boolean(cx, path, key, map)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `capture_segments[]`.
#[derive(Debug, Default, Clone)]
pub(crate) struct Segment {
    pub(crate) base: Num,
    pub(crate) size: Num,
    pub(crate) file: Option<String>,
    pub(crate) file_size: Num,
    pub(crate) holes: Vec<Hole>,
    pub(crate) sha256: Option<String>,
}

impl Record for Segment {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "base" => self.base = address(cx, path, key, map)?,
            "size" => self.size = number(cx, path, key, map)?,
            "file" => self.file = string(cx, path, key, map)?,
            "file_size" => self.file_size = number(cx, path, key, map)?,
            "holes" => self.holes = holes(cx, path, key, map)?,
            "sha256" => self.sha256 = string(cx, path, key, map)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// A region: v2 `regions[]` (a memory-map row) or v1
/// `regions_manifest.regions[]` (a captured region).
#[derive(Debug, Default, Clone)]
pub(crate) struct Region {
    pub(crate) base: Num,
    pub(crate) size: Num,
    pub(crate) state: Option<String>,
    pub(crate) kind: Option<String>,
    pub(crate) protect: Num,
    pub(crate) protection: Option<String>,
    pub(crate) allocation_base: Num,
    pub(crate) allocation_protect: Num,
    pub(crate) file: Option<String>,
    pub(crate) file_size: Num,
    pub(crate) holes: Vec<Hole>,
    pub(crate) capture_segments: Vec<Segment>,
    pub(crate) sha256: Option<String>,
    pub(crate) status: Option<String>,
    pub(crate) skip_reason: Option<String>,
    pub(crate) module: Option<String>,
    pub(crate) module_base: Num,
    pub(crate) mapped_file: Option<String>,
    pub(crate) category: Option<String>,
    pub(crate) hints: Vec<String>,
    pub(crate) non_resident_bytes: Num,
}

impl Record for Region {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "base" => self.base = address(cx, path, key, map)?,
            "size" => self.size = number(cx, path, key, map)?,
            "state" => self.state = string(cx, path, key, map)?,
            "type" => self.kind = string(cx, path, key, map)?,
            "protect" => self.protect = address(cx, path, key, map)?,
            "protection" => self.protection = string(cx, path, key, map)?,
            "allocation_base" => self.allocation_base = address(cx, path, key, map)?,
            "allocation_protect" => self.allocation_protect = address(cx, path, key, map)?,
            "file" => self.file = string(cx, path, key, map)?,
            "file_size" => self.file_size = number(cx, path, key, map)?,
            "holes" => self.holes = holes(cx, path, key, map)?,
            "capture_segments" => {
                self.capture_segments =
                    list(cx, path, key, "capture segments", MAX_SMALL_LIST, map)?
            }
            "sha256" => self.sha256 = string(cx, path, key, map)?,
            "status" => self.status = string(cx, path, key, map)?,
            "skip_reason" => self.skip_reason = string(cx, path, key, map)?,
            "module" => self.module = string(cx, path, key, map)?,
            "module_base" => self.module_base = address(cx, path, key, map)?,
            "mapped_file" => self.mapped_file = string(cx, path, key, map)?,
            "category" => self.category = string(cx, path, key, map)?,
            "hints" => self.hints = strings(cx, path, key, map)?,
            "non_resident_bytes" => self.non_resident_bytes = number(cx, path, key, map)?,
            "warnings" => {
                let owner = match &self.base {
                    Some(Ok(base)) => format!("region {base:#x}"),
                    _ => "a region".into(),
                };
                warnings(cx, path, key, &owner, map)?
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `threads[]` (v2).
#[derive(Debug, Default, Clone)]
pub(crate) struct Thread {
    pub(crate) tid: Num,
    pub(crate) teb: Num,
    pub(crate) teb64: Num,
    pub(crate) start_address: Num,
    pub(crate) stack_base: Num,
    pub(crate) stack_limit: Num,
    pub(crate) suspend_count: Num,
    pub(crate) context: Option<Context>,
}

impl Record for Thread {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "tid" => self.tid = number(cx, path, key, map)?,
            "teb" => self.teb = address(cx, path, key, map)?,
            "teb64" => self.teb64 = address(cx, path, key, map)?,
            "start_address" => self.start_address = address(cx, path, key, map)?,
            "stack_base" => self.stack_base = address(cx, path, key, map)?,
            "stack_limit" => self.stack_limit = address(cx, path, key, map)?,
            "suspend_count" => self.suspend_count = number(cx, path, key, map)?,
            "context" => self.context = object(cx, path, key, map)?,
            "warnings" => {
                let owner = match &self.tid {
                    Some(Ok(tid)) => format!("thread {tid}"),
                    _ => "a thread".into(),
                };
                warnings(cx, path, key, &owner, map)?
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `threads[].context`.
#[derive(Debug, Default, Clone)]
pub(crate) struct Context {
    pub(crate) arch: Option<String>,
    pub(crate) source: Option<String>,
    pub(crate) valid_groups: Vec<String>,
    /// Registers by name (`eax`, `rip`, `dr7`, ...).
    pub(crate) registers: Vec<(String, Num)>,
    pub(crate) segs: Option<Segments>,
}

impl Record for Context {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "arch" => self.arch = string(cx, path, key, map)?,
            "source" => self.source = string(cx, path, key, map)?,
            "valid_groups" => self.valid_groups = strings(cx, path, key, map)?,
            "segs" => self.segs = object(cx, path, key, map)?,
            register if super::fields::CONTEXT_REGISTERS.contains(&register) => {
                let value = address(cx, path, key, map)?;
                self.registers.push((register.to_string(), value));
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `threads[].context.segs`.
#[derive(Debug, Default, Clone)]
pub(crate) struct Segments {
    pub(crate) values: Vec<(String, Num)>,
}

impl Record for Segments {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        if super::fields::CONTEXT_SEGMENTS.contains(&key) {
            let value = address(cx, path, key, map)?;
            self.values.push((key.to_string(), value));
            return Ok(true);
        }
        Ok(false)
    }
}

/// `artifacts[]` (v2).
#[derive(Debug, Default, Clone)]
pub(crate) struct Artifact {
    pub(crate) file: Option<String>,
    pub(crate) role: Option<String>,
    pub(crate) file_size: Num,
    pub(crate) generation_id: Option<String>,
    pub(crate) sha256: Option<String>,
}

impl Record for Artifact {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "file" => self.file = string(cx, path, key, map)?,
            "role" => self.role = string(cx, path, key, map)?,
            "file_size" => self.file_size = number(cx, path, key, map)?,
            "generation_id" => self.generation_id = string(cx, path, key, map)?,
            "sha256" => self.sha256 = string(cx, path, key, map)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `regions_manifest.json` (v1).
#[derive(Debug, Default)]
pub(crate) struct RegionsManifest {
    pub(crate) schema_version: Num,
    pub(crate) bitness: Num,
    pub(crate) regions: Vec<Region>,
}

impl Record for RegionsManifest {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        match key {
            "schema_version" => self.schema_version = number(cx, path, key, map)?,
            "bitness" => self.bitness = number(cx, path, key, map)?,
            "regions" => {
                self.regions = list(cx, path, key, "region rows", MAX_DUMP_REGION_ROWS, map)?
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// `{ "capture": { "generation_id": .. } }` and nothing else: a sibling's
/// generation, for the refusal that names it.
#[derive(Debug, Default)]
pub(crate) struct GenerationOnly {
    pub(crate) generation_id: Option<String>,
}

impl Record for GenerationOnly {
    fn field<'de, A: MapAccess<'de>>(
        &mut self,
        key: &str,
        path: &str,
        cx: &Cx,
        map: &mut A,
    ) -> Result<bool, A::Error> {
        if key == "capture" {
            let capture: Option<Capture> = object(cx, path, key, map)?;
            self.generation_id = capture.and_then(|c| c.generation_id);
            return Ok(true);
        }
        // Everything else is skipped without a census: this read is not the
        // folder's.
        map.next_value_seed(super::json::Skip {
            cx,
            path: &join(path, key),
        })?;
        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// Reading a manifest file
// ---------------------------------------------------------------------------

/// Why a manifest was not read.
#[derive(Debug)]
pub(crate) enum ReadFailure {
    /// The file could not be opened or read.
    Unreadable(String),
    /// Larger than the cap: refused before a byte of it is read.
    TooLarge { bytes: u64, limit: u64 },
    /// Not JSON, at a line and column.
    Syntax {
        line: usize,
        column: usize,
        error: String,
    },
    /// The reader's own refusal (shape, duplicate key, ceiling, depth), at
    /// a line and column.
    Structure {
        failure: Failure,
        line: usize,
        column: usize,
    },
}

/// The cap on a manifest's size: [`MAX_DUMP_MANIFEST_BYTES`], lowered for
/// a test through [`set_manifest_limit_for_tests`].
fn manifest_limit() -> u64 {
    #[cfg(test)]
    {
        let lowered = TEST_LIMIT.with(|limit| limit.get());
        if lowered != 0 {
            return lowered;
        }
    }
    MAX_DUMP_MANIFEST_BYTES
}

#[cfg(test)]
thread_local! {
    static TEST_LIMIT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Lower the manifest cap on this thread (0 restores it).
#[cfg(test)]
pub(crate) fn set_manifest_limit_for_tests(limit: u64) {
    TEST_LIMIT.with(|cell| cell.set(limit));
}

/// The manifest is streamed through a buffer of this many bytes.
const READ_BUFFER: usize = 1 << 16;

/// Read the record `T` from `path`: the size checked against the cap
/// before anything is read, a UTF-8 BOM stripped, the bytes streamed.
pub(crate) fn read_file<T: Record>(path: &Path, root: &str, cx: &Cx) -> Result<T, ReadFailure> {
    let limit = manifest_limit();
    let file = std::fs::File::open(path).map_err(|e| ReadFailure::Unreadable(e.to_string()))?;
    let bytes = file
        .metadata()
        .map_err(|e| ReadFailure::Unreadable(e.to_string()))?
        .len();
    if bytes > limit {
        return Err(ReadFailure::TooLarge { bytes, limit });
    }
    // A file that grows past the cap after the check is cut at it, and the
    // cut is a syntax error, never more than the cap in memory.
    let reader = std::io::BufReader::with_capacity(READ_BUFFER, file.take(limit));
    read_from(reader, root, cx)
}

/// [`read_file`] over bytes already in hand (the fuzz target, the tests).
pub(crate) fn read_bytes<T: Record>(bytes: &[u8], root: &str, cx: &Cx) -> Result<T, ReadFailure> {
    let limit = manifest_limit();
    if bytes.len() as u64 > limit {
        return Err(ReadFailure::TooLarge {
            bytes: bytes.len() as u64,
            limit,
        });
    }
    read_from(bytes, root, cx)
}

fn read_from<T: Record, R: Read>(mut reader: R, root: &str, cx: &Cx) -> Result<T, ReadFailure> {
    // The BOM: the first three bytes, given back when they are not one.
    let mut head = [0u8; 3];
    let mut got = 0;
    while got < 3 {
        match reader.read(&mut head[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(ReadFailure::Unreadable(e.to_string())),
        }
    }
    let prefix: &[u8] = if got == 3 && head == [0xEF, 0xBB, 0xBF] {
        &[]
    } else {
        &head[..got]
    };
    let chained = prefix.chain(reader);
    let mut deserializer = serde_json::Deserializer::from_reader(chained);
    let parsed = serde::de::DeserializeSeed::deserialize(
        super::json::Obj::<T>::new(cx, root),
        &mut deserializer,
    )
    .and_then(|value| deserializer.end().map(|()| value));
    match parsed {
        Ok(Some(value)) => Ok(value),
        Ok(None) => Err(ReadFailure::Structure {
            failure: Failure::Shape {
                field: if root.is_empty() {
                    "the manifest".into()
                } else {
                    root.to_string()
                },
                expected: "an object, not null".into(),
            },
            line: 1,
            column: 1,
        }),
        Err(error) => {
            let (line, column) = (error.line(), error.column());
            match cx.take_failure() {
                Some(failure) => Err(ReadFailure::Structure {
                    failure,
                    line,
                    column,
                }),
                None if error.is_io() => Err(ReadFailure::Unreadable(error.to_string())),
                None => Err(ReadFailure::Syntax {
                    line,
                    column,
                    error: error.to_string(),
                }),
            }
        }
    }
}

/// The value of a scalar the census needs nowhere else: kept for the
/// tests of the conversions.
#[cfg(test)]
pub(crate) fn scalar_of(text: &str) -> super::json::Scalar {
    let cx = Cx::default();
    let mut d = serde_json::Deserializer::from_str(text);
    serde::de::DeserializeSeed::deserialize(super::json::ScalarSeed { cx: &cx, path: "x" }, &mut d)
        .unwrap()
}
