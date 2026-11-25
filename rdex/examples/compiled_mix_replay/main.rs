//! Untimed Win64-to-raw replay of the project's eight-byte MSVC probe_mix leaf.
//! The DLL is read as data, never loaded into the host. See docs/EMBEDDING.md.
use anyhow::{Context, Result, ensure};
use rdex::{
    ArgumentType, BudgetResource, EmulatorError, FunctionExecutor, PeExportTarget, PeProcess,
    read_pe_exports,
};
use remu64::{
    Engine, EngineMode, Permission, Register, RunStop, hooks::NoHooks, memory::MemoryTrait,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt::Write as _, fs::File, io::Read as _, path::Path};

const PAGE: usize = 4096;
// ror ecx,25; xor ecx,edx; mov eax,ecx; ret. Reject a different codegen;
// it is not this fixture, even if the export happens to return the same value.
const LEAF: [u8; 8] = [0xc1, 0xc9, 0x19, 0x33, 0xca, 0x8b, 0xc1, 0xc3];
const INPUTS: [(u32, u32); 5] = [
    (0, 0),
    (1, 0),
    (0x80000000, 7),
    (u32::MAX, 0x12345678),
    (0xdeadbeef, 0x55aa55aa),
];
const GPRS: [Register; 16] = {
    use Register::*;
    [
        RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8, R9, R10, R11, R12, R13, R14, R15,
    ]
};
fn digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(s, "{byte:02x}").expect("writing to a String");
    }
    s
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    gprs: [u64; 16],
    rip: u64,
    rflags: u64,
}
impl State {
    fn capture<M: MemoryTrait>(e: &Engine<M>) -> Self {
        Self {
            gprs: GPRS.map(|r| e.reg_read(r)),
            rip: e.reg_read(Register::RIP),
            rflags: e.reg_read(Register::RFLAGS),
        }
    }
    fn apply<M: MemoryTrait>(&self, e: &mut Engine<M>) {
        for (r, v) in GPRS.into_iter().zip(self.gprs) {
            e.reg_write(r, v);
        }
        e.reg_write(Register::RFLAGS, self.rflags);
        e.reg_write(Register::RIP, self.rip);
    }
    fn json(&self) -> Value {
        json!({"rip":self.rip,"rflags":self.rflags,"gprs":self.gprs})
    }
    fn expect_result(&self, before: &State, x: u32, y: u32, until: u64) -> Result<()> {
        let value = x.rotate_left(7) ^ y;
        let mut want = before.gprs;
        want[0] = u64::from(value);
        want[2] = u64::from(value);
        want[7] += 8;
        // XOR defines SF/ZF/PF, clears CF/OF and leaves AF undefined.
        let flags = (before.rflags & !0x8d5)
            | (u64::from(value >> 31) << 7)
            | (u64::from(value == 0) << 6)
            | (u64::from((value as u8).count_ones().is_multiple_of(2)) << 2);
        ensure!(
            self.rip == until && self.gprs == want && self.rflags & !0x10 == flags,
            "wrong architectural result for {x:#x}, {y:#x}: {self:?}"
        );
        Ok(())
    }
}
#[derive(PartialEq, Eq)]
struct Page {
    base: u64,
    rights: u32,
    bytes: Vec<u8>,
}
impl Page {
    fn read<M: MemoryTrait>(e: &Engine<M>, addr: u64) -> Result<Self> {
        let base = addr & !(PAGE as u64 - 1);
        let rights = e.memory.permissions(base)?.bits();
        for i in 1..PAGE {
            ensure!(
                e.memory.permissions(base + i as u64)?.bits() == rights,
                "mixed protection inside replay page"
            );
        }
        let mut bytes = vec![0; PAGE];
        e.memory.read(base, &mut bytes)?;
        Ok(Self {
            base,
            rights,
            bytes,
        })
    }
    fn map<M: MemoryTrait>(&self, e: &mut Engine<M>) -> Result<()> {
        e.memory
            .map(self.base, PAGE, Permission::READ | Permission::WRITE)?;
        e.memory.write(self.base, &self.bytes)?;
        e.memory
            .protect(self.base, PAGE, Permission::from_bits_retain(self.rights))?;
        Ok(())
    }
    fn descriptor(&self, blobs: &mut BTreeMap<String, String>) -> Value {
        let hash = digest(&self.bytes);
        blobs
            .entry(hash.clone())
            .or_insert_with(|| hex(&self.bytes));
        json!({"base":self.base,"permissions":self.rights,"sha256":hash})
    }
}
fn pages<M: MemoryTrait>(e: &Engine<M>, entry: u64, rsp: u64) -> Result<[Page; 2]> {
    Ok([Page::read(e, entry)?, Page::read(e, rsp)?])
}
fn replay(pe: &PeProcess, file_hash: &str) -> Result<Value> {
    ensure!(pe.image().machine() == 0x8664, "fixture is not AMD64");
    let exports = read_pe_exports(pe.image())?;
    let item = exports
        .iter()
        .find(|e| e.names().any(|n| n == "probe_mix"))
        .context("fixture lacks probe_mix")?;
    let PeExportTarget::Address { rva } = item.target else {
        anyhow::bail!("probe_mix is not local")
    };
    let entry = pe.base() + u64::from(rva);
    let mut rows = Vec::new();
    let mut blobs = BTreeMap::new();
    for (x, y) in INPUTS {
        let args = || {
            vec![
                ArgumentType::Integer(x.into()),
                ArgumentType::Integer(y.into()),
            ]
        };
        let mut capture = FunctionExecutor::new(pe)?;
        let until = capture.vm_context.layout.return_sentinel();
        // Enter the *real* ABI marshaller, but stop before retiring even the
        // first instruction. Never resume this failed executor as a fresh call.
        let mut code = [0; LEAF.len()];
        capture.vm_context.engine.memory.read(entry, &mut code)?;
        ensure!(
            code == LEAF,
            "different probe_mix code generation; not comparable"
        );
        capture.vm_context.engine.set_instruction_budget(Some(0))?;
        let err = capture
            .execute_function(entry, args())
            .err()
            .context("zero guest instruction budget unexpectedly returned")?;
        ensure!(
            matches!(
                err.downcast_ref::<EmulatorError>(),
                Some(EmulatorError::BudgetExhausted {
                    resource: BudgetResource::Instructions,
                    limit: 0,
                    spent: 0
                })
            ),
            "unexpected entry stop: {err:#}"
        );
        let e = &capture.vm_context.engine;
        let initial = State::capture(e);
        let rsp = initial.gprs[7];
        ensure!(
            initial.rip == entry
                && initial.gprs[2] == u64::from(x)
                && initial.gprs[3] == u64::from(y)
                && rsp % 16 == 8,
            "not the requested Win64 entry"
        );
        let input = pages(e, entry, rsp)?;
        ensure!(
            input[0].base != input[1].base
                && (entry - input[0].base) as usize <= PAGE - LEAF.len()
                && e.memory.read_u64(rsp)? == until
                && until != 0,
            "unsupported code/stack projection"
        );
        let mut abi = FunctionExecutor::new(pe)?;
        abi.execute_function(entry, args())?;
        let abi_end = State::capture(&abi.vm_context.engine);
        abi_end.expect_result(&initial, x, y, until)?;
        ensure!(
            pages(&abi.vm_context.engine, entry, rsp)? == input,
            "ABI altered a replay page or its permissions"
        );

        let mut raw = Engine::new(EngineMode::Mode64);
        for page in &input {
            page.map(&mut raw)?;
        }
        initial.apply(&mut raw);
        ensure!(
            State::capture(&raw) == initial && pages(&raw, entry, rsp)? == input,
            "raw entry mismatch"
        );
        raw.set_instruction_budget(Some(4))?;
        let stop = raw.emu_start_with_reason(entry, until, 0, 0, &mut NoHooks)?;
        ensure!(
            stop == RunStop::Until && raw.instruction_budget() == Some((4, 4)),
            "raw leaf did not retire four instructions and return"
        );
        let end = State::capture(&raw);
        end.expect_result(&initial, x, y, until)?;
        ensure!(
            pages(&raw, entry, rsp)? == input,
            "raw leaf changed a mapped page"
        );
        rows.push(json!({"args":[x,y],"until":until,"initial":initial.json(),"pages":input.each_ref().map(|p|p.descriptor(&mut blobs)),"abi_end":abi_end.json(),"core_end":end.json(),"raw_retired":4,"stop":"until","both_page_images_and_permissions_unchanged":true}));
    }
    Ok(
        json!({"schema":"rdex.compiled-mix.v1","mode":"functional-only","fixture_sha256":file_hash,"export":"probe_mix","image_base":pe.base(),"rva":rva,"body":hex(&LEAF),"gpr_order":GPRS.map(|r|format!("{r:?}")),"undefined_final_rflags_bits":16,"page_size":PAGE,"blobs":blobs,"rows":rows,"peer":"unmeasured","timing_eligible":false}),
    )
}
fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = args
        .next()
        .context("expected authored probe DLL and its trusted SHA-256")?;
    let pin = args
        .next()
        .context("missing trusted SHA-256")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("invalid digest"))?;
    ensure!(
        args.next().is_none()
            && pin.len() == 64
            && pin
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "expected DLL and lowercase SHA-256"
    );
    const MAX: u64 = 16 << 20;
    let mut bytes = Vec::new();
    File::open(Path::new(&path))?
        .take(MAX + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX && digest(&bytes) == pin,
        "fixture size or trusted identity mismatch"
    );
    let pe = PeProcess::from_bytes("probe_fns.dll", &bytes)?;
    println!("{}", replay(&pe, &pin)?);
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/pe_fixture/mod.rs"]
mod pe_fixture;
#[cfg(test)]
mod tests {
    use super::*;
    use pe_fixture::{Exported, Fixture, RDATA_RVA, Section, TEXT_RVA, build_export_blob};

    fn image(code: &[u8]) -> Result<PeProcess> {
        let exports = build_export_blob(
            RDATA_RVA,
            "mix.dll",
            1,
            &[(Some("probe_mix"), Exported::Rva(TEXT_RVA))],
        );
        PeProcess::from_bytes(
            "mix.dll",
            &Fixture::x64()
                .section(Section::text(code.to_vec()))
                .exports(&exports)
                .build(),
        )
    }

    #[test]
    fn changed_leaf_is_not_admitted_even_when_it_returns() {
        let pe = image(&[0xc3]).unwrap();
        assert_eq!(
            replay(&pe, "test-only").unwrap_err().to_string(),
            "different probe_mix code generation; not comparable"
        );
    }

    #[test]
    fn authored_shape_exercises_the_real_marshaller_and_isolated_core() {
        let j = replay(&image(&LEAF).unwrap(), "test-only").unwrap();
        assert_eq!(j["rows"].as_array().unwrap().len(), 5);
        assert_eq!(j["blobs"].as_object().unwrap().len(), 2);
        assert_eq!(j["rows"][4]["core_end"]["gprs"][0], 0x03752245_u32);
        assert_eq!(j["peer"], "unmeasured");
        assert_eq!(j["timing_eligible"], false);
    }
}
