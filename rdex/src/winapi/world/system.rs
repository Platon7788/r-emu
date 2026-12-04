//! Windows' own libraries in a simulated world: a program can read them as it would
//! on Windows, and rdex answers the calls of their functions.

use std::collections::BTreeMap;
use std::sync::Arc;

use remu64::Result;
use remu64::cpu::Register;
use remu64::memory::MemoryTrait;

use super::libraries::Library;
use super::{Record, WorldState, allocate, place};
use crate::pe_exports::PeExportTarget;
use crate::winapi::{GuestEngine, WinEnvState, WindowsEnvironment};

/// What the functions at these addresses are called, and whose they are.
#[derive(Clone, Default)]
pub(crate) struct System {
    /// The first address of these libraries, and the one after the last.
    range: (u64, u64),
    functions: Arc<BTreeMap<u64, (Arc<str>, String)>>,
    /// The system calls of `ntdll.dll`, by number.
    services: Arc<BTreeMap<u32, String>>,
}

/// How `ntdll.dll` makes a system call: `mov r10, rcx`, `mov eax, number`.
const SERVICE: [u8; 4] = [0x4c, 0x8b, 0xd1, 0xb8];

impl System {
    pub(super) fn new(engine: &GuestEngine, state: &WinEnvState, libraries: &[Library]) -> Self {
        let (mut functions, mut services) = (BTreeMap::new(), BTreeMap::new());
        let mut range = (u64::MAX, 0);
        let answered = |name: &str| {
            let at = state.trampolines.address_of(name);
            at.is_some_and(|at| matches!(state.trampolines.abi_at(at), Ok(Some(_))))
        };
        for library in libraries.iter().filter(|library| library.system) {
            let base = library.image.base();
            let name = Arc::<str>::from(&*library.name);
            range.0 = range.0.min(base);
            range.1 = range.1.max(base + library.image.size_of_image());
            for (symbol, target) in &library.exports {
                let PeExportTarget::Address { rva } = target else {
                    continue;
                };
                let at = base + u64::from(*rva);
                let mut code = [0; 8];
                if symbol.starts_with("Nt")
                    && engine.memory.read(at, &mut code).is_ok()
                    && let Some([a, b, c, d]) = code.strip_prefix(&SERVICE)
                {
                    let number = u32::from_le_bytes([*a, *b, *c, *d]);
                    services.insert(number, symbol.clone());
                }
                // One address can have many names: the best is one rdex answers, and
                // the worst a number, which comes first.
                let known = functions.get(&at);
                if known.is_none_or(|(_, old): &(_, String)| old.starts_with('#') || !answered(old))
                {
                    functions.insert(at, (Arc::clone(&name), symbol.clone()));
                }
            }
        }
        Self {
            range,
            functions: Arc::new(functions),
            services: Arc::new(services),
        }
    }

    /// The function at `address`.
    pub fn name_of(&self, address: u64) -> Option<String> {
        self.functions.get(&address).map(|(_, name)| name.clone())
    }

    /// Every function: its library, its name and its address.
    #[cfg(feature = "emulate")]
    pub fn functions(&self) -> impl Iterator<Item = (&str, &str, u64)> {
        let functions = self.functions.iter();
        functions.map(|(at, (library, name))| (&**library, &**name, *at))
    }
}

impl WindowsEnvironment {
    /// The instruction at `address` is the first of a function of Windows' own: go to
    /// what answers it instead.
    pub(in crate::winapi) fn enters_system(
        &mut self,
        engine: &mut GuestEngine,
        address: u64,
    ) -> Result<bool> {
        let records = &self.state.run_records;
        let system = records.world.as_ref().map(|world| &world.system);
        let Some(system) = system.filter(|own| own.range.0 <= address && address < own.range.1)
        else {
            return Ok(false);
        };
        let Some((library, name)) = system.functions.get(&address).cloned() else {
            return Ok(false);
        };
        let name = match name.strip_prefix('#') {
            Some(_) => format!("{library}{name}"),
            None => name,
        };
        let answer = self.go_to(engine, &name, &library)?;
        self.state.run_records.redirected = Some(answer);
        Ok(true)
    }

    /// Go to what answers this function.
    fn go_to(&mut self, engine: &mut GuestEngine, name: &str, library: &str) -> Result<u64> {
        let answer = self.state.trampolines.reserve(name, None)?;
        self.state.run_records.bind_library(answer, library);
        engine.try_reg_write(Register::RIP, answer)?;
        Ok(answer)
    }

    /// The program made system call `number` itself, and returns right after it:
    /// the function of `ntdll.dll` that makes it answers.
    pub(in crate::winapi) fn enters_service(
        &mut self,
        engine: &mut GuestEngine,
        number: u64,
    ) -> Result<bool> {
        const RET: u8 = 0xc3;
        let world = self.state.run_records.world.as_ref();
        let services = world.map(|world| Arc::clone(&world.system.services));
        let number = u32::try_from(number).ok();
        let name = number.and_then(|number| services.as_ref()?.get(&number));
        let next = engine.try_reg_read(Register::RIP)?;
        let Some(name) = name.filter(|_| engine.memory.read_u8(next).is_ok_and(|b| b == RET))
        else {
            return Ok(false);
        };
        let first = engine.try_reg_read(Register::R10)?;
        engine.try_reg_write(Register::RCX, first)?;
        self.go_to(engine, name, "ntdll.dll")?;
        Ok(true)
    }
}

/// One module of the loader's lists.
struct Module {
    base: u64,
    name: String,
    path: String,
}

/// Write the loader's lists, which a program finds through its PEB.
pub(super) fn tell_loader(
    engine: &mut GuestEngine,
    state: &mut WinEnvState,
    world: &WorldState,
    peb: u64,
    program: &str,
    libraries: &[(String, u64)],
) -> Result<()> {
    let layout = state.teb_layout;
    let wide = layout.pointer_bytes() == 8;
    let own = state
        .modules
        .first()
        .map_or(0, |module| module.base_address);
    let mut modules = vec![Module {
        base: own,
        name: program.rsplit('\\').next().unwrap_or_default().into(),
        path: program.into(),
    }];
    // These three are loaded first, whatever the program asks for.
    let first = ["ntdll.dll", "kernel32.dll", "kernelbase.dll"];
    let place_of = |name: &str| first.iter().position(|own| *own == name);
    let mut sorted = libraries.to_vec();
    sorted.sort_by_key(|(name, base)| (place_of(name).unwrap_or(first.len()), *base));
    modules.extend(sorted.into_iter().map(|(name, base)| {
        let name = match &*name {
            "kernel32.dll" => "KERNEL32.DLL".into(),
            "kernelbase.dll" => "KERNELBASE.dll".into(),
            _ => name,
        };
        let system = world.system.range.0 <= base && base < world.system.range.1;
        let folder = if system {
            "C:\\Windows\\System32\\"
        } else {
            "C:\\"
        };
        Module {
            base,
            path: format!("{folder}{name}"),
            name,
        }
    }));

    let pointer = layout.pointer_bytes();
    let heads = allocate(engine, state, 0x60)?;
    // Where the three lists start.
    let list = |n: u64| heads + if wide { 0x10 } else { 0x0c } + 2 * n * pointer;
    let entries = modules.iter().map(|_| allocate(engine, state, 0x140));
    let entries = entries.collect::<Result<Vec<_>>>()?;
    // KernelBase starts before kernel32, and the program is not started by the loader.
    let mut started = entries[1..].to_vec();
    let of = |name| modules.iter().position(|own| own.name == name);
    if let (Some(a), Some(b)) = (of("KERNEL32.DLL"), of("KERNELBASE.dll")) {
        started.swap(a - 1, b - 1);
    }
    let mut links = BTreeMap::new();
    for (n, order) in [&entries, &entries, &started].into_iter().enumerate() {
        let n = n as u64;
        let nodes = order.iter().map(|entry| entry + 2 * n * pointer);
        let ring = Vec::from_iter(std::iter::once(list(n)).chain(nodes));
        for (at, node) in ring.iter().enumerate() {
            let next = ring[(at + 1) % ring.len()];
            let before = ring[(at + ring.len() - 1) % ring.len()];
            links.insert(*node, [next, before]);
        }
    }

    let mut record = Record::new(&layout);
    record.numbers(&[if wide { 0x58 } else { 0x30 }, 1]);
    record.pointers(&[0]);
    for n in 0..3 {
        record.pointers(&links[&list(n)]);
    }
    engine.memory.write(heads, &record.bytes)?;
    for (module, entry) in modules.iter().zip(&entries) {
        let header = module.base + u64::from(engine.memory.read_u32(module.base + 0x3c)?);
        let start = engine.memory.read_u32(header + 0x28)?;
        let size = engine.memory.read_u32(header + 0x50)?;
        let stamp = engine.memory.read_u32(header + 8)?;
        let mut record = Record::new(&layout);
        for n in 0..3 {
            let alone = [0, 0];
            record.pointers(links.get(&(entry + 2 * n * pointer)).unwrap_or(&alone));
        }
        let start = if start == 0 {
            0
        } else {
            module.base + u64::from(start)
        };
        record.pointers(&[module.base, start]);
        record.numbers(&[size]);
        for text in [&module.path, &module.name] {
            let at = place(engine, state, &format!("{text}\0"), true)?;
            record.text(at, text);
        }
        // An image whose start function was called, and which stays.
        let flags = if module.base == own { 0x4004 } else { 0x8_4004 };
        record.numbers(&[flags, 0xffff]);
        record.pointers(&[]);
        let hashed = entry + record.bytes.len() as u64;
        record.pointers(&[hashed, hashed]);
        record.numbers(&[stamp]);
        engine.memory.write(*entry, &record.bytes)?;
    }
    let field = if wide { 0x18 } else { 0x0c };
    crate::winapi::teb::write_pointer(engine, &layout, peb + field, heads)
}
