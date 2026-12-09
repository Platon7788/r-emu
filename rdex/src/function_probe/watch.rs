//! What single steps of an `rdex::emulate` run read and changed. It only
//! watches: a run does the same with it and without it.

use crate::winapi::probe_trail::Writer;
use iced_x86::{Instruction, InstructionInfoFactory, OpAccess, Register as Iced};
use remu64::{AccessDirection, CpuState, MemoryAccess};
use std::collections::{BTreeSet, HashMap};
use std::ops::Range;

/// A register, whole.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Reg {
    /// A general register by number: `rax` 0, `rcx` 1, `rdx` 2, `rbx` 3, `rsp`
    /// 4, `rbp` 5, `rsi` 6, `rdi` 7, `r8` 8, …
    General(u8),
    /// A YMM register, its XMM half included.
    Vector(u8),
    /// An x87 register by its place, not by its distance from the top: `ST(i)`
    /// is register `(top + i) % 8`, and bits 11–13 of the status word hold `top`.
    X87(u8),
    /// RFLAGS.
    Flags,
    /// The SSE control and status register.
    Mxcsr,
    /// The x87 control word.
    X87Control,
    /// The x87 status word.
    X87Status,
    /// The x87 tag word.
    X87Tags,
}

/// What a register held.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterValue {
    /// The register.
    pub register: Reg,
    /// Its value; of a YMM register the lower half.
    pub value: u128,
    /// The upper half of a YMM register; 0 for any other.
    pub high: u128,
}

/// One executed instruction.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepRecord {
    /// The step's number, the first being 1. The same call gives the same
    /// numbers in every run.
    pub step: u64,
    /// The instruction's address.
    pub va: u64,
    /// Its length in bytes.
    pub length: u8,
    /// The registers it read, as they were before it. A register it wrote only
    /// in part is among them, since the rest of it stayed.
    pub inputs: Vec<RegisterValue>,
    /// The registers whose value it changed, as they were after it. Empty when
    /// it did not complete.
    pub changed: Vec<RegisterValue>,
    /// Its memory reads and writes, in order.
    pub accesses: Vec<MemoryAccess>,
    /// Accesses a limit cut off.
    pub accesses_cut: u64,
    /// `false` when it raised an exception or the run ended inside it.
    pub completed: bool,
}

/// What a listed step costs beyond its accesses, and an access beyond its bytes.
const RECORD_COST: usize = 1024;
const ACCESS_COST: usize = 64;

/// The registers [`Reg`] can name.
fn registers() -> impl Iterator<Item = Reg> {
    (0..16)
        .map(Reg::General)
        .chain((0..16).map(Reg::Vector))
        .chain((0..8).map(Reg::X87))
        .chain([
            Reg::Flags,
            Reg::Mxcsr,
            Reg::X87Control,
            Reg::X87Status,
            Reg::X87Tags,
        ])
}

fn value_of(cpu: &CpuState, register: Reg) -> RegisterValue {
    let mut high = 0;
    let value = match register {
        Reg::General(n) => cpu.regs[usize::from(n)].into(),
        Reg::Vector(n) => {
            let [low, upper] = cpu.ymm_regs[usize::from(n)];
            high = upper;
            low
        }
        Reg::X87(n) => {
            let value = cpu.fpu.st_regs[usize::from(n)];
            u128::from(value.sign_exponent) << 64 | u128::from(value.significand)
        }
        Reg::Flags => cpu.rflags.bits().into(),
        Reg::Mxcsr => cpu.mxcsr.into(),
        Reg::X87Control => cpu.fpu.control_word.into(),
        Reg::X87Status => cpu.fpu.status_word_with_top().into(),
        Reg::X87Tags => cpu.fpu.tag_word.into(),
    };
    RegisterValue {
        register,
        value,
        high,
    }
}

/// The whole register `register` is a part of, for one [`Reg`] can name.
fn whole(register: Iced, top: u8) -> Option<Reg> {
    if register.is_gpr() {
        Some(Reg::General(register.full_register().number() as u8))
    } else if register.is_vector_register() {
        Some(Reg::Vector(register.number() as u8))
    } else if register.is_st() {
        Some(Reg::X87((top + register.number() as u8) % 8))
    } else {
        None
    }
}

/// The registers `instruction` reads and the ones it writes.
fn used(
    factory: &mut InstructionInfoFactory,
    instruction: &Instruction,
    cpu: &CpuState,
) -> (BTreeSet<Reg>, BTreeSet<Reg>) {
    let (mut read, mut written) = (BTreeSet::new(), BTreeSet::new());
    for used in factory.info(instruction).used_registers() {
        let Some(register) = whole(used.register(), cpu.fpu.top) else {
            continue;
        };
        let (reads, writes) = match used.access() {
            OpAccess::Read | OpAccess::CondRead => (true, false),
            OpAccess::Write => {
                // A 32-bit write clears the upper half; a smaller one leaves it.
                let part = used.register().is_gpr() && used.register().size() < 4;
                (part, true)
            }
            OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite => (true, true),
            _ => (false, false),
        };
        if reads {
            read.insert(register);
        }
        if writes {
            written.insert(register);
        }
    }
    if instruction.rflags_read() != 0 {
        read.insert(Reg::Flags);
    }
    if instruction.rflags_modified() != 0 {
        written.insert(Reg::Flags);
    }
    (read, written)
}

/// Which steps to list.
pub(crate) enum Pick {
    None,
    /// Steps at these addresses, after `skip` of them, at most `max`.
    Addresses {
        range: Range<u64>,
        skip: u64,
        max: usize,
    },
    /// These steps, each with one element of its accesses.
    Steps(BTreeSet<(u64, u64)>),
    /// None, but the last one that wrote this register.
    Register(Reg),
}

struct Open {
    step: u64,
    /// `None` for the API layer's own step.
    instruction: Option<Instruction>,
    before: Box<CpuState>,
    accesses: Vec<(u64, MemoryAccess)>,
    cut: u64,
}

pub(crate) struct Watch {
    pick: Pick,
    factory: InstructionInfoFactory,
    open: Option<Open>,
    /// The element of a REP instruction in progress.
    element: u64,
    room: usize,
    pub records: Vec<StepRecord>,
    /// Steps a limit cut off.
    pub cut: u64,
    /// The last writer of [`Pick::Register`].
    pub register: Option<Writer>,
    /// How often each address was executed: what `recent` has not yet
    /// given back. Read through [`take_executed`](Self::take_executed) only.
    executed: HashMap<u64, u64>,
    /// The counts of recently executed addresses, in front of `executed`.
    recent: Recent,
}

/// Slots of [`Recent`]: a loop of up to a few hundred instructions stays in it.
const RECENT: usize = 256;

/// A direct-mapped cache of `(address, count)` in front of the executed map:
/// a step adds one to its slot, and only an address that takes another's
/// slot moves that one's count into the map. The map keeps its SipHash, so a
/// guest choosing addresses that collide costs a map insert per step, as it
/// did before the cache, and never more.
struct Recent {
    ips: Box<[u64; RECENT]>,
    /// Zero is an empty slot.
    counts: Box<[u64; RECENT]>,
}

impl Recent {
    fn new() -> Self {
        Self {
            ips: Box::new([0; RECENT]),
            counts: Box::new([0; RECENT]),
        }
    }

    #[inline]
    fn count(&mut self, ip: u64, executed: &mut HashMap<u64, u64>) {
        let slot = ((ip ^ (ip >> 8)) as usize) & (RECENT - 1);
        let count = &mut self.counts[slot];
        if *count != 0 && self.ips[slot] == ip {
            *count += 1;
            return;
        }
        if *count != 0 {
            *executed.entry(self.ips[slot]).or_default() += *count;
        }
        self.ips[slot] = ip;
        *count = 1;
    }

    fn flush(&mut self, executed: &mut HashMap<u64, u64>) {
        for (ip, count) in self.ips.iter().zip(self.counts.iter_mut()) {
            if *count != 0 {
                *executed.entry(*ip).or_default() += *count;
                *count = 0;
            }
        }
    }
}

impl Watch {
    pub fn new(pick: Pick, room: usize) -> Self {
        Self {
            pick,
            factory: InstructionInfoFactory::new(),
            open: None,
            element: 0,
            room,
            records: Vec::new(),
            cut: 0,
            register: None,
            executed: HashMap::new(),
            recent: Recent::new(),
        }
    }

    /// How often each address was executed, every count in; leaves it empty.
    pub fn take_executed(&mut self) -> HashMap<u64, u64> {
        self.recent.flush(&mut self.executed);
        std::mem::take(&mut self.executed)
    }

    pub fn element(&self) -> u64 {
        self.element
    }

    /// `step` is about to run; `None` is a step of the API layer.
    pub fn begin(&mut self, step: u64, cpu: &CpuState, instruction: Option<&Instruction>) {
        self.element = 0;
        if let Some(instruction) = instruction {
            self.recent.count(instruction.ip(), &mut self.executed);
        }
        let picked = match (&mut self.pick, instruction) {
            (Pick::None, _) | (Pick::Addresses { .. } | Pick::Steps(_), None) => false,
            (Pick::Register(_), _) => true,
            (Pick::Steps(steps), Some(_)) => {
                steps.range((step, 0)..=(step, u64::MAX)).next().is_some()
            }
            (Pick::Addresses { range, skip, max }, Some(instruction)) => {
                if !range.contains(&instruction.ip()) {
                    false
                } else if *skip > 0 {
                    *skip -= 1;
                    false
                } else if self.records.len() < *max && self.room >= RECORD_COST {
                    self.room -= RECORD_COST;
                    true
                } else {
                    self.cut += 1;
                    false
                }
            }
        };
        if picked {
            self.open = Some(Open {
                step,
                instruction: instruction.copied(),
                before: Box::new(cpu.clone()),
                accesses: Vec::new(),
                cut: 0,
            });
        }
    }

    pub fn access(&mut self, direction: AccessDirection, address: u64, data: &[u8]) {
        let Some(open) = &mut self.open else { return };
        match &self.pick {
            Pick::Steps(steps) if steps.contains(&(open.step, self.element)) => {}
            Pick::Addresses { .. } => {
                let Some(room) = self.room.checked_sub(ACCESS_COST + data.len()) else {
                    open.cut += 1;
                    return;
                };
                self.room = room;
            }
            _ => return,
        }
        let access = MemoryAccess {
            direction,
            address,
            data: data.to_vec(),
        };
        open.accesses.push((self.element, access));
    }

    /// One element of a REP instruction is done.
    pub fn retired(&mut self) {
        self.element += 1;
    }

    /// The step in progress is over.
    pub fn end(&mut self, cpu: &CpuState, completed: bool) {
        let Some(open) = self.open.take() else { return };
        let uses = open
            .instruction
            .map(|i| used(&mut self.factory, &i, &open.before));
        if let Pick::Register(register) = self.pick {
            let wrote = uses.is_some_and(|(_, written)| completed && written.contains(&register));
            if wrote || value_of(&open.before, register) != value_of(cpu, register) {
                self.register = Some(Writer {
                    step: open.step,
                    element: self.element.saturating_sub(1),
                    api: !completed || open.instruction.is_none(),
                });
            }
            return;
        }
        let (Some(instruction), Some((read, _))) = (open.instruction, uses) else {
            return;
        };
        let record = StepRecord {
            step: open.step,
            va: instruction.ip(),
            length: instruction.len() as u8,
            inputs: read.iter().map(|&r| value_of(&open.before, r)).collect(),
            changed: registers()
                .filter(|_| completed)
                .map(|r| value_of(cpu, r))
                .filter(|now| *now != value_of(&open.before, now.register))
                .collect(),
            accesses: Vec::new(),
            accesses_cut: open.cut,
            completed,
        };
        let Pick::Steps(steps) = &self.pick else {
            let accesses = open.accesses.into_iter().map(|(_, access)| access);
            self.records.push(StepRecord {
                accesses: accesses.collect(),
                ..record
            });
            return;
        };
        let mut accesses = open.accesses.into_iter().peekable();
        for &(_, element) in steps.range((open.step, 0)..=(open.step, u64::MAX)) {
            let mut record = record.clone();
            while let Some((_, access)) = accesses.next_if(|(of, _)| *of == element) {
                record.accesses.push(access);
            }
            self.records.push(record);
        }
    }
}

#[cfg(test)]
mod recent_tests {
    use super::*;

    /// The cache and a plain map count the same, for a loop, for addresses
    /// that share a slot and take it from each other on every step, and for a
    /// pseudo-random walk; and `take_executed` empties both.
    #[test]
    fn the_recent_cache_counts_what_a_plain_map_counts() {
        let slot_mates: Vec<u64> = (0..4).map(|n| 0x40_1000 + n * 0x1_0000).collect();
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut random = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            0x40_0000 + (state % 0x3000)
        };
        let walks: Vec<Vec<u64>> = vec![
            (0..10_000).map(|n| 0x40_1000 + (n % 7) * 3).collect(),
            (0..10_000)
                .map(|n| slot_mates[n % slot_mates.len()])
                .collect(),
            (0..50_000).map(|_| random()).collect(),
        ];
        for walk in walks {
            let mut recent = Recent::new();
            let mut executed = HashMap::new();
            let mut plain: HashMap<u64, u64> = HashMap::new();
            for &ip in &walk {
                recent.count(ip, &mut executed);
                *plain.entry(ip).or_default() += 1;
            }
            recent.flush(&mut executed);
            assert_eq!(executed, plain);
            recent.flush(&mut executed);
            assert_eq!(executed, plain, "a second flush adds nothing");
        }
        // The slot mates really share a slot.
        let slot = |ip: u64| ((ip ^ (ip >> 8)) as usize) & (RECENT - 1);
        assert!(slot_mates.iter().all(|&ip| slot(ip) == slot(slot_mates[0])));
    }

    #[test]
    fn take_executed_gives_every_count_and_leaves_none() {
        let mut watch = Watch::new(Pick::None, 0);
        for ip in [0x1000u64, 0x1002, 0x1000] {
            watch.recent.count(ip, &mut watch.executed);
        }
        let taken = watch.take_executed();
        assert_eq!(taken, HashMap::from([(0x1000, 2), (0x1002, 1)]));
        assert!(watch.take_executed().is_empty());
    }
}
