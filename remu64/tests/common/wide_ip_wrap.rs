//! Contract witness for sequential IP wrapping inside a large logical page.
//! The instruction data is local, synthetic MOV-immediate.
use remu64::memory::{MemoryRegionMut, MemoryRegionRef, MemoryTrait};
use remu64::{EmulatorError, Engine, EngineMode, HookManager, Permission, Register, Result};

const PAGE: u64 = 4096;
const WIDE16: u64 = 1 << 17;
const WIDE32: u64 = 1 << 33;

struct Bytes {
    ip: u64,
    imm: &'static [u8],
    alternate: &'static [u8],
}
fn fixed_view() -> EmulatorError {
    EmulatorError::InvalidArgument("fixed synthetic bytes".into())
}
impl<const PS: u64> MemoryTrait<PS> for Bytes {
    fn find_region(&self, _: u64) -> Option<MemoryRegionRef<'_>> {
        None
    }
    fn find_region_mut(&mut self, _: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }
    fn permissions(&self, _: u64) -> Result<Permission> {
        Ok(Permission::READ | Permission::EXEC)
    }
    fn read(&self, at: u64, buf: &mut [u8]) -> Result<()> {
        for (i, dst) in buf.iter_mut().enumerate() {
            let p = at + i as u64;
            *dst = if p == self.ip {
                0xb8 // MOV AX/EAX, imm
            } else if p < self.imm.len() as u64 {
                self.imm[p as usize]
            } else if let Some(i) = p.checked_sub(self.ip + 1)
                && i < self.alternate.len() as u64
            {
                self.alternate[i as usize]
            } else {
                0x90
            };
        }
        Ok(())
    }
    fn map(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        Err(fixed_view())
    }
    fn unmap(&mut self, _: u64, _: usize) -> Result<()> {
        Err(fixed_view())
    }
    fn protect(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        Err(fixed_view())
    }
}

#[derive(Default)]
struct Trace(Vec<(u64, usize)>);
impl<const PS: u64> HookManager<Bytes, PS> for Trace {
    fn on_fetch(&mut self, _: &mut Engine<Bytes, PS>, at: u64, size: usize) -> Result<()> {
        self.0.push((at, size));
        Ok(())
    }
}

fn run<const PS: u64>(mode: EngineMode, ip: u64, imm: &'static [u8], tail: &'static [u8]) {
    let m = Bytes {
        ip,
        imm,
        alternate: tail,
    };
    let mut e = Engine::<Bytes, PS>::new_memory(mode, m);
    let mut trace = Trace::default();
    e.emu_start_with_hooks(ip, 0, 0, 1, &mut trace).unwrap();
    let want = imm
        .iter()
        .enumerate()
        .fold(0, |acc, (i, b)| acc | (u64::from(*b) << (8 * i)));
    let actual = (
        e.reg_read(Register::EAX),
        e.reg_read(Register::RIP),
        trace.0.as_slice(),
    );
    assert_eq!(
        actual,
        (want, imm.len() as u64, &[(ip, 1), (0, 16)][..]),
        "wide-page IP wrap must select the low bytes; mode={mode:?}, page={PS:#x}"
    );
}

#[test]
fn ordinary_page_mode16_control() {
    run::<PAGE>(EngineMode::Mode16, 0xffff, &[42, 0], &[0x34, 0x12]);
}

#[test]
fn mode16_uses_low_bytes_with_a_large_page() {
    run::<WIDE16>(EngineMode::Mode16, 0xffff, &[42, 0], &[0x34, 0x12]);
}

#[test]
fn mode16_keeps_the_host_start_before_wrapping_with_a_large_page() {
    run::<WIDE16>(EngineMode::Mode16, 0x2ffff, &[42, 0], &[0x34, 0x12]);
}

#[test]
fn mode32_uses_low_bytes_with_a_large_page() {
    run::<WIDE32>(
        EngineMode::Mode32,
        0xffff_ffff,
        &[42, 1, 0, 0],
        &[3, 4, 5, 6],
    );
}
