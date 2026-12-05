//! Functions of Windows that call functions of the program before they return.
//!
//! The program's function runs as any other code does, so it can wait, stop the run and be
//! saved. It returns to a place of its own, and then Windows' function is asked again, with
//! what was returned.

use remu64::memory::MemoryTrait;
use remu64::{Register, Result};

use super::super::exceptions::prepare_win32_nested_frame;
use super::super::{Answer, ApiCall, GuestEngine, WindowsEnvironment};
use super::windows::Plan;
use super::world_of;

/// Where the program's functions return to.
pub(in crate::winapi) const RETURN: &str = "<back in Windows>";

#[derive(Clone)]
struct Asked {
    function: u64,
    arguments: [u64; 4],
    plan: Plan,
}

#[derive(Clone)]
struct Going {
    /// The thread block of who called.
    teb: u64,
    /// Where the stack is after the return.
    back: u64,
    answer: Answer,
    registers: [u64; 16],
    plan: Plan,
}

#[derive(Clone, Default)]
pub(crate) struct BackCalls {
    asked: Option<Asked>,
    going: Vec<Going>,
    returned: Option<(Plan, u64)>,
}

impl BackCalls {
    pub fn has_asked(&self) -> bool {
        self.asked.is_some()
    }

    /// The calls that are not over are not in the next run's list.
    #[cfg(feature = "emulate")]
    pub fn forget_calls(&mut self) {
        for going in &mut self.going {
            going.answer.index = None;
        }
    }
}

impl ApiCall<'_> {
    /// Call a function of the program. This call is asked again after it; what it returns
    /// now is not used.
    pub(super) fn call_back(
        &mut self,
        function: u64,
        arguments: [u64; 4],
        plan: Plan,
    ) -> Result<u64> {
        world_of(self).back_calls.asked = Some(Asked {
            function,
            arguments,
            plan,
        });
        Ok(0)
    }

    /// What a function of the program returned, and what was planned.
    pub(super) fn called_back(&mut self) -> Option<(Plan, u64)> {
        world_of(self).back_calls.returned.take()
    }
}

impl WindowsEnvironment {
    /// Go to the function that was asked for.
    pub(in crate::winapi) fn begin_call_back(
        &mut self,
        engine: &mut GuestEngine,
        answer: Answer,
    ) -> Result<()> {
        let to = self.state.trampolines.reserve(RETURN, None)?;
        let teb = self.state.teb;
        let world = self.state.run_records.world.as_mut().expect("it asked");
        let calls = &mut world.back_calls;
        let asked = calls.asked.take().expect("it asked");
        let entry = answer.trap.entry_rsp;
        let registers = engine.cpu.regs;
        let back = if self.state.teb_layout.pointer_bytes() == 4 {
            let what = "a function of the program";
            let sp = prepare_win32_nested_frame(engine, entry, to as u32, &asked.arguments, what)?;
            engine.try_reg_write(Register::RSP, sp)?;
            sp + 4
        } else {
            let sp = (entry.wrapping_sub(0x20) & !0xf).wrapping_sub(8);
            engine.memory.write_u64(sp, to)?;
            let places = [Register::RCX, Register::RDX, Register::R8, Register::R9];
            for (place, value) in places.into_iter().zip(asked.arguments) {
                engine.try_reg_write(place, value)?;
            }
            engine.try_reg_write(Register::RSP, sp)?;
            sp + 8
        };
        engine.try_reg_write(Register::RIP, asked.function)?;
        // What is further down the stack was left without a return.
        calls
            .going
            .retain(|own| own.teb != teb || own.answer.trap.entry_rsp > entry);
        calls.going.push(Going {
            teb,
            back,
            answer,
            registers,
            plan: asked.plan,
        });
        Ok(())
    }

    /// A function of the program returned: the call to ask again.
    pub(in crate::winapi) fn end_call_back(&mut self, engine: &mut GuestEngine) -> Result<Answer> {
        let sp = engine.try_reg_read(Register::RSP)?;
        let value = engine.try_reg_read(Register::RAX)?;
        let teb = self.state.teb;
        // A function of 32 bits removes its arguments, or does not.
        let most = if self.state.teb_layout.pointer_bytes() == 4 {
            16
        } else {
            0
        };
        let world = self.state.run_records.world.as_mut();
        let calls = world.map(|world| &mut world.back_calls);
        let found = calls.and_then(|calls| {
            let own = |own: &Going| own.teb == teb && (own.back..=own.back + most).contains(&sp);
            let at = calls.going.iter().rposition(own)?;
            let going = calls.going.remove(at);
            calls.returned = Some((going.plan, value));
            Some((going.answer, going.registers))
        });
        let Some((answer, registers)) = found else {
            return Err(remu64::EmulatorError::HookError(format!(
                "a function returned to Windows, which did not call it (the stack is at {sp:#x})"
            )));
        };
        engine.cpu.regs = registers;
        Ok(answer)
    }
}
