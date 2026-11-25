use super::pe_fixture::{Fixture, Section, TEXT_RVA};
use rdex::{EmulatorError, FunctionExecutor, PeProcess};
use std::{
    cell::RefCell,
    io::{self, BufWriter, Write},
    rc::Rc,
};

#[derive(Clone, Default)]
struct Log(Rc<RefCell<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, s: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(s);
        Ok(s.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Log {
    fn contents(&self) -> String {
        String::from_utf8(self.0.borrow().clone()).unwrap()
    }
}

fn process() -> PeProcess {
    let image = Fixture::x64()
        .section(Section::text(vec![0xb8, 42, 0, 0, 0, 0xc3]))
        .build();
    PeProcess::from_bytes("trace-output", &image).unwrap()
}

fn call(e: &mut FunctionExecutor<'_>, entry: u64) {
    e.execute_function(entry, vec![]).unwrap();
    assert_eq!(e.get_return_value(), 42);
}

#[test]
fn executor_routes_and_restores_trace_without_changing_mode_or_counter() {
    let pe = process();
    let entry = pe.base() + u64::from(TEXT_RVA);
    let mut e = FunctionExecutor::new(&pe).unwrap();
    let a = Log::default();
    let b = Log::default();
    let original = e.replace_trace_output(Box::new(BufWriter::with_capacity(65536, a.clone())));
    call(&mut e, entry);
    assert_eq!(e.get_instruction_count(), 0);
    e.enable_tracing(true);
    e.enable_full_trace(true);
    call(&mut e, entry);
    assert_eq!(e.get_instruction_count(), 2);

    let mut previous = e.replace_trace_output(Box::new(b.clone()));
    assert!(
        a.contents().is_empty(),
        "replacing the sink must not flush it"
    );
    previous.flush().unwrap();
    let a_before = a.contents();
    assert!(
        a_before.contains("[000001]") && a_before.contains("[000002]") && a_before.contains("R12=")
    );
    assert!(b.contents().is_empty());
    assert_eq!(
        a_before.matches("[TRACE] Executed 2 instructions").count(),
        1
    );
    call(&mut e, entry);
    let b_before = b.contents();
    assert!(
        b_before.contains("[000003]") && b_before.contains("[000004]") && b_before.contains("R12=")
    );
    assert_eq!(a.contents(), a_before);
    assert_eq!(
        b_before.matches("[TRACE] Executed 2 instructions").count(),
        1
    );

    drop(e.replace_trace_output(previous));
    e.reset_for_reuse().unwrap();
    call(&mut e, entry);
    let mut buffered = e.replace_trace_output(original);
    buffered.flush().unwrap();
    assert_eq!(b.contents(), b_before);
    let after = a.contents();
    assert!(
        after.starts_with(&a_before) && after.contains("[000005]") && after.contains("[000006]")
    );
    assert_eq!(e.get_instruction_count(), 6);
    assert_eq!(after.matches("[TRACE] Executed 2 instructions").count(), 2);
}

#[test]
fn executor_reports_trace_write_error_and_reuses_a_working_sink() {
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "test trace pipe closed",
            ))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let pe = process();
    let entry = pe.base() + u64::from(TEXT_RVA);
    let mut e = FunctionExecutor::new(&pe).unwrap();
    let original = e.replace_trace_output(Box::new(Broken));
    e.enable_tracing(true);
    let err = e.execute_function(entry, vec![]).unwrap_err();
    assert!(
        matches!(err.downcast_ref::<EmulatorError>(),Some(EmulatorError::HookError(msg)) if msg.contains("test trace pipe closed")),
        "{err:#}"
    );
    assert_eq!(e.get_instruction_count(), 1);
    // A legacy call footer is part of the same destination. This sink accepts
    // every instruction line and refuses only the completed call's summary.
    struct RefuseSummary;
    impl Write for RefuseSummary {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.windows(7).any(|w| w == b"[TRACE]") {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "summary refused"))
            } else {
                Ok(buf.len())
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    drop(e.replace_trace_output(Box::new(RefuseSummary)));
    e.reset_call_stack();
    let summary_err = e.execute_function(entry, vec![]).unwrap_err();
    assert!(matches!(summary_err.downcast_ref::<EmulatorError>(),
        Some(EmulatorError::HookError(msg)) if msg.contains("summary refused")));
    assert_eq!(e.get_instruction_count(), 3);
    let good = Log::default();
    drop(e.replace_trace_output(Box::new(good.clone())));
    e.reset_call_stack();
    call(&mut e, entry);
    assert!(good.contents().contains("[000004]") && good.contents().contains("[000005]"));
    drop(e.replace_trace_output(original));
}
