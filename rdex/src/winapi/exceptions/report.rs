//! Per-walk evidence. The public raw frame and legacy error remain constructible.
use super::{Dispatch, Frame, RunError, UnhandledException};
use std::fmt::{self, Write as _};

/// One frame and the evidence collected for that position in this walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReportedFrame<'a> {
    /// Original, source-compatible frame fields.
    pub frame: &'a Frame,
    /// Volatile register number when the establisher value was taken from the
    /// context rather than recovered. None means no such read was recorded.
    pub establisher_read: Option<u8>,
}

impl fmt::Display for ReportedFrame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.frame.fmt_with_origin(f, self.establisher_read)
    }
}

// Positional, not keyed by PC: a recursive walk can visit the same PC twice.
// Empty walks and walks without a volatile read allocate no evidence storage.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct FrameOrigins(Vec<(usize, u8)>);

impl FrameOrigins {
    pub(super) fn record(&mut self, index: usize, register: Option<u8>) {
        if let Some(register) = register {
            debug_assert!(self.0.last().is_none_or(|&(previous, _)| previous < index));
            self.0.push((index, register));
        }
    }
}

// An anyhow error supports the historical owned downcast. On the uncommon
// marked path keep a snapshot of its frame sequence next to the evidence:
// an outer context (or a downcast_mut to the legacy report) must never
// attach one walk's register provenance to another sequence.
#[derive(Debug)]
struct CapturedFrames {
    frames: Vec<Frame>,
    origins: FrameOrigins,
}
impl fmt::Display for CapturedFrames {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "volatile establisher reads in {} frame(s)",
            self.origins.0.len()
        )
    }
}
impl std::error::Error for CapturedFrames {}

fn views<'a>(
    frames: &'a [Frame],
    origins: &'a [(usize, u8)],
) -> impl ExactSizeIterator<Item = ReportedFrame<'a>> + DoubleEndedIterator {
    frames
        .iter()
        .enumerate()
        .map(move |(i, frame)| ReportedFrame {
            frame,
            establisher_read: origins
                .binary_search_by_key(&i, |&(index, _)| index)
                .ok()
                .map(|n| origins[n].1),
        })
}

/// An unhandled dispatch, owning the report and the evidence from the same walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedUnhandledException {
    pub(super) exception: UnhandledException,
    origins: FrameOrigins,
}

impl DetailedUnhandledException {
    pub(super) fn new(mut exception: UnhandledException, origins: FrameOrigins) -> Self {
        // Keep the legacy error text honest even after taking it out of its
        // anyhow chain. No later reader parses this text to recover provenance.
        for &(index, register) in &origins.0 {
            let frame = ReportedFrame {
                frame: &exception.frames[index],
                establisher_read: Some(register),
            };
            write!(exception.ending, "; frame {index}: {frame}").expect("writing to String");
        }
        Self { exception, origins }
    }

    /// The legacy report; its text marks raw values from volatile registers.
    pub fn exception(&self) -> &UnhandledException {
        &self.exception
    }

    /// Iterate the frames with their typed provenance, innermost first.
    pub fn frames(&self) -> impl ExactSizeIterator<Item = ReportedFrame<'_>> + DoubleEndedIterator {
        views(&self.exception.frames, &self.origins.0)
    }

    /// Take the legacy report, discarding typed frame evidence.
    pub fn into_exception(self) -> UnhandledException {
        self.exception
    }

    pub(super) fn into_run_error(self: Box<Self>) -> RunError {
        if self.origins.0.is_empty() {
            RunError::Unhandled(Box::new(self.exception))
        } else {
            RunError::UnhandledWithFrameEvidence(self)
        }
    }

    pub(crate) fn into_error(self) -> anyhow::Error {
        if self.origins.0.is_empty() {
            anyhow::Error::new(self.exception)
        } else {
            let marked = CapturedFrames {
                frames: self.exception.frames.clone(),
                origins: self.origins,
            };
            anyhow::Error::new(marked).context(self.exception)
        }
    }
}

impl From<UnhandledException> for DetailedUnhandledException {
    fn from(exception: UnhandledException) -> Self {
        Self {
            exception,
            origins: FrameOrigins::default(),
        }
    }
}

impl fmt::Display for DetailedUnhandledException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.exception.fmt(f)
    }
}

impl UnhandledException {
    /// Frames of an rdex execution error, paired with the recorded provenance.
    /// Returns None for other errors. Outer anyhow contexts are supported;
    /// provenance is not reconstructed from text or guessed from addresses.
    pub fn reported_frames(
        error: &anyhow::Error,
    ) -> Option<impl ExactSizeIterator<Item = ReportedFrame<'_>> + DoubleEndedIterator> {
        if let Some(marked) = error.downcast_ref::<CapturedFrames>() {
            return Some(views(&marked.frames, &marked.origins.0));
        }
        Some(views(&error.downcast_ref::<Self>()?.frames, &[]))
    }
}

/// Same control-flow outcomes as [`Dispatch`], retaining evidence on an unhandled walk.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DetailedDispatch {
    /// Execution continued with the handler's context.
    Continued,
    /// Execution continues in the chosen target frame.
    Unwound {
        /// Instruction pointer selected by the handler.
        target_rip: u64,
        /// Stack pointer at the target.
        target_rsp: u64,
    },
    /// No handler accepted the exception.
    Unhandled(Box<DetailedUnhandledException>),
}

impl DetailedDispatch {
    /// Project onto the original dispatch API, keeping raw frames but not evidence.
    pub fn into_legacy(self) -> Dispatch {
        match self {
            Self::Continued => Dispatch::Continued,
            Self::Unwound {
                target_rip,
                target_rsp,
            } => Dispatch::Unwound {
                target_rip,
                target_rsp,
            },
            Self::Unhandled(report) => {
                let raw = report.into_exception();
                Dispatch::Unhandled(raw.record, raw.frames)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::winapi::ExceptionRecord;

    fn raw(pc: u64) -> Frame {
        Frame {
            pc,
            rsp: 0x200,
            establisher_frame: 0x5151,
            function_entry: Some(7),
            handler: None,
            disposition: None,
            registration: None,
        }
    }
    fn base(frames: Vec<Frame>) -> UnhandledException {
        UnhandledException {
            record: ExceptionRecord::new(1, 0, 2),
            frames,
            ending: "end of walk".into(),
            depth: 3,
            engine_error: None,
        }
    }
    fn marked() -> DetailedUnhandledException {
        let mut origins = FrameOrigins::default();
        origins.record(0, None);
        origins.record(1, Some(1));
        origins.record(2, Some(8));
        DetailedUnhandledException::new(base(vec![raw(17); 4]), origins)
    }

    #[test]
    fn identical_raw_frames_keep_distinct_evidence_through_context_and_projection() {
        let detail = marked();
        let data: Vec<_> = detail.frames().rev().map(|f| f.establisher_read).collect();
        assert_eq!(data, [None, Some(8), Some(1), None]);
        assert!(
            !detail
                .frames()
                .next()
                .unwrap()
                .to_string()
                .contains("untrusted")
        );
        assert!(
            detail
                .frames()
                .nth(2)
                .unwrap()
                .to_string()
                .contains("register 8, r8")
        );
        let direct = DetailedDispatch::Unhandled(Box::new(detail.clone()));
        let Dispatch::Unhandled(record, frames) = direct.into_legacy() else {
            panic!()
        };
        assert_eq!(frames, detail.exception().frames);
        assert_eq!(record, detail.exception().record);
        let mut err = detail.into_error().context("outer");
        assert!(
            err.downcast_ref::<UnhandledException>()
                .unwrap()
                .to_string()
                .contains("frame 2:")
        );
        // Legacy fields are public and mutable: this must not relabel a different frame.
        err.downcast_mut::<UnhandledException>().unwrap().frames = vec![raw(99)];
        let outer = err.context(base(vec![raw(100)]));
        let seen: Vec<_> = UnhandledException::reported_frames(&outer)
            .unwrap()
            .map(|f| (f.frame.pc, f.establisher_read))
            .collect();
        assert_eq!(seen, [(17, None), (17, Some(1)), (17, Some(8)), (17, None)]);
    }

    #[test]
    fn ordinary_errors_and_unmarked_walks_do_not_acquire_frame_origins() {
        assert!(UnhandledException::reported_frames(&anyhow::anyhow!("unrelated")).is_none());
        let plain = base(vec![raw(4)]);
        let error = DetailedUnhandledException::from(plain.clone()).into_error();
        assert_eq!(error.downcast_ref::<UnhandledException>(), Some(&plain));
        assert_eq!(error.chain().count(), 1);
        let f = UnhandledException::reported_frames(&error)
            .unwrap()
            .next()
            .unwrap();
        assert_eq!(f.establisher_read, None);
        assert_eq!(f.frame.pc, 4);
        assert!(!f.to_string().contains("untrusted"));
    }
}
