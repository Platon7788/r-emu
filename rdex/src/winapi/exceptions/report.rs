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

// An anyhow error supports the historical owned downcast. On the uncommon
// marked path keep the original frame sequence with its register evidence:
// an outer context (or a downcast_mut to the legacy report) must never
// attach one walk's register provenance to another sequence.
#[derive(Debug)]
struct CapturedFrames {
    frames: Vec<Frame>,
}
impl fmt::Display for CapturedFrames {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let marked = self
            .frames
            .iter()
            .filter(|f| f.establisher_read.is_some())
            .count();
        write!(f, "volatile establisher reads in {marked} frame(s)")
    }
}
impl std::error::Error for CapturedFrames {}

fn views(
    frames: &[Frame],
) -> impl ExactSizeIterator<Item = ReportedFrame<'_>> + DoubleEndedIterator {
    frames.iter().map(|frame| ReportedFrame {
        frame,
        establisher_read: frame.establisher_read,
    })
}

/// An unhandled dispatch, owning the report and the evidence from the same walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedUnhandledException {
    pub(super) exception: UnhandledException,
}

impl DetailedUnhandledException {
    pub(super) fn new(mut exception: UnhandledException) -> Self {
        for (index, frame) in exception.frames.iter().enumerate() {
            if frame.establisher_read.is_some() {
                write!(exception.ending, "; frame {index}: {frame}").expect("writing to String");
            }
        }
        Self { exception }
    }

    fn has_marked_frames(&self) -> bool {
        self.exception
            .frames
            .iter()
            .any(|f| f.establisher_read.is_some())
    }

    /// The legacy report; its text marks raw values from volatile registers.
    pub fn exception(&self) -> &UnhandledException {
        &self.exception
    }

    /// Iterate the frames with their typed provenance, innermost first.
    pub fn frames(&self) -> impl ExactSizeIterator<Item = ReportedFrame<'_>> + DoubleEndedIterator {
        views(&self.exception.frames)
    }

    /// Take the legacy report, retaining the typed register on each frame.
    pub fn into_exception(self) -> UnhandledException {
        self.exception
    }

    pub(super) fn into_run_error(self: Box<Self>) -> RunError {
        if !self.has_marked_frames() {
            RunError::Unhandled(Box::new(self.exception))
        } else {
            RunError::UnhandledWithFrameEvidence(self)
        }
    }

    pub(crate) fn into_error(self) -> anyhow::Error {
        if !self.has_marked_frames() {
            anyhow::Error::new(self.exception)
        } else {
            let marked = CapturedFrames {
                frames: self.exception.frames.clone(),
            };
            anyhow::Error::new(marked).context(self.exception)
        }
    }
}

impl From<UnhandledException> for DetailedUnhandledException {
    fn from(exception: UnhandledException) -> Self {
        Self { exception }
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
            return Some(views(&marked.frames));
        }
        Some(views(&error.downcast_ref::<Self>()?.frames))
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
    /// Project onto the original dispatch API, keeping the evidence on each raw frame.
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
            establisher_read: None,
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
        let mut frames = vec![raw(17); 4];
        frames[1].establisher_read = Some(1);
        frames[2].establisher_read = Some(8);
        DetailedUnhandledException::new(base(frames))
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
        assert_eq!(frames[1].establisher_read, Some(1));
        assert!(frames[2].to_string().contains("register 8, r8"));
        assert_eq!(record, detail.exception().record);
        let mut err = detail.into_error().context("outer");
        assert!(
            err.chain()
                .any(|cause| cause.to_string() == "volatile establisher reads in 2 frame(s)")
        );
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
