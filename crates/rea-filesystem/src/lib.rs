//! Owned, bounded, identity-checked reads of caller-selected local files.
//!
//! Upstream reference: `upstream:src/filesystem/` and
//! `upstream:src/artifacts/readStableArtifact.ts`.
//!
//! Descriptors close on drop. A read-only descriptor holds no buffered
//! writes, so its close failure has no caller-visible consequence; upstream's
//! descriptor-cleanup failure projection is not reproduced here.

pub mod caller_path;
pub mod errno;
pub mod range_read;
pub mod stable_read;

pub use caller_path::{RelativeWorkingDirectory, absolute_caller_path};
pub use errno::{ErrnoCode, is_no_follow_symlink};
pub use range_read::{RangeReadError, read_file_handle_range};
pub use stable_read::{
    ChangeStage, StableArtifact, StableHandleError, StableReadError, StreamEvent, StreamFailure,
    read_stable_artifact, stream_stable_artifact, with_stable_artifact_handle,
};
