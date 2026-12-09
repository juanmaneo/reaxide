//! Stable, execution-free Electron fuse inspection.
//!
//! Upstream reference: `upstream:src/electron/ElectronFuseReader.ts` and
//! `upstream:src/electron/ElectronFusePath.ts`.

use std::fs;
use std::path::{Path, PathBuf};

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason, ResourceKind};
use rea_domain::native::electron_fuses::{
    ELECTRON_FUSE_SENTINEL, ElectronFuseArtifact, ElectronFuseReport, FuseFormat, FuseSlice,
    FuseWire, InspectElectronFusesInput, describe_findings, validate_report,
};
use rea_domain::providers::{ELECTRON_FUSES_PROVIDER, ProviderIdentity};
use rea_filesystem::{
    RangeReadError, StableHandleError, StableReadError, read_file_handle_range,
    with_stable_artifact_handle,
};
use sha2::{Digest, Sha256};

const OPERATION: &str = "inspect_electron_fuses";
const MAXIMUM_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const WINDOW_BYTES: usize = 256 * 1024;
const WINDOW_BYTES_U64: u64 = 256 * 1024;
const MAXIMUM_SENTINELS_PER_SLICE: usize = 32;
const MAXIMUM_PE_HEADER_OFFSET: u64 = 1024 * 1024;
const MAXIMUM_FAT_ARCHITECTURES: u32 = 128;

/// Stable Electron-fuse reader identity.
pub const ELECTRON_FUSES_PROVIDER_IDENTITY: ProviderIdentity = ProviderIdentity {
    id: "electron-fuses",
    name: "REA Electron fuse reader",
    version: "1",
};

/// Why Electron fuse inspection could not produce a complete report.
#[derive(Debug, thiserror::Error)]
pub enum ElectronFuseFailure {
    /// A malformed supported container.
    #[error("{0}")]
    Format(String),
    /// An unsupported container encoding or byte order.
    #[error("{0}")]
    Unsupported(String),
    /// A fixed resource boundary was reached.
    #[error("{0}")]
    Limit(String),
    /// Path selection did not identify a supported target.
    #[error("{0}")]
    Path(String),
    /// The caller cancelled the read.
    #[error("Inspection cancelled.")]
    Cancelled,
}

#[derive(Debug, Clone)]
struct SliceRange {
    index: usize,
    offset: u64,
    size: u64,
    architecture: Option<String>,
    hidden: Option<bool>,
}

#[derive(Debug)]
struct SliceSearch {
    range: SliceRange,
    carry: Vec<u8>,
    hits: Vec<u64>,
}

/// Stable provider for a local Electron executable or macOS app bundle.
#[derive(Debug, Clone, Copy, Default)]
pub struct ElectronFuseProvider;

impl ElectronFuseProvider {
    /// Provider identity used in Evidence.
    pub const IDENTITY: ProviderIdentity = ELECTRON_FUSES_PROVIDER;

    /// Resolve, read and decode one explicitly selected target.
    pub fn inspect(
        &self,
        input: &InspectElectronFusesInput,
        signal: &CancellationSignal,
    ) -> Result<ElectronFuseReport, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let selected = Path::new(&input.path);
        if !selected.is_absolute() {
            return Err(path_error(
                &input.path,
                "Expected an absolute filesystem path on this host.",
            ));
        }
        let resolved = resolve_target(selected).map_err(|failure| match failure {
            ElectronFuseFailure::Path(message) => path_error(&input.path, &message),
            ElectronFuseFailure::Unsupported(message) => {
                AnalysisError::unsupported_target(OPERATION, input.path.clone(), message)
            }
            ElectronFuseFailure::Format(message) => AnalysisError::input(
                OPERATION,
                [InputIssue::new(["path"], InputIssueReason::InvalidFormat)
                    .with_message(format!("Selected artifact {}: {message}", input.path))],
            ),
            ElectronFuseFailure::Limit(message) => {
                AnalysisError::resource_constraint(OPERATION, ResourceKind::FileSize, message, None)
            }
            ElectronFuseFailure::Cancelled => AnalysisError::cancelled(OPERATION),
        })?;
        let resolved_text = resolved
            .to_str()
            .ok_or_else(|| path_error(&input.path, "Resolved path is not valid UTF-8."))?
            .to_owned();
        let outcome =
            with_stable_artifact_handle(&resolved, MAXIMUM_FILE_BYTES, signal, |file, bytes| {
                inspect_handle(file, bytes, signal)
            });
        let image = outcome.map_err(|error| match error {
            StableHandleError::Inspect(failure) => match failure {
                ElectronFuseFailure::Unsupported(message) => {
                    AnalysisError::unsupported_target(OPERATION, input.path.clone(), message)
                }
                ElectronFuseFailure::Format(message) => AnalysisError::input(
                    OPERATION,
                    [InputIssue::new(["path"], InputIssueReason::InvalidFormat)
                        .with_message(format!("Selected artifact {}: {message}", input.path))],
                ),
                ElectronFuseFailure::Limit(message) => AnalysisError::resource_constraint(
                    OPERATION,
                    ResourceKind::Capacity,
                    message,
                    None,
                ),
                ElectronFuseFailure::Path(message) => path_error(&input.path, &message),
                ElectronFuseFailure::Cancelled => AnalysisError::cancelled(OPERATION),
            },
            StableHandleError::Read(StableReadError::Cancelled) => {
                AnalysisError::cancelled(OPERATION)
            }
            StableHandleError::Read(StableReadError::Changed { .. }) => {
                AnalysisError::artifact_changed(
                    OPERATION,
                    input.path.clone(),
                    "Selected artifact changed during inspection.",
                )
            }
            StableHandleError::Read(StableReadError::ExceedsLimit { maximum_bytes, .. }) => {
                AnalysisError::resource_constraint(
                    OPERATION,
                    ResourceKind::FileSize,
                    format!(
                        "Selected artifact exceeds {maximum_bytes} bytes: {}",
                        input.path
                    ),
                    None,
                )
            }
            StableHandleError::Read(StableReadError::GrewBeyondLimit { .. }) => {
                AnalysisError::artifact_changed(
                    OPERATION,
                    input.path.clone(),
                    "Selected artifact grew beyond its admitted size.",
                )
            }
            StableHandleError::Read(failure @ StableReadError::NotRegularFile { .. }) => {
                AnalysisError::input(
                    OPERATION,
                    [InputIssue::new(["path"], InputIssueReason::InvalidFormat)
                        .with_message(failure.to_string())],
                )
            }
            StableHandleError::Read(failure @ StableReadError::Io { .. }) => AnalysisError::input(
                OPERATION,
                [InputIssue::new(["path"], InputIssueReason::InvalidValue)
                    .with_message(failure.to_string())],
            ),
        })?;
        let artifact_format = image.format;
        let (runtime_implications, mut limitations) =
            describe_findings(&image.slices, artifact_format);
        limitations.push(format!("The selected file is limited to {MAXIMUM_FILE_BYTES} bytes. Sentinel search uses {WINDOW_BYTES}-byte windows, and each slice retains at most {MAXIMUM_SENTINELS_PER_SLICE} sentinels."));
        let report = ElectronFuseReport {
            artifact: ElectronFuseArtifact {
                selected_path: input.path.clone(),
                resolved_path: resolved_text,
                sha256: image.sha256,
                bytes: image.bytes,
                format: image.format,
            },
            slices: image.slices,
            runtime_implications,
            limitations,
        };
        validate_report(&report)
            .map_err(|error| AnalysisError::output(OPERATION, error.to_string()))?;
        Ok(report)
    }
}

#[derive(Debug)]
struct Image {
    sha256: Sha256Digest,
    bytes: u64,
    format: FuseFormat,
    slices: Vec<FuseSlice>,
}

fn path_error(path: &str, message: &str) -> AnalysisError {
    AnalysisError::input(
        OPERATION,
        [InputIssue::new(["path"], InputIssueReason::InvalidValue)
            .with_message(format!("{message} {path}"))],
    )
}

fn resolve_target(selected: &Path) -> Result<PathBuf, ElectronFuseFailure> {
    if cfg!(windows) {
        return Err(ElectronFuseFailure::Path(
            "Electron fuse path resolution is supported only on POSIX hosts.".to_owned(),
        ));
    }
    validate_parent_segments(selected)?;
    let metadata = fs::symlink_metadata(selected).map_err(|error| {
        ElectronFuseFailure::Path(format!("Could not inspect selected path: {error}"))
    })?;
    if metadata.file_type().is_symlink() {
        let framework = framework_root(selected).ok_or_else(|| {
            ElectronFuseFailure::Path("Only Electron Framework symlinks are admitted.".to_owned())
        })?;
        ensure_framework_directories(&framework)?;
        let root = fs::canonicalize(&framework).map_err(|error| {
            ElectronFuseFailure::Path(format!("Could not resolve Electron Framework: {error}"))
        })?;
        let target = fs::canonicalize(selected).map_err(|error| {
            ElectronFuseFailure::Path(format!("Could not resolve framework symlink: {error}"))
        })?;
        if !target.starts_with(&root) || !target.is_file() {
            return Err(ElectronFuseFailure::Path("Framework symlink escapes the Electron Framework directory or does not name a regular file.".to_owned()));
        }
        return Ok(target);
    }
    if metadata.is_file() {
        if let Some(root) = framework_root(selected) {
            ensure_framework_directories(&root)?;
            let canonical_framework_root = fs::canonicalize(root)
                .map_err(|error| ElectronFuseFailure::Path(error.to_string()))?;
            let target = fs::canonicalize(selected)
                .map_err(|error| ElectronFuseFailure::Path(error.to_string()))?;
            if !target.starts_with(canonical_framework_root) {
                return Err(ElectronFuseFailure::Path(
                    "Selected framework file resolves outside Electron Framework.".to_owned(),
                ));
            }
            return Ok(target);
        }
        return Ok(selected.to_path_buf());
    }
    if !metadata.is_dir() {
        return Err(ElectronFuseFailure::Path(
            "Expected a regular file, Electron .app bundle, or Electron Framework directory."
                .to_owned(),
        ));
    }
    let selected_directory = fs::canonicalize(selected).map_err(|error| {
        ElectronFuseFailure::Path(format!(
            "Could not resolve selected bundle directory: {error}"
        ))
    })?;
    let selected_name = selected_directory
        .file_name()
        .and_then(|file_name| file_name.to_str())
        .ok_or_else(|| {
            ElectronFuseFailure::Path(
                "Selected bundle directory has no valid UTF-8 file name.".to_owned(),
            )
        })?;
    let root = if selected_name == "Electron Framework.framework" {
        selected_directory
    } else if selected_name.ends_with(".app") {
        selected_directory.join("Contents/Frameworks/Electron Framework.framework")
    } else {
        return Err(ElectronFuseFailure::Path(
            "Expected an Electron .app bundle or Electron Framework directory.".to_owned(),
        ));
    };
    ensure_framework_directories(&root)?;
    let canonical_root = fs::canonicalize(&root).map_err(|error| {
        ElectronFuseFailure::Path(format!(
            "Electron Framework binary was not found inside selected bundle: {error}"
        ))
    })?;
    for relative in [
        "Electron Framework",
        "Versions/Current/Electron Framework",
        "Versions/A/Electron Framework",
    ] {
        let candidate = root.join(relative);
        if !candidate.exists() {
            continue;
        }
        let resolved = fs::canonicalize(&candidate)
            .map_err(|error| ElectronFuseFailure::Path(error.to_string()))?;
        if !resolved.starts_with(&canonical_root) || !resolved.is_file() {
            return Err(ElectronFuseFailure::Path("Electron Framework symlink escapes the framework directory or is not a regular file.".to_owned()));
        }
        return Ok(resolved);
    }
    Err(ElectronFuseFailure::Path(
        "Electron Framework binary was not found inside selected bundle.".to_owned(),
    ))
}

fn ensure_framework_directories(root: &Path) -> Result<(), ElectronFuseFailure> {
    let mut directories = vec![root.to_path_buf()];
    let framework_parent = root.parent();
    let contents_parent = framework_parent.and_then(Path::parent);
    let app_parent = contents_parent.and_then(Path::parent);
    if let (Some(framework_directory), Some(contents_directory), Some(app_directory)) =
        (framework_parent, contents_parent, app_parent)
        && framework_directory
            .file_name()
            .is_some_and(|name| name == "Frameworks")
        && contents_directory
            .file_name()
            .is_some_and(|name| name == "Contents")
        && app_directory
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|name| name.ends_with(".app"))
    {
        directories.extend([
            framework_directory.to_path_buf(),
            contents_directory.to_path_buf(),
            app_directory.to_path_buf(),
        ]);
    }

    for directory in directories.into_iter().rev() {
        let metadata = fs::symlink_metadata(&directory).map_err(|error| {
            ElectronFuseFailure::Path(format!(
                "Could not inspect Electron Framework directory: {error}"
            ))
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(ElectronFuseFailure::Path(format!(
                "Electron Framework bundle directories must be real directories: {}",
                directory.display()
            )));
        }
    }
    Ok(())
}

fn validate_parent_segments(selected: &Path) -> Result<(), ElectronFuseFailure> {
    let mut prefix = PathBuf::new();
    for component in selected.components() {
        match component {
            std::path::Component::ParentDir => {
                let metadata = fs::symlink_metadata(&prefix).map_err(|error| {
                    ElectronFuseFailure::Path(format!(
                        "A bundle path ending in '..' requires a real directory before each parent segment: {error}"
                    ))
                })?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(ElectronFuseFailure::Path(
                        "A bundle path ending in '..' requires a real directory before each parent segment."
                            .to_owned(),
                    ));
                }
                prefix.push("..");
            }
            other => prefix.push(other.as_os_str()),
        }
    }
    Ok(())
}

fn framework_root(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find(|ancestor| {
            ancestor
                .file_name()
                .is_some_and(|name| name == "Electron Framework.framework")
        })
        .map(Path::to_path_buf)
}

fn inspect_handle(
    file: &std::fs::File,
    bytes: u64,
    signal: &CancellationSignal,
) -> Result<Image, ElectronFuseFailure> {
    let prefix_length = usize::try_from(bytes.min(64))
        .map_err(|_| ElectronFuseFailure::Format("Invalid file prefix length.".to_owned()))?;
    let prefix = read_range(file, 0, prefix_length, signal)?;
    let (format, ranges) = identify(file, bytes, &prefix, signal)?;

    let mut hasher = Sha256::new();
    let mut position = 0_u64;

    let mut states: Vec<_> = ranges
        .into_iter()
        .map(|range| SliceSearch {
            range,
            carry: Vec::new(),
            hits: Vec::new(),
        })
        .collect();
    while position < bytes {
        active(signal)?;
        let length = usize::try_from((bytes - position).min(WINDOW_BYTES_U64))
            .map_err(|_| ElectronFuseFailure::Format("Invalid file window.".to_owned()))?;
        let chunk = read_range(file, position, length, signal)?;
        if chunk.is_empty() {
            return Err(ElectronFuseFailure::Format(
                "Selected artifact changed or ended during its complete-file read.".to_owned(),
            ));
        }
        hasher.update(&chunk);
        for state in &mut states {
            absorb(state, &chunk, position)?;
        }
        let chunk_bytes = u64::try_from(chunk.len())
            .map_err(|_| ElectronFuseFailure::Format("File window is too large.".to_owned()))?;
        position = position
            .checked_add(chunk_bytes)
            .ok_or_else(|| ElectronFuseFailure::Format("File offset overflow.".to_owned()))?;
    }

    let mut slices = Vec::with_capacity(states.len());
    for state in states {
        let mut wires = Vec::with_capacity(state.hits.len());
        let end = state
            .range
            .offset
            .checked_add(state.range.size)
            .ok_or_else(|| ElectronFuseFailure::Format("Slice range overflow.".to_owned()))?;
        for offset in state.hits {
            wires.push(parse_wire(file, offset, end, signal)?);
        }
        slices.push(FuseSlice::new(
            state.range.index,
            state.range.offset,
            state.range.size,
            state.range.architecture,
            state.range.hidden,
            wires,
        ));
    }
    Ok(Image {
        sha256: Sha256Digest::finish(hasher),
        bytes,
        format,
        slices,
    })
}

fn active(signal: &CancellationSignal) -> Result<(), ElectronFuseFailure> {
    if signal.is_cancelled() {
        Err(ElectronFuseFailure::Cancelled)
    } else {
        Ok(())
    }
}

fn read_range(
    file: &std::fs::File,
    offset: u64,
    length: usize,
    signal: &CancellationSignal,
) -> Result<Vec<u8>, ElectronFuseFailure> {
    read_file_handle_range(file, offset, length, |_| {
        if signal.is_cancelled() {
            Err(())
        } else {
            Ok(())
        }
    })
    .map_err(|error| match error {
        RangeReadError::Checkpoint(()) => ElectronFuseFailure::Cancelled,
        other => ElectronFuseFailure::Format(other.to_string()),
    })
}

fn identify(
    file: &std::fs::File,
    size: u64,
    prefix: &[u8],
    signal: &CancellationSignal,
) -> Result<(FuseFormat, Vec<SliceRange>), ElectronFuseFailure> {
    if prefix.starts_with(b"\x7fELF") {
        let header_length = usize::try_from(size.min(64))
            .map_err(|_| ElectronFuseFailure::Format("Invalid ELF header length.".to_owned()))?;
        let header = read_range(file, 0, header_length, signal)?;
        let Some(&class) = header.get(4) else {
            return Err(ElectronFuseFailure::Format(
                "ELF header is truncated.".to_owned(),
            ));
        };
        let Some(&encoding) = header.get(5) else {
            return Err(ElectronFuseFailure::Format(
                "ELF header is truncated.".to_owned(),
            ));
        };
        let minimum = match class {
            1 => 52,
            2 => 64,
            _ => {
                return Err(ElectronFuseFailure::Format(
                    "ELF class is invalid.".to_owned(),
                ));
            }
        };
        let little = match encoding {
            1 => true,
            2 => false,
            _ => {
                return Err(ElectronFuseFailure::Format(
                    "ELF byte order is invalid.".to_owned(),
                ));
            }
        };
        if header.len() < minimum || header.get(6) != Some(&1) {
            return Err(ElectronFuseFailure::Format(
                "ELF header is truncated or has an invalid version.".to_owned(),
            ));
        }
        let machine = read_u16(&header, 18, little).ok_or_else(|| {
            ElectronFuseFailure::Format("ELF machine field is truncated.".to_owned())
        })?;
        return Ok((
            FuseFormat::Elf,
            vec![SliceRange {
                index: 0,
                offset: 0,
                size,
                architecture: elf_arch(machine).map(str::to_owned),
                hidden: None,
            }],
        ));
    }
    if prefix.starts_with(b"MZ") {
        if size < 64 {
            return Err(ElectronFuseFailure::Format(
                "DOS MZ header is truncated.".to_owned(),
            ));
        }
        let header = read_range(file, 0, 64, signal)?;
        let pe_at = u64::from(read_u32(&header, 0x3c, true).ok_or_else(|| {
            ElectronFuseFailure::Format("DOS MZ header is truncated.".to_owned())
        })?);
        if !(64..=MAXIMUM_PE_HEADER_OFFSET).contains(&pe_at)
            || pe_at.checked_add(6).is_none_or(|end| end > size)
        {
            return Err(ElectronFuseFailure::Format(
                "PE header offset is outside the admitted range.".to_owned(),
            ));
        }
        let pe = read_range(file, pe_at, 6, signal)?;
        if !pe.starts_with(b"PE\0\0") {
            return Err(ElectronFuseFailure::Format(
                "PE signature is missing.".to_owned(),
            ));
        }
        let machine = u16::from_le_bytes([pe[4], pe[5]]);
        return Ok((
            FuseFormat::Pe,
            vec![SliceRange {
                index: 0,
                offset: 0,
                size,
                architecture: pe_arch(machine).map(str::to_owned),
                hidden: None,
            }],
        ));
    }
    identify_macho(file, size, prefix, signal)
}

fn identify_macho(
    file: &std::fs::File,
    size: u64,
    prefix: &[u8],
    signal: &CancellationSignal,
) -> Result<(FuseFormat, Vec<SliceRange>), ElectronFuseFailure> {
    let magic = prefix.get(..4).ok_or_else(|| {
        ElectronFuseFailure::Unsupported(
            "Selected artifact does not contain a Mach-O, ELF, or PE container.".to_owned(),
        )
    })?;
    let thin_header_size = match magic {
        [0xce, 0xfa, 0xed, 0xfe] => Some(28_u64),
        [0xcf, 0xfa, 0xed, 0xfe] => Some(32_u64),
        [0xfe, 0xed, 0xfa, 0xce] | [0xfe, 0xed, 0xfa, 0xcf] => {
            return Err(ElectronFuseFailure::Unsupported(
                "Big-endian Mach-O images are not supported.".to_owned(),
            ));
        }
        _ => None,
    };
    if let Some(minimum) = thin_header_size {
        if size < minimum {
            return Err(ElectronFuseFailure::Format(
                "Thin Mach-O header is truncated.".to_owned(),
            ));
        }
        let header = read_range(file, 0, 8, signal)?;
        let cpu = read_u32(&header, 4, true).ok_or_else(|| {
            ElectronFuseFailure::Format("Thin Mach-O header is truncated.".to_owned())
        })?;
        return Ok((
            FuseFormat::MachO,
            vec![SliceRange {
                index: 0,
                offset: 0,
                size,
                architecture: macho_arch(cpu).map(str::to_owned),
                hidden: None,
            }],
        ));
    }
    let fat = match magic {
        [0xca, 0xfe, 0xba, 0xbe] => Some((false, false)),
        [0xca, 0xfe, 0xba, 0xbf] => Some((true, false)),
        [0xbe, 0xba, 0xfe, 0xca] => Some((false, true)),
        [0xbf, 0xba, 0xfe, 0xca] => Some((true, true)),
        _ => None,
    }
    .ok_or_else(|| {
        ElectronFuseFailure::Unsupported(
            "Selected artifact does not contain a Mach-O, ELF, or PE container.".to_owned(),
        )
    })?;
    let head = read_range(file, 0, 8, signal)?;
    let (wide, little) = fat;
    let n = read_u32(&head, 4, little).ok_or_else(|| {
        ElectronFuseFailure::Format("Universal Mach-O header is truncated.".to_owned())
    })?;
    if n == 0 || n > MAXIMUM_FAT_ARCHITECTURES {
        return Err(ElectronFuseFailure::Format(
            "Universal Mach-O architecture count is invalid or exceeds 128.".to_owned(),
        ));
    }
    let stride = if wide { 32_usize } else { 20 };
    let architecture_count = usize::try_from(n).map_err(|_| {
        ElectronFuseFailure::Format("Universal Mach-O table size overflows.".to_owned())
    })?;
    let table_size = architecture_count
        .checked_mul(stride)
        .and_then(|table_bytes| table_bytes.checked_add(8))
        .ok_or_else(|| {
            ElectronFuseFailure::Format("Universal Mach-O table size overflows.".to_owned())
        })?;
    let table_size_u64 = u64::try_from(table_size).map_err(|_| {
        ElectronFuseFailure::Format("Universal Mach-O table size overflows.".to_owned())
    })?;
    if table_size_u64 > size {
        return Err(ElectronFuseFailure::Format(
            "Universal Mach-O architecture table is truncated.".to_owned(),
        ));
    }
    let table = read_range(file, 0, table_size, signal)?;
    let mut slices = Vec::with_capacity(architecture_count);
    for index in 0..architecture_count {
        let at = 8 + index * stride;
        let cpu = read_u32(&table, at, little).ok_or_else(|| {
            ElectronFuseFailure::Format(
                "Universal Mach-O architecture table is truncated.".to_owned(),
            )
        })?;
        let (slice_offset_field, slice_length_field, alignment_field) = if wide {
            (
                read_u64(&table, at + 8, little),
                read_u64(&table, at + 16, little),
                read_u32(&table, at + 24, little),
            )
        } else {
            (
                read_u32(&table, at + 8, little).map(u64::from),
                read_u32(&table, at + 12, little).map(u64::from),
                read_u32(&table, at + 16, little),
            )
        };
        let slice_offset = slice_offset_field.ok_or_else(|| {
            ElectronFuseFailure::Format("Universal Mach-O slice offset is truncated.".to_owned())
        })?;
        let slice_length = slice_length_field.ok_or_else(|| {
            ElectronFuseFailure::Format("Universal Mach-O slice size is truncated.".to_owned())
        })?;
        let alignment_exponent = alignment_field.ok_or_else(|| {
            ElectronFuseFailure::Format("Universal Mach-O alignment is truncated.".to_owned())
        })?;
        let valid_alignment = match (
            alignment_exponent <= 52,
            1_u64.checked_shl(alignment_exponent),
        ) {
            (true, Some(alignment_bytes)) => slice_offset.is_multiple_of(alignment_bytes),
            _ => false,
        };
        if slice_length == 0
            || slice_offset < table_size_u64
            || slice_offset
                .checked_add(slice_length)
                .is_none_or(|end| end > size)
            || !valid_alignment
        {
            return Err(ElectronFuseFailure::Format(format!(
                "Universal Mach-O slice {index} has an invalid range."
            )));
        }
        validate_macho_slice(file, slice_offset, slice_length, signal)?;
        slices.push(SliceRange {
            index,
            offset: slice_offset,
            size: slice_length,
            architecture: macho_arch(cpu).map(str::to_owned),
            hidden: None,
        });
    }
    if !wide {
        append_hidden_arm64_slice(
            file,
            size,
            table_size_u64,
            architecture_count,
            little,
            &mut slices,
            signal,
        )?;
    }
    let declared_count = architecture_count;
    let mut ordered = slices.iter().take(declared_count).collect::<Vec<_>>();
    ordered.sort_by_key(|slice| slice.offset);
    for pair in ordered.windows(2) {
        if let [left, right] = pair
            && left
                .offset
                .checked_add(left.size)
                .is_none_or(|end| end > right.offset)
        {
            return Err(ElectronFuseFailure::Format(
                "Universal Mach-O slices overlap.".to_owned(),
            ));
        }
    }
    Ok((FuseFormat::MachOUniversal, slices))
}

fn validate_macho_slice(
    file: &std::fs::File,
    offset: u64,
    size: u64,
    signal: &CancellationSignal,
) -> Result<(), ElectronFuseFailure> {
    let magic_length = usize::try_from(size.min(4))
        .map_err(|_| ElectronFuseFailure::Format("Invalid Mach-O header length.".to_owned()))?;
    let magic = read_range(file, offset, magic_length, signal)?;
    let minimum = match magic.as_slice() {
        [0xce, 0xfa, 0xed, 0xfe] => 28,
        [0xcf, 0xfa, 0xed, 0xfe] => 32,
        [0xfe, 0xed, 0xfa, 0xce] | [0xfe, 0xed, 0xfa, 0xcf] => {
            return Err(ElectronFuseFailure::Unsupported(
                "Big-endian Mach-O slices are not supported.".to_owned(),
            ));
        }
        _ => {
            return Err(ElectronFuseFailure::Format(
                "Universal Mach-O slice has an invalid thin-image header.".to_owned(),
            ));
        }
    };
    if size < minimum {
        return Err(ElectronFuseFailure::Format(
            "Universal Mach-O slice header is truncated.".to_owned(),
        ));
    }
    Ok(())
}

fn append_hidden_arm64_slice(
    file: &std::fs::File,
    file_size: u64,
    table_end: u64,
    declared_count: usize,
    little: bool,
    slices: &mut Vec<SliceRange>,
    signal: &CancellationSignal,
) -> Result<(), ElectronFuseFailure> {
    let Some(first_offset) = slices.iter().map(|slice| slice.offset).min() else {
        return Ok(());
    };
    let hidden_end = table_end.checked_add(20).ok_or_else(|| {
        ElectronFuseFailure::Format("Hidden Mach-O architecture table overflows.".to_owned())
    })?;
    if hidden_end > file_size || hidden_end > first_offset {
        return Ok(());
    }
    let entry = read_range(file, table_end, 20, signal)?;
    let Some(cpu) = read_u32(&entry, 0, little) else {
        return Ok(());
    };
    if cpu != 0x0100_000c {
        return Ok(());
    }
    let (Some(offset), Some(length), Some(alignment)) = (
        read_u32(&entry, 8, little),
        read_u32(&entry, 12, little),
        read_u32(&entry, 16, little),
    ) else {
        return Ok(());
    };
    let slice_offset = u64::from(offset);
    let slice_length = u64::from(length);
    let valid_alignment = match (alignment <= 52, 1_u64.checked_shl(alignment)) {
        (true, Some(alignment_bytes)) => slice_offset.is_multiple_of(alignment_bytes),
        _ => false,
    };
    if slice_length == 0
        || slice_offset < hidden_end
        || slice_offset
            .checked_add(slice_length)
            .is_none_or(|end| end > file_size)
        || !valid_alignment
        || slices.iter().any(|slice| {
            slice_offset < slice.offset.saturating_add(slice.size)
                && slice.offset < slice_offset.saturating_add(slice_length)
        })
    {
        return Ok(());
    }
    match validate_macho_slice(file, slice_offset, slice_length, signal) {
        Ok(()) => {}
        Err(ElectronFuseFailure::Format(_) | ElectronFuseFailure::Unsupported(_)) => return Ok(()),
        Err(failure) => return Err(failure),
    }
    slices.push(SliceRange {
        index: declared_count,
        offset: slice_offset,
        size: slice_length,
        architecture: macho_arch(cpu).map(str::to_owned),
        hidden: Some(true),
    });
    Ok(())
}

fn absorb(state: &mut SliceSearch, chunk: &[u8], absolute: u64) -> Result<(), ElectronFuseFailure> {
    let chunk_length = u64::try_from(chunk.len())
        .map_err(|_| ElectronFuseFailure::Format("File window is too large.".to_owned()))?;
    let chunk_end = absolute
        .checked_add(chunk_length)
        .ok_or_else(|| ElectronFuseFailure::Format("File offset overflow.".to_owned()))?;
    let slice_end = state
        .range
        .offset
        .checked_add(state.range.size)
        .ok_or_else(|| ElectronFuseFailure::Format("Slice range overflow.".to_owned()))?;
    let start = absolute.max(state.range.offset);
    let end = chunk_end.min(slice_end);
    if start >= end {
        state.carry.clear();
        return Ok(());
    }
    let part_start = usize::try_from(start - absolute)
        .map_err(|_| ElectronFuseFailure::Format("Invalid search range.".to_owned()))?;
    let part_end = usize::try_from(end - absolute)
        .map_err(|_| ElectronFuseFailure::Format("Invalid search range.".to_owned()))?;
    let part = &chunk[part_start..part_end];
    let carry_len = state.carry.len();
    let mut joined = Vec::with_capacity(carry_len + part.len());
    joined.extend_from_slice(&state.carry);
    joined.extend_from_slice(part);
    let carry_length = u64::try_from(carry_len)
        .map_err(|_| ElectronFuseFailure::Format("Search carry is too large.".to_owned()))?;
    let window_start = start
        .checked_sub(carry_length)
        .ok_or_else(|| ElectronFuseFailure::Format("Search offset underflow.".to_owned()))?;
    let mut from = 0;
    while from <= joined.len().saturating_sub(ELECTRON_FUSE_SENTINEL.len()) {
        let Some(relative) = joined[from..]
            .windows(ELECTRON_FUSE_SENTINEL.len())
            .position(|window| window == ELECTRON_FUSE_SENTINEL)
        else {
            break;
        };
        let found = from + relative;
        let found_offset = u64::try_from(found)
            .map_err(|_| ElectronFuseFailure::Format("Search offset is too large.".to_owned()))?;
        let offset = window_start
            .checked_add(found_offset)
            .ok_or_else(|| ElectronFuseFailure::Format("Search offset overflow.".to_owned()))?;
        if !state.hits.contains(&offset) {
            if state.hits.len() >= MAXIMUM_SENTINELS_PER_SLICE {
                return Err(ElectronFuseFailure::Limit(format!(
                    "Slice {} contains more than {MAXIMUM_SENTINELS_PER_SLICE} Electron fuse sentinels.",
                    state.range.index
                )));
            }
            state.hits.push(offset);
        }
        from = found + 1;
    }
    let overlap = ELECTRON_FUSE_SENTINEL.len() - 1;
    state.carry = joined[joined.len().saturating_sub(overlap)..].to_vec();
    Ok(())
}

fn parse_wire(
    file: &std::fs::File,
    offset: u64,
    slice_end: u64,
    signal: &CancellationSignal,
) -> Result<FuseWire, ElectronFuseFailure> {
    let sentinel_length = u64::try_from(ELECTRON_FUSE_SENTINEL.len())
        .map_err(|_| ElectronFuseFailure::Format("Fuse sentinel length is invalid.".to_owned()))?;
    let after = offset
        .checked_add(sentinel_length)
        .ok_or_else(|| ElectronFuseFailure::Format("Fuse wire offset overflow.".to_owned()))?;
    let available = slice_end.saturating_sub(after);
    let header_length = usize::try_from(available.min(2)).map_err(|_| {
        ElectronFuseFailure::Format("Fuse wire header length is invalid.".to_owned())
    })?;
    let header = read_range(file, after, header_length, signal)?;
    let Some(&version) = header.first() else {
        return Ok(FuseWire::decode(offset, &[]));
    };
    if header.len() < 2 {
        return Ok(FuseWire::decode(offset, &[version]));
    }
    let declared = usize::from(header[1]);
    let available_body = available.saturating_sub(2);
    let present = if available_body >= u64::from(header[1]) {
        declared
    } else {
        usize::try_from(available_body).map_err(|_| {
            ElectronFuseFailure::Format("Fuse wire body length is invalid.".to_owned())
        })?
    };
    let body_offset = after
        .checked_add(2)
        .ok_or_else(|| ElectronFuseFailure::Format("Fuse wire offset overflow.".to_owned()))?;
    let body = read_range(file, body_offset, present, signal)?;
    let mut wire = Vec::with_capacity(2 + body.len());
    wire.extend_from_slice(&header);
    wire.extend_from_slice(&body);
    Ok(FuseWire::decode(offset, &wire))
}

fn read_u16(bytes: &[u8], at: usize, little: bool) -> Option<u16> {
    let word = bytes.get(at..at.checked_add(2)?)?;
    let [first, second] = word else {
        return None;
    };
    Some(if little {
        u16::from_le_bytes([*first, *second])
    } else {
        u16::from_be_bytes([*first, *second])
    })
}
fn read_u32(bytes: &[u8], at: usize, little: bool) -> Option<u32> {
    let word = bytes.get(at..at.checked_add(4)?)?;
    let [first, second, third, fourth] = word else {
        return None;
    };
    Some(if little {
        u32::from_le_bytes([*first, *second, *third, *fourth])
    } else {
        u32::from_be_bytes([*first, *second, *third, *fourth])
    })
}
fn read_u64(bytes: &[u8], at: usize, little: bool) -> Option<u64> {
    let word = bytes.get(at..at.checked_add(8)?)?;
    let [first, second, third, fourth, fifth, sixth, seventh, eighth] = word else {
        return None;
    };
    Some(if little {
        u64::from_le_bytes([
            *first, *second, *third, *fourth, *fifth, *sixth, *seventh, *eighth,
        ])
    } else {
        u64::from_be_bytes([
            *first, *second, *third, *fourth, *fifth, *sixth, *seventh, *eighth,
        ])
    })
}
fn elf_arch(machine: u16) -> Option<&'static str> {
    use rea_domain::evidence::BinaryArchitecture;
    match BinaryArchitecture::from_elf_machine(machine)? {
        BinaryArchitecture::X86 => Some("x86"),
        BinaryArchitecture::X86_64 => Some("x86_64"),
        BinaryArchitecture::Arm => Some("arm"),
        BinaryArchitecture::Arm64 => Some("arm64"),
        BinaryArchitecture::Mips => Some("mips"),
        BinaryArchitecture::PowerPc => Some("powerpc"),
        BinaryArchitecture::RiscV => Some("riscv"),
        _ => None,
    }
}
fn pe_arch(machine: u16) -> Option<&'static str> {
    use rea_domain::evidence::BinaryArchitecture;
    match BinaryArchitecture::from_pe_machine(machine)? {
        BinaryArchitecture::X86 => Some("x86"),
        BinaryArchitecture::X86_64 => Some("x86_64"),
        BinaryArchitecture::Arm => Some("arm"),
        BinaryArchitecture::Arm64 => Some("arm64"),
        _ => None,
    }
}
fn macho_arch(cpu: u32) -> Option<&'static str> {
    use rea_domain::evidence::BinaryArchitecture;
    match BinaryArchitecture::from_macho_cpu_type(cpu)? {
        BinaryArchitecture::X86 => Some("x86"),
        BinaryArchitecture::X86_64 => Some("x86_64"),
        BinaryArchitecture::Arm => Some("arm"),
        BinaryArchitecture::Arm64 => Some("arm64"),
        BinaryArchitecture::Arm64_32 => Some("arm64_32"),
        _ => None,
    }
}
