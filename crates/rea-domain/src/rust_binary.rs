//! Rust cargo-auditable binary inspection contracts.
//!
//! Upstream reference: `upstream:src/domain/rust/rustBinary.ts` and
//! `upstream:src/domain/rust/rustBinaryQuery.ts`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{InputIssue, InputIssueReason};
use crate::evidence::{BinaryArchitecture, SubjectFormat};
use crate::input::InputObject;
use crate::native::elf::InspectedArtifact;

/// Maximum stable artifact read for `inspect_rust_binary` (256 MiB).
pub const MAX_INSPECT_RUST_BINARY_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Complete serialized report limit (8 MiB).
pub const MAX_INSPECT_RUST_BINARY_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

/// Cargo-auditable revisions whose schemas have been independently inspected.
pub const RUST_AUDITABLE_FORMAT_VERSIONS: [u32; 3] = [0, 1, 8];

/// Supported selection for a universal Mach-O image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RustBinaryArchitecture {
    /// 32-bit x86.
    X86,
    /// 64-bit x86.
    X86_64,
    /// 32-bit Arm.
    Arm,
    /// 64-bit Arm.
    Arm64,
}

impl RustBinaryArchitecture {
    /// The caller-facing architecture spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Arm => "arm",
            Self::Arm64 => "arm64",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "x86" => Some(Self::X86),
            "x86_64" => Some(Self::X86_64),
            "arm" => Some(Self::Arm),
            "arm64" => Some(Self::Arm64),
            _ => None,
        }
    }
}

/// Strict caller input for `inspect_rust_binary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InspectRustBinaryInput {
    /// Caller-selected absolute filesystem path.
    pub path: String,
    /// Architecture selected from a universal Mach-O, when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<RustBinaryArchitecture>,
}

impl InspectRustBinaryInput {
    /// Parse strict operation arguments; `None` means no arguments were supplied.
    pub fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path = object.local_path("path");
        let architecture = object.optional_string("architecture");
        let architecture = architecture.and_then(|value| {
            value.map_or(Some(None), |value| {
                RustBinaryArchitecture::parse(&value).map(Some).or_else(|| {
                    object.push_issue(
                        InputIssue::new(["architecture"], InputIssueReason::InvalidValue)
                            .with_expected(serde_json::json!(["x86", "x86_64", "arm", "arm64"])),
                    );
                    None
                })
            })
        });
        object.finish()?;
        match (path, architecture) {
            (Some(path), Some(architecture)) => Ok(Self { path, architecture }),
            _ => Err(Vec::new()),
        }
    }
}

/// Native executable format inspected by the reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RustBinaryFormat {
    /// ELF image.
    Elf,
    /// Portable Executable image.
    Pe,
    /// Thin or selected universal Mach-O image.
    Macho,
}

/// Endianness declared by the selected image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RustBinaryByteOrder {
    /// Least-significant byte first.
    Little,
    /// Most-significant byte first.
    Big,
}

/// Identity of a slice selected from a universal Mach-O container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustBinarySelectedSlice {
    /// Selection contract identifier.
    pub kind: String,
    /// Fat container format.
    pub container: String,
    /// Slice offset in the original artifact.
    pub offset: usize,
    /// Slice length in bytes.
    pub byte_length: usize,
    /// Raw Mach-O CPU type from the fat table.
    pub cpu_type: u32,
    /// Raw CPU subtype including capability bits.
    pub cpu_subtype: u32,
    /// SHA-256 digest of the container header and architecture table.
    pub container_table_sha256: String,
}

/// One package row in the embedded cargo-auditable graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustPackage {
    /// Package name.
    pub name: String,
    /// Package version.
    pub version: String,
    /// Embedded source identifier.
    pub source: String,
    /// Dependency kind; omitted source values remain unknown.
    pub kind: Option<RustPackageKind>,
    /// Indices of packages this package depends on.
    pub dependencies: Vec<usize>,
    /// Enabled features, or null when the source omitted the field.
    pub features: Option<Vec<String>>,
    /// Whether this package is the root package.
    pub root: bool,
}

/// cargo-auditable dependency kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RustPackageKind {
    /// Runtime dependency.
    Runtime,
    /// Build-time dependency.
    Build,
}

/// One ordered dependency edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustDependencyEdge {
    /// Index of the dependent package.
    pub from_index: usize,
    /// Index of the dependency package.
    pub to_index: usize,
}

/// Decoded zlib JSON from a `.dep-v0` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustAuditableMetadata {
    /// Container section name.
    pub section_name: String,
    /// Absolute file offset of the stored section.
    pub file_offset: usize,
    /// Stored section byte length, including accepted PE padding.
    pub section_bytes: usize,
    /// Number of compressed bytes consumed by the zlib stream.
    pub compressed_bytes: usize,
    /// Number of inflated JSON bytes.
    pub uncompressed_bytes: usize,
    /// Embedded format revision, unknown when omitted.
    pub format_version: Option<u32>,
    /// Packages in their source-array order.
    pub packages: Vec<RustPackage>,
    /// The unique root index, if one was declared.
    pub root_package_index: Option<usize>,
    /// Flattened dependency edges in source order.
    pub dependency_edges: Vec<RustDependencyEdge>,
    /// Sorted package indices participating in dependency cycles.
    pub cyclic_dependency_indices: Vec<usize>,
}

/// Inferred rustc commit hashes found in read-only file data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustcCommit {
    /// Inference provenance marker.
    pub evidence_kind: String,
    /// Distinct commit hashes and their absolute file offsets.
    pub hashes: Vec<RustcHashEvidence>,
}

/// One `/rustc/<hash>/` path observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustcHashEvidence {
    /// Lowercase hexadecimal commit hash.
    pub hash: String,
    /// Absolute offset of the `/rustc/` prefix.
    pub file_offset: usize,
}

/// Complete bounded observation of Rust metadata in one native binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustBinary {
    /// Identity of the stable-read artifact.
    pub artifact: InspectedArtifact,
    /// Native image format.
    pub format: RustBinaryFormat,
    /// Architecture reported by the native image.
    pub architecture: String,
    /// Image width in bits.
    pub bits: u8,
    /// Image byte order.
    pub byte_order: RustBinaryByteOrder,
    /// Selected universal Mach-O slice, omitted otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_slice: Option<RustBinarySelectedSlice>,
    /// Decoded dependency section, or null when absent/unavailable.
    pub auditable_metadata: Option<RustAuditableMetadata>,
    /// Inferred compiler commit hashes, or null when none were found.
    pub rustc_commit: Option<RustcCommit>,
    /// Interpretation and coverage limits.
    pub limitations: Vec<String>,
}

/// Validate report invariants that serde cannot express.
pub fn validate_rust_binary_report(report: &RustBinary) -> bool {
    let bytes = u64::from(report.artifact.bytes);
    if bytes == 0
        || bytes > MAX_INSPECT_RUST_BINARY_FILE_BYTES
        || report.architecture.is_empty()
        || !matches!(report.bits, 32 | 64)
        || report.limitations.iter().any(String::is_empty)
    {
        return false;
    }
    if let Some(slice) = &report.selected_slice {
        let offset = match u64::try_from(slice.offset) {
            Ok(value) => value,
            Err(_) => return false,
        };
        let length = match u64::try_from(slice.byte_length) {
            Ok(value) => value,
            Err(_) => return false,
        };
        let expected = match report.architecture.as_str() {
            "x86" => Some((7, 32)),
            "x86_64" => Some((0x0100_0007, 64)),
            "arm" => Some((12, 32)),
            "arm64" => Some((0x0100_000c, 64)),
            _ => None,
        };
        if slice.kind != "macho-selected-image-v1"
            || slice.container != "fat"
            || report.format != RustBinaryFormat::Macho
            || length == 0
            || offset > bytes
            || length > bytes - offset
            || !slice
                .container_table_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || slice.container_table_sha256.len() != 64
            || expected != Some((slice.cpu_type, report.bits))
        {
            return false;
        }
    }
    if let Some(metadata) = &report.auditable_metadata {
        let (Ok(offset), Ok(section_bytes), Ok(compressed)) = (
            u64::try_from(metadata.file_offset),
            u64::try_from(metadata.section_bytes),
            u64::try_from(metadata.compressed_bytes),
        ) else {
            return false;
        };
        if !matches!(metadata.section_name.as_str(), ".dep-v0" | "__DATA,.dep-v0")
            || section_bytes == 0
            || offset > bytes
            || section_bytes > bytes - offset
            || compressed == 0
            || compressed > section_bytes
            || metadata.uncompressed_bytes == 0
        {
            return false;
        }
        let mut root = None;
        let mut edges = Vec::new();
        for (index, package) in metadata.packages.iter().enumerate() {
            if package.name.is_empty()
                || package.version.is_empty()
                || package.source.is_empty()
                || package
                    .features
                    .as_ref()
                    .is_some_and(|features| features.iter().any(String::is_empty))
            {
                return false;
            }
            if package.root {
                if root.replace(index).is_some() {
                    return false;
                }
            }
            for &target in &package.dependencies {
                if target >= metadata.packages.len() {
                    return false;
                }
                edges.push(RustDependencyEdge {
                    from_index: index,
                    to_index: target,
                });
            }
        }
        if root != metadata.root_package_index
            || edges != metadata.dependency_edges
            || cyclic_dependency_indices(&metadata.packages) != metadata.cyclic_dependency_indices
        {
            return false;
        }
    }
    if let Some(commit) = &report.rustc_commit {
        if commit.evidence_kind != "inferred" || commit.hashes.is_empty() {
            return false;
        }
        let mut seen = std::collections::HashSet::new();
        for item in &commit.hashes {
            let offset = match u64::try_from(item.file_offset) {
                Ok(value) => value,
                Err(_) => return false,
            };
            if item.hash.len() != 40
                || !item
                    .hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || offset > bytes
                || 48 > bytes - offset
                || !seen.insert(item.hash.as_str())
            {
                return false;
            }
        }
    }
    true
}

/// Package indices that participate in a directed dependency cycle.
pub fn cyclic_dependency_indices(packages: &[RustPackage]) -> Vec<usize> {
    let count = packages.len();
    let mut visited = vec![false; count];
    let mut order = Vec::with_capacity(count);
    for start in 0..count {
        if visited[start] {
            continue;
        }
        visited[start] = true;
        let mut stack = vec![(start, 0_usize)];
        while let Some((node, next_edge)) = stack.last_mut() {
            let target = packages[*node].dependencies.get(*next_edge).copied();
            if let Some(target) = target {
                *next_edge += 1;
                if target < count && !visited[target] {
                    visited[target] = true;
                    stack.push((target, 0));
                }
            } else {
                let (node, _) = stack.pop().unwrap_or((0, 0));
                order.push(node);
            }
        }
    }
    let mut reversed = vec![Vec::new(); count];
    for (from, package) in packages.iter().enumerate() {
        for &to in &package.dependencies {
            if let Some(entries) = reversed.get_mut(to) {
                entries.push(from);
            }
        }
    }
    visited.fill(false);
    let mut cyclic = Vec::new();
    for &start in order.iter().rev() {
        if visited[start] {
            continue;
        }
        visited[start] = true;
        let mut component = Vec::new();
        let mut stack = vec![start];
        while let Some(node) = stack.pop() {
            component.push(node);
            for &next in &reversed[node] {
                if !visited[next] {
                    visited[next] = true;
                    stack.push(next);
                }
            }
        }
        let in_cycle = component.len() > 1 || packages[start].dependencies.contains(&start);
        if in_cycle {
            cyclic.extend(component);
        }
    }
    cyclic.sort_unstable();
    cyclic
}

/// Map a report's format and selected-slice status to its Evidence subject format.
pub const fn subject_format(format: RustBinaryFormat, selected: bool) -> SubjectFormat {
    match (format, selected) {
        (RustBinaryFormat::Elf, _) => SubjectFormat::Elf,
        (RustBinaryFormat::Pe, _) => SubjectFormat::Pe,
        (RustBinaryFormat::Macho, false) => SubjectFormat::MachO,
        (RustBinaryFormat::Macho, true) => SubjectFormat::MachOUniversal,
    }
}

/// Map a native architecture spelling to the shared Evidence architecture family.
pub fn binary_architecture(value: &str) -> Option<BinaryArchitecture> {
    match value {
        "386" | "x86" => Some(BinaryArchitecture::X86),
        "amd64" | "x86_64" => Some(BinaryArchitecture::X86_64),
        "arm" => Some(BinaryArchitecture::Arm),
        "arm64" => Some(BinaryArchitecture::Arm64),
        "arm64_32" => Some(BinaryArchitecture::Arm64_32),
        "mips" | "mipsle" | "mips64" | "mips64le" => Some(BinaryArchitecture::Mips),
        "ppc" | "ppc64" | "ppc64le" => Some(BinaryArchitecture::PowerPc),
        "riscv" | "riscv64" => Some(BinaryArchitecture::RiscV),
        "hexagon" => Some(BinaryArchitecture::Hexagon),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strict_input_defaults_architecture_and_rejects_unknown_members() {
        let input = InspectRustBinaryInput::parse(Some(&json!({"path":"/tmp/x"}))).unwrap();
        assert_eq!(input.architecture, None);
        assert!(
            InspectRustBinaryInput::parse(Some(&json!({"path":"/tmp/x","extra":true}))).is_err()
        );
        assert!(
            InspectRustBinaryInput::parse(Some(&json!({"path":"/tmp/x","architecture":"mips"})))
                .is_err()
        );
    }

    #[test]
    fn reports_all_members_of_cycles_and_self_edges() {
        let pkg = |dependencies| RustPackage {
            name: "p".into(),
            version: "1".into(),
            source: "local".into(),
            kind: None,
            dependencies,
            features: None,
            root: false,
        };
        assert_eq!(
            cyclic_dependency_indices(&[pkg(vec![1]), pkg(vec![0]), pkg(vec![1])]),
            vec![0, 1, 2]
        );
        assert_eq!(cyclic_dependency_indices(&[pkg(vec![0])]), vec![0]);
        assert_eq!(
            cyclic_dependency_indices(&[pkg(vec![])]),
            Vec::<usize>::new()
        );
    }
}
