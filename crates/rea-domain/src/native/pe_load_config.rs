//! Result contract and caller input for `inspect_pe_load_config`.
//!
//! Upstream reference: `upstream:src/domain/native/peLoadConfig.ts`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::InputIssue;
use crate::input::InputObject;
use crate::native::elf::InspectedArtifact;

/// Hard ceiling on the caller-selected input read budget (512 MiB).
pub const MAX_INSPECT_PE_LOAD_CONFIG_FILE_BYTES: u64 = 536_870_912;
/// Default stable artifact read budget (64 MiB).
pub const DEFAULT_INSPECT_PE_LOAD_CONFIG_FILE_BYTES: u64 = 67_108_864;
/// Hard ceiling on TLS callbacks examined in one image.
pub const MAX_INSPECT_PE_LOAD_CONFIG_CALLBACKS: u64 = 4096;
/// Default number of non-null TLS callbacks examined.
pub const DEFAULT_INSPECT_PE_LOAD_CONFIG_CALLBACKS: u64 = 64;

/// Strict caller input for `inspect_pe_load_config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectPeLoadConfigInput {
    /// Absolute filesystem path to a PE image.
    pub path: String,
    /// Maximum stable artifact bytes to read.
    pub max_file_bytes: u64,
    /// Maximum non-null TLS callbacks to examine.
    pub max_callbacks: u64,
}

impl InspectPeLoadConfigInput {
    /// Input for `path` with upstream default budgets.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            max_file_bytes: DEFAULT_INSPECT_PE_LOAD_CONFIG_FILE_BYTES,
            max_callbacks: DEFAULT_INSPECT_PE_LOAD_CONFIG_CALLBACKS,
        }
    }

    /// Admit raw caller arguments; `None` means no arguments were supplied.
    pub fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path = object.local_path("path");
        let max_file_bytes = object.integer(
            "max_file_bytes",
            64,
            MAX_INSPECT_PE_LOAD_CONFIG_FILE_BYTES,
            DEFAULT_INSPECT_PE_LOAD_CONFIG_FILE_BYTES,
        );
        let max_callbacks = object.integer(
            "max_callbacks",
            1,
            MAX_INSPECT_PE_LOAD_CONFIG_CALLBACKS,
            DEFAULT_INSPECT_PE_LOAD_CONFIG_CALLBACKS,
        );
        object.finish()?;
        match (path, max_file_bytes, max_callbacks) {
            (Some(path), Some(max_file_bytes), Some(max_callbacks)) => Ok(Self {
                path,
                max_file_bytes,
                max_callbacks,
            }),
            _ => Err(Vec::new()),
        }
    }
}

/// A file span consumed by PE load-config inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeLoadConfigRange {
    /// Starting file offset.
    pub offset: u32,
    /// Span length in bytes.
    pub bytes: u32,
}

/// A declared PE data directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeLoadConfigDirectoryLocation {
    /// Directory RVA.
    pub rva: u32,
    /// Declared directory length.
    pub size: u32,
    /// Mapped file offset.
    pub file_offset: u32,
}

/// A virtual address and the file location established by this inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeLoadConfigLocated {
    /// Lowercase hexadecimal virtual address with `0x` prefix.
    pub va: String,
    /// RVA, when the address is inside the image address range.
    pub rva: Option<u32>,
    /// File offset, when the address is file-backed.
    pub file_offset: Option<u32>,
    /// Unique owning section name, when established.
    pub section: Option<String>,
}

/// A GuardFlags name observed as set in the raw flags value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PeGuardFlag {
    /// IMAGE_GUARD_CF_INSTRUMENTED.
    ImageGuardCfInstrumented,
    /// IMAGE_GUARD_CFW_INSTRUMENTED.
    ImageGuardCfwInstrumented,
    /// IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT.
    ImageGuardCfFunctionTablePresent,
    /// IMAGE_GUARD_SECURITY_COOKIE_UNUSED.
    ImageGuardSecurityCookieUnused,
    /// IMAGE_GUARD_PROTECT_DELAYLOAD_IAT.
    ImageGuardProtectDelayloadIat,
    /// IMAGE_GUARD_DELAYLOAD_IAT_IN_ITS_OWN_SECTION.
    ImageGuardDelayloadIatInItsOwnSection,
    /// IMAGE_GUARD_CF_EXPORT_SUPPRESSION_INFO_PRESENT.
    ImageGuardCfExportSuppressionInfoPresent,
    /// IMAGE_GUARD_CF_ENABLE_EXPORT_SUPPRESSION.
    ImageGuardCfEnableExportSuppression,
    /// IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT.
    ImageGuardCfLongjumpTablePresent,
    /// IMAGE_GUARD_RF_INSTRUMENTED.
    ImageGuardRfInstrumented,
    /// IMAGE_GUARD_RF_ENABLE.
    ImageGuardRfEnable,
    /// IMAGE_GUARD_RF_STRICT.
    ImageGuardRfStrict,
    /// IMAGE_GUARD_RETPOLINE_PRESENT.
    ImageGuardRetpolinePresent,
    /// IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT.
    ImageGuardEhContinuationTablePresent,
    /// IMAGE_GUARD_XFG_ENABLED.
    ImageGuardXfgEnabled,
    /// IMAGE_GUARD_CASTGUARD_PRESENT.
    ImageGuardCastguardPresent,
    /// IMAGE_GUARD_MEMCPY_PRESENT.
    ImageGuardMemcpyPresent,
}

/// A linker claim inferred from a set GuardFlags bit, not an instruction scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeLoadConfigInference {
    /// Stable inference identifier.
    pub id: String,
    /// Evidence kind is always `inferred`.
    pub evidence_kind: String,
    /// Explanation of the flag-derived claim.
    pub basis: String,
}

/// Decoded GuardFlags observations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeLoadConfigGuardFlags {
    /// Raw GuardFlags DWORD.
    pub raw: u32,
    /// Known set flags.
    pub flags: Vec<PeGuardFlag>,
    /// Set bits not recognized by this reader (excluding stride bits).
    pub unrecognized: u32,
    /// CFG function-table entry stride in bytes.
    pub cf_function_table_stride: u8,
}

/// Static TLS directory inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeLoadConfigTls {
    /// Declared TLS directory range.
    pub directory: PeLoadConfigDirectoryLocation,
    /// Start VA of TLS template data.
    pub start_address_of_raw_data: String,
    /// End VA of TLS template data.
    pub end_address_of_raw_data: String,
    /// Template size in bytes.
    pub raw_data_size: u32,
    /// File offset of template data when nonempty.
    pub raw_data_file_offset: Option<u32>,
    /// Unique section containing the template when established.
    pub raw_data_section: Option<String>,
    /// TLS index slot address.
    pub address_of_index: PeLoadConfigLocated,
    /// Callback-array VA.
    pub address_of_callbacks: String,
    /// Zero-fill bytes after the TLS template.
    pub size_of_zero_fill: u32,
    /// Raw TLS characteristics.
    pub characteristics: u32,
    /// Alignment in bytes, or null when unspecified.
    pub alignment: Option<u32>,
    /// Non-null callbacks in table order.
    pub callbacks: Vec<PeLoadConfigLocated>,
    /// File ranges consumed from the callback array, including its terminator.
    pub callback_array_locations: Vec<PeLoadConfigRange>,
}

/// Static load-configuration table inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeLoadConfigDirectory {
    /// Declared data directory range.
    pub directory: PeLoadConfigDirectoryLocation,
    /// Structure's own Size field.
    pub size: u32,
    /// File range of the checked Size bytes.
    pub structure_location: PeLoadConfigRange,
    /// Address of the security cookie.
    pub security_cookie: Option<PeLoadConfigLocated>,
    /// SafeSEH table (PE32 only).
    pub se_handler_table: Option<PeLoadConfigLocated>,
    /// SafeSEH entry count (PE32 only).
    pub se_handler_count: Option<u64>,
    /// CFG check-function pointer.
    pub guard_cf_check_function_pointer: Option<PeLoadConfigLocated>,
    /// CFG dispatch-function pointer.
    pub guard_cf_dispatch_function_pointer: Option<PeLoadConfigLocated>,
    /// CFG function table pointer.
    pub guard_cf_function_table: Option<PeLoadConfigLocated>,
    /// CFG function count.
    pub guard_cf_function_count: Option<u64>,
    /// Decoded GuardFlags.
    pub guard_flags: Option<PeLoadConfigGuardFlags>,
    /// Address-taken IAT table pointer.
    pub guard_address_taken_iat_entry_table: Option<PeLoadConfigLocated>,
    /// Address-taken IAT table count.
    pub guard_address_taken_iat_entry_count: Option<u64>,
    /// Long-jump target table pointer.
    pub guard_long_jump_target_table: Option<PeLoadConfigLocated>,
    /// Long-jump target count.
    pub guard_long_jump_target_count: Option<u64>,
    /// Raw dynamic value relocation table VA.
    pub dynamic_value_reloc_table: Option<String>,
    /// Raw CHPE metadata VA.
    pub chpe_metadata_pointer: Option<String>,
    /// Dynamic value relocation table offset source value.
    pub dynamic_value_reloc_table_offset: Option<u32>,
    /// Dynamic value relocation table section source value.
    pub dynamic_value_reloc_table_section: Option<u16>,
    /// EH continuation table pointer.
    pub guard_eh_continuation_table: Option<PeLoadConfigLocated>,
    /// EH continuation table count.
    pub guard_eh_continuation_count: Option<u64>,
    /// XFG check-function pointer.
    pub guard_xfg_check_function_pointer: Option<PeLoadConfigLocated>,
    /// Flag-derived linker claims.
    pub inferences: Vec<PeLoadConfigInference>,
}

/// Complete static TLS and load-config inventory for one PE image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeLoadConfig {
    /// Stable-read artifact identity.
    pub artifact: InspectedArtifact,
    /// PE image format.
    pub format: String,
    /// COFF machine value.
    pub machine: u32,
    /// Pointer width in bits.
    pub bits: u8,
    /// Human-readable architecture label.
    pub architecture: String,
    /// TLS directory facts, if declared.
    pub tls: Option<PeLoadConfigTls>,
    /// Load configuration facts, if declared.
    pub load_config: Option<PeLoadConfigDirectory>,
    /// Non-null callback addresses examined.
    pub examined_callbacks: u32,
    /// Scope and interpretation limitations.
    pub limitations: Vec<String>,
}

impl PeLoadConfig {
    /// Fixed scope limitations for TLS and load-config inspection.
    pub fn base_limitations() -> Vec<String> {
        vec![
            "TLS callbacks and load-config fields reproduce IMAGE_DIRECTORY_ENTRY_TLS and IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG. They do not establish that a callback runs or that a mitigation is enforced at load.".to_owned(),
            "Claims such as CFG instrumentation are inferred from GuardFlags bits and are not observations of instrumented instructions.".to_owned(),
            "A missing TLS or load-config directory is observed absence of that table, not proof the image never registered callbacks or mitigations through another mechanism.".to_owned(),
            "SafeSEH table and count are reported only for PE32. PE32+ struct slots that share those names are not a SafeSEH table.".to_owned(),
            "CHPE metadata and dynamic value relocation pointers are raw virtual addresses. Dynamic relocation table offset and section are separate source values; their target is not derived or decoded.".to_owned(),
            "Load-config fields newer than GuardXFGCheckFunctionPointer stay unread. A Size larger than the fields this version knows does not fail the read.".to_owned(),
        ]
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use serde_json::json;

    use super::*;

    #[test]
    fn input_applies_upstream_defaults_and_is_strict() {
        let input = InspectPeLoadConfigInput::parse(Some(&json!({"path":"/tmp/a.exe"}))).unwrap();
        assert_eq!(
            input.max_file_bytes,
            DEFAULT_INSPECT_PE_LOAD_CONFIG_FILE_BYTES
        );
        assert_eq!(
            input.max_callbacks,
            DEFAULT_INSPECT_PE_LOAD_CONFIG_CALLBACKS
        );
        assert!(
            InspectPeLoadConfigInput::parse(Some(&json!({"path":"/tmp/a.exe","detail":"summary"})))
                .is_err()
        );
    }
}
