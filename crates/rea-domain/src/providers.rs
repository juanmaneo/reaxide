//! Identities of REA's built-in, execution-free providers.
//!
//! Upstream reference: `upstream:src/domain/investigationProviders.ts`.
//! Identities are added here as each capability is ported.

use crate::evidence::EvidenceProvider;

/// A provider's stable Evidence identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProviderIdentity {
    /// Stable identifier recorded in Evidence.
    pub id: &'static str,
    /// Human-readable name.
    pub name: &'static str,
    /// Provider version.
    pub version: &'static str,
}

impl ProviderIdentity {
    /// The Evidence `provider` member for this identity.
    pub fn to_evidence_provider(self) -> EvidenceProvider {
        EvidenceProvider {
            id: self.id.to_owned(),
            name: self.name.to_owned(),
            version: Some(self.version.to_owned()),
        }
    }
}

/// Portable, execution-free Apple .ips crash-report decoding.
pub const APPLE_IPS_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "rea-apple-ips",
    name: "REA Apple IPS parser",
    version: "1",
};

/// Portable, execution-free ELF note-table decoding.
pub const ELF_NOTES_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "rea-elf-notes",
    name: "REA ELF note parser",
    version: "1",
};

/// Portable, execution-free Linux kernel-module metadata decoding.
pub const KERNEL_MODULE_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "rea-kernel-module",
    name: "REA kernel module parser",
    version: "1",
};

/// Portable, execution-free ELF, PE, and Mach-O hardening inspection.
pub const BINARY_HARDENING_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "rea-binary-hardening",
    name: "REA binary hardening parser",
    version: "1",
};

/// Execution-free Shannon byte-entropy profiling.
pub const BYTE_ENTROPY_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "byte-entropy",
    name: "REA byte entropy",
    version: "1",
};

/// Deterministic projections of retained analysis Evidence.
pub const ANALYSIS_VIEW_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "rea-analysis-view",
    name: "REA analysis view projection",
    version: "1",
};

/// Portable, execution-free Erlang BEAM IFF decoding. Module names are
/// observed facts, not part of this identity.
pub const ERLANG_BEAM_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "rea-erlang-beam",
    name: "REA Erlang BEAM reader",
    version: "1",
};

/// Portable, execution-free Go compiler and module build-information decoding.
pub const GO_BINARY_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "rea-go-build-info",
    name: "REA Go build-information reader",
    version: "1",
};

/// Portable, execution-free PE import and delay-load directory decoding.
pub const PE_IMPORTS_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "rea-pe-imports",
    name: "REA PE import parser",
    version: "1",
};

/// Portable, execution-free PE TLS and load-configuration decoding.
pub const PE_LOAD_CONFIG_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "rea-pe-load-config",
    name: "REA PE TLS/load-config parser",
    version: "1",
};

/// Portable, execution-free PE resource-tree decoding.
pub const PE_RESOURCES_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "rea-pe-resources",
    name: "REA PE resource parser",
    version: "1",
};

/// Portable, execution-free PE Authenticode certificate-table decoding.
pub const PE_CERTIFICATES_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "rea-pe-certificates",
    name: "REA PE certificate parser",
    version: "1",
};

/// Portable, execution-free PE and ELF export-table decoding.
pub const NATIVE_EXPORTS_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "rea-native-exports",
    name: "REA PE/ELF export table reader",
    version: "1",
};

/// Portable, execution-free Electron fuse-wire decoding.
pub const ELECTRON_FUSES_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "electron-fuses",
    name: "REA Electron fuse reader",
    version: "1",
};

/// Portable, execution-free flattened devicetree decoding.
pub const DEVICETREE_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "rea-devicetree",
    name: "REA flattened devicetree parser",
    version: "1",
};

/// Portable, execution-free cargo-auditable Rust dependency metadata decoding.
pub const RUST_BINARY_PROVIDER: ProviderIdentity = ProviderIdentity {
    id: "rust-auditable",
    name: "REA Rust dependency reader",
    version: "1",
};
