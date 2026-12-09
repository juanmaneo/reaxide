//! Public-service tests for PE load-config Evidence architecture admission.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use rea_application::binary_diagnostics::pe_load_config::{PeLoadConfigPort, PeLoadConfigService};
use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, AnalysisErrorKind};
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_load_config::{InspectPeLoadConfigInput, PeLoadConfig};
use rea_domain::providers::{PE_LOAD_CONFIG_PROVIDER, ProviderIdentity};
use serde_json::{Value, json};

const PATH: &str = "/fixtures/load-config.exe";

#[derive(Debug, Clone, Copy)]
struct FakeProvider {
    machine: u32,
}

impl PeLoadConfigPort for FakeProvider {
    fn identity(&self) -> ProviderIdentity {
        PE_LOAD_CONFIG_PROVIDER
    }

    fn inspect(
        &self,
        input: &InspectPeLoadConfigInput,
        _signal: &CancellationSignal,
    ) -> Result<PeLoadConfig, AnalysisError> {
        Ok(PeLoadConfig {
            artifact: InspectedArtifact {
                path: input.path.clone(),
                sha256: Sha256Digest::of(b"fixture PE image"),
                bytes: 1,
            },
            format: "pe32-plus".to_owned(),
            machine: self.machine,
            bits: 64,
            architecture: "pe-machine".to_owned(),
            tls: None,
            load_config: None,
            examined_callbacks: 0,
            limitations: Vec::new(),
        })
    }
}

fn inspect(machine: u32) -> Result<rea_domain::evidence::Evidence, AnalysisError> {
    let arguments = json!({"path": PATH});
    PeLoadConfigService::new(FakeProvider { machine })
        .inspect(Some(&arguments), &CancellationSignal::new())
}

#[test]
fn unknown_in_range_machines_have_no_named_subject_architecture() {
    let evidence = inspect(1).expect("unknown in-range machine should produce Evidence");
    let document = serde_json::to_value(evidence).expect("Evidence should serialize");

    assert_eq!(
        document["subject"]["architecture"],
        Value::Null,
        "unknown in-range machine should remain unmapped"
    );
}

#[test]
fn machine_values_outside_the_pe_field_width_are_output_errors() {
    let error = inspect(u32::from(u16::MAX) + 1)
        .expect_err("out-of-range machine values must be rejected before Evidence creation");

    assert!(
        matches!(error.kind(), AnalysisErrorKind::Output(_)),
        "out-of-range provider architecture should be a typed output error, got {:?}",
        error.kind()
    );
}
