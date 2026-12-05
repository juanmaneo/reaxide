//! Public Evidence workflow contract for Electron fuse inspection.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rea_application::binary_diagnostics::electron_fuses::{ElectronFusePort, ElectronFuseService};
use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, AnalysisErrorKind};
use rea_domain::native::electron_fuses::{
    ElectronFuseArtifact, ElectronFuseReport, FuseFormat, FuseSlice, InspectElectronFusesInput,
};
use rea_domain::providers::ProviderIdentity;
use serde_json::{Value, json};

#[derive(Clone)]
struct FixturePort {
    report: ElectronFuseReport,
}

impl ElectronFusePort for FixturePort {
    fn identity(&self) -> ProviderIdentity {
        ProviderIdentity {
            id: "electron-fuses",
            name: "REA Electron fuse reader",
            version: "1",
        }
    }

    fn inspect(
        &self,
        _input: &InspectElectronFusesInput,
        _signal: &CancellationSignal,
    ) -> Result<ElectronFuseReport, AnalysisError> {
        Ok(self.report.clone())
    }
}

fn report(path: &str) -> ElectronFuseReport {
    let slices = vec![FuseSlice::new(0, 0, 64, None, None, Vec::new())];
    ElectronFuseReport {
        artifact: ElectronFuseArtifact {
            selected_path: path.to_owned(),
            resolved_path: path.to_owned(),
            sha256: Sha256Digest::of(b"image"),
            bytes: 64,
            format: FuseFormat::Elf,
        },
        slices,
        runtime_implications: Vec::new(),
        limitations: vec!["No fuse state is inferred without a sentinel.".to_owned()],
    }
}

#[test]
fn preserves_input_and_artifact_provenance_in_evidence() {
    let input_path = "/tmp/electron";
    let service = ElectronFuseService::new(FixturePort {
        report: report(input_path),
    });

    let evidence = service
        .inspect(
            Some(&json!({"path": input_path})),
            &CancellationSignal::new(),
        )
        .unwrap();
    let value: Value = serde_json::to_value(evidence).unwrap();

    assert_eq!(value["operation"], "inspect_electron_fuses");
    assert_eq!(value["parameters"]["path"], input_path);
    assert_eq!(
        value["normalized_result"]["artifact"]["selected_path"],
        input_path
    );
    assert_eq!(value["provider"]["id"], "electron-fuses");
}

#[test]
fn rejects_provider_output_bound_to_another_selected_path() {
    let service = ElectronFuseService::new(FixturePort {
        report: report("/tmp/other"),
    });
    let error = service
        .inspect(
            Some(&json!({"path": "/tmp/electron"})),
            &CancellationSignal::new(),
        )
        .unwrap_err();
    assert!(matches!(error.kind(), AnalysisErrorKind::Output(_)));
}
