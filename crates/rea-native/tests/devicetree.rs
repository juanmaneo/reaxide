//! Public-provider tests for bounded flattened devicetree inspection.

// Tests assert by panicking.
#![allow(clippy::expect_used, clippy::panic)]

use std::fs;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, AnalysisErrorKind, InputIssueReason};
use rea_domain::firmware::devicetree::{
    Devicetree, DevicetreeConfidence, DevicetreeCoverageStatus, DevicetreeReg,
    InspectDevicetreeInput, MAX_INSPECT_DEVICETREE_DECODED_BYTES,
};
use rea_domain::providers::DEVICETREE_PROVIDER;
use rea_native::devicetree::DevicetreeProvider;
use rea_test_fixtures::devicetree::{
    FixtureNode, cells, devicetree_fixture, dt_string, sample_tree,
};
use serde_json::Value;

fn inspect_bytes(
    bytes: &[u8],
    configure: impl FnOnce(&mut InspectDevicetreeInput),
) -> Result<Devicetree, AnalysisError> {
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    let path = directory.path().join("board.dtb");
    fs::write(&path, bytes).expect("write temporary DTB");
    let mut input = InspectDevicetreeInput::new(path.to_string_lossy().into_owned());
    configure(&mut input);
    DevicetreeProvider.inspect(&input, &CancellationSignal::new())
}

fn inspect_tree(
    root: &FixtureNode,
    version: u32,
    configure: impl FnOnce(&mut InspectDevicetreeInput),
) -> Result<Devicetree, AnalysisError> {
    let bytes = devicetree_fixture(root, version).expect("encode independent DTB fixture");
    inspect_bytes(&bytes, configure)
}

fn node<'a>(
    report: &'a Devicetree,
    path: &str,
) -> &'a rea_domain::firmware::devicetree::DevicetreeNode {
    report
        .nodes
        .iter()
        .find(|node| node.path == path)
        .expect("fixture node is present")
}

fn property<'a>(
    report: &'a Devicetree,
    node_path: &str,
    name: &str,
) -> &'a rea_domain::firmware::devicetree::DevicetreeProperty {
    node(report, node_path)
        .properties
        .iter()
        .find(|property| property.name == name)
        .expect("fixture property is present")
}

fn assert_invalid_format(error: &AnalysisError) {
    assert!(matches!(
        error.kind(),
        AnalysisErrorKind::Input(input)
            if input.issues.iter().any(|issue| issue.reason == InputIssueReason::InvalidFormat)
    ));
}

fn assert_resource_constraint(error: &AnalysisError) {
    assert!(matches!(
        error.kind(),
        AnalysisErrorKind::ResourceConstraint(_)
    ));
}

fn put_u32_be(bytes: &mut [u8], offset: usize, value: u32) {
    bytes
        .get_mut(offset..offset + 4)
        .expect("fixture field lies within the encoded image")
        .copy_from_slice(&value.to_be_bytes());
}

#[test]
fn provider_identity_and_v17_report_preserve_source_evidence() {
    assert_eq!(DevicetreeProvider::IDENTITY, DEVICETREE_PROVIDER);
    let root = sample_tree();
    let bytes = devicetree_fixture(&root, 17).expect("encode v17 fixture");
    let digest = Sha256Digest::of(&bytes);
    let report = inspect_bytes(&bytes, |_| {}).expect("inspect sample tree");

    assert_eq!(report.artifact.sha256, digest);
    assert_eq!(
        report.artifact.bytes,
        u32::try_from(bytes.len()).expect("fixture fits u32")
    );
    assert_eq!(report.header.magic, 0xd00d_feed);
    assert_eq!(report.header.version, 17);
    assert!(report.header.size_dt_struct.is_some_and(|size| size > 0));
    assert_eq!(report.coverage.status, DevicetreeCoverageStatus::Complete);
    assert_eq!(report.coverage.examined_nodes, 5);
    assert_eq!(report.coverage.examined_properties, 11);
    assert_eq!(
        report
            .nodes
            .iter()
            .map(|node| node.path.as_str())
            .collect::<Vec<_>>(),
        ["/", "/chosen", "/aliases", "/serial@1000", "/consumer"]
    );
    assert_eq!(report.reservations.len(), 1);
    assert_eq!(report.reservations[0].offset, 40);
    assert_eq!(report.reservations[0].address, "0x80000000");
    assert_eq!(report.reservations[0].size, "0x1000");

    assert_eq!(report.summary.confidence, DevicetreeConfidence::Derived);
    assert_eq!(
        report.summary.compatible,
        Some(vec!["test,board".to_owned()])
    );
    assert_eq!(report.summary.model.as_deref(), Some("Test board"));
    assert_eq!(report.summary.bootargs.as_deref(), Some("console=ttyS0"));
    assert_eq!(report.summary.stdout_path.as_deref(), Some("serial0"));
    let alias = report
        .summary
        .aliases
        .first()
        .expect("fixture alias is present");
    assert_eq!(alias.name, "serial0");
    assert_eq!(alias.path.as_deref(), Some("/serial@1000"));

    let reg = property(&report, "/serial@1000", "reg");
    assert_eq!(
        reg.derived.reg,
        Some(vec![DevicetreeReg {
            address: Some("0x1000".to_owned()),
            size: Some("0x100".to_owned()),
        }])
    );
    let interrupt_parent = report
        .references
        .iter()
        .find(|reference| reference.property == "interrupt-parent")
        .expect("interrupt-parent reference is present");
    assert_eq!(interrupt_parent.target, None);
    let endpoint = report
        .references
        .iter()
        .find(|reference| reference.property == "remote-endpoint")
        .expect("remote-endpoint reference is present");
    assert_eq!(endpoint.source, "/consumer");
    assert_eq!(endpoint.target.as_deref(), Some("/serial@1000"));
    assert_eq!(endpoint.confidence, DevicetreeConfidence::Derived);
    assert_eq!(report.limitations.len(), 2);
}

#[test]
fn accepts_v16_and_omits_its_undeclared_structure_size() {
    let report = inspect_tree(&sample_tree(), 16, |_| {}).expect("inspect v16 fixture");

    assert_eq!(report.header.version, 16);
    assert_eq!(report.header.size_dt_struct, None);
    assert_eq!(report.coverage.examined_nodes, 5);
    assert_eq!(report.coverage.examined_properties, 11);
}

#[test]
fn property_previews_are_bounded_and_invalid_strings_remain_raw() {
    let mut compatible = dt_string("vendor,board");
    compatible.extend(dt_string("vendor,compatible"));
    let root = FixtureNode::new("")
        .with_property("compatible", compatible)
        .with_property("model", vec![b'B', 0xff, 0])
        .with_property("vendor,opaque", vec![0xab; 300]);
    let report = inspect_tree(&root, 17, |_| {}).expect("inspect binary properties");

    assert_eq!(
        report.summary.compatible,
        Some(vec![
            "vendor,board".to_owned(),
            "vendor,compatible".to_owned(),
        ])
    );
    assert_eq!(report.summary.model, None);
    assert_eq!(property(&report, "/", "model").derived.strings, None);
    let opaque = property(&report, "/", "vendor,opaque");
    assert_eq!(opaque.bytes, 300);
    assert_eq!(opaque.hex, "ab".repeat(256));
    assert!(opaque.truncated);
}

#[test]
fn decodes_wide_and_zero_cell_reg_tuples_without_losing_integer_precision() {
    let wide = FixtureNode::new("")
        .with_property("#address-cells", cells(&[4]))
        .with_property("#size-cells", cells(&[0]))
        .with_child(FixtureNode::new("device").with_property("reg", cells(&[1, 2, 3, 4])));
    let wide_report = inspect_tree(&wide, 17, |_| {}).expect("inspect wide reg tuple");
    assert_eq!(
        property(&wide_report, "/device", "reg").derived.reg,
        Some(vec![DevicetreeReg {
            address: Some("0x1000000020000000300000004".to_owned()),
            size: None,
        }])
    );

    let zero_address = FixtureNode::new("")
        .with_property("#address-cells", cells(&[0]))
        .with_property("#size-cells", cells(&[1]))
        .with_child(FixtureNode::new("device").with_property("reg", cells(&[0])));
    let zero_report = inspect_tree(&zero_address, 17, |_| {}).expect("inspect zero-cell address");
    assert_eq!(
        property(&zero_report, "/device", "reg").derived.reg,
        Some(vec![DevicetreeReg {
            address: None,
            size: Some("0x0".to_owned()),
        }])
    );
}

#[test]
fn resolves_only_unambiguous_canonical_or_legacy_phandles() {
    let root = FixtureNode::new("")
        .with_child(FixtureNode::new("first").with_property("phandle", cells(&[7])))
        .with_child(FixtureNode::new("second").with_property("phandle", cells(&[7])))
        .with_child(FixtureNode::new("legacy").with_property("linux,phandle", cells(&[9])))
        .with_child(
            FixtureNode::new("conflict")
                .with_property("phandle", cells(&[2]))
                .with_property("linux,phandle", cells(&[3])),
        )
        .with_child(
            FixtureNode::new("malformed")
                .with_property("phandle", cells(&[4, 5]))
                .with_property("linux,phandle", cells(&[11])),
        )
        .with_child(
            FixtureNode::new("consumer")
                .with_property("remote-endpoint", cells(&[7]))
                .with_property("interrupt-parent", cells(&[9]))
                .with_property("msi-parent", cells(&[2])),
        )
        .with_child(
            FixtureNode::new("malformed-consumer").with_property("remote-endpoint", cells(&[11])),
        );
    let report = inspect_tree(&root, 17, |_| {}).expect("inspect phandle cases");

    let target_for = |name| {
        report
            .references
            .iter()
            .find(|reference| reference.property == name)
            .and_then(|reference| reference.target.as_deref())
    };
    assert_eq!(target_for("remote-endpoint"), None);
    assert_eq!(
        report
            .references
            .iter()
            .find(|reference| reference.property == "interrupt-parent")
            .and_then(|reference| reference.target.as_deref()),
        Some("/legacy")
    );
    assert_eq!(target_for("msi-parent"), None);
    assert!(report.limitations.iter().any(|limitation| {
        limitation == "phandle at /conflict conflicts with linux,phandle (0x2 vs 0x3); references to either value are unresolved."
    }));
    assert!(report.limitations.iter().any(|limitation| {
        limitation == "phandle at /malformed is not a single cell; this node's reference identity remains unresolved."
    }));
}

#[test]
fn rejects_duplicate_paths_and_property_names_without_partial_reports() {
    let duplicate_paths = FixtureNode::new("")
        .with_child(FixtureNode::new("device"))
        .with_child(FixtureNode::new("device"));
    let path_error =
        inspect_tree(&duplicate_paths, 17, |_| {}).expect_err("duplicate node paths are ambiguous");
    assert_invalid_format(&path_error);

    let duplicate_properties = FixtureNode::new("")
        .with_property("model", dt_string("first"))
        .with_property("model", dt_string("second"));
    let property_error = inspect_tree(&duplicate_properties, 17, |_| {})
        .expect_err("duplicate property names are malformed");
    assert_invalid_format(&property_error);
}

#[test]
fn distinguishes_unsupported_targets_from_malformed_fdt() {
    let unsupported_magic = inspect_bytes(b"not a flattened devicetree blob", |_| {})
        .expect_err("unknown bytes are unsupported");
    assert!(matches!(
        unsupported_magic.kind(),
        AnalysisErrorKind::UnsupportedTarget(_)
    ));

    let unsupported_version =
        devicetree_fixture(&sample_tree(), 18).expect("encode version fixture");
    let version_error = inspect_bytes(&unsupported_version, |_| {})
        .expect_err("unsupported versions are not parsed");
    assert!(matches!(
        version_error.kind(),
        AnalysisErrorKind::UnsupportedTarget(_)
    ));

    let truncated = devicetree_fixture(&sample_tree(), 17).expect("encode v17 fixture");
    let truncated_error =
        inspect_bytes(&truncated[..20], |_| {}).expect_err("truncated header is malformed");
    assert_invalid_format(&truncated_error);

    let mut unknown_token = devicetree_fixture(&sample_tree(), 17).expect("encode v17 fixture");
    let structure_offset = usize::try_from(u32::from_be_bytes(
        unknown_token
            .get(8..12)
            .expect("fixture contains the structure offset")
            .try_into()
            .expect("structure offset is four bytes"),
    ))
    .expect("structure offset fits this host");
    put_u32_be(&mut unknown_token, structure_offset, 77);
    let token_error =
        inspect_bytes(&unknown_token, |_| {}).expect_err("unknown tokens are malformed");
    assert_invalid_format(&token_error);
}

#[test]
fn rejects_malformed_block_ranges_names_and_structure_without_partial_reports() {
    let original = devicetree_fixture(&sample_tree(), 17).expect("encode v17 fixture");
    let strings_offset = usize::try_from(u32::from_be_bytes(
        original
            .get(12..16)
            .expect("fixture contains the strings offset")
            .try_into()
            .expect("strings offset is four bytes"),
    ))
    .expect("strings offset fits this host");
    let structure_size = usize::try_from(u32::from_be_bytes(
        original
            .get(36..40)
            .expect("fixture contains the structure size")
            .try_into()
            .expect("structure size is four bytes"),
    ))
    .expect("structure size fits this host");
    let structure_end = 72 + structure_size;

    let mut overlapping_blocks = original.clone();
    put_u32_be(&mut overlapping_blocks, 12, 72);
    let mut misaligned_structure = original.clone();
    put_u32_be(&mut misaligned_structure, 8, 73);
    let mut unterminated_root_name = original.clone();
    unterminated_root_name
        .get_mut(76..strings_offset)
        .expect("root-name fixture range is valid")
        .fill(b'A');
    let mut invalid_string_offset = original.clone();
    put_u32_be(&mut invalid_string_offset, 88, u32::MAX);
    let mut missing_end_token = original;
    put_u32_be(&mut missing_end_token, structure_end - 4, 4);

    for malformed in [
        overlapping_blocks,
        misaligned_structure,
        unterminated_root_name,
        invalid_string_offset,
        missing_end_token,
    ] {
        let error = inspect_bytes(&malformed, |_| {})
            .expect_err("malformed FDT layout must not produce a partial report");
        assert_invalid_format(&error);
    }
}

#[test]
fn rejects_caller_budgets_and_the_fixed_decoded_allowance() {
    let bytes = devicetree_fixture(&sample_tree(), 17).expect("encode sample tree");
    let file_limit = inspect_bytes(&bytes, |input| input.max_file_bytes = 40)
        .expect_err("selected file budget is enforced during stable read");
    assert_resource_constraint(&file_limit);

    let nodes_limit = inspect_bytes(&bytes, |input| input.max_nodes = 4)
        .expect_err("node limit must refuse a partial tree");
    assert_resource_constraint(&nodes_limit);
    let properties_limit = inspect_bytes(&bytes, |input| input.max_properties = 1)
        .expect_err("property limit must refuse a partial tree");
    assert_resource_constraint(&properties_limit);
    let depth_limit = inspect_bytes(&bytes, |input| input.max_depth = 1)
        .expect_err("depth limit must refuse a partial tree");
    assert_resource_constraint(&depth_limit);
    let invalid_input = inspect_bytes(&bytes, |input| input.max_nodes = 0)
        .expect_err("invalid direct provider budgets are rejected");
    assert!(matches!(
        invalid_input.kind(),
        AnalysisErrorKind::Input(input)
            if input.issues.iter().any(|issue| issue.reason == InputIssueReason::InvalidValue)
    ));

    let mut chain = FixtureNode::new("n".repeat(4_000));
    for _ in 1..80 {
        chain = FixtureNode::new("n".repeat(4_000)).with_child(chain);
    }
    let long_path_tree = FixtureNode::new("").with_child(chain);
    let decoded_limit = inspect_tree(&long_path_tree, 17, |input| {
        input.max_nodes = 100;
        input.max_depth = 100;
    })
    .expect_err("expanded node paths share a fixed decoded-byte allowance");
    match decoded_limit.kind() {
        AnalysisErrorKind::ResourceConstraint(error) => {
            assert_eq!(error.resource.as_str(), "memory");
            let reported = error
                .reported_limits
                .as_ref()
                .expect("limit details are present");
            assert_eq!(
                reported.get("limit").and_then(Value::as_str),
                Some("decoded_bytes")
            );
            assert_eq!(
                reported.get("selected").and_then(Value::as_u64),
                Some(
                    u64::try_from(MAX_INSPECT_DEVICETREE_DECODED_BYTES)
                        .expect("fixed limit fits u64")
                )
            );
        }
        other => panic!("expected fixed decoded-byte refusal, got {other:?}"),
    }
}

#[test]
fn cancellation_and_stable_read_leave_the_selected_file_unchanged() {
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    let path = directory.path().join("board.dtb");
    let bytes = devicetree_fixture(&sample_tree(), 17).expect("encode v17 fixture");
    fs::write(&path, &bytes).expect("write temporary DTB");
    let input = InspectDevicetreeInput::new(path.to_string_lossy().into_owned());

    let signal = CancellationSignal::new();
    signal.cancel();
    let cancelled = DevicetreeProvider
        .inspect(&input, &signal)
        .expect_err("cancelled stable read must stop");
    assert!(matches!(cancelled.kind(), AnalysisErrorKind::Cancelled(_)));

    let report = DevicetreeProvider
        .inspect(&input, &CancellationSignal::new())
        .expect("read a stable regular file");
    assert_eq!(report.artifact.sha256, Sha256Digest::of(&bytes));
    assert_eq!(
        fs::read(&path).expect("read source after inspection"),
        bytes
    );
}
