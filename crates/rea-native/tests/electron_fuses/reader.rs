//! Stable Electron fuse image inspection through the public provider API.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::native::electron_fuses::{
    ELECTRON_FUSE_SENTINEL, FuseFormat, InspectElectronFusesInput,
};
use rea_native::ElectronFuseProvider;

fn elf_with_wire(offset: usize, wire: &[u8]) -> Vec<u8> {
    let mut image = vec![0_u8; offset];
    image[..4].copy_from_slice(b"\x7fELF");
    image[4] = 2;
    image[5] = 1;
    image[6] = 1;
    image[18..20].copy_from_slice(&62_u16.to_le_bytes());
    image.extend_from_slice(ELECTRON_FUSE_SENTINEL);
    image.extend_from_slice(wire);
    image
}

fn universal_macho_with_slice(slice: &[u8]) -> Vec<u8> {
    let slice_offset = 32_u32;
    let mut image =
        vec![0_u8; usize::try_from(slice_offset).expect("fixture slice offset fits usize")];
    image[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    image[4..8].copy_from_slice(&1_u32.to_be_bytes());
    image[8..12].copy_from_slice(&0x0100_0007_u32.to_be_bytes());
    image[12..16].copy_from_slice(&3_u32.to_be_bytes());
    image[16..20].copy_from_slice(&slice_offset.to_be_bytes());
    image[20..24].copy_from_slice(
        &u32::try_from(slice.len())
            .expect("fixture slice size fits u32")
            .to_be_bytes(),
    );
    image[24..28].copy_from_slice(&2_u32.to_be_bytes());
    image.extend_from_slice(slice);
    image
}

#[test]
fn reads_a_stable_elf_and_reports_the_exact_wire_and_identity() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("electron");
    let bytes = elf_with_wire(96, &[1, 6, b'1', b'0', b'0', b'1', b'0', b'1']);
    fs::write(&path, &bytes).unwrap();
    let selected = path.to_str().unwrap().to_owned();
    let input = InspectElectronFusesInput::new(selected.clone());

    let report = ElectronFuseProvider
        .inspect(&input, &CancellationSignal::new())
        .unwrap();

    assert_eq!(report.artifact.selected_path, selected);
    assert_eq!(report.artifact.resolved_path, path.to_str().unwrap());
    assert_eq!(
        report.artifact.sha256,
        rea_domain::digest::Sha256Digest::of(&bytes)
    );
    assert_eq!(
        report.artifact.bytes,
        u64::try_from(bytes.len()).expect("fixture artifact size fits u64")
    );
    assert_eq!(report.artifact.format, FuseFormat::Elf);
    assert_eq!(report.slices.len(), 1);
    assert_eq!(report.slices[0].sentinel_count, 1);
    assert_eq!(report.slices[0].sentinels[0].sentinel_offset, 96);
    assert!(report.slices[0].sentinels[0].complete);
}

#[test]
fn sentinel_search_does_not_cross_a_slice_boundary() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("electron");
    let mut slice = vec![0_u8; 64];
    slice[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    slice[4..8].copy_from_slice(&0x0100_0007_u32.to_le_bytes());
    slice[12..16].copy_from_slice(&2_u32.to_le_bytes());
    slice[52..].copy_from_slice(&ELECTRON_FUSE_SENTINEL[..12]);
    let mut image = universal_macho_with_slice(&slice);
    image.extend_from_slice(&ELECTRON_FUSE_SENTINEL[12..]);
    fs::write(&path, image).unwrap();
    let input = InspectElectronFusesInput::new(path.to_str().unwrap());

    let report = ElectronFuseProvider
        .inspect(&input, &CancellationSignal::new())
        .unwrap();

    assert_eq!(report.artifact.format, FuseFormat::MachOUniversal);
    assert!(report.slices[0].sentinels.is_empty());
}

#[test]
fn reports_the_hidden_arm64_universal_slice() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("electron");
    let mut image = vec![0_u8; 192];
    image[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    image[4..8].copy_from_slice(&1_u32.to_be_bytes());
    image[8..12].copy_from_slice(&12_u32.to_be_bytes());
    image[12..16].copy_from_slice(&9_u32.to_be_bytes());
    image[16..20].copy_from_slice(&64_u32.to_be_bytes());
    image[20..24].copy_from_slice(&64_u32.to_be_bytes());
    image[24..28].copy_from_slice(&2_u32.to_be_bytes());
    image[28..32].copy_from_slice(&0x0100_000c_u32.to_be_bytes());
    image[32..36].copy_from_slice(&0_u32.to_be_bytes());
    image[36..40].copy_from_slice(&128_u32.to_be_bytes());
    image[40..44].copy_from_slice(&64_u32.to_be_bytes());
    image[44..48].copy_from_slice(&2_u32.to_be_bytes());
    for offset in [64_usize, 128] {
        image[offset..offset + 4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        image[offset + 4..offset + 8].copy_from_slice(&0x0100_000c_u32.to_le_bytes());
        image[offset + 12..offset + 16].copy_from_slice(&2_u32.to_le_bytes());
        image[offset + 32..offset + 64].copy_from_slice(ELECTRON_FUSE_SENTINEL);
    }
    fs::write(&path, image).unwrap();
    let input = InspectElectronFusesInput::new(path.to_str().unwrap());

    let report = ElectronFuseProvider
        .inspect(&input, &CancellationSignal::new())
        .unwrap();

    assert_eq!(report.slices.len(), 2);
    assert_eq!(report.slices[0].architecture.as_deref(), Some("arm"));
    assert_eq!(report.slices[0].hidden, None);
    assert_eq!(report.slices[1].architecture.as_deref(), Some("arm64"));
    assert_eq!(report.slices[1].hidden, Some(true));
    assert_eq!(report.slices[1].sentinels[0].sentinel_offset, 160);
}

#[test]
fn resolves_app_bundle_dot_suffix_and_rejects_a_symlinked_framework_root() {
    use std::os::unix::fs::symlink;

    let directory = tempfile::tempdir().unwrap();
    let app = directory.path().join("Fixture.app");
    let framework = app.join("Contents/Frameworks/Electron Framework.framework");
    let binary = framework.join("Versions/A/Electron Framework");
    fs::create_dir_all(binary.parent().unwrap()).unwrap();
    let bytes = elf_with_wire(96, &[1, 1, b'1']);
    fs::write(&binary, &bytes).unwrap();
    symlink("A", framework.join("Versions/Current")).unwrap();
    let selected = format!("{}/.", app.display());
    let report = ElectronFuseProvider
        .inspect(
            &InspectElectronFusesInput::new(selected.clone()),
            &CancellationSignal::new(),
        )
        .unwrap();
    assert_eq!(report.artifact.selected_path, selected);
    assert_eq!(report.artifact.resolved_path, binary.to_str().unwrap());
    let parent_selection = format!("{}/Contents/..", app.display());
    let parent_report = ElectronFuseProvider
        .inspect(
            &InspectElectronFusesInput::new(parent_selection.clone()),
            &CancellationSignal::new(),
        )
        .unwrap();
    assert_eq!(parent_report.artifact.selected_path, parent_selection);
    assert_eq!(
        parent_report.artifact.resolved_path,
        binary.to_str().unwrap()
    );

    let outside = directory.path().join("outside.framework");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("Electron Framework"), bytes).unwrap();
    let escaped_app = directory.path().join("Escaped.app");
    let frameworks = escaped_app.join("Contents/Frameworks");
    fs::create_dir_all(&frameworks).unwrap();
    symlink(&outside, frameworks.join("Electron Framework.framework")).unwrap();
    let error = ElectronFuseProvider
        .inspect(
            &InspectElectronFusesInput::new(escaped_app.to_str().unwrap()),
            &CancellationSignal::new(),
        )
        .unwrap_err();
    assert!(matches!(
        error.kind(),
        rea_domain::error::AnalysisErrorKind::Input(_)
    ));
}

#[test]
fn sentinel_search_retains_the_overlap_across_a_read_window() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("electron");
    let offset = 256 * 1024 - 7;
    let bytes = elf_with_wire(offset, &[1, 0]);
    fs::write(&path, &bytes).unwrap();
    let input = InspectElectronFusesInput::new(path.to_str().unwrap());

    let report = ElectronFuseProvider
        .inspect(&input, &CancellationSignal::new())
        .unwrap();

    assert_eq!(report.slices[0].sentinel_count, 1);
    assert_eq!(
        report.slices[0].sentinels[0].sentinel_offset,
        u64::try_from(offset).expect("fixture sentinel offset fits u64")
    );
}
