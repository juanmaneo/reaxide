//! Subject architecture shared by PE Evidence services.
//!
//! Upstream reference: `upstream:src/domain/peMachine.ts`.

use rea_domain::evidence::BinaryArchitecture;

/// The architecture a PE machine and its PE32/PE32+ format jointly declare, when modeled.
pub(crate) fn pe_subject_architecture(machine: u32, format: &str) -> Option<BinaryArchitecture> {
    let machine_number = match u16::try_from(machine) {
        Ok(machine_number) => machine_number,
        Err(_) => return None,
    };
    let architecture = BinaryArchitecture::from_pe_machine(machine_number)?;
    let expected_bits = match architecture {
        BinaryArchitecture::X86 | BinaryArchitecture::Arm => "pe32",
        BinaryArchitecture::X86_64 | BinaryArchitecture::Arm64 => "pe32-plus",
        _ => return None,
    };
    (format == expected_bits).then_some(architecture)
}
