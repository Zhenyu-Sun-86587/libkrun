use super::*;

pub(super) fn verify_avx512_xsave(vcpu: &VcpuFd) -> Result<(), Box<dyn std::error::Error>> {
    let mut xsave = vcpu.get_xsave()?;
    let zmm_offset = 0x580 / 4;
    let pattern = u32::from_le_bytes(*b"ZMM!");
    xsave.region[128] |= 1 << 7;
    xsave.region[zmm_offset] = pattern;
    // The production probe has already verified the KVM buffer size.
    unsafe { vcpu.set_xsave(&xsave) }?;
    let readback = vcpu.get_xsave()?;
    assert_eq!(readback.region[zmm_offset], pattern);
    assert_ne!(readback.region[128] & (1 << 7), 0);
    Ok(())
}

#[test]
fn amd_zen4_migration_roundtrips_active_xsave_on_kvm() {
    if std::env::var_os("KRUN_TEST_AMD_ZEN4_MIGRATION").is_some() {
        assert_eq!(probe().expect("measured AMD Zen 4 KVM fixture"), CONTRACT);
    }
}
