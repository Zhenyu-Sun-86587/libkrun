use cpuid::{VmSpec, filter_cpuid};
use kvm_bindings::{CpuId, KVM_MAX_CPUID_ENTRIES, Msrs, kvm_cpuid_entry2, kvm_msr_entry};
use kvm_ioctls::{Cap, Kvm, VcpuFd};
use sha2::{Digest, Sha256};

const VERSION_LEAF: u32 = 0x4000_0002;
const VERSION: u32 = u32::from_le_bytes(*b"AZ41");
const XCR0: u32 = 0xe7;
const XSAVE_SIZE: u32 = 0x980;
const CONTRACT: [u8; 32] = [
    0x67, 0x0b, 0x2f, 0x61, 0xb6, 0x65, 0x36, 0x5a, 0x5e, 0xc7, 0x5d, 0xb8, 0xa0, 0x28, 0xf4, 0x72,
    0x94, 0x43, 0xc1, 0xe8, 0xd8, 0x09, 0x3e, 0x7d, 0x10, 0xec, 0xce, 0x1a, 0x8d, 0x38, 0x16, 0x45,
];
const LAYOUT: &[(u32, u32, u32)] = &[
    (2, 0x100, 0x240),
    (5, 0x40, 0x340),
    (6, 0x200, 0x380),
    (7, 0x400, 0x580),
];

pub(crate) fn marked(cpuid: &CpuId) -> bool {
    cpuid
        .as_slice()
        .iter()
        .any(|row| row.function == VERSION_LEAF && row.eax == VERSION)
}

pub(crate) fn apply(cpuid: &mut CpuId, spec: &VmSpec) -> Result<(), String> {
    let find = |leaf, index| {
        cpuid
            .as_slice()
            .iter()
            .find(|row| row.function == leaf && row.index == index)
    };
    if spec.cpu_vendor_id() != b"AuthenticAMD"
        || spec.nested_enabled()
        || !find(1, 0).is_some_and(|row| row.eax == 0x00a7_0f52)
        || !find(0xd, 0).is_some_and(|row| row.eax & XCR0 == XCR0 && row.ecx >= XSAVE_SIZE)
        || !find(0xd, 1).is_some_and(|row| row.eax & 0xf == 0xf)
        || std::arch::x86_64::__cpuid_count(0xd, 0).ecx > 4096
    {
        return Err("AMD Zen 4 migration profile requires AMD family 25/model 117/stepping 2 with AVX-512 XSAVE".into());
    }
    for &(index, size, offset) in LAYOUT {
        let native = std::arch::x86_64::__cpuid_count(0xd, index);
        if (native.eax, native.ebx, native.ecx, native.edx) != (size, offset, 0, 0)
            || !find(0xd, index)
                .is_some_and(|row| (row.eax, row.ebx, row.ecx, row.edx) == (size, offset, 0, 0))
        {
            return Err(format!(
                "AMD Zen 4 migration profile has a different XSAVE component {index}"
            ));
        }
    }
    cpuid.retain(|row| row.function != 0xd || matches!(row.index, 0 | 1 | 2 | 5 | 6 | 7));
    for row in cpuid.as_mut_slice() {
        match (row.function, row.index) {
            (7, 0) => {
                row.ecx &= !((1 << 3) | (1 << 4) | (1 << 7)); // PKU, OSPKE, CET shadow stack
                row.edx &= !((1 << 20) | (1 << 26)); // CET IBT, Intel SPEC_CTRL enumeration
            }
            (0xb, _) if row.ecx & 0xff00 == 0 => row.edx = 0, // AMD's unused topology leaf
            (0xd, 0) => (row.eax, row.ebx, row.ecx, row.edx) = (XCR0, XSAVE_SIZE, XSAVE_SIZE, 0),
            (0xd, 1) => (row.eax, row.ebx, row.ecx, row.edx) = (0xf, XSAVE_SIZE, 0, 0),
            (0x8000_0008, 0) => {
                // Both KVMs expose 48 bits. Zero GuestPhysAddrSize inherits PhysAddrSize.
                if !matches!(row.eax, 0x3030 | 0x30_3030) {
                    return Err(
                        "AMD Zen 4 migration profile requires 48-bit guest address widths".into(),
                    );
                }
                row.eax = 0x3030;
                row.ebx &= !(1 << 19);
            }
            (0x8000_0021, 0) => row.ecx = 0,
            (0x4000_0000, 0) if row.eax == 0x4000_0001 => row.eax = VERSION_LEAF,
            _ => (),
        }
    }
    cpuid
        .push(kvm_cpuid_entry2 {
            function: VERSION_LEAF,
            eax: VERSION,
            ..Default::default()
        })
        .map_err(|error| format!("install the AMD Zen 4 migration profile version: {error:?}"))?;
    if fingerprint(cpuid) != Some(CONTRACT) {
        return Err("KVM does not expose the fixed AMD Zen 4 migration v1 CPUID".into());
    }
    Ok(())
}

pub(crate) fn fingerprint(cpuid: &CpuId) -> Option<[u8; 32]> {
    if !marked(cpuid) {
        return None;
    }
    let mut rows = cpuid.as_slice().to_vec();
    rows.sort_unstable_by_key(|row| (row.function, row.index));
    let mut hash = Sha256::new();
    for mut row in rows {
        match (row.function, row.index) {
            (1, 0) => {
                row.ebx &= 0xffff; // APIC ID and logical CPU count
                row.ecx &= !(1 << 27); // CR4.OSXSAVE
                row.edx &= !(1 << 28); // logical CPU count
            }
            (0xd, 0 | 1) => row.ebx = 0, // current XCR0/XSS-dependent size
            (0x8000_0008, 0) => row.ecx &= !0xff, // logical CPU count
            (0x8000_001d, _) => row.eax &= !(0xfff << 14), // cache sharing count
            (0x8000_001e, 0) => (row.eax, row.ebx, row.ecx) = (0, 0, 0), // APIC topology
            _ => (),
        }
        for field in [
            row.function,
            row.index,
            row.flags,
            row.eax,
            row.ebx,
            row.ecx,
            row.edx,
        ] {
            hash.update(field.to_le_bytes());
        }
    }
    Some(hash.finalize().into())
}

pub(crate) fn read_contract(vcpu: &VcpuFd, configured: &CpuId) -> Result<Option<[u8; 32]>, String> {
    let Some(expected) = fingerprint(configured) else {
        return Ok(None);
    };
    let actual = vcpu
        .get_cpuid2(KVM_MAX_CPUID_ENTRIES)
        .map_err(|error| error.to_string())?;
    if fingerprint(&actual) == Some(expected) {
        Ok(Some(expected))
    } else {
        Err("KVM did not install the AMD Zen 4 migration CPUID contract".into())
    }
}

pub(crate) fn target_cpuid(supported: &CpuId) -> Result<CpuId, String> {
    let spec = VmSpec::new(0, 1, false, false).map_err(|error| format!("{error:?}"))?;
    let mut cpuid = supported.clone();
    filter_cpuid(&mut cpuid, &spec).map_err(|error| format!("{error:?}"))?;
    apply(&mut cpuid, &spec)?;
    Ok(cpuid)
}

/// Measure the AMD Zen 4 migration profile through a fresh, stopped KVM vCPU.
pub fn probe() -> Result<[u8; 32], String> {
    let kvm = Kvm::new().map_err(|error| error.to_string())?;
    let vm = kvm.create_vm().map_err(|error| error.to_string())?;
    let vcpu = vm.create_vcpu(0).map_err(|error| error.to_string())?;
    let supported = kvm
        .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
        .map_err(|error| error.to_string())?;
    let prepared = target_cpuid(&supported)?;
    vcpu.set_cpuid2(&prepared)
        .map_err(|error| error.to_string())?;
    let mut xcrs = vcpu.get_xcrs().map_err(|error| error.to_string())?;
    xcrs.xcrs[0].value = u64::from(XCR0);
    vcpu.set_xcrs(&xcrs).map_err(|error| error.to_string())?;
    if vcpu.get_xcrs().map_err(|error| error.to_string())?.xcrs[0].value != u64::from(XCR0) {
        return Err("KVM did not retain the AMD migration XCR0 mask".into());
    }
    if kvm
        .get_msr_index_list()
        .map_err(|error| error.to_string())?
        .as_slice()
        .contains(&0xda0)
    {
        let mut xss = Msrs::from_entries(&[kvm_msr_entry {
            index: 0xda0,
            ..Default::default()
        }])
        .map_err(|error| format!("{error:?}"))?;
        if vcpu.get_msrs(&mut xss).map_err(|error| error.to_string())? != 1
            || xss.as_slice()[0].data != 0
        {
            return Err(
                "KVM supplied nonzero supervisor XSAVE state for the AMD migration profile".into(),
            );
        }
    }
    let mut xsave = vcpu.get_xsave().map_err(|error| error.to_string())?;
    if vm.check_extension_int(Cap::Xsave2) > std::mem::size_of_val(&xsave) as i32 {
        return Err("the AMD migration reader requires the fixed KVM XSAVE buffer".into());
    }
    let zmm_offset = 0x580 / 4;
    let pattern = u32::from_le_bytes(*b"ZMM!");
    xsave.region[128] |= 1 << 7;
    xsave.region[zmm_offset] = pattern;
    // The measured host layout has no component outside the 4096-byte KVM xsave.
    unsafe { vcpu.set_xsave(&xsave) }.map_err(|error| error.to_string())?;
    let readback = vcpu.get_xsave().map_err(|error| error.to_string())?;
    if readback.region[zmm_offset] != pattern || readback.region[128] & (1 << 7) == 0 {
        return Err("KVM did not retain the AMD migration AVX-512 XSAVE layout".into());
    }
    read_contract(&vcpu, &prepared)?.ok_or_else(|| "AMD Zen 4 CPU profile is absent".into())
}
