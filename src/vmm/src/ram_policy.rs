// SPDX-License-Identifier: Apache-2.0
use vm_memory::{Address, GuestMemory, GuestMemoryMmap, GuestMemoryRegion, GuestRegionMmap};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum RamPolicy {
    #[default]
    Default,
    TransparentHugePages,
    TrustedKsm,
}

pub(crate) fn require_process_ksm_disabled() -> Result<(), &'static str> {
    // The kernel can inherit process-wide KSM across exec. Such a process
    // could enroll unrelated mappings independently of our per-RAM policy.
    const PR_GET_MEMORY_MERGE: libc::c_int = 68;
    // SAFETY: this is a read-only query with no pointer arguments.
    match unsafe { libc::prctl(PR_GET_MEMORY_MERGE, 0, 0, 0, 0) } {
        0 => Ok(()),
        -1 if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) => Ok(()),
        -1 => Err("cannot verify process-wide KSM"),
        _ => Err("VM execution requires process-wide KSM to be disabled"),
    }
}

impl RamPolicy {
    pub(crate) fn apply(self, memory: &GuestMemoryMmap, device_gpas: &[u64]) {
        if self == Self::Default {
            return;
        }
        for region in memory.iter() {
            if !device_gpas.contains(&region.start_addr().raw_value()) {
                self.apply_region(region);
            }
        }
    }

    pub(crate) fn apply_region(self, region: &GuestRegionMmap) {
        let advice: &[i32] = match self {
            Self::Default => &[],
            Self::TransparentHugePages => &[libc::MADV_HUGEPAGE],
            Self::TrustedKsm => &[libc::MADV_NOHUGEPAGE, libc::MADV_MERGEABLE],
        };
        for &operation in advice {
            // SAFETY: this is the live mapping owned by the guest RAM region.
            if unsafe { libc::madvise(region.as_ptr().cast(), region.len() as usize, operation) }
                != 0
            {
                log::debug!("guest RAM madvise({operation}): {}", std::io::Error::last_os_error());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::GuestAddress;

    fn flags(addr: usize) -> Vec<String> {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut inside = false;
        for line in smaps.lines() {
            if let Some((start, end)) = line.split_whitespace().next().and_then(|s| s.split_once('-'))
                && let (Ok(start), Ok(end)) = (usize::from_str_radix(start, 16), usize::from_str_radix(end, 16))
            {
                inside = (start..end).contains(&addr);
            }
            if inside && let Some(values) = line.strip_prefix("VmFlags:") {
                return values.split_whitespace().map(str::to_string).collect();
            }
        }
        panic!("missing guest VMA at {addr:x}");
    }

    #[test]
    fn applies_only_the_selected_guest_ram_policy() {
        let memory = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0), 2 << 20),
            (GuestAddress(4 << 20), 2 << 20),
        ]).unwrap();
        let ram = memory.get_host_address(GuestAddress(0)).unwrap() as usize;
        let device = memory.get_host_address(GuestAddress(4 << 20)).unwrap() as usize;
        RamPolicy::TransparentHugePages.apply(&memory, &[4 << 20]);
        assert!(flags(ram).iter().any(|flag| flag == "hg"));
        assert!(!flags(device).iter().any(|flag| flag == "hg"));
        RamPolicy::TrustedKsm.apply(&memory, &[4 << 20]);
        let actual = flags(ram);
        assert!(actual.iter().any(|flag| flag == "nh"));
        assert!(actual.iter().any(|flag| flag == "mg"));
        assert!(!flags(device).iter().any(|flag| flag == "mg"));
    }
}
