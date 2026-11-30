// SPDX-License-Identifier: Apache-2.0
//! x86_64 KVM bitmap dirty-epoch tracking for live migration RAM precopy.
//!
//! Tracks guest RAM mutations across live epochs by combining:
//! - KVM's per-memslot dirty-page bitmap (`KVM_MEM_LOG_DIRTY_PAGES`, using
//!   `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` + `KVM_CLEAR_DIRTY_LOG` when
//!   available and falling back to legacy `KVM_GET_DIRTY_LOG` auto-reprotect),
//! - `vm-memory`'s toggleable `TrackedBitmap` covering all proven userspace /
//!   virtio / DMA writes into guest RAM, and
//! - Region- and process-level `untracked_mutations` counters that immediately
//!   taint an active epoch on any balloon reclaim/hint, DAX remap, hot-add, or
//!   `MAP_FIXED` rebase so callers safely fall back to full capture.
//!
//! Ordering invariant for live rounds:
//! 1. Every userspace writer marks `TrackedBitmap` strictly AFTER writing
//!    bytes (`SeqCst`).
//! 2. Each live harvest clears and re-arms KVM write-protection AND atomically
//!    drains `TrackedBitmap::get_and_reset()` (`SeqCst`) strictly BEFORE
//!    reading guest RAM bytes for that round.
//! 3. Final frozen harvest runs AFTER vCPUs are paused and ALL devices are
//!    quiesced/drained, and BEFORE any `MAP_FIXED` RAM adoption/rebase.

use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use vm_memory::{Address, Bytes, GuestAddress, GuestMemory, GuestMemoryRegion};

use crate::{Vmm, VmmRunState};

pub const PAGE_SIZE: usize = 4096;
pub const CHUNK_SIZE: usize = 1024 * 1024;

/// Description of one contiguous guest RAM region in flattened `memory.bin` order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DirtyRegionDesc {
    pub gpa: u64,
    pub length: u64,
}

/// Static + dynamic audit result determining whether x86_64 KVM bitmap
/// dirty-epoch precopy is proven safe on this VM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DirtyEpochCoverage {
    pub supported: bool,
    pub blocker: Option<String>,
    pub manual_protect_available: bool,
    pub page_size: usize,
    pub chunk_size: usize,
    pub total_ram_bytes: u64,
    pub regions: Vec<DirtyRegionDesc>,
}

#[derive(Clone, Debug)]
struct DirtyRegionLayout {
    slot: u32,
    gpa: u64,
    length: u64,
    flat_offset: u64,
}

/// Per-round statistics produced by a live or frozen harvest.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HarvestCounts {
    pub kvm_dirty_pages: u64,
    pub userspace_dirty_pages: u64,
    pub combined_dirty_pages: u64,
    pub repeated_dirty_pages: u64,
    pub harvest_us: u64,
}

/// Final delta captured once vCPUs are paused and all devices are quiesced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FrozenDirtyDelta {
    pub session: u32,
    pub hold_token: String,
    pub epoch: u32,
    pub manual_protect: bool,
    pub coverage_verified: bool,
    pub taint_reason: Option<String>,
    pub regions: Vec<DirtyRegionDesc>,
    pub total_ram_bytes: u64,
    pub chunk_size: usize,
    pub total_chunks: usize,
    pub kvm_dirty_pages: u64,
    pub userspace_dirty_pages: u64,
    pub combined_dirty_pages: u64,
    pub repeated_dirty_pages: u64,
    pub dirty_chunks: Vec<usize>,
    pub harvest_us: u64,
}

/// Immutable round response streamed outside the VMM mutex.
pub struct PrecopyRoundExport {
    header: Vec<u8>,
    payload: Vec<u8>,
}

impl PrecopyRoundExport {
    pub fn send_to(&self, mut stream: &UnixStream) -> io::Result<()> {
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(&self.header)?;
        if !self.payload.is_empty() {
            stream.write_all(&self.payload)?;
        }
        Ok(())
    }
}

/// Active dirty-epoch tracking session bound to one migration attempt.
pub(crate) struct DirtyEpochSession {
    pub(crate) session: u32,
    pub(crate) nonce: u128,
    pub(crate) manual_protect: bool,
    pub(crate) epoch: u32,
    regions: Vec<DirtyRegionLayout>,
    total_ram_bytes: u64,
    total_chunks: usize,
    baseline_global_untracked: u64,
    baseline_region_untracked: Vec<u64>,
    baseline_slot_count: usize,
    tainted_reason: Option<String>,
    /// Union of all 4 KiB pages seen dirty in any earlier round, per region.
    seen_dirty_pages: Vec<Vec<u64>>,
    /// Per-region bitmask of 4 KiB pages whose KVM write-protection has been
    /// armed (`KVM_CLEAR_DIRTY_LOG` called, or legacy auto-protect active).
    /// Pages with bit=0 still have `KVM_DIRTY_LOG_INITIALLY_SET` pending and
    /// their chunks remain marked in `pending_chunks`.
    armed_pages: Vec<Vec<u64>>,
    /// Per-chunk flag indicating KVM write-protection is armed for all pages
    /// covered by this 1 MiB chunk.
    armed_chunks: Vec<bool>,
    /// 1 MiB flattened chunks that must still be transferred (either baseline
    /// or dirtied since last sent).
    pending_chunks: Vec<bool>,
    /// Monotonic cursor for the initial full-RAM baseline sweep so hot
    /// low-memory pages cannot starve unvisited high-memory baseline chunks.
    baseline_cursor: usize,
}

impl DirtyEpochSession {
    fn region_descs(&self) -> Vec<DirtyRegionDesc> {
        self.regions
            .iter()
            .map(|r| DirtyRegionDesc {
                gpa: r.gpa,
                length: r.length,
            })
            .collect()
    }
}

fn parse_precopy_token(arguments: &str) -> Result<(u32, u128, Vec<&str>), String> {
    let mut words = arguments.split_ascii_whitespace();
    let session = words
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|s| *s != 0)
        .ok_or("EINVAL expected a nonzero precopy session")?;
    let nonce = words
        .next()
        .filter(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        .and_then(|s| u128::from_str_radix(s, 16).ok())
        .filter(|s| *s != 0)
        .ok_or("EINVAL expected a 128-bit precopy hold token")?;
    Ok((session, nonce, words.collect()))
}

fn is_all_zero(buf: &[u8]) -> bool {
    let (prefix, middle, suffix) = unsafe { buf.align_to::<u128>() };
    prefix.iter().all(|&b| b == 0)
        && middle.iter().all(|&w| w == 0)
        && suffix.iter().all(|&b| b == 0)
}

fn mark_dirty_chunks_for_bitmap(
    region: &DirtyRegionLayout,
    bitmap: &[u64],
    pending_chunks: &mut [bool],
) -> usize {
    let mut marked_chunks = 0usize;
    let total_pages = (region.length as usize) / PAGE_SIZE;
    for (word_idx, &word) in bitmap.iter().enumerate() {
        let mut w = word;
        while w != 0 {
            let bit = w.trailing_zeros() as usize;
            let page_idx = word_idx * 64 + bit;
            if page_idx < total_pages {
                let byte_start = region.flat_offset + (page_idx as u64) * (PAGE_SIZE as u64);
                let byte_end = byte_start + (PAGE_SIZE as u64);
                let start_chunk = (byte_start / (CHUNK_SIZE as u64)) as usize;
                let end_chunk = ((byte_end - 1) / (CHUNK_SIZE as u64)) as usize;
                for chunk in pending_chunks
                    .iter_mut()
                    .take(end_chunk + 1)
                    .skip(start_chunk)
                {
                    if !*chunk {
                        *chunk = true;
                        marked_chunks += 1;
                    }
                }
            }
            w &= w - 1;
        }
    }
    marked_chunks
}

/// Read one flattened chunk into `out` and return `Ok(true)` if any byte is
/// non-zero, or `Ok(false)` if the entire chunk is zero.
///
/// For `MAP_SHARED` `memfd`-backed regions (including empty virtio-fs SHM/DAX
/// apertures), uses `SEEK_DATA`/`SEEK_HOLE` to skip unallocated holes without
/// faulting new zero pages or triggering synchronous `MADV_HUGEPAGE` compaction
/// in `shmem`.
fn read_flat_chunk_nonzero(
    mem: &crate::GuestMemoryMmap,
    regions: &[DirtyRegionLayout],
    flat_offset: u64,
    out: &mut [u8],
) -> Result<bool, String> {
    let mut remaining = out.len();
    let mut dst_pos = 0usize;
    let mut cur_flat = flat_offset;
    let mut any_present_data = false;

    for region in regions {
        if remaining == 0 {
            break;
        }
        let region_end = region.flat_offset + region.length;
        if cur_flat >= region_end {
            continue;
        }
        if cur_flat < region.flat_offset {
            return Err(format!(
                "flat offset {cur_flat:#x} falls before region start {:#x}",
                region.flat_offset
            ));
        }
        let within = cur_flat - region.flat_offset;
        let take = (region.length - within).min(remaining as u64) as usize;
        let guest_region = mem
            .find_region(GuestAddress(region.gpa))
            .ok_or_else(|| format!("missing guest memory region at {:#x}", region.gpa))?;

        let mut handled_sparse = false;
        if let Some(fo) = guest_region.file_offset() {
            if (guest_region.flags() & libc::MAP_SHARED) != 0 {
                let fd = fo.file().as_raw_fd();
                let base = fo.start() + within;
                let end = base + (take as u64);
                let mut pos = base;
                let mut ok = true;
                while pos < end {
                    let next_data = unsafe { libc::lseek(fd, pos as libc::off_t, libc::SEEK_DATA) };
                    if next_data < 0 {
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::ENXIO) {
                            // Rest of [pos..end) is an unallocated zero hole.
                            if any_present_data {
                                let hole_start = dst_pos + (pos - base) as usize;
                                out[hole_start..dst_pos + take].fill(0);
                            }
                            break;
                        }
                        ok = false;
                        break;
                    }
                    let next_data = next_data as u64;
                    if next_data >= end {
                        if any_present_data {
                            let hole_start = dst_pos + (pos - base) as usize;
                            out[hole_start..dst_pos + take].fill(0);
                        }
                        break;
                    }
                    // First present data byte inside [base..end): backfill any
                    // earlier skipped prefix of `out` with zeros once.
                    if !any_present_data {
                        out[..dst_pos + (next_data - base) as usize].fill(0);
                        any_present_data = true;
                    } else if next_data > pos {
                        let hole_start = dst_pos + (pos - base) as usize;
                        let hole_end = dst_pos + (next_data - base) as usize;
                        out[hole_start..hole_end].fill(0);
                    }
                    let next_hole =
                        unsafe { libc::lseek(fd, next_data as libc::off_t, libc::SEEK_HOLE) };
                    let data_end = if next_hole < 0 {
                        end
                    } else {
                        (next_hole as u64).min(end).max(next_data + 1)
                    };
                    let seg_len = (data_end - next_data) as usize;
                    let seg_dst = dst_pos + (next_data - base) as usize;
                    let seg_gpa = region.gpa + within + (next_data - base);
                    mem.read_slice(&mut out[seg_dst..seg_dst + seg_len], GuestAddress(seg_gpa))
                        .map_err(|e| format!("read guest RAM at {seg_gpa:#x}: {e:?}"))?;
                    pos = data_end;
                }
                if ok {
                    handled_sparse = true;
                }
            }
        }

        if !handled_sparse {
            if !any_present_data && dst_pos > 0 {
                out[..dst_pos].fill(0);
            }
            any_present_data = true;
            mem.read_slice(
                &mut out[dst_pos..dst_pos + take],
                GuestAddress(region.gpa + within),
            )
            .map_err(|e| format!("read guest RAM at {:#x}: {e:?}", region.gpa + within))?;
        }

        dst_pos += take;
        cur_flat += take as u64;
        remaining -= take;
    }

    if remaining != 0 {
        return Err(format!(
            "truncated flat RAM chunk read at {flat_offset:#x} ({remaining} bytes short)"
        ));
    }
    if !any_present_data {
        return Ok(false);
    }
    Ok(!is_all_zero(out))
}

impl Vmm {
    /// Compute the region layout and check every invariant required to prove
    /// complete write coverage for x86_64 KVM bitmap dirty-epoch precopy.
    pub fn dirty_epoch_coverage(&self) -> DirtyEpochCoverage {
        let manual_protect_available = self.vm.supports_manual_dirty_log_protect();
        let mut regions = Vec::new();
        let mut total_ram_bytes = 0u64;
        for region in self.guest_memory.iter() {
            regions.push(DirtyRegionDesc {
                gpa: region.start_addr().raw_value(),
                length: region.len(),
            });
            total_ram_bytes = total_ram_bytes.saturating_add(region.len());
        }

        let blocker = self.dirty_epoch_blocker().err();
        DirtyEpochCoverage {
            supported: blocker.is_none(),
            blocker,
            manual_protect_available,
            page_size: PAGE_SIZE,
            chunk_size: CHUNK_SIZE,
            total_ram_bytes,
            regions,
        }
    }

    fn dirty_epoch_blocker(&self) -> Result<Vec<DirtyRegionLayout>, String> {
        if self.restore_incomplete {
            return Err("lazy RAM restore is still incomplete".into());
        }
        if self.ram_remap_failure.is_some() {
            return Err("guest RAM mapping is in a failed state".into());
        }
        if self.demand_pager.is_some() {
            return Err("demand-paged guest RAM is not eligible for bitmap precopy".into());
        }
        if self.prototype_memory.is_some() || self.prototype_cpu_topology.is_some() {
            return Err("live resize topology is not eligible for bitmap precopy".into());
        }
        self.mmio_device_manager.dirty_epoch_device_audit()?;

        let slots = self.vm.memory_slots();
        let mem_regions: Vec<_> = self.guest_memory.iter().collect();
        if slots.is_empty() || slots.len() != mem_regions.len() {
            return Err(format!(
                "KVM memory slot count ({}) does not match GuestMemoryMmap regions ({})",
                slots.len(),
                mem_regions.len()
            ));
        }

        let mut layout = Vec::with_capacity(slots.len());
        let mut flat_offset = 0u64;
        for (slot, region) in slots.iter().zip(mem_regions.iter()) {
            let gpa = region.start_addr().raw_value();
            let length = region.len();
            let host = region.as_ptr() as u64;
            if length == 0 || !length.is_multiple_of(PAGE_SIZE as u64) || !gpa.is_multiple_of(PAGE_SIZE as u64) {
                return Err(format!(
                    "region gpa={gpa:#x} length={length:#x} is not 4 KiB page aligned"
                ));
            }
            if slot.guest_phys_addr != gpa
                || slot.memory_size != length
                || slot.userspace_addr != host
            {
                return Err(format!(
                    "KVM slot {} does not match GuestMemoryMmap region at {gpa:#x}",
                    slot.slot
                ));
            }
            layout.push(DirtyRegionLayout {
                slot: slot.slot,
                gpa,
                length,
                flat_offset,
            });
            flat_offset = flat_offset
                .checked_add(length)
                .ok_or("total guest RAM size overflows u64")?;
        }
        Ok(layout)
    }

    fn disable_dirty_tracking_hardware(&mut self) {
        if let Err(e) = self.vm.set_dirty_logging(false) {
            error!("failed to disable KVM dirty logging: {e}");
        }
        for region in self.guest_memory.iter() {
            region.region_bitmap().disable_and_reset();
        }
        if let Some(balloon) = &self.balloon {
            balloon
                .lock()
                .unwrap()
                .keep_reported_pages_during_precopy(false);
        }
    }

    fn current_region_untracked_counts(&self) -> Vec<u64> {
        self.guest_memory
            .iter()
            .map(|r| r.region_bitmap().untracked_mutations())
            .collect()
    }

    fn check_session_taint(&self, session: &DirtyEpochSession) -> Option<String> {
        if let Some(reason) = &session.tainted_reason {
            return Some(reason.clone());
        }
        if self.vm.memory_slots().len() != session.baseline_slot_count {
            return Some("KVM memory slot layout changed during precopy".into());
        }
        if devices::virtio::untracked_memory_mutations() != session.baseline_global_untracked {
            return Some("untracked memory mutation (balloon/hint/DAX/remap) occurred during precopy".into());
        }
        let current_region_untracked = self.current_region_untracked_counts();
        if current_region_untracked != session.baseline_region_untracked {
            return Some("region-level untracked memory mutation occurred during precopy".into());
        }
        if let Err(blocker) = self.dirty_epoch_blocker() {
            return Some(blocker);
        }
        None
    }

    /// Harvest and (when `rearm` is true) re-arm both KVM's dirty log and
    /// `vm-memory`'s `TrackedBitmap` across all regions.
    fn harvest_dirty_bitmaps(
        &mut self,
        rearm: bool,
    ) -> Result<(HarvestCounts, Vec<Vec<u64>>), String> {
        let started = Instant::now();
        let (manual_protect, regions) = {
            let s = self
                .dirty_epoch
                .as_ref()
                .ok_or("no active dirty epoch session")?;
            (s.manual_protect, s.regions.clone())
        };

        let mut kvm_dirty_pages = 0u64;
        let mut userspace_dirty_pages = 0u64;
        let mut combined_dirty_pages = 0u64;
        let mut repeated_dirty_pages = 0u64;
        let mut combined_per_region = Vec::with_capacity(regions.len());

        let mem_regions: Vec<_> = self.guest_memory.iter().collect();
        if mem_regions.len() != regions.len() {
            return Err("guest memory region count changed during dirty harvest".into());
        }

        for (idx, (layout, region)) in regions.iter().zip(mem_regions.iter()).enumerate() {
            let total_pages = (layout.length as usize) / PAGE_SIZE;
            let needed_words = total_pages.div_ceil(64);
            let slot_has_armed_pages = {
                let armed = &self.dirty_epoch.as_ref().unwrap().armed_pages[idx];
                armed.iter().any(|&w| w != 0)
            };

            let mut kvm_bm = if manual_protect && !slot_has_armed_pages {
                // No pages in this slot have been armed yet; their dirty bits
                // are still 1 from KVM_DIRTY_LOG_INITIALLY_SET and their
                // chunks are already marked pending.
                vec![0u64; needed_words]
            } else {
                let mut raw = self
                    .vm
                    .get_dirty_log_slot(layout.slot, layout.length)
                    .map_err(|e| format!("KVM_GET_DIRTY_LOG slot {}: {e}", layout.slot))?;
                if manual_protect {
                    let armed = &self.dirty_epoch.as_ref().unwrap().armed_pages[idx];
                    for (word, &mask) in raw.iter_mut().zip(armed.iter()) {
                        *word &= mask;
                    }
                    if rearm && raw.iter().any(|&w| w != 0) {
                        // Re-arm KVM write-protection ONLY for already-armed
                        // dirty pages, strictly BEFORE reading RAM.
                        let mut clear_bm = raw.clone();
                        self.vm
                            .clear_dirty_log_slot(layout.slot, layout.length, &mut clear_bm)
                            .map_err(|e| {
                                format!("KVM_CLEAR_DIRTY_LOG slot {}: {e}", layout.slot)
                            })?;
                    }
                }
                raw
            };

            // Atomically harvest + reset userspace TrackedBitmap (SeqCst).
            let mut us_bm = region.region_bitmap().get_and_reset();
            if us_bm.len() < kvm_bm.len() {
                us_bm.resize(kvm_bm.len(), 0);
            } else if kvm_bm.len() < us_bm.len() {
                kvm_bm.resize(us_bm.len(), 0);
            }

            // Mask trailing padding bits beyond region page count.
            let rem = (total_pages % 64) as u32;
            if rem != 0 && !kvm_bm.is_empty() {
                let mask = (1u64 << rem) - 1;
                let last = kvm_bm.len() - 1;
                kvm_bm[last] &= mask;
                us_bm[last] &= mask;
            }

            let session = self.dirty_epoch.as_mut().unwrap();
            let seen = &mut session.seen_dirty_pages[idx];
            if seen.len() < kvm_bm.len() {
                seen.resize(kvm_bm.len(), 0);
            }

            let mut combined = Vec::with_capacity(kvm_bm.len());
            for (word_idx, (&k, &u)) in kvm_bm.iter().zip(us_bm.iter()).enumerate() {
                let c = k | u;
                kvm_dirty_pages += k.count_ones() as u64;
                userspace_dirty_pages += u.count_ones() as u64;
                combined_dirty_pages += c.count_ones() as u64;
                repeated_dirty_pages += (c & seen[word_idx]).count_ones() as u64;
                seen[word_idx] |= c;
                combined.push(c);
            }

            mark_dirty_chunks_for_bitmap(layout, &combined, &mut session.pending_chunks);
            combined_per_region.push(combined);
        }

        Ok((
            HarvestCounts {
                kvm_dirty_pages,
                userspace_dirty_pages,
                combined_dirty_pages,
                repeated_dirty_pages,
                harvest_us: started.elapsed().as_micros() as u64,
            },
            combined_per_region,
        ))
    }

    /// Start a new x86_64 KVM bitmap dirty-epoch session on a live VM.
    pub fn start_dirty_epoch(&mut self, session: u32, nonce: u128) -> Result<DirtyEpochCoverage, String> {
        if self.run_state != VmmRunState::Running {
            return Err("EBUSY dirty-epoch precopy requires a running VM".into());
        }
        if self.dirty_epoch.is_some() {
            self.abort_dirty_epoch();
        }
        let regions = self
            .dirty_epoch_blocker()
            .map_err(|e| format!("ENOTSUP {e}"))?;
        let total_ram_bytes: u64 = regions.iter().map(|r| r.length).sum();
        let total_chunks = (total_ram_bytes as usize).div_ceil(CHUNK_SIZE);

        let manual_protect = self.vm.enable_manual_dirty_log_protect();

        // The guest can report free pages while idle, including during the
        // first baseline read. A discard bypasses KVM dirty logging. Hold the
        // device lock to finish any in-flight discard before taking the taint
        // baseline, then acknowledge new reports without changing RAM.
        if let Some(balloon) = &self.balloon {
            balloon
                .lock()
                .unwrap()
                .keep_reported_pages_during_precopy(true);
        }

        // Snapshot untracked counters BEFORE enabling bitmaps so any mutation
        // from this instant onward is guaranteed to be detected.
        let baseline_global_untracked = devices::virtio::untracked_memory_mutations();
        let baseline_region_untracked = self.current_region_untracked_counts();

        for region in self.guest_memory.iter() {
            region.region_bitmap().enable_and_reset();
        }
        if let Err(e) = self.vm.set_dirty_logging(true) {
            self.disable_dirty_tracking_hardware();
            return Err(format!("EIO enable KVM dirty logging: {e}"));
        }

        // With `KVM_DIRTY_LOG_INITIALLY_SET` (`manual_protect == true`), KVM
        // initializes every dirty bit to 1 without eagerly splitting 2 MiB TDP
        // huge pages up front. Each chunk is armed via `KVM_CLEAR_DIRTY_LOG`
        // lazily and strictly BEFORE its bytes are read in a live round,
        // avoiding multi-second `tdp_mmu_split_huge_pages_root` stalls at start.
        // In legacy auto-reprotect mode, `KVM_SET_USER_MEMORY_REGION` already
        // write-protected all slots; drain the initial bitmap once.
        if !manual_protect {
            for layout in &regions {
                if let Err(e) = self
                    .vm
                    .get_dirty_log_slot(layout.slot, layout.length)
                    .map(|_| ())
                    .map_err(|e| format!("arm KVM_GET_DIRTY_LOG slot {}: {e}", layout.slot))
                {
                    self.disable_dirty_tracking_hardware();
                    return Err(format!("EIO {e}"));
                }
            }
        }

        let seen_dirty_pages: Vec<Vec<u64>> = regions
            .iter()
            .map(|r| vec![0u64; ((r.length as usize) / PAGE_SIZE).div_ceil(64)])
            .collect();
        let armed_pages: Vec<Vec<u64>> = regions
            .iter()
            .map(|r| {
                let total_pages = (r.length as usize) / PAGE_SIZE;
                let words = total_pages.div_ceil(64);
                if manual_protect {
                    vec![0u64; words]
                } else {
                    let mut mask = vec![!0u64; words];
                    let rem = (total_pages % 64) as u32;
                    if rem != 0 && !mask.is_empty() {
                        mask[words - 1] = (1u64 << rem) - 1;
                    }
                    mask
                }
            })
            .collect();

        let coverage = DirtyEpochCoverage {
            supported: true,
            blocker: None,
            manual_protect_available: manual_protect,
            page_size: PAGE_SIZE,
            chunk_size: CHUNK_SIZE,
            total_ram_bytes,
            regions: regions
                .iter()
                .map(|r| DirtyRegionDesc {
                    gpa: r.gpa,
                    length: r.length,
                })
                .collect(),
        };

        self.dirty_epoch = Some(DirtyEpochSession {
            session,
            nonce,
            manual_protect,
            epoch: 0,
            regions,
            total_ram_bytes,
            total_chunks,
            baseline_global_untracked,
            baseline_region_untracked,
            baseline_slot_count: self.vm.memory_slots().len(),
            tainted_reason: None,
            seen_dirty_pages,
            armed_pages,
            armed_chunks: vec![!manual_protect; total_chunks],
            pending_chunks: vec![true; total_chunks],
            baseline_cursor: 0,
        });

        Ok(coverage)
    }

    /// Lazily arm KVM write-protection for a batch of chunks in AT MOST ONE
    /// `KVM_CLEAR_DIRTY_LOG` ioctl per touched memslot, avoiding per-chunk
    /// global KVM TLB flushes while keeping huge-page splits bounded per round.
    fn arm_chunk_batch(&mut self, chunk_indices: &[usize]) -> Result<(), String> {
        let (manual_protect, total_ram_bytes, regions) = {
            let s = self
                .dirty_epoch
                .as_ref()
                .ok_or("no active dirty epoch session")?;
            (s.manual_protect, s.total_ram_bytes, s.regions.clone())
        };
        if !manual_protect {
            return Ok(());
        }

        let mut to_clear: Vec<Option<(u64, u64, Vec<u64>)>> = vec![None; regions.len()];
        let mut newly_armed_chunks = Vec::new();
        {
            let s = self.dirty_epoch.as_ref().unwrap();
            for &chunk_idx in chunk_indices {
                if s.armed_chunks[chunk_idx] {
                    continue;
                }
                newly_armed_chunks.push(chunk_idx);
                let flat_start = (chunk_idx as u64) * (CHUNK_SIZE as u64);
                let flat_end = (flat_start + CHUNK_SIZE as u64).min(total_ram_bytes);
                for (ridx, region) in regions.iter().enumerate() {
                    let reg_start = region.flat_offset;
                    let reg_end = reg_start + region.length;
                    if flat_end <= reg_start || flat_start >= reg_end {
                        continue;
                    }
                    let ov_start = flat_start.max(reg_start);
                    let ov_end = flat_end.min(reg_end);
                    let start_page = (ov_start - reg_start) / (PAGE_SIZE as u64);
                    let end_page = (ov_end - reg_start).div_ceil(PAGE_SIZE as u64);
                    let slot_pages = (region.length as usize) / PAGE_SIZE;
                    let entry = to_clear[ridx].get_or_insert_with(|| {
                        (u64::MAX, 0, vec![0u64; slot_pages.div_ceil(64)])
                    });
                    entry.0 = entry.0.min(start_page);
                    entry.1 = entry.1.max(end_page);
                    for p in start_page..end_page {
                        let w = (p / 64) as usize;
                        let bit = 1u64 << (p % 64);
                        if (s.armed_pages[ridx][w] & bit) == 0 {
                            entry.2[w] |= bit;
                        }
                    }
                }
            }
        }
        if newly_armed_chunks.is_empty() {
            return Ok(());
        }

        for (ridx, entry) in to_clear.into_iter().enumerate() {
            let Some((min_page, max_page, mut full_bm)) = entry else {
                continue;
            };
            if min_page >= max_page {
                continue;
            }
            let region = &regions[ridx];
            let slot_total_pages = region.length.div_ceil(PAGE_SIZE as u64);
            let aligned_first = min_page & !63;
            let aligned_end = ((max_page + 63) & !63).min(slot_total_pages);
            let first_word = (aligned_first / 64) as usize;
            let end_word = (aligned_end.div_ceil(64)) as usize;
            let slice = &mut full_bm[first_word..end_word];
            if slice.iter().any(|&w| w != 0) {
                self.vm
                    .clear_dirty_log_window(
                        region.slot,
                        region.length,
                        aligned_first,
                        aligned_end - aligned_first,
                        slice,
                    )
                    .map_err(|e| {
                        format!(
                            "arm KVM_CLEAR_DIRTY_LOG slot {} pages {aligned_first}..{aligned_end}: {e}",
                            region.slot
                        )
                    })?;
            }
            let armed = &mut self.dirty_epoch.as_mut().unwrap().armed_pages[ridx];
            for (dst, &src) in armed[first_word..end_word].iter_mut().zip(slice.iter()) {
                *dst |= src;
            }
        }

        let s = self.dirty_epoch.as_mut().unwrap();
        for chunk_idx in newly_armed_chunks {
            s.armed_chunks[chunk_idx] = true;
        }
        Ok(())
    }

    /// Abort any active dirty-epoch session and unconditionally turn off KVM
    /// dirty logging and userspace `TrackedBitmap`.
    pub fn abort_dirty_epoch(&mut self) {
        self.dirty_epoch = None;
        self.disable_dirty_tracking_hardware();
    }

    /// Harvest one live dirty epoch, re-arm tracking BEFORE reading, and
    /// return up to `max_bytes` of non-zero dirty 1 MiB chunks.
    pub fn read_live_dirty_epoch_round(
        &mut self,
        session_id: u32,
        nonce: u128,
        expected_round: u32,
        max_bytes: Option<usize>,
    ) -> Result<PrecopyRoundExport, String> {
        if self.run_state != VmmRunState::Running {
            return Err("EBUSY VM is not running".into());
        }
        let (manual_protect, regions, total_ram_bytes, total_chunks) = {
            let s = self
                .dirty_epoch
                .as_ref()
                .filter(|s| s.session == session_id && s.nonce == nonce)
                .ok_or("ESTALE unknown precopy session")?;
            if expected_round == 0 || expected_round != s.epoch + 1 {
                return Err(format!(
                    "ESTALE expected precopy round {}, got {}",
                    s.epoch + 1,
                    expected_round
                ));
            }
            if let Some(reason) = self.check_session_taint(s) {
                let descs = s.region_descs();
                let total_ram = s.total_ram_bytes;
                let total_c = s.total_chunks;
                let mp = s.manual_protect;
                self.abort_dirty_epoch();
                let header = format!(
                    "OK {}\n",
                    serde_json::json!({
                        "protocol": "PrecopyControl/1",
                        "session": session_id,
                        "hold_token": format!("{nonce:032x}"),
                        "round": expected_round,
                        "manual_protect": mp,
                        "tainted": true,
                        "taint_reason": reason,
                        "regions": descs,
                        "total_ram_bytes": total_ram,
                        "chunk_size": CHUNK_SIZE,
                        "total_chunks": total_c,
                        "kvm_dirty_pages": 0,
                        "userspace_dirty_pages": 0,
                        "combined_dirty_pages": 0,
                        "repeated_dirty_pages": 0,
                        "dirty_chunks_this_round": 0,
                        "data_chunks": Vec::<usize>::new(),
                        "zero_chunks": Vec::<usize>::new(),
                        "remaining_pending_chunks": total_c,
                        "payload_bytes": 0,
                        "harvest_us": 0,
                        "read_us": 0,
                    })
                )
                .into_bytes();
                return Ok(PrecopyRoundExport {
                    header,
                    payload: Vec::new(),
                });
            }
            (s.manual_protect, s.regions.clone(), s.total_ram_bytes, s.total_chunks)
        };

        // Always harvest + re-arm strictly BEFORE reading guest RAM bytes.
        let (counts, _) = self.harvest_dirty_bitmaps(true)?;

        // Check taint again after harvest in case a balloon/DAX/remap mutation
        // raced with the harvest.
        if let Some(reason) = self
            .dirty_epoch
            .as_ref()
            .and_then(|s| self.check_session_taint(s))
        {
            let descs = self.dirty_epoch.as_ref().unwrap().region_descs();
            self.abort_dirty_epoch();
            let header = format!(
                "OK {}\n",
                serde_json::json!({
                    "protocol": "PrecopyControl/1",
                    "session": session_id,
                    "hold_token": format!("{nonce:032x}"),
                    "round": expected_round,
                    "manual_protect": manual_protect,
                    "tainted": true,
                    "taint_reason": reason,
                    "regions": descs,
                    "total_ram_bytes": total_ram_bytes,
                    "chunk_size": CHUNK_SIZE,
                    "total_chunks": total_chunks,
                    "kvm_dirty_pages": counts.kvm_dirty_pages,
                    "userspace_dirty_pages": counts.userspace_dirty_pages,
                    "combined_dirty_pages": counts.combined_dirty_pages,
                    "repeated_dirty_pages": counts.repeated_dirty_pages,
                    "dirty_chunks_this_round": 0,
                    "data_chunks": Vec::<usize>::new(),
                    "zero_chunks": Vec::<usize>::new(),
                    "remaining_pending_chunks": total_chunks,
                    "payload_bytes": 0,
                    "harvest_us": counts.harvest_us,
                    "read_us": 0,
                })
            )
            .into_bytes();
            return Ok(PrecopyRoundExport {
                header,
                payload: Vec::new(),
            });
        }

        let read_started = Instant::now();
        let dirty_chunks_this_round = self
            .dirty_epoch
            .as_ref()
            .unwrap()
            .pending_chunks
            .iter()
            .filter(|&&p| p)
            .count();

        let mut data_chunks = Vec::new();
        let mut zero_chunks = Vec::new();
        let mut payload = Vec::new();
        let mut scratch = vec![0u8; CHUNK_SIZE];
        let byte_limit = max_bytes.unwrap_or(usize::MAX);

        let baseline_cursor = self.dirty_epoch.as_ref().unwrap().baseline_cursor;
        let pending_indices: Vec<usize> = {
            let pending = &self.dirty_epoch.as_ref().unwrap().pending_chunks;
            let mut order = Vec::with_capacity(dirty_chunks_this_round);
            // Visit unvisited baseline chunks [baseline_cursor..total_chunks) first
            // so repeatedly dirtied low-memory chunks never starve initial sweep.
            for i in baseline_cursor..total_chunks {
                if pending[i] {
                    order.push(i);
                }
            }
            for i in 0..baseline_cursor.min(total_chunks) {
                if pending[i] {
                    order.push(i);
                }
            }
            order
        };

        let mut cursor_pos = 0usize;
        while cursor_pos < pending_indices.len() {
            let remaining_bytes = byte_limit.saturating_sub(payload.len());
            if !data_chunks.is_empty() && remaining_bytes < CHUNK_SIZE {
                break;
            }
            let max_data_fit = (remaining_bytes / CHUNK_SIZE).max(1);
            // Batch up to min(max_data_fit, 256) chunks into a single per-slot
            // KVM_CLEAR_DIRTY_LOG ioctl strictly BEFORE reading their bytes.
            let batch_len = max_data_fit
                .min(256)
                .min(pending_indices.len() - cursor_pos);
            let batch = &pending_indices[cursor_pos..cursor_pos + batch_len];
            cursor_pos += batch_len;

            self.arm_chunk_batch(batch)
                .map_err(|e| format!("EIO {e}"))?;

            let mut hit_limit = false;
            for &chunk_idx in batch {
                let flat_offset = (chunk_idx as u64) * (CHUNK_SIZE as u64);
                let chunk_len = ((total_ram_bytes - flat_offset) as usize).min(CHUNK_SIZE);
                if !data_chunks.is_empty() && payload.len().saturating_add(chunk_len) > byte_limit {
                    hit_limit = true;
                    break;
                }
                if data_chunks.is_empty() && chunk_len > byte_limit {
                    hit_limit = true;
                    break;
                }

                let nonzero = read_flat_chunk_nonzero(
                    &self.guest_memory,
                    &regions,
                    flat_offset,
                    &mut scratch[..chunk_len],
                )
                .map_err(|e| format!("EIO {e}"))?;

                if !nonzero {
                    zero_chunks.push(chunk_idx);
                    let session = self.dirty_epoch.as_mut().unwrap();
                    session.pending_chunks[chunk_idx] = false;
                    if chunk_idx >= session.baseline_cursor {
                        session.baseline_cursor = chunk_idx + 1;
                    }
                } else {
                    data_chunks.push(chunk_idx);
                    payload.extend_from_slice(&scratch[..chunk_len]);
                    let session = self.dirty_epoch.as_mut().unwrap();
                    session.pending_chunks[chunk_idx] = false;
                    if chunk_idx >= session.baseline_cursor {
                        session.baseline_cursor = chunk_idx + 1;
                    }
                }
            }
            if hit_limit {
                break;
            }
        }

        let read_us = read_started.elapsed().as_micros() as u64;

        // Re-check taint after reading live RAM.
        if let Some(reason) = self
            .dirty_epoch
            .as_ref()
            .and_then(|s| self.check_session_taint(s))
        {
            let descs = self.dirty_epoch.as_ref().unwrap().region_descs();
            self.abort_dirty_epoch();
            let header = format!(
                "OK {}\n",
                serde_json::json!({
                    "protocol": "PrecopyControl/1",
                    "session": session_id,
                    "hold_token": format!("{nonce:032x}"),
                    "round": expected_round,
                    "manual_protect": manual_protect,
                    "tainted": true,
                    "taint_reason": reason,
                    "regions": descs,
                    "total_ram_bytes": total_ram_bytes,
                    "chunk_size": CHUNK_SIZE,
                    "total_chunks": total_chunks,
                    "kvm_dirty_pages": counts.kvm_dirty_pages,
                    "userspace_dirty_pages": counts.userspace_dirty_pages,
                    "combined_dirty_pages": counts.combined_dirty_pages,
                    "repeated_dirty_pages": counts.repeated_dirty_pages,
                    "dirty_chunks_this_round": dirty_chunks_this_round,
                    "data_chunks": Vec::<usize>::new(),
                    "zero_chunks": Vec::<usize>::new(),
                    "remaining_pending_chunks": total_chunks,
                    "payload_bytes": 0,
                    "harvest_us": counts.harvest_us,
                    "read_us": read_us,
                })
            )
            .into_bytes();
            return Ok(PrecopyRoundExport {
                header,
                payload: Vec::new(),
            });
        }

        let session = self.dirty_epoch.as_mut().unwrap();
        session.epoch = expected_round;
        let remaining_pending_chunks = session.pending_chunks.iter().filter(|&&p| p).count();
        let descs = session.region_descs();

        let header = format!(
            "OK {}\n",
            serde_json::json!({
                "protocol": "PrecopyControl/1",
                "session": session_id,
                "hold_token": format!("{nonce:032x}"),
                "round": expected_round,
                "manual_protect": manual_protect,
                "tainted": false,
                "taint_reason": serde_json::Value::Null,
                "regions": descs,
                "total_ram_bytes": total_ram_bytes,
                "chunk_size": CHUNK_SIZE,
                "total_chunks": total_chunks,
                "kvm_dirty_pages": counts.kvm_dirty_pages,
                "userspace_dirty_pages": counts.userspace_dirty_pages,
                "combined_dirty_pages": counts.combined_dirty_pages,
                "repeated_dirty_pages": counts.repeated_dirty_pages,
                "dirty_chunks_this_round": dirty_chunks_this_round,
                "data_chunks": data_chunks,
                "zero_chunks": zero_chunks,
                "remaining_pending_chunks": remaining_pending_chunks,
                "payload_bytes": payload.len(),
                "harvest_us": counts.harvest_us,
                "read_us": read_us,
            })
        )
        .into_bytes();

        Ok(PrecopyRoundExport { header, payload })
    }

    /// Finalize an active dirty-epoch session AFTER vCPUs are paused and all
    /// devices are quiesced, and strictly BEFORE `adopt_layered_ram` /
    /// `capture_layered_ram` remaps guest RAM.
    ///
    /// Always disables KVM dirty logging and userspace `TrackedBitmap` before
    /// returning.
    pub fn finish_frozen_dirty_epoch(&mut self) -> Option<FrozenDirtyDelta> {
        let meta = {
            let s = self.dirty_epoch.as_ref()?;
            (
                s.session,
                s.nonce,
                s.epoch,
                s.manual_protect,
                s.region_descs(),
                s.total_ram_bytes,
                s.total_chunks,
            )
        };
        let (session_id, nonce, prev_epoch, manual_protect, regions, total_ram_bytes, total_chunks) =
            meta;

        let taint_before = if self.run_state != VmmRunState::Paused || !self.devices_quiesced {
            Some("VM is not paused and device-quiesced at frozen harvest".into())
        } else {
            self.dirty_epoch
                .as_ref()
                .and_then(|s| self.check_session_taint(s))
        };

        let taint_dirty_chunks = if total_chunks <= 4096 {
            (0..total_chunks).collect()
        } else {
            Vec::new()
        };

        let result = if let Some(reason) = taint_before {
            FrozenDirtyDelta {
                session: session_id,
                hold_token: format!("{nonce:032x}"),
                epoch: prev_epoch + 1,
                manual_protect,
                coverage_verified: false,
                taint_reason: Some(reason),
                regions,
                total_ram_bytes,
                chunk_size: CHUNK_SIZE,
                total_chunks,
                kvm_dirty_pages: 0,
                userspace_dirty_pages: 0,
                combined_dirty_pages: 0,
                repeated_dirty_pages: 0,
                dirty_chunks: taint_dirty_chunks,
                harvest_us: 0,
            }
        } else {
            match self.harvest_dirty_bitmaps(false) {
                Ok((counts, _)) => {
                    let taint_after = self
                        .dirty_epoch
                        .as_ref()
                        .and_then(|s| self.check_session_taint(s));
                    if let Some(reason) = taint_after {
                        FrozenDirtyDelta {
                            session: session_id,
                            hold_token: format!("{nonce:032x}"),
                            epoch: prev_epoch + 1,
                            manual_protect,
                            coverage_verified: false,
                            taint_reason: Some(reason),
                            regions,
                            total_ram_bytes,
                            chunk_size: CHUNK_SIZE,
                            total_chunks,
                            kvm_dirty_pages: counts.kvm_dirty_pages,
                            userspace_dirty_pages: counts.userspace_dirty_pages,
                            combined_dirty_pages: counts.combined_dirty_pages,
                            repeated_dirty_pages: counts.repeated_dirty_pages,
                            dirty_chunks: taint_dirty_chunks,
                            harvest_us: counts.harvest_us,
                        }
                    } else {
                        let dirty_chunks: Vec<usize> = self
                            .dirty_epoch
                            .as_ref()
                            .unwrap()
                            .pending_chunks
                            .iter()
                            .enumerate()
                            .filter_map(|(i, &p)| p.then_some(i))
                            .collect();
                        if dirty_chunks.len() > 4096 {
                            FrozenDirtyDelta {
                                session: session_id,
                                hold_token: format!("{nonce:032x}"),
                                epoch: prev_epoch + 1,
                                manual_protect,
                                coverage_verified: false,
                                taint_reason: Some(
                                    "final dirty chunk count exceeds control header limit".into(),
                                ),
                                regions,
                                total_ram_bytes,
                                chunk_size: CHUNK_SIZE,
                                total_chunks,
                                kvm_dirty_pages: counts.kvm_dirty_pages,
                                userspace_dirty_pages: counts.userspace_dirty_pages,
                                combined_dirty_pages: counts.combined_dirty_pages,
                                repeated_dirty_pages: counts.repeated_dirty_pages,
                                dirty_chunks: Vec::new(),
                                harvest_us: counts.harvest_us,
                            }
                        } else {
                            FrozenDirtyDelta {
                                session: session_id,
                                hold_token: format!("{nonce:032x}"),
                                epoch: prev_epoch + 1,
                                manual_protect,
                                coverage_verified: true,
                                taint_reason: None,
                                regions,
                                total_ram_bytes,
                                chunk_size: CHUNK_SIZE,
                                total_chunks,
                                kvm_dirty_pages: counts.kvm_dirty_pages,
                                userspace_dirty_pages: counts.userspace_dirty_pages,
                                combined_dirty_pages: counts.combined_dirty_pages,
                                repeated_dirty_pages: counts.repeated_dirty_pages,
                                dirty_chunks,
                                harvest_us: counts.harvest_us,
                            }
                        }
                    }
                }
                Err(err) => FrozenDirtyDelta {
                    session: session_id,
                    hold_token: format!("{nonce:032x}"),
                    epoch: prev_epoch + 1,
                    manual_protect,
                    coverage_verified: false,
                    taint_reason: Some(err),
                    regions,
                    total_ram_bytes,
                    chunk_size: CHUNK_SIZE,
                    total_chunks,
                    kvm_dirty_pages: 0,
                    userspace_dirty_pages: 0,
                    combined_dirty_pages: 0,
                    repeated_dirty_pages: 0,
                    dirty_chunks: taint_dirty_chunks,
                    harvest_us: 0,
                },
            }
        };

        self.abort_dirty_epoch();
        Some(result)
    }

    /// Control-socket handler for `PRECOPY_START` and `PRECOPY_ABORT`.
    #[cfg(feature = "blk")]
    pub fn precopy_control(&mut self, verb: &str, arguments: &str) -> Result<String, String> {
        if self.guest_gate.is_none() {
            return Err("ENOTSUP native deep control was not provisioned".into());
        }
        if verb == "PRECOPY_ABORT" {
            if !arguments.is_empty() {
                let (session, nonce, trailing) = parse_precopy_token(arguments)?;
                if !trailing.is_empty() {
                    return Err("EINVAL trailing precopy abort parameters".into());
                }
                if let Some(active) = &self.dirty_epoch
                    && (active.session != session || active.nonce != nonce)
                {
                    return Err("ESTALE precopy session mismatch".into());
                }
            }
            self.abort_dirty_epoch();
            return Ok(format!(
                "OK {}\n",
                serde_json::json!({"protocol": "PrecopyControl/1", "aborted": true})
            ));
        }

        if verb != "PRECOPY_START" {
            return Err("EINVAL unknown precopy verb".into());
        }
        if self.deep_control_holds_vmm() {
            return Err("EBUSY VMM is held".into());
        }
        let (session, nonce, trailing) = parse_precopy_token(arguments)?;
        if !trailing.is_empty() {
            return Err("EINVAL trailing precopy start parameters".into());
        }
        let coverage = self.start_dirty_epoch(session, nonce)?;
        Ok(format!(
            "OK {}\n",
            serde_json::json!({
                "protocol": "PrecopyControl/1",
                "session": session,
                "hold_token": format!("{nonce:032x}"),
                "manual_protect": coverage.manual_protect_available,
                "page_size": coverage.page_size,
                "chunk_size": coverage.chunk_size,
                "total_ram_bytes": coverage.total_ram_bytes,
                "total_chunks": (coverage.total_ram_bytes as usize).div_ceil(CHUNK_SIZE),
                "regions": coverage.regions,
            })
        ))
    }

    /// Control-socket handler for `PRECOPY_READ_ROUND <session> <nonce> <round> [max_bytes]`.
    #[cfg(feature = "blk")]
    pub fn precopy_read_round_export(
        &mut self,
        arguments: &str,
    ) -> Result<Arc<PrecopyRoundExport>, String> {
        if self.guest_gate.is_none() {
            return Err("ENOTSUP native deep control was not provisioned".into());
        }
        if self.deep_control_holds_vmm() {
            return Err("EBUSY VMM is held".into());
        }
        let (session, nonce, trailing) = parse_precopy_token(arguments)?;
        let (round, max_bytes) = match trailing.as_slice() {
            [round_s] => {
                let r = round_s
                    .parse::<u32>()
                    .map_err(|_| "EINVAL invalid precopy round")?;
                (r, None)
            }
            [round_s, max_s] => {
                let r = round_s
                    .parse::<u32>()
                    .map_err(|_| "EINVAL invalid precopy round")?;
                let m = max_s
                    .parse::<usize>()
                    .ok()
                    .filter(|&v| v > 0)
                    .ok_or("EINVAL invalid precopy max_bytes")?;
                (r, Some(m))
            }
            _ => return Err("EINVAL expected <session> <nonce> <round> [max_bytes]".into()),
        };
        self.read_live_dirty_epoch_round(session, nonce, round, max_bytes)
            .map(Arc::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_manager::legacy::PortIODeviceManager;
    use crate::device_manager::mmio::MMIODeviceManager;
    use crate::vstate::{KvmContext, Vm};
    use devices::virtio::descriptor_utils::Writer;
    use devices::virtio::file_traits::FileReadWriteAtVolatile;
    use devices::virtio::{DescriptorChain, VsockPacket};
    use kvm_bindings::kvm_regs;
    use kvm_ioctls::VcpuExit;
    use std::os::unix::fs::FileExt;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicI32;
    use utils::eventfd::{EFD_NONBLOCK, EventFd};
    use vm_memory::GuestMemoryMmap;

    fn make_test_vmm(ranges: &[(u64, usize)]) -> Vmm {
        let kvm = KvmContext::new().expect("open /dev/kvm");
        let mut vm = Vm::new(kvm.fd()).expect("create KVM vm");
        let guest_ranges: Vec<(GuestAddress, usize)> = ranges
            .iter()
            .map(|&(gpa, len)| (GuestAddress(gpa), len))
            .collect();
        let guest_memory = GuestMemoryMmap::from_ranges(&guest_ranges).expect("guest memory");
        vm.memory_init(&guest_memory, kvm.max_memslots())
            .expect("vm memory_init");

        let exit_evt = EventFd::new(EFD_NONBLOCK).unwrap();
        let pio = PortIODeviceManager::new(
            Arc::new(Mutex::new(devices::legacy::Cmos::new(4096, 0))),
            Vec::new(),
            exit_evt.try_clone().unwrap(),
        )
        .unwrap();
        let mut mmio_base = arch::MMIO_MEM_START;

        Vmm {
            #[cfg(feature = "blk")]
            capture_control: Default::default(),
            #[cfg(feature = "blk")]
            kernel_cow_ram: false,
            guest_gate: None,
            dirty_epoch: None,
            prototype_memory: None,
            memory_growth_topology: None,
            prototype_cpu_topology: None,
            restored_cpuid: None,
            cpu_growth_progress: crate::cpu_growth::CpuGrowthProgress::default(),
            demand_pager: None,
            layered_ram: None,
            layered_ram_needs_full_rebase: false,
            layered_device_regions: Vec::new(),
            layered_exports: Vec::new(),
            ram_remap_failure: None,
            restore_incomplete: false,
            guest_memory,
            arch_memory_info: arch::ArchMemoryInfo::default(),
            kernel_cmdline: kernel::cmdline::Cmdline::new(arch::CMDLINE_MAX_SIZE),
            vcpus_handles: Vec::new(),
            run_state: VmmRunState::Running,
            paused_at: None,
            devices_quiesced: false,
            exit_evt,
            vm,
            exit_observers: Vec::new(),
            exit_code: Arc::new(AtomicI32::new(i32::MAX)),
            #[cfg(feature = "blk")]
            retained_generation_files: Vec::new(),
            cow_backing: Vec::new(),
            held_save_valid: None,
            mmio_device_manager: MMIODeviceManager::new(
                &mut mmio_base,
                (arch::IRQ_BASE, arch::IRQ_MAX),
            ),
            balloon: None,
            pio_device_manager: pio,
        }
    }

    fn run_real_mode_write(vcpu: &mut kvm_ioctls::VcpuFd, target_offset: u16, value: u8) {
        let mut sregs = vcpu.get_sregs().unwrap();
        sregs.cs.base = 0;
        sregs.cs.selector = 0;
        sregs.ds.base = 0;
        sregs.ds.selector = 0;
        vcpu.set_sregs(&sregs).unwrap();
        vcpu.set_regs(&kvm_regs {
            rip: 0,
            rflags: 2,
            rax: value as u64,
            rbx: target_offset as u64,
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(vcpu.run().unwrap(), VcpuExit::Hlt));
    }

    fn parse_round_export(export: &PrecopyRoundExport) -> (serde_json::Value, &[u8]) {
        let header_str = std::str::from_utf8(&export.header).unwrap();
        let json_str = header_str
            .strip_prefix("OK ")
            .unwrap()
            .trim_end_matches('\n');
        let meta: serde_json::Value = serde_json::from_str(json_str).unwrap();
        (meta, &export.payload)
    }

    fn apply_round_to_shadow(shadow: &mut [u8], meta: &serde_json::Value, payload: &[u8]) {
        for idx in meta["zero_chunks"].as_array().unwrap() {
            let chunk_idx = idx.as_u64().unwrap() as usize;
            let start = chunk_idx * CHUNK_SIZE;
            let end = (start + CHUNK_SIZE).min(shadow.len());
            shadow[start..end].fill(0);
        }
        let mut cursor = 0usize;
        for idx in meta["data_chunks"].as_array().unwrap() {
            let chunk_idx = idx.as_u64().unwrap() as usize;
            let start = chunk_idx * CHUNK_SIZE;
            let end = (start + CHUNK_SIZE).min(shadow.len());
            let len = end - start;
            shadow[start..end].copy_from_slice(&payload[cursor..cursor + len]);
            cursor += len;
        }
        assert_eq!(cursor, payload.len());
    }

    fn apply_frozen_delta_to_shadow(
        vmm: &Vmm,
        shadow: &mut [u8],
        delta: &FrozenDirtyDelta,
    ) {
        let mut regions = Vec::new();
        let mut flat = 0u64;
        for (slot, r) in delta.regions.iter().enumerate() {
            regions.push(DirtyRegionLayout {
                slot: slot as u32,
                gpa: r.gpa,
                length: r.length,
                flat_offset: flat,
            });
            flat += r.length;
        }
        for &chunk_idx in &delta.dirty_chunks {
            let start = chunk_idx * CHUNK_SIZE;
            let end = (start + CHUNK_SIZE).min(shadow.len());
            read_flat_chunk_nonzero(&vmm.guest_memory, &regions, start as u64, &mut shadow[start..end])
                .unwrap();
        }
    }

    fn snapshot_full_ram(vmm: &Vmm) -> Vec<u8> {
        let total: usize = vmm.guest_memory.iter().map(|r| r.len() as usize).sum();
        let mut out = vec![0u8; total];
        let mut pos = 0usize;
        for region in vmm.guest_memory.iter() {
            let len = region.len() as usize;
            vmm.guest_memory
                .read_slice(&mut out[pos..pos + len], region.start_addr())
                .unwrap();
            pos += len;
        }
        out
    }

    fn verify_vcpu_multi_round(force_legacy: bool) {
        let mut vmm = make_test_vmm(&[(0x0, 2 * CHUNK_SIZE), (0x40_0000, 2 * CHUNK_SIZE)]);
        if force_legacy {
            vmm.vm.force_legacy_dirty_log_for_test();
        }
        // 16-bit real mode: mov [bx], al; hlt
        vmm.guest_memory
            .write_slice(&[0x88, 0x07, 0xf4], GuestAddress(0))
            .unwrap();
        let mut vcpu = vmm.vm.fd().create_vcpu(0).unwrap();
        // Warm up the code page (GPA 0x0) in NPT/EPT before starting the dirty
        // epoch so initial page-table installation is not counted in Round 1.
        run_real_mode_write(&mut vcpu, 0x3000, 0x01);

        let cov = vmm.start_dirty_epoch(1, 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff01).unwrap();
        assert!(cov.supported);
        assert_eq!(cov.manual_protect_available, !force_legacy);
        assert!(vmm.vm.dirty_logging_enabled());

        let mut shadow = vec![0u8; 4 * CHUNK_SIZE];

        // Round 1: write pages 4 (0x4000) and 5 (0x5000).
        // In manual_protect mode (KVM_DIRTY_LOG_INITIALLY_SET), chunks are
        // armed lazily strictly before Round 1 reads them, so Round 1 reports
        // 0 newly-armed dirty pages while still capturing both writes in the
        // baseline sweep and arming all 4 chunks for Round 2+. In legacy mode,
        // start_dirty_epoch already write-protected all pages so Round 1 sees 2.
        run_real_mode_write(&mut vcpu, 0x4000, 0x11);
        run_real_mode_write(&mut vcpu, 0x5000, 0x22);
        let r1 = vmm
            .read_live_dirty_epoch_round(1, 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff01, 1, None)
            .unwrap();
        let (m1, p1) = parse_round_export(&r1);
        assert_eq!(m1["tainted"], false);
        assert_eq!(
            m1["kvm_dirty_pages"].as_u64().unwrap(),
            if force_legacy { 2 } else { 0 }
        );
        assert_eq!(m1["userspace_dirty_pages"].as_u64().unwrap(), 0);
        apply_round_to_shadow(&mut shadow, &m1, p1);
        assert_eq!(shadow[0x4000], 0x11);
        assert_eq!(shadow[0x5000], 0x22);

        // Round 2: REPEATED write to SAME page 4 (0x4000) + new page 6 (0x6000).
        run_real_mode_write(&mut vcpu, 0x4000, 0x33);
        run_real_mode_write(&mut vcpu, 0x6000, 0x44);
        let r2 = vmm
            .read_live_dirty_epoch_round(1, 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff01, 2, None)
            .unwrap();
        let (m2, p2) = parse_round_export(&r2);
        assert_eq!(m2["tainted"], false);
        assert_eq!(m2["kvm_dirty_pages"].as_u64().unwrap(), 2);
        assert_eq!(
            m2["repeated_dirty_pages"].as_u64().unwrap(),
            if force_legacy { 1 } else { 0 },
            "repeated dirty page accounting must match mode"
        );
        assert_eq!(m2["data_chunks"].as_array().unwrap().len(), 1);
        apply_round_to_shadow(&mut shadow, &m2, p2);
        assert_eq!(shadow[0x4000], 0x33);
        assert_eq!(shadow[0x6000], 0x44);

        // Round 3: REPEATED write to SAME page 4 (0x4000) AGAIN (repeated in BOTH modes).
        run_real_mode_write(&mut vcpu, 0x4000, 0x55);
        let r3 = vmm
            .read_live_dirty_epoch_round(1, 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff01, 3, None)
            .unwrap();
        let (m3, p3) = parse_round_export(&r3);
        assert_eq!(m3["tainted"], false);
        assert_eq!(m3["kvm_dirty_pages"].as_u64().unwrap(), 1);
        assert_eq!(
            m3["repeated_dirty_pages"].as_u64().unwrap(),
            1,
            "same page written across consecutive armed epochs must be detected"
        );
        apply_round_to_shadow(&mut shadow, &m3, p3);
        assert_eq!(shadow[0x4000], 0x55);

        // Post-round-3 writes before freeze: SAME page 4 + new page 7 (0x7000).
        run_real_mode_write(&mut vcpu, 0x4000, 0x77);
        run_real_mode_write(&mut vcpu, 0x7000, 0x88);

        vmm.run_state = VmmRunState::Paused;
        vmm.devices_quiesced = true;
        let final_delta = vmm.finish_frozen_dirty_epoch().expect("frozen delta");
        assert!(final_delta.coverage_verified);
        assert_eq!(final_delta.taint_reason, None);
        assert_eq!(final_delta.manual_protect, !force_legacy);
        assert_eq!(final_delta.kvm_dirty_pages, 2);
        assert_eq!(final_delta.repeated_dirty_pages, 1);
        assert_eq!(final_delta.dirty_chunks, vec![0]);
        assert!(!vmm.vm.dirty_logging_enabled());

        apply_frozen_delta_to_shadow(&vmm, &mut shadow, &final_delta);
        assert_eq!(shadow, snapshot_full_ram(&vmm));
        assert_eq!(shadow[0x4000], 0x77);
        assert_eq!(shadow[0x5000], 0x22);
        assert_eq!(shadow[0x6000], 0x44);
        assert_eq!(shadow[0x7000], 0x88);
    }

    #[test]
    fn kvm_vcpu_multi_round_repeated_writes_manual_protect() {
        verify_vcpu_multi_round(false);
    }

    #[test]
    fn kvm_vcpu_multi_round_repeated_writes_legacy_auto_reprotect() {
        verify_vcpu_multi_round(true);
    }

    #[test]
    fn kvm_partial_sweep_incremental_arming_preserves_unarmed_writes() {
        // Verify that under KVM_DIRTY_LOG_INITIALLY_SET lazy per-chunk arming,
        // if precopy stops after sweeping only a subset of chunks (e.g. byte
        // budget hit), writes to BOTH armed chunks and still-unarmed chunks
        // are captured with zero loss in subsequent rounds and frozen harvest.
        let mut vmm = make_test_vmm(&[(0x0, 2 * CHUNK_SIZE), (0x20_0000, 2 * CHUNK_SIZE)]);
        vmm.guest_memory
            .write_slice(&[0x88, 0x07, 0xf4], GuestAddress(0))
            .unwrap();
        // Pre-populate non-zero data in all 4 chunks so each chunk consumes byte budget.
        for c in 0..4usize {
            vmm.guest_memory
                .write_slice(&[(c + 1) as u8; 16], GuestAddress((c * CHUNK_SIZE + 0x2000) as u64))
                .unwrap();
        }
        let mut vcpu = vmm.vm.fd().create_vcpu(0).unwrap();
        run_real_mode_write(&mut vcpu, 0x3000, 0x01);

        let token = 0x5566_7788_99aa_bbcc_ddee_ff00_1122_3344u128;
        let cov = vmm.start_dirty_epoch(9, token).unwrap();
        assert!(cov.manual_protect_available);
        let mut shadow = vec![0u8; 4 * CHUNK_SIZE];

        // Round 1 with 1 MiB cap: sweeps and arms ONLY chunk 0; chunks 1..3 remain unarmed & pending.
        let r1 = vmm
            .read_live_dirty_epoch_round(9, token, 1, Some(CHUNK_SIZE))
            .unwrap();
        let (m1, p1) = parse_round_export(&r1);
        assert_eq!(m1["data_chunks"], serde_json::json!([0]));
        assert_eq!(m1["remaining_pending_chunks"].as_u64().unwrap(), 3);
        apply_round_to_shadow(&mut shadow, &m1, p1);

        // Write via vCPU to ALREADY-ARMED chunk 0 AND via userspace to UNARMED chunk 2.
        run_real_mode_write(&mut vcpu, 0x4000, 0xAA);
        vmm.guest_memory
            .write_slice(&[0xBB; 32], GuestAddress((2 * CHUNK_SIZE + 0x5000) as u64))
            .unwrap();

        // Round 2 with 1 MiB cap: baseline_cursor visits unarmed chunk 1 first,
        // while armed chunk 0 is re-marked pending by KVM harvest!
        let r2 = vmm
            .read_live_dirty_epoch_round(9, token, 2, Some(CHUNK_SIZE))
            .unwrap();
        let (m2, p2) = parse_round_export(&r2);
        assert_eq!(m2["kvm_dirty_pages"].as_u64().unwrap(), 1);
        assert_eq!(m2["data_chunks"], serde_json::json!([1]));
        assert_eq!(m2["remaining_pending_chunks"].as_u64().unwrap(), 3); // chunks 0, 2, 3
        apply_round_to_shadow(&mut shadow, &m2, p2);

        // Freeze early (before sweeping chunks 2, 3, or re-sweeping dirty chunk 0).
        vmm.run_state = VmmRunState::Paused;
        vmm.devices_quiesced = true;
        let final_delta = vmm.finish_frozen_dirty_epoch().expect("frozen delta");
        assert!(final_delta.coverage_verified);
        assert_eq!(final_delta.dirty_chunks, vec![0, 2, 3]);
        apply_frozen_delta_to_shadow(&vmm, &mut shadow, &final_delta);
        assert_eq!(shadow, snapshot_full_ram(&vmm));
        assert_eq!(shadow[0x4000], 0xAA);
        assert_eq!(shadow[2 * CHUNK_SIZE + 0x5000], 0xBB);
    }

    #[test]
    fn userspace_virtio_and_dma_device_writes_are_tracked_end_to_end() {
        let mut vmm = make_test_vmm(&[(0x0, 4 * CHUNK_SIZE)]);
        let token = 0xaaaa_bbbb_cccc_dddd_1111_2222_3333_4444u128;
        let cov = vmm.start_dirty_epoch(7, token).unwrap();
        assert!(cov.supported);

        let mut shadow = vec![0u8; 4 * CHUNK_SIZE];

        // Round 1 baseline (empty RAM -> all zero chunks).
        let r1 = vmm.read_live_dirty_epoch_round(7, token, 1, None).unwrap();
        let (m1, p1) = parse_round_export(&r1);
        assert_eq!(m1["tainted"], false);
        assert_eq!(m1["data_chunks"].as_array().unwrap().len(), 0);
        assert_eq!(m1["zero_chunks"].as_array().unwrap().len(), 4);
        apply_round_to_shadow(&mut shadow, &m1, p1);

        // Build a valid single-descriptor virtq table in page 0 (`0x0000..0x1000`)
        // to exercise DescriptorChain-based writers (Writer::write & VsockPacket RX).
        // Round 2 writes across distinct chunks using EVERY userspace device path:
        // 1) vm_memory::Bytes::write_slice (virtio-net RX / virtio-rng / Queue::add_used) -> chunk 0, page 2
        vmm.guest_memory
            .write_slice(&[0xA1; 128], GuestAddress(2 * PAGE_SIZE as u64))
            .unwrap();

        // 2) Descriptor Writer::write (virtio-blk status byte / virtio-fs replies) -> chunk 1, page 0
        let desc_table = GuestAddress(0x1000);
        let writer_dst = GuestAddress(CHUNK_SIZE as u64);
        // virtq_desc { addr: u64, len: u32, flags: u16 (VRING_DESC_F_WRITE=2), next: u16 }
        let mut desc = [0u8; 16];
        desc[0..8].copy_from_slice(&writer_dst.raw_value().to_le_bytes());
        desc[8..12].copy_from_slice(&64u32.to_le_bytes());
        desc[12..14].copy_from_slice(&2u16.to_le_bytes());
        vmm.guest_memory.write_slice(&desc, desc_table).unwrap();
        let head = DescriptorChain::checked_new(&vmm.guest_memory, desc_table, 16, 0).unwrap();
        let mut writer = Writer::new(&vmm.guest_memory, head).unwrap();
        writer.write_all(&[0xB2; 32]).unwrap();

        // 3) file_traits::FileReadWriteAtVolatile::read_at_volatile (pread64 -> virtio-fs) -> chunk 2, page 0
        let tmp = utils::tempfile::TempFile::new().unwrap();
        tmp.as_file().write_all_at(&[0xC3; 4096], 0).unwrap();
        let slice = vmm
            .guest_memory
            .get_slice(GuestAddress((2 * CHUNK_SIZE) as u64), 4096)
            .unwrap();
        let read_n = tmp.as_file().read_at_volatile(slice, 0).unwrap();
        assert_eq!(read_n, 4096);

        // 4) VsockPacket::from_rx_virtq_head (hdr_mut + buf_mut + Drop) -> chunk 3, pages 0 & 1
        let vsock_hdr_addr = GuestAddress((3 * CHUNK_SIZE) as u64);
        let vsock_buf_addr = GuestAddress((3 * CHUNK_SIZE + PAGE_SIZE) as u64);
        let mut d0 = [0u8; 16];
        d0[0..8].copy_from_slice(&vsock_hdr_addr.raw_value().to_le_bytes());
        d0[8..12].copy_from_slice(&(44u32).to_le_bytes());
        d0[12..14].copy_from_slice(&(1u16 | 2u16).to_le_bytes()); // NEXT | WRITE
        d0[14..16].copy_from_slice(&2u16.to_le_bytes()); // next = 2
        let mut d2 = [0u8; 16];
        d2[0..8].copy_from_slice(&vsock_buf_addr.raw_value().to_le_bytes());
        d2[8..12].copy_from_slice(&(256u32).to_le_bytes());
        d2[12..14].copy_from_slice(&2u16.to_le_bytes()); // WRITE
        vmm.guest_memory
            .write_slice(&d0, desc_table.unchecked_add(16))
            .unwrap();
        vmm.guest_memory
            .write_slice(&d2, desc_table.unchecked_add(32))
            .unwrap();
        {
            let rx_head =
                DescriptorChain::checked_new(&vmm.guest_memory, desc_table, 16, 1).unwrap();
            let mut pkt = VsockPacket::from_rx_virtq_head(&rx_head).unwrap();
            pkt.set_src_cid(2).set_dst_cid(3).set_len(16);
            pkt.buf_mut().unwrap()[..16].fill(0xD4);
            // Drop fires here and marks both header and payload pages dirty.
        }

        // 5) io_uring async block read completion hook (`mark_guest_range_dirty`) -> chunk 2, page 5
        let io_uring_addr = GuestAddress((2 * CHUNK_SIZE + 5 * PAGE_SIZE) as u64);
        unsafe {
            let ptr = vmm
                .guest_memory
                .get_slice(io_uring_addr, 512)
                .unwrap()
                .ptr_guard_mut()
                .as_ptr();
            std::ptr::write_bytes(ptr, 0xE5, 512);
        }
        devices::virtio::mark_guest_range_dirty(&vmm.guest_memory, io_uring_addr, 512);

        let r2 = vmm.read_live_dirty_epoch_round(7, token, 2, None).unwrap();
        let (m2, p2) = parse_round_export(&r2);
        assert_eq!(m2["tainted"], false);
        assert_eq!(m2["kvm_dirty_pages"].as_u64().unwrap(), 0);
        // Pages: desc_table(0x1000) + page 2(0x2000) + chunk1 p0 + chunk2 p0 + chunk2 p5 + chunk3 p0 + chunk3 p1 = 7 pages.
        assert_eq!(m2["userspace_dirty_pages"].as_u64().unwrap(), 7);
        assert_eq!(m2["data_chunks"].as_array().unwrap().len(), 4);
        apply_round_to_shadow(&mut shadow, &m2, p2);
        assert_eq!(shadow, snapshot_full_ram(&vmm));

        // Round 3: repeated userspace write to SAME vsock payload page (chunk 3, page 1)
        // and final frozen harvest after a second Writer::write on chunk 1, page 0.
        {
            let rx_head =
                DescriptorChain::checked_new(&vmm.guest_memory, desc_table, 16, 1).unwrap();
            let mut pkt = VsockPacket::from_rx_virtq_head(&rx_head).unwrap();
            pkt.buf_mut().unwrap()[..16].fill(0xF6);
        }
        let r3 = vmm.read_live_dirty_epoch_round(7, token, 3, None).unwrap();
        let (m3, p3) = parse_round_export(&r3);
        assert_eq!(m3["userspace_dirty_pages"].as_u64().unwrap(), 1);
        assert_eq!(m3["repeated_dirty_pages"].as_u64().unwrap(), 1);
        assert_eq!(m3["data_chunks"], serde_json::json!([3]));
        apply_round_to_shadow(&mut shadow, &m3, p3);

        // Write before freeze into chunk 1, page 0 via Writer::write.
        let head = DescriptorChain::checked_new(&vmm.guest_memory, desc_table, 16, 0).unwrap();
        let mut writer = Writer::new(&vmm.guest_memory, head).unwrap();
        writer.write_all(&[0x99; 32]).unwrap();

        vmm.run_state = VmmRunState::Paused;
        vmm.devices_quiesced = true;
        let final_delta = vmm.finish_frozen_dirty_epoch().expect("frozen delta");
        assert!(final_delta.coverage_verified);
        assert_eq!(final_delta.userspace_dirty_pages, 1);
        assert_eq!(final_delta.repeated_dirty_pages, 1);
        assert_eq!(final_delta.dirty_chunks, vec![1]);

        apply_frozen_delta_to_shadow(&vmm, &mut shadow, &final_delta);
        assert_eq!(shadow, snapshot_full_ram(&vmm));
    }

    #[test]
    fn untracked_mutations_and_lost_rounds_force_fallback() {
        let mut vmm = make_test_vmm(&[(0x0, 2 * CHUNK_SIZE)]);
        let token = 0x1234_5678_9abc_def0_1234_5678_9abc_def0u128;

        // 1) Lost/out-of-order round rejected with ESTALE.
        vmm.start_dirty_epoch(10, token).unwrap();
        let err = vmm
            .read_live_dirty_epoch_round(10, token, 2, None)
            .err()
            .expect("skipping round 1 must fail");
        assert!(err.starts_with("ESTALE"), "unexpected error: {err}");
        vmm.abort_dirty_epoch();
        assert!(!vmm.vm.dirty_logging_enabled());

        // 2) Live balloon/hint/remap taint disables tracking and reports tainted=true.
        vmm.start_dirty_epoch(11, token).unwrap();
        let r1 = vmm.read_live_dirty_epoch_round(11, token, 1, None).unwrap();
        let (m1, _) = parse_round_export(&r1);
        assert_eq!(m1["tainted"], false);
        // Simulate balloon release_guest_range / hint discard during round 2.
        devices::virtio::record_guest_range_untracked_mutation(
            &vmm.guest_memory,
            GuestAddress(0),
            PAGE_SIZE,
        );
        let r2 = vmm.read_live_dirty_epoch_round(11, token, 2, None).unwrap();
        let (m2, _) = parse_round_export(&r2);
        assert_eq!(m2["tainted"], true);
        assert!(m2["taint_reason"].as_str().unwrap().contains("untracked"));
        assert!(!vmm.vm.dirty_logging_enabled());

        // 3) Untracked mutation before freeze causes coverage_verified=false + full dirty_chunks.
        vmm.start_dirty_epoch(12, token).unwrap();
        let _ = vmm.read_live_dirty_epoch_round(12, token, 1, None).unwrap();
        devices::virtio::record_untracked_memory_mutation();
        vmm.run_state = VmmRunState::Paused;
        vmm.devices_quiesced = true;
        let final_delta = vmm.finish_frozen_dirty_epoch().expect("frozen delta");
        assert!(!final_delta.coverage_verified);
        assert!(final_delta.taint_reason.is_some());
        assert_eq!(final_delta.dirty_chunks, vec![0, 1]);
        assert!(!vmm.vm.dirty_logging_enabled());
    }

    #[test]
    fn kvm_dirty_tracking_overhead_microbenchmark() {
        // Measure KVM dirty-logging overhead on a 512 MiB slot and real vCPU
        // write loop touching 4096 distinct 4 KiB pages (16 MiB) in 32-bit
        // flat mode, comparing OFF vs MANUAL_PROTECT2 vs LEGACY.
        const SLOT_BYTES: usize = 512 * CHUNK_SIZE;
        const TOUCH_PAGES: usize = 4096; // 16 MiB
        let mut vmm = make_test_vmm(&[(0x0, SLOT_BYTES)]);
        let mut vcpu = vmm.vm.fd().create_vcpu(0).unwrap();

        // 32-bit protected mode flat code at GPA 0x1000:
        // loop: mov byte ptr [edi], al; add edi, 4096; dec ecx; jnz loop; hlt
        let code: &[u8] = &[
            0x88, 0x07, // mov [edi], al
            0x81, 0xc7, 0x00, 0x10, 0x00, 0x00, // add edi, 0x1000
            0x49, // dec ecx
            0x75, 0xf5, // jnz -11
            0xf4, // hlt
        ];
        vmm.guest_memory
            .write_slice(code, GuestAddress(0x1000))
            .unwrap();

        let run_vcpu_touch = |vcpu: &mut kvm_ioctls::VcpuFd, base_gpa: u64, pages: usize, val: u8| {
            let mut sregs = vcpu.get_sregs().unwrap();
            sregs.cr0 = 0x1; // PE=1 (32-bit protected mode, flat segments)
            sregs.cs.base = 0;
            sregs.cs.limit = 0xffff_ffff;
            sregs.cs.selector = 0x8;
            sregs.cs.type_ = 0xb;
            sregs.cs.present = 1;
            sregs.cs.dpl = 0;
            sregs.cs.db = 1;
            sregs.cs.s = 1;
            sregs.cs.l = 0;
            sregs.cs.g = 1;
            sregs.ds = sregs.cs;
            sregs.ds.selector = 0x10;
            sregs.ds.type_ = 0x3;
            vcpu.set_sregs(&sregs).unwrap();
            vcpu.set_regs(&kvm_regs {
                rip: 0x1000,
                rflags: 2,
                rax: val as u64,
                rdi: base_gpa,
                rcx: pages as u64,
                ..Default::default()
            })
            .unwrap();
            assert!(matches!(vcpu.run().unwrap(), VcpuExit::Hlt));
        };

        // Warm up EPT/NPT page tables for 16 MiB at GPA 0x100_0000..0x200_0000.
        run_vcpu_touch(&mut vcpu, 0x100_0000, TOUCH_PAGES, 0x01);

        // 1) Baseline (dirty logging OFF), average of 5 runs.
        let t0 = Instant::now();
        for i in 0..5u8 {
            run_vcpu_touch(&mut vcpu, 0x100_0000, TOUCH_PAGES, 0x10 + i);
        }
        let off_us = t0.elapsed().as_micros() as u64 / 5;

        // 2) Enable MANUAL_PROTECT2 on 512 MiB slot (lazy INITIALLY_SET, zero up-front splits).
        let t_en = Instant::now();
        let token = 0xfeed_face_cafe_babe_0102_0304_0506_0708u128;
        let cov = vmm.start_dirty_epoch(1, token).unwrap();
        let enable_manual_us = t_en.elapsed().as_micros() as u64;
        assert!(cov.manual_protect_available);

        // Lazily arm the 16 MiB active working set in one batched ioctl (chunks 16..32).
        let t_arm = Instant::now();
        let active_chunks: Vec<usize> = (16..32).collect();
        vmm.arm_chunk_batch(&active_chunks).unwrap();
        let arm_16m_us = t_arm.elapsed().as_micros() as u64;

        // Idle harvest (0 dirty pages) on 512 MiB slot.
        let (idle_counts, _) = vmm.harvest_dirty_bitmaps(true).unwrap();
        assert_eq!(idle_counts.kvm_dirty_pages, 0);

        // First-write fault overhead vs second-write within same epoch (dirty logging ON, manual protect), 5 rounds.
        let mut manual_write_us = Vec::new();
        let mut manual_rewrite_same_epoch_us = Vec::new();
        let mut manual_harvest_us = Vec::new();
        for i in 0..5u8 {
            let tw = Instant::now();
            run_vcpu_touch(&mut vcpu, 0x100_0000, TOUCH_PAGES, 0x20 + i);
            manual_write_us.push(tw.elapsed().as_micros() as u64);
            let tw2 = Instant::now();
            run_vcpu_touch(&mut vcpu, 0x100_0000, TOUCH_PAGES, 0x30 + i);
            manual_rewrite_same_epoch_us.push(tw2.elapsed().as_micros() as u64);
            let (counts, _) = vmm.harvest_dirty_bitmaps(true).unwrap();
            assert_eq!(counts.kvm_dirty_pages, TOUCH_PAGES as u64);
            manual_harvest_us.push(counts.harvest_us);
        }
        let t_dis = Instant::now();
        vmm.abort_dirty_epoch();
        let disable_us = t_dis.elapsed().as_micros() as u64;

        // 3) Legacy auto-reprotect mode on a fresh 512 MiB VM.
        let mut vmm_legacy = make_test_vmm(&[(0x0, SLOT_BYTES)]);
        vmm_legacy.vm.force_legacy_dirty_log_for_test();
        vmm_legacy
            .guest_memory
            .write_slice(code, GuestAddress(0x1000))
            .unwrap();
        let mut vcpu_legacy = vmm_legacy.vm.fd().create_vcpu(0).unwrap();
        run_vcpu_touch(&mut vcpu_legacy, 0x100_0000, TOUCH_PAGES, 0x01);

        let t_en_leg = Instant::now();
        let cov_leg = vmm_legacy.start_dirty_epoch(1, token).unwrap();
        let enable_legacy_us = t_en_leg.elapsed().as_micros() as u64;
        assert!(!cov_leg.manual_protect_available);
        let mut legacy_write_us = Vec::new();
        let mut legacy_harvest_us = Vec::new();
        for i in 0..5u8 {
            let tw = Instant::now();
            run_vcpu_touch(&mut vcpu_legacy, 0x100_0000, TOUCH_PAGES, 0x40 + i);
            legacy_write_us.push(tw.elapsed().as_micros() as u64);
            let (counts, _) = vmm_legacy.harvest_dirty_bitmaps(true).unwrap();
            assert_eq!(counts.kvm_dirty_pages, TOUCH_PAGES as u64);
            legacy_harvest_us.push(counts.harvest_us);
        }
        vmm_legacy.abort_dirty_epoch();

        let manual_w_avg: u64 = manual_write_us.iter().sum::<u64>() / manual_write_us.len() as u64;
        let manual_rw_avg: u64 = manual_rewrite_same_epoch_us.iter().sum::<u64>()
            / manual_rewrite_same_epoch_us.len() as u64;
        let manual_h_avg: u64 =
            manual_harvest_us.iter().sum::<u64>() / manual_harvest_us.len() as u64;
        let legacy_w_avg: u64 = legacy_write_us.iter().sum::<u64>() / legacy_write_us.len() as u64;
        let legacy_h_avg: u64 =
            legacy_harvest_us.iter().sum::<u64>() / legacy_harvest_us.len() as u64;

        eprintln!(
            "DIRTY_EPOCH_BENCH slot_mib=512 touch_pages={TOUCH_PAGES} \
             off_write_us={off_us} enable_manual_us={enable_manual_us} arm_16m_us={arm_16m_us} disable_us={disable_us} \
             idle_harvest_512m_us={} manual_first_write_us={manual_w_avg} manual_same_epoch_rewrite_us={manual_rw_avg} manual_harvest_us={manual_h_avg} \
             enable_legacy_us={enable_legacy_us} legacy_first_write_us={legacy_w_avg} legacy_harvest_us={legacy_h_avg}",
            idle_counts.harvest_us
        );
    }
}
