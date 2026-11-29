// Copyright 2026. SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause

//! Toggleable atomic dirty-page bitmap for live migration epochs.
//!
//! When disabled (the default for ordinary VM operation), `mark_dirty` performs
//! a single acquire load and returns without touching the bitmap words or
//! issuing atomic read-modify-writes. When enabled, writes mark 4 KiB (host
//! page) bits with `SeqCst` ordering so epoch harvests that swap words to zero
//! before reading guest RAM cannot miss concurrent userspace/virtio writes.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::bitmap::{AtomicBitmap, Bitmap, NewBitmap, RefSlice, WithBitmapSlice};

/// Page-level dirty bitmap that can be toggled on for migration epochs and
/// tracks whether an untracked host-side memory mutation (balloon discard,
/// hinting, remap, DAX mapping, etc.) touched the region.
#[derive(Debug)]
pub struct TrackedBitmap {
    enabled: AtomicBool,
    untracked_events: AtomicU64,
    bits: AtomicBitmap,
    page_size: NonZeroUsize,
}

#[allow(clippy::len_without_is_empty)]
impl TrackedBitmap {
    /// Create a disabled `TrackedBitmap` covering `byte_size` bytes at
    /// `page_size` granularity.
    pub fn new(byte_size: usize, page_size: NonZeroUsize) -> Self {
        Self {
            enabled: AtomicBool::new(false),
            untracked_events: AtomicU64::new(0),
            bits: AtomicBitmap::new(byte_size, page_size),
            page_size,
        }
    }

    /// Enable userspace dirty tracking after clearing any prior bits.
    ///
    /// Uses `SeqCst` ordering so writers completing after this point observe
    /// `enabled == true` and record their dirty pages.
    pub fn enable_and_reset(&self) {
        self.bits.reset();
        self.enabled.store(true, Ordering::SeqCst);
        // Clear again after publishing `enabled = true` so bits written while
        // toggling on start from a clean epoch boundary.
        let _ = self.bits.get_and_reset();
    }

    /// Disable userspace dirty tracking and clear accumulated bits.
    pub fn disable_and_reset(&self) {
        self.enabled.store(false, Ordering::SeqCst);
        self.bits.reset();
    }

    /// Whether dirty tracking is currently enabled for this region.
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Atomically harvest and clear the dirty bitmap words (`SeqCst`).
    pub fn get_and_reset(&self) -> Vec<u64> {
        self.bits.get_and_reset()
    }

    /// Reset all dirty bits without changing enabled state.
    pub fn reset(&self) {
        self.bits.reset();
    }

    /// Record an untracked host-side mutation (such as `madvise(MADV_DONTNEED)`,
    /// `MADV_REMOVE`, `mmap(MAP_FIXED)`, or DAX mapping) against this region.
    /// Active dirty epochs observe the incremented counter and fall back to a
    /// full capture.
    pub fn record_untracked_mutation(&self) {
        self.untracked_events.fetch_add(1, Ordering::SeqCst);
    }

    /// Monotonic count of untracked host-side mutations recorded on this region.
    pub fn untracked_mutations(&self) -> u64 {
        self.untracked_events.load(Ordering::SeqCst)
    }

    /// Number of pages tracked by this bitmap.
    pub fn len(&self) -> usize {
        self.bits.len()
    }

    /// Byte length covered by this bitmap.
    pub fn byte_size(&self) -> usize {
        self.bits.byte_size()
    }

    /// Page size in bytes tracked per bit.
    pub fn page_size(&self) -> NonZeroUsize {
        self.page_size
    }
}

impl Clone for TrackedBitmap {
    fn clone(&self) -> Self {
        Self {
            enabled: AtomicBool::new(self.enabled.load(Ordering::Acquire)),
            untracked_events: AtomicU64::new(self.untracked_events.load(Ordering::Acquire)),
            bits: self.bits.clone(),
            page_size: self.page_size,
        }
    }
}

impl<'a> WithBitmapSlice<'a> for TrackedBitmap {
    type S = RefSlice<'a, Self>;
}

impl Bitmap for TrackedBitmap {
    #[inline]
    fn mark_dirty(&self, offset: usize, len: usize) {
        if !self.enabled.load(Ordering::Acquire) {
            return;
        }
        self.bits.set_addr_range(offset, len);
    }

    #[inline]
    fn dirty_at(&self, offset: usize) -> bool {
        self.bits.is_addr_set(offset)
    }

    #[inline]
    fn slice_at(&self, offset: usize) -> <Self as WithBitmapSlice>::S {
        RefSlice::new(self, offset)
    }
}

impl Default for TrackedBitmap {
    fn default() -> Self {
        Self::new(0, const { NonZeroUsize::new(0x1000).unwrap() })
    }
}

impl NewBitmap for TrackedBitmap {
    fn with_len(len: usize) -> Self {
        #[cfg(target_family = "unix")]
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGE_SIZE) };

        #[cfg(target_family = "windows")]
        let page_size = {
            use winapi::um::sysinfoapi::GetSystemInfo;
            let mut sysinfo = std::mem::MaybeUninit::zeroed();
            unsafe { GetSystemInfo(sysinfo.as_mut_ptr()) };
            unsafe { sysinfo.assume_init().dwPageSize }
        };

        let page_size = NonZeroUsize::try_from(usize::try_from(page_size).unwrap()).unwrap();
        Self::new(len, page_size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracked_bitmap_is_noop_when_disabled_and_records_when_enabled() {
        let page = NonZeroUsize::new(4096).unwrap();
        let bitmap = TrackedBitmap::new(4 * 4096, page);
        assert!(!bitmap.is_enabled());

        bitmap.mark_dirty(4096, 128);
        assert!(!bitmap.dirty_at(4096));
        assert_eq!(bitmap.get_and_reset(), vec![0]);

        bitmap.enable_and_reset();
        assert!(bitmap.is_enabled());
        bitmap.mark_dirty(4096, 5000);
        assert!(!bitmap.dirty_at(0));
        assert!(bitmap.dirty_at(4096));
        assert!(bitmap.dirty_at(8192));
        assert!(!bitmap.dirty_at(12288));

        assert_eq!(bitmap.get_and_reset(), vec![0b110]);
        assert_eq!(bitmap.get_and_reset(), vec![0]);

        bitmap.record_untracked_mutation();
        assert_eq!(bitmap.untracked_mutations(), 1);

        bitmap.disable_and_reset();
        assert!(!bitmap.is_enabled());
        bitmap.mark_dirty(0, 4096);
        assert!(!bitmap.dirty_at(0));
    }
}
