// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

//! Implements virtio devices, queues, and transport mechanisms.
use std;
use std::any::Any;
use std::io::Error as IOError;
use std::sync::atomic::{AtomicU64, Ordering};
use vm_memory::bitmap::Bitmap;
use vm_memory::{Address, DefaultBitmapSlice, GuestAddress, GuestMemory, GuestMemoryMmap, VolatileSlice};

/// Volatile slice backed by the workspace's default guest-memory bitmap slice.
pub type GuestVolatileSlice<'a> = VolatileSlice<'a, DefaultBitmapSlice<'a>>;

static UNTRACKED_MEMORY_MUTATIONS: AtomicU64 = AtomicU64::new(0);

/// Mark a guest-physical byte range dirty in the software bitmap after a host
/// DMA/device write completes.
#[inline]
pub fn mark_guest_range_dirty(mem: &GuestMemoryMmap, addr: GuestAddress, len: usize) {
    if len == 0 {
        return;
    }
    for slice in mem.get_slices(addr, len) {
        if let Ok(slice) = slice {
            slice.bitmap().mark_dirty(0, slice.len());
        }
    }
}

/// Record a process-level untracked host-side memory mutation (such as DAX
/// `mmap(MAP_FIXED)` or GPU resource mapping) so active dirty epochs fall back
/// to a full capture.
#[inline]
pub fn record_untracked_memory_mutation() {
    UNTRACKED_MEMORY_MUTATIONS.fetch_add(1, Ordering::SeqCst);
}

/// Monotonic count of process-level untracked host-side memory mutations.
#[inline]
pub fn untracked_memory_mutations() -> u64 {
    UNTRACKED_MEMORY_MUTATIONS.load(Ordering::SeqCst)
}

/// Record an untracked host-side memory mutation (balloon reclaim/hint, remap)
/// on every guest memory region intersecting `addr..addr+len`, and also mark
/// the range dirty in the software bitmap as defense-in-depth.
#[inline]
pub fn record_guest_range_untracked_mutation(mem: &GuestMemoryMmap, addr: GuestAddress, len: usize) {
    if len == 0 {
        return;
    }
    mark_guest_range_dirty(mem, addr, len);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use vm_memory::GuestMemoryRegion;
        let end = addr.raw_value().saturating_add(len as u64);
        let mut cur = addr.raw_value();
        while cur < end {
            let Some(region) = mem.find_region(GuestAddress(cur)) else {
                break;
            };
            region.region_bitmap().record_untracked_mutation();
            let next = region.start_addr().raw_value().saturating_add(region.len());
            if next <= cur {
                break;
            }
            cur = next;
        }
    }
}

#[cfg(not(feature = "tee"))]
pub mod balloon;
#[allow(dead_code)]
#[allow(non_camel_case_types)]
pub mod bindings;
#[cfg(feature = "blk")]
pub mod block;
pub mod console;
pub mod descriptor_utils;
pub mod device;
pub mod file_traits;
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
pub mod fs;
#[cfg(feature = "gpu")]
pub mod gpu;
#[cfg(all(target_os = "linux", target_arch = "x86_64", not(feature = "tee")))]
pub mod guest_gate;
#[cfg(feature = "input")]
pub mod input;
pub mod linux_errno;
#[cfg(all(any(target_os = "linux", target_os = "macos"), not(feature = "tee")))]
pub mod memory;
mod mmio;
#[cfg(feature = "net")]
pub mod net;
pub mod persist;
mod queue;
#[cfg(not(feature = "tee"))]
pub mod rng;
#[cfg(feature = "vhost-user")]
pub mod vhost_user;
// vsock implements TSI (transparent socket impersonation). Host sockets go
// through socket2 (cross-platform); AF_UNIX host-IPC stays Unix-only. See
// WINDOWS_NETWORKING_PORT.md.
pub mod vsock;

#[cfg(not(feature = "tee"))]
pub use self::balloon::*;
#[cfg(feature = "blk")]
pub use self::block::{Block, CacheType};
pub use self::console::*;
pub use self::device::*;
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
pub use self::fs::*;
#[cfg(feature = "gpu")]
pub use self::gpu::*;
pub use self::mmio::*;
#[cfg(feature = "net")]
pub use self::net::Net;
pub use self::queue::{Descriptor, DescriptorChain, Queue};
#[cfg(not(feature = "tee"))]
pub use self::rng::*;
#[cfg(feature = "vhost-user")]
pub use self::vhost_user::VhostUserDevice;
pub use self::vsock::*;

/// When the driver initializes the device, it lets the device know about the
/// completed stages using the Device Status Field.
///
/// These following consts are defined in the order in which the bits would
/// typically be set by the driver. INIT -> ACKNOWLEDGE -> DRIVER and so on.
///
/// This module is a 1:1 mapping for the Device Status Field in the virtio 1.0
/// specification, section 2.1.
mod device_status {
    pub const INIT: u32 = 0;
    pub const ACKNOWLEDGE: u32 = 1;
    pub const DRIVER: u32 = 2;
    pub const FAILED: u32 = 128;
    pub const FEATURES_OK: u32 = 8;
    pub const DRIVER_OK: u32 = 4;
}

/// Types taken from linux/virtio_ids.h.
/// Type 0 is not used by virtio. Use it as wildcard for non-virtio devices
pub const TYPE_NET: u32 = 1;
pub const TYPE_BLOCK: u32 = 2;

/// Interrupt flags (re: interrupt status & acknowledge registers).
/// See linux/virtio_mmio.h.
pub const VIRTIO_MMIO_INT_VRING: u32 = 0x01;
pub const VIRTIO_MMIO_INT_CONFIG: u32 = 0x02;

/// Offset from the base MMIO address of a virtio device used by the guest to notify the device of
/// queue events.
pub const NOTIFY_REG_OFFSET: u32 = 0x50;

#[derive(Debug)]
pub enum ActivateError {
    EpollCtl(IOError),
    BadActivate,
}

pub type ActivateResult = std::result::Result<(), ActivateError>;

/// Trait that helps in upcasting an object to Any
pub trait AsAny {
    fn as_any(&self) -> &dyn Any;

    fn as_mut_any(&mut self) -> &mut dyn Any;
}
impl<T: Any> AsAny for T {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_mut_any(&mut self) -> &mut dyn Any {
        self
    }
}
