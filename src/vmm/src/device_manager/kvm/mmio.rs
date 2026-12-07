// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::{fmt, io};

#[cfg(all(target_arch = "x86_64", feature = "blk", not(feature = "tee")))]
use crate::managed_block_pivot::{
    ManagedBlockInventory, ManagedBlockPivot, ManagedBlockPivotError, ManagedBlockTarget,
};
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use devices::fdt::DeviceInfoForFDT;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use devices::legacy::IrqChip;
use devices::virtio::persist::{VmDevicesState, restore_device, snapshot_device};
use devices::{BusDevice, DeviceType};
use kernel::cmdline as kernel_cmdline;
use kvm_ioctls::{IoEventAddress, VmFd};
#[cfg(target_arch = "aarch64")]
use utils::eventfd::EventFd;

#[cfg(all(feature = "blk", fork_continue_supported))]
pub(crate) struct BlockPivotSpec {
    pub id: String,
    pub path: String,
    pub format: devices::virtio::block::ImageType,
}

#[cfg(all(feature = "blk", fork_continue_supported))]
pub(crate) struct BlockPivotsRollback {
    pivots: Vec<(
        Arc<Mutex<dyn devices::virtio::VirtioDevice>>,
        devices::virtio::block::device::DiskPivotRollback,
    )>,
}

/// Errors for MMIO device manager.
#[allow(clippy::enum_variant_names)]
#[derive(Debug)]
pub enum Error {
    /// Failed to create MmioTransport
    CreateMmioTransport(devices::virtio::CreateMmioTransportError),
    /// Failed to perform an operation on the bus.
    BusError(devices::BusError),
    /// Appending to kernel command line failed.
    Cmdline(kernel_cmdline::Error),
    /// Failure in creating or cloning an event fd.
    EventFd(io::Error),
    /// No more IRQs are available.
    IrqsExhausted,
    /// Registering an IO Event failed.
    RegisterIoEvent(kvm_ioctls::Error),
    /// Registering an IRQ FD failed.
    RegisterIrqFd(kvm_ioctls::Error),
    /// The device couldn't be found
    DeviceNotFound,
    /// Failed to update the mmio device.
    UpdateFailed,
    /// Failed to create vhost-user device.
    #[cfg(all(feature = "vhost-user", target_os = "linux"))]
    VhostUserDevice(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Error::CreateMmioTransport(ref e) => {
                write!(f, "failed to create mmio transport for the device {e}")
            }
            Error::BusError(ref e) => write!(f, "failed to perform bus operation: {e}"),
            Error::Cmdline(ref e) => {
                write!(f, "unable to add device to kernel command line: {e}")
            }
            Error::EventFd(ref e) => write!(f, "failed to create or clone event descriptor: {e}"),
            Error::IrqsExhausted => write!(f, "no more IRQs are available"),
            Error::RegisterIoEvent(ref e) => write!(f, "failed to register IO event: {e}"),
            Error::RegisterIrqFd(ref e) => write!(f, "failed to register irqfd: {e}"),
            Error::DeviceNotFound => write!(f, "the device couldn't be found"),
            Error::UpdateFailed => write!(f, "failed to update the mmio device"),
            #[cfg(all(feature = "vhost-user", target_os = "linux"))]
            Error::VhostUserDevice(ref e) => write!(f, "failed to create vhost-user device: {e}"),
        }
    }
}

impl From<devices::virtio::CreateMmioTransportError> for Error {
    fn from(e: devices::virtio::CreateMmioTransportError) -> Self {
        Self::CreateMmioTransport(e)
    }
}

type Result<T> = ::std::result::Result<T, Error>;

/// This represents the size of the mmio device specified to the kernel as a cmdline option
/// It has to be larger than 0x100 (the offset where the configuration space starts from
/// the beginning of the memory mapped device registers) + the size of the configuration space
/// Currently hardcoded to 4K.
const MMIO_LEN: u64 = 0x1000;

/// Manages the complexities of registering a MMIO device.
pub struct MMIODeviceManager {
    pub bus: devices::Bus,
    mmio_base: u64,
    irq: u32,
    last_irq: u32,
    id_to_dev_info: HashMap<(DeviceType, String), MMIODeviceInfo>,
    /// Handles to the registered virtio devices, kept so checkpoint/fork can
    /// capture/restore their state without downcasting through the bus's
    /// `dyn BusDevice` (which the `AsAny`/`'static` rules make awkward).
    virtio_devices: Vec<Arc<Mutex<dyn devices::virtio::VirtioDevice>>>,
    /// MMIO transports, kept so a restored clone can re-activate each device
    /// from saved queue state (the guest won't redo the virtio handshake).
    mmio_transports: Vec<Arc<Mutex<devices::virtio::MmioTransport>>>,
    /// Subtracted from a device's interrupt number to get its KVM irqfd GSI.
    /// 0 numbers devices from the first SPI after `IRQ_BASE`; a board recreated
    /// from a macOS checkpoint numbers them by INTID instead (see
    /// [`Self::use_intid_numbering`]).
    gsi_offset: u32,
}

impl MMIODeviceManager {
    /// Create a new DeviceManager handling mmio devices (virtio net, block).
    pub fn new(mmio_base: &mut u64, irq_interval: (u32, u32)) -> MMIODeviceManager {
        if cfg!(any(target_arch = "aarch64", target_arch = "riscv64")) {
            *mmio_base += MMIO_LEN;
        }
        MMIODeviceManager {
            mmio_base: *mmio_base,
            irq: irq_interval.0,
            last_irq: irq_interval.1,
            bus: devices::Bus::new(),
            id_to_dev_info: HashMap::new(),
            virtio_devices: Vec::new(),
            mmio_transports: Vec::new(),
            gsi_offset: 0,
        }
    }

    /// Number devices the way macOS does: the guest was told each device's
    /// interrupt by INTID, so device `n` raises INTID `IRQ_BASE + n`, which is
    /// KVM SPI (GSI) `n`, instead of SPI `IRQ_BASE + n`.
    #[cfg(target_arch = "aarch64")]
    pub fn use_intid_numbering(&mut self) {
        self.gsi_offset = arch::aarch64::layout::IRQ_BASE;
    }

    /// The next MMIO address and interrupt a device would be given.
    #[cfg(target_arch = "aarch64")]
    pub fn next_slot(&self) -> (u64, u32) {
        (self.mmio_base, self.irq)
    }

    fn gsi(&self) -> u32 {
        self.irq - self.gsi_offset
    }

    /// Register a MMIO IOAPIC device.
    #[cfg(target_arch = "x86_64")]
    pub fn register_mmio_ioapic(
        &mut self,
        intc: Option<Arc<Mutex<devices::legacy::IrqChipDevice>>>,
    ) -> Result<()> {
        if let Some(intc) = intc {
            let (addr, size) = {
                let intc = intc.lock().unwrap();
                (intc.get_mmio_addr(), intc.get_mmio_size())
            };
            self.bus.insert(intc, addr, size).map_err(Error::BusError)?;
        }

        Ok(())
    }

    /// Register an already created MMIO device to be used via MMIO transport.
    pub fn register_mmio_device(
        &mut self,
        vm: &VmFd,
        mut mmio_device: devices::virtio::MmioTransport,
        type_id: u32,
        device_id: String,
    ) -> Result<(u64, u32)> {
        if self.irq > self.last_irq {
            return Err(Error::IrqsExhausted);
        }

        for (i, queue_evt) in mmio_device.queue_evts().iter().enumerate() {
            let io_addr = IoEventAddress::Mmio(
                self.mmio_base + u64::from(devices::virtio::NOTIFY_REG_OFFSET),
            );

            vm.register_ioevent(queue_evt, &io_addr, i as u32)
                .map_err(Error::RegisterIoEvent)?;
        }

        vm.register_irqfd(mmio_device.interrupt_evt(), self.gsi())
            .map_err(Error::RegisterIrqFd)?;

        mmio_device.set_irq_line(self.irq);

        // Track the underlying virtio device + transport for checkpoint/fork
        // (the transport is what re-activates the device from saved state).
        self.virtio_devices.push(mmio_device.device());
        let transport = Arc::new(Mutex::new(mmio_device));
        self.mmio_transports.push(transport.clone());

        self.bus
            .insert(transport, self.mmio_base, MMIO_LEN)
            .map_err(Error::BusError)?;
        let ret = (self.mmio_base, self.irq);
        self.id_to_dev_info.insert(
            (DeviceType::Virtio(type_id), device_id),
            MMIODeviceInfo {
                addr: self.mmio_base,
                _len: MMIO_LEN,
                _irq: self.irq,
            },
        );
        self.mmio_base += MMIO_LEN;
        self.irq += 1;

        Ok(ret)
    }

    /// Append a registered MMIO device to the kernel cmdline.
    #[cfg(target_arch = "x86_64")]
    pub fn add_device_to_cmdline(
        &mut self,
        cmdline: &mut kernel_cmdline::Cmdline,
        mmio_base: u64,
        irq: u32,
    ) -> Result<()> {
        // as per doc, [virtio_mmio.]device=<size>@<baseaddr>:<irq> needs to be appended
        // to kernel commandline for virtio mmio devices to get recognized
        // the size parameter has to be transformed to KiB, so dividing hexadecimal value in
        // bytes to 1024; further, the '{}' formatting rust construct will automatically
        // transform it to decimal
        cmdline
            .insert(
                "virtio_mmio.device",
                &format!("{}K@0x{:08x}:{}", MMIO_LEN / 1024, mmio_base, irq),
            )
            .map_err(Error::Cmdline)
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    /// Register an early console at some MMIO address.
    pub fn register_mmio_serial(
        &mut self,
        vm: &VmFd,
        cmdline: &mut kernel_cmdline::Cmdline,
        intc: IrqChip,
        serial: Arc<Mutex<devices::legacy::Serial>>,
    ) -> Result<()> {
        if self.irq > self.last_irq {
            return Err(Error::IrqsExhausted);
        }

        vm.register_irqfd(serial.lock().unwrap().interrupt_evt(), self.gsi())
            .map_err(Error::RegisterIrqFd)?;

        {
            let mut serial = serial.lock().unwrap();
            serial.set_intc(intc);
            serial.set_irq_line(self.irq);
        }

        self.bus
            .insert(serial, self.mmio_base, MMIO_LEN)
            .map_err(Error::BusError)?;

        cmdline
            .insert(
                "earlycon",
                #[cfg(target_arch = "aarch64")]
                &format!("pl011,mmio32,0x{:08x}", self.mmio_base),
                #[cfg(target_arch = "riscv64")]
                &format!("uart,mmio,0x{:08x}", self.mmio_base),
            )
            .map_err(Error::Cmdline)?;

        let ret = self.mmio_base;
        self.id_to_dev_info.insert(
            (DeviceType::Serial, DeviceType::Serial.to_string()),
            MMIODeviceInfo {
                addr: ret,
                _len: MMIO_LEN,
                _irq: self.irq,
            },
        );

        self.mmio_base += MMIO_LEN;
        self.irq += 1;

        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    /// Register a MMIO RTC device.
    pub fn register_mmio_rtc(&mut self, vm: &VmFd) -> Result<()> {
        if self.irq > self.last_irq {
            return Err(Error::IrqsExhausted);
        }

        // Attaching the RTC device.
        let rtc_evt = EventFd::new(utils::eventfd::EFD_NONBLOCK).map_err(Error::EventFd)?;
        let device = devices::legacy::RTC::new(rtc_evt.try_clone().map_err(Error::EventFd)?);
        vm.register_irqfd(&rtc_evt, self.gsi())
            .map_err(Error::RegisterIrqFd)?;

        self.bus
            .insert(Arc::new(Mutex::new(device)), self.mmio_base, MMIO_LEN)
            .map_err(Error::BusError)?;

        let ret = self.mmio_base;
        self.id_to_dev_info.insert(
            (DeviceType::RTC, "rtc".to_string()),
            MMIODeviceInfo {
                addr: ret,
                _len: MMIO_LEN,
                _irq: self.irq,
            },
        );

        self.mmio_base += MMIO_LEN;
        self.irq += 1;

        Ok(())
    }

    /// Register a PL061 GPIO, which macOS boards have and a board recreated
    /// from a macOS checkpoint must keep at the same address and interrupt.
    #[cfg(target_arch = "aarch64")]
    pub fn register_mmio_gpio(
        &mut self,
        vm: &VmFd,
        intc: IrqChip,
        event_manager: &mut polly::event_manager::EventManager,
        shutdown_efd: EventFd,
    ) -> Result<()> {
        if self.irq > self.last_irq {
            return Err(Error::IrqsExhausted);
        }

        let gpio_evt = EventFd::new(utils::eventfd::EFD_NONBLOCK).map_err(Error::EventFd)?;
        let gpio = Arc::new(Mutex::new(devices::legacy::Gpio::new(
            shutdown_efd,
            gpio_evt.try_clone().map_err(Error::EventFd)?,
        )));
        event_manager
            .add_subscriber(gpio.clone())
            .map_err(|e| Error::EventFd(std::io::Error::other(format!("{e:?}"))))?;
        vm.register_irqfd(&gpio_evt, self.gsi())
            .map_err(Error::RegisterIrqFd)?;
        {
            let mut gpio = gpio.lock().unwrap();
            gpio.set_intc(intc);
            gpio.set_irq_line(self.irq);
        }

        self.bus
            .insert(gpio, self.mmio_base, MMIO_LEN)
            .map_err(Error::BusError)?;
        self.id_to_dev_info.insert(
            (DeviceType::Gpio, DeviceType::Gpio.to_string()),
            MMIODeviceInfo {
                addr: self.mmio_base,
                _len: MMIO_LEN,
                _irq: self.irq,
            },
        );

        self.mmio_base += MMIO_LEN;
        self.irq += 1;

        Ok(())
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    /// Gets the information of the devices registered up to some point in time.
    pub fn get_device_info(&self) -> &HashMap<(DeviceType, String), MMIODeviceInfo> {
        &self.id_to_dev_info
    }

    /// Gets the the specified device.
    pub fn get_device(
        &self,
        device_type: DeviceType,
        device_id: &str,
    ) -> Option<&Mutex<dyn BusDevice>> {
        if let Some(dev_info) = self
            .id_to_dev_info
            .get(&(device_type, device_id.to_string()))
            && let Some((_, device)) = self.bus.get_device(dev_info.addr)
        {
            return Some(device);
        }
        None
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        feature = "blk",
        not(feature = "tee")
    ))]
    pub(crate) fn capture_inventory(
        &self,
    ) -> std::result::Result<Vec<crate::capture_txn::DeviceInfo>, String> {
        let mut inventory = Vec::new();
        for ((kind, id), slot) in &self.id_to_dev_info {
            #[allow(irrefutable_let_patterns)]
            let DeviceType::Virtio(kind) = kind else {
                continue;
            };
            let (_, bus_device) = self
                .bus
                .get_device(slot.addr)
                .ok_or_else(|| format!("missing registered MMIO device {id}"))?;
            let transport = self
                .mmio_transports
                .iter()
                .find(|transport| {
                    std::ptr::addr_eq(
                        std::ptr::from_ref(transport.as_ref()),
                        std::ptr::from_ref(bus_device),
                    )
                })
                .ok_or_else(|| format!("missing virtio transport for {id}"))?;
            let transport = transport.lock().unwrap();
            let dev = transport.locked_device();
            if dev.device_type() != *kind {
                return Err(format!("virtio type mismatch for {id}"));
            }
            inventory.push(crate::capture_txn::DeviceInfo::from_device(
                id, slot.addr, slot._irq, &*dev,
            )?);
        }
        if inventory.len() != self.mmio_transports.len()
            || inventory.len() != self.virtio_devices.len()
        {
            return Err("incomplete registered virtio inventory".into());
        }
        inventory.sort_by_key(|dev| dev.mmio_address);
        Ok(inventory)
    }

    /// Capture the runtime state of every snapshot-supporting virtio device
    /// for VM checkpoint/fork, aggregating per-device snapshots via
    /// [`VmDevicesState::capture`]. Iterates the device handles kept at
    /// registration; not-yet-supported device types are skipped.
    pub fn snapshot_devices(&self) -> VmDevicesState {
        // Read each transport's status first: restore locks a transport before
        // its device, so don't take them the other way round.
        let status_of: Vec<_> = self
            .mmio_transports
            .iter()
            .map(|transport| {
                let transport = transport.lock().expect("poisoned transport lock");
                (transport.device(), transport.interrupt_status())
            })
            .collect();
        let mut snapshots = Vec::new();
        let mut interrupt_status = Vec::new();
        for dev in &self.virtio_devices {
            let guard = dev.lock().expect("poisoned virtio device lock");
            if let Some(snap) = snapshot_device(&*guard) {
                snapshots.push(snap);
                interrupt_status.push(
                    status_of
                        .iter()
                        .find(|(device, _)| Arc::ptr_eq(device, dev))
                        .map_or(0, |(_, status)| *status),
                );
            }
        }
        VmDevicesState {
            devices: snapshots,
            interrupt_status,
        }
    }

    /// Re-activate devices on a freshly-built clone from a checkpoint: for each
    /// saved device snapshot, find a not-yet-consumed transport of the matching
    /// device type and re-activate it from the saved queue state + features
    /// (bypassing the guest handshake). Used by restore-into-a-fresh-VM (fork).
    /// Errors if a snapshot has no matching transport.
    pub fn restore_activate_devices(
        &self,
        state: &VmDevicesState,
    ) -> std::result::Result<(), String> {
        let mut used = vec![false; self.mmio_transports.len()];
        for (index, snap) in state.devices.iter().enumerate() {
            let want = snap.device_type();
            let queue_states = snap.queue_states();
            let acked = snap.acked_features();
            let mut applied = false;
            for (i, transport) in self.mmio_transports.iter().enumerate() {
                if used[i] {
                    continue;
                }
                let mut t = transport.lock().expect("poisoned transport lock");
                if t.locked_device().device_type() != want {
                    continue;
                }
                // Restore device-level runtime state (e.g. the virtiofs FUSE
                // inode/handle maps) onto the not-yet-activated device first, so
                // the subsequent `activate` rebuilds its worker from that state.
                restore_device(&mut *t.locked_device(), snap)?;
                t.restore_and_activate(&queue_states, acked)?;
                t.set_restored_interrupt_status(
                    state.interrupt_status.get(index).copied().unwrap_or(0),
                );
                // Devices that defer worker startup past `activate` (the console
                // starts each port's worker only on the guest's PORT_OPEN, which
                // a restored guest never re-sends) restart their workers here.
                t.locked_device().finish_restore_activation()?;
                used[i] = true;
                applied = true;
                break;
            }
            if !applied {
                return Err(format!(
                    "no matching transport to restore device type {want}"
                ));
            }
        }
        Ok(())
    }

    /// Raise the interrupts restored devices had pending at the checkpoint (see
    /// [`devices::virtio::MmioTransport::replay_restored_interrupt`]). Call
    /// after the vCPUs' state is restored.
    pub fn replay_restored_interrupts(&self) {
        for transport in &self.mmio_transports {
            transport
                .lock()
                .expect("poisoned transport lock")
                .replay_restored_interrupt();
        }
    }

    /// Quiesce every virtio device to a clean boundary before snapshotting
    /// (drains block/net workers + reclaims their queues). Call with vCPUs
    /// already paused. Pair with [`Self::rearm_devices`].
    pub fn quiesce_devices(&self) {
        for dev in &self.virtio_devices {
            dev.lock()
                .expect("poisoned virtio device lock")
                .quiesce_for_snapshot();
        }
    }

    /// Grow the open writable backing and notify the guest of its new capacity.
    /// The caller must serialize this with snapshot/pivot operations and ensure
    /// the disk is not an immutable backing used by another machine.
    #[cfg(feature = "blk")]
    pub(crate) fn grow_block_device(
        &self,
        id: &str,
        bytes: u64,
    ) -> std::result::Result<(), String> {
        let mut matched = None;
        for device in &self.virtio_devices {
            let guard = device.lock().expect("poisoned virtio device lock");
            let Some(block) = guard.as_any().downcast_ref::<devices::virtio::Block>() else {
                continue;
            };
            if block.id() == id {
                if matched.is_some() {
                    return Err(format!("multiple block devices have id '{id}'"));
                }
                matched = Some(Arc::clone(device));
            }
        }
        let device = matched.ok_or_else(|| format!("block '{id}' not found"))?;
        let mut guard = device.lock().expect("poisoned virtio device lock");
        let block = guard
            .as_mut_any()
            .downcast_mut::<devices::virtio::Block>()
            .expect("matched block device changed type");
        block
            .grow(bytes)
            .map_err(|error| format!("grow block '{id}': {error}"))
    }

    /// Validate only after all workers have stopped, including after a previous
    /// failed attempt that left the devices quiesced.
    pub fn validate_snapshot_boundary(&self) -> std::result::Result<(), String> {
        for dev in &self.virtio_devices {
            let guard = dev.lock().expect("poisoned virtio device lock");
            if let Some(error) = guard.snapshot_error() {
                return Err(format!("{}: {error}", guard.device_name()));
            }
        }
        Ok(())
    }

    /// Audit every attached virtio device to prove complete userspace RAM
    /// writer coverage before enabling KVM bitmap dirty-epoch precopy.
    ///
    /// Returns `Ok(())` only when every attached device has both quiesce
    /// support and proven dirty-bitmap coverage for all guest RAM writes, with
    /// no active DAX mappings or active balloon reclaim/hinting.
    #[cfg(all(target_os = "linux", target_arch = "x86_64", not(feature = "tee")))]
    pub(crate) fn dirty_epoch_device_audit(&self) -> std::result::Result<(), String> {
        use devices::virtio::{Balloon, Console, Rng, Vsock};
        for dev in &self.virtio_devices {
            let guard = dev.lock().expect("poisoned virtio device lock");
            let concrete = guard.as_any();
            if concrete.is::<Console>() || concrete.is::<Rng>() || concrete.is::<Vsock>() {
                continue;
            }
            #[cfg(feature = "blk")]
            if concrete.is::<devices::virtio::Block>()
                || concrete.is::<devices::virtio::guest_gate::GuestGate>()
            {
                continue;
            }
            #[cfg(feature = "net")]
            if concrete.is::<devices::virtio::Net>() {
                continue;
            }
            if let Some(balloon) = concrete.downcast_ref::<Balloon>() {
                let (target, actual) = balloon.pages();
                if target != 0 || actual != 0 {
                    return Err(format!(
                        "balloon has active target/actual pages ({target}/{actual})"
                    ));
                }
                if balloon.hint_in_progress() {
                    return Err("balloon free-page hinting is in progress".into());
                }
                continue;
            }
            #[cfg(not(feature = "aws-nitro"))]
            if let Some(fs) = concrete.downcast_ref::<devices::virtio::Fs>() {
                if fs.has_active_dax_mappings() {
                    return Err("virtio-fs has active DAX mappings".into());
                }
                if fs.has_passthrough_dax_window() {
                    return Err("virtio-fs passthrough DAX window has unproven host-file mutation coverage".into());
                }
                continue;
            }
            return Err(format!(
                "device {} ({}) is outside proven dirty-epoch writer coverage",
                guard.device_name(),
                guard.device_type()
            ));
        }
        Ok(())
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        feature = "blk",
        not(feature = "tee")
    ))]
    pub(crate) fn validate_standby_boundary(&self) -> std::result::Result<(), String> {
        for dev in &self.virtio_devices {
            let guard = dev.lock().unwrap();
            // The queue-less freezer mailbox has no Guest-memory writers. Its
            // snapshot error prevents exporting a source mailbox to a target.
            if guard
                .as_any()
                .is::<devices::virtio::guest_gate::GuestGate>()
            {
                continue;
            }
            if let Some(error) = guard.snapshot_error() {
                return Err(format!("{}: {error}", guard.device_name()));
            }
        }
        Ok(())
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        feature = "blk",
        not(feature = "tee")
    ))]
    pub(crate) fn with_vsock<T>(
        &self,
        apply: impl FnOnce(&mut devices::virtio::Vsock) -> std::result::Result<T, String>,
    ) -> std::result::Result<Option<T>, String> {
        for device in &self.virtio_devices {
            let mut guard = device.lock().unwrap();
            if let Some(vsock) = guard.as_mut_any().downcast_mut::<devices::virtio::Vsock>() {
                return apply(vsock).map(Some);
            }
        }
        Ok(None)
    }

    /// Re-arm every virtio device quiesced by [`Self::quiesce_devices`]
    /// (restarts block/net workers from their current/restored queue indices).
    pub fn rearm_devices(&self) {
        for dev in &self.virtio_devices {
            dev.lock()
                .expect("poisoned virtio device lock")
                .rearm_after_snapshot();
        }
    }

    /// Repair every virtio-fs DAX window after guest RAM was remapped.
    ///
    /// The windows live inside guest RAM, so a `MAP_FIXED` rebase replaces the
    /// file mappings inside them with zero pages while the guest keeps its DAX
    /// page-table entries — every read of a mapped file returns zeros until the
    /// mappings are re-applied.
    ///
    /// Gated like [`Self::pivot_block_devices`]: the live-fork path that remaps
    /// guest RAM is only built for those targets, and it is the only caller.
    #[cfg(all(feature = "blk", fork_continue_supported))]
    pub(crate) fn replay_fs_dax_maps(&self) {
        // A confidential-guest build has no virtio-fs device at all, so there is
        // no window to repair.
        #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
        for device in &self.virtio_devices {
            let guard = device.lock().expect("poisoned virtio device lock");
            if let Some(fs) = guard.as_any().downcast_ref::<devices::virtio::Fs>() {
                fs.replay_dax_maps();
            }
        }
    }

    /// Replace every requested quiesced block device as one transaction.
    ///
    /// All images are opened and validated before the first device changes.
    /// The returned old backings stay live until the caller either drops the
    /// token after committing the RAM generation or explicitly rolls back.
    #[cfg(all(feature = "blk", fork_continue_supported))]
    pub(crate) fn pivot_block_devices(
        &self,
        specs: &[BlockPivotSpec],
    ) -> std::result::Result<BlockPivotsRollback, String> {
        use std::collections::HashSet;

        let mut requested = HashSet::with_capacity(specs.len());
        let mut prepared = Vec::with_capacity(specs.len());
        for spec in specs {
            if !requested.insert(spec.id.as_str()) {
                return Err(format!("duplicate block pivot id '{}'", spec.id));
            }
            let mut matched = None;
            for device in &self.virtio_devices {
                let guard = device.lock().expect("poisoned virtio device lock");
                let Some(block) = guard.as_any().downcast_ref::<devices::virtio::Block>() else {
                    continue;
                };
                if block.id() != &spec.id {
                    continue;
                }
                if matched.is_some() {
                    return Err(format!("multiple block devices have id '{}'", spec.id));
                }
                let pivot = block
                    .prepare_live_disk_pivot(&spec.path, spec.format)
                    .map_err(|error| format!("prepare block '{}': {error}", spec.id))?;
                matched = Some((Arc::clone(device), pivot));
            }
            prepared.push(matched.ok_or_else(|| format!("block '{}' not found", spec.id))?);
        }

        let mut applied = Vec::with_capacity(prepared.len());
        for (device, prepared) in prepared {
            let apply = {
                let mut guard = device.lock().expect("poisoned virtio device lock");
                let block = guard
                    .as_mut_any()
                    .downcast_mut::<devices::virtio::Block>()
                    .expect("prepared block device changed type");
                block.apply_live_disk_pivot(prepared)
            };
            match apply {
                Ok(rollback) => applied.push((device, rollback)),
                Err(error) => {
                    let rollback = BlockPivotsRollback { pivots: applied };
                    let rollback_error = self.rollback_block_pivots(rollback).err();
                    return Err(match rollback_error {
                        Some(rollback_error) => {
                            format!("apply block pivot: {error}; rollback: {rollback_error}")
                        }
                        None => format!("apply block pivot: {error}"),
                    });
                }
            }
        }
        Ok(BlockPivotsRollback { pivots: applied })
    }

    #[cfg(all(feature = "blk", fork_continue_supported))]
    pub(crate) fn rollback_block_pivots(
        &self,
        rollback: BlockPivotsRollback,
    ) -> std::result::Result<(), String> {
        let mut errors = Vec::new();
        for (device, rollback) in rollback.pivots.into_iter().rev() {
            let mut guard = device.lock().expect("poisoned virtio device lock");
            let block = guard
                .as_mut_any()
                .downcast_mut::<devices::virtio::Block>()
                .expect("pivoted block device changed type");
            if let Err(error) = block.rollback_live_disk_pivot(rollback) {
                errors.push(format!("block '{}': {error}", block.id()));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join(", "))
        }
    }

    #[cfg(all(target_arch = "x86_64", feature = "blk", not(feature = "tee")))]
    pub(crate) fn managed_block_inventory(
        &self,
    ) -> std::result::Result<Vec<ManagedBlockInventory>, ManagedBlockPivotError> {
        let mut devices = Vec::new();
        for device in &self.virtio_devices {
            let guard = device.lock().unwrap();
            if let Some(block) = guard.as_any().downcast_ref::<devices::virtio::Block>() {
                if block.is_empty_hotplug_slot() {
                    continue;
                }
                let attachment = block.managed_attachment().ok_or_else(|| {
                    ManagedBlockPivotError::Refused(format!(
                        "block '{}' is not managed",
                        block.id()
                    ))
                })?;
                let writer = block
                    .managed_writer()
                    .map_err(|error| ManagedBlockPivotError::Refused(error.to_string()))?;
                devices.push(ManagedBlockInventory {
                    attachment: attachment.clone(),
                    writer,
                });
            }
        }
        devices.sort_unstable_by(|a, b| a.attachment.device_id.cmp(&b.attachment.device_id));
        Ok(devices)
    }

    #[cfg(all(target_arch = "x86_64", feature = "blk", not(feature = "tee")))]
    pub(crate) fn hotplug_attach_block(
        &self,
        target: ManagedBlockTarget,
        floor: Option<devices::virtio::block::managed::StorageFloor>,
    ) -> std::result::Result<devices::virtio::block::managed::ManagedAttachment, String> {
        use std::collections::HashMap;
        use std::os::unix::fs::MetadataExt;
        let mut identities: HashMap<(u64, u64), (String, bool)> = HashMap::new();
        let mut resources: HashMap<String, (u64, u64)> = HashMap::new();
        let mut target_device = None;
        let writable = target.attachment.writable_head_id.is_some();
        for device in &self.virtio_devices {
            let guard = device.lock().unwrap();
            let Some(block) = guard.as_any().downcast_ref::<devices::virtio::Block>() else {
                continue;
            };
            if block.id() == &target.attachment.device_id {
                if block.is_hotplug_slot()
                    && block.managed_attachment() == Some(&target.attachment)
                {
                    return Ok(target.attachment);
                }
                if !block.is_empty_hotplug_slot() {
                    return Err(format!(
                        "EBUSY block '{}' is not an empty hotplug slot",
                        block.id()
                    ));
                }
                if block.is_read_only() == writable {
                    return Err(format!(
                        "EINVAL block '{}' read-only mode does not match hotplug attachment",
                        block.id()
                    ));
                }
                target_device = Some(Arc::clone(device));
                continue;
            }
            if let Some(existing) = block.managed_attachment() {
                if existing.attachment_id == target.attachment.attachment_id
                    || existing.volume_id == target.attachment.volume_id
                {
                    return Err(format!(
                        "EBUSY volume '{}' or attachment '{}' is already attached",
                        target.attachment.volume_id, target.attachment.attachment_id
                    ));
                }
                if let Some(existing_ids) = block.managed_backing_identities() {
                    let existing_writable = existing.writable_head_id.is_some();
                    for (index, (res_id, identity)) in
                        existing.layers.iter().zip(existing_ids).enumerate()
                    {
                        let layer_writable = index == 0 && existing_writable;
                        identities.insert(*identity, (res_id.clone(), layer_writable));
                        resources.insert(res_id.clone(), *identity);
                    }
                }
            }
        }
        let target_device = target_device.ok_or_else(|| {
            format!(
                "ENOENT hotplug block slot '{}' not found",
                target.attachment.device_id
            )
        })?;
        for (index, layer) in target.layers.iter().enumerate() {
            let meta = layer
                .file
                .metadata()
                .map_err(|error| format!("EIO {error}"))?;
            let identity = (meta.dev(), meta.ino());
            let layer_writable = index == 0 && writable;
            if identities
                .get(&identity)
                .is_some_and(|prior| prior.0 != layer.resource_id || prior.1 || layer_writable)
                || resources
                    .insert(layer.resource_id.clone(), identity)
                    .is_some_and(|prior| prior != identity)
            {
                return Err(
                    "EINVAL hotplug block aliases a conflicting or writable backing image".into(),
                );
            }
            identities.insert(identity, (layer.resource_id.clone(), layer_writable));
        }
        let mut guard = target_device.lock().unwrap();
        let block = guard
            .as_mut_any()
            .downcast_mut::<devices::virtio::Block>()
            .expect("hotplug slot changed device type");
        let attached = target.attachment.clone();
        block
            .hotplug_attach_managed(target.attachment, target.layers, floor)
            .map_err(|error| format!("EIO hotplug attach '{}': {error}", block.id()))?;
        Ok(attached)
    }

    #[cfg(all(target_arch = "x86_64", feature = "blk", not(feature = "tee")))]
    pub(crate) fn hotplug_detach_block(
        &self,
        device_id: &str,
        expected_attachment_id: &str,
    ) -> std::result::Result<Option<devices::virtio::block::managed::ManagedAttachment>, String> {
        for device in &self.virtio_devices {
            let mut guard = device.lock().unwrap();
            let Some(block) = guard.as_mut_any().downcast_mut::<devices::virtio::Block>() else {
                continue;
            };
            if block.id() != device_id {
                continue;
            }
            return block
                .hotplug_detach_managed(expected_attachment_id)
                .map_err(|error| format!("EIO hotplug detach '{device_id}': {error}"));
        }
        Err(format!("ENOENT hotplug block slot '{device_id}' not found"))
    }

    #[cfg(all(target_arch = "x86_64", feature = "blk", not(feature = "tee")))]
    pub(crate) fn pivot_managed_blocks(
        &self,
        targets: Vec<ManagedBlockTarget>,
    ) -> std::result::Result<ManagedBlockPivot, ManagedBlockPivotError> {
        use std::collections::{BTreeMap, HashSet};
        use std::os::unix::fs::MetadataExt;
        let refuse = ManagedBlockPivotError::Refused;
        let count = targets.len();
        let mut requested: BTreeMap<_, _> = targets
            .into_iter()
            .map(|target| (target.attachment.device_id.clone(), target))
            .collect();
        if count == 0 || count != requested.len() {
            return Err(refuse(
                "managed pivot requires one target per writable block device".into(),
            ));
        }
        let grant = requested
            .values()
            .next()
            .and_then(|target| target.attachment.grant_id.clone());
        if grant.is_none()
            || requested
                .values()
                .any(|target| target.attachment.grant_id != grant)
        {
            return Err(refuse(
                "managed pivot requires one replacement writer grant".into(),
            ));
        }
        let mut current = HashSet::new();
        for device in &self.virtio_devices {
            let guard = device.lock().unwrap();
            if let Some(block) = guard.as_any().downcast_ref::<devices::virtio::Block>() {
                if block.is_empty_hotplug_slot() {
                    continue;
                }
                let identities = block
                    .managed_backing_identities()
                    .ok_or_else(|| refuse(format!("block '{}' is not managed", block.id())))?;
                current.extend(identities.iter().copied());
            }
        }
        for target in requested.values() {
            let meta = target
                .layers
                .first()
                .ok_or_else(|| refuse("empty managed pivot target".into()))?
                .file
                .metadata()
                .map_err(|error| refuse(error.to_string()))?;
            if !current.insert((meta.dev(), meta.ino())) {
                return Err(refuse(
                    "managed pivot target aliases a current or replacement image".into(),
                ));
            }
        }
        let mut prepared = Vec::new();
        for device in &self.virtio_devices {
            let guard = device.lock().unwrap();
            let Some(block) = guard.as_any().downcast_ref::<devices::virtio::Block>() else {
                continue;
            };
            if block.is_read_only() || block.is_empty_hotplug_slot() {
                continue;
            }
            let target = requested.remove(block.id()).ok_or_else(|| {
                refuse(format!(
                    "missing target for writable block '{}'",
                    block.id()
                ))
            })?;
            let pivot = block
                .prepare_managed_live_pivot(target.attachment, target.layers)
                .map_err(|error| refuse(format!("prepare block '{}': {error}", block.id())))?;
            prepared.push((Arc::clone(device), pivot));
        }
        if !requested.is_empty() {
            return Err(refuse(
                "managed pivot contains a target for an absent or read-only device".into(),
            ));
        }
        let mut rollback = BlockPivotsRollback { pivots: Vec::new() };
        for (device, target) in prepared {
            let result = {
                let mut guard = device.lock().unwrap();
                let block = guard
                    .as_mut_any()
                    .downcast_mut::<devices::virtio::Block>()
                    .expect("prepared block changed type");
                block.apply_live_disk_pivot(target)
            };
            match result {
                Ok(source) => rollback.pivots.push((device, source)),
                Err(error) => {
                    return Err(match self.rollback_block_pivots(rollback) {
                        Ok(()) => refuse(format!("apply block pivot: {error}")),
                        Err(rollback) => ManagedBlockPivotError::RollbackFailed {
                            apply: error.to_string(),
                            rollback,
                        },
                    });
                }
            }
        }
        Ok(ManagedBlockPivot(Some(rollback)))
    }

    /// Restore existing quiesced devices from [`Self::snapshot_devices`],
    /// matching each transport once in its original registration order.
    pub fn restore_devices(&self, state: &VmDevicesState) -> std::result::Result<(), String> {
        crate::device_manager::restore_devices_in_place(&self.mmio_transports, state)
    }
}

/// Private structure for storing information about the MMIO device registered at some address on the bus.
#[derive(Clone, Debug)]
pub struct MMIODeviceInfo {
    addr: u64,
    _irq: u32,
    _len: u64,
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
impl DeviceInfoForFDT for MMIODeviceInfo {
    fn addr(&self) -> u64 {
        self.addr
    }
    fn irq(&self) -> u32 {
        self._irq
    }
    fn length(&self) -> u64 {
        self._len
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::super::builder;
    use super::*;
    use arch;
    use devices::legacy::DummyIrqChip;
    #[cfg(target_arch = "aarch64")]
    use devices::legacy::KvmGicV3;
    #[cfg(target_arch = "x86_64")]
    use devices::legacy::KvmIoapic;
    use devices::virtio::{
        ActivateResult, DeviceQueue, InterruptTransport, QueueConfig, VirtioDevice,
    };
    use std::sync::Arc;
    use utils::errno;
    use vm_memory::{GuestAddress, GuestMemoryMmap};

    const QUEUE_CONFIG: &[QueueConfig] = &[QueueConfig::new(64)];

    #[cfg(all(target_arch = "x86_64", feature = "blk", not(feature = "tee")))]
    #[test]
    fn managed_pivot_prepares_every_block_and_rolls_back_real_workers() {
        use devices::virtio::block::managed::{ManagedAttachment, ManagedLayer};
        use devices::virtio::block::{Block, ImageType, create_overlay};
        use std::fs::{File, OpenOptions};
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let mut mmio_base = 0x1000;
        let mut manager = MMIODeviceManager::new(&mut mmio_base, (4, 25));
        let memory = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 256 * 1024)]).unwrap();
        let capacity = 1024 * 1024;
        let mut originals = Vec::new();
        let mut make_target = Vec::new();
        for name in ["storage", "data"] {
            let original = dir.path().join(format!("{name}-raw"));
            let successor = dir.path().join(format!("{name}-qcow2"));
            let old_name = original.to_str().unwrap();
            let new_name = successor.to_str().unwrap();
            let old = File::create_new(&original).unwrap();
            old.set_len(capacity).unwrap();
            let old_id = old.metadata().unwrap().ino();
            drop(old);
            create_overlay(new_name, old_name, ImageType::Raw).unwrap();
            let attachment = ManagedAttachment {
                attachment_id: name.into(),
                device_id: name.into(),
                role: name.into(),
                volume_id: name.into(),
                generation_id: old_name.into(),
                writable_head_id: Some(old_name.into()),
                grant_id: Some("original-grant".into()),
                execution_epoch: 1,
                capacity_bytes: capacity,
                layers: vec![old_name.into()],
            };
            let opened = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&original)
                .unwrap();
            let mut block = Block::from_managed_fds(
                attachment.clone(),
                vec![ManagedLayer {
                    resource_id: old_name.into(),
                    format: ImageType::Raw,
                    file: opened,
                    range: None,
                }],
            )
            .unwrap();
            block
                .activate(
                    memory.clone(),
                    InterruptTransport::new(DummyIrqChip::new().into(), name.into()).unwrap(),
                    vec![DeviceQueue::new(
                        devices::virtio::Queue::new(64),
                        Arc::new(utils::eventfd::EventFd::new(0).unwrap()),
                    )],
                )
                .unwrap();
            manager.virtio_devices.push(Arc::new(Mutex::new(block)));
            let mut next = attachment;
            next.grant_id = Some("replacement-grant".into());
            next.writable_head_id = Some(new_name.into());
            next.layers.insert(0, new_name.into());
            let new_id = File::open(&successor).unwrap().metadata().unwrap().ino();
            originals.push((name, old_id, new_id));
            make_target.push(
                move |original_alias: Option<&std::path::Path>| ManagedBlockTarget {
                    attachment: next.clone(),
                    layers: vec![
                        ManagedLayer {
                            resource_id: next.layers[0].clone(),
                            format: ImageType::Qcow2,
                            range: None,
                            file: OpenOptions::new()
                                .read(true)
                                .write(true)
                                .open(&successor)
                                .unwrap(),
                        },
                        ManagedLayer {
                            resource_id: next.layers[1].clone(),
                            format: ImageType::Raw,
                            file: File::open(original_alias.unwrap_or(&original)).unwrap(),
                            range: None,
                        },
                    ],
                },
            );
        }
        let rogue = dir.path().join("rogue");
        File::create_new(&rogue).unwrap().set_len(capacity).unwrap();
        let writers = |replacement: bool| {
            let inventory = manager.managed_block_inventory().unwrap();
            for item in inventory {
                let writer = item.writer.unwrap();
                let (_, original, successor) = originals
                    .iter()
                    .find(|entry| entry.0 == item.attachment.device_id)
                    .unwrap();
                assert_eq!(
                    writer.metadata().unwrap().ino(),
                    if replacement { *successor } else { *original }
                );
                assert_ne!(
                    unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
                    0
                );
            }
        };
        manager.quiesce_devices();
        manager.validate_snapshot_boundary().unwrap();
        assert!(
            manager
                .pivot_managed_blocks(vec![make_target[0](None), make_target[1](Some(&rogue))])
                .is_err()
        );
        writers(false);
        let mut token = manager
            .pivot_managed_blocks(vec![make_target[0](None), make_target[1](None)])
            .unwrap();
        writers(true);
        manager
            .rollback_block_pivots(token.0.take().unwrap())
            .unwrap();
        writers(false);
        let token = manager
            .pivot_managed_blocks(vec![make_target[0](None), make_target[1](None)])
            .unwrap();
        token.commit();
        writers(true);
    }

    impl MMIODeviceManager {
        fn register_virtio_device(
            &mut self,
            vm: &VmFd,
            guest_mem: GuestMemoryMmap,
            device: Arc<Mutex<dyn devices::virtio::VirtioDevice>>,
            _cmdline: &mut kernel_cmdline::Cmdline,
            type_id: u32,
            device_id: &str,
        ) -> Result<u64> {
            self.virtio_devices.push(device.clone());
            let mmio_device =
                devices::virtio::MmioTransport::new(guest_mem, DummyIrqChip::new().into(), device)
                    .unwrap();
            let (mmio_base, _irq) =
                self.register_mmio_device(vm, mmio_device, type_id, device_id.to_string())?;
            #[cfg(target_arch = "x86_64")]
            self.add_device_to_cmdline(_cmdline, mmio_base, _irq)?;
            Ok(mmio_base)
        }
    }

    #[allow(dead_code)]
    struct DummyDevice {
        dummy: u32,
        snapshot_failed: bool,
        quiesced: bool,
    }

    impl DummyDevice {
        pub fn new() -> Self {
            DummyDevice {
                dummy: 0,
                snapshot_failed: false,
                quiesced: false,
            }
        }
    }

    impl devices::virtio::VirtioDevice for DummyDevice {
        fn quiesce_for_snapshot(&mut self) {
            self.quiesced = true;
        }

        fn snapshot_error(&self) -> Option<&str> {
            (self.quiesced && self.snapshot_failed).then_some("test worker failed")
        }

        fn avail_features(&self) -> u64 {
            0
        }

        fn acked_features(&self) -> u64 {
            0
        }

        fn set_acked_features(&mut self, _: u64) {}

        fn device_type(&self) -> u32 {
            0
        }

        fn device_name(&self) -> &str {
            "dummy"
        }

        fn queue_config(&self) -> &[QueueConfig] {
            QUEUE_CONFIG
        }

        fn read_config(&self, offset: u64, data: &mut [u8]) {
            let _ = offset;
            let _ = data;
        }

        fn write_config(&mut self, offset: u64, data: &[u8]) {
            let _ = offset;
            let _ = data;
        }

        fn activate(
            &mut self,
            _mem: GuestMemoryMmap,
            _intc: InterruptTransport,
            _queues: Vec<DeviceQueue>,
        ) -> ActivateResult {
            Ok(())
        }

        fn is_activated(&self) -> bool {
            false
        }
    }

    #[test]
    fn checkpoint_drains_every_device_before_reporting_failure() {
        let mut manager = MMIODeviceManager::new(&mut 0xd000_0000, (arch::IRQ_BASE, arch::IRQ_MAX));
        let failed = Arc::new(Mutex::new(DummyDevice::new()));
        failed.lock().unwrap().snapshot_failed = true;
        let healthy = Arc::new(Mutex::new(DummyDevice::new()));
        manager.virtio_devices.push(failed.clone());
        manager.virtio_devices.push(healthy.clone());
        manager.quiesce_devices();
        assert!(failed.lock().unwrap().quiesced);
        assert!(healthy.lock().unwrap().quiesced);
        assert_eq!(
            manager.validate_snapshot_boundary().unwrap_err(),
            "dummy: test worker failed"
        );
        manager.quiesce_devices();
        assert!(manager.validate_snapshot_boundary().is_err());
    }

    #[test]
    fn test_register_virtio_device() {
        let start_addr1 = GuestAddress(0x0);
        let start_addr2 = GuestAddress(0x1000);
        let guest_mem =
            GuestMemoryMmap::from_ranges(&[(start_addr1, 0x1000), (start_addr2, 0x1000)]).unwrap();
        let vm = builder::setup_vm(&guest_mem, false).unwrap();
        let mut device_manager =
            MMIODeviceManager::new(&mut 0xd000_0000, (arch::IRQ_BASE, arch::IRQ_MAX));
        #[cfg(target_arch = "x86_64")]
        let _kvmioapic = KvmIoapic::new(vm.fd()).unwrap();
        #[cfg(target_arch = "aarch64")]
        let _gic = KvmGicV3::new(vm.fd(), 1).unwrap();

        let mut cmdline = kernel_cmdline::Cmdline::new(4096);
        let dummy = Arc::new(Mutex::new(DummyDevice::new()));

        assert!(
            device_manager
                .register_virtio_device(vm.fd(), guest_mem, dummy, &mut cmdline, 0, "dummy")
                .is_ok()
        );
    }

    #[test]
    fn test_register_too_many_devices() {
        let start_addr1 = GuestAddress(0x0);
        let start_addr2 = GuestAddress(0x1000);
        let guest_mem =
            GuestMemoryMmap::from_ranges(&[(start_addr1, 0x1000), (start_addr2, 0x1000)]).unwrap();
        let vm = builder::setup_vm(&guest_mem, false).unwrap();
        let mut device_manager =
            MMIODeviceManager::new(&mut 0xd000_0000, (arch::IRQ_BASE, arch::IRQ_MAX));
        #[cfg(target_arch = "x86_64")]
        let _kvmioapic = KvmIoapic::new(vm.fd()).unwrap();
        #[cfg(target_arch = "aarch64")]
        let _gic = KvmGicV3::new(vm.fd(), 1).unwrap();

        let mut cmdline = kernel_cmdline::Cmdline::new(4096);

        for _i in arch::IRQ_BASE..=arch::IRQ_MAX {
            device_manager
                .register_virtio_device(
                    vm.fd(),
                    guest_mem.clone(),
                    Arc::new(Mutex::new(DummyDevice::new())),
                    &mut cmdline,
                    0,
                    "dummy1",
                )
                .unwrap();
        }
        assert_eq!(
            format!(
                "{}",
                device_manager
                    .register_virtio_device(
                        vm.fd(),
                        guest_mem,
                        Arc::new(Mutex::new(DummyDevice::new())),
                        &mut cmdline,
                        0,
                        "dummy2"
                    )
                    .unwrap_err()
            ),
            "no more IRQs are available".to_string()
        );
    }

    #[test]
    fn test_dummy_device() {
        let dummy = DummyDevice::new();
        assert_eq!(dummy.device_type(), 0);
        assert_eq!(dummy.queue_config().len(), QUEUE_CONFIG.len());
    }

    #[test]
    fn test_error_messages() {
        let device_manager =
            MMIODeviceManager::new(&mut 0xd000_0000, (arch::IRQ_BASE, arch::IRQ_MAX));
        let mut cmdline = kernel_cmdline::Cmdline::new(4096);
        let e = Error::Cmdline(
            cmdline
                .insert(
                    "virtio_mmio=device",
                    &format!(
                        "{}K@0x{:08x}:{}",
                        MMIO_LEN / 1024,
                        device_manager.mmio_base,
                        device_manager.irq
                    ),
                )
                .unwrap_err(),
        );
        assert_eq!(
            format!("{e}"),
            format!(
                "unable to add device to kernel command line: {}",
                kernel_cmdline::Error::HasEquals
            ),
        );
        assert_eq!(
            format!("{}", Error::UpdateFailed),
            "failed to update the mmio device"
        );
        assert_eq!(
            format!("{}", Error::BusError(devices::BusError::Overlap)),
            format!(
                "failed to perform bus operation: {}",
                devices::BusError::Overlap
            )
        );
        assert_eq!(
            format!("{}", Error::IrqsExhausted),
            "no more IRQs are available"
        );
        assert_eq!(
            format!("{}", Error::RegisterIoEvent(errno::Error::new(0))),
            format!("failed to register IO event: {}", errno::Error::new(0))
        );
        assert_eq!(
            format!("{}", Error::RegisterIrqFd(errno::Error::new(0))),
            format!("failed to register irqfd: {}", errno::Error::new(0))
        );
    }

    #[test]
    fn test_device_info() {
        let start_addr1 = GuestAddress(0x0);
        let start_addr2 = GuestAddress(0x1000);
        let guest_mem =
            GuestMemoryMmap::from_ranges(&[(start_addr1, 0x1000), (start_addr2, 0x1000)]).unwrap();
        let vm = builder::setup_vm(&guest_mem, false).unwrap();
        let mut device_manager =
            MMIODeviceManager::new(&mut 0xd000_0000, (arch::IRQ_BASE, arch::IRQ_MAX));
        let mut cmdline = kernel_cmdline::Cmdline::new(4096);
        let dummy = Arc::new(Mutex::new(DummyDevice::new()));

        let type_id = 0;
        let id = String::from("foo");
        if let Ok(addr) = device_manager.register_virtio_device(
            vm.fd(),
            guest_mem,
            dummy,
            &mut cmdline,
            type_id,
            &id,
        ) {
            assert!(
                device_manager
                    .get_device(DeviceType::Virtio(type_id), &id)
                    .is_some()
            );
            assert_eq!(
                addr,
                device_manager.id_to_dev_info[&(DeviceType::Virtio(type_id), id.clone())].addr
            );
            assert_eq!(
                arch::IRQ_BASE,
                device_manager.id_to_dev_info[&(DeviceType::Virtio(type_id), id.clone())]._irq
            );
        }
        let id = "bar";
        assert!(
            device_manager
                .get_device(DeviceType::Virtio(type_id), id)
                .is_none()
        );
    }
}
