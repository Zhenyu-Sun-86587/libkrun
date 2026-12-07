// Copyright 2026. SPDX-License-Identifier: Apache-2.0
//! Block devices with an explicit Worker-owned closure of open files.

use super::device::{DiskBackend, DiskProperties, PreparedDiskPivot, disk_backend};
use super::managed_storage::GuardedStorage;
pub use super::managed_storage::StorageFloor;
use super::range::{ManagedRange, RemoteStorage};
use super::{Block, BlockIoEngine, CacheType, ImageType, SECTOR_SIZE, SyncMode};
use crate::virtio::DeviceState;
use imago::{DynStorage, FormatAccess, Storage, file::File as ImageFile, qcow2::Qcow2, raw::Raw};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ManagedAttachment {
    pub attachment_id: String,
    pub device_id: String,
    pub role: String,
    pub volume_id: String,
    pub generation_id: String,
    pub writable_head_id: Option<String>,
    pub grant_id: Option<String>,
    pub execution_epoch: u64,
    pub capacity_bytes: u64,
    pub layers: Vec<String>,
}

pub(crate) struct ManagedDiskState {
    attachment: ManagedAttachment,
    writer: Option<File>,
    identities: Vec<(u64, u64)>,
    ranges: HashMap<String, ManagedRange>,
    floor: Option<StorageFloor>,
}

pub struct ManagedLayer {
    pub resource_id: String,
    pub format: ImageType,
    pub file: File,
    pub range: Option<ManagedRange>,
}

type StorageFile = Box<dyn DynStorage>;
type ImageAccess = Arc<FormatAccess<StorageFile>>;
type Qcow2Image = Qcow2<StorageFile, ImageAccess>;
type Backing = Option<(String, &'static str, ImageAccess)>;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn disk_format(format: ImageType) -> io::Result<&'static str> {
    match format {
        ImageType::Raw => Ok("raw"),
        ImageType::Qcow2 => Ok("qcow2"),
        ImageType::Vmdk => Err(invalid("managed disks support raw and qcow2")),
    }
}

fn validate_layers(layers: &[ManagedLayer], writable: bool) -> io::Result<Vec<(u64, u64)>> {
    let mut identities = HashSet::new();
    let mut resource_ids = HashSet::new();
    let mut ordered = Vec::new();
    for (index, layer) in layers.iter().enumerate() {
        let meta = layer.file.metadata()?;
        let flags = unsafe { libc::fcntl(layer.file.as_raw_fd(), libc::F_GETFL) };
        let access = if index == 0 && writable {
            libc::O_RDWR
        } else {
            libc::O_RDONLY
        };
        if layer
            .range
            .as_ref()
            .is_some_and(|range| access != libc::O_RDONLY || range.size() != meta.len())
            || !meta.is_file()
            || flags < 0
            || flags & (libc::O_PATH | libc::O_APPEND | libc::O_DIRECT) != 0
            || flags & libc::O_ACCMODE != access
            || !identities.insert((meta.dev(), meta.ino()))
            || !resource_ids.insert(&layer.resource_id)
        {
            return Err(invalid(
                "managed block layer has an invalid file, access or identity",
            ));
        }
        ordered.push((meta.dev(), meta.ino()));
    }
    Ok(ordered)
}

fn read_only_backing(layer: ManagedLayer, backing: Backing) -> io::Result<ImageAccess> {
    let storage: StorageFile = match layer.range {
        Some(range) => Box::new(RemoteStorage::new(range, layer.file)),
        None => Box::new(ImageFile::try_from(layer.file)?),
    };
    let access = match layer.format {
        ImageType::Raw if backing.is_none() => {
            FormatAccess::new(Raw::open_image_sync(storage, false)?)
        }
        ImageType::Qcow2 => FormatAccess::new(open_qcow2(storage, false, backing)?),
        _ => return Err(invalid("invalid managed block backing format")),
    };
    Ok(Arc::new(access))
}

fn open_qcow2(storage: StorageFile, writable: bool, backing: Backing) -> io::Result<Qcow2Image> {
    let mut image = Qcow2Image::open_image_sync(storage, writable)?;
    if image.requires_external_data_file() || image.implicit_external_data_file().is_some() {
        return Err(invalid("managed qcow2 forbids an external data file"));
    }
    match backing {
        Some((id, format, access))
            if image.implicit_backing_file().map(String::as_str) == Some(id.as_str())
                && image.implicit_backing_format().map(String::as_str) == Some(format) =>
        {
            image.set_backing(Some(access));
        }
        None if image.implicit_backing_file().is_none() => image.set_backing(None),
        _ => {
            return Err(invalid(
                "qcow2 header does not match its managed backing resource",
            ));
        }
    }
    image.set_data_file(None);
    Ok(image)
}

fn open_layers(
    layers: Vec<ManagedLayer>,
    writable: bool,
    floor: Option<StorageFloor>,
) -> io::Result<(Arc<DiskBackend>, usize)> {
    let mut layers = layers.into_iter();
    let top = layers
        .next()
        .ok_or_else(|| invalid("empty block closure"))?;
    let mut parent = None;
    for layer in layers.rev() {
        let id = layer.resource_id.clone();
        let format = disk_format(layer.format)?;
        let access = read_only_backing(layer, parent)?;
        parent = Some((id, format, access));
    }
    let (storage, discard): (StorageFile, usize) = match (top.range, floor.filter(|_| writable)) {
        (Some(range), _) => (Box::new(RemoteStorage::new(range, top.file)), 4096),
        (None, Some(floor)) => {
            let file = GuardedStorage::new(top.file, floor)?;
            let discard = file.discard_align();
            (Box::new(file), discard)
        }
        (None, None) => {
            let file = ImageFile::try_from(top.file)?;
            let discard = file.discard_align();
            (Box::new(file), discard)
        }
    };
    let backend = match top.format {
        ImageType::Raw if parent.is_none() => disk_backend(
            Raw::open_image_sync(storage, writable)?,
            BlockIoEngine::Sync,
            None,
        )?,
        ImageType::Qcow2 => disk_backend(
            open_qcow2(storage, writable, parent)?,
            BlockIoEngine::Sync,
            None,
        )?,
        _ => return Err(invalid("invalid managed block head format")),
    };
    Ok((backend, discard))
}

impl ManagedDiskState {
    fn prepare(
        attachment: ManagedAttachment,
        layers: &[ManagedLayer],
        floor: Option<StorageFloor>,
    ) -> io::Result<Self> {
        let writable = attachment.writable_head_id.is_some();
        let top = layers
            .first()
            .ok_or_else(|| invalid("empty block closure"))?;
        let expected_top = attachment
            .writable_head_id
            .as_deref()
            .unwrap_or(&attachment.generation_id);
        let generation = if writable {
            layers.get(1).unwrap_or(top)
        } else {
            top
        };
        if top.resource_id != expected_top
            || generation.resource_id != attachment.generation_id
            || attachment.grant_id.is_some() != writable
            || attachment.execution_epoch == 0
            || attachment.capacity_bytes == 0
            || !attachment.capacity_bytes.is_multiple_of(SECTOR_SIZE)
            || !layers
                .iter()
                .map(|layer| &layer.resource_id)
                .eq(attachment.layers.iter())
        {
            return Err(invalid(
                "block attachment does not match its managed closure",
            ));
        }
        let identities = validate_layers(layers, writable)?;
        let writer = if writable {
            Some(top.file.try_clone()?)
        } else {
            None
        };
        Ok(Self {
            attachment,
            writer,
            identities,
            floor,
            ranges: layers
                .iter()
                .filter_map(|layer| {
                    layer
                        .range
                        .clone()
                        .map(|range| (layer.resource_id.clone(), range))
                })
                .collect(),
        })
    }
}

impl Block {
    pub fn from_managed_fds(
        attachment: ManagedAttachment,
        layers: Vec<ManagedLayer>,
    ) -> io::Result<Self> {
        Self::from_managed_fds_with_floor(attachment, layers, None)
    }

    pub fn from_managed_fds_with_floor(
        attachment: ManagedAttachment,
        layers: Vec<ManagedLayer>,
        floor: Option<StorageFloor>,
    ) -> io::Result<Self> {
        let state = ManagedDiskState::prepare(attachment, &layers, floor)?;
        let writable = state.writer.is_some();
        let top = &layers[0];
        let image_id = DiskProperties::build_disk_image_id(&top.file);
        let (backend, discard) = open_layers(layers, writable, floor)?;
        if backend.size() != state.attachment.capacity_bytes {
            return Err(invalid("block image capacity differs from the attachment"));
        }
        let cache = CacheType::Writeback;
        let disk = DiskProperties::new(backend.clone(), image_id.clone(), cache)?;
        let mut block = Self::from_opened_disk(
            state.attachment.device_id.clone(),
            None,
            cache,
            backend,
            image_id,
            disk,
            discard,
            !writable,
            false,
            SyncMode::Full,
            BlockIoEngine::Sync,
        )?;
        block.hotplug_slot = state.attachment.role == "data"
            || state.attachment.device_id.starts_with("hotplug-");
        block.managed_disk = Some(state);
        Ok(block)
    }

    /// Hot-attach a Worker-authorized managed volume into an empty dormant hotplug slot.
    /// Idempotent if the exact same `ManagedAttachment` is already installed in this slot.
    pub fn hotplug_attach_managed(
        &mut self,
        attachment: ManagedAttachment,
        layers: Vec<ManagedLayer>,
        floor: Option<StorageFloor>,
    ) -> io::Result<()> {
        if !self.hotplug_slot {
            return Err(invalid("block device is not a hotplug slot"));
        }
        if let Some(current) = self.managed_disk.as_ref() {
            if current.attachment == attachment {
                return Ok(());
            }
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("block '{}' is not an empty hotplug slot", self.id),
            ));
        }
        if attachment.device_id != self.id || attachment.role != "data" {
            return Err(invalid(
                "hotplug attachment does not match target data slot",
            ));
        }
        let writable = attachment.writable_head_id.is_some();
        if self.is_read_only() == writable {
            return Err(invalid(
                "hotplug attachment access mode does not match slot",
            ));
        }
        if !self.device_state.is_activated()
            || self.quiesced_worker.is_some()
            || self.snapshot_error.is_some()
        {
            return Err(io::Error::other(format!(
                "block '{}' must be activated and healthy for live hotplug attach",
                self.id
            )));
        }
        let state = ManagedDiskState::prepare(attachment, &layers, floor)?;
        let top = &layers[0];
        let image_id = DiskProperties::build_disk_image_id(&top.file);
        let (backend, _discard) = open_layers(layers, writable, floor)?;
        if backend.size() != state.attachment.capacity_bytes {
            return Err(invalid("block image capacity differs from the attachment"));
        }
        let disk = DiskProperties::new(backend.clone(), image_id.clone(), self.cache_type)?;
        let sectors = disk.nsectors();

        self.quiesce_worker();
        if let Some(error) = self.snapshot_error.as_deref() {
            return Err(io::Error::other(error.to_owned()));
        }
        let Some(worker) = self.quiesced_worker.as_mut() else {
            return Err(io::Error::other(format!(
                "block '{}' worker could not be quiesced for hotplug attach",
                self.id
            )));
        };
        let _old_empty_disk = worker.replace_disk(disk);
        self.disk_image = backend;
        self.disk_image_id = image_id;
        self.managed_disk = Some(state);
        self.config.capacity = sectors;
        self.rearm_worker();
        if let DeviceState::Activated(_, ref interrupt) = self.device_state {
            interrupt.signal_config_change();
        }
        Ok(())
    }

    /// Hot-detach the currently installed managed volume from a hotplug slot,
    /// flushing buffered writes, closing all backing FDs, and shrinking capacity to 0.
    /// Returns `Ok(None)` idempotently if the hotplug slot is already empty.
    pub fn hotplug_detach_managed(
        &mut self,
        expected_attachment_id: &str,
    ) -> io::Result<Option<ManagedAttachment>> {
        if !self.hotplug_slot {
            return Err(invalid("block device is not a hotplug slot"));
        }
        let Some(current) = self.managed_disk.as_ref() else {
            return Ok(None);
        };
        if current.attachment.attachment_id != expected_attachment_id {
            return Err(invalid(
                "hotplug detach attachment ID does not match installed disk",
            ));
        }
        if !self.device_state.is_activated()
            || self.quiesced_worker.is_some()
            || self.snapshot_error.is_some()
        {
            return Err(io::Error::other(format!(
                "block '{}' must be activated and healthy for live hotplug detach",
                self.id
            )));
        }
        self.quiesce_worker();
        if let Some(error) = self.snapshot_error.as_deref() {
            return Err(io::Error::other(error.to_owned()));
        }
        if !self.is_read_only() && self.cache_type == CacheType::Writeback {
            if let Err(error) = self.disk_image.flush() {
                self.rearm_worker();
                return Err(error);
            }
            if let Err(error) = self.disk_image.sync() {
                self.rearm_worker();
                return Err(error);
            }
        }
        let empty_backend = Arc::new(DiskBackend::Empty);
        let empty_id = Self::slot_image_id(&self.id);
        let empty_disk =
            DiskProperties::new(empty_backend.clone(), empty_id.clone(), self.cache_type)?;
        let Some(worker) = self.quiesced_worker.as_mut() else {
            return Err(io::Error::other(format!(
                "block '{}' worker could not be quiesced for hotplug detach",
                self.id
            )));
        };
        let old_disk = worker.replace_disk(empty_disk);
        self.disk_image = empty_backend;
        self.disk_image_id = empty_id;
        let old_state = self.managed_disk.take().expect("checked managed_disk above");
        self.config.capacity = 0;
        // Release every open host FD before signaling config change and returning.
        drop(old_disk);
        let ManagedDiskState {
            attachment: removed,
            writer,
            ranges,
            ..
        } = old_state;
        drop(writer);
        drop(ranges);
        self.rearm_worker();
        if let DeviceState::Activated(_, ref interrupt) = self.device_state {
            interrupt.signal_config_change();
        }
        Ok(Some(removed))
    }

    pub fn managed_attachment(&self) -> Option<&ManagedAttachment> {
        self.managed_disk.as_ref().map(|state| &state.attachment)
    }

    pub fn managed_backing_identities(&self) -> Option<&[(u64, u64)]> {
        self.managed_disk
            .as_ref()
            .map(|state| state.identities.as_slice())
    }

    pub fn managed_writer(&self) -> io::Result<Option<File>> {
        self.managed_disk
            .as_ref()
            .and_then(|state| state.writer.as_ref())
            .map(File::try_clone)
            .transpose()
    }

    pub fn prepare_managed_live_pivot(
        &self,
        attachment: ManagedAttachment,
        mut layers: Vec<ManagedLayer>,
    ) -> io::Result<PreparedDiskPivot> {
        let current = self
            .managed_disk
            .as_ref()
            .ok_or_else(|| invalid("block is missing its installed managed attachment"))?;
        let old = &current.attachment;
        if self.is_read_only() || !self.managed_pivot_ready() {
            return Err(invalid(
                "managed block must be writable, drained and have a clean flush",
            ));
        }
        for layer in layers.iter_mut().skip(1) {
            if let Some(range) = current.ranges.get(&layer.resource_id) {
                layer.range = Some(range.clone());
            }
        }
        let state = ManagedDiskState::prepare(attachment, &layers, current.floor)?;
        let next = &state.attachment;
        if next.device_id != old.device_id
            || next.attachment_id != old.attachment_id
            || next.role != old.role
            || next.volume_id != old.volume_id
            || next.execution_epoch != old.execution_epoch
            || next.capacity_bytes != old.capacity_bytes
            || next.grant_id == old.grant_id
            || next.writable_head_id.is_none()
            || next.layers.get(1..) != Some(old.layers.as_slice())
            || state.identities.get(1..) != Some(current.identities.as_slice())
            || current.identities.contains(&state.identities[0])
        {
            return Err(invalid(
                "managed pivot does not extend the exact current block closure",
            ));
        }
        let (disk_image, _) = open_layers(layers, true, current.floor)?;
        if disk_image.size() != old.capacity_bytes {
            return Err(invalid("managed pivot changes the disk capacity"));
        }
        let disk = DiskProperties::new(
            disk_image.clone(),
            self.disk_identity().to_vec(),
            CacheType::Writeback,
        )?;
        Ok(PreparedDiskPivot {
            disk,
            disk_image,
            managed_disk: Some(state),
        })
    }
}
