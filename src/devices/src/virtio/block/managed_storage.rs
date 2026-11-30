// Copyright 2026. SPDX-License-Identifier: Apache-2.0
//! Check physical headroom on the exact managed writer's filesystem.

use imago::Storage;
use imago::file::File as ImageFile;
use imago::io_buffers::{IoVector, IoVectorMut};
use imago::storage::PreallocateMode;
use imago::storage::drivers::CommonStorageHelper;
use std::fmt::{self, Display, Formatter};
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;

#[derive(Clone, Copy, Debug)]
pub struct StorageFloor {
    bytes: u64,
    percent: u64,
}

impl StorageFloor {
    pub fn new(bytes: u64, percent: u64) -> io::Result<Self> {
        if percent > 100 || bytes == 0 && percent == 0 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        Ok(Self { bytes, percent })
    }

    fn require(self, file: &File, offset: u64, bytes: u64) -> io::Result<()> {
        let mut stat = MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::fstatvfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let stat = unsafe { stat.assume_init() };
        let fragment = stat.f_frsize.max(1);
        let total = stat.f_blocks.saturating_mul(fragment);
        let available = stat.f_bavail.saturating_mul(fragment);
        let percent = (u128::from(total) * u128::from(self.percent)).div_ceil(100) as u64;
        let floor = self.bytes.max(percent);
        let allocation = (offset % fragment)
            .saturating_add(bytes)
            .div_ceil(fragment)
            .saturating_mul(fragment);
        if available < floor.saturating_add(allocation) {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(super) struct GuardedStorage {
    image: ImageFile,
    /// Clone of the granted OFD. Sample the actual mount after pivot and
    /// under the unprivileged VMM identity without opening any host path.
    target: File,
    floor: StorageFloor,
}

impl GuardedStorage {
    pub(super) fn new(file: File, floor: StorageFloor) -> io::Result<Self> {
        Ok(Self {
            image: ImageFile::try_from(file.try_clone()?)?,
            target: file,
            floor,
        })
    }
}

impl Display for GuardedStorage {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.image, f)
    }
}

impl Storage for GuardedStorage {
    fn size(&self) -> io::Result<u64> {
        self.image.size()
    }

    fn mem_align(&self) -> usize {
        self.image.mem_align()
    }

    fn req_align(&self) -> usize {
        self.image.req_align()
    }

    fn zero_align(&self) -> usize {
        self.image.zero_align()
    }

    fn discard_align(&self) -> usize {
        self.image.discard_align()
    }

    async unsafe fn pure_readv(&self, buffer: IoVectorMut<'_>, offset: u64) -> io::Result<()> {
        unsafe { self.image.pure_readv(buffer, offset).await }
    }

    async unsafe fn pure_writev(&self, buffer: IoVector<'_>, offset: u64) -> io::Result<()> {
        // This sits below the format driver, so qcow2 data, COW, refcount,
        // L2 and flush-time metadata writes all get their own check.
        self.floor.require(&self.target, offset, buffer.len())?;
        unsafe { self.image.pure_writev(buffer, offset).await }
    }

    async unsafe fn pure_write_zeroes(&self, offset: u64, bytes: u64) -> io::Result<()> {
        self.floor.require(&self.target, offset, bytes)?;
        unsafe { self.image.pure_write_zeroes(offset, bytes).await }
    }

    async unsafe fn pure_write_allocated_zeroes(&self, offset: u64, bytes: u64) -> io::Result<()> {
        self.floor.require(&self.target, offset, bytes)?;
        unsafe { self.image.pure_write_allocated_zeroes(offset, bytes).await }
    }

    async unsafe fn pure_discard(&self, offset: u64, bytes: u64) -> io::Result<()> {
        // The file implementation punches holes; it can restore headroom.
        unsafe { self.image.pure_discard(offset, bytes).await }
    }

    async fn flush(&self) -> io::Result<()> {
        self.image.flush().await
    }

    async fn sync(&self) -> io::Result<()> {
        self.image.sync().await
    }

    async unsafe fn invalidate_cache(&self) -> io::Result<()> {
        unsafe { self.image.invalidate_cache().await }
    }

    fn get_storage_helper(&self) -> &CommonStorageHelper {
        self.image.get_storage_helper()
    }

    async fn resize(&self, bytes: u64, mode: PreallocateMode) -> io::Result<()> {
        let size = self.image.size()?;
        if bytes > size {
            let allocation = match mode {
                PreallocateMode::None | PreallocateMode::Zero => 1,
                _ => bytes - size,
            };
            self.floor.require(&self.target, size, allocation)?;
        }
        self.image.resize(bytes, mode).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use imago::StorageExt;
    use std::os::unix::fs::FileExt;

    #[test]
    fn managed_write_floor_rejects_allocation_but_keeps_reads_and_sync() {
        let file = tempfile::tempfile().unwrap();
        file.set_len(4096).unwrap();
        file.write_all_at(b"before", 0).unwrap();
        let storage = GuardedStorage::new(file, StorageFloor::new(u64::MAX, 0).unwrap()).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut bytes = [0; 6];
            storage.read(&mut bytes[..], 0).await.unwrap();
            assert_eq!(&bytes, b"before");
            for error in [
                storage.write(b"after".as_slice(), 0).await.unwrap_err(),
                storage.write_zeroes(0, 4096).await.unwrap_err(),
                storage.write_allocated_zeroes(0, 4096).await.unwrap_err(),
                storage
                    .resize(8192, PreallocateMode::None)
                    .await
                    .unwrap_err(),
            ] {
                assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
            }
            storage.flush().await.unwrap();
            storage.sync().await.unwrap();
            storage.read(&mut bytes[..], 0).await.unwrap();
            assert_eq!(&bytes, b"before");
            assert_eq!(storage.size().unwrap(), 4096);
        });
    }
}
