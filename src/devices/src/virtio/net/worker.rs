use crate::virtio::net::backend::ConnectError;
#[cfg(target_os = "linux")]
use crate::virtio::net::tap::Tap;
#[cfg(unix)]
use crate::virtio::net::unixgram::Unixgram;
use crate::virtio::net::unixstream::Unixstream;
use crate::virtio::net::{MAX_BUFFER_SIZE, QUEUE_SIZE};
use crate::virtio::{DeviceQueue, InterruptTransport};

use super::VNET_HDR_LEN;
use super::backend::{NetBackend, ReadError, WriteError};
use super::device::{FrontendError, RxError, TxError, VirtioNetBackend};

#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(target_os = "macos")]
use std::os::fd::RawFd;
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
use std::thread;
use std::{cmp, result};
use utils::epoll::{ControlOperation, Epoll, EpollEvent, EventSet};
use utils::eventfd::EventFd;
#[cfg(windows)]
use utils::windows::AsRawFd;
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

pub struct NetWorker {
    rx_q: DeviceQueue,
    tx_q: DeviceQueue,
    interrupt: InterruptTransport,

    mem: GuestMemoryMmap,
    backend: Box<dyn NetBackend + Send>,

    // Keep packet storage off the stack: the worker is moved through the
    // thread's spawn/join machinery when quiescing and re-arming it.
    rx_frame_buf: Box<[u8]>,
    rx_frame_buf_len: usize,
    rx_has_deferred_frame: bool,

    tx_iovec: Vec<(GuestAddress, usize)>,
    tx_frame_buf: Box<[u8]>,
    tx_frame_len: usize,
    tx_has_deferred_frame: bool,

    stop_fd: EventFd,
}

impl NetWorker {
    pub fn new(
        rx_q: DeviceQueue,
        tx_q: DeviceQueue,
        interrupt: InterruptTransport,
        mem: GuestMemoryMmap,
        _vnet_features: u64,
        cfg_backend: VirtioNetBackend,
        stop_fd: EventFd,
    ) -> Result<Self, ConnectError> {
        let backend = match cfg_backend {
            #[cfg(unix)]
            VirtioNetBackend::UnixstreamFd(fd) => {
                // SAFETY: we need to trust that the library user has configured
                // the backend with a healthy file descriptor.
                let owned_fd = unsafe { OwnedFd::from_raw_fd(fd) };
                Box::new(Unixstream::new(socket2::Socket::from(owned_fd)))
                    as Box<dyn NetBackend + Send>
            }
            VirtioNetBackend::UnixstreamPath(path) => {
                Box::new(Unixstream::open(path)?) as Box<dyn NetBackend + Send>
            }
            #[cfg(unix)]
            VirtioNetBackend::UnixgramFd(fd) => {
                // SAFETY: we need to trust that the library user has configured
                // the backend with a healthy file descriptor.
                let owned_fd = unsafe { OwnedFd::from_raw_fd(fd) };
                Box::new(Unixgram::new(socket2::Socket::from(owned_fd)))
                    as Box<dyn NetBackend + Send>
            }
            #[cfg(unix)]
            VirtioNetBackend::UnixgramPath(path, vfkit_magic) => {
                Box::new(Unixgram::open(path, vfkit_magic)?) as Box<dyn NetBackend + Send>
            }
            #[cfg(target_os = "linux")]
            VirtioNetBackend::Tap(tap_name) => {
                Box::new(Tap::new(tap_name, _vnet_features)?) as Box<dyn NetBackend + Send>
            }
            #[cfg(target_os = "linux")]
            VirtioNetBackend::TapFd(binding) => {
                Box::new(Tap::from_fd(binding, _vnet_features)?) as Box<dyn NetBackend + Send>
            }
        };

        Ok(Self {
            rx_q,
            tx_q,

            mem,
            backend,
            interrupt,

            rx_frame_buf: vec![0u8; MAX_BUFFER_SIZE].into_boxed_slice(),
            rx_frame_buf_len: 0,
            rx_has_deferred_frame: false,

            tx_frame_buf: vec![0u8; MAX_BUFFER_SIZE].into_boxed_slice(),
            tx_frame_len: 0,
            tx_iovec: Vec::with_capacity(QUEUE_SIZE as usize),
            tx_has_deferred_frame: false,

            stop_fd,
        })
    }

    /// Snapshot the rx/tx virtqueue indices for checkpoint/fork. Call only while
    /// the worker is stopped (reclaimed).
    pub(crate) fn save_queue_states(
        &self,
    ) -> (
        crate::virtio::queue::QueueState,
        crate::virtio::queue::QueueState,
    ) {
        (self.rx_q.queue.save_state(), self.tx_q.queue.save_state())
    }

    /// Restore rx/tx virtqueue indices onto the reclaimed worker before re-arming.
    pub(crate) fn restore_queue_states(
        &mut self,
        rx: &crate::virtio::queue::QueueState,
        tx: &crate::virtio::queue::QueueState,
    ) -> std::result::Result<(), String> {
        self.rx_q.queue.restore_state(rx)?;
        self.tx_q.queue.restore_state(tx)?;
        Ok(())
    }

    /// Spawn the worker thread. On stop (a write to `stop_fd`) it returns the
    /// `NetWorker` so the device can reclaim the rx/tx queues (to snapshot their
    /// indices) and later re-arm — the device-layer quiesce step for
    /// checkpoint/fork.
    pub fn run(self) -> thread::JoinHandle<NetWorker> {
        thread::Builder::new()
            .name("virtio-net worker".into())
            .spawn(|| self.work())
            .unwrap()
    }

    fn work(mut self) -> NetWorker {
        #[cfg(target_os = "macos")]
        const TX_TIMER_FD: RawFd = -2;

        let virtq_rx_ev_fd = self.rx_q.event.as_raw_fd();
        let virtq_tx_ev_fd = self.tx_q.event.as_raw_fd();
        let backend_socket = self.backend.raw_socket_fd();
        let stop_ev_fd = self.stop_fd.as_raw_fd();

        let mut epoll = Epoll::new().unwrap();

        let _ = epoll.ctl(
            ControlOperation::Add,
            stop_ev_fd,
            &EpollEvent::new(EventSet::IN, stop_ev_fd as u64),
        );
        let _ = epoll.ctl(
            ControlOperation::Add,
            virtq_rx_ev_fd,
            &EpollEvent::new(EventSet::IN, virtq_rx_ev_fd as u64),
        );
        let _ = epoll.ctl(
            ControlOperation::Add,
            virtq_tx_ev_fd,
            &EpollEvent::new(EventSet::IN, virtq_tx_ev_fd as u64),
        );
        let _ = epoll.ctl(
            ControlOperation::Add,
            backend_socket,
            &EpollEvent::new(
                EventSet::IN | EventSet::OUT | EventSet::EDGE_TRIGGERED | EventSet::READ_HANG_UP,
                backend_socket as u64,
            ),
        );

        let mut epoll_events = vec![EpollEvent::new(EventSet::empty(), 0); 32];
        loop {
            match epoll.wait(epoll_events.len(), -1, epoll_events.as_mut_slice()) {
                Ok(ev_cnt) => {
                    for event in &epoll_events[0..ev_cnt] {
                        let source = event.fd();
                        let event_set = event.event_set();
                        match event_set {
                            EventSet::IN if source == stop_ev_fd => {
                                debug!("stopping net worker thread");
                                let _ = self.stop_fd.read();
                                return self;
                            }
                            EventSet::IN if source == virtq_rx_ev_fd => {
                                self.process_rx_queue_event();
                            }
                            EventSet::IN if source == virtq_tx_ev_fd => {
                                self.process_tx_queue_event();
                            }
                            _ if source == backend_socket => {
                                if event_set.contains(EventSet::HANG_UP)
                                    || event_set.contains(EventSet::READ_HANG_UP)
                                {
                                    log::error!(
                                        "Got {event_set:?} on backend fd, virtio-net will stop working"
                                    );
                                    eprintln!(
                                        "LIBKRUN VIRTIO-NET FATAL: Backend process seems to have quit or crashed! Networking is now disabled!"
                                    );
                                } else {
                                    if event_set.contains(EventSet::IN) {
                                        self.process_backend_socket_readable()
                                    }

                                    if event_set.contains(EventSet::OUT) {
                                        self.process_backend_socket_writeable()
                                    }
                                }
                            }
                            #[cfg(target_os = "macos")]
                            _ if event_set.is_empty() && source == TX_TIMER_FD => {
                                self.process_tx_loop();
                            }
                            _ => {
                                log::warn!(
                                    "Received unknown event: {event_set:?} from fd: {source:?}"
                                );
                            }
                        }
                    }

                    // Arm the retry timer after processing all events, so it
                    // reflects the final state of tx_has_deferred_frame.
                    #[cfg(target_os = "macos")]
                    if self.tx_has_deferred_frame {
                        let delay = self.backend.write_retry_delay_us();
                        if delay > 0 {
                            epoll.add_oneshot_timer(delay, TX_TIMER_FD as u64);
                        }
                    }
                }
                Err(e) => {
                    debug!("vsock: failed to consume muxer epoll event: {e}");
                }
            }
        }
    }

    fn process_rx_loop(&mut self, trigger: &str) {
        const MAX_RX_REARM_ITERS: usize = 16;
        self.process_rx_loop_bounded(trigger, MAX_RX_REARM_ITERS);
    }

    fn process_rx_loop_bounded(&mut self, trigger: &str, max_rearm_iters: usize) {
        let mut consecutive_no_progress = 0usize;
        for iter in 0..max_rearm_iters {
            if let Err(e) = self.rx_q.queue.disable_notification(&self.mem) {
                error!("error disabling queue notifications: {e:?}");
            }
            let made_progress = match self.process_rx() {
                Ok(progress) => progress,
                Err(e) => {
                    log::error!("Failed to process rx: {e:?} (triggered by {trigger})");
                    break;
                }
            };
            if !self.rx_has_deferred_frame {
                break;
            }
            if made_progress {
                consecutive_no_progress = 0;
            } else {
                consecutive_no_progress += 1;
            }
            match self.rx_q.queue.enable_notification(&self.mem) {
                Ok(true) => {
                    // Allow one immediate recheck when the queue was empty before
                    // enable_notification (guest may have published valid buffers in
                    // the notification window). If a second consecutive iteration still
                    // makes zero progress while avail_idx != next_avail, the queue head
                    // is unconsumable/malformed — break back to epoll so stop/quiesce
                    // cannot livelock.
                    if consecutive_no_progress >= 2 {
                        log::warn!(
                            "rx queue made no progress despite pending avail entries ({trigger})"
                        );
                        break;
                    }
                    if iter + 1 == max_rearm_iters {
                        // Yield back to epoll so stop/quiesce/TX remain fair, while
                        // self-signaling rx_q.event so the pending valid buffers are
                        // never stranded without a guest kick.
                        let _ = self.rx_q.event.write(1);
                        break;
                    }
                    continue;
                }
                Ok(false) => break,
                Err(e) => {
                    error!("error enabling queue notifications: {e:?}");
                    break;
                }
            }
        }
    }

    pub(crate) fn process_rx_queue_event(&mut self) {
        if let Err(e) = self.rx_q.event.read() {
            log::error!("Failed to get rx event from queue: {e:?}");
        }
        self.process_rx_loop("queue event");
    }

    pub(crate) fn process_tx_queue_event(&mut self) {
        match self.tx_q.event.read() {
            Ok(_) => self.process_tx_loop(),
            Err(e) => {
                log::error!("Failed to get tx queue event from queue: {e:?}");
            }
        }
    }

    pub(crate) fn process_backend_socket_readable(&mut self) {
        self.process_rx_loop("backend socket readable");
    }

    pub(crate) fn process_backend_socket_writeable(&mut self) {
        match self
            .backend
            .try_finish_write(VNET_HDR_LEN, &self.tx_frame_buf[..self.tx_frame_len])
        {
            Ok(()) => self.process_tx_loop(),
            Err(WriteError::PartialWrite | WriteError::NothingWritten) => {}
            Err(e @ WriteError::Internal(_)) => {
                log::error!("Failed to finish write: {e:?}");
            }
            Err(e @ WriteError::ProcessNotRunning) => {
                log::debug!("Failed to finish write: {e:?}");
            }
        }
    }

    fn process_rx(&mut self) -> result::Result<bool, RxError> {
        let mut signal_queue = false;
        let mut made_progress = false;

        // if we have a deferred frame we try to process it first,
        // if that is not possible, we don't continue processing other frames
        if self.rx_has_deferred_frame {
            let (wrote, used_added) = self.write_frame_to_guest();
            if used_added {
                signal_queue = true;
                made_progress = true;
            }
            if wrote {
                self.rx_has_deferred_frame = false;
            } else {
                if signal_queue {
                    self.interrupt
                        .try_signal_used_queue()
                        .map_err(RxError::DeviceError)?;
                }
                return Ok(made_progress);
            }
        }

        // Read as many frames as possible.
        let result = loop {
            match self.read_into_rx_frame_buf_from_backend() {
                Ok(()) => {
                    let (wrote, used_added) = self.write_frame_to_guest();
                    if used_added {
                        signal_queue = true;
                        made_progress = true;
                    }
                    if !wrote {
                        self.rx_has_deferred_frame = true;
                        break Ok(made_progress);
                    }
                }
                Err(ReadError::NothingRead) => break Ok(made_progress),
                Err(e @ ReadError::Internal(_)) => break Err(RxError::Backend(e)),
            }
        };

        // At this point we processed as many Rx frames as possible.
        // We have to wake the guest if at least one descriptor chain has been used.
        if signal_queue {
            self.interrupt
                .try_signal_used_queue()
                .map_err(RxError::DeviceError)?;
        }

        result
    }

    fn process_tx_loop(&mut self) {
        loop {
            self.tx_q.queue.disable_notification(&self.mem).unwrap();

            self.tx_has_deferred_frame = match self.process_tx() {
                Err(TxError::Backend(WriteError::NothingWritten)) => true,
                Err(e) => {
                    log::error!("Failed to process tx: {e:?}");
                    false
                }
                _ => false,
            };

            let has_new_entries = self.tx_q.queue.enable_notification(&self.mem).unwrap();
            if self.tx_has_deferred_frame || !has_new_entries {
                break;
            }
        }
    }

    fn process_tx(&mut self) -> result::Result<(), TxError> {
        let tx_queue = &mut self.tx_q.queue;

        if self.backend.has_unfinished_write()
            && self
                .backend
                .try_finish_write(VNET_HDR_LEN, &self.tx_frame_buf[..self.tx_frame_len])
                .is_err()
        {
            log::trace!("Cannot process tx because of unfinished partial write!");
            return Ok(());
        }

        let mut raise_irq = false;
        let mut result = Ok(());

        while let Some(head) = tx_queue.pop(&self.mem) {
            let head_index = head.index;
            let mut next_desc = Some(head);

            self.tx_iovec.clear();
            while let Some(desc) = next_desc {
                if desc.is_write_only() {
                    self.tx_iovec.clear();
                    break;
                }
                self.tx_iovec.push((desc.addr, desc.len as usize));
                next_desc = desc.next_descriptor();
            }

            // Copy buffer from across multiple descriptors.
            let mut read_count = 0;
            for (desc_addr, desc_len) in self.tx_iovec.drain(..) {
                let limit = cmp::min(read_count + desc_len, self.tx_frame_buf.len());

                let read_result = self
                    .mem
                    .read_slice(&mut self.tx_frame_buf[read_count..limit], desc_addr);
                match read_result {
                    Ok(()) => {
                        read_count += limit - read_count;
                    }
                    Err(e) => {
                        log::error!("Failed to read slice: {e:?}");
                        read_count = 0;
                        break;
                    }
                }
            }

            // Backends assume a frame follows the vnet header; an empty or
            // unreadable chain has none, so drop it.
            if read_count <= VNET_HDR_LEN {
                tx_queue
                    .add_used(&self.mem, head_index, 0)
                    .map_err(TxError::QueueError)?;
                raise_irq = true;
                continue;
            }

            self.tx_frame_len = read_count;
            match self
                .backend
                .write_frame(VNET_HDR_LEN, &mut self.tx_frame_buf[..read_count])
            {
                Ok(()) => {
                    self.tx_frame_len = 0;
                    tx_queue
                        .add_used(&self.mem, head_index, 0)
                        .map_err(TxError::QueueError)?;
                    raise_irq = true;
                }
                Err(WriteError::NothingWritten) => {
                    tx_queue.undo_pop();
                    result = Err(TxError::Backend(WriteError::NothingWritten));
                    break;
                }
                Err(WriteError::PartialWrite) => {
                    log::trace!("process_tx: partial write");
                    /*
                    This situation should be pretty rare, assuming reasonably sized socket buffers.
                    We have written only a part of a frame to the backend socket (the socket is full).

                    The frame we have read from the guest remains in tx_frame_buf, and will be sent
                    later.

                    Note that we cannot wait for the backend to process our sending frames, because
                    the backend could be blocked on sending a remainder of a frame to us - us waiting
                    for backend would cause a deadlock.
                     */
                    tx_queue
                        .add_used(&self.mem, head_index, 0)
                        .map_err(TxError::QueueError)?;
                    raise_irq = true;
                    break;
                }
                Err(e @ WriteError::Internal(_) | e @ WriteError::ProcessNotRunning) => {
                    // Return a failed transmission to the driver without replaying
                    // it. A prepared TAP can reject writes while its link is down.
                    // Keep the usual notification path for every completion in this batch.
                    self.tx_frame_len = 0;
                    tx_queue
                        .add_used(&self.mem, head_index, 0)
                        .map_err(TxError::QueueError)?;
                    raise_irq = true;
                    result = Err(TxError::Backend(e));
                    break;
                }
            }
        }

        if raise_irq && tx_queue.needs_notification(&self.mem).unwrap() {
            self.interrupt
                .try_signal_used_queue()
                .map_err(TxError::DeviceError)?;
        }

        result
    }

    // Copies a single frame from `self.rx_frame_buf` into the guest.
    fn write_frame_to_guest_impl(&mut self) -> result::Result<(), FrontendError> {
        let mut result: std::result::Result<(), FrontendError> = Ok(());

        let queue = &mut self.rx_q.queue;
        let head_descriptor = queue.pop(&self.mem).ok_or(FrontendError::EmptyQueue)?;
        let head_index = head_descriptor.index;

        let mut frame_slice = &self.rx_frame_buf[..self.rx_frame_buf_len];

        let frame_len = frame_slice.len();
        let mut maybe_next_descriptor = Some(head_descriptor);
        while let Some(descriptor) = &maybe_next_descriptor {
            if frame_slice.is_empty() {
                break;
            }

            if !descriptor.is_write_only() {
                result = Err(FrontendError::ReadOnlyDescriptor);
                break;
            }

            let len = std::cmp::min(frame_slice.len(), descriptor.len as usize);
            match self.mem.write_slice(&frame_slice[..len], descriptor.addr) {
                Ok(()) => {
                    frame_slice = &frame_slice[len..];
                }
                Err(e) => {
                    log::error!("Failed to write slice: {e:?}");
                    result = Err(FrontendError::GuestMemory(e));
                    break;
                }
            };

            maybe_next_descriptor = descriptor.next_descriptor();
        }
        if result.is_ok() && !frame_slice.is_empty() {
            log::warn!("Receiving buffer is too small to hold frame of current size");
            result = Err(FrontendError::DescriptorChainTooSmall);
        }

        // Mark the descriptor chain as used. If an error occurred, skip the descriptor chain.
        let used_len = if result.is_err() { 0 } else { frame_len as u32 };
        queue
            .add_used(&self.mem, head_index, used_len)
            .map_err(FrontendError::QueueError)?;
        result
    }

    // Copies a single frame from `self.rx_frame_buf` into the guest. In case of an invalid
    // descriptor chain, returns it to the used ring with length 0 and retries the next chain.
    // Returns `(wrote_frame, used_added)` so callers can always signal used-ring progress.
    fn write_frame_to_guest(&mut self) -> (bool, bool) {
        let mut used_added = false;
        let max_iterations = self.rx_q.queue.actual_size();
        for _ in 0..max_iterations {
            match self.write_frame_to_guest_impl() {
                Ok(()) => return (true, true),
                Err(FrontendError::EmptyQueue) | Err(FrontendError::QueueError(_)) => {
                    return (false, used_added);
                }
                Err(_) => {
                    used_added = true;
                    continue;
                }
            }
        }

        (false, used_added)
    }

    /// Fills self.rx_frame_buf with an ethernet frame from backend and prepends virtio_net_hdr to it
    fn read_into_rx_frame_buf_from_backend(&mut self) -> result::Result<(), ReadError> {
        self.rx_frame_buf_len = self.backend.read_frame(&mut self.rx_frame_buf)?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::legacy::DummyIrqChip;
    use crate::virtio::queue::tests::VirtQueue;
    use std::os::fd::{IntoRawFd, RawFd};
    use std::sync::Arc;

    #[test]
    fn worker_can_stop_and_rearm_on_the_default_thread_stack() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20000)]).unwrap();
        let rx = VirtQueue::new(GuestAddress(0x1000), &mem, 8);
        let tx = VirtQueue::new(GuestAddress(0x4000), &mem, 8);
        let queue = |ring: &VirtQueue| {
            DeviceQueue::new(
                ring.create_queue(),
                Arc::new(EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap()),
            )
        };
        let (ours, _peer) =
            socket2::Socket::pair(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        let stop = EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap();
        let mut worker = NetWorker::new(
            queue(&rx),
            queue(&tx),
            InterruptTransport::new(DummyIrqChip::new().into(), "net lifecycle test".into())
                .unwrap(),
            mem.clone(),
            0,
            VirtioNetBackend::UnixstreamFd(ours.into_raw_fd()),
            stop.try_clone().unwrap(),
        )
        .unwrap();
        for _ in 0..3 {
            stop.write(1).unwrap();
            worker = worker.run().join().unwrap();
            let (rx_state, tx_state) = worker.save_queue_states();
            worker.restore_queue_states(&rx_state, &tx_state).unwrap();
        }
    }

    /// A TX chain too short to hold a frame after the vnet header is dropped,
    /// not handed to a backend that assumes a frame is there.
    #[test]
    fn a_tx_chain_without_a_frame_is_dropped() {
        for (kind, backend) in [
            (
                socket2::Type::STREAM,
                VirtioNetBackend::UnixstreamFd as fn(RawFd) -> _,
            ),
            (socket2::Type::DGRAM, VirtioNetBackend::UnixgramFd),
        ] {
            let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20000)]).unwrap();
            let (rx, tx) = (
                VirtQueue::new(GuestAddress(0x1000), &mem, 8),
                VirtQueue::new(GuestAddress(0x4000), &mem, 8),
            );
            tx.dtable[0].set(0x10000, 0, 0, 0);
            tx.avail.ring[0].set(0);
            tx.avail.idx.set(1);
            let (ours, _peer) = socket2::Socket::pair(socket2::Domain::UNIX, kind, None).unwrap();
            let queue = |ring: &VirtQueue| {
                DeviceQueue::new(
                    ring.create_queue(),
                    Arc::new(EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap()),
                )
            };
            let mut worker = NetWorker::new(
                queue(&rx),
                queue(&tx),
                InterruptTransport::new(DummyIrqChip::new().into(), "net test".into()).unwrap(),
                mem.clone(),
                0,
                backend(ours.into_raw_fd()),
                EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
            )
            .unwrap();

            assert!(worker.process_tx().is_ok(), "{kind:?}");
            assert_eq!(tx.used.idx.get(), 1, "{kind:?}");
        }
    }

    #[test]
    fn failed_tx_frames_complete_without_replay_or_losing_an_interrupt() {
        struct ScriptedBackend(std::collections::VecDeque<(u8, Result<(), WriteError>)>);

        impl NetBackend for ScriptedBackend {
            fn read_frame(&mut self, _buf: &mut [u8]) -> Result<usize, ReadError> {
                Err(ReadError::NothingRead)
            }

            fn write_frame(&mut self, hdr_len: usize, buf: &mut [u8]) -> Result<(), WriteError> {
                let (packet, outcome) = self.0.pop_front().expect("unexpected TX attempt");
                assert_eq!(buf[hdr_len], packet);
                outcome
            }

            fn has_unfinished_write(&self) -> bool {
                false
            }

            fn try_finish_write(&mut self, _hdr_len: usize, _buf: &[u8]) -> Result<(), WriteError> {
                Ok(())
            }

            fn raw_socket_fd(&self) -> RawFd {
                unreachable!("this test drives TX synchronously")
            }
        }

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20000)]).unwrap();
        let rx = VirtQueue::new(GuestAddress(0x1000), &mem, 8);
        let tx = VirtQueue::new(GuestAddress(0x4000), &mem, 8);
        let queue = |ring: &VirtQueue| {
            let mut queue = ring.create_queue();
            queue.set_event_idx(true);
            DeviceQueue::new(
                queue,
                Arc::new(EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap()),
            )
        };
        for packet in 0..4 {
            let offset = 0x10000 + packet as u64 * 64;
            mem.write_slice(&[packet], GuestAddress(offset + VNET_HDR_LEN as u64))
                .unwrap();
            tx.dtable[usize::from(packet)].set(offset, (VNET_HDR_LEN + 1) as u32, 0, 0);
            tx.avail.ring[usize::from(packet)].set(u16::from(packet));
        }
        tx.avail.idx.set(4);

        let (ours, _peer) =
            socket2::Socket::pair(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        let interrupt =
            InterruptTransport::new(DummyIrqChip::new().into(), "net TX test".into()).unwrap();
        let mut worker = NetWorker::new(
            queue(&rx),
            queue(&tx),
            interrupt.clone(),
            mem.clone(),
            0,
            VirtioNetBackend::UnixstreamFd(ours.into_raw_fd()),
            EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
        )
        .unwrap();
        let link_down = || WriteError::Internal(std::io::Error::from_raw_os_error(libc::ENETDOWN));
        worker.backend = Box::new(ScriptedBackend(std::collections::VecDeque::from([
            (0, Ok(())),
            (1, Err(link_down())),
            (2, Err(link_down())),
            (3, Err(WriteError::NothingWritten)),
            (3, Ok(())),
        ])));

        assert!(matches!(
            worker.process_tx(),
            Err(TxError::Backend(WriteError::Internal(_)))
        ));
        assert_eq!(tx.used.idx.get(), 2);
        assert_ne!(
            interrupt.status().load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        assert!(matches!(
            worker.process_tx(),
            Err(TxError::Backend(WriteError::Internal(_)))
        ));
        assert_eq!(tx.used.idx.get(), 3);

        assert!(matches!(
            worker.process_tx(),
            Err(TxError::Backend(WriteError::NothingWritten))
        ));
        assert_eq!(worker.save_queue_states().1.next_avail, 3);
        assert_eq!(tx.used.idx.get(), 3);

        assert!(worker.process_tx().is_ok());
        assert_eq!(tx.used.idx.get(), 4);
        assert_eq!(tx.used.ring[3].get().id, 3);
    }

    struct ScriptedRxBackend(std::collections::VecDeque<Vec<u8>>);

    impl NetBackend for ScriptedRxBackend {
        fn read_frame(&mut self, buf: &mut [u8]) -> Result<usize, ReadError> {
            let Some(frame) = self.0.pop_front() else {
                return Err(ReadError::NothingRead);
            };
            buf[..frame.len()].copy_from_slice(&frame);
            Ok(frame.len())
        }

        fn write_frame(&mut self, _hdr_len: usize, _buf: &mut [u8]) -> Result<(), WriteError> {
            Ok(())
        }

        fn has_unfinished_write(&self) -> bool {
            false
        }

        fn try_finish_write(&mut self, _hdr_len: usize, _buf: &[u8]) -> Result<(), WriteError> {
            Ok(())
        }

        fn raw_socket_fd(&self) -> RawFd {
            unreachable!("driven synchronously")
        }
    }

    #[test]
    fn deferred_only_rx_frame_signals_used_queue_interrupt() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20000)]).unwrap();
        let rx = VirtQueue::new(GuestAddress(0x1000), &mem, 8);
        let tx = VirtQueue::new(GuestAddress(0x4000), &mem, 8);
        let queue = |ring: &VirtQueue| {
            let mut q = ring.create_queue();
            q.set_event_idx(true);
            DeviceQueue::new(q, Arc::new(EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap()))
        };
        let (ours, _peer) =
            socket2::Socket::pair(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        let interrupt =
            InterruptTransport::new(DummyIrqChip::new().into(), "net RX deferred test".into())
                .unwrap();
        let mut worker = NetWorker::new(
            queue(&rx),
            queue(&tx),
            interrupt.clone(),
            mem.clone(),
            0,
            VirtioNetBackend::UnixstreamFd(ours.into_raw_fd()),
            EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
        )
        .unwrap();
        let frame = vec![0x42u8; VNET_HDR_LEN + 16];
        worker.backend = Box::new(ScriptedRxBackend(std::collections::VecDeque::from([frame])));

        // First backend read defers because RX queue has no buffers yet.
        worker.process_backend_socket_readable();
        assert!(worker.rx_has_deferred_frame);
        assert_eq!(rx.used.idx.get(), 0);
        assert_eq!(interrupt.status().load(std::sync::atomic::Ordering::SeqCst), 0);

        // Guest publishes one writable RX buffer; deferred frame must flush and raise IRQ.
        rx.dtable[0].set(0x10000, 128, 2 /* VIRTQ_DESC_F_WRITE */, 0);
        rx.avail.ring[0].set(0);
        rx.avail.idx.set(1);
        worker.rx_q.event.write(1).unwrap();
        worker.process_rx_queue_event();

        assert!(!worker.rx_has_deferred_frame);
        assert_eq!(rx.used.idx.get(), 1);
        assert_ne!(
            interrupt.status().load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[test]
    fn malformed_rx_queue_with_deferred_frame_does_not_livelock_and_stops() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20000)]).unwrap();
        let rx = VirtQueue::new(GuestAddress(0x1000), &mem, 8);
        let tx = VirtQueue::new(GuestAddress(0x4000), &mem, 8);
        let queue = |ring: &VirtQueue| {
            let mut q = ring.create_queue();
            q.set_event_idx(true);
            DeviceQueue::new(q, Arc::new(EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap()))
        };
        let (ours, _peer) =
            socket2::Socket::pair(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        let stop = EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap();
        let mut worker = NetWorker::new(
            queue(&rx),
            queue(&tx),
            InterruptTransport::new(DummyIrqChip::new().into(), "net RX bad queue test".into())
                .unwrap(),
            mem.clone(),
            0,
            VirtioNetBackend::UnixstreamFd(ours.into_raw_fd()),
            stop.try_clone().unwrap(),
        )
        .unwrap();

        // Point avail ring at an out-of-range descriptor index (>= queue size 8)
        // so avail_idx != next_avail while Queue::pop() returns None.
        rx.avail.ring[0].set(99);
        rx.avail.idx.set(1);
        worker.rx_frame_buf[..VNET_HDR_LEN + 8].fill(0x55);
        worker.rx_frame_buf_len = VNET_HDR_LEN + 8;
        worker.rx_has_deferred_frame = true;

        worker.process_rx_loop("test");
        assert!(worker.rx_has_deferred_frame);

        stop.write(1).unwrap();
        let _worker = worker.run().join().unwrap();
    }

    #[test]
    fn invalid_rx_descriptor_returned_as_zero_len_signals_used_queue() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20000)]).unwrap();
        let rx = VirtQueue::new(GuestAddress(0x1000), &mem, 8);
        let tx = VirtQueue::new(GuestAddress(0x4000), &mem, 8);
        let queue = |ring: &VirtQueue| {
            DeviceQueue::new(
                ring.create_queue(),
                Arc::new(EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap()),
            )
        };
        let (ours, _peer) =
            socket2::Socket::pair(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        let interrupt =
            InterruptTransport::new(DummyIrqChip::new().into(), "net RX invalid desc test".into())
                .unwrap();
        let mut worker = NetWorker::new(
            queue(&rx),
            queue(&tx),
            interrupt.clone(),
            mem.clone(),
            0,
            VirtioNetBackend::UnixstreamFd(ours.into_raw_fd()),
            EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
        )
        .unwrap();
        let frame = vec![0x33u8; VNET_HDR_LEN + 16];
        worker.backend = Box::new(ScriptedRxBackend(std::collections::VecDeque::from([frame])));

        // Read-only RX descriptor (flags = 0, missing VIRTQ_DESC_F_WRITE).
        rx.dtable[0].set(0x10000, 128, 0, 0);
        rx.avail.ring[0].set(0);
        rx.avail.idx.set(1);

        worker.process_backend_socket_readable();
        assert!(worker.rx_has_deferred_frame);
        assert_eq!(rx.used.idx.get(), 1);
        assert_eq!(rx.used.ring[0].get().len, 0);
        assert_ne!(
            interrupt.status().load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[test]
    fn rx_quota_boundary_rekicks_event_without_losing_wakeup() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20000)]).unwrap();
        let rx = VirtQueue::new(GuestAddress(0x1000), &mem, 8);
        let tx = VirtQueue::new(GuestAddress(0x4000), &mem, 8);
        let rx_event = Arc::new(EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap());
        let rx_q = {
            let mut q = rx.create_queue();
            q.set_event_idx(true);
            DeviceQueue::new(q, rx_event.clone())
        };
        let tx_q = DeviceQueue::new(
            tx.create_queue(),
            Arc::new(EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap()),
        );
        let (ours, _peer) =
            socket2::Socket::pair(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        let interrupt =
            InterruptTransport::new(DummyIrqChip::new().into(), "net RX quota test".into())
                .unwrap();
        let mut worker = NetWorker::new(
            rx_q,
            tx_q,
            interrupt,
            mem.clone(),
            0,
            VirtioNetBackend::UnixstreamFd(ours.into_raw_fd()),
            EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
        )
        .unwrap();

        // Simulate hitting max_rearm_iters=1 while avail_idx != next_avail (first
        // no-progress observation, consecutive_no_progress == 1): loop must yield
        // and self-kick rx_q.event so epoll re-enters RX without losing wakeup.
        rx.avail.ring[0].set(99);
        rx.avail.idx.set(1);
        worker.rx_frame_buf[..VNET_HDR_LEN + 8].fill(0x77);
        worker.rx_frame_buf_len = VNET_HDR_LEN + 8;
        worker.rx_has_deferred_frame = true;

        worker.process_rx_loop_bounded("quota-test", 1);
        assert_eq!(rx_event.read().unwrap(), 1);
    }
}
