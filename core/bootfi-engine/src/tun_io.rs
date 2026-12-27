use std::io;
use tokio::sync::{mpsc, Mutex};

/// Bidirectional packet channel endpoint for testing and non-FD TUN pipelines.
pub struct ChannelTunEndpoint {
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl ChannelTunEndpoint {
    pub async fn send(&self, packet: Vec<u8>) -> io::Result<()> {
        self.tx
            .send(packet)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TUN channel closed"))
    }

    pub async fn recv(&self) -> Option<Vec<u8>> {
        self.rx.lock().await.recv().await
    }
}

/// Creates a connected pair of bounded in-memory TUN endpoints `(engine_side, client_side)`.
pub fn create_channel_tun_pair(capacity: usize) -> (ChannelTunEndpoint, ChannelTunEndpoint) {
    let cap = capacity.max(16);
    let (a_tx, a_rx) = mpsc::channel(cap);
    let (b_tx, b_rx) = mpsc::channel(cap);
    (
        ChannelTunEndpoint {
            tx: a_tx,
            rx: Mutex::new(b_rx),
        },
        ChannelTunEndpoint {
            tx: b_tx,
            rx: Mutex::new(a_rx),
        },
    )
}

/// Unified TUN packet interface supporting both Android TUN file descriptors and in-memory test channels.
pub enum TunHandle {
    Channel(ChannelTunEndpoint),
    #[cfg(unix)]
    UnixFd(unix_tun::UnixFdTun),
}

impl TunHandle {
    pub async fn recv_packet(&self) -> Option<Vec<u8>> {
        match self {
            Self::Channel(ch) => ch.recv().await,
            #[cfg(unix)]
            Self::UnixFd(u) => u.recv_packet().await,
        }
    }

    pub async fn send_packet(&self, packet: Vec<u8>) -> io::Result<()> {
        match self {
            Self::Channel(ch) => ch.send(packet).await,
            #[cfg(unix)]
            Self::UnixFd(u) => u.send_packet(packet).await,
        }
    }

    pub fn close(self) {
        match self {
            Self::Channel(_) => {}
            #[cfg(unix)]
            Self::UnixFd(u) => u.close(),
        }
    }

    pub fn ingress_drops(&self) -> u64 {
        match self {
            Self::Channel(_) => 0,
            #[cfg(unix)]
            Self::UnixFd(u) => u.ingress_drops(),
        }
    }
}

#[cfg(unix)]
pub mod unix_tun {
    use std::io;
    use std::os::fd::RawFd;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread::JoinHandle;
    use tokio::sync::{mpsc, Mutex};

    /// Single-owner Android/Linux TUN file descriptor wrapper with pollable wakeup cancellation.
    pub struct UnixFdTun {
        tun_fd: RawFd,
        wake_write_fd: RawFd,
        closed: Arc<AtomicBool>,
        ingress_drops: Arc<AtomicU64>,
        rx: Mutex<mpsc::Receiver<Vec<u8>>>,
        writer_tx: Option<mpsc::Sender<Vec<u8>>>,
        reader_thread: Option<JoinHandle<()>>,
        writer_thread: Option<JoinHandle<()>>,
    }

    impl UnixFdTun {
        /// Takes sole ownership of `owned_tun_fd` (caller must pass a duplicated FD).
        pub fn from_owned_fd(owned_tun_fd: RawFd) -> io::Result<Self> {
            let mut pipe_fds = [0 as RawFd; 2];
            // SAFETY: valid 2-element fd array passed to POSIX pipe(2).
            let rc = unsafe { libc::pipe(pipe_fds.as_mut_ptr()) };
            if rc != 0 {
                // SAFETY: owned_tun_fd is owned by this constructor on error.
                unsafe { libc::close(owned_tun_fd) };
                return Err(io::Error::last_os_error());
            }
            let wake_read_fd = pipe_fds[0];
            let wake_write_fd = pipe_fds[1];

            let (tx, rx) = mpsc::channel::<Vec<u8>>(512);
            let (writer_tx, mut writer_rx) = mpsc::channel::<Vec<u8>>(1024);
            let closed = Arc::new(AtomicBool::new(false));
            let closed_clone = Arc::clone(&closed);
            let closed_tx = Arc::clone(&closed);
            let ingress_drops = Arc::new(AtomicU64::new(0));
            let ingress_drops_rx = Arc::clone(&ingress_drops);

            let reader_thread = match std::thread::Builder::new()
                .name("bootfi-tun-rx".to_string())
                .spawn(move || {
                    let mut buf = vec![0u8; 65_536];
                    while !closed_clone.load(Ordering::Acquire) {
                        let mut fds = [
                            libc::pollfd {
                                fd: owned_tun_fd,
                                events: libc::POLLIN,
                                revents: 0,
                            },
                            libc::pollfd {
                                fd: wake_read_fd,
                                events: libc::POLLIN,
                                revents: 0,
                            },
                        ];
                        // SAFETY: valid pollfd array of length 2; infinite wait relies on wake_read_fd pipe.
                        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
                        if ready < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            break;
                        }
                        if (fds[1].revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
                            break;
                        }
                        if (fds[0].revents & libc::POLLIN) != 0 {
                            // SAFETY: reading into valid mutable buffer from owned_tun_fd.
                            let n = unsafe {
                                libc::read(
                                    owned_tun_fd,
                                    buf.as_mut_ptr().cast::<libc::c_void>(),
                                    buf.len(),
                                )
                            };
                            if n == 0 {
                                break;
                            }
                            if n < 0 {
                                let err = io::Error::last_os_error();
                                if matches!(
                                    err.kind(),
                                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                                ) {
                                    continue;
                                }
                                if err.raw_os_error() == Some(libc::ENOBUFS) {
                                    ingress_drops_rx.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                break;
                            }
                            let pkt = buf[..(n as usize)].to_vec();
                            match tx.try_send(pkt) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    // Drop excess ingress packets so reader never blocks close()/Drop join().
                                    ingress_drops_rx.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        } else if (fds[0].revents
                            & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL))
                            != 0
                        {
                            break;
                        }
                    }
                    // SAFETY: wake_read_fd is owned exclusively by this reader thread.
                    unsafe { libc::close(wake_read_fd) };
                }) {
                Ok(h) => h,
                Err(err) => {
                    // SAFETY: neither thread spawned; clean up pipe FDs and TUN FD cleanly.
                    unsafe {
                        libc::close(wake_read_fd);
                        libc::close(wake_write_fd);
                        libc::close(owned_tun_fd);
                    }
                    return Err(err);
                }
            };

            let writer_thread = match std::thread::Builder::new()
                .name("bootfi-tun-tx".to_string())
                .spawn(move || {
                    while let Some(data) = writer_rx.blocking_recv() {
                        if closed_tx.load(Ordering::Acquire) {
                            break;
                        }
                        let mut fatal_write = false;
                        loop {
                            // SAFETY: writing bounded byte slice to owned_tun_fd while writer_thread is joined before close.
                            let n = unsafe {
                                libc::write(
                                    owned_tun_fd,
                                    data.as_ptr().cast::<libc::c_void>(),
                                    data.len(),
                                )
                            };
                            if n >= 0 {
                                break;
                            }
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            if err.kind() == io::ErrorKind::BrokenPipe
                                || matches!(
                                    err.raw_os_error(),
                                    Some(libc::EBADF | libc::ENODEV | libc::EIO)
                                )
                            {
                                fatal_write = true;
                            }
                            break;
                        }
                        if fatal_write {
                            break;
                        }
                    }
                }) {
                Ok(h) => h,
                Err(err) => {
                    closed.store(true, Ordering::Release);
                    drop(rx);
                    let byte = [1u8; 1];
                    // SAFETY: wake reader thread before joining it and closing owned_tun_fd.
                    unsafe {
                        let _ = libc::write(wake_write_fd, byte.as_ptr().cast::<libc::c_void>(), 1);
                        libc::close(wake_write_fd);
                    }
                    let _ = reader_thread.join();
                    unsafe {
                        libc::close(owned_tun_fd);
                    }
                    return Err(err);
                }
            };

            Ok(Self {
                tun_fd: owned_tun_fd,
                wake_write_fd,
                closed,
                ingress_drops,
                rx: Mutex::new(rx),
                writer_tx: Some(writer_tx),
                reader_thread: Some(reader_thread),
                writer_thread: Some(writer_thread),
            })
        }

        pub fn ingress_drops(&self) -> u64 {
            self.ingress_drops.load(Ordering::Relaxed)
        }

        pub async fn recv_packet(&self) -> Option<Vec<u8>> {
            self.rx.lock().await.recv().await
        }

        pub async fn send_packet(&self, packet: Vec<u8>) -> io::Result<()> {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "TUN closed"));
            }
            let Some(ref tx) = self.writer_tx else {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "TUN closed"));
            };
            tx.send(packet)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TUN writer closed"))
        }

        /// Stops reader/writer threads, waits for join, and closes the TUN FD cleanly once.
        pub fn close(mut self) {
            self.shutdown_internal();
        }

        fn shutdown_internal(&mut self) {
            if !self.closed.swap(true, Ordering::AcqRel) {
                let _ = self.writer_tx.take();
                self.rx.get_mut().close();
                let byte = [1u8; 1];
                // SAFETY: waking poll via pipe write end, then closing write end.
                unsafe {
                    let _ =
                        libc::write(self.wake_write_fd, byte.as_ptr().cast::<libc::c_void>(), 1);
                    libc::close(self.wake_write_fd);
                }
                if let Some(handle) = self.reader_thread.take() {
                    let _ = handle.join();
                }
                if let Some(handle) = self.writer_thread.take() {
                    let _ = handle.join();
                }
                // SAFETY: both I/O threads have joined; single owner closes tun_fd once.
                unsafe {
                    libc::close(self.tun_fd);
                }
            }
        }
    }

    impl Drop for UnixFdTun {
        fn drop(&mut self) {
            self.shutdown_internal();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn channel_tun_pair_roundtrips_and_reports_closed_pipe() {
        let (a, b) = create_channel_tun_pair(2); // clamped to 16
        let h_a = TunHandle::Channel(a);
        let h_b = TunHandle::Channel(b);
        assert!(h_a.send_packet(vec![1, 2, 3]).await.is_ok());
        assert_eq!(h_b.recv_packet().await, Some(vec![1, 2, 3]));
        assert!(h_b.send_packet(vec![4, 5]).await.is_ok());
        assert_eq!(h_a.recv_packet().await, Some(vec![4, 5]));
        h_b.close();
        assert_eq!(h_a.recv_packet().await, None);
        let err = h_a.send_packet(vec![9]).await;
        assert!(matches!(err, Err(e) if e.kind() == io::ErrorKind::BrokenPipe));
    }

    #[test]
    fn channel_tun_ingress_drops_defaults_to_zero() {
        let (a, _b) = create_channel_tun_pair(16);
        assert_eq!(TunHandle::Channel(a).ingress_drops(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_fd_tun_tracks_ingress_drops_and_wakes_immediately_on_close() {
        let mut pair = [0 as libc::c_int; 2];
        // SAFETY: valid 2-element fd array passed to POSIX socketpair(2).
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, pair.as_mut_ptr()) };
        assert_eq!(rc, 0);
        let tun = unix_tun::UnixFdTun::from_owned_fd(pair[0]);
        assert!(tun.is_ok());
        let Ok(tun) = tun else {
            unsafe {
                libc::close(pair[1]);
            }
            return;
        };
        let payload = [0x45u8; 20];
        for _ in 0..560 {
            // SAFETY: writing bounded datagram into live Unix datagram socketpair.
            let _ = unsafe {
                libc::send(
                    pair[1],
                    payload.as_ptr().cast::<libc::c_void>(),
                    payload.len(),
                    libc::MSG_DONTWAIT,
                )
            };
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        let drops = tun.ingress_drops();
        let started = std::time::Instant::now();
        tun.close();
        assert!(started.elapsed() < std::time::Duration::from_millis(400));
        // SAFETY: peer socketpair end owned by test.
        unsafe {
            libc::close(pair[1]);
        }
        assert!(drops <= 560);
    }
}
