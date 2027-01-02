use bootfi_model::LocalCompatProfile;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};

use super::chunks_classic::build_desync_chunks;
use super::sock_opts::*;
use super::strategy::*;
use super::stream::*;
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::tls_split::{build_fake_sni_slice, build_fake_tls_client_hello};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::task::{Context, Poll};

/// Non-root zero-copy memfd state backing `FakeTtl*` TCP fast-retransmit desync on Linux/Android.
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub(crate) struct FakeMemfdState {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    memfd: std::os::fd::OwnedFd,
    real_data: Vec<u8>,
    pub(super) sent_offset: usize,
    swapped_to_real: bool,
}

impl FakeMemfdState {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn new(fake_data: &[u8], real_data: &[u8]) -> Option<Self> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        if real_data.is_empty() || fake_data.len() != real_data.len() {
            return None;
        }
        // SAFETY: syscall creates an anonymous close-on-exec memfd; positive fd is wrapped immediately.
        let raw_fd = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"bf_fake".as_ptr().cast::<libc::c_char>(),
                libc::MFD_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return None;
        }
        // SAFETY: `raw_fd` was just returned as a brand new open fd by memfd_create.
        let memfd = unsafe { OwnedFd::from_raw_fd(raw_fd as i32) };
        let fd = memfd.as_raw_fd();
        // SAFETY: `fd` is our freshly opened writable memfd.
        if unsafe { libc::ftruncate(fd, fake_data.len() as libc::off_t) } < 0 {
            return None;
        }
        if !pwrite_all_at_zero(fd, fake_data) {
            return None;
        }
        Some(Self {
            memfd,
            real_data: real_data.to_vec(),
            sent_offset: 0,
            swapped_to_real: false,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(super) fn new(_fake_data: &[u8], _real_data: &[u8]) -> Option<Self> {
        None
    }

    pub(super) fn swap_to_real(&mut self) {
        if self.swapped_to_real {
            return;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::fd::AsRawFd;
            let _ = pwrite_all_at_zero(self.memfd.as_raw_fd(), &self.real_data);
        }
        self.swapped_to_real = true;
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    pub(super) fn is_done(&self) -> bool {
        self.sent_offset >= self.real_data.len()
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn pwrite_all_at_zero(fd: i32, data: &[u8]) -> bool {
    let mut written = 0usize;
    while written < data.len() {
        let slice = &data[written..];
        // SAFETY: `fd` is a valid memfd descriptor and `slice` points to initialized memory.
        let rc = unsafe {
            libc::pwrite(
                fd,
                slice.as_ptr().cast::<libc::c_void>(),
                slice.len(),
                written as libc::off_t,
            )
        };
        if rc <= 0 {
            if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        written += rc as usize;
    }
    true
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn sendfile_step_poll(
    stream: &mut TcpStream,
    cx: &mut Context<'_>,
    state: &mut FakeMemfdState,
) -> Poll<io::Result<usize>> {
    use std::os::fd::AsRawFd;
    match stream.poll_write_ready(cx) {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        Poll::Ready(Ok(())) => {}
    }
    let sock_fd = stream.as_raw_fd();
    let in_fd = state.memfd.as_raw_fd();
    let rem = state.real_data.len().saturating_sub(state.sent_offset);
    let mut off = state.sent_offset as libc::off_t;
    let res = stream.try_io(tokio::io::Interest::WRITABLE, || {
        // SAFETY: both `sock_fd` (non-blocking TCP socket) and `in_fd` (memfd) are open valid descriptors.
        let rc = unsafe { libc::sendfile(sock_fd, in_fd, &mut off, rem) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    });
    match res {
        Ok(0) => Poll::Ready(Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "sendfile returned 0 bytes",
        ))),
        Ok(n) => {
            state.sent_offset = off as usize;
            Poll::Ready(Ok(n))
        }
        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
        Err(e) => Poll::Ready(Err(e)),
    }
}

pub(super) struct TcpTtlRestoreGuard<'a> {
    pub(super) stream: &'a mut TcpStream,
    pub(super) orig_ttl: Option<u32>,
}

impl Drop for TcpTtlRestoreGuard<'_> {
    fn drop(&mut self) {
        if self.orig_ttl.is_some() {
            restore_tcp_ttl(self.stream, self.orig_ttl.take());
        }
    }
}

pub(super) struct UdpTtlRestoreGuard<'a> {
    pub(super) sock: &'a UdpSocket,
    pub(super) target: SocketAddr,
    pub(super) orig_ttl: Option<u32>,
}

impl Drop for UdpTtlRestoreGuard<'_> {
    fn drop(&mut self) {
        if self.orig_ttl.is_some() {
            restore_udp_ttl(self.sock, self.target, self.orig_ttl.take());
        }
    }
}

pub(crate) async fn send_fake_chunk_async(
    stream: &mut TcpStream,
    real_data: &[u8],
    fake_ttl: u32,
    fake_kind: FakePayloadKind,
    pause_after: Duration,
    kept_memfds: &mut Vec<FakeMemfdState>,
) -> io::Result<()> {
    send_fake_chunk_async_with_override(
        stream,
        real_data,
        fake_ttl,
        fake_kind,
        None,
        pause_after,
        kept_memfds,
    )
    .await
}

pub(crate) async fn send_fake_chunk_async_with_override(
    stream: &mut TcpStream,
    real_data: &[u8],
    fake_ttl: u32,
    fake_kind: FakePayloadKind,
    fake_override: Option<Vec<u8>>,
    pause_after: Duration,
    kept_memfds: &mut Vec<FakeMemfdState>,
) -> io::Result<()> {
    let is_loopback = stream.peer_addr().is_ok_and(|sa| is_loopback_ip(sa.ip()));
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if !is_loopback && !real_data.is_empty() {
        let fake: std::borrow::Cow<'_, [u8]> = match fake_kind {
            FakePayloadKind::WhitelistedClientHello => fake_override
                .as_deref()
                .filter(|p| p.len() == real_data.len())
                .map(std::borrow::Cow::Borrowed)
                .unwrap_or_else(|| {
                    std::borrow::Cow::Owned(build_fake_tls_client_hello(real_data.len()))
                }),
            FakePayloadKind::FullTlsHello => {
                std::borrow::Cow::Owned(build_fake_tls_client_hello(real_data.len()))
            }
            FakePayloadKind::MidSniDecoy => {
                std::borrow::Cow::Owned(build_fake_sni_slice(real_data.len()))
            }
        };
        if let Some(orig_ttl) = set_tcp_ttl(stream, fake_ttl) {
            let ttl_guard = TcpTtlRestoreGuard {
                stream: &mut *stream,
                orig_ttl: Some(orig_ttl),
            };
            if let Some(mut state) = FakeMemfdState::new(&fake, real_data) {
                let mut sf_ok = true;
                while !state.is_done() {
                    if ttl_guard.stream.writable().await.is_err() {
                        sf_ok = false;
                        break;
                    }
                    let mut off = state.sent_offset as libc::off_t;
                    let rem = state.real_data.len() - state.sent_offset;
                    let res = {
                        use std::os::fd::AsRawFd;
                        let sock_fd = ttl_guard.stream.as_raw_fd();
                        let in_fd = state.memfd.as_raw_fd();
                        ttl_guard.stream.try_io(tokio::io::Interest::WRITABLE, || {
                            // SAFETY: `sock_fd` and `in_fd` are open valid fds for this synchronous nonblocking call.
                            let rc = unsafe { libc::sendfile(sock_fd, in_fd, &mut off, rem) };
                            if rc < 0 {
                                Err(io::Error::last_os_error())
                            } else {
                                Ok(rc as usize)
                            }
                        })
                    };
                    match res {
                        Ok(0) => {
                            sf_ok = false;
                            break;
                        }
                        Ok(_) => state.sent_offset = off as usize,
                        Err(e)
                            if e.kind() == io::ErrorKind::WouldBlock
                                || e.kind() == io::ErrorKind::Interrupted =>
                        {
                            continue;
                        }
                        Err(_) => {
                            sf_ok = false;
                            break;
                        }
                    }
                }
                if sf_ok {
                    let pause = pause_after.max(Duration::from_millis(4));
                    tokio::time::sleep(pause).await;
                    state.swap_to_real();
                    drop(ttl_guard);
                    kept_memfds.push(state);
                    return Ok(());
                }
                let action = classify_fake_sendfile_failure(state.sent_offset);
                drop(ttl_guard);
                match action {
                    FakeSendFailureAction::FallbackFullWrite => {
                        stream.write_all(real_data).await?;
                        return stream.flush().await;
                    }
                    FakeSendFailureAction::AbortConnection => {
                        state.swap_to_real();
                        kept_memfds.push(state);
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "partial fake-ttl sendfile aborted",
                        ));
                    }
                }
            }
            drop(ttl_guard);
        }
    }
    let _ = (
        fake_ttl,
        fake_kind,
        fake_override,
        pause_after,
        is_loopback,
        kept_memfds,
    );
    stream.write_all(real_data).await?;
    stream.flush().await
}

/// Writes the first TCP payload chunk using userspace-safe non-root desync across all Wave 1 &
/// Wave 2 strategies, optionally overriding the `AUTO_CHAIN` strategy.
pub async fn write_tcp_initial_with_strategy(
    stream: &mut TcpStream,
    payload: &[u8],
    profile: &LocalCompatProfile,
    strategy_override: Option<DesyncStrategy>,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let strategy = resolve_strategy(profile.desync_mode, strategy_override);
    super::record_test_attempt(stream.local_addr().ok(), strategy, payload.len());
    let chunks = build_desync_chunks(payload, profile, strategy);
    let mut kept_memfds = Vec::new();

    for chunk in chunks {
        if let Some((fake_ttl, fake_kind)) = chunk.use_fake_tls_ttl {
            send_fake_chunk_async_with_override(
                stream,
                &chunk.data,
                fake_ttl,
                fake_kind,
                chunk.fake_payload,
                chunk.pause_after,
                &mut kept_memfds,
            )
            .await?;
            continue;
        }
        let orig_ttl = chunk.ttl.and_then(|t| set_tcp_ttl(stream, t));
        let ttl_guard = TcpTtlRestoreGuard { stream, orig_ttl };
        let had_ttl = ttl_guard.orig_ttl.is_some();
        let send_res = if chunk.use_oob {
            send_tcp_oob(ttl_guard.stream, &chunk.data).await
        } else {
            async {
                ttl_guard.stream.write_all(&chunk.data).await?;
                ttl_guard.stream.flush().await
            }
            .await
        };
        if had_ttl && !chunk.pause_after.is_zero() {
            tokio::time::sleep(chunk.pause_after).await;
        }
        drop(ttl_guard);
        send_res?;
        if !had_ttl && !chunk.pause_after.is_zero() {
            tokio::time::sleep(chunk.pause_after).await;
        }
    }
    Ok(())
}

/// Writes the first TCP payload chunk using the profile's configured local compatibility settings.
pub async fn write_tcp_initial_with_compat(
    stream: &mut TcpStream,
    payload: &[u8],
    profile: &LocalCompatProfile,
) -> io::Result<()> {
    write_tcp_initial_with_strategy(stream, payload, profile, None).await
}

#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FakeSendFailureAction {
    FallbackFullWrite,
    AbortConnection,
}

#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub(super) fn classify_fake_sendfile_failure(sent_offset: usize) -> FakeSendFailureAction {
    if sent_offset == 0 {
        FakeSendFailureAction::FallbackFullWrite
    } else {
        FakeSendFailureAction::AbortConnection
    }
}
