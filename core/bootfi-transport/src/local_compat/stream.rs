use crate::socket::restore_tcp_window_clamp;
use bootfi_model::LocalCompatProfile;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::chunks_classic::build_desync_chunks;
use super::fake_send::*;
use super::sock_opts::*;
use super::strategy::*;
use super::tls_split::*;

pub const WIN_CLAMP_RESTORE_BYTES: usize = 6144;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FakePayloadKind {
    FullTlsHello,
    MidSniDecoy,
    /// Stage 4.1: Cloned real ClientHello with whitelisted SNI (uses `DesyncChunk.fake_payload`).
    WhitelistedClientHello,
}

pub(super) struct DesyncChunk {
    pub(super) data: Vec<u8>,
    pub(super) ttl: Option<u32>,
    pub(super) use_oob: bool,
    pub(super) use_fake_tls_ttl: Option<(u32, FakePayloadKind)>,
    pub(super) fake_payload: Option<Vec<u8>>,
    pub(super) pause_after: Duration,
}

impl DesyncChunk {
    pub(super) fn plain(data: Vec<u8>, ttl: Option<u32>, pause_after: Duration) -> Self {
        Self {
            data,
            ttl,
            use_oob: false,
            use_fake_tls_ttl: None,
            fake_payload: None,
            pause_after,
        }
    }
}

#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub(super) enum FakePollStage {
    Sending {
        state: FakeMemfdState,
        orig_ttl: Option<u32>,
    },
    Sleeping {
        state: FakeMemfdState,
        orig_ttl: Option<u32>,
        sleep: Pin<Box<tokio::time::Sleep>>,
    },
}

pub(super) enum FirstWritePhase {
    Ready,
    Writing {
        chunks: VecDeque<DesyncChunk>,
        offset: usize,
        delay: Option<Pin<Box<tokio::time::Sleep>>>,
        orig_ttl: Option<u32>,
        ttl_lowered: bool,
        fake_stage: Option<FakePollStage>,
        consumed_len: usize,
    },
    Done,
}

/// Wraps a `TcpStream` so a TLS client (`tokio_rustls`) sends its first TLS ClientHello
/// with the selected Wave 1/Wave 2 desync strategy, restores optional `TCP_WINDOW_CLAMP` after
/// the server responds, and streams subsequent bytes untouched.
pub struct DesyncFirstWriteStream {
    inner: TcpStream,
    compat: LocalCompatProfile,
    strategy: DesyncStrategy,
    phase: FirstWritePhase,
    win_clamp_restored: bool,
    win_clamp_rx_bytes: usize,
    #[allow(dead_code)]
    kept_memfds: Vec<FakeMemfdState>,
}

impl DesyncFirstWriteStream {
    pub fn new(inner: TcpStream, compat: LocalCompatProfile) -> Self {
        let strategy = resolve_strategy(compat.desync_mode, None);
        Self::with_strategy(inner, compat, strategy)
    }

    pub fn with_strategy(
        inner: TcpStream,
        compat: LocalCompatProfile,
        strategy: DesyncStrategy,
    ) -> Self {
        let _ = inner.set_nodelay(true);
        let win_clamp_restored = strategy_tcp_window_clamp(strategy).is_none();
        Self {
            inner,
            compat,
            strategy,
            phase: FirstWritePhase::Ready,
            win_clamp_restored,
            win_clamp_rx_bytes: 0,
            kept_memfds: Vec::new(),
        }
    }

    fn drive_writing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let inner = &mut self.inner;
        let kept_memfds = &mut self.kept_memfds;
        loop {
            let FirstWritePhase::Writing {
                chunks,
                offset,
                delay,
                orig_ttl,
                ttl_lowered,
                fake_stage,
                consumed_len,
            } = &mut self.phase
            else {
                return Poll::Ready(Ok(0));
            };

            if let Some(sleep_fut) = delay.as_mut() {
                match sleep_fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {
                        *delay = None;
                        if *ttl_lowered {
                            restore_tcp_ttl(inner, *orig_ttl);
                            *orig_ttl = None;
                            *ttl_lowered = false;
                        }
                    }
                }
            }

            if let Some(stage) = fake_stage.as_mut() {
                match stage {
                    FakePollStage::Sleeping {
                        orig_ttl: _f_ttl,
                        sleep,
                        ..
                    } => match sleep.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(()) => {
                            let Some(FakePollStage::Sleeping {
                                mut state,
                                orig_ttl: saved_ttl,
                                ..
                            }) = fake_stage.take()
                            else {
                                unreachable!();
                            };
                            state.swap_to_real();
                            restore_tcp_ttl(inner, saved_ttl);
                            kept_memfds.push(state);
                            chunks.pop_front();
                            *offset = 0;
                            continue;
                        }
                    },
                    FakePollStage::Sending { .. } => {
                        #[cfg(any(target_os = "linux", target_os = "android"))]
                        {
                            let FakePollStage::Sending {
                                state,
                                orig_ttl: _f_ttl,
                            } = stage
                            else {
                                unreachable!();
                            };
                            match sendfile_step_poll(inner, cx, state) {
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Ok(_)) => {
                                    if state.is_done() {
                                        let Some(FakePollStage::Sending {
                                            state,
                                            orig_ttl: saved_ttl,
                                        }) = fake_stage.take()
                                        else {
                                            unreachable!();
                                        };
                                        let pause = chunks
                                            .front()
                                            .map(|c| c.pause_after)
                                            .unwrap_or(Duration::from_millis(4))
                                            .max(Duration::from_millis(4));
                                        *fake_stage = Some(FakePollStage::Sleeping {
                                            state,
                                            orig_ttl: saved_ttl,
                                            sleep: Box::pin(tokio::time::sleep(pause)),
                                        });
                                    }
                                    continue;
                                }
                                Poll::Ready(Err(err)) => {
                                    let Some(FakePollStage::Sending {
                                        mut state,
                                        orig_ttl: saved_ttl,
                                    }) = fake_stage.take()
                                    else {
                                        unreachable!();
                                    };
                                    restore_tcp_ttl(inner, saved_ttl);
                                    match classify_fake_sendfile_failure(state.sent_offset) {
                                        FakeSendFailureAction::FallbackFullWrite => {
                                            *offset = 0;
                                            if let Some(front) = chunks.front_mut() {
                                                front.use_fake_tls_ttl = None;
                                            }
                                            continue;
                                        }
                                        FakeSendFailureAction::AbortConnection => {
                                            state.swap_to_real();
                                            kept_memfds.push(state);
                                            self.phase = FirstWritePhase::Done;
                                            return Poll::Ready(Err(err));
                                        }
                                    }
                                }
                            }
                        }
                        #[cfg(not(any(target_os = "linux", target_os = "android")))]
                        {
                            let _ = stage;
                            *fake_stage = None;
                        }
                    }
                }
            }

            let Some(front) = chunks.front_mut() else {
                let total = *consumed_len;
                restore_tcp_ttl(inner, *orig_ttl);
                return Poll::Ready(Ok(total));
            };

            if *offset == 0 {
                if let Some((fake_ttl, fake_kind)) = front.use_fake_tls_ttl.take() {
                    let is_loopback = inner.peer_addr().is_ok_and(|sa| is_loopback_ip(sa.ip()));
                    if !is_loopback && !front.data.is_empty() {
                        let fake = match fake_kind {
                            FakePayloadKind::WhitelistedClientHello => front
                                .fake_payload
                                .take()
                                .filter(|p| p.len() == front.data.len())
                                .unwrap_or_else(|| build_fake_tls_client_hello(front.data.len())),
                            FakePayloadKind::FullTlsHello => {
                                build_fake_tls_client_hello(front.data.len())
                            }
                            FakePayloadKind::MidSniDecoy => build_fake_sni_slice(front.data.len()),
                        };
                        if let Some(saved) = set_tcp_ttl(inner, fake_ttl) {
                            if let Some(state) = FakeMemfdState::new(&fake, &front.data) {
                                *fake_stage = Some(FakePollStage::Sending {
                                    state,
                                    orig_ttl: Some(saved),
                                });
                                continue;
                            }
                            restore_tcp_ttl(inner, Some(saved));
                        }
                    }
                }
                if !*ttl_lowered {
                    if let Some(t) = front.ttl {
                        *orig_ttl = set_tcp_ttl(inner, t);
                        *ttl_lowered = orig_ttl.is_some();
                    }
                }
            }

            let slice = &front.data[*offset..];
            let write_poll = if front.use_oob {
                write_chunk_oob_step(inner, cx, slice)
            } else {
                Pin::new(&mut *inner).poll_write(cx, slice)
            };

            match write_poll {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    restore_tcp_ttl(inner, *orig_ttl);
                    self.phase = FirstWritePhase::Done;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    restore_tcp_ttl(inner, *orig_ttl);
                    self.phase = FirstWritePhase::Done;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS desync write returned 0 bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let front_len = front.data.len();
                    let pause = front.pause_after;
                    *offset += n;
                    if *offset >= front_len {
                        let need_ttl_restore = *ttl_lowered;
                        chunks.pop_front();
                        *offset = 0;
                        if !pause.is_zero() {
                            *delay = Some(Box::pin(tokio::time::sleep(pause)));
                        } else if need_ttl_restore {
                            restore_tcp_ttl(inner, *orig_ttl);
                            *orig_ttl = None;
                            *ttl_lowered = false;
                        }
                    }
                }
            }
        }
    }
}

pub(super) fn write_chunk_oob_step(
    inner: &mut TcpStream,
    cx: &mut Context<'_>,
    chunk: &[u8],
) -> Poll<io::Result<usize>> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        ready_to_write_oob(inner, cx, inner.as_raw_fd(), chunk)
    }
    #[cfg(not(unix))]
    {
        if chunk.len() <= 1 {
            return Poll::Ready(Ok(chunk.len()));
        }
        Pin::new(inner).poll_write(cx, &chunk[..chunk.len() - 1])
    }
}

#[cfg(unix)]
pub(super) fn ready_to_write_oob(
    stream: &mut TcpStream,
    cx: &mut Context<'_>,
    fd: i32,
    chunk: &[u8],
) -> Poll<io::Result<usize>> {
    if chunk.is_empty() {
        return Poll::Ready(Ok(0));
    }
    // Write all bytes before the trailing 1-byte OOB decoy as normal TCP data first.
    if chunk.len() > 1 {
        return Pin::new(stream).poll_write(cx, &chunk[..chunk.len() - 1]);
    }
    match stream.poll_write_ready(cx) {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        Poll::Ready(Ok(())) => {}
    }
    let res = stream.try_io(tokio::io::Interest::WRITABLE, || {
        // SAFETY: `fd` belongs to `stream` and `chunk` is a valid 1-byte slice for this call.
        let rc = unsafe {
            libc::send(
                fd,
                chunk.as_ptr().cast::<libc::c_void>(),
                chunk.len(),
                libc::MSG_OOB,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    });
    match res {
        Ok(n) => Poll::Ready(Ok(n)),
        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
        Err(e)
            if e.raw_os_error() == Some(libc::EOPNOTSUPP)
                || e.raw_os_error() == Some(libc::EINVAL) =>
        {
            Poll::Ready(Ok(chunk.len()))
        }
        Err(e) => Poll::Ready(Err(e)),
    }
}

impl Drop for DesyncFirstWriteStream {
    fn drop(&mut self) {
        if let FirstWritePhase::Writing {
            orig_ttl,
            ttl_lowered,
            fake_stage,
            ..
        } = &mut self.phase
        {
            if *ttl_lowered {
                restore_tcp_ttl(&self.inner, orig_ttl.take());
                *ttl_lowered = false;
            }
            if let Some(
                FakePollStage::Sending { orig_ttl, .. } | FakePollStage::Sleeping { orig_ttl, .. },
            ) = fake_stage.as_mut()
            {
                restore_tcp_ttl(&self.inner, orig_ttl.take());
            }
        }
    }
}

impl AsyncRead for DesyncFirstWriteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if matches!(self.phase, FirstWritePhase::Writing { .. }) {
            match self.drive_writing(cx) {
                Poll::Ready(Ok(_)) => {
                    self.phase = FirstWritePhase::Done;
                }
                Poll::Ready(Err(e)) => {
                    self.phase = FirstWritePhase::Done;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {}
            }
        }
        let prev_len = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > prev_len {
            if !self.kept_memfds.is_empty() {
                // Server replied: the real ClientHello bytes were delivered; release memfd FDs now.
                self.kept_memfds.clear();
            }
            if !self.win_clamp_restored {
                self.win_clamp_rx_bytes = self
                    .win_clamp_rx_bytes
                    .saturating_add(buf.filled().len() - prev_len);
                if self.win_clamp_rx_bytes >= WIN_CLAMP_RESTORE_BYTES {
                    restore_tcp_window_clamp(&self.inner);
                    self.win_clamp_restored = true;
                }
            }
        }
        res
    }
}

impl AsyncWrite for DesyncFirstWriteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &self.phase {
            FirstWritePhase::Done => Pin::new(&mut self.inner).poll_write(cx, buf),
            FirstWritePhase::Writing { .. } => match self.drive_writing(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.phase = FirstWritePhase::Done;
                    Poll::Ready(Err(e))
                }
                Poll::Ready(Ok(_)) => {
                    self.phase = FirstWritePhase::Done;
                    Pin::new(&mut self.inner).poll_write(cx, buf)
                }
            },
            FirstWritePhase::Ready => {
                if buf.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                super::record_test_attempt(self.inner.local_addr().ok(), self.strategy, buf.len());
                let chunks = build_desync_chunks(buf, &self.compat, self.strategy);
                self.phase = FirstWritePhase::Writing {
                    chunks,
                    offset: 0,
                    delay: None,
                    orig_ttl: None,
                    ttl_lowered: false,
                    fake_stage: None,
                    consumed_len: buf.len(),
                };
                match self.drive_writing(cx) {
                    Poll::Pending => Poll::Ready(Ok(buf.len())),
                    Poll::Ready(Ok(_)) => {
                        self.phase = FirstWritePhase::Done;
                        Poll::Ready(Ok(buf.len()))
                    }
                    Poll::Ready(Err(e)) => {
                        self.phase = FirstWritePhase::Done;
                        Poll::Ready(Err(e))
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.phase, FirstWritePhase::Writing { .. }) {
            match self.drive_writing(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.phase = FirstWritePhase::Done;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(_)) => {
                    self.phase = FirstWritePhase::Done;
                }
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.phase, FirstWritePhase::Writing { .. }) {
            match self.drive_writing(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.phase = FirstWritePhase::Done;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(_)) => {
                    self.phase = FirstWritePhase::Done;
                }
            }
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
