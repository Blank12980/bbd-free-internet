use super::host_state::{WasmHostReadiness, MAX_HOST_UDP_BYTES};
use bootfi_plugin_api::{PluginError, PluginTransportDatagram, PluginTransportStream};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, Notify};

const FALLBACK_BACKOFF_MIN_MS: u64 = 2;
const FALLBACK_BACKOFF_MAX_MS: u64 = 250;

fn next_fallback_backoff(cur_ms: u64) -> u64 {
    cur_ms.saturating_mul(4).min(FALLBACK_BACKOFF_MAX_MS)
}

async fn park_for_readiness(
    readiness: Option<&WasmHostReadiness>,
    want_write: bool,
    out_rx: &mut mpsc::Receiver<Vec<u8>>,
    allow_out_rx: bool,
    closed_notify: &Notify,
    fallback_ms: &mut u64,
    pending_out_wake: &mut Option<Vec<u8>>,
) -> bool {
    if let Some(r) = readiness {
        if r.has_live_sockets() {
            *fallback_ms = FALLBACK_BACKOFF_MIN_MS;
            tokio::select! {
                _ = closed_notify.notified() => return true,
                maybe_out = out_rx.recv(), if allow_out_rx => {
                    match maybe_out {
                        Some(chunk) => *pending_out_wake = Some(chunk),
                        None => return false,
                    }
                }
                _ = r.wait_io(want_write) => {}
            }
            return false;
        }
    }
    let delay = Duration::from_millis(*fallback_ms);
    *fallback_ms = next_fallback_backoff(*fallback_ms);
    tokio::select! {
        _ = closed_notify.notified() => return true,
        maybe_out = out_rx.recv(), if allow_out_rx => {
            match maybe_out {
                Some(chunk) => {
                    *fallback_ms = FALLBACK_BACKOFF_MIN_MS;
                    *pending_out_wake = Some(chunk);
                }
                None => return false,
            }
        }
        _ = tokio::time::sleep(delay) => {}
    }
    false
}

/// Non-blocking async TCP duplex bridge wrapping any [`PluginTransportStream`] over a
/// `tokio::io::DuplexStream` driven by a single lightweight Tokio task and epoll readiness
/// (zero dedicated OS threads per connection, zero fixed 5 ms polling).
pub struct PluginAsyncTcpStream {
    io: tokio::io::DuplexStream,
    closed: Arc<AtomicBool>,
    closed_notify: Arc<Notify>,
    cancel_tx: Option<oneshot::Sender<()>>,
}

impl Drop for PluginAsyncTcpStream {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.closed_notify.notify_waiters();
        let _ = self.cancel_tx.take();
    }
}

impl PluginAsyncTcpStream {
    pub fn spawn(mut inner: Box<dyn PluginTransportStream>) -> Self {
        let (client_io, bridge_io) = tokio::io::duplex(65_536);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let (in_tx, mut in_rx) = mpsc::channel::<io::Result<Vec<u8>>>(64);
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        let closed = Arc::new(AtomicBool::new(false));
        let closed_notify = Arc::new(Notify::new());
        let closed_rd = Arc::clone(&closed);
        let closed_worker = Arc::clone(&closed);
        let notify_rd = Arc::clone(&closed_notify);
        let notify_worker = Arc::clone(&closed_notify);

        let readiness = inner
            .readiness_token()
            .and_then(|tok| tok.downcast::<WasmHostReadiness>().ok());

        let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge_io);
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut buf = vec![0u8; 16_384];
            loop {
                match bridge_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if out_tx.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                }
            }
            closed_rd.store(true, Ordering::Release);
            notify_rd.notify_waiters();
        });
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => break,
                    maybe_res = in_rx.recv() => {
                        let Some(res) = maybe_res else { break; };
                        match res {
                            Ok(data) if data.is_empty() => break,
                            Ok(data) => {
                                if bridge_wr.write_all(&data).await.is_err()
                                    || bridge_wr.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            let _ = bridge_wr.shutdown().await;
        });

        tokio::spawn(async move {
            let mut tx_closed = false;
            let mut rx_closed = false;
            let mut pending_out: Option<(Vec<u8>, usize)> = None;
            let mut pending_in: Option<io::Result<Vec<u8>>> = None;
            let mut queued_from_park: Option<Vec<u8>> = None;
            let mut fallback_ms = FALLBACK_BACKOFF_MIN_MS;

            loop {
                if closed_worker.load(Ordering::Acquire) {
                    break;
                }
                let mut did_work = false;
                let mut write_would_block = false;

                if let Some(item) = pending_in.take() {
                    match in_tx.try_send(item) {
                        Ok(()) => did_work = true,
                        Err(mpsc::error::TrySendError::Full(returned)) => {
                            pending_in = Some(returned);
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            rx_closed = true;
                        }
                    }
                }

                while !tx_closed {
                    let (chunk, mut off) = if let Some(pair) = pending_out.take() {
                        pair
                    } else if let Some(c) = queued_from_park.take() {
                        (c, 0usize)
                    } else {
                        match out_rx.try_recv() {
                            Ok(c) => (c, 0usize),
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                tx_closed = true;
                                break;
                            }
                        }
                    };
                    while off < chunk.len() {
                        match inner.send(&chunk[off..]) {
                            Ok(0) => {
                                let _ = in_tx.try_send(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "plugin tcp send returned 0",
                                )));
                                inner.close();
                                return;
                            }
                            Ok(n) => {
                                did_work = true;
                                fallback_ms = FALLBACK_BACKOFF_MIN_MS;
                                off += n;
                            }
                            Err(PluginError::WouldBlock) => {
                                write_would_block = true;
                                pending_out = Some((chunk, off));
                                break;
                            }
                            Err(e) => {
                                let _ = in_tx.try_send(Err(io::Error::other(e.to_string())));
                                inner.close();
                                return;
                            }
                        }
                    }
                    if pending_out.is_some() {
                        break;
                    }
                }

                if closed_worker.load(Ordering::Acquire) {
                    break;
                }

                if !rx_closed && pending_in.is_none() {
                    match inner.recv(16_384) {
                        Ok(data) if !data.is_empty() => {
                            did_work = true;
                            fallback_ms = FALLBACK_BACKOFF_MIN_MS;
                            match in_tx.try_send(Ok(data)) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(returned)) => {
                                    pending_in = Some(returned);
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    rx_closed = true;
                                }
                            }
                        }
                        Ok(_) => {
                            rx_closed = true;
                            let _ = in_tx.try_send(Ok(Vec::new()));
                        }
                        Err(PluginError::WouldBlock) => {}
                        Err(e) => {
                            let msg = e.to_string();
                            if msg.to_ascii_lowercase().contains("eof") {
                                let _ = in_tx.try_send(Ok(Vec::new()));
                            } else {
                                let _ = in_tx.try_send(Err(io::Error::other(msg)));
                            }
                            break;
                        }
                    }
                }

                if tx_closed && rx_closed {
                    break;
                }

                if !did_work {
                    if let Some(item) = pending_in.take() {
                        tokio::select! {
                            _ = notify_worker.notified() => break,
                            res = in_tx.send(item) => {
                                if res.is_err() {
                                    rx_closed = true;
                                }
                                continue;
                            }
                        }
                    }
                    let should_stop = park_for_readiness(
                        readiness.as_deref(),
                        write_would_block || pending_out.is_some(),
                        &mut out_rx,
                        !tx_closed && pending_out.is_none(),
                        &notify_worker,
                        &mut fallback_ms,
                        &mut queued_from_park,
                    )
                    .await;
                    if should_stop {
                        break;
                    }
                }
            }
            inner.close();
        });

        Self {
            io: client_io,
            closed,
            closed_notify,
            cancel_tx: Some(cancel_tx),
        }
    }
}

impl AsyncRead for PluginAsyncTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for PluginAsyncTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Cancel-safe async UDP datagram handle wrapping a [`PluginTransportDatagram`] driven by a
/// single lightweight Tokio task and epoll readiness (zero dedicated OS threads per socket).
pub struct PluginAsyncUdpSocket {
    out_tx: mpsc::Sender<Vec<u8>>,
    in_rx: tokio::sync::Mutex<mpsc::Receiver<Result<Vec<u8>, PluginError>>>,
    closed: Arc<AtomicBool>,
    closed_notify: Arc<Notify>,
}

impl PluginAsyncUdpSocket {
    pub fn new(mut inner: Box<dyn PluginTransportDatagram>) -> Self {
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let (in_tx, in_rx) = mpsc::channel::<Result<Vec<u8>, PluginError>>(64);
        let closed = Arc::new(AtomicBool::new(false));
        let closed_notify = Arc::new(Notify::new());
        let closed_worker = Arc::clone(&closed);
        let notify_worker = Arc::clone(&closed_notify);

        let readiness = inner
            .readiness_token()
            .and_then(|tok| tok.downcast::<WasmHostReadiness>().ok());

        tokio::spawn(async move {
            let mut tx_closed = false;
            let mut rx_closed = false;
            let mut pending_in: Option<Result<Vec<u8>, PluginError>> = None;
            let mut queued_from_park: Option<Vec<u8>> = None;
            let mut fallback_ms = FALLBACK_BACKOFF_MIN_MS;

            loop {
                if closed_worker.load(Ordering::Acquire) {
                    break;
                }
                let mut did_work = false;
                let mut write_would_block = false;

                if let Some(item) = pending_in.take() {
                    match in_tx.try_send(item) {
                        Ok(()) => did_work = true,
                        Err(mpsc::error::TrySendError::Full(returned)) => {
                            pending_in = Some(returned);
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            rx_closed = true;
                        }
                    }
                }
                while !tx_closed {
                    let next = if let Some(d) = queued_from_park.take() {
                        Ok(d)
                    } else {
                        out_rx.try_recv().map_err(|e| match e {
                            mpsc::error::TryRecvError::Empty => true,
                            mpsc::error::TryRecvError::Disconnected => false,
                        })
                    };
                    match next {
                        Ok(dgram) => {
                            did_work = true;
                            fallback_ms = FALLBACK_BACKOFF_MIN_MS;
                            match inner.send_dgram(&dgram) {
                                Ok(_) => {}
                                Err(PluginError::WouldBlock) => {
                                    write_would_block = true;
                                }
                                Err(e) => {
                                    let _ = in_tx.try_send(Err(e));
                                    inner.close();
                                    return;
                                }
                            }
                        }
                        Err(true) => break,
                        Err(false) => {
                            tx_closed = true;
                            break;
                        }
                    }
                }
                if closed_worker.load(Ordering::Acquire) {
                    break;
                }
                if !rx_closed && pending_in.is_none() {
                    match inner.recv_dgram(MAX_HOST_UDP_BYTES) {
                        Ok(pkt) if !pkt.is_empty() => {
                            did_work = true;
                            fallback_ms = FALLBACK_BACKOFF_MIN_MS;
                            match in_tx.try_send(Ok(pkt)) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(returned)) => {
                                    pending_in = Some(returned);
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    rx_closed = true;
                                }
                            }
                        }
                        Ok(_) | Err(PluginError::WouldBlock) => {}
                        Err(e) => {
                            let _ = in_tx.try_send(Err(e));
                            break;
                        }
                    }
                }
                if tx_closed && rx_closed {
                    break;
                }
                if !did_work {
                    if let Some(item) = pending_in.take() {
                        tokio::select! {
                            _ = notify_worker.notified() => break,
                            res = in_tx.send(item) => {
                                if res.is_err() {
                                    rx_closed = true;
                                }
                                continue;
                            }
                        }
                    }
                    let should_stop = park_for_readiness(
                        readiness.as_deref(),
                        write_would_block,
                        &mut out_rx,
                        !tx_closed,
                        &notify_worker,
                        &mut fallback_ms,
                        &mut queued_from_park,
                    )
                    .await;
                    if should_stop {
                        break;
                    }
                }
            }
            inner.close();
        });

        Self {
            out_tx,
            in_rx: tokio::sync::Mutex::new(in_rx),
            closed,
            closed_notify,
        }
    }

    pub async fn send(&self, data: Vec<u8>) -> Result<usize, PluginError> {
        let len = data.len();
        if self.closed.load(Ordering::Acquire) {
            return Err(PluginError::Io("plugin udp socket closed".to_string()));
        }
        self.out_tx
            .send(data)
            .await
            .map_err(|_| PluginError::Io("plugin udp socket closed".to_string()))?;
        Ok(len)
    }

    pub async fn recv(&self, max_len: usize) -> Result<Vec<u8>, PluginError> {
        let mut rx = self.in_rx.lock().await;
        let Some(res) = rx.recv().await else {
            return Ok(Vec::new());
        };
        let mut pkt = res?;
        if pkt.len() > max_len {
            pkt.truncate(max_len);
        }
        Ok(pkt)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.closed_notify.notify_waiters();
    }
}

impl Drop for PluginAsyncUdpSocket {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.closed_notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct MockStream {
        buf: VecDeque<u8>,
        send_eof_after: Option<usize>,
        closed: Arc<AtomicBool>,
    }

    impl PluginTransportStream for MockStream {
        fn send(&mut self, data: &[u8]) -> Result<usize, PluginError> {
            self.buf.extend(data);
            Ok(data.len())
        }

        fn recv(&mut self, max_len: usize) -> Result<Vec<u8>, PluginError> {
            if self.buf.is_empty() {
                return if self.send_eof_after == Some(0) {
                    Ok(Vec::new())
                } else {
                    Err(PluginError::WouldBlock)
                };
            }
            let take = max_len.min(self.buf.len());
            let out: Vec<u8> = self.buf.drain(..take).collect();
            if let Some(rem) = self.send_eof_after.as_mut() {
                *rem = rem.saturating_sub(out.len());
            }
            Ok(out)
        }

        fn close(&mut self) {
            self.closed.store(true, Ordering::Release);
        }
    }

    struct MockUdp {
        q: VecDeque<Vec<u8>>,
        closed: Arc<AtomicBool>,
    }

    impl PluginTransportDatagram for MockUdp {
        fn send_dgram(&mut self, data: &[u8]) -> Result<usize, PluginError> {
            self.q.push_back(data.to_vec());
            Ok(data.len())
        }

        fn recv_dgram(&mut self, max_len: usize) -> Result<Vec<u8>, PluginError> {
            let Some(mut pkt) = self.q.pop_front() else {
                return Err(PluginError::WouldBlock);
            };
            pkt.truncate(max_len);
            Ok(pkt)
        }

        fn close(&mut self) {
            self.closed.store(true, Ordering::Release);
        }
    }

    #[tokio::test]
    async fn tcp_bridge_echoes_immediately_handles_eof_and_closes_on_drop() {
        let closed = Arc::new(AtomicBool::new(false));
        let mut s = PluginAsyncTcpStream::spawn(Box::new(MockStream {
            buf: VecDeque::new(),
            send_eof_after: Some(5),
            closed: Arc::clone(&closed),
        }));
        let started = tokio::time::Instant::now();
        assert!(s.write_all(b"hello").await.is_ok());
        let mut out = [0u8; 5];
        assert!(s.read_exact(&mut out).await.is_ok());
        assert_eq!(&out, b"hello");
        assert!(started.elapsed() < Duration::from_millis(50));
        let mut eof_buf = [0u8; 4];
        assert!(matches!(s.read(&mut eof_buf).await, Ok(0)));
        drop(s);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(closed.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn udp_bridge_echoes_and_closes_cleanly() {
        let closed = Arc::new(AtomicBool::new(false));
        let u = PluginAsyncUdpSocket::new(Box::new(MockUdp {
            q: VecDeque::new(),
            closed: Arc::clone(&closed),
        }));
        assert!(matches!(u.send(b"ping".to_vec()).await, Ok(4)));
        let got = tokio::time::timeout(Duration::from_millis(200), u.recv(64)).await;
        assert!(matches!(got, Ok(Ok(ref b)) if b == b"ping"));
        u.close();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(closed.load(Ordering::Acquire));
    }
}
