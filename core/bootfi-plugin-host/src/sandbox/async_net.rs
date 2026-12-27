use super::host_state::MAX_HOST_UDP_BYTES;
use bootfi_plugin_api::{PluginError, PluginTransportDatagram, PluginTransportStream};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};

/// Non-blocking async TCP duplex bridge wrapping any blocking [`PluginTransportStream`] over a
/// `tokio::io::DuplexStream` + dedicated `tokio::task::spawn_blocking` task so Tokio workers are
/// never blocked and backpressure always wakes callers properly.
pub struct PluginAsyncTcpStream {
    io: tokio::io::DuplexStream,
    closed: Arc<AtomicBool>,
    cancel_tx: Option<oneshot::Sender<()>>,
}

impl Drop for PluginAsyncTcpStream {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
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
        let closed_rd = Arc::clone(&closed);
        let closed_worker = Arc::clone(&closed);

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
                                if bridge_wr.write_all(&data).await.is_err() {
                                    break;
                                }
                                if bridge_wr.flush().await.is_err() {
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

        tokio::task::spawn_blocking(move || {
            let mut tx_closed = false;
            let mut rx_closed = false;
            let mut pending_out: Option<(Vec<u8>, usize)> = None;
            let mut pending_in: Option<io::Result<Vec<u8>>> = None;

            loop {
                if closed_worker.load(Ordering::Acquire) {
                    break;
                }
                let mut did_work = false;

                // Drain any pending inbound item without blocking outbound writes.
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

                // Pump outbound writes, preserving partial/WouldBlock progress.
                while !tx_closed {
                    let (chunk, mut off) = if let Some(pair) = pending_out.take() {
                        pair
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
                                off += n;
                            }
                            Err(PluginError::WouldBlock) => {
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

                // Poll inbound only when there is no backpressured pending item.
                if !rx_closed && pending_in.is_none() {
                    match inner.recv(16_384) {
                        Ok(data) if !data.is_empty() => {
                            did_work = true;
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
                            // Empty Ok(Vec) is unambiguous real TCP EOF under ABI v1.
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
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            inner.close();
        });
        Self {
            io: client_io,
            closed,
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

/// Cancel-safe async UDP datagram handle wrapping a blocking [`PluginTransportDatagram`].
/// Uses a dedicated blocking worker with bounded channels so `recv()` is cancel-safe inside
/// `tokio::select!` and `send()` never contends with a blocking read timeout.
pub struct PluginAsyncUdpSocket {
    out_tx: mpsc::Sender<Vec<u8>>,
    in_rx: tokio::sync::Mutex<mpsc::Receiver<Result<Vec<u8>, PluginError>>>,
    closed: Arc<AtomicBool>,
}

impl PluginAsyncUdpSocket {
    pub fn new(mut inner: Box<dyn PluginTransportDatagram>) -> Self {
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let (in_tx, in_rx) = mpsc::channel::<Result<Vec<u8>, PluginError>>(64);
        let closed = Arc::new(AtomicBool::new(false));
        let closed_worker = Arc::clone(&closed);

        tokio::task::spawn_blocking(move || {
            let mut tx_closed = false;
            let mut rx_closed = false;
            let mut pending_in: Option<Result<Vec<u8>, PluginError>> = None;
            loop {
                if closed_worker.load(Ordering::Acquire) {
                    break;
                }
                let mut did_work = false;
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
                    match out_rx.try_recv() {
                        Ok(dgram) => {
                            did_work = true;
                            match inner.send_dgram(&dgram) {
                                Ok(_) | Err(PluginError::WouldBlock) => {}
                                Err(e) => {
                                    let _ = in_tx.try_send(Err(e));
                                    inner.close();
                                    return;
                                }
                            }
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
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
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            inner.close();
        });

        Self {
            out_tx,
            in_rx: tokio::sync::Mutex::new(in_rx),
            closed,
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
    }
}

impl Drop for PluginAsyncUdpSocket {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}
