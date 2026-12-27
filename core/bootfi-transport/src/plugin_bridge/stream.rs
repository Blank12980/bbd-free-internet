//! Bridge connecting `bootfi-plugin-host` sandboxes with BootFI's protected sockets,
//! DoH resolver, async streaming traits, and subscription parser.

use crate::error::TransportError;
use bootfi_model::PluginAttachmentConfig;
use bootfi_plugin_api::{
    PluginError, PluginParsedNode, PluginSubscriptionParseRequest, StreamMeta,
};
use bootfi_plugin_host::PluginRegistry;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::net_bridge::*;

pub(super) type PluginTransformJoin = tokio::task::JoinHandle<Result<Vec<u8>, PluginError>>;

/// Async stream wrapper applying a `StreamTransform` plugin to outbound and inbound bytes.
/// Runs `transform_outbound` and `transform_inbound` on `tokio::task::spawn_blocking` so Tokio
/// worker threads are never blocked by WASM execution.
pub struct PluginObfsStream<S> {
    inner: S,
    transform: Option<Arc<std::sync::Mutex<Box<dyn bootfi_plugin_api::PluginStreamInstance>>>>,
    pending_in: Option<PluginTransformJoin>,
    pending_out: Option<(usize, PluginTransformJoin)>,
    read_plain_buf: VecDeque<u8>,
    write_wire_buf: Vec<u8>,
    write_wire_pos: usize,
}

impl<S> PluginObfsStream<S> {
    pub fn open_with_registry(
        inner: S,
        registry: &PluginRegistry,
        attachments: &[PluginAttachmentConfig],
        meta: &StreamMeta,
    ) -> Result<Option<Self>, TransportError> {
        let bound = registry.plugins_for_hook(
            bootfi_plugin_api::PluginHookKind::StreamTransform,
            attachments,
            meta.host.as_deref(),
            meta.node_id.as_deref(),
        );
        let Some(first) = bound.into_iter().next() else {
            return Ok(None);
        };
        let inst = first.plugin.open_stream(meta).map_err(map_plugin_err)?;
        Ok(Some(Self::new(inner, inst)))
    }

    pub fn new(inner: S, transform: Box<dyn bootfi_plugin_api::PluginStreamInstance>) -> Self {
        Self {
            inner,
            transform: Some(Arc::new(std::sync::Mutex::new(transform))),
            pending_in: None,
            pending_out: None,
            read_plain_buf: VecDeque::new(),
            write_wire_buf: Vec::new(),
            write_wire_pos: 0,
        }
    }

    pub(super) fn flush_wire_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_wire_pos < self.write_wire_buf.len() {
            match Pin::new(&mut self.inner)
                .poll_write(cx, &self.write_wire_buf[self.write_wire_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "plugin obfs stream closed during write",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_wire_pos += n,
            }
        }
        self.write_wire_buf.clear();
        self.write_wire_pos = 0;
        Poll::Ready(Ok(()))
    }

    pub(super) fn poll_pending_out(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<usize>>> {
        let Some((_, ref mut handle)) = self.pending_out else {
            return Poll::Ready(Ok(None));
        };
        match Pin::new(handle).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(joined) => {
                let (orig_len, _) = match self.pending_out.take() {
                    Some(v) => v,
                    None => return Poll::Ready(Ok(None)),
                };
                let encoded = joined
                    .map_err(|e| io::Error::other(format!("plugin transform join: {e}")))?
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                self.write_wire_buf = encoded;
                self.write_wire_pos = 0;
                Poll::Ready(Ok(Some(orig_len)))
            }
        }
    }
}

impl<S> AsyncRead for PluginObfsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending_out.is_none() && self.write_wire_pos < self.write_wire_buf.len() {
            if let Poll::Ready(Err(e)) = self.flush_wire_buf(cx) {
                return Poll::Ready(Err(e));
            }
        }
        if !self.read_plain_buf.is_empty() {
            let take = buf.remaining().min(self.read_plain_buf.len());
            let (head, tail) = self.read_plain_buf.as_slices();
            let first = take.min(head.len());
            buf.put_slice(&head[..first]);
            if first < take {
                buf.put_slice(&tail[..take - first]);
            }
            self.read_plain_buf.drain(..take);
            return Poll::Ready(Ok(()));
        }

        loop {
            if let Some(ref mut handle) = self.pending_in {
                match Pin::new(handle).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(joined) => {
                        self.pending_in = None;
                        let decoded = joined
                            .map_err(|e| io::Error::other(format!("plugin transform join: {e}")))?
                            .map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                            })?;
                        if decoded.is_empty() {
                            continue;
                        }
                        let take = buf.remaining().min(decoded.len());
                        buf.put_slice(&decoded[..take]);
                        if take < decoded.len() {
                            self.read_plain_buf.extend(&decoded[take..]);
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
            }

            let mut raw = [0u8; 8192];
            let mut raw_buf = ReadBuf::new(&mut raw);
            match Pin::new(&mut self.inner).poll_read(cx, &mut raw_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = raw_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    let Some(tr) = self.transform.as_ref().map(Arc::clone) else {
                        let take = buf.remaining().min(filled.len());
                        buf.put_slice(&filled[..take]);
                        if take < filled.len() {
                            self.read_plain_buf.extend(&filled[take..]);
                        }
                        return Poll::Ready(Ok(()));
                    };
                    let input = filled.to_vec();
                    let handle = tokio::task::spawn_blocking(move || {
                        let mut guard = tr.lock().unwrap_or_else(|e| e.into_inner());
                        guard.transform_inbound(&input)
                    });
                    self.pending_in = Some(handle);
                }
            }
        }
    }
}

impl<S> AsyncWrite for PluginObfsStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pending_out.is_some() {
            return match self.poll_pending_out(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Ready(Ok(Some(orig_len))) => {
                    let reported = orig_len.min(buf.len());
                    match self.flush_wire_buf(cx) {
                        Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(reported)),
                        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    }
                }
                Poll::Ready(Ok(None)) => Poll::Ready(Ok(0)),
            };
        }
        if self.write_wire_pos < self.write_wire_buf.len() {
            match self.flush_wire_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Leave headroom below `MAX_HOST_UDP_BYTES = 65_535` for framing/padding expansion.
        let take = buf.len().min(16_384);
        let Some(tr) = self.transform.as_ref().map(Arc::clone) else {
            self.write_wire_buf = buf[..take].to_vec();
            self.write_wire_pos = 0;
            return match self.flush_wire_buf(cx) {
                Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(take)),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            };
        };
        let input = buf[..take].to_vec();
        let mut handle = tokio::task::spawn_blocking(move || {
            let mut guard = tr.lock().unwrap_or_else(|e| e.into_inner());
            guard.transform_outbound(&input)
        });
        match Pin::new(&mut handle).poll(cx) {
            Poll::Pending => {
                self.pending_out = Some((take, handle));
                // Return Ready(take) only after transform completes so backpressure & errors surface.
                Poll::Pending
            }
            Poll::Ready(joined) => {
                let encoded = joined
                    .map_err(|e| io::Error::other(format!("plugin transform join: {e}")))?
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                self.write_wire_buf = encoded;
                self.write_wire_pos = 0;
                match self.flush_wire_buf(cx) {
                    Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(take)),
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_out.is_some() {
            match self.poll_pending_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        match self.flush_wire_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_out.is_some() {
            match self.poll_pending_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        match self.flush_wire_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Runs registered `SubscriptionParser` plugins to extract proxy URIs and structured nodes.
pub async fn parse_subscription_with_plugins(
    registry: Arc<PluginRegistry>,
    attachments: Vec<PluginAttachmentConfig>,
    raw_content: String,
    source_url: Option<String>,
    max_entries: usize,
) -> (Vec<String>, Vec<PluginParsedNode>, Vec<String>) {
    let req = PluginSubscriptionParseRequest {
        raw_content,
        source_url,
        max_entries: max_entries.clamp(1, 512) as u32,
        config_json: String::new(),
    };
    let resp = registry.invoke_subscription_parse(attachments, req).await;
    (resp.uris, resp.nodes, resp.warnings)
}
