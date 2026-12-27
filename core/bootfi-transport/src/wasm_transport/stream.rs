use super::{
    WasmHostState, MIN_LINEAR_MEMORY_BYTES, SCRATCH_IN_CAP, SCRATCH_IN_PTR, SCRATCH_OUT_CAP,
    SCRATCH_OUT_PTR,
};

use crate::error::TransportError;
use std::collections::VecDeque;
use std::future::Future;
use std::io::{self};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use wasmi::{
    Config as WasmConfig, Engine, Linker, Memory, Module, Store, StoreLimitsBuilder, TypedFunc,
};

use super::verify::*;

/// Sandboxed `wasmi` transformer instance with zero host syscalls, fuel metering, and memory caps.
pub struct WasmStreamTransform {
    store: Store<WasmHostState>,
    memory: Memory,
    outbound_fn: Option<TypedFunc<(i32, i32, i32, i32), i32>>,
    inbound_fn: Option<TypedFunc<(i32, i32, i32, i32), i32>>,
    fuel_per_call: u64,
}

impl WasmStreamTransform {
    pub fn instantiate(
        verified: &VerifiedWasmModule,
        max_memory_bytes: u32,
        fuel_per_call: u64,
    ) -> Result<Self, TransportError> {
        let mem_limit =
            (max_memory_bytes as usize).clamp(MIN_LINEAR_MEMORY_BYTES, 16 * 1024 * 1024);
        let fuel = fuel_per_call.clamp(10_000, 50_000_000);

        let mut wasm_cfg = WasmConfig::default();
        wasm_cfg.consume_fuel(true);
        wasm_cfg.wasm_multi_memory(false);
        let engine = Engine::new(&wasm_cfg);
        let module = Module::new(&engine, &verified.wasm_bytes)
            .map_err(|e| TransportError::InvalidConfig(format!("WASM compile failed: {e}")))?;

        // Refuse any module requesting host imports (zero-syscall sandbox).
        if module.imports().next().is_some() {
            return Err(TransportError::Auth(
                "WASM transport modules must not declare host imports".to_string(),
            ));
        }

        let limits = StoreLimitsBuilder::new()
            .memory_size(mem_limit)
            .memories(1)
            .tables(2)
            .table_elements(4096)
            .instances(1)
            .build();
        let mut store = Store::new(&engine, WasmHostState { limits });
        store.limiter(|state| &mut state.limits);
        store
            .set_fuel(fuel)
            .map_err(|e| TransportError::Protocol(format!("WASM set_fuel failed: {e}")))?;

        let linker: Linker<WasmHostState> = Linker::new(&engine);
        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|e| TransportError::InvalidConfig(format!("WASM instantiate failed: {e}")))?
            .start(&mut store)
            .map_err(|e| TransportError::Protocol(format!("WASM start trapped: {e}")))?;

        let memory = instance.get_memory(&store, "memory").ok_or_else(|| {
            TransportError::InvalidConfig("WASM module must export 'memory'".to_string())
        })?;
        if memory.data_size(&store) < MIN_LINEAR_MEMORY_BYTES {
            return Err(TransportError::InvalidConfig(format!(
                "WASM linear memory must be at least {MIN_LINEAR_MEMORY_BYTES} bytes (2 pages)"
            )));
        }

        if let Ok(init_fn) = instance.get_typed_func::<(), i32>(&store, "water_init") {
            let rc = init_fn
                .call(&mut store, ())
                .map_err(|e| TransportError::Protocol(format!("WASM water_init trapped: {e}")))?;
            if rc != 0 {
                return Err(TransportError::Protocol(format!(
                    "WASM water_init returned non-zero status {rc}"
                )));
            }
        }

        let outbound_fn = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&store, "water_transform_outbound")
            .ok();
        let inbound_fn = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&store, "water_transform_inbound")
            .ok();

        Ok(Self {
            store,
            memory,
            outbound_fn,
            inbound_fn,
            fuel_per_call: fuel,
        })
    }

    pub(super) fn run_transform(
        &mut self,
        is_outbound: bool,
        input: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        let Some(func) = (if is_outbound {
            self.outbound_fn
        } else {
            self.inbound_fn
        }) else {
            return Ok(input.to_vec());
        };

        let mut out = Vec::with_capacity(input.len());
        for chunk in input.chunks(SCRATCH_IN_CAP) {
            self.store
                .set_fuel(self.fuel_per_call)
                .map_err(|e| TransportError::Protocol(format!("WASM set_fuel failed: {e}")))?;
            self.memory
                .write(&mut self.store, SCRATCH_IN_PTR, chunk)
                .map_err(|e| TransportError::Protocol(format!("WASM memory write failed: {e}")))?;
            let written = func
                .call(
                    &mut self.store,
                    (
                        SCRATCH_IN_PTR as i32,
                        chunk.len() as i32,
                        SCRATCH_OUT_PTR as i32,
                        SCRATCH_OUT_CAP as i32,
                    ),
                )
                .map_err(|e| TransportError::Protocol(format!("WASM transform trapped: {e}")))?;
            if written < 0 || (written as usize) > SCRATCH_OUT_CAP {
                return Err(TransportError::Protocol(format!(
                    "WASM transform returned invalid length {written}"
                )));
            }
            let mut slice = vec![0u8; written as usize];
            self.memory
                .read(&self.store, SCRATCH_OUT_PTR, &mut slice)
                .map_err(|e| TransportError::Protocol(format!("WASM memory read failed: {e}")))?;
            out.extend_from_slice(&slice);
        }
        Ok(out)
    }

    pub fn transform_outbound(&mut self, input: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.run_transform(true, input)
    }

    pub fn transform_inbound(&mut self, input: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.run_transform(false, input)
    }
}

pub(super) type WasmTransformJoin = tokio::task::JoinHandle<Result<Vec<u8>, TransportError>>;

/// Async stream adapter over a sandboxed `wasmi` ByteFilter transform.
/// Runs `transform_outbound` and `transform_inbound` on `tokio::task::spawn_blocking` so Tokio
/// worker threads are never blocked by WASM fuel execution.
/// (Acts as a passthrough wrapper when backed by a `WaterV1` exchange bridge.)
pub struct WasmTransportStream<S> {
    inner: S,
    transform: Option<Arc<Mutex<WasmStreamTransform>>>,
    pending_in: Option<WasmTransformJoin>,
    pending_out: Option<(usize, WasmTransformJoin)>,
    read_plain_buf: VecDeque<u8>,
    write_wire_buf: Vec<u8>,
    write_wire_pos: usize,
}

impl<S> WasmTransportStream<S> {
    pub fn new(inner: S, transform: WasmStreamTransform) -> Self {
        Self {
            inner,
            transform: Some(Arc::new(Mutex::new(transform))),
            pending_in: None,
            pending_out: None,
            read_plain_buf: VecDeque::new(),
            write_wire_buf: Vec::new(),
            write_wire_pos: 0,
        }
    }

    pub fn passthrough(inner: S) -> Self {
        Self {
            inner,
            transform: None,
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
                        "WASM transport closed during write",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_wire_pos += n;
                }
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
                    .map_err(|e| io::Error::other(format!("WASM transform join: {e}")))?
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                self.write_wire_buf = encoded;
                self.write_wire_pos = 0;
                Poll::Ready(Ok(Some(orig_len)))
            }
        }
    }
}

impl<S> AsyncRead for WasmTransportStream<S>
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
                            .map_err(|e| io::Error::other(format!("WASM transform join: {e}")))?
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
                        tr.lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .transform_inbound(&input)
                    });
                    self.pending_in = Some(handle);
                }
            }
        }
    }
}

impl<S> AsyncWrite for WasmTransportStream<S>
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
        let take = buf.len().min(SCRATCH_IN_CAP);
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
            tr.lock()
                .unwrap_or_else(|e| e.into_inner())
                .transform_outbound(&input)
        });
        match Pin::new(&mut handle).poll(cx) {
            Poll::Pending => {
                self.pending_out = Some((take, handle));
                Poll::Pending
            }
            Poll::Ready(joined) => {
                let encoded = joined
                    .map_err(|e| io::Error::other(format!("WASM transform join: {e}")))?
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
