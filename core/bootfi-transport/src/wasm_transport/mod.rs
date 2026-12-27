mod connect;
mod stream;
mod verify;
mod water_exec;
mod water_host;

#[cfg(test)]
mod tests;

pub use connect::{
    connect_wasm_transport_with_arc, connect_wasm_transport_with_options, probe_wasm_transport,
    WasmTransportConnectReq,
};
pub use stream::{WasmStreamTransform, WasmTransportStream};
pub use verify::{
    verify_signed_wasm_bytes, verify_signed_wasm_module, VerifiedWasmModule, WasmObfsFilter,
};
pub use water_exec::execute_water_v1_exchange;
pub use water_host::parse_and_validate_water_upstream;

pub(super) const SCRATCH_IN_PTR: usize = 0;
pub(super) const SCRATCH_IN_CAP: usize = 32_768;
pub(super) const SCRATCH_OUT_PTR: usize = SCRATCH_IN_PTR + SCRATCH_IN_CAP;
pub(super) const SCRATCH_OUT_CAP: usize = 32_768;
pub(super) const MIN_LINEAR_MEMORY_BYTES: usize = SCRATCH_OUT_PTR + SCRATCH_OUT_CAP;

pub(super) struct WasmHostState {
    pub(super) limits: wasmi::StoreLimits,
}
