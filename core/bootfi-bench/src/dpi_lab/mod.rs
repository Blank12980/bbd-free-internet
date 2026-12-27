mod behavioral;
mod dataset_export;
mod ir_lab;
mod metrics_export;
mod signature;

#[cfg(test)]
mod tests;

pub use behavioral::{
    run_behavioral_dpi_xhttp_trial, run_three_lock_gauntlet, run_xdrive_loopback_scorecard,
};
pub use dataset_export::export_dpi_lab_dataset_jsonl;
pub use ir_lab::{run_ir_lab_episode, run_signature_dpi_ir_trial};
pub use metrics_export::{
    export_lab_packets_to_pcap, export_telemetry_v2_jsonl, mean_popcount, ml_surrogate_auc,
    run_plugin_packet_filter_lab_trial, run_strict_whitelist_scorecard, shannon_entropy,
    verify_behavioral_burst_pacer, LossyUdpPipe,
};
pub use signature::{
    build_lab_client_hello, run_signature_dpi_trial, DpiProfile, TransportScorecard,
};
