//! Loopback E2E verification for the synthetic TSPU-in-a-box DPI lab profiles.

use bootfi_bench::dpi_lab::{
    mean_popcount, ml_surrogate_auc, run_behavioral_dpi_xhttp_trial, run_signature_dpi_trial,
    run_strict_whitelist_scorecard, run_three_lock_gauntlet, run_xdrive_loopback_scorecard,
    shannon_entropy, verify_behavioral_burst_pacer, LossyUdpPipe,
};
use bootfi_transport::DesyncStrategy;

#[tokio::test]
async fn signature_dpi_blocks_unsplit_and_passes_turn3_strategies() {
    let blocked = run_signature_dpi_trial("blocked.example", None).await;
    assert!(!blocked.unlocked, "unsplit ClientHello must be blocked");

    for strat in [
        DesyncStrategy::EarlyTwoOob,
        DesyncStrategy::TlsRecMicro8,
        DesyncStrategy::TlsRecRandMicro,
        DesyncStrategy::TlsRecSniSplitHold,
        DesyncStrategy::StmsTinySplit,
    ] {
        let card = run_signature_dpi_trial("blocked.example", Some(strat)).await;
        assert!(
            card.unlocked,
            "expected {strat:?} to unlock SignatureDpi, got: {card:?}"
        );
        assert!(card.wire_overhead_ratio >= 1.0);
        assert!(card.goodput_bps > 0);
    }
}

#[tokio::test]
async fn behavioral_dpi_stalls_oversized_post_and_passes_stms_xhttp() {
    assert!(verify_behavioral_burst_pacer("chatgpt.com"));

    let oversized = run_behavioral_dpi_xhttp_trial(32_768, 24_576).await;
    assert!(
        !oversized.unlocked,
        "oversized 32 KiB POST chunk must trigger BehavioralDpi 16 KiB stall"
    );

    let stms = run_behavioral_dpi_xhttp_trial(12_288, 28_672).await;
    assert!(
        stms.unlocked,
        "expected STMS 12 KiB XHTTP to unlock: {stms:?}"
    );
    assert!(stms.wire_overhead_ratio >= 1.0);
    assert!(stms.goodput_bps > 0);
}

#[tokio::test]
async fn three_lock_gauntlet_requires_all_three_layers_stacked() {
    let fail_l1 = run_three_lock_gauntlet(false, true, true).await;
    assert!(!fail_l1.all_layers_unlocked);
    assert_eq!(fail_l1.detail, "l1_whitelist_blocked_direct");

    let fail_l2 = run_three_lock_gauntlet(true, false, true).await;
    assert!(!fail_l2.all_layers_unlocked);
    assert_eq!(fail_l2.detail, "l2_outer_tspu_blocked_relay");

    let fail_l3 = run_three_lock_gauntlet(true, true, false).await;
    assert!(!fail_l3.all_layers_unlocked);
    assert_eq!(fail_l3.detail, "l3_target_site_geo_blocked");

    let unlocked = run_three_lock_gauntlet(true, true, true).await;
    assert!(unlocked.unlocked && unlocked.all_layers_unlocked);
    assert_eq!(unlocked.detail, "all_three_layers_unlocked");
}

#[tokio::test]
async fn xdrive_loopback_scorecard_reports_wrap_around_overhead() {
    let card = run_xdrive_loopback_scorecard(3, 1024, 4500).await;
    assert!(
        card.unlocked,
        "expected XDRIVE loopback scorecard ok: {card:?}"
    );
    assert!(card.wire_overhead_ratio > 1.0);
    assert!(card.goodput_bps > 0);
}

#[tokio::test]
async fn strict_whitelist_lossy_pipe_and_stealth_metrics() {
    let blocked = run_strict_whitelist_scorecard(false).await;
    assert!(!blocked.unlocked);
    let allowed = run_strict_whitelist_scorecard(true).await;
    assert!(allowed.unlocked && allowed.all_layers_unlocked);

    let mut pipe = LossyUdpPipe::new(20, 3);
    let mut delivered = Vec::new();
    for i in 0u8..30 {
        delivered.extend(pipe.push(vec![i]));
    }
    delivered.extend(pipe.flush());
    assert!(
        delivered.len() >= 18 && delivered.len() < 30,
        "expected deterministic ~20% loss, got {} / 30",
        delivered.len()
    );

    let uniform: Vec<u8> = (0..=255u8).collect();
    assert!((shannon_entropy(&uniform) - 8.0).abs() < 1e-6);
    assert!((mean_popcount(&uniform) - 4.0).abs() < 1e-6);

    let zero_buf = vec![0u8; 64];
    assert_eq!(shannon_entropy(&zero_buf), 0.0);
    assert_eq!(mean_popcount(&zero_buf), 0.0);

    let identical_auc = ml_surrogate_auc(&[4.0, 4.1, 3.9], &[4.0, 4.1, 3.9]);
    assert!((identical_auc - 0.5).abs() < 1e-6);
    let separated_auc = ml_surrogate_auc(&[7.9, 8.0], &[3.0, 3.2]);
    assert!((separated_auc - 1.0).abs() < 1e-6);
}
