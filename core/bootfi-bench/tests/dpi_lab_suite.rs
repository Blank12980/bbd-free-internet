//! Loopback E2E verification for the synthetic TSPU-in-a-box DPI lab profiles.

use bootfi_bench::dpi_lab::{
    run_behavioral_dpi_xhttp_trial, run_signature_dpi_trial, run_three_lock_gauntlet,
    run_xdrive_loopback_scorecard, verify_behavioral_burst_pacer,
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
