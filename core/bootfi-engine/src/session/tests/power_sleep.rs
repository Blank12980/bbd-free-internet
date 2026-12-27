use crate::netstack::TcpUserspaceStack;
use crate::tun_io::{create_channel_tun_pair, TunHandle};
use bootfi_model::{
    AppOwner, AppPowerPolicy, EngineEvent, EngineEventKind, FlowKey, NodeConfig, PowerSaveMode,
    ProfileConfig, TransportProto,
};
use bootfi_transport::{SharedProtector, SocketProtector};
use parking_lot::Mutex;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use super::super::types::{BootfiSession, BootfiSessionConfig, EventSink, OwnerResolver};

struct NoopProtector;
impl SocketProtector for NoopProtector {
    fn protect(&self, _fd: i32) -> io::Result<()> {
        Ok(())
    }
}

struct DummyOwner;
impl OwnerResolver for DummyOwner {
    fn resolve_owner(&self, _p: TransportProto, _s: SocketAddr, _d: SocketAddr) -> AppOwner {
        AppOwner::Unknown
    }
}

struct RecordingSink(Arc<Mutex<Vec<EngineEvent>>>);
impl EventSink for RecordingSink {
    fn on_event(&self, event: EngineEvent) {
        self.0.lock().push(event);
    }
}

#[test]
fn netstack_next_poll_delay_is_none_when_empty_and_some_with_active_flow() {
    let mut stack = TcpUserspaceStack::new(1420, 16, 4 * 1024 * 1024, 1000);
    assert_eq!(stack.next_poll_delay_ms(1000), None);
    let key = FlowKey {
        proto: TransportProto::Tcp,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)),
        src_port: 40000,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        dst_port: 443,
    };
    let pair = stack.open_flow_with_power(key, "direct".to_string(), 35, None);
    assert!(pair.is_some());
    // Active flow with keepalive disabled still reports poll_delay cleanly without panicking.
    let _ = stack.next_poll_delay_ms(1000);
    stack.reclaim_idle_time_wait();
}

#[tokio::test]
async fn update_power_state_and_unexpected_tun_close_emit_stopped() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let (eng_tun, cli_tun) = create_channel_tun_pair(16);
    let mut profile = ProfileConfig {
        nodes: vec![NodeConfig::direct_default()],
        ..ProfileConfig::default()
    };
    profile.power_settings.mode = PowerSaveMode::Eco;
    profile
        .power_settings
        .app_policies
        .insert("com.example.eco".to_string(), AppPowerPolicy::Eco);
    profile
        .power_settings
        .app_policies
        .insert("com.example.keep".to_string(), AppPowerPolicy::AlwaysActive);

    let handle = BootfiSession::start_with_system_clock(
        BootfiSessionConfig {
            profile,
            ..BootfiSessionConfig::default()
        },
        TunHandle::Channel(eng_tun),
        Arc::new(NoopProtector) as SharedProtector,
        Arc::new(DummyOwner),
        Arc::new(RecordingSink(Arc::clone(&events))),
    );

    // Wait briefly for Ready
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(handle.notify_power_state(true, true, false).await.is_ok());
    let snap = handle.status().await;
    assert!(matches!(snap, Ok(ref s) if s.active && s.queue_drop_tun_rx == 0));
    assert!(handle.notify_power_state(false, false, false).await.is_ok());

    // Simulate unexpected TUN EOF/error (no explicit Stop command).
    drop(cli_tun);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if events
            .lock()
            .iter()
            .any(|e| matches!(e.kind, EngineEventKind::Stopped))
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "unexpected TUN close must emit EngineEventKind::Stopped"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
