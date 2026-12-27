use bootfi_model::LocalCompatProfile;
use std::collections::VecDeque;
use std::time::Duration;

use super::sni_inspect::*;
use super::strategy::*;
use super::stream::{DesyncChunk, FakePayloadKind};
use super::tls_split::*;

pub(super) fn push_oob_chunk(
    q: &mut VecDeque<DesyncChunk>,
    data: &[u8],
    ttl: Option<u32>,
    pause: Duration,
) {
    let mut with_oob = Vec::with_capacity(data.len() + 1);
    with_oob.extend_from_slice(data);
    with_oob.push(b'a');
    q.push_back(DesyncChunk {
        data: with_oob,
        ttl,
        use_oob: true,
        use_fake_tls_ttl: None,
        pause_after: pause,
    });
}

pub(super) fn try_build_advanced_desync_chunks(
    payload: &[u8],
    profile: &LocalCompatProfile,
    strategy: DesyncStrategy,
    fallback_pos: usize,
    _extra_delay: Duration,
    step_delay: Duration,
    chunks: &mut VecDeque<DesyncChunk>,
) -> bool {
    let push_oob = push_oob_chunk;
    match strategy {
        DesyncStrategy::EarlyTwo
        | DesyncStrategy::EarlyFour
        | DesyncStrategy::EarlyName
        | DesyncStrategy::EarlyTwoPaced
        | DesyncStrategy::EarlyFourPaced
        | DesyncStrategy::EarlyNamePaced => {
            if profile.tls_record_split {
                if let Some((records, paced)) = early_records(payload, strategy) {
                    let count = records.len();
                    for (index, data) in records.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: if paced && index + 1 < count {
                                step_delay
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return true;
                }
            }
        }
        DesyncStrategy::EarlyTwoOob | DesyncStrategy::DisorderEarlyTwoOob => {
            if profile.tls_record_split {
                if let Some((records, _)) = early_records(payload, strategy) {
                    let count = records.len();
                    let disorder = strategy == DesyncStrategy::DisorderEarlyTwoOob;
                    for (index, data) in records.into_iter().enumerate() {
                        let pause = if index + 1 < count {
                            step_delay
                        } else {
                            Duration::ZERO
                        };
                        if index == 0 {
                            push_oob(&mut *chunks, &data, disorder.then_some(1), pause);
                        } else {
                            chunks.push_back(DesyncChunk {
                                data,
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: pause,
                            });
                        }
                    }
                    return true;
                }
            }
        }
        DesyncStrategy::TlsRecMicro8 => {
            if profile.tls_record_split {
                if let Some(records) = split_tls_client_hello_micro_records(payload, 8, 24) {
                    let count = records.len();
                    for (index, data) in records.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: if index + 1 < count {
                                step_delay
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return true;
                }
            }
        }
        DesyncStrategy::TlsRecRandMicro => {
            if profile.tls_record_split {
                if let Some(records) = split_tls_client_hello_jitter_records(payload, 20) {
                    let count = records.len();
                    for (index, data) in records.into_iter().enumerate() {
                        let jitter_ms = u64::from(2 + ((index as u8 * 3) % 7));
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: if index + 1 < count {
                                Duration::from_millis(jitter_ms)
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return true;
                }
            }
        }
        DesyncStrategy::TlsRecSniSplitHold => {
            if profile.tls_record_split {
                if let Some(records) = split_tls_client_hello_sni_mid_records(payload) {
                    let count = records.len();
                    for (index, data) in records.into_iter().enumerate() {
                        let pause = if index == 1 {
                            Duration::from_millis(90)
                        } else if index + 1 < count {
                            step_delay
                        } else {
                            Duration::ZERO
                        };
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: pause,
                        });
                    }
                    return true;
                }
            }
        }
        DesyncStrategy::FakeTtlMicroSni => {
            if profile.tls_record_split {
                if let Some((records, oob_idx)) = build_tls_micro_sni_records(payload) {
                    let fake_ttl = u32::from(profile.fake_ttl.clamp(2, 4));
                    let count = records.len();
                    for (index, data) in records.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: (index == oob_idx)
                                .then_some((fake_ttl, FakePayloadKind::FullTlsHello)),
                            pause_after: if index == oob_idx {
                                Duration::from_millis(4)
                            } else if index + 1 < count {
                                step_delay
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return true;
                }
            }
        }
        DesyncStrategy::StmsTinySplit => {
            if profile.tls_record_split {
                if let Some(records) = split_tls_client_hello_multi_record(payload, 3, false) {
                    let total = records.len();
                    for (idx, r) in records.into_iter().enumerate() {
                        if idx == 0 && r.len() >= 5 {
                            chunks.push_back(DesyncChunk {
                                data: r[..1].to_vec(),
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: Duration::from_millis(4),
                            });
                            chunks.push_back(DesyncChunk {
                                data: r[1..4].to_vec(),
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: Duration::from_millis(6),
                            });
                            chunks.push_back(DesyncChunk {
                                data: r[4..].to_vec(),
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: Duration::from_millis(8),
                            });
                        } else {
                            chunks.push_back(DesyncChunk {
                                data: r,
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: if idx + 1 < total {
                                    Duration::from_millis(5)
                                } else {
                                    Duration::ZERO
                                },
                            });
                        }
                    }
                    return true;
                }
            }
        }
        DesyncStrategy::HttpHostMicroSplit => {
            if let Some(pieces) = build_http_host_micro_chunks(payload) {
                let total = pieces.len();
                for (idx, piece) in pieces.into_iter().enumerate() {
                    chunks.push_back(DesyncChunk {
                        data: piece,
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: if idx + 1 < total {
                            Duration::from_millis(4)
                        } else {
                            Duration::ZERO
                        },
                    });
                }
                return true;
            }
            if let Some(owned) = build_raw_multi_split_sni_chunks(payload, fallback_pos) {
                let total = owned.len();
                for (idx, piece) in owned.into_iter().enumerate() {
                    chunks.push_back(DesyncChunk {
                        data: piece,
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: if idx + 1 < total {
                            Duration::from_millis(4)
                        } else {
                            Duration::ZERO
                        },
                    });
                }
                return true;
            }
        }
        DesyncStrategy::EarlyTwoHold | DesyncStrategy::EarlyNameHold => {
            if profile.tls_record_split {
                if let Some((records, _)) = early_records(payload, strategy) {
                    let count = records.len();
                    let hold = if strategy == DesyncStrategy::EarlyTwoHold {
                        Duration::from_millis(85)
                    } else {
                        Duration::from_millis(75)
                    };
                    for (index, data) in records.into_iter().enumerate() {
                        let is_hold_boundary = (strategy == DesyncStrategy::EarlyTwoHold
                            && index == 0)
                            || (strategy == DesyncStrategy::EarlyNameHold
                                && count >= 3
                                && index + 2 == count);
                        let pause_after = if is_hold_boundary {
                            hold
                        } else if index + 1 < count {
                            step_delay
                        } else {
                            Duration::ZERO
                        };
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after,
                        });
                    }
                    return true;
                }
            }
        }
        DesyncStrategy::FakeTtlEarlyName => {
            if profile.tls_record_split {
                if let Some((records, _)) = early_records(payload, strategy) {
                    let fake_ttl = u32::from(profile.fake_ttl.clamp(2, 4));
                    let count = records.len();
                    let fake_idx = count.saturating_sub(1).min(1);
                    for (index, data) in records.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: (index == fake_idx)
                                .then_some((fake_ttl, FakePayloadKind::FullTlsHello)),
                            pause_after: if index == fake_idx {
                                Duration::from_millis(4)
                            } else if index + 1 < count {
                                step_delay
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return true;
                }
            }
        }
        DesyncStrategy::TlsRecMicro16 => {
            if profile.tls_record_split {
                if let Some(records) = split_tls_client_hello_micro_records(payload, 16, 16) {
                    let count = records.len();
                    for (index, data) in records.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: if index + 1 < count {
                                step_delay
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return true;
                }
            }
        }
        DesyncStrategy::TlsRecMicroSniOob => {
            if profile.tls_record_split {
                if let Some((records, oob_idx)) = build_tls_micro_sni_records(payload) {
                    let count = records.len();
                    for (index, data) in records.into_iter().enumerate() {
                        let pause = if index + 1 < count {
                            step_delay
                        } else {
                            Duration::ZERO
                        };
                        if index == oob_idx {
                            push_oob(&mut *chunks, &data, None, pause);
                        } else {
                            chunks.push_back(DesyncChunk {
                                data,
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: pause,
                            });
                        }
                    }
                    return true;
                }
            }
        }
        DesyncStrategy::DisorderSniHold => {
            if let Some(exp) =
                tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
            {
                if let Some((_, sni_mid, _)) = find_tls_sni_bounds(&payload[5..exp]) {
                    let wire_cut = (5 + sni_mid).clamp(2, payload.len().saturating_sub(1));
                    chunks.push_back(DesyncChunk {
                        data: payload[..1].to_vec(),
                        ttl: Some(1),
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::from_millis(3),
                    });
                    chunks.push_back(DesyncChunk {
                        data: payload[1..wire_cut].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::from_millis(80),
                    });
                    chunks.push_back(DesyncChunk {
                        data: payload[wire_cut..].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::ZERO,
                    });
                    return true;
                }
            }
        }
        DesyncStrategy::HybridTlsRecOob | DesyncStrategy::HybridWinClampOob => {
            if profile.tls_record_split {
                if let Some(recs) = split_tls_client_hello_multi_record(payload, 3, false) {
                    let total = recs.len();
                    for (idx, r) in recs.into_iter().enumerate() {
                        let pause = if idx + 1 < total {
                            step_delay
                        } else {
                            Duration::ZERO
                        };
                        if idx == 0 {
                            push_oob(&mut *chunks, &r, None, pause);
                        } else {
                            chunks.push_back(DesyncChunk {
                                data: r,
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: pause,
                            });
                        }
                    }
                    return true;
                }
            }
        }
        DesyncStrategy::HybridDisorderMultiTlsRec => {
            if profile.tls_record_split {
                if let Some(recs) = split_tls_client_hello_multi_record(payload, 3, false) {
                    let total = recs.len();
                    for (idx, r) in recs.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data: r,
                            ttl: if idx == 0 { Some(1) } else { None },
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: if idx + 1 < total {
                                step_delay
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return true;
                }
            }
        }
        DesyncStrategy::TlsRecVerFuzzSni => {
            if profile.tls_record_split {
                if let Some(recs) = split_tls_client_hello_multi_record(payload, 4, true) {
                    let total = recs.len();
                    for (idx, r) in recs.into_iter().enumerate() {
                        if idx == 0 && r.len() > 2 {
                            chunks.push_back(DesyncChunk {
                                data: r[..1].to_vec(),
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: step_delay,
                            });
                            chunks.push_back(DesyncChunk {
                                data: r[1..].to_vec(),
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: if idx + 1 < total {
                                    step_delay
                                } else {
                                    Duration::ZERO
                                },
                            });
                        } else {
                            chunks.push_back(DesyncChunk {
                                data: r,
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: if idx + 1 < total {
                                    step_delay
                                } else {
                                    Duration::ZERO
                                },
                            });
                        }
                    }
                    return true;
                }
            }
        }
        DesyncStrategy::SniMicroLadder => {
            if let Some(rungs) = build_sni_micro_ladder_chunks(payload) {
                let total = rungs.len();
                for (idx, piece) in rungs.into_iter().enumerate() {
                    chunks.push_back(DesyncChunk {
                        data: piece,
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: if idx + 1 < total {
                            step_delay
                        } else {
                            Duration::ZERO
                        },
                    });
                }
                return true;
            }
        }
        DesyncStrategy::OobMultiSplit => {
            if let Some(exp) =
                tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
            {
                if let Some((_, sni_mid, sni_end)) = find_tls_sni_bounds(&payload[5..exp]) {
                    let wire_mid = (5 + sni_mid).clamp(2, payload.len().saturating_sub(2));
                    let wire_end = (5 + sni_end.saturating_sub(1))
                        .clamp(wire_mid, payload.len().saturating_sub(1));
                    chunks.push_back(DesyncChunk {
                        data: payload[..1].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: step_delay,
                    });
                    push_oob(
                        chunks,
                        &payload[1..wire_mid],
                        None,
                        Duration::from_millis(3),
                    );
                    if wire_end > wire_mid {
                        chunks.push_back(DesyncChunk {
                            data: payload[wire_mid..wire_end].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: step_delay,
                        });
                        chunks.push_back(DesyncChunk {
                            data: payload[wire_end..].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: Duration::ZERO,
                        });
                    } else {
                        chunks.push_back(DesyncChunk {
                            data: payload[wire_mid..].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: Duration::ZERO,
                        });
                    }
                    return true;
                }
            }
        }
        _ => return false,
    }
    !chunks.is_empty()
}
