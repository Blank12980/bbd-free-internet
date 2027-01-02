use bootfi_model::LocalCompatProfile;
use std::collections::VecDeque;
use std::time::Duration;

use super::sni_inspect::*;
use super::strategy::*;
use super::stream::{DesyncChunk, FakePayloadKind};
use super::tls_split::*;

use super::chunks_advanced::{push_oob_chunk, try_build_advanced_desync_chunks};

pub(super) fn build_desync_chunks(
    payload: &[u8],
    profile: &LocalCompatProfile,
    strategy: DesyncStrategy,
) -> VecDeque<DesyncChunk> {
    let extra_delay = Duration::from_millis(u64::from(profile.split_delay_ms.min(50)));
    let step_delay = extra_delay.max(Duration::from_millis(2));
    let fallback_pos = profile.tcp_split_pos.unwrap_or(5).max(2);
    let mut chunks = VecDeque::with_capacity(12);

    // WhatsApp Noise_XX / ED edge handshake is strict binary framing: never corrupt with OOB/TTL/split.
    if is_whatsapp_noise_handshake(payload) {
        chunks.push_back(DesyncChunk {
            data: payload.to_vec(),
            ttl: None,
            use_oob: false,
            use_fake_tls_ttl: None,
            fake_payload: None,
            pause_after: Duration::ZERO,
        });
        return chunks;
    }

    if try_build_advanced_desync_chunks(
        payload,
        profile,
        strategy,
        fallback_pos,
        extra_delay,
        step_delay,
        &mut chunks,
    ) {
        return chunks;
    }

    let push_oob = push_oob_chunk;
    match strategy {
        DesyncStrategy::RawMultiSplitSni => {
            if let Some(owned) = build_raw_multi_split_sni_chunks(payload, fallback_pos) {
                let total = owned.len();
                for (idx, piece) in owned.into_iter().enumerate() {
                    chunks.push_back(DesyncChunk {
                        data: piece,
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: if idx + 1 < total {
                            step_delay
                        } else {
                            Duration::ZERO
                        },
                    });
                }
                return chunks;
            }
        }
        DesyncStrategy::Split1OobSni => {
            if let Some(exp) =
                tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
            {
                if let Some((sni_start, _, _)) = find_tls_sni_bounds(&payload[5..exp]) {
                    let wire_cut = (5 + sni_start + 1).clamp(2, payload.len().saturating_sub(1));
                    chunks.push_back(DesyncChunk {
                        data: payload[..1].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: step_delay,
                    });
                    push_oob(&mut chunks, &payload[1..wire_cut], None, step_delay);
                    chunks.push_back(DesyncChunk {
                        data: payload[wire_cut..].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: Duration::ZERO,
                    });
                    return chunks;
                }
            }
        }
        DesyncStrategy::OobPos1 => {
            let allow_raw_oob_pos1 =
                !(profile.http_host_mix && split_http_host_request(payload, false).is_some());
            if allow_raw_oob_pos1 && payload.len() >= 2 {
                push_oob(&mut chunks, &payload[..1], None, step_delay);
                chunks.push_back(DesyncChunk {
                    data: payload[1..].to_vec(),
                    ttl: None,
                    use_oob: false,
                    use_fake_tls_ttl: None,
                    fake_payload: None,
                    pause_after: Duration::ZERO,
                });
                return chunks;
            }
        }
        DesyncStrategy::FakeTtlTlsRec => {
            if profile.tls_record_split {
                if let Some(recs) = split_tls_client_hello_multi_record(payload, 4, false) {
                    let fake_ttl = u32::from(profile.fake_ttl.clamp(2, 5));
                    let mut pieces: Vec<Vec<u8>> = recs;
                    // Ensure at least 4 post-fake TCP segments so server sends >=3 DupACKs for Fast Retransmit.
                    if pieces.len() <= 4 {
                        if let Some(last) = pieces.pop() {
                            if last.len() >= 8 {
                                let mid = last.len() / 2;
                                pieces.push(last[..mid].to_vec());
                                pieces.push(last[mid..].to_vec());
                            } else {
                                pieces.push(last);
                            }
                        }
                    }
                    let total = pieces.len();
                    for (idx, r) in pieces.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data: r,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: (idx == 0)
                                .then_some((fake_ttl, FakePayloadKind::FullTlsHello)),
                            fake_payload: None,
                            pause_after: if idx == 0 {
                                Duration::from_millis(4)
                            } else if idx + 1 < total {
                                Duration::from_millis(2)
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::FakeTtlOob => {
            if let Some(exp) =
                tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
            {
                if let Some((sni_start, sni_mid, sni_end)) = find_tls_sni_bounds(&payload[5..exp]) {
                    let fake_ttl = u32::from(profile.fake_ttl.clamp(2, 4));
                    let c1 = (5 + sni_start + 1).clamp(2, payload.len().saturating_sub(3));
                    let c2 = (5 + sni_mid).clamp(c1 + 1, payload.len().saturating_sub(2));
                    let c3 = (5 + sni_end.saturating_sub(1))
                        .clamp(c2 + 1, payload.len().saturating_sub(1));
                    chunks.push_back(DesyncChunk {
                        data: payload[..c1].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: Some((fake_ttl, FakePayloadKind::FullTlsHello)),
                        fake_payload: None,
                        pause_after: Duration::from_millis(4),
                    });
                    push_oob(
                        &mut chunks,
                        &payload[c1..c2],
                        None,
                        Duration::from_millis(2),
                    );
                    chunks.push_back(DesyncChunk {
                        data: payload[c2..c3].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: Duration::from_millis(2),
                    });
                    let tail = &payload[c3..];
                    if tail.len() >= 4 {
                        let half = tail.len() / 2;
                        chunks.push_back(DesyncChunk {
                            data: tail[..half].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            fake_payload: None,
                            pause_after: Duration::from_millis(2),
                        });
                        chunks.push_back(DesyncChunk {
                            data: tail[half..].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            fake_payload: None,
                            pause_after: Duration::ZERO,
                        });
                    } else {
                        chunks.push_back(DesyncChunk {
                            data: tail.to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            fake_payload: None,
                            pause_after: Duration::ZERO,
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::Split1DisorderSni => {
            if let Some(exp) =
                tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
            {
                if let Some((sni_start, _, _)) = find_tls_sni_bounds(&payload[5..exp]) {
                    let wire_cut = (5 + sni_start + 2).clamp(2, payload.len().saturating_sub(1));
                    chunks.push_back(DesyncChunk {
                        data: payload[..1].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: Duration::from_millis(2),
                    });
                    chunks.push_back(DesyncChunk {
                        data: payload[1..wire_cut].to_vec(),
                        ttl: Some(1),
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: Duration::from_millis(3),
                    });
                    chunks.push_back(DesyncChunk {
                        data: payload[wire_cut..].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: Duration::ZERO,
                    });
                    return chunks;
                }
            }
        }
        DesyncStrategy::Disorder1TlsRecSni => {
            if profile.tls_record_split {
                if let Some(exp) =
                    tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
                {
                    let offset = find_tls_sni_bounds(&payload[5..exp])
                        .map(|(s, _, _)| s + 1)
                        .unwrap_or(fallback_pos);
                    if let Some((r1, r2)) = split_tls_client_hello_record_at(payload, offset) {
                        if r1.len() >= 2 {
                            chunks.push_back(DesyncChunk {
                                data: r1[..1].to_vec(),
                                ttl: Some(1),
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                fake_payload: None,
                                pause_after: Duration::from_millis(3),
                            });
                            chunks.push_back(DesyncChunk {
                                data: r1[1..].to_vec(),
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                fake_payload: None,
                                pause_after: Duration::from_millis(2),
                            });
                        } else {
                            chunks.push_back(DesyncChunk {
                                data: r1,
                                ttl: Some(1),
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                fake_payload: None,
                                pause_after: Duration::from_millis(3),
                            });
                        }
                        chunks.push_back(DesyncChunk {
                            data: r2,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            fake_payload: None,
                            pause_after: Duration::ZERO,
                        });
                        return chunks;
                    }
                }
            }
        }
        DesyncStrategy::MultiDisorderSni => {
            if let Some(exp) =
                tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
            {
                if let Some((sni_start, sni_mid, _)) = find_tls_sni_bounds(&payload[5..exp]) {
                    let c1 = (5 + sni_start + 1).clamp(2, payload.len().saturating_sub(2));
                    let c2 = (5 + sni_mid).clamp(c1 + 1, payload.len().saturating_sub(1));
                    chunks.push_back(DesyncChunk {
                        data: payload[..1].to_vec(),
                        ttl: Some(1),
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: Duration::from_millis(3),
                    });
                    chunks.push_back(DesyncChunk {
                        data: payload[1..c1].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: Duration::from_millis(2),
                    });
                    chunks.push_back(DesyncChunk {
                        data: payload[c1..c2].to_vec(),
                        ttl: Some(1),
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: Duration::from_millis(3),
                    });
                    chunks.push_back(DesyncChunk {
                        data: payload[c2..].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: Duration::ZERO,
                    });
                    return chunks;
                }
            }
        }
        DesyncStrategy::HostFakeSplit => {
            if let Some(exp) =
                tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
            {
                if let Some((sni_start, sni_mid, sni_end)) = find_tls_sni_bounds(&payload[5..exp]) {
                    let prefix_end = (5 + sni_start + 1).clamp(2, payload.len().saturating_sub(4));
                    let wire_sni_end = (5 + sni_end).clamp(prefix_end + 1, payload.len());
                    let wire_sni_mid = (5 + sni_mid).clamp(prefix_end + 1, wire_sni_end);
                    let fake_end = if payload.len().saturating_sub(wire_sni_end) >= 4 {
                        wire_sni_end
                    } else if payload.len().saturating_sub(wire_sni_mid) >= 4 {
                        wire_sni_mid
                    } else {
                        (prefix_end + 1).min(payload.len().saturating_sub(3))
                    };
                    if fake_end > prefix_end && fake_end < payload.len() {
                        chunks.push_back(DesyncChunk {
                            data: payload[..prefix_end].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            fake_payload: None,
                            pause_after: Duration::from_millis(2),
                        });
                        chunks.push_back(DesyncChunk {
                            data: payload[prefix_end..fake_end].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: Some((3, FakePayloadKind::MidSniDecoy)),
                            fake_payload: None,
                            pause_after: Duration::from_millis(5),
                        });
                        let tail = &payload[fake_end..];
                        let parts = 4usize.min(tail.len());
                        let mut prev = 0usize;
                        for part_idx in 0..parts {
                            let next = if part_idx + 1 == parts {
                                tail.len()
                            } else {
                                ((part_idx + 1) * tail.len()) / parts
                            };
                            if next > prev {
                                chunks.push_back(DesyncChunk {
                                    data: tail[prev..next].to_vec(),
                                    ttl: None,
                                    use_oob: false,
                                    use_fake_tls_ttl: None,
                                    fake_payload: None,
                                    pause_after: if part_idx + 1 < parts {
                                        Duration::from_millis(2)
                                    } else {
                                        Duration::ZERO
                                    },
                                });
                                prev = next;
                            }
                        }
                        return chunks;
                    }
                }
            }
        }
        DesyncStrategy::FakeTtl3TlsRecOob => {
            if profile.tls_record_split {
                if let Some(recs) = split_tls_client_hello_multi_record(payload, 4, false) {
                    let mut pieces = recs;
                    if pieces.len() <= 4 {
                        if let Some(last) = pieces.pop() {
                            if last.len() >= 8 {
                                let mid = last.len() / 2;
                                pieces.push(last[..mid].to_vec());
                                pieces.push(last[mid..].to_vec());
                            } else {
                                pieces.push(last);
                            }
                        }
                    }
                    let total = pieces.len();
                    for (idx, r) in pieces.into_iter().enumerate() {
                        let pause = if idx == 0 {
                            Duration::from_millis(4)
                        } else if idx + 1 < total {
                            Duration::from_millis(2)
                        } else {
                            Duration::ZERO
                        };
                        if idx == 0 {
                            chunks.push_back(DesyncChunk {
                                data: r,
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: Some((3, FakePayloadKind::FullTlsHello)),
                                fake_payload: None,
                                pause_after: pause,
                            });
                        } else if idx == 1 {
                            push_oob(&mut chunks, &r, None, pause);
                        } else {
                            chunks.push_back(DesyncChunk {
                                data: r,
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                fake_payload: None,
                                pause_after: pause,
                            });
                        }
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::WinClampMssDisorder => {
            if profile.tls_record_split {
                if let Some(recs) = split_tls_client_hello_multi_record(payload, 3, false) {
                    let total = recs.len();
                    for (idx, r) in recs.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data: r,
                            ttl: if idx == 0 { Some(1) } else { None },
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            fake_payload: None,
                            pause_after: if idx == 0 {
                                Duration::from_millis(3)
                            } else if idx + 1 < total {
                                Duration::from_millis(2)
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::RawSplitSni
        | DesyncStrategy::MssSplitSni
        | DesyncStrategy::RawOobSni
        | DesyncStrategy::HybridMssOob
        | DesyncStrategy::RawDisorderSni
        | DesyncStrategy::Ttl2DisorderMss
        | DesyncStrategy::Ttl3DisorderOob => {
            if let Some(cut) = find_raw_tls_sni_split_offset(payload, fallback_pos) {
                let (p1, p2) = payload.split_at(cut);
                let ttl = strategy_preferred_ttl(strategy);
                if strategy_prefers_oob(strategy) {
                    let pause = if ttl.is_some() {
                        Duration::from_millis(3)
                    } else {
                        extra_delay.max(Duration::from_millis(2))
                    };
                    push_oob(&mut chunks, p1, ttl, pause);
                } else {
                    chunks.push_back(DesyncChunk {
                        data: p1.to_vec(),
                        ttl,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: if strategy == DesyncStrategy::Ttl2DisorderMss {
                            Duration::from_millis(3)
                        } else {
                            step_delay
                        },
                    });
                }
                chunks.push_back(DesyncChunk {
                    data: p2.to_vec(),
                    ttl: None,
                    use_oob: false,
                    use_fake_tls_ttl: None,
                    fake_payload: None,
                    pause_after: Duration::ZERO,
                });
                return chunks;
            }
        }
        DesyncStrategy::MultiSplitSniTlsRec
        | DesyncStrategy::DisorderTlsRec
        | DesyncStrategy::DisOobTlsRec
        | DesyncStrategy::OobTlsRec => {}
        _ => {}
    }

    // 2. Classic 2-record TLS ClientHello strategies
    if profile.tls_record_split {
        if let Some((r1, r2)) = split_tls_client_hello_record(payload, fallback_pos) {
            let sni_bounds = tls_client_hello_expected_len(payload)
                .filter(|&exp| exp <= payload.len())
                .and_then(|exp| find_tls_sni_bounds(&payload[5..exp]));
            match strategy {
                DesyncStrategy::DisorderTlsRec | DesyncStrategy::RawDisorderSni => {
                    let cut = profile
                        .tcp_split_pos
                        .unwrap_or(2)
                        .clamp(1, r1.len().saturating_sub(1));
                    chunks.push_back(DesyncChunk {
                        data: r1[..cut].to_vec(),
                        ttl: Some(1),
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: step_delay,
                    });
                    if cut < r1.len() {
                        chunks.push_back(DesyncChunk {
                            data: r1[cut..].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            fake_payload: None,
                            pause_after: extra_delay,
                        });
                    }
                    chunks.push_back(DesyncChunk {
                        data: r2,
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: Duration::ZERO,
                    });
                }
                DesyncStrategy::DisOobTlsRec | DesyncStrategy::Ttl3DisorderOob => {
                    let ttl = strategy_preferred_ttl(strategy).or(Some(1));
                    push_oob(&mut chunks, &r1, ttl, step_delay);
                    chunks.push_back(DesyncChunk {
                        data: r2,
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: Duration::ZERO,
                    });
                }
                DesyncStrategy::OobTlsRec | DesyncStrategy::RawOobSni => {
                    push_oob(&mut chunks, &r1, None, extra_delay);
                    chunks.push_back(DesyncChunk {
                        data: r2,
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: Duration::ZERO,
                    });
                }
                _ => {
                    let owned_pieces = build_multi_split_sni_chunks(&r1, &r2, sni_bounds);
                    let total = owned_pieces.len();
                    for (idx, piece) in owned_pieces.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data: piece,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            fake_payload: None,
                            pause_after: if idx + 1 < total {
                                extra_delay
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                }
            }
            return chunks;
        }
    }

    // 3. Fallback when TLS record splitting is disabled on TLS ClientHello
    if let Some(cut) = find_raw_tls_sni_split_offset(payload, fallback_pos) {
        let (p1, p2) = payload.split_at(cut);
        let ttl = strategy_preferred_ttl(strategy);
        if strategy_prefers_oob(strategy) {
            push_oob(&mut chunks, p1, ttl, step_delay);
        } else {
            chunks.push_back(DesyncChunk {
                data: p1.to_vec(),
                ttl,
                use_oob: false,
                use_fake_tls_ttl: None,
                fake_payload: None,
                pause_after: step_delay,
            });
        }
        chunks.push_back(DesyncChunk {
            data: p2.to_vec(),
            ttl: None,
            use_oob: false,
            use_fake_tls_ttl: None,
            fake_payload: None,
            pause_after: Duration::ZERO,
        });
        return chunks;
    }

    // 4. Plain HTTP Host header splitting
    if profile.http_host_mix {
        if let Some(owned) = split_http_host_chunks(payload, true) {
            if matches!(
                strategy,
                DesyncStrategy::RawMultiSplitSni
                    | DesyncStrategy::MssSplitSni
                    | DesyncStrategy::SniMicroLadder
                    | DesyncStrategy::OobMultiSplit
            ) {
                let total = owned.len();
                for (idx, piece) in owned.into_iter().enumerate() {
                    let pause = if idx + 1 < total {
                        step_delay
                    } else {
                        Duration::ZERO
                    };
                    if strategy_prefers_oob(strategy) && idx == 1 {
                        push_oob(&mut chunks, &piece, None, pause);
                    } else {
                        chunks.push_back(DesyncChunk {
                            data: piece,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            fake_payload: None,
                            pause_after: pause,
                        });
                    }
                }
                return chunks;
            }
        }
        if let Some((h1, h2)) = split_http_host_request(payload, true) {
            let ttl = strategy_preferred_ttl(strategy);
            if strategy_prefers_oob(strategy) {
                push_oob(&mut chunks, &h1, ttl, step_delay);
            } else {
                chunks.push_back(DesyncChunk {
                    data: h1,
                    ttl,
                    use_oob: false,
                    use_fake_tls_ttl: None,
                    fake_payload: None,
                    pause_after: step_delay,
                });
            }
            chunks.push_back(DesyncChunk {
                data: h2,
                ttl: None,
                use_oob: false,
                use_fake_tls_ttl: None,
                fake_payload: None,
                pause_after: Duration::ZERO,
            });
            return chunks;
        }
    }

    // 5. Non-TLS / raw MTProto obfuscated2 64B multi-segment + OOB / TTL-disorder fallback
    if payload.len() >= 16 {
        let cuts = if payload.len() >= 48 {
            &[2usize, 16, 36][..]
        } else {
            &[2usize, payload.len() / 2][..]
        };
        let ttl = strategy_preferred_ttl(strategy);
        let oob = strategy_prefers_oob(strategy);
        let mut prev = 0usize;
        for (idx, &c) in cuts.iter().enumerate() {
            if c > prev && c < payload.len() {
                let seg = &payload[prev..c];
                if oob && idx == 1 {
                    push_oob(&mut chunks, seg, ttl, step_delay);
                } else {
                    chunks.push_back(DesyncChunk {
                        data: seg.to_vec(),
                        ttl: if idx == 0 { ttl } else { None },
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        fake_payload: None,
                        pause_after: step_delay,
                    });
                }
                prev = c;
            }
        }
        chunks.push_back(DesyncChunk {
            data: payload[prev..].to_vec(),
            ttl: None,
            use_oob: false,
            use_fake_tls_ttl: None,
            fake_payload: None,
            pause_after: Duration::ZERO,
        });
        return chunks;
    }

    if let Some(pos) = profile.tcp_split_pos {
        if pos > 0 && pos < payload.len() {
            let (first, second) = payload.split_at(pos);
            let ttl = strategy_preferred_ttl(strategy);
            chunks.push_back(DesyncChunk {
                data: first.to_vec(),
                ttl,
                use_oob: false,
                use_fake_tls_ttl: None,
                fake_payload: None,
                pause_after: step_delay,
            });
            chunks.push_back(DesyncChunk {
                data: second.to_vec(),
                ttl: None,
                use_oob: false,
                use_fake_tls_ttl: None,
                fake_payload: None,
                pause_after: Duration::ZERO,
            });
            return chunks;
        }
    }

    chunks.push_back(DesyncChunk {
        data: payload.to_vec(),
        ttl: None,
        use_oob: false,
        use_fake_tls_ttl: None,
        fake_payload: None,
        pause_after: Duration::ZERO,
    });
    chunks
}
