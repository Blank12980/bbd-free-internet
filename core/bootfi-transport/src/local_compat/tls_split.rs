use rand::RngCore;

use super::sni_inspect::*;
use super::strategy::*;

/// Returns `(sni_start, sni_mid, sni_end)` offsets inside a raw TLS ClientHello record payload.
pub fn find_tls_sni_bounds(rec_payload: &[u8]) -> Option<(usize, usize, usize)> {
    // Handshake: type(1)=0x01 ClientHello, len(3), legacy_ver(2), random(32) -> sid_len at 38
    if rec_payload.len() < 42 || rec_payload[0] != 0x01 {
        return None;
    }
    let mut pos = 38;
    let sid_len = *rec_payload.get(pos)? as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*rec_payload.get(pos)?, *rec_payload.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    let comp_len = *rec_payload.get(pos)? as usize;
    pos += 1 + comp_len;
    let ext_len = u16::from_be_bytes([*rec_payload.get(pos)?, *rec_payload.get(pos + 1)?]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(rec_payload.len());
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([rec_payload[pos], rec_payload[pos + 1]]);
        let elen = u16::from_be_bytes([rec_payload[pos + 2], rec_payload[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > ext_end {
            break;
        }
        if etype == 0x0000 && elen >= 6 {
            let list_len = u16::from_be_bytes([rec_payload[pos], rec_payload[pos + 1]]) as usize;
            let name_len =
                u16::from_be_bytes([rec_payload[pos + 3], rec_payload[pos + 4]]) as usize;
            if list_len + 2 != elen || name_len + 5 != elen || rec_payload[pos + 2] != 0 {
                return None;
            }
            let name_start = pos + 5;
            let name_end = pos + elen;
            if name_start < name_end {
                let mid = name_start + (name_end - name_start) / 2;
                return Some((name_start, mid, name_end));
            }
        }
        pos += elen;
    }
    None
}

pub(super) fn find_tls_sni_mid_offset(rec_payload: &[u8]) -> Option<usize> {
    find_tls_sni_bounds(rec_payload).map(|(_, mid, _)| mid)
}

/// Splits a leading TLS ClientHello record into two valid 5-byte-framed TLS records at an
/// exact payload byte offset (clamped to `[2, rec_len - 2]`).
pub(crate) fn split_tls_client_hello_record_at(
    data: &[u8],
    split_offset: usize,
) -> Option<(Vec<u8>, Vec<u8>)> {
    if data.len() < 9 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if 5 + rec_len > data.len() || rec_len < 4 {
        return None;
    }
    let payload = &data[5..5 + rec_len];
    let trailing = &data[5 + rec_len..];
    let cut = split_offset.clamp(2, rec_len - 2);
    let (p1, p2) = payload.split_at(cut);

    let mut r1 = Vec::with_capacity(5 + p1.len());
    r1.extend_from_slice(&[0x16, data[1], data[2]]);
    r1.extend_from_slice(&(p1.len() as u16).to_be_bytes());
    r1.extend_from_slice(p1);

    let mut r2 = Vec::with_capacity(5 + p2.len() + trailing.len());
    r2.extend_from_slice(&[0x16, data[1], data[2]]);
    r2.extend_from_slice(&(p2.len() as u16).to_be_bytes());
    r2.extend_from_slice(p2);
    r2.extend_from_slice(trailing);

    Some((r1, r2))
}

/// Splits a leading TLS ClientHello record into two valid 5-byte-framed TLS records.
/// Prefers splitting inside the SNI extension when present, preserving any trailing bytes.
pub fn split_tls_client_hello_record(
    data: &[u8],
    split_offset: usize,
) -> Option<(Vec<u8>, Vec<u8>)> {
    if data.len() < 9 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if 5 + rec_len > data.len() || rec_len < 4 {
        return None;
    }
    let payload = &data[5..5 + rec_len];
    let preferred = find_tls_sni_mid_offset(payload).unwrap_or(split_offset);
    split_tls_client_hello_record_at(data, preferred)
}

/// Returns an exact split byte offset inside the intact TLS ClientHello record (`5 + sni_mid`
/// when SNI is present, or `fallback_pos` within bounds when SNI is absent).
pub(super) fn find_raw_tls_sni_split_offset(payload: &[u8], fallback_pos: usize) -> Option<usize> {
    let exp = tls_client_hello_expected_len(payload)?;
    if exp > payload.len() {
        return None;
    }
    if let Some((_, sni_mid, _)) = find_tls_sni_bounds(&payload[5..exp]) {
        return Some((5 + sni_mid).clamp(6, payload.len().saturating_sub(1)));
    }
    if payload.len() >= 4 {
        Some(fallback_pos.clamp(2, payload.len().saturating_sub(1)))
    } else {
        None
    }
}

/// Splits a valid TLS ClientHello record into up to 4 intact-record TCP chunks cutting across
/// the SNI (`start+1`, `mid`, `end-1`), preserving exact TLS bytes without adding `tlsrec` headers.
pub fn build_raw_multi_split_sni_chunks(
    payload: &[u8],
    fallback_pos: usize,
) -> Option<Vec<Vec<u8>>> {
    let exp = tls_client_hello_expected_len(payload)?;
    if exp > payload.len() {
        return None;
    }
    let len = payload.len();
    if let Some((sni_start, sni_mid, sni_end)) = find_tls_sni_bounds(&payload[5..exp]) {
        let c1 = (5 + sni_start + 1).clamp(1, len.saturating_sub(1));
        let c2 = (5 + sni_mid).clamp(c1, len.saturating_sub(1));
        let c3 = (5 + sni_end.saturating_sub(1)).clamp(c2, len.saturating_sub(1));
        let mut cuts = Vec::with_capacity(3);
        for c in [c1, c2, c3] {
            if c > 0 && c < len && cuts.last().copied() != Some(c) {
                cuts.push(c);
            }
        }
        if cuts.is_empty() {
            return Some(vec![payload.to_vec()]);
        }
        let mut chunks = Vec::with_capacity(cuts.len() + 1);
        let mut prev = 0usize;
        for c in cuts {
            chunks.push(payload[prev..c].to_vec());
            prev = c;
        }
        chunks.push(payload[prev..].to_vec());
        return Some(chunks);
    }
    if len >= 4 {
        let cut = fallback_pos.clamp(2, len.saturating_sub(1));
        Some(vec![payload[..cut].to_vec(), payload[cut..].to_vec()])
    } else {
        None
    }
}

/// Splits a leading TLS ClientHello record into 3 or 4 valid 5-byte-framed TLS records slicing
/// across the SNI extension (`sni_start+1`, `sni_mid`, `sni_end-1`). When `fuzz_legacy_version` is
/// true, alternates record legacy version between `0x03 0x01` (TLS 1.0) and `0x03 0x03` (TLS 1.2).
pub fn split_tls_client_hello_multi_record(
    data: &[u8],
    cuts_count: usize,
    fuzz_legacy_version: bool,
) -> Option<Vec<Vec<u8>>> {
    let exp = tls_client_hello_expected_len(data)?;
    if exp > data.len() || exp < 16 {
        return None;
    }
    let rec_len = exp - 5;
    let payload = &data[5..exp];
    let trailing = &data[exp..];

    let mut cut_points = Vec::with_capacity(4);
    if let Some((sni_start, sni_mid, sni_end)) = find_tls_sni_bounds(payload) {
        if cuts_count >= 4 {
            cut_points.push((sni_start + 1).clamp(2, rec_len.saturating_sub(3)));
            cut_points.push(sni_mid.clamp(2, rec_len.saturating_sub(2)));
            cut_points.push(
                sni_end
                    .saturating_sub(1)
                    .clamp(2, rec_len.saturating_sub(1)),
            );
        } else {
            cut_points.push((sni_start + 1).clamp(2, rec_len.saturating_sub(2)));
            cut_points.push(sni_mid.clamp(2, rec_len.saturating_sub(1)));
        }
    } else {
        cut_points.push((rec_len / 3).max(2));
        if cuts_count >= 4 && rec_len >= 12 {
            cut_points.push(((rec_len * 2) / 3).max(4));
        }
    }

    cut_points.sort_unstable();
    cut_points.dedup();
    cut_points.retain(|&c| c > 1 && c < rec_len.saturating_sub(1));
    if cut_points.is_empty() {
        cut_points.push(rec_len / 2);
    }

    let mut records = Vec::with_capacity(cut_points.len() + 1);
    let mut prev = 0usize;
    let total_slices = cut_points.len() + 1;
    for (idx, cut) in cut_points
        .into_iter()
        .chain(std::iter::once(rec_len))
        .enumerate()
    {
        let slice = &payload[prev..cut];
        prev = cut;
        let is_last = idx + 1 == total_slices;
        let mut rec =
            Vec::with_capacity(5 + slice.len() + if is_last { trailing.len() } else { 0 });
        let ver_minor = if fuzz_legacy_version {
            if idx % 2 == 0 {
                0x01
            } else {
                0x03
            }
        } else {
            data[2]
        };
        rec.extend_from_slice(&[0x16, data[1], ver_minor]);
        rec.extend_from_slice(&(slice.len() as u16).to_be_bytes());
        rec.extend_from_slice(slice);
        if is_last && !trailing.is_empty() {
            rec.extend_from_slice(trailing);
        }
        records.push(rec);
    }
    Some(records)
}

/// Builds fine-grained TCP segments: 1-byte TLS record header, prefix before SNI, 2–3 byte rungs
/// walking directly across the SNI hostname, and trailing ClientHello suffix.
pub fn build_sni_micro_ladder_chunks(payload: &[u8]) -> Option<Vec<Vec<u8>>> {
    let exp = tls_client_hello_expected_len(payload)?;
    if exp > payload.len() || payload.len() < 12 {
        return None;
    }
    let (sni_start, _, sni_end) = find_tls_sni_bounds(&payload[5..exp])?;
    let wire_sni_start = (5 + sni_start).min(payload.len());
    let wire_sni_end = (5 + sni_end).min(payload.len());
    if wire_sni_start >= wire_sni_end {
        return None;
    }
    let mut chunks = Vec::with_capacity(12);
    chunks.push(payload[..1].to_vec());
    if wire_sni_start > 1 {
        chunks.push(payload[1..wire_sni_start].to_vec());
    }
    let mut pos = wire_sni_start;
    while pos < wire_sni_end {
        let step = if (pos - wire_sni_start) % 2 == 0 {
            2
        } else {
            3
        };
        let next = (pos + step).min(wire_sni_end);
        chunks.push(payload[pos..next].to_vec());
        pos = next;
    }
    if wire_sni_end < payload.len() {
        chunks.push(payload[wire_sni_end..].to_vec());
    }
    Some(chunks)
}

pub(super) fn split_http_host_chunks(data: &[u8], mix_case: bool) -> Option<Vec<Vec<u8>>> {
    let (h1, h2) = split_http_host_request(data, mix_case)?;
    if h1.len() >= 4 {
        Some(vec![h1[..2].to_vec(), h1[2..].to_vec(), h2])
    } else {
        Some(vec![h1, h2])
    }
}

/// Builds a randomized TLS 1.3 decoy ClientHello (`ya.ru` SNI) padded or trimmed to `exact_len`.
pub fn build_fake_tls_client_hello(exact_len: usize) -> Vec<u8> {
    build_fake_tls_client_hello_for_host(exact_len, "ya.ru")
}

/// Builds a randomized TLS 1.3 decoy ClientHello carrying `host_str` SNI, padded or trimmed to `exact_len`.
pub fn build_fake_tls_client_hello_for_host(exact_len: usize, host_str: &str) -> Vec<u8> {
    if exact_len == 0 {
        return Vec::new();
    }
    let clean = host_str.trim().trim_end_matches('.');
    let host_bytes = if clean.is_empty() || clean.len() > 200 {
        b"ya.ru".as_slice()
    } else {
        clean.as_bytes()
    };
    let sni_list_len = 3 + host_bytes.len();
    let sni_ext_payload = 2 + sni_list_len;
    let sv_ext_total = 9usize; // supported_versions 0x002b: 4 + 5 bytes
    let base_body = 43usize + 4 + sni_ext_payload + sv_ext_total;
    let min_full_len = 9 + base_body;
    // If the requested host does not fit in exact_len, fall back to shortest whitelisted host "ya.ru".
    let (host, sni_list_len, sni_ext_payload, min_full_len) =
        if exact_len < min_full_len && host_bytes.len() > 5 {
            let h = b"ya.ru".as_slice();
            let l = 3 + h.len();
            let p = 2 + l;
            let b = 43 + 4 + p + sv_ext_total;
            (h, l, p, 9 + b)
        } else {
            (host_bytes, sni_list_len, sni_ext_payload, min_full_len)
        };

    let mut random_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random_bytes);

    if exact_len >= min_full_len {
        let mut extra = exact_len - min_full_len;
        let ec_ext_total = if extra >= 6 {
            extra -= 6;
            6usize
        } else {
            0usize
        };
        let (sid_len, pad_ext_total) = if extra >= 4 {
            (0usize, extra)
        } else {
            (extra, 0usize)
        };
        let exts_len = 4 + sni_ext_payload + sv_ext_total + ec_ext_total + pad_ext_total;
        let hs_len = 2 + 32 + 1 + sid_len + 4 + 2 + 2 + exts_len;
        let rec_len = 4 + hs_len;

        let mut out = Vec::with_capacity(exact_len);
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&((rec_len as u16).min(16_384)).to_be_bytes());
        out.push(0x01); // ClientHello
        out.push(((hs_len >> 16) & 0xff) as u8);
        out.push(((hs_len >> 8) & 0xff) as u8);
        out.push((hs_len & 0xff) as u8);
        out.extend_from_slice(&[0x03, 0x03]); // legacy TLS 1.2
        out.extend_from_slice(&random_bytes);
        out.push(sid_len as u8);
        out.resize(out.len() + sid_len, 0x00);
        out.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        out.extend_from_slice(&[0x01, 0x00]); // null compression
        out.extend_from_slice(&(exts_len as u16).to_be_bytes());
        out.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI
        out.extend_from_slice(&(sni_ext_payload as u16).to_be_bytes());
        out.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
        out.push(0x00);
        out.extend_from_slice(&(host.len() as u16).to_be_bytes());
        out.extend_from_slice(host);
        out.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
        if ec_ext_total > 0 {
            out.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
        }
        if pad_ext_total >= 4 {
            let inner_pad = pad_ext_total - 4;
            out.extend_from_slice(&0x0015u16.to_be_bytes()); // padding extension
            out.extend_from_slice(&(inner_pad as u16).to_be_bytes());
            out.resize(out.len() + inner_pad, 0x00);
        }
        return out;
    }

    let mut out = Vec::with_capacity(exact_len);
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    let rec_len = exact_len.saturating_sub(5) as u16;
    if exact_len >= 5 {
        out.extend_from_slice(&rec_len.to_be_bytes());
    }
    if exact_len >= 9 {
        let hs_len = exact_len - 9;
        out.push(0x01);
        out.push(((hs_len >> 16) & 0xff) as u8);
        out.push(((hs_len >> 8) & 0xff) as u8);
        out.push((hs_len & 0xff) as u8);
    }
    let mut tail = Vec::with_capacity(64);
    tail.extend_from_slice(&[0x03, 0x03]);
    tail.extend_from_slice(&random_bytes[..16]);
    tail.extend_from_slice(host);
    for b in tail {
        if out.len() >= exact_len {
            break;
        }
        out.push(b);
    }
    out.resize(exact_len, 0x00);
    out
}

/// Builds benign ASCII decoy hostname bytes of exact length for `HostFakeSplit` mid-SNI overlap.
pub fn build_fake_sni_slice(exact_len: usize) -> Vec<u8> {
    const PATTERN: &[u8] = b"ya.ru.vk.com.";
    (0..exact_len).map(|i| PATTERN[i % PATTERN.len()]).collect()
}

// Record boundaries and socket write boundaries are separate parameters. Never
// reinterpret a second record, coalesced application bytes or incomplete input.
pub(super) fn early_records(
    payload: &[u8],
    strategy: DesyncStrategy,
) -> Option<(Vec<Vec<u8>>, bool)> {
    use DesyncStrategy::*;
    let (first, before_name, paced) = match strategy {
        EarlyTwo | EarlyTwoPaced | EarlyTwoHold | EarlyTwoOob | DisorderEarlyTwoOob => (
            2,
            matches!(strategy, DisorderEarlyTwoOob),
            !matches!(strategy, EarlyTwo),
        ),
        EarlyFour | EarlyFourPaced => (4, false, strategy == EarlyFourPaced),
        EarlyName | EarlyNamePaced | EarlyNameHold | FakeTtlEarlyName => {
            (2, true, !matches!(strategy, EarlyName))
        }
        _ => return None,
    };
    let end = tls_client_hello_expected_len(payload)?;
    let hello = payload.get(5..end)?;
    if hello.len() < 5
        || hello[0] != 1
        || 4 + u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize != hello.len()
    {
        return None;
    }
    let second = if before_name {
        find_tls_sni_bounds(hello)?.0
    } else {
        hello.len()
    };
    let mut records = Vec::with_capacity(3);
    let mut start = 0;
    for cut in [first, second, hello.len()] {
        if cut == start {
            continue;
        }
        let part = hello.get(start..cut)?;
        let mut record = Vec::with_capacity(part.len() + 5);
        record.extend_from_slice(&payload[..3]);
        record.extend_from_slice(&(part.len() as u16).to_be_bytes());
        record.extend_from_slice(part);
        records.push(record);
        start = cut;
    }
    records.last_mut()?.extend_from_slice(&payload[end..]);
    if !paced {
        records = vec![records.concat()];
    }
    Some((records, paced))
}

/// Slices a single TLS ClientHello handshake record into up to `max_records` valid TLS records
/// of roughly `chunk_bytes` each (the last record keeps the remainder plus any trailing bytes),
/// preserving the exact TLS handshake transcript byte-for-byte.
pub fn split_tls_client_hello_micro_records(
    payload: &[u8],
    chunk_bytes: usize,
    max_records: usize,
) -> Option<Vec<Vec<u8>>> {
    let end = tls_client_hello_expected_len(payload)?;
    let hello = payload.get(5..end)?;
    if hello.len() < 8
        || hello[0] != 1
        || 4 + u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize != hello.len()
        || chunk_bytes == 0
        || max_records < 2
    {
        return None;
    }
    let mut records = Vec::with_capacity(max_records);
    let mut pos = 0usize;
    while pos < hello.len() {
        let rem_records = max_records.saturating_sub(records.len());
        let next = if rem_records <= 1 {
            hello.len()
        } else {
            (pos + chunk_bytes).min(hello.len())
        };
        let slice = &hello[pos..next];
        let is_last = next == hello.len();
        let trailing = if is_last { &payload[end..] } else { &[] };
        let mut rec = Vec::with_capacity(5 + slice.len() + trailing.len());
        rec.extend_from_slice(&payload[..3]);
        rec.extend_from_slice(&(slice.len() as u16).to_be_bytes());
        rec.extend_from_slice(slice);
        rec.extend_from_slice(trailing);
        records.push(rec);
        pos = next;
    }
    (records.len() >= 2).then_some(records)
}

/// Slices a TLS ClientHello into variable-length valid TLS records (`6..=22` bytes) using a
/// deterministic jittered sequence to reduce fixed-record-length ML/heuristic fingerprints.
pub fn split_tls_client_hello_jitter_records(
    payload: &[u8],
    max_records: usize,
) -> Option<Vec<Vec<u8>>> {
    let end = tls_client_hello_expected_len(payload)?;
    let hello = payload.get(5..end)?;
    if hello.len() < 16
        || hello[0] != 1
        || 4 + u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize != hello.len()
        || max_records < 2
    {
        return None;
    }
    const JITTER_SIZES: [usize; 10] = [7, 13, 6, 19, 9, 15, 11, 22, 8, 17];
    let mut records = Vec::with_capacity(max_records);
    let mut pos = 0usize;
    let mut step_idx = 0usize;
    while pos < hello.len() {
        let rem = max_records.saturating_sub(records.len());
        let step = JITTER_SIZES[step_idx % JITTER_SIZES.len()];
        step_idx += 1;
        let next = if rem <= 1 {
            hello.len()
        } else {
            (pos + step).min(hello.len())
        };
        let slice = &hello[pos..next];
        let trailing = if next == hello.len() {
            &payload[end..]
        } else {
            &[]
        };
        let mut rec = Vec::with_capacity(5 + slice.len() + trailing.len());
        rec.extend_from_slice(&payload[..3]);
        rec.extend_from_slice(&(slice.len() as u16).to_be_bytes());
        rec.extend_from_slice(slice);
        rec.extend_from_slice(trailing);
        records.push(rec);
        pos = next;
    }
    (records.len() >= 2).then_some(records)
}

/// Splits a TLS ClientHello into 4 valid TLS records cutting directly at the midpoint of the
/// SNI hostname so both single-record parsers and short reassembly windows miss the name.
pub fn split_tls_client_hello_sni_mid_records(payload: &[u8]) -> Option<Vec<Vec<u8>>> {
    let end = tls_client_hello_expected_len(payload)?;
    let hello = payload.get(5..end)?;
    if hello.len() < 12
        || hello[0] != 1
        || 4 + u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize != hello.len()
    {
        return None;
    }
    let (sni_start, sni_mid, sni_end) = find_tls_sni_bounds(hello)?;
    if sni_start == 0 || sni_mid <= sni_start || sni_end <= sni_mid || sni_end > hello.len() {
        return None;
    }
    let mut cuts = vec![2.min(sni_start), sni_mid, sni_end];
    if sni_end < hello.len() {
        cuts.push(hello.len());
    }
    let mut records = Vec::with_capacity(cuts.len());
    let mut prev = 0usize;
    for cut in cuts {
        if cut <= prev {
            continue;
        }
        let slice = &hello[prev..cut];
        let mut rec = Vec::with_capacity(5 + slice.len());
        rec.extend_from_slice(&payload[..3]);
        rec.extend_from_slice(&(slice.len() as u16).to_be_bytes());
        rec.extend_from_slice(slice);
        records.push(rec);
        prev = cut;
    }
    records.last_mut()?.extend_from_slice(&payload[end..]);
    (records.len() >= 3).then_some(records)
}

/// Builds plain HTTP chunks with mixed-case `Host:` and 2-byte micro-splits across the hostname.
pub fn build_http_host_micro_chunks(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (head_prefix, tail) = split_http_host_request(data, true)?;
    let mut chunks = Vec::with_capacity(8);
    if head_prefix.len() <= 2 {
        chunks.push(head_prefix);
    } else {
        let mut pos = 0usize;
        let head_start = head_prefix.len().saturating_sub(8);
        if head_start > 0 {
            chunks.push(head_prefix[..head_start].to_vec());
            pos = head_start;
        }
        while pos < head_prefix.len() {
            let next = (pos + 2).min(head_prefix.len());
            chunks.push(head_prefix[pos..next].to_vec());
            pos = next;
        }
    }
    let micro_tail = tail.len().min(6);
    let mut tpos = 0usize;
    while tpos < micro_tail {
        let next = (tpos + 2).min(micro_tail);
        chunks.push(tail[tpos..next].to_vec());
        tpos = next;
    }
    if micro_tail < tail.len() {
        chunks.push(tail[micro_tail..].to_vec());
    }
    (chunks.len() >= 2).then_some(chunks)
}

/// Builds TLS records where the pre-SNI prefix is kept compact, the SNI hostname itself is
/// sliced into 4-byte valid TLS records, and the trailing suffix closes the ClientHello.
pub fn build_tls_micro_sni_records(payload: &[u8]) -> Option<(Vec<Vec<u8>>, usize)> {
    let end = tls_client_hello_expected_len(payload)?;
    let hello = payload.get(5..end)?;
    if hello.len() < 12
        || hello[0] != 1
        || 4 + u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize != hello.len()
    {
        return None;
    }
    let (sni_start, _, sni_end) = find_tls_sni_bounds(hello)?;
    if sni_start == 0 || sni_end <= sni_start || sni_end > hello.len() {
        return None;
    }
    let mut cuts: Vec<usize> = Vec::with_capacity(12);
    cuts.push(sni_start.min(2));
    if sni_start > 2 {
        cuts.push(sni_start);
    }
    let oob_idx = cuts.len().saturating_sub(1);
    let mut p = sni_start;
    while p < sni_end {
        let next = (p + 4).min(sni_end);
        cuts.push(next);
        p = next;
    }
    if sni_end < hello.len() {
        cuts.push(hello.len());
    }
    let mut records = Vec::with_capacity(cuts.len());
    let mut prev = 0usize;
    for cut in cuts {
        if cut <= prev {
            continue;
        }
        let slice = &hello[prev..cut];
        let mut rec = Vec::with_capacity(5 + slice.len());
        rec.extend_from_slice(&payload[..3]);
        rec.extend_from_slice(&(slice.len() as u16).to_be_bytes());
        rec.extend_from_slice(slice);
        records.push(rec);
        prev = cut;
    }
    records.last_mut()?.extend_from_slice(&payload[end..]);
    let len = records.len();
    (len >= 3).then_some((records, oob_idx.min(len.saturating_sub(2))))
}

pub(super) fn build_multi_split_sni_chunks(
    r1: &[u8],
    r2: &[u8],
    sni_bounds: Option<(usize, usize, usize)>,
) -> Vec<Vec<u8>> {
    let mut pieces = Vec::with_capacity(6);
    if let Some((sni_start, _, sni_end)) = sni_bounds {
        let c1a = 1usize.min(r1.len());
        let sni_cut_r1 = (5 + sni_start + 6).min(r1.len());
        if c1a > 0 {
            pieces.push(r1[..c1a].to_vec());
        }
        if sni_cut_r1 > c1a && sni_cut_r1 < r1.len() {
            pieces.push(r1[c1a..sni_cut_r1].to_vec());
            pieces.push(r1[sni_cut_r1..].to_vec());
        } else if c1a < r1.len() {
            pieces.push(r1[c1a..].to_vec());
        }

        let p1_payload_len = r1.len().saturating_sub(5);
        let rem_sni_end = 5 + sni_end.saturating_sub(p1_payload_len);
        let c2a = 1usize.min(r2.len());
        if c2a > 0 {
            pieces.push(r2[..c2a].to_vec());
        }
        if rem_sni_end > c2a + 2 && rem_sni_end < r2.len() {
            let c2b = rem_sni_end - 2;
            pieces.push(r2[c2a..c2b].to_vec());
            pieces.push(r2[c2b..].to_vec());
        } else if c2a < r2.len() {
            pieces.push(r2[c2a..].to_vec());
        }
    } else {
        pieces.push(r1.to_vec());
        pieces.push(r2.to_vec());
    }
    pieces
}
