#!/usr/bin/env python3
"""BootFI Sim-to-Real pipeline: multi-ASN TSPU simulator -> BootFI-Base (3-head teacher)
-> distilled int8 BootFI-Nano (embedded pure-Rust weights).

Usage:
    python3 scripts/ai/sim2real_pipeline.py --episodes 48000 --out-dir /tmp/bootfi_ai
"""

import argparse
import json
import math
import os
import time
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

STRATEGY_CATALOG = [
    (0,  "direct_noop",            "v1:1000"),
    (1,  "raw_split_sni",          "v1:1121100200"),
    (2,  "split1_oob_sni",         "v1:1122100001140100"),
    (3,  "raw_oob",                "v1:1121140100"),
    (4,  "raw_disorder",           "v1:1122100100130001"),
    (5,  "disorder1_tlsrec_sni",   "v1:1123110200100100130001"),
    (6,  "fake_ttl_oob",           "v1:1122200112140100"),
    (7,  "geneva_composite",       "v1:1125301606200112110200100100130001"),
    (8,  "winclamp_mss_disorder",  "v1:1124301606311600100100130001"),
    (9,  "midstream_chunk_cap",    "v1:1412000833080a301600"),
    (10, "sni_padding_split",      "v1:1121120308"),
    (11, "http_host_micro_split",  "v1:1202220f02100400"),
    (12, "quic_block_fallback",    "v1:1501400000"),
    (13, "quic_crypto_frag_fake",  "v1:1502412320421001"),
    (14, "dns_doh_desync",         "v1:1701440301"),
    (15, "edge_pool_cf_alt",       "v1:1301500101"),
]

ROOT_CAUSES = [
    "none", "tspu_sni_rst", "tspu_sni_drop", "tspu_midstream_16k",
    "tspu_quic_drop", "tspu_http_block", "ip_blackhole", "whitelist_foreign_drop",
    "dns_poisoned", "origin_geo_block", "origin_rate_limit", "local_offline",
]


def generate_sim_dataset(n_samples=48000, n_asns=60, seed=42):
    rng = np.random.default_rng(seed)
    X = np.zeros((n_samples, 24), dtype=np.float32)
    y_rc = np.zeros(n_samples, dtype=np.int64)
    y_probe = np.zeros(n_samples, dtype=np.int64)
    y_strat = np.zeros((n_samples, len(STRATEGY_CATALOG)), dtype=np.float32)
    asn_ids = rng.integers(0, n_asns, size=n_samples)

    asn_strictness = rng.uniform(0.0, 1.0, size=n_asns)
    asn_base_rtt = rng.uniform(18.0, 95.0, size=n_asns)
    probs = [0.10, 0.22, 0.18, 0.12, 0.08, 0.05, 0.07, 0.06, 0.04, 0.04, 0.02, 0.02]
    rc_draw = rng.choice(len(ROOT_CAUSES), size=n_samples, p=probs)

    for i in range(n_samples):
        rc = int(rc_draw[i])
        asn = int(asn_ids[i])
        strict = asn_strictness[asn]
        base_rtt = asn_base_rtt[asn] * rng.uniform(0.75, 1.45)

        cell = 1.0 if rng.random() < 0.42 else 0.0
        v6 = 1.0 if rng.random() < 0.25 else 0.0
        mtu = (1420.0 if cell else 1500.0) + rng.choice([-40.0, 0.0, 0.0])

        if rc == 4:
            proto = "quic"
        elif rc == 5:
            proto = "http"
        elif rc in (0, 3, 6) and rng.random() < 0.12:
            proto = "binary_noise"
        else:
            proto = "tls"

        ch_bytes = float(rng.integers(240, 1420)) if proto in ("tls", "quic") else float(rng.integers(80, 420))
        pq_ech = 1.0 if (proto == "tls" and ch_bytes > 900) else (1.0 if rng.random() < 0.2 else 0.0)

        syn_ok = 1.0
        syn_rtt = base_rtt + (15.0 if cell else 0.0)
        fail_ms = syn_rtt * rng.uniform(0.9, 1.6)
        fail_rst = fail_to = fail_eof = fail_16k = fail_403 = fail_429 = dns_hj = 0.0
        bytes_recv = retrans = diff_neutral = diff_domestic = 0.0
        probe = 0
        win = np.zeros(len(STRATEGY_CATALOG), dtype=np.float32)

        if rc == 0:
            bytes_recv = float(rng.integers(20000, 120000))
            win[0] = 1.0
        elif rc == 1:
            fail_rst = 1.0
            fail_ms = syn_rtt * rng.uniform(0.12, 0.48)
            retrans = float(rng.integers(0, 2))
            diff_neutral = 1.0 if rng.random() < 0.65 else 0.0
            probe = 1 if diff_neutral == 0.0 else 0
            if strict < 0.35:
                win[[1, 2, 3, 4, 5, 6, 7, 8, 10]] = 1.0
            elif strict < 0.70:
                win[[2, 3, 4, 5, 6, 7, 8]] = 1.0
            else:
                win[[5, 6, 7, 8]] = 1.0
        elif rc == 2:
            if rng.random() < 0.75:
                fail_to = 1.0
                fail_ms = rng.uniform(1800.0, 5000.0)
            else:
                fail_eof = 1.0
                fail_ms = syn_rtt * rng.uniform(0.25, 0.8)
            retrans = float(rng.integers(1, 5))
            diff_neutral = 1.0 if rng.random() < 0.60 else 0.0
            probe = 1 if diff_neutral == 0.0 else 0
            win[[2, 4, 5, 6, 7, 8] if strict < 0.45 else [6, 7, 8]] = 1.0
        elif rc == 3:
            fail_16k = 1.0
            bytes_recv = float(rng.integers(15800, 18500))
            fail_ms = rng.uniform(2500.0, 12000.0)
            retrans = float(rng.integers(2, 8))
            probe = 2 if rng.random() < 0.3 else 0
            win[[9, 15] if proto == "binary_noise" else [7, 8, 9]] = 1.0
        elif rc == 4:
            fail_to = 1.0
            syn_ok = 0.0
            fail_ms = rng.uniform(1200.0, 3500.0)
            probe = 3 if rng.random() < 0.35 else 0
            win[[12, 13] if strict < 0.5 else [12]] = 1.0
        elif rc == 5:
            if rng.random() < 0.6:
                fail_rst = 1.0
                fail_ms = syn_rtt * rng.uniform(0.15, 0.5)
            else:
                fail_eof = 1.0
                fail_ms = syn_rtt * rng.uniform(0.4, 1.0)
            win[[11]] = 1.0
        elif rc == 6:
            syn_ok = 0.0
            fail_to = 1.0
            syn_rtt = 0.0
            fail_ms = rng.uniform(2500.0, 5000.0)
            retrans = float(rng.integers(2, 6))
            probe = 5
            win[[15]] = 1.0
        elif rc == 7:
            syn_ok = 0.0
            fail_to = 1.0
            syn_rtt = 0.0
            fail_ms = rng.uniform(2000.0, 4500.0)
            diff_domestic = 1.0 if rng.random() < 0.75 else 0.0
            probe = 4 if diff_domestic == 0.0 else 5
            win[[15]] = 1.0
        elif rc == 8:
            dns_hj = 1.0
            syn_ok = 0.0 if rng.random() < 0.5 else 1.0
            fail_rst = 1.0 - syn_ok
            fail_ms = rng.uniform(15.0, 90.0)
            win[[14]] = 1.0
        elif rc == 9:
            fail_403 = 1.0
            bytes_recv = float(rng.integers(600, 4000))
            fail_ms = syn_rtt * rng.uniform(1.8, 3.2)
            probe = 5
            win[[15]] = 1.0
        elif rc == 10:
            fail_429 = 1.0
            bytes_recv = float(rng.integers(300, 2000))
            fail_ms = syn_rtt * rng.uniform(1.6, 3.0)
            win[[0]] = 1.0
        elif rc == 11:
            syn_ok = 0.0
            syn_rtt = 0.0
            fail_to = 1.0
            fail_ms = rng.uniform(5.0, 80.0)
            win[[0]] = 1.0

        ratio = min(fail_ms / max(syn_rtt, 1.0), 3.0) / 3.0 if syn_ok > 0.5 else 1.0
        X[i] = [
            cell, v6, (mtu - 1280.0) / 220.0,
            1.0 if proto == "tls" else 0.0,
            1.0 if proto == "http" else 0.0,
            1.0 if proto == "quic" else 0.0,
            1.0 if proto == "binary_noise" else 0.0,
            ch_bytes / 1500.0, pq_ech, syn_ok,
            math.log1p(syn_rtt) / 6.0, math.log1p(fail_ms) / 8.0, ratio,
            fail_rst, fail_to, fail_eof, fail_16k, fail_403, fail_429, dns_hj,
            math.log1p(bytes_recv) / 12.0, min(retrans, 10.0) / 10.0,
            diff_neutral, diff_domestic,
        ]
        y_rc[i] = rc
        y_probe[i] = probe
        y_strat[i] = win

    return X, y_rc, y_probe, y_strat, asn_ids


class BootfiBaseNet(nn.Module):
    def __init__(self, in_dim=24, n_rc=12, n_pr=6, n_st=16):
        super().__init__()
        self.enc = nn.Sequential(
            nn.Linear(in_dim, 128), nn.GELU(), nn.LayerNorm(128),
            nn.Linear(128, 128), nn.GELU(), nn.LayerNorm(128),
            nn.Linear(128, 64), nn.GELU(),
        )
        self.h_rc = nn.Linear(64, n_rc)
        self.h_pr = nn.Linear(64, n_pr)
        self.h_st = nn.Linear(64, n_st)

    def forward(self, x):
        h = self.enc(x)
        return self.h_rc(h), self.h_pr(h), self.h_st(h)


class BootfiNanoNet(nn.Module):
    def __init__(self, in_dim=24, n_rc=12, n_pr=6, n_st=16):
        super().__init__()
        self.fc1 = nn.Linear(in_dim, 48)
        self.fc2 = nn.Linear(48, 32)
        self.out = nn.Linear(32, n_rc + n_pr + n_st)

    def forward(self, x):
        h = F.relu(self.fc1(x))
        h = F.relu(self.fc2(h))
        o = self.out(h)
        return o[:, :12], o[:, 12:18], o[:, 18:]


def quantize_i8(arr):
    max_abs = float(np.max(np.abs(arr))) + 1e-8
    scale = max_abs / 127.0
    q = np.clip(np.round(arr / scale), -127, 127).astype(np.int8)
    return q, scale


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--episodes", type=int, default=48000)
    parser.add_argument("--epochs-base", type=int, default=12)
    parser.add_argument("--epochs-nano", type=int, default=15)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--out-dir", type=str, default="out/sim2real")
    args = parser.parse_args()

    torch.manual_seed(args.seed)
    np.random.seed(args.seed)
    os.makedirs(args.out_dir, exist_ok=True)

    t0 = time.time()
    X, y_rc, y_probe, y_strat, asn_ids = generate_sim_dataset(args.episodes, seed=args.seed)
    val_mask = asn_ids >= 48
    train_mask = ~val_mask

    X_tr = torch.from_numpy(X[train_mask])
    y_rc_tr = torch.from_numpy(y_rc[train_mask])
    y_pr_tr = torch.from_numpy(y_probe[train_mask])
    y_st_tr = torch.from_numpy(y_strat[train_mask])

    base = BootfiBaseNet()
    opt = torch.optim.AdamW(base.parameters(), lr=3e-3, weight_decay=1e-4)
    for _ in range(args.epochs_base):
        base.train()
        perm = torch.randperm(len(X_tr))
        for k in range(0, len(X_tr), 512):
            idx = perm[k:k + 512]
            l_rc, l_pr, l_st = base(X_tr[idx])
            loss = (
                F.cross_entropy(l_rc, y_rc_tr[idx])
                + 0.7 * F.cross_entropy(l_pr, y_pr_tr[idx])
                + 1.2 * F.binary_cross_entropy_with_logits(l_st, y_st_tr[idx])
            )
            opt.zero_grad()
            loss.backward()
            opt.step()

    base.eval()
    with torch.no_grad():
        t_rc_tr, t_pr_tr, t_st_tr = base(X_tr)

    nano = BootfiNanoNet()
    opt_n = torch.optim.AdamW(nano.parameters(), lr=4e-3, weight_decay=1e-4)
    T = 2.0
    for _ in range(args.epochs_nano):
        nano.train()
        perm = torch.randperm(len(X_tr))
        for k in range(0, len(X_tr), 512):
            idx = perm[k:k + 512]
            s_rc, s_pr, s_st = nano(X_tr[idx])
            loss_hard = (
                F.cross_entropy(s_rc, y_rc_tr[idx])
                + 0.7 * F.cross_entropy(s_pr, y_pr_tr[idx])
                + 1.2 * F.binary_cross_entropy_with_logits(s_st, y_st_tr[idx])
            )
            loss_kd = (
                F.kl_div(F.log_softmax(s_rc / T, dim=1), F.softmax(t_rc_tr[idx] / T, dim=1), reduction="batchmean") * (T * T)
                + 0.5 * F.kl_div(F.log_softmax(s_pr / T, dim=1), F.softmax(t_pr_tr[idx] / T, dim=1), reduction="batchmean") * (T * T)
                + F.mse_loss(torch.sigmoid(s_st), torch.sigmoid(t_st_tr[idx]))
            )
            loss = 0.5 * loss_hard + 0.5 * loss_kd
            opt_n.zero_grad()
            loss.backward()
            opt_n.step()

    X_val = torch.from_numpy(X[val_mask])
    y_rc_val = torch.from_numpy(y_rc[val_mask])
    y_pr_val = torch.from_numpy(y_probe[val_mask])
    y_st_val = torch.from_numpy(y_strat[val_mask])

    def evaluate_model(model):
        model.eval()
        with torch.no_grad():
            l_rc, l_pr, l_st = model(X_val)
            val_loss = float(
                F.cross_entropy(l_rc, y_rc_val)
                + 0.7 * F.cross_entropy(l_pr, y_pr_val)
                + 1.2 * F.binary_cross_entropy_with_logits(l_st, y_st_val)
            )
            rc_acc = float((l_rc.argmax(dim=1) == y_rc_val).float().mean())
            pr_acc = float((l_pr.argmax(dim=1) == y_pr_val).float().mean())
            return {"val_loss": round(val_loss, 5), "rc_acc": round(rc_acc, 5), "probe_acc": round(pr_acc, 5)}

    base_metrics = evaluate_model(base)
    nano_metrics = evaluate_model(nano)

    layers = {}
    total_bytes = 0
    for name, layer in [("fc1", nano.fc1), ("fc2", nano.fc2), ("out", nano.out)]:
        qw, sw = quantize_i8(layer.weight.detach().numpy())
        b = layer.bias.detach().numpy().astype(np.float32)
        layers[name] = {
            "shape": list(qw.shape),
            "scale": float(sw),
            "weights_i8": qw.flatten().tolist(),
            "bias_f32": [round(float(x), 6) for x in b.tolist()],
        }
        total_bytes += qw.size + b.size * 4

    torch.save(base.state_dict(), os.path.join(args.out_dir, "bootfi_base_v0_1.pt"))
    with open(os.path.join(args.out_dir, "bootfi_nano_v0_1.json"), "w") as f:
        json.dump(
            {
                "model_version": "nano-v0.1-sim2real",
                "total_bytes": int(total_bytes),
                "base_val": base_metrics,
                "nano_val": nano_metrics,
                "layers": layers,
            },
            f,
        )
    print(f"Done in {time.time() - t0:.2f}s | nano_bytes={total_bytes} | base_val={base_metrics} | nano_val={nano_metrics}")


if __name__ == "__main__":
    main()
