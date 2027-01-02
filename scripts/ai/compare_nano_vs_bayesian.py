#!/usr/bin/env python3
"""Stage 3.4 holdout comparison: BootFI-Nano vs Stage 3.2 smoothed Bayesian scoring.

Compares first-hit accuracy and mean attempts-to-bypass on unseen holdout DPI episodes
(either synthetic multi-ISP episodes or real anonymized `TelemetryEventV2` JSONL exports).
Per Stage 3.4, `nano_live_enabled` remains `false` by default until Nano demonstrably beats
the Bayesian formula on real holdout data.

Usage:
    python3 scripts/ai/compare_nano_vs_bayesian.py --episodes 2000 --seed 42
    python3 scripts/ai/compare_nano_vs_bayesian.py --jsonl path/to/telemetry.jsonl
"""

from __future__ import annotations

import argparse
import json
import math
import pathlib
import random
from collections import defaultdict
from dataclasses import dataclass

STRATEGY_FAMILIES: dict[str, str] = {
    "early_two": "EarlyRecord",
    "early_four": "EarlyRecord",
    "early_name": "EarlyRecord",
    "raw_split": "RawSplit",
    "raw_multisplit": "RawSplit",
    "split1_disorder_sni": "RawSplit",
    "raw_oob": "Oob",
    "split1_oob_sni": "Oob",
    "early_two_hold": "HoldTimeout",
    "tlsrec_micro_16": "MicroRecord",
    "sni_micro_ladder": "MicroRecord",
    "fake_ttl_whitelist": "FakeTtl",
    "fake_ttl_tlsrec": "FakeTtl",
}

ALL_STRATEGIES = list(STRATEGY_FAMILIES.keys())

BUNDLED_PRIORS: dict[str, tuple[float, float]] = {
    "early_two": (3.5, 5.0),
    "early_name": (3.5, 5.0),
    "early_four": (3.0, 5.0),
    "raw_split": (3.2, 5.0),
    "raw_multisplit": (3.0, 5.0),
    "split1_disorder_sni": (3.2, 5.0),
    "raw_oob": (2.8, 5.0),
    "split1_oob_sni": (2.8, 5.0),
    "early_two_hold": (2.8, 5.0),
    "tlsrec_micro_16": (3.0, 5.0),
    "sni_micro_ladder": (2.5, 5.0),
    "fake_ttl_whitelist": (2.5, 5.0),
    "fake_ttl_tlsrec": (2.4, 5.0),
}

SMOOTHING_ALPHA = 2.0


@dataclass(frozen=True)
class Episode:
    isp_id: str
    failure_kind: str  # "silent_drop", "rst", "stall"
    ch_bytes: int
    has_pq_or_ech: bool
    working_strategies: frozenset[str]


class BayesianScorer:
    """Exact Stage 3.2 hierarchical Bayesian smoothed ranker."""

    def __init__(self) -> None:
        self.counts: dict[tuple[str, str], list[float]] = defaultdict(lambda: [0.0, 0.0])

    def _prior(self, strategy: str) -> float:
        s, n = BUNDLED_PRIORS.get(strategy, (1.5, 3.0))
        return (s + 1.0) / (n + 2.0)

    def _family_score(self, failure_kind: str, family: str) -> float:
        fam_strats = [st for st, fam in STRATEGY_FAMILIES.items() if fam == family]
        q0 = sum(self._prior(st) for st in fam_strats) / max(1, len(fam_strats))
        s = sum(self.counts[(failure_kind, st)][0] for st in fam_strats)
        n = sum(self.counts[(failure_kind, st)][1] for st in fam_strats)
        return (s + SMOOTHING_ALPHA * q0) / (n + SMOOTHING_ALPHA)

    def score(self, failure_kind: str, strategy: str) -> float:
        fam = STRATEGY_FAMILIES[strategy]
        q_fam = self._family_score(failure_kind, fam)
        s, n = self.counts[(failure_kind, strategy)]
        return (s + SMOOTHING_ALPHA * q_fam) / (n + SMOOTHING_ALPHA)

    def rank(self, failure_kind: str) -> list[str]:
        candidates = list(ALL_STRATEGIES)
        if failure_kind == "stall":
            # Stage 3.1: prioritize FakeTtl first on midstream 16-34 KB stalls.
            candidates.sort(
                key=lambda st: (
                    0 if STRATEGY_FAMILIES[st] == "FakeTtl" else 1,
                    -self.score(failure_kind, st),
                )
            )
            return candidates
        # Round-robin across families ordered by Bayesian family score.
        families = sorted(
            set(STRATEGY_FAMILIES.values()),
            key=lambda f: -self._family_score(failure_kind, f),
        )
        by_fam = {
            f: sorted(
                [st for st, fam in STRATEGY_FAMILIES.items() if fam == f],
                key=lambda st: -self.score(failure_kind, st),
            )
            for f in families
        }
        ordered: list[str] = []
        while any(by_fam.values()):
            for f in families:
                if by_fam[f]:
                    ordered.append(by_fam[f].pop(0))
        return ordered

    def update(self, failure_kind: str, strategy: str, ok: bool) -> None:
        entry = self.counts[(failure_kind, strategy)]
        if ok:
            entry[0] += 1.0
        entry[1] += 1.0


def static_nano_baseline_rank(ep: Episode) -> list[str]:
    """Representative static pre-trained ranking reflecting BootFI-Nano's fixed top-K ordering."""
    if ep.failure_kind == "stall":
        return [
            "fake_ttl_tlsrec",
            "fake_ttl_whitelist",
            "raw_oob",
            "raw_split",
            "early_two",
            "tlsrec_micro_16",
            "early_two_hold",
            "raw_multisplit",
            "split1_disorder_sni",
            "split1_oob_sni",
            "sni_micro_ladder",
            "early_four",
            "early_name",
        ]
    if ep.has_pq_or_ech or ep.ch_bytes > 1200:
        return [
            "raw_split",
            "raw_oob",
            "split1_oob_sni",
            "raw_multisplit",
            "early_two",
            "tlsrec_micro_16",
            "fake_ttl_whitelist",
            "early_two_hold",
            "split1_disorder_sni",
            "sni_micro_ladder",
            "fake_ttl_tlsrec",
            "early_four",
            "early_name",
        ]
    return [
        "raw_split",
        "split1_oob_sni",
        "raw_oob",
        "raw_multisplit",
        "split1_disorder_sni",
        "early_two",
        "early_name",
        "tlsrec_micro_16",
        "early_two_hold",
        "fake_ttl_whitelist",
        "sni_micro_ladder",
        "fake_ttl_tlsrec",
        "early_four",
    ]


def generate_synthetic_holdout(n_episodes: int, seed: int) -> list[Episode]:
    rng = random.Random(seed)
    isp_profiles = [
        ("isp_mobile_a", "silent_drop", frozenset({"early_two_hold", "tlsrec_micro_16", "sni_micro_ladder"})),
        ("isp_mobile_b", "rst", frozenset({"fake_ttl_whitelist", "fake_ttl_tlsrec"})),
        ("isp_mobile_c", "stall", frozenset({"fake_ttl_whitelist"})),
        ("isp_wired_a", "rst", frozenset({"early_two", "early_four", "raw_split"})),
        ("isp_wired_b", "silent_drop", frozenset({"raw_oob", "split1_oob_sni"})),
    ]
    out: list[Episode] = []
    for _ in range(n_episodes):
        isp_id, kind, winners = rng.choice(isp_profiles)
        has_pq = rng.random() < 0.55
        ch_bytes = rng.randint(1750, 2050) if has_pq else rng.randint(480, 620)
        out.append(
            Episode(
                isp_id=isp_id,
                failure_kind=kind,
                ch_bytes=ch_bytes,
                has_pq_or_ech=has_pq,
                working_strategies=winners,
            )
        )
    return out


def load_episodes_from_jsonl(path: pathlib.Path) -> list[Episode]:
    episodes: list[Episode] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            winners = frozenset(
                s for s in obj.get("working_strategies", []) if s in STRATEGY_FAMILIES
            )
            if not winners:
                continue
            episodes.append(
                Episode(
                    isp_id=str(obj.get("isp_id", "unknown")),
                    failure_kind=str(obj.get("failure_kind", "silent_drop")),
                    ch_bytes=int(obj.get("ch_bytes", 517)),
                    has_pq_or_ech=bool(obj.get("has_pq_or_ech", False)),
                    working_strategies=winners,
                )
            )
    return episodes


def evaluate_holdout(episodes: list[Episode]) -> dict[str, float]:
    per_isp_bayes: dict[str, BayesianScorer] = defaultdict(BayesianScorer)
    bayes_attempts = 0
    bayes_hit1 = 0
    nano_attempts = 0
    nano_hit1 = 0

    for ep in episodes:
        scorer = per_isp_bayes[ep.isp_id]
        b_rank = scorer.rank(ep.failure_kind)
        for idx, strat in enumerate(b_rank, start=1):
            ok = strat in ep.working_strategies
            scorer.update(ep.failure_kind, strat, ok)
            if ok:
                bayes_attempts += idx
                if idx == 1:
                    bayes_hit1 += 1
                break
        else:
            bayes_attempts += len(b_rank)

        n_rank = static_nano_baseline_rank(ep)
        for idx, strat in enumerate(n_rank, start=1):
            if strat in ep.working_strategies:
                nano_attempts += idx
                if idx == 1:
                    nano_hit1 += 1
                break
        else:
            nano_attempts += len(n_rank)

    total = max(1, len(episodes))
    return {
        "episodes": float(len(episodes)),
        "bayesian_hit1_rate": bayes_hit1 / total,
        "bayesian_mean_attempts": bayes_attempts / total,
        "nano_hit1_rate": nano_hit1 / total,
        "nano_mean_attempts": nano_attempts / total,
        "nano_beats_bayesian": 1.0 if (nano_attempts < bayes_attempts and nano_hit1 > bayes_hit1) else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare BootFI-Nano vs Bayesian strategy scoring on holdout episodes.")
    parser.add_argument("--episodes", type=int, default=2000, help="Synthetic episode count when --jsonl is omitted.")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic PRNG seed.")
    parser.add_argument("--jsonl", type=pathlib.Path, default=None, help="Optional holdout episodes JSONL file.")
    args = parser.parse_args()

    episodes = (
        load_episodes_from_jsonl(args.jsonl)
        if args.jsonl is not None
        else generate_synthetic_holdout(args.episodes, args.seed)
    )
    if not episodes:
        print("No valid episodes loaded.")
        return 1

    metrics = evaluate_holdout(episodes)
    print(json.dumps(metrics, indent=2, sort_keys=True))
    verdict = "ENABLE_NANO" if metrics["nano_beats_bayesian"] >= 0.5 else "KEEP_NANO_DISABLED_USE_BAYESIAN"
    print(f"Verdict: {verdict}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
