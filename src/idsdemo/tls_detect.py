"""Détection des attaques connues dans le trafic chiffré : règles sur les métadonnées
(fiables, explicables) et modèle Random Forest (complément)."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from .scoring import MODELS_DIR, severity_from_score
from .tls_features import prepare

TLS_MODEL_PATH = MODELS_DIR / "tls_rf.joblib"

# Gravité fixée par type de détection par règle.
RULE_SEVERITY = {"tls_beacon": "HIGH", "tls_burst": "HIGH", "port_scan": "MEDIUM"}


@dataclass
class Thresholds:
    beacon_min_flows: int = 5        # flux précédents vers la même destination
    beacon_max_iat_cv: float = 0.25  # régularité des intervalles (0 = métronome)
    beacon_max_bytes_cv: float = 0.5
    beacon_min_iat: float = 1.0
    beacon_max_iat: float = 60.0
    burst_flows_10s: int = 60        # connexions depuis une source en 10 s
    scan_ports_10s: int = 15         # ports de destination distincts en 10 s


def detect(row, th: Thresholds = Thresholds()) -> list[str]:
    """Renvoie les raisons de détection par règle pour une ligne de flux enrichi."""
    reasons = []
    cv, bcv = row["pair_iat_cv"], row["pair_bytes_cv"]
    if (row["pair_cnt"] >= th.beacon_min_flows
            and 0 <= cv <= th.beacon_max_iat_cv
            and th.beacon_min_iat <= row["pair_iat_mean"] <= th.beacon_max_iat
            and 0 <= bcv <= th.beacon_max_bytes_cv):
        reasons.append("tls_beacon")
    if row["src_cnt_10"] >= th.burst_flows_10s:
        reasons.append("tls_burst")
    if row["src_dports_10"] >= th.scan_ports_10s:
        reasons.append("port_scan")
    return reasons


def detect_frame(df: pd.DataFrame, th: Thresholds = Thresholds()) -> list[list[str]]:
    return [detect(r, th) for _, r in df.iterrows()]


class TlsScorer:
    """Charge le modèle entraîné par scripts/train_tls.py."""

    def __init__(self, path: str | Path = TLS_MODEL_PATH):
        bundle = joblib.load(path)
        self.pipe = bundle["pipe"]
        self.num, self.cat = bundle["num"], bundle["cat"]
        self.variant = bundle.get("variant", "")

    def score(self, df: pd.DataFrame) -> np.ndarray:
        return self.pipe.predict_proba(prepare(df, self.num, self.cat))[:, 1]


def _base(row) -> dict:
    return {
        "src_ip": str(row.get("id.orig_h", "")),
        "dst_ip": str(row.get("id.resp_h", "")),
        "dst_port": str(int(row["id.resp_p"])) if row.get("id.resp_p") == row.get("id.resp_p") else "",
        "proto": str(row.get("proto", "")),
        "service": str(row.get("service", "")),
        "conn_state": str(row.get("conn_state", "")),
        "uid": str(row.get("uid", "")),
        "zeek_ts": str(row.get("ts", "")),
        "tls_version": str(row.get("tls_version", "-")),
        "sni": str(row.get("tls_server_name", "") if row.get("tls_server_name") == row.get("tls_server_name") else ""),
    }


def alerts_for(df: pd.DataFrame, scorer: TlsScorer | None, threshold: float = 0.5,
               th: Thresholds = Thresholds()):
    """Un dict d'alerte par détection : une par raison de règle, une par score du modèle."""
    scores = scorer.score(df) if scorer is not None else [None] * len(df)
    for (_, row), s in zip(df.iterrows(), scores):
        for reason in detect(row, th):
            a = _base(row)
            a.update({"model": "tls-rules", "detector": "rule", "reason": reason,
                      "severity": RULE_SEVERITY[reason], "verdict": "MALICIOUS",
                      "score": round(float(s), 4) if s is not None else ""})
            yield {"ids": a}
        if s is not None and s >= threshold:
            a = _base(row)
            a.update({"model": "tls-rf", "detector": "model", "reason": "ml_score",
                      "severity": severity_from_score(float(s)), "verdict": "MALICIOUS",
                      "score": round(float(s), 4)})
            yield {"ids": a}


def dumps(alert: dict) -> str:
    return json.dumps(alert, ensure_ascii=False, separators=(",", ":"))
