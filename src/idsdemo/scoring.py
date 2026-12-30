"""Scoring de flux Zeek conn.log avec le modèle XGBoost entraîné sur IoT-23."""
from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

NUM = ["id.orig_p", "id.resp_p", "duration", "orig_bytes", "resp_bytes",
       "missed_bytes", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]
CAT = ["proto", "service", "conn_state", "history"]

ALERT_THRESHOLD = 0.5   # score >= 0.5 -> alerte MALICIOUS (comme iot23_alerts.csv)
MEDIUM_THRESHOLD = 0.7  # 0.7 <= score < 0.9 -> MEDIUM
HIGH_THRESHOLD = 0.9    # score >= 0.9 -> HIGH

MODELS_DIR = Path(__file__).resolve().parents[2] / "models"


def severity_from_score(score: float) -> str:
    """LOW < 0.7 <= MEDIUM < 0.9 <= HIGH (seuils relevés dans iot23_alerts.csv)."""
    if score >= HIGH_THRESHOLD:
        return "HIGH"
    if score >= MEDIUM_THRESHOLD:
        return "MEDIUM"
    return "LOW"


def read_flows(path: str | Path) -> pd.DataFrame:
    """Lit un conn.log au format parquet, csv ou JSON lines (Zeek en JSON)."""
    p = Path(path)
    if p.suffix == ".parquet":
        df = pd.read_parquet(p)
    elif p.suffix == ".csv":
        df = pd.read_csv(p)
    elif p.suffix in (".json", ".jsonl", ".log"):
        df = pd.read_json(p, lines=True)
    else:
        raise ValueError(f"Format non géré : {p.suffix}")
    return df


def normalize_zeek(df: pd.DataFrame) -> pd.DataFrame:
    """Aligne un conn.log Zeek (JSON) sur la convention d'entraînement IoT-23.

    Zeek en JSON OMET les champs sans valeur, alors que les données d'entraînement
    contiennent "-". Sans cette étape, un service absent deviendrait la catégorie
    inconnue "nan" au lieu de "-" (92 % du jeu d'entraînement) et le score changerait.
    """
    out = df.copy()
    for c in NUM:
        if c not in out.columns:
            out[c] = np.nan
    for c in CAT:
        if c not in out.columns:
            out[c] = "-"
        out[c] = out[c].where(out[c].notna(), "-").astype(str)
    return out


def _clean(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    for c in NUM:
        out[c] = pd.to_numeric(out[c].replace("-", np.nan), errors="coerce")
    for c in CAT:
        out[c] = out[c].astype(str)
    return out


class FlowScorer:
    def __init__(self, models_dir: str | Path = MODELS_DIR):
        d = Path(models_dir)
        self.pre = joblib.load(d / "iot23_preprocessor.joblib")
        self.model = joblib.load(d / "xgboost.joblib")

    def score(self, flows: pd.DataFrame) -> np.ndarray:
        X = self.pre.transform(_clean(flows)[NUM + CAT])
        return self.model.predict_proba(X)[:, 1]

    def to_alerts(self, flows: pd.DataFrame, threshold: float = ALERT_THRESHOLD):
        """Génère un dict par flux dont le score dépasse le seuil."""
        scores = self.score(flows)
        for (_, row), s in zip(flows.iterrows(), scores):
            if s < threshold:
                continue
            yield {
                "ids": {
                    "model": "xgboost-iot23",
                    "score": round(float(s), 4),
                    "severity": severity_from_score(float(s)),
                    "verdict": "MALICIOUS",
                    "src_ip": str(row.get("id.orig_h", "")),
                    "dst_ip": str(row.get("id.resp_h", "")),
                    "dst_port": str(row.get("id.resp_p", "")),
                    "proto": str(row.get("proto", "")),
                    "service": str(row.get("service", "")),
                    "conn_state": str(row.get("conn_state", "")),
                    "uid": str(row.get("uid", "")),
                    "zeek_ts": str(row.get("ts", "")),
                }
            }


def dumps(alert: dict) -> str:
    return json.dumps(alert, ensure_ascii=False, separators=(",", ":"))
