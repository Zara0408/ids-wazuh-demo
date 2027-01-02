"""Caractéristiques pour le trafic chiffré : conn.log + ssl.log de Zeek, plus des
fenêtres glissantes par source. Le même code sert à l'entraînement (hors ligne) et
au temps réel, pour que les deux voient exactement les mêmes champs."""
from __future__ import annotations

import json
from collections import Counter, deque
from pathlib import Path

import numpy as np
import pandas as pd

# Champs de conn.log. On n'utilise ni les adresses IP ni le port source (éphémère) :
# le modèle ne doit pas apprendre « qui » mais « comment ».
CONN_NUM = ["id.resp_p", "duration", "orig_bytes", "resp_bytes", "missed_bytes",
            "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]
CONN_CAT = ["proto", "service", "conn_state", "history"]

# Champs de ssl.log visibles même en TLS 1.3 (le certificat, lui, est chiffré en 1.3).
TLS_NUM = ["tls_present", "tls_has_sni", "tls_sni_len", "tls_resumed", "tls_established"]
TLS_CAT = ["tls_version", "tls_cipher", "tls_curve", "tls_alpn"]

# Comportement d'une source dans le temps (fenêtres glissantes).
WIN_NUM = ["pair_cnt", "pair_iat_mean", "pair_iat_cv", "pair_bytes_cv",
           "src_cnt_10", "src_dports_10"]

# Trois jeux de variables pour mesurer l'apport de chaque couche.
FEATURE_SETS = {
    "conn": (CONN_NUM, CONN_CAT),
    "conn+window": (CONN_NUM + WIN_NUM, CONN_CAT),
    "conn+window+tls": (CONN_NUM + WIN_NUM + TLS_NUM, CONN_CAT + TLS_CAT),
}


def read_zeek_json(path: str | Path) -> pd.DataFrame:
    """Lit un journal Zeek en JSON lines (LogAscii::use_json=T)."""
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            if line.startswith("#"):
                raise ValueError(f"{path} est au format TSV : relancer Zeek avec "
                                 "LogAscii::use_json=T")
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return pd.DataFrame(rows)


_SSL_COLS = {"version": "tls_version", "cipher": "tls_cipher", "curve": "tls_curve",
             "server_name": "tls_server_name", "resumed": "tls_resumed_raw",
             "established": "tls_established_raw", "next_protocol": "tls_alpn"}


def join_conn_ssl(conn: pd.DataFrame, ssl: pd.DataFrame | None = None) -> pd.DataFrame:
    """Joint ssl.log à conn.log sur uid. Les connexions sans TLS gardent des champs vides."""
    df = conn.copy()
    if ssl is None or ssl.empty or "uid" not in ssl.columns:
        for new in _SSL_COLS.values():
            df[new] = np.nan
        df["tls_present"] = 0
        return df
    s = ssl.drop_duplicates("uid", keep="first")
    keep = ["uid"] + [c for c in _SSL_COLS if c in s.columns]
    s = s[keep].rename(columns=_SSL_COLS)
    df = df.merge(s, on="uid", how="left")
    for new in _SSL_COLS.values():
        if new not in df.columns:
            df[new] = np.nan
    df["tls_present"] = df["uid"].isin(s["uid"]).astype(int)
    return df


def _normalize(df: pd.DataFrame) -> pd.DataFrame:
    """Types propres, valeurs manquantes à la convention "-" ; ajoute les champs TLS fixes."""
    out = df.copy()
    for c in CONN_NUM + ["ts"]:
        if c not in out.columns:
            out[c] = np.nan
        out[c] = pd.to_numeric(out[c].replace("-", np.nan), errors="coerce")
    for c in CONN_CAT:
        if c not in out.columns:
            out[c] = "-"
        out[c] = out[c].where(out[c].notna(), "-").astype(str)
    for c in ("id.orig_h", "id.resp_h"):
        if c not in out.columns:
            out[c] = ""
    for c in _SSL_COLS.values():
        if c not in out.columns:
            out[c] = np.nan
    if "tls_present" not in out.columns:
        out["tls_present"] = 0
    sni = out["tls_server_name"].fillna("").astype(str)
    out["tls_has_sni"] = (sni != "").astype(int)
    out["tls_sni_len"] = sni.str.len()
    out["tls_resumed"] = (out["tls_resumed_raw"] == True).astype(int)  # noqa: E712
    out["tls_established"] = (out["tls_established_raw"] == True).astype(int)  # noqa: E712
    for c in TLS_CAT:
        out[c] = out[c].where(out[c].notna(), "-").astype(str)
    return out


class WindowFeatures:
    """État glissant par source et par paire (source, destination, port).

    Les statistiques d'un flux ne portent que sur les flux PRÉCÉDENTS : le flux courant
    n'est ajouté à l'historique qu'après le calcul. Les flux doivent arriver dans l'ordre
    de FIN de connexion, comme dans conn.log en direct."""

    def __init__(self, pair_window: float = 120.0, src_window: float = 10.0,
                 last_n: int = 8):
        self.pair_window = pair_window
        self.src_window = src_window
        self.last_n = last_n
        self._pairs: dict[tuple, deque] = {}
        self._srcs: dict[str, tuple[deque, Counter]] = {}
        self._calls = 0

    def update(self, src: str, dst: str, dport, ts: float, orig_bytes) -> dict:
        ts = float(ts) if ts == ts else 0.0
        ob = float(orig_bytes) if orig_bytes == orig_bytes and orig_bytes is not None else 0.0
        try:
            dp = int(dport)
        except (TypeError, ValueError):
            dp = -1

        dq = self._pairs.setdefault((src, dst, dp), deque())
        while dq and dq[0][0] < ts - self.pair_window:
            dq.popleft()
        pair_cnt = len(dq)
        iat_mean, iat_cv, bytes_cv = 0.0, -1.0, -1.0
        recent = list(dq)[-self.last_n:]
        if len(recent) >= 4:
            iats = np.diff(np.sort([r[0] for r in recent]))
            m = float(iats.mean())
            iat_mean = m
            iat_cv = float(iats.std() / m) if m > 1e-6 else -1.0
            b = np.array([r[1] for r in recent], dtype=float)
            bm = float(b.mean())
            bytes_cv = float(b.std() / bm) if bm > 1e-6 else -1.0
        dq.append((ts, ob))

        d, ports = self._srcs.setdefault(src, (deque(), Counter()))
        while d and d[0][0] < ts - self.src_window:
            _, p = d.popleft()
            ports[p] -= 1
            if ports[p] <= 0:
                del ports[p]
        src_cnt, src_ports = len(d), len(ports)
        d.append((ts, dp))
        ports[dp] += 1

        self._calls += 1
        if self._calls % 5000 == 0:
            self._gc(ts)
        return {"pair_cnt": pair_cnt, "pair_iat_mean": iat_mean, "pair_iat_cv": iat_cv,
                "pair_bytes_cv": bytes_cv, "src_cnt_10": src_cnt, "src_dports_10": src_ports}

    def _gc(self, now: float) -> None:
        for k in [k for k, q in self._pairs.items()
                  if not q or q[-1][0] < now - self.pair_window]:
            del self._pairs[k]
        for k in [k for k, (q, _) in self._srcs.items()
                  if not q or q[-1][0] < now - self.src_window]:
            del self._srcs[k]


def add_features(df: pd.DataFrame, wf: WindowFeatures | None = None) -> pd.DataFrame:
    """Normalise, trie par fin de connexion, ajoute les variables de fenêtre.

    Passer le même `wf` d'un appel à l'autre garde l'état entre deux lots (temps réel)."""
    wf = wf or WindowFeatures()
    out = _normalize(df)
    out["_end"] = out["ts"] + out["duration"].fillna(0)
    out = out.sort_values("_end", kind="stable").reset_index(drop=True)
    feats = [wf.update(s, d, p, t, b) for s, d, p, t, b in
             zip(out["id.orig_h"], out["id.resp_h"], out["id.resp_p"],
                 out["ts"], out["orig_bytes"])]
    out = pd.concat([out, pd.DataFrame(feats, index=out.index)], axis=1)
    return out.drop(columns="_end")


def prepare(df: pd.DataFrame, num: list[str], cat: list[str]) -> pd.DataFrame:
    """Sélectionne les colonnes du modèle : numériques sans trou, catégories en texte."""
    X = pd.DataFrame(index=df.index)
    for c in num:
        X[c] = pd.to_numeric(df[c], errors="coerce").fillna(-1.0)
    for c in cat:
        X[c] = df[c].where(df[c].notna(), "-").astype(str)
    return X


def build_from_logs(log_dir: str | Path) -> pd.DataFrame:
    """Lit conn.log et ssl.log (JSON) d'un dossier Zeek et renvoie les flux enrichis."""
    d = Path(log_dir)
    conn = read_zeek_json(d / "conn.log")
    ssl_path = d / "ssl.log"
    ssl = read_zeek_json(ssl_path) if ssl_path.exists() else None
    return add_features(join_conn_ssl(conn, ssl))
