#!/usr/bin/env python
"""Construit le jeu de données du laboratoire : conn.log + ssl.log de chaque capture Zeek,
variables de fenêtre, et étiquettes tirées de lab/captures/<nom>.scenarios.jsonl.

Étiquette : une connexion partie de l'attaquant pendant une attaque notée prend le nom de
l'attaque ; tout le reste est « benign ». Les connexions de l'attaquant hors des fenêtres
notées sont écartées (ni normales ni attaque)."""
import argparse
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from idsdemo import add_features, join_conn_ssl, read_zeek_json  # noqa: E402


def read_scenarios(path):
    return [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]


def label_flows(df, scenarios, pre=1.0, post=3.0):
    df = df.copy()
    df["scenario"] = "benign"
    attackers = {s["src"] for s in scenarios}
    labelled = pd.Series(False, index=df.index)
    for s in scenarios:
        m = ((df["id.orig_h"] == s["src"]) & (df["ts"] >= s["start"] - pre)
             & (df["ts"] <= s["end"] + post) & ~labelled)
        df.loc[m, "scenario"] = s["scenario"]
        labelled |= m
    stray = df["id.orig_h"].isin(attackers) & ~labelled
    df = df[~stray].copy()
    df["label"] = (df["scenario"] != "benign").astype(int)
    return df


def build_capture(lab_dir: Path, name: str) -> pd.DataFrame:
    zdir = lab_dir / "captures" / "zeek" / name
    conn = read_zeek_json(zdir / "conn.log")
    ssl = read_zeek_json(zdir / "ssl.log") if (zdir / "ssl.log").exists() else None
    df = add_features(join_conn_ssl(conn, ssl))
    df = label_flows(df, read_scenarios(lab_dir / "captures" / f"{name}.scenarios.jsonl"))
    df["capture"] = name
    return df


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--lab-dir", default=str(Path(__file__).resolve().parents[1] / "lab"))
    ap.add_argument("--names", nargs="+", required=True, help="ex. train_a train_b test_c")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parents[1] /
                                         "data" / "lab_tls_flows.parquet"))
    a = ap.parse_args()
    frames = [build_capture(Path(a.lab_dir), n) for n in a.names]
    df = pd.concat(frames, ignore_index=True)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(a.out)
    print(df.groupby(["capture", "scenario"]).size().to_string())
    print(f"\n{len(df)} flux écrits dans {a.out}")


if __name__ == "__main__":
    main()
