#!/usr/bin/env python
"""Entraîne le Random Forest du trafic chiffré et mesure l'apport de chaque couche.

Évaluation « une capture à la fois » : on entraîne sur toutes les captures sauf une, on teste
sur celle qu'on a laissée de côté, pour chaque capture (jamais de découpage au hasard au
sein d'une capture). Trois jeux de variables sont comparés : conn / conn+window /
conn+window+tls. Le modèle final (toutes les captures) est enregistré dans models/tls_rf.joblib.

Option --real-train : dossiers Zeek de trafic normal réel ajoutés à l'entraînement (étiquetés
normaux, jamais mis de côté pour le test).
Option --real-benign : dossier Zeek d'un AUTRE trafic normal réel (conn.log + ssl.log) pour
mesurer le taux de fausses alertes hors laboratoire. Il ne doit pas faire partie de --real-train."""
import argparse
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from idsdemo import FEATURE_SETS, build_from_logs, detect, prepare  # noqa: E402


def make_pipe(num, cat, seed=0):
    pre = ColumnTransformer([("cat", OneHotEncoder(handle_unknown="ignore",
                                                   sparse_output=False), cat)],
                            remainder="passthrough")
    rf = RandomForestClassifier(n_estimators=300, class_weight="balanced_subsample",
                                min_samples_leaf=2, n_jobs=-1, random_state=seed)
    return Pipeline([("pre", pre), ("rf", rf)])


def fit(df, num, cat):
    pipe = make_pipe(num, cat)
    if "weight" in df.columns:
        pipe.fit(prepare(df, num, cat), df["label"], rf__sample_weight=df["weight"].to_numpy())
    else:
        pipe.fit(prepare(df, num, cat), df["label"])
    return pipe


def load_real_train(dirs, weight):
    """Trafic normal réel ajouté à l'entraînement (toujours étiqueté normal)."""
    frames = []
    for d in dirs:
        f = build_from_logs(d)
        f["label"], f["scenario"], f["weight"] = 0, "benign", float(weight)
        frames.append(f)
    return pd.concat(frames, ignore_index=True) if frames else None


def rules_flags(df):
    return np.array([bool(detect(r)) for _, r in df.iterrows()])


def metrics(y, flag):
    y, flag = np.asarray(y).astype(bool), np.asarray(flag).astype(bool)
    tp, fp = (flag & y).sum(), (flag & ~y).sum()
    fn, tn = (~flag & y).sum(), (~flag & ~y).sum()
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"precision": prec, "recall": rec, "f1": f1,
            "fpr": fp / (fp + tn) if fp + tn else 0.0, "tp": int(tp), "fp": int(fp),
            "fn": int(fn), "tn": int(tn)}


def per_scenario(df, flag):
    out = {}
    for sc, g in df[df["label"] == 1].groupby("scenario"):
        out[sc] = float(np.asarray(flag)[g.index].mean())
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", default=str(ROOT / "data" / "lab_tls_flows.parquet"))
    ap.add_argument("--out", default=str(ROOT / "models" / "tls_rf.joblib"))
    ap.add_argument("--report", default=str(ROOT / "results" / "LAB_TLS.md"))
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--real-benign", default=None,
                    help="dossier Zeek (conn.log, ssl.log) d'un trafic normal réel")
    ap.add_argument("--real-train", nargs="+", default=[],
                    help="dossiers Zeek de trafic normal réel ajoutés à l'entraînement")
    ap.add_argument("--real-weight", type=float, default=5.0,
                    help="poids de chaque flux réel à l'entraînement (le laboratoire en a bien plus)")
    a = ap.parse_args()

    df = pd.read_parquet(a.data).reset_index(drop=True)
    extra = load_real_train(a.real_train, a.real_weight)
    if extra is not None:
        df["weight"] = 1.0
    caps = sorted(df["capture"].unique())
    if len(caps) < 2:
        sys.exit("Il faut au moins deux captures pour évaluer sur une capture non vue.")
    lines = ["# Détection dans le trafic chiffré — laboratoire\n",
             f"Captures : {', '.join(caps)} ; seuil du modèle : {a.threshold}. "
             "Chaque capture est testée avec un modèle entraîné sur les autres.\n"]

    # --- évaluation capture par capture
    res, scen_rows = {}, []
    for variant, (num, cat) in FEATURE_SETS.items():
        y_all, flag_all, frames = [], [], []
        for held in caps:
            tr, te = df[df.capture != held], df[df.capture == held].reset_index(drop=True)
            if extra is not None:
                tr = pd.concat([tr, extra], ignore_index=True)
            pipe = fit(tr, num, cat)
            s = pipe.predict_proba(prepare(te, num, cat))[:, 1]
            frames.append(te.assign(score=s))
        allte = pd.concat(frames, ignore_index=True)
        flag = allte["score"].to_numpy() >= a.threshold
        m = metrics(allte["label"], flag)
        try:
            m["auc"] = float(roc_auc_score(allte["label"], allte["score"]))
        except ValueError:
            m["auc"] = float("nan")
        res[variant] = m
        for sc, r in per_scenario(allte, flag).items():
            scen_rows.append((variant, sc, r))
    # règles seules et combinaison règles + modèle (variante complète)
    full = pd.concat([df[df.capture == c] for c in caps], ignore_index=True)
    rflag = rules_flags(full)
    res["règles seules"] = metrics(full["label"], rflag)
    for sc, r in per_scenario(full, rflag).items():
        scen_rows.append(("règles seules", sc, r))

    lines += ["## Résultats par flux (évaluation capture par capture)\n",
              "| Méthode | Précision | Rappel | F1 | Faux positifs (FPR) | AUC |",
              "|---|---|---|---|---|---|"]
    for k, m in res.items():
        auc = f"{m['auc']:.3f}" if "auc" in m and m["auc"] == m["auc"] else "—"
        lines.append(f"| {k} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} "
                     f"| {m['fpr']:.4f} | {auc} |")
    lines += ["\n## Rappel par attaque\n", "| Méthode | " + " | ".join(
        sorted({s for _, s, _ in scen_rows})) + " |",
        "|---|" + "---|" * len({s for _, s, _ in scen_rows})]
    scs = sorted({s for _, s, _ in scen_rows})
    for variant in list(FEATURE_SETS) + ["règles seules"]:
        d = {s: r for v, s, r in scen_rows if v == variant}
        lines.append(f"| {variant} | " + " | ".join(f"{d.get(s, float('nan')):.2f}" for s in scs)
                     + " |")

    # --- modèle final sur toutes les captures
    num, cat = FEATURE_SETS["conn+window+tls"]
    train_all = df if extra is None else pd.concat([df, extra], ignore_index=True)
    final = fit(train_all, num, cat)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipe": final, "num": num, "cat": cat, "variant": "conn+window+tls",
                 "captures": caps,
                 "real_train": list(a.real_train)}, a.out)

    # --- trafic normal réel (hors laboratoire)
    if a.real_benign:
        rb = build_from_logs(a.real_benign)
        train_note = (f"Entraînement avec {len(extra)} flux réels normaux de "
                      f"{', '.join(a.real_train)} (poids {a.real_weight:g}). "
                      if extra is not None else "Entraînement sur le laboratoire seul. ")
        lines += ["\n## Trafic normal réel (hors laboratoire)\n",
                  f"{len(rb)} flux de {a.real_benign}. {train_note}Aucune attaque n'y est "
                  "connue ; tout flux signalé est une fausse alerte probable.\n",
                  "| Méthode | Flux signalés | Taux |", "|---|---|---|"]
        for variant, (n, c) in FEATURE_SETS.items():
            p = fit(train_all, n, c)
            s = p.predict_proba(prepare(rb, n, c))[:, 1]
            k = int((s >= a.threshold).sum())
            lines.append(f"| {variant} | {k} | {k / len(rb):.2%} |")
        k = int(rules_flags(rb).sum())
        lines.append(f"| règles seules | {k} | {k / len(rb):.2%} |")

    lines += ["\n## À lire avec prudence\n",
              "- Les attaques viennent de scripts écrits pour ce laboratoire : le modèle "
              "apprend ces scripts, pas des malwares réels.",
              "- Le trafic normal du laboratoire est simple (une application, un générateur). "
              "Le taux de faux positifs réel se lit dans la section « Trafic normal réel ».",
              "- En TLS 1.3 le certificat est chiffré : les variables TLS utilisées sont la "
              "version, la suite de chiffrement, la courbe, le SNI, la reprise de session "
              "et l'ALPN."]
    Path(a.report).parent.mkdir(parents=True, exist_ok=True)
    Path(a.report).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\nmodèle enregistré : {a.out}\nrapport : {a.report}")


if __name__ == "__main__":
    main()
