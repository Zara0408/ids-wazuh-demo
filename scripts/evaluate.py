#!/usr/bin/env python
"""Recalcule les métriques : modèle pré-entraîné sur captures non vues, puis
comparaison découpage aléatoire vs découpage par capture (fuite de données)."""
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import train_test_split

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from idsdemo.scoring import CAT, NUM, _clean  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TEST = ["CTU-IoT-Malware-Capture-35-1", "CTU-IoT-Malware-Capture-36-1",
        "CTU-IoT-Malware-Capture-7-1", "CTU-IoT-Malware-Capture-8-1"]


def row(name, y, s):
    p = (s >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, p).ravel()
    print(f"| {name} | {accuracy_score(y,p):.4f} | {precision_score(y,p):.4f} | "
          f"{recall_score(y,p):.4f} | {f1_score(y,p):.4f} | {roc_auc_score(y,s):.4f} | {fp/(fp+tn):.4f} |")


d = _clean(pd.read_parquet(ROOT / "data/iot23_stratified_sample.parquet"))
y = (d.binary_label == "Malicious").astype(int).values
pre = joblib.load(ROOT / "models/iot23_preprocessor.joblib")
xgb = joblib.load(ROOT / "models/xgboost.joblib")
X = pre.transform(d[NUM + CAT])
is_test = d.scenario.isin(TEST).values

print("| Configuration | Accuracy | Précision | Rappel | F1 | ROC-AUC | FPR |")
print("|---|---|---|---|---|---|---|")
row("Modèle pré-entraîné, 4 captures jamais vues", y[is_test], xgb.predict_proba(X[is_test])[:, 1])
m = clone(xgb).fit(X[~is_test], y[~is_test])
row("Réentraîné, découpage PAR CAPTURE", y[is_test], m.predict_proba(X[is_test])[:, 1])
tr, tt = train_test_split(np.arange(len(d)), test_size=0.2, random_state=42, stratify=y)
m = clone(xgb).fit(X[tr], y[tr])
row("Réentraîné, découpage ALÉATOIRE (fuite)", y[tt], m.predict_proba(X[tt])[:, 1])

# Attaques connues : chaque capture est coupée dans le temps (70 % entraînement, 30 % test)
d["ts"] = pd.to_numeric(d["ts"], errors="coerce")
rank = d.groupby("scenario").ts.rank(pct=True).values
tr = rank <= 0.7
m = clone(xgb).fit(X[tr], y[tr])
row("Réentraîné, découpage TEMPOREL dans chaque capture (attaques connues)", y[~tr], m.predict_proba(X[~tr])[:, 1])
