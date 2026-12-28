#!/usr/bin/env python
"""Démo de bout en bout : flux -> scoring -> alertes JSON -> bilan par capture.
Utilise des captures jamais vues à l'entraînement et compare aux vrais labels."""
import json, sys
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from idsdemo import FlowScorer, read_flows  # noqa: E402
from idsdemo.scoring import dumps  # noqa: E402

TEST = ["CTU-IoT-Malware-Capture-35-1", "CTU-IoT-Malware-Capture-36-1",
        "CTU-IoT-Malware-Capture-7-1", "CTU-IoT-Malware-Capture-8-1"]
out = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "results/demo_alerts.json")

d = read_flows(ROOT / "data/iot23_stratified_sample.parquet")
d = d[d.scenario.isin(TEST)].reset_index(drop=True)
sc = FlowScorer()
d["score"] = sc.score(d)
d["alert"] = d.score >= 0.5
d["mal"] = d.binary_label == "Malicious"

out.parent.mkdir(parents=True, exist_ok=True)
with out.open("w", encoding="utf-8") as f:
    for a in sc.to_alerts(d):
        f.write(dumps(a) + "\n")
n_alerts = int(d.alert.sum())
print(f"{len(d)} flux scorés -> {n_alerts} alertes écrites dans {out}\n")
rows = []
for s, g in d.groupby("scenario"):
    rows.append({"capture": s.replace("CTU-IoT-Malware-Capture-", ""), "flux": len(g),
                 "malveillants": int(g.mal.sum()),
                 "détectés": int((g.alert & g.mal).sum()),
                 "rappel": round((g.alert & g.mal).sum() / max(g.mal.sum(), 1), 3),
                 "bénins": int((~g.mal).sum()),
                 "fausses alertes": int((g.alert & ~g.mal).sum()),
                 "FPR": round((g.alert & ~g.mal).sum() / max((~g.mal).sum(), 1), 3)})
print(pd.DataFrame(rows).to_string(index=False))
al = d[d.alert]
print("\nAlertes par sévérité :", pd.cut(al.score, [0.5, .7, .9, 1.01], right=False,
      labels=["LOW", "MEDIUM", "HIGH"]).value_counts().to_dict())
print("\nTop 5 destinations HIGH :")
print(al[al.score >= .9].groupby(["id.resp_h", "id.resp_p"]).size().sort_values(ascending=False).head(5).to_string())
