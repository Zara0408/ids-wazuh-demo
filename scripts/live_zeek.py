#!/usr/bin/env python
"""Suit le conn.log JSON produit par Zeek, score chaque connexion terminée avec le modèle
XGBoost, et écrit les alertes en JSON lines pour Wazuh (même format que replay.py).

Zeek doit écrire en JSON : `zeek -i <interface> LogAscii::use_json=T`
ou `zeek -r capture.pcap LogAscii::use_json=T`.
Une ligne n'apparaît dans conn.log qu'à la fin de la connexion (ou à son expiration)."""
import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from idsdemo import FlowScorer, normalize_zeek  # noqa: E402
from idsdemo.scoring import dumps  # noqa: E402


def read_new_lines(fh, buf):
    """Lit les lignes complètes ajoutées au fichier ; garde la ligne partielle en tampon."""
    chunk = fh.read()
    if not chunk:
        return [], buf
    buf += chunk
    lines = buf.split("\n")
    return lines[:-1], lines[-1]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", required=True, help="chemin du conn.log JSON de Zeek")
    ap.add_argument("--output", default="/var/log/ids-demo/alerts.json")
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--poll", type=float, default=1.0, help="secondes entre deux lectures")
    ap.add_argument("--from-start", action="store_true",
                    help="traiter aussi les lignes déjà présentes (utile pour un pcap)")
    ap.add_argument("--idle-exit", type=float, default=0,
                    help="s'arrêter après N secondes sans nouvelle ligne (0 = jamais)")
    a = ap.parse_args()

    inp = Path(a.input)
    while not inp.exists():
        print(f"en attente de {inp} ...", file=sys.stderr)
        time.sleep(a.poll)

    scorer = FlowScorer()
    out = Path(a.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    n_flows = n_alerts = n_bad = 0
    last_data = time.time()
    buf = ""

    with inp.open(encoding="utf-8") as fh, out.open("a", encoding="utf-8") as fo:
        if not a.from_start:
            fh.seek(0, 2)
        pos = fh.tell()
        print(f"lecture de {inp} -> {out} (seuil {a.threshold})", file=sys.stderr)
        try:
            while True:
                if inp.stat().st_size < pos:  # fichier tronqué ou tourné par Zeek
                    fh.seek(0)
                    buf = ""
                lines, buf = read_new_lines(fh, buf)
                pos = fh.tell()
                rows = []
                for line in lines:
                    line = line.strip()
                    if not line:
                        continue
                    if line.startswith("#"):
                        sys.exit("Le conn.log est au format TSV : relancer Zeek avec "
                                 "LogAscii::use_json=T")
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        n_bad += 1
                if rows:
                    last_data = time.time()
                    flows = normalize_zeek(pd.DataFrame(rows))
                    n_flows += len(flows)
                    for alert in scorer.to_alerts(flows, a.threshold):
                        alert["timestamp"] = datetime.now(timezone.utc).isoformat()
                        fo.write(dumps(alert) + "\n")
                        n_alerts += 1
                    fo.flush()
                    print(f"{n_flows} flux scorés, {n_alerts} alertes", file=sys.stderr)
                elif a.idle_exit and time.time() - last_data > a.idle_exit:
                    break
                time.sleep(a.poll)
        except KeyboardInterrupt:
            pass
    print(f"fin : {n_flows} flux scorés, {n_alerts} alertes, {n_bad} lignes illisibles",
          file=sys.stderr)


if __name__ == "__main__":
    main()
