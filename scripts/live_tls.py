#!/usr/bin/env python
"""Détection dans le trafic chiffré en continu : suit conn.log et ssl.log (JSON) de Zeek,
joint les deux sur uid, calcule les variables de fenêtre, applique les règles (balise C2,
rafale TLS, balayage de ports) et le modèle Random Forest, puis écrit les alertes en JSON
lines pour Wazuh.

  zeek -i <interface> LogAscii::use_json=T      (en direct)
  zeek -r capture.pcap LogAscii::use_json=T     (avec --from-start --idle-exit 3)

Sans modèle entraîné (models/tls_rf.joblib), seules les règles fonctionnent."""
import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from idsdemo import TlsScorer, WindowFeatures, add_features, alerts_for, join_conn_ssl  # noqa: E402
from idsdemo.tls_detect import TLS_MODEL_PATH, dumps  # noqa: E402


class JsonTail:
    """Lit les lignes JSON ajoutées à un fichier (ligne partielle gardée en tampon)."""

    def __init__(self, path, from_start):
        self.path, self.from_start = Path(path), from_start
        self.fh, self.buf, self.pos, self.bad = None, "", 0, 0

    def read(self):
        if self.fh is None:
            if not self.path.exists():
                return []
            self.fh = self.path.open(encoding="utf-8")
            if not self.from_start:
                self.fh.seek(0, 2)
            self.pos = self.fh.tell()
        if self.path.stat().st_size < self.pos:  # fichier tronqué ou tourné
            self.fh.seek(0)
            self.buf = ""
        chunk = self.fh.read()
        self.pos = self.fh.tell()
        if not chunk:
            return []
        self.buf += chunk
        *lines, self.buf = self.buf.split("\n")
        rows = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            if line.startswith("#"):
                sys.exit(f"{self.path} est au format TSV : relancer Zeek avec "
                         "LogAscii::use_json=T")
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                self.bad += 1
        return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--conn", required=True, help="conn.log JSON de Zeek")
    ap.add_argument("--ssl", required=True, help="ssl.log JSON de Zeek")
    ap.add_argument("--output", default="/var/log/ids-demo/alerts.json")
    ap.add_argument("--model", default=str(TLS_MODEL_PATH))
    ap.add_argument("--rules-only", action="store_true")
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--poll", type=float, default=1.0)
    ap.add_argument("--join-wait", type=float, default=None,
                    help="secondes d'attente d'une ligne ssl.log après la ligne conn.log "
                         "(défaut : 2 en direct, 0 avec --from-start)")
    ap.add_argument("--from-start", action="store_true")
    ap.add_argument("--idle-exit", type=float, default=0)
    a = ap.parse_args()
    join_wait = a.join_wait if a.join_wait is not None else (0.0 if a.from_start else 2.0)

    scorer = None
    if not a.rules_only:
        if Path(a.model).exists():
            scorer = TlsScorer(a.model)
        else:
            print(f"modèle absent ({a.model}) : règles seules", file=sys.stderr)

    conn_t, ssl_t = JsonTail(a.conn, a.from_start), JsonTail(a.ssl, a.from_start)
    wf = WindowFeatures()
    ssl_by_uid, pending = {}, []
    out = Path(a.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    n_flows = n_alerts = 0
    last_data = time.time()
    print(f"suivi de {a.conn} + {a.ssl} -> {out} "
          f"({'règles + modèle' if scorer else 'règles seules'})", file=sys.stderr)

    with out.open("a", encoding="utf-8") as fo:
        try:
            while True:
                now = time.time()
                new_ssl = ssl_t.read()
                for r in new_ssl:
                    if "uid" in r:
                        ssl_by_uid.setdefault(r["uid"], (now, r))
                new_conn = conn_t.read()
                pending += [(now, r) for r in new_conn]
                if new_ssl or new_conn:
                    last_data = now
                ready = [r for t, r in pending if now - t >= join_wait]
                pending = [(t, r) for t, r in pending if now - t < join_wait]
                if ready:
                    conn = pd.DataFrame(ready)
                    sl = [ssl_by_uid.pop(u)[1] for u in conn.get("uid", []) if u in ssl_by_uid]
                    df = add_features(join_conn_ssl(conn, pd.DataFrame(sl)), wf)
                    n_flows += len(df)
                    for alert in alerts_for(df, scorer, a.threshold):
                        alert["timestamp"] = datetime.now(timezone.utc).isoformat()
                        fo.write(dumps(alert) + "\n")
                        n_alerts += 1
                    fo.flush()
                    print(f"{n_flows} flux analysés, {n_alerts} alertes", file=sys.stderr)
                if len(ssl_by_uid) > 50000 or now % 60 < a.poll:  # ménage des lignes orphelines
                    for u in [u for u, (t, _) in ssl_by_uid.items() if now - t > 900]:
                        del ssl_by_uid[u]
                if a.idle_exit and now - last_data > a.idle_exit and not pending:
                    break
                time.sleep(a.poll)
        except KeyboardInterrupt:
            pass
    print(f"fin : {n_flows} flux analysés, {n_alerts} alertes, "
          f"{conn_t.bad + ssl_t.bad} lignes illisibles", file=sys.stderr)


if __name__ == "__main__":
    main()
