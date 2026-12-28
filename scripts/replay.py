#!/usr/bin/env python
"""Rejoue des flux conn.log, les score, et écrit les alertes en JSON lines
dans un fichier lu par l'agent Wazuh (localfile, log_format json)."""
import argparse
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from idsdemo import FlowScorer, read_flows  # noqa: E402
from idsdemo.scoring import dumps  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", default="data/iot23_stratified_sample.parquet")
    ap.add_argument("--output", default="/var/log/ids-demo/alerts.json")
    ap.add_argument("--scenario", help="ne rejouer qu'une capture IoT-23")
    ap.add_argument("--limit", type=int, default=1000)
    ap.add_argument("--rate", type=float, default=20, help="flux/s (0 = sans pause)")
    ap.add_argument("--threshold", type=float, default=0.5)
    a = ap.parse_args()

    flows = read_flows(a.input)
    if a.scenario:
        flows = flows[flows["scenario"] == a.scenario]
    flows = flows.sample(n=min(a.limit, len(flows)), random_state=42)

    scorer = FlowScorer()
    out = Path(a.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with out.open("a", encoding="utf-8") as f:
        for alert in scorer.to_alerts(flows, a.threshold):
            alert["timestamp"] = datetime.now(timezone.utc).isoformat()
            f.write(dumps(alert) + "\n")
            f.flush()
            n += 1
            if a.rate:
                time.sleep(1.0 / a.rate)
    print(f"{n} alertes écrites dans {out} (sur {len(flows)} flux scorés)")


if __name__ == "__main__":
    main()
