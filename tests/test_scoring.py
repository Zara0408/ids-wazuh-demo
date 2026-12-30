import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from idsdemo import FlowScorer, read_flows, severity_from_score  # noqa: E402

TEST = ["CTU-IoT-Malware-Capture-35-1", "CTU-IoT-Malware-Capture-36-1",
        "CTU-IoT-Malware-Capture-7-1", "CTU-IoT-Malware-Capture-8-1"]


def test_severity_thresholds():
    assert severity_from_score(0.50) == "LOW"
    assert severity_from_score(0.70) == "MEDIUM"
    assert severity_from_score(0.90) == "HIGH"


@pytest.fixture(scope="module")
def flows():
    return read_flows(ROOT / "data/iot23_stratified_sample.parquet")


def test_alert_schema(flows):
    alerts = list(FlowScorer().to_alerts(flows.head(500)))
    assert alerts, "au moins une alerte attendue sur 500 flux"
    ids = alerts[0]["ids"]
    for k in ("model", "score", "severity", "verdict", "src_ip", "dst_ip", "dst_port"):
        assert k in ids
    assert ids["severity"] in {"LOW", "MEDIUM", "HIGH"}
    assert 0.5 <= ids["score"] <= 1.0


def test_known_limit_on_unseen_captures(flows):
    """Garde-fou d'honnêteté : sur 4 captures jamais vues, le FPR reste élevé (~33,7 %).
    Si ce test échoue parce que le FPR baisse, mettre à jour results/RESULTS.md."""
    te = flows[flows.scenario.isin(TEST)]
    s = FlowScorer().score(te)
    benign = (te.binary_label == "Benign").values
    fpr = (s[benign] >= 0.5).mean()
    assert 0.30 < fpr < 0.37


def test_zeek_json_missing_fields_match_training_convention(flows):
    """Zeek JSON omet les champs vides ; normalize_zeek doit redonner le même score
    que la convention d'entraînement ("-")."""
    from idsdemo import normalize_zeek
    sub = flows.head(300).copy()
    ref = FlowScorer().score(sub)
    zeek_like = sub.copy()
    for c in ("service", "history", "duration", "orig_bytes", "resp_bytes"):
        zeek_like[c] = zeek_like[c].where(zeek_like[c] != "-", None)
    got = FlowScorer().score(normalize_zeek(zeek_like))
    assert abs(ref - got).max() < 1e-9
