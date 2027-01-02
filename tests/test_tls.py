import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(Path(__file__).parent))

from idsdemo import (FEATURE_SETS, TlsScorer, WindowFeatures, add_features,  # noqa: E402
                     detect, join_conn_ssl, prepare)
import build_tls_dataset as bds  # noqa: E402
from synth_zeek import make_capture  # noqa: E402

PROFILES = [dict(seed=1, interval=5.0, jitter=0.1),
            dict(seed=2, interval=7.0, jitter=0.2, flood_rate=300, brute_rate=20,
                 ports=2000, sni="cdn.update-check.example"),
            dict(seed=3, interval=9.0, jitter=0.3, flood_rate=80, brute_rate=8, ports=500,
                 sni="api.telemetry-sync.example")]


@pytest.fixture(scope="module")
def captures():
    out = {}
    for name, p in zip(["train_a", "train_b", "test_c"], PROFILES):
        conn, ssl, scen = make_capture(**p)
        df = add_features(join_conn_ssl(conn, ssl))
        out[name] = (conn, ssl, scen, bds.label_flows(df, scen).assign(capture=name))
    return out


def test_join_marks_tls_and_missing_sni():
    conn = pd.DataFrame([{"ts": 1.0, "uid": "a", "id.orig_h": "x", "id.resp_h": "y",
                          "id.resp_p": 443, "duration": 0.1},
                         {"ts": 2.0, "uid": "b", "id.orig_h": "x", "id.resp_h": "y",
                          "id.resp_p": 80, "duration": 0.1}])
    ssl = pd.DataFrame([{"uid": "a", "version": "TLSv13", "established": True,
                         "server_name": "shop.lab.local", "resumed": False}])
    df = add_features(join_conn_ssl(conn, ssl))
    a, b = df[df.uid == "a"].iloc[0], df[df.uid == "b"].iloc[0]
    assert (a.tls_present, a.tls_has_sni, a.tls_sni_len, a.tls_established) == (1, 1, 14, 1)
    assert (b.tls_present, b.tls_has_sni, b.tls_version) == (0, 0, "-")


def test_join_without_ssl_log():
    conn = pd.DataFrame([{"ts": 1.0, "uid": "a", "id.orig_h": "x", "id.resp_h": "y",
                          "id.resp_p": 22, "duration": 0.1}])
    df = add_features(join_conn_ssl(conn, None))
    assert df.tls_present.iloc[0] == 0 and df.tls_cipher.iloc[0] == "-"


def test_window_features_use_only_previous_flows():
    wf = WindowFeatures()
    f = [wf.update("s", "d", 443, 100.0 + 5 * i, 600) for i in range(7)]
    assert f[0]["pair_cnt"] == 0 and f[0]["pair_iat_cv"] == -1.0
    assert f[6]["pair_cnt"] == 6
    assert f[6]["pair_iat_cv"] == pytest.approx(0.0, abs=1e-9)
    assert f[6]["pair_iat_mean"] == pytest.approx(5.0)


def test_online_batches_equal_offline(captures):
    conn, ssl, _, _ = captures["train_a"]
    full = add_features(join_conn_ssl(conn, ssl)).set_index("uid")
    joined = join_conn_ssl(conn, ssl)
    joined["_end"] = joined.ts + joined.duration.fillna(0)
    joined = joined.sort_values("_end", kind="stable").drop(columns="_end")
    wf = WindowFeatures()
    parts = [add_features(c, wf) for c in np.array_split(joined, 25)]
    online = pd.concat(parts).set_index("uid").loc[full.index]
    cols = ["pair_cnt", "pair_iat_mean", "pair_iat_cv", "pair_bytes_cv",
            "src_cnt_10", "src_dports_10"]
    pd.testing.assert_frame_equal(full[cols], online[cols])


def test_rules_catch_lab_attacks_and_spare_normal_traffic(captures):
    for name, (_, _, _, df) in captures.items():
        flag = np.array([bool(detect(r)) for _, r in df.iterrows()])
        benign = df.label.to_numpy() == 0
        assert flag[benign].mean() < 0.02, name
        for sc, floor in [("tls_flood", 0.9), ("https_bruteforce", 0.8), ("port_scan", 0.9),
                          ("tls_beacon", 0.3)]:
            m = (df.scenario == sc).to_numpy()
            assert flag[m].mean() >= floor, (name, sc, flag[m].mean())


def test_train_script_end_to_end(captures, tmp_path):
    data = pd.concat([c[3] for c in captures.values()], ignore_index=True)
    pq = tmp_path / "flows.parquet"
    data.to_parquet(pq)
    out, rep = tmp_path / "tls_rf.joblib", tmp_path / "LAB.md"
    r = subprocess.run([sys.executable, str(ROOT / "scripts/train_tls.py"), "--data", str(pq),
                        "--out", str(out), "--report", str(rep)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-800:]
    text = rep.read_text()
    for variant in FEATURE_SETS:
        assert variant in text
    sc = TlsScorer(out)
    s = sc.score(data.head(200))
    assert s.shape == (200,) and ((0 <= s) & (s <= 1)).all()
    # sur données synthétiques le modèle complet doit apprendre ; ce n'est PAS une mesure réelle
    test = captures["test_c"][3]
    pred = TlsScorer(out).score(test) >= 0.5
    assert pred[test.label.to_numpy() == 1].mean() > 0.9


def test_live_script_rules_only_and_with_model(captures, tmp_path):
    conn, ssl, _, df = captures["test_c"]
    cl, sl = tmp_path / "conn.log", tmp_path / "ssl.log"
    cl.write_text("\n".join(json.dumps({k: v for k, v in r.items() if v == v})
                            for r in conn.to_dict("records")) + "\n")
    sl.write_text("\n".join(json.dumps(r) for r in ssl.to_dict("records")) + "\n")

    def run(extra, out):
        r = subprocess.run([sys.executable, str(ROOT / "scripts/live_tls.py"), "--conn", str(cl),
                            "--ssl", str(sl), "--output", str(out), "--from-start",
                            "--idle-exit", "1", "--poll", "0.2"] + extra,
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr[-800:]
        return [json.loads(l) for l in out.read_text().splitlines()]

    rules = run(["--rules-only"], tmp_path / "a.json")
    reasons = {a["ids"]["reason"] for a in rules}
    assert reasons == {"tls_beacon", "tls_burst", "port_scan"}
    for a in rules:
        for k in ("model", "detector", "reason", "severity", "verdict", "src_ip", "dst_ip",
                  "dst_port", "uid", "zeek_ts"):
            assert k in a["ids"] and a["timestamp"]
    assert all(a["ids"]["src_ip"] == "172.28.0.50" for a in rules)

    # même résultat par lot (hors ligne) : le script live ne change pas les détections
    off = {(r.uid, why) for _, r in df.iterrows() for why in detect(r)}
    assert {(a["ids"]["uid"], a["ids"]["reason"]) for a in rules} == off

    data = pd.concat([c[3] for c in captures.values()], ignore_index=True)
    pq = tmp_path / "f.parquet"
    data.to_parquet(pq)
    model = tmp_path / "m.joblib"
    subprocess.run([sys.executable, str(ROOT / "scripts/train_tls.py"), "--data", str(pq),
                    "--out", str(model), "--report", str(tmp_path / "r.md")], check=True,
                   capture_output=True)
    both = run(["--model", str(model)], tmp_path / "b.json")
    assert {"tls-rules", "tls-rf"} <= {a["ids"]["model"] for a in both}


def test_train_with_real_benign_dirs(captures, tmp_path):
    data = pd.concat([c[3] for c in captures.values()], ignore_index=True)
    pq = tmp_path / "flows.parquet"
    data.to_parquet(pq)
    real = []
    for i, name in enumerate(["train_a", "train_b", "test_c"]):
        conn, ssl, _, _ = captures[name]
        d = tmp_path / f"real{i}"
        d.mkdir()
        (d / "conn.log").write_text("\n".join(json.dumps({k: v for k, v in r.items() if v == v})
                                              for r in conn.to_dict("records")) + "\n")
        (d / "ssl.log").write_text("\n".join(json.dumps(r) for r in ssl.to_dict("records")) + "\n")
        real.append(str(d))
    out, rep = tmp_path / "m.joblib", tmp_path / "R.md"
    r = subprocess.run([sys.executable, str(ROOT / "scripts/train_tls.py"), "--data", str(pq),
                        "--out", str(out), "--report", str(rep), "--real-train", real[0], real[1],
                        "--real-benign", real[2]], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-800:]
    text = rep.read_text()
    assert "Entraînement avec" in text and "Trafic normal réel" in text
    assert TlsScorer(out).score(data.head(50)).shape == (50,)
