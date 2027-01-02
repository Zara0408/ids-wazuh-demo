"""Journaux Zeek SYNTHÉTIQUES (conn.log + ssl.log) imitant le laboratoire.

Servent uniquement à tester le code (jointure, fenêtres, règles, entraînement, script live).
Les chiffres obtenus sur ces données ne disent RIEN de la performance réelle."""
import numpy as np
import pandas as pd

VIC, C2, BEN, ATT = "172.28.0.10", "172.28.0.20", "172.28.0.30", "172.28.0.50"


class Gen:
    def __init__(self, seed, t0=1_700_000_000.0):
        self.r = np.random.default_rng(seed)
        self.t0 = t0
        self.conn, self.ssl, self.scen, self.n = [], [], [], 0

    def flow(self, ts, src, dst, dport, dur, ob, rb, state="SF", sni=None, tls=True):
        self.n += 1
        uid = f"C{self.n:07d}"
        row = {"ts": ts, "uid": uid, "id.orig_h": src, "id.orig_p": int(self.r.integers(32768, 60999)),
               "id.resp_h": dst, "id.resp_p": dport, "proto": "tcp", "duration": dur,
               "conn_state": state, "missed_bytes": 0,
               "orig_pkts": 8, "orig_ip_bytes": (ob or 0) + 400, "resp_pkts": 10,
               "resp_ip_bytes": (rb or 0) + 500}
        if ob is not None:
            row.update(orig_bytes=ob, resp_bytes=rb)
        if tls:
            row.update(service="ssl", history="ShADadFf")
            s = {"ts": ts, "uid": uid, "id.orig_h": src, "id.resp_h": dst, "version": "TLSv13",
                 "cipher": "TLS_AES_256_GCM_SHA384", "curve": "x25519", "resumed": False,
                 "established": True, "next_protocol": "http/1.1"}
            if sni:
                s["server_name"] = sni
            self.ssl.append(s)
        else:
            row["history"] = "S" if state == "S0" else "Sr"
        self.conn.append(row)

    def benign(self, dur, gap=6.0):
        t = self.t0
        while t < self.t0 + dur:
            sni = "shop.lab.local" if self.r.random() > 0.15 else None
            for _ in range(int(self.r.integers(3, 9))):
                self.flow(t, BEN, VIC, 443, float(self.r.uniform(0.05, 1.0)),
                          int(self.r.normal(700, 120)), int(self.r.uniform(2500, 40000)), sni=sni)
                t += float(self.r.uniform(0.05, 0.4))
            t += float(self.r.exponential(gap))

    def _mark(self, name, start, end):
        self.scen.append({"scenario": name, "start": start, "end": end, "src": ATT})

    def beacon(self, start, dur, interval, jitter, sni=None):
        t = start
        while t < start + dur:
            self.flow(t, ATT, C2, 443, 0.1, int(self.r.normal(620, 15)),
                      int(self.r.normal(3400, 30)), sni=sni)
            t += interval * (1 + float(self.r.uniform(-jitter, jitter)))
        self._mark("tls_beacon", start, t)

    def burst(self, name, start, dur, rate, ob_mean, sni=None):
        n = int(dur * rate)
        for ts in np.sort(start + self.r.uniform(0, dur, n)):
            self.flow(float(ts), ATT, VIC, 443, 0.03, int(self.r.normal(ob_mean, 60)),
                      int(self.r.normal(3000, 100)), sni=sni)
        self._mark(name, start, start + dur)

    def scan(self, start, ports):
        for i, p in enumerate(range(1, ports + 1)):
            self.flow(start + i * 0.003, ATT, VIC, p, 0.0, None, None,
                      state="REJ" if p != 443 else "SF", tls=False)
        self._mark("port_scan", start, start + ports * 0.003)

    def frames(self):
        return pd.DataFrame(self.conn), pd.DataFrame(self.ssl), self.scen


def make_capture(seed, interval=5.0, jitter=0.1, flood_rate=150, brute_rate=12, ports=1024,
                 sni=None):
    g = Gen(seed)
    g.benign(270)
    t = g.t0
    g.beacon(t + 20, 90, interval, jitter, sni)
    g.burst("tls_flood", t + 130, 20, flood_rate, 520)
    g.burst("https_bruteforce", t + 170, 40, brute_rate, 800)
    g.scan(t + 230, ports)
    return g.frames()
