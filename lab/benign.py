#!/usr/bin/env python3
"""Trafic normal : des « visites » (3 à 8 connexions rapprochées) à intervalles irréguliers,
quelques clients sans SNI, de rares connexions ratées à /login."""
import argparse
import json
import random
import time

from labclient import request

PATHS = ["/", "/index.html", "/catalogue", "/panier", "/img/logo.png", "/api/prix",
         "/api/stock", "/aide", "/contact"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="172.28.0.10")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--duration", type=float, default=60)
    ap.add_argument("--gap", type=float, default=6.0, help="délai moyen entre visites (s)")
    ap.add_argument("--seed", type=int, default=None)
    a = ap.parse_args()
    rnd = random.Random(a.seed)
    end = time.time() + a.duration
    n = errors = 0
    while time.time() < end:
        sni = "shop.lab.local" if rnd.random() > 0.15 else None
        for _ in range(rnd.randint(3, 8)):
            try:
                if rnd.random() < 0.03:
                    request(a.host, a.port, "POST", "/login", b'{"u":"alice","p":"x"}', sni)
                else:
                    request(a.host, a.port, "GET", rnd.choice(PATHS), sni=sni)
                n += 1
            except OSError:
                errors += 1
            time.sleep(rnd.uniform(0.05, 0.4))
        time.sleep(rnd.expovariate(1.0 / a.gap))
    print(json.dumps({"role": "benign", "requests": n, "errors": errors}), flush=True)


if __name__ == "__main__":
    main()
