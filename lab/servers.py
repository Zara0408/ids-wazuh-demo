#!/usr/bin/env python3
"""Serveurs HTTPS du laboratoire. role=victim : site web ; role=c2 : faux serveur de commande.
HTTP/1.0 : une connexion TLS par requête, donc un flux Zeek par requête."""
import argparse
import json
import random
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROLE = "victim"


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx/1.24.0"
    sys_version = ""
    timeout = 10

    def log_message(self, *args):
        pass

    def _send(self, code, data: bytes, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if ROLE == "c2":
            return self._send(200, b'{"cmd":"sleep"}')
        size = random.randint(2000, 40000)
        self._send(200, (b"<html>" + b"x" * size + b"</html>"), "text/html")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if n:
            self.rfile.read(min(n, 65536))
        if ROLE == "c2":
            return self._send(200, json.dumps({"cmd": "sleep",
                              "pad": "x" * random.randint(10, 60)}).encode())
        self._send(401, b'{"error":"invalid credentials"}')


class TLSServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 1024

    def __init__(self, addr, handler, ctx):
        super().__init__(addr, handler)
        self.ctx = ctx

    def finish_request(self, request, client_address):
        try:
            request.settimeout(5)
            tls = self.ctx.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError):
            return
        try:
            self.RequestHandlerClass(tls, client_address, self)
        except (ssl.SSLError, OSError):
            pass  # client parti trop tôt (rafale de poignées de main) : normal
        finally:
            try:
                tls.close()
            except OSError:
                pass


def main():
    global ROLE
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", choices=["victim", "c2"], default="victim")
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=443)
    a = ap.parse_args()
    ROLE = a.role
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(a.cert, a.key)
    ctx.set_alpn_protocols(["http/1.1"])
    srv = TLSServer((a.host, a.port), Handler, ctx)
    print(f"{a.role} en écoute sur {a.host}:{a.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
