"""Client TLS minimal : une connexion = une requête HTTP/1.0 (un flux Zeek)."""
import socket
import ssl


def _ctx():
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    c.set_alpn_protocols(["http/1.1"])
    return c


def request(host, port, method="GET", path="/", body=b"", sni=None, timeout=5.0,
            handshake_only=False):
    """Renvoie (version TLS, octets reçus). sni=None : pas d'extension SNI."""
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with _ctx().wrap_socket(raw, server_hostname=sni) as s:
            ver = s.version()
            if handshake_only:
                return ver, 0
            head = f"{method} {path} HTTP/1.0\r\nHost: {sni or host}\r\n"
            if body:
                head += f"Content-Length: {len(body)}\r\nContent-Type: application/json\r\n"
            s.sendall(head.encode() + b"\r\n" + body)
            got = 0
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                got += len(chunk)
            return ver, got
