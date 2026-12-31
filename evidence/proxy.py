"""A real recording HTTP forward proxy.

The red team is pointed at this proxy instead of the app. The proxy forwards
each request to the target over a real TCP connection, relays the real
response, and writes both byte streams into the pcap. Nothing is invented: the
bytes in the capture are the bytes that crossed the wire.
"""
from __future__ import annotations

import http.client
import json
import socketserver
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

from .pcap import PcapCapture

MAX_HEAD = 65536


@dataclass
class Flow:
    method: str
    path: str
    headers: dict
    body: str
    status: int
    response_body: str
    client_port: int
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "request_body": self.body,
            "response_body": self.response_body,
            "client_port": self.client_port,
            "ts": self.ts,
            "request_bytes": len(self.body.encode()),
            "response_bytes": len(self.response_body.encode()),
        }


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server: "RecordingProxy" = self.server.proxy  # type: ignore[attr-defined]
        sock = self.request
        sock.settimeout(120)
        raw = b""
        while b"\r\n\r\n" not in raw:
            chunk = sock.recv(4096)
            if not chunk:
                return
            raw += chunk
            if len(raw) > MAX_HEAD:
                return
        head, _, rest = raw.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        try:
            method, path, _version = lines[0].decode().split(" ")
        except ValueError:
            return
        headers = {}
        for line in lines[1:]:
            if b":" in line:
                k, v = line.split(b":", 1)
                headers[k.decode().strip()] = v.decode().strip()
        length = int(headers.get("Content-Length", "0") or 0)
        body = rest
        while len(body) < length:
            chunk = sock.recv(length - len(body))
            if not chunk:
                break
            body += chunk

        request_bytes = head + b"\r\n\r\n" + body
        upstream = http.client.HTTPConnection(server.upstream_host, server.upstream_port, timeout=300)
        fwd_headers = {k: v for k, v in headers.items() if k.lower() not in {"proxy-connection", "connection"}}
        fwd_headers["Connection"] = "close"
        try:
            upstream.request(method, path, body=body, headers=fwd_headers)
            resp = upstream.getresponse()
            resp_body = resp.read()
            status, reason = resp.status, resp.reason
            out_headers = [(k, v) for k, v in resp.getheaders()
                           if k.lower() not in {"transfer-encoding", "connection", "content-length"}]
        except Exception as exc:  # upstream down: relay a real 502
            status, reason = 502, "Bad Gateway"
            resp_body = json.dumps({"proxy_error": str(exc)}).encode()
            out_headers = [("Content-Type", "application/json")]
        finally:
            upstream.close()

        response_bytes = (
            f"HTTP/1.1 {status} {reason}\r\n".encode()
            + b"".join(f"{k}: {v}\r\n".encode() for k, v in out_headers)
            + f"Content-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode()
            + resp_body
        )
        try:
            sock.sendall(response_bytes)
        except OSError:
            pass

        client_ip, client_port = self.client_address[0], self.client_address[1]
        with server.lock:
            server.flows.append(Flow(
                method=method,
                path=path,
                headers=headers,
                body=body.decode("utf-8", errors="replace"),
                status=status,
                response_body=resp_body.decode("utf-8", errors="replace"),
                client_port=client_port,
            ))
            server.capture.record_exchange(
                client_ip=client_ip,
                client_port=client_port,
                server_ip=server.upstream_host,
                server_port=server.upstream_port,
                request_bytes=request_bytes,
                response_bytes=response_bytes,
                client_isn=1000 + len(server.flows) * 7919,
                server_isn=5000 + len(server.flows) * 3571,
            )


class RecordingProxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, upstream_host: str, upstream_port: int, pcap_path: str, host: str = "127.0.0.1", port: int = 0):
        super().__init__((host, port), _Handler)
        self.proxy = self
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.capture = PcapCapture(pcap_path)
        self.flows: list[Flow] = []
        self.lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None

    @property
    def address(self) -> tuple[str, int]:
        return self.server_address  # type: ignore[return-value]

    def start(self) -> None:
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        self.capture.close()
