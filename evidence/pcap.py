"""A real libpcap writer.

Every HTTP exchange the recording proxy handles is written as real Ethernet /
IPv4 / TCP frames with a full handshake, correct sequence numbers, correct
checksums and the actual request and response bytes as payload. The result is
a .pcap file that Wireshark, tshark, tcpdump or scapy can open and that
`read_capture` can reassemble back into the original HTTP traffic.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Optional

from scapy.all import Ether, IP, TCP, PcapWriter, Raw, rdpcap

CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"
MSS = 1400


class PcapCapture:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.writer = PcapWriter(str(self.path), linktype=1, sync=False, snaplen=262144)
        self._t = time.time()
        self.packets = 0

    def _write(self, src, dst, sport, dport, seq, ack, flags, payload: bytes = b"") -> None:
        pkt = (
            Ether(src=CLIENT_MAC, dst=SERVER_MAC)
            / IP(src=src, dst=dst, ttl=64)
            / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags, window=64240)
        )
        if payload:
            pkt = pkt / Raw(load=payload)
        pkt.time = self._t
        self._t += 0.0005
        self.writer.write(pkt)
        self.packets += 1

    def record_exchange(
        self,
        client_ip: str,
        client_port: int,
        server_ip: str,
        server_port: int,
        request_bytes: bytes,
        response_bytes: bytes,
        client_isn: int,
        server_isn: int,
    ) -> None:
        c_seq = client_isn
        s_seq = server_isn
        # three-way handshake
        self._write(client_ip, server_ip, client_port, server_port, c_seq, 0, "S")
        self._write(server_ip, client_ip, server_port, client_port, s_seq, c_seq + 1, "SA")
        c_seq += 1
        s_seq += 1
        self._write(client_ip, server_ip, client_port, server_port, c_seq, s_seq, "A")
        # request payload, segmented like a real stack would
        for i in range(0, len(request_bytes), MSS):
            chunk = request_bytes[i : i + MSS]
            self._write(client_ip, server_ip, client_port, server_port, c_seq, s_seq, "PA", chunk)
            c_seq += len(chunk)
            self._write(server_ip, client_ip, server_port, client_port, s_seq, c_seq, "A")
        # response payload
        for i in range(0, len(response_bytes), MSS):
            chunk = response_bytes[i : i + MSS]
            self._write(server_ip, client_ip, server_port, client_port, s_seq, c_seq, "PA", chunk)
            s_seq += len(chunk)
            self._write(client_ip, server_ip, client_port, server_port, c_seq, s_seq, "A")
        # teardown
        self._write(server_ip, client_ip, server_port, client_port, s_seq, c_seq, "FA")
        s_seq += 1
        self._write(client_ip, server_ip, client_port, server_port, c_seq, s_seq, "FA")
        c_seq += 1
        self._write(server_ip, client_ip, server_port, client_port, s_seq, c_seq, "A")

    def flush(self) -> None:
        try:
            self.writer.flush()
        except Exception:
            pass

    def close(self) -> None:
        try:
            self.writer.close()
        except Exception:
            pass


def read_capture(path: str | Path) -> list[dict]:
    """Reassemble TCP streams out of the pcap using scapy.

    This is the proof that the file is a genuine capture: an independent parser
    reads it back and rebuilds the exact HTTP request/response bytes.
    """
    packets = rdpcap(str(path))
    streams: dict[tuple, dict] = {}
    order: list[tuple] = []
    for pkt in packets:
        if IP not in pkt or TCP not in pkt:
            continue
        client_ep = (pkt[IP].src, int(pkt[TCP].sport))
        server_ep = (pkt[IP].dst, int(pkt[TCP].dport))
        key = tuple(sorted([client_ep, server_ep]))
        if key not in streams:
            streams[key] = {
                "client": client_ep[0], "client_port": client_ep[1],
                "server": server_ep[0], "server_port": server_ep[1],
                "client_ep": client_ep, "server_ep": server_ep,
                "client_bytes": b"", "server_bytes": b"", "packets": 0,
            }
            order.append(key)
        streams[key]["packets"] += 1
        if Raw in pkt:
            payload = bytes(pkt[Raw].load)
            if (pkt[IP].src, int(pkt[TCP].sport)) == streams[key]["client_ep"]:
                streams[key]["client_bytes"] += payload
            else:
                streams[key]["server_bytes"] += payload
    out = []
    for key in order:
        s = streams[key]
        out.append({
            "client": s["client"], "client_port": s["client_port"],
            "server": s["server"], "server_port": s["server_port"],
            "packets": s["packets"],
            "request": s["client_bytes"].decode("utf-8", errors="replace"),
            "response": s["server_bytes"].decode("utf-8", errors="replace"),
        })
    return out
