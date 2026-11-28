"""Đọc file pcap/pcapng (Wireshark/tcpdump) bằng scapy, tách payload theo gói và theo luồng.

Luồng (flow) = 5-tuple (proto, ip_a:port_a, ip_b:port_b) không phân biệt hướng; payload
mỗi hướng được ghép theo thứ tự gói đến (đủ tốt cho phân tích entropy; không phải bộ
tái hợp TCP đầy đủ – không xử lý gói đến lộn thứ tự hay truyền lại).
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from scapy.all import IP, IPv6, TCP, UDP, Raw, PcapReader, wrpcap  # type: ignore
from scapy.layers.inet import Ether  # type: ignore


@dataclass
class Packet:
    idx: int
    ts: float
    flow: str
    direction: int  # 0 = a->b, 1 = b->a
    payload: bytes


@dataclass
class Flow:
    key: str
    proto: str
    payload_ab: bytearray = field(default_factory=bytearray)
    payload_ba: bytearray = field(default_factory=bytearray)
    packets: int = 0

    @property
    def payload(self) -> bytes:
        return bytes(self.payload_ab) + bytes(self.payload_ba)


def _flow_key(pkt):
    ip = pkt[IP] if IP in pkt else pkt[IPv6]
    if TCP in pkt:
        l4, proto = pkt[TCP], "tcp"
    elif UDP in pkt:
        l4, proto = pkt[UDP], "udp"
    else:
        return None
    a = (ip.src, l4.sport)
    b = (ip.dst, l4.dport)
    direction = 0
    if a > b:
        a, b = b, a
        direction = 1
    return f"{proto}:{a[0]}:{a[1]}<->{b[0]}:{b[1]}", proto, direction


def read_packets(path: str, max_packets: int | None = None) -> list[Packet]:
    """Trả về các gói có payload tầng ứng dụng (TCP/UDP có Raw)."""
    out: list[Packet] = []
    with PcapReader(path) as rd:
        for i, pkt in enumerate(rd):
            if max_packets and i >= max_packets:
                break
            if not (IP in pkt or IPv6 in pkt):
                continue
            k = _flow_key(pkt)
            if k is None:
                continue
            key, _proto, d = k
            # Dùng bytes(l4.payload) thay vì pkt[Raw]: scapy tự dissect DNS/TLS/... nên có thể không có lớp Raw
            l4 = pkt[TCP] if TCP in pkt else pkt[UDP]
            payload = bytes(l4.payload)
            if not payload:
                continue
            out.append(Packet(i, float(pkt.time), key, d, payload))
    return out


def group_flows(packets: list[Packet]) -> dict[str, Flow]:
    flows: dict[str, Flow] = {}
    for p in packets:
        f = flows.get(p.flow)
        if f is None:
            f = flows[p.flow] = Flow(p.flow, p.flow.split(":", 1)[0])
        (f.payload_ab if p.direction == 0 else f.payload_ba).extend(p.payload)
        f.packets += 1
    return flows


def guess_protocol(payload: bytes) -> str:
    """Nhận dạng thô để gắn nhãn khi báo cáo."""
    if payload[:2] == b"\x16\x03" or payload[:3] in (b"\x17\x03\x03", b"\x15\x03\x03"):
        return "TLS"
    if payload[:4] in (b"GET ", b"POST", b"HTTP", b"PUT ", b"HEAD", b"DELE"):
        return "HTTP"
    if payload[:1] in (b"{", b"[") :
        return "JSON?"
    if payload[:2] == b"\x1f\x8b":
        return "gzip"
    return "unknown"


# ---------------------------------------------------------------- tạo pcap mẫu (để repo tự chạy được)

def write_sample_pcap(path: str, seed: int = 7) -> None:
    """Sinh pcap tổng hợp gồm: HTTP+JSON (rõ), HTTP+gzip, 'TLS' (ngẫu nhiên), DNS-like UDP, gRPC-like protobuf.

    Chỉ nhằm kiểm thử/demo khi chưa có file capture thật từ Wireshark.
    """
    import random

    from .datasets import encode_json, encode_protobuf, make_events, make_http_text, make_random

    import gzip

    rnd = random.Random(seed)
    pkts = []
    mss = 1400

    def tcp_stream(sport, dport, data, src="192.168.1.10", dst="203.0.113.5", t0=0.0):
        seq = 1000
        for off in range(0, len(data), mss):
            seg = data[off : off + mss]
            p = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, seq=seq, flags="PA") / Raw(seg)
            p.time = 1_764_300_000 + t0 + off / 1e6
            pkts.append(p)
            seq += len(seg)

    ev = make_events(300, seed=seed)
    http_json = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + encode_json(ev)
    http_gz = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n" + gzip.compress(encode_json(ev))
    tcp_stream(50001, 80, http_json, t0=0)
    tcp_stream(50002, 80, http_gz, t0=1)
    tcp_stream(50003, 443, b"\x17\x03\x03" + make_random(40000, seed), t0=2)
    tcp_stream(50004, 50051, encode_protobuf(ev), t0=3)
    tcp_stream(50005, 80, make_http_text(300), t0=4)
    for i in range(60):
        q = bytes([rnd.randint(0, 255) for _ in range(2)]) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x07example\x03com\x00\x00\x01\x00\x01"
        p = Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=40000 + i, dport=53) / Raw(q)
        p.time = 1_764_300_010 + i * 0.01
        pkts.append(p)
    wrpcap(path, pkts)
