"""Sinh dữ liệu ứng dụng giả lập để so sánh các định dạng có cấu trúc.

Không phụ thuộc thư viện protobuf: `pb_*` tự mã hóa wire-format protobuf
(varint, length-delimited, fixed32/64) cho đúng cùng một "schema" như JSON.
"""
from __future__ import annotations

import json
import os
import random
import struct
import time
import uuid

# ---------------------------------------------------------------- protobuf wire format

def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _zigzag(n: int) -> int:
    return (n << 1) ^ (n >> 63)


def pb_varint(field: int, v: int) -> bytes:
    return _varint(field << 3 | 0) + _varint(v)


def pb_sint(field: int, v: int) -> bytes:
    return _varint(field << 3 | 0) + _varint(_zigzag(v))


def pb_bytes(field: int, b: bytes) -> bytes:
    return _varint(field << 3 | 2) + _varint(len(b)) + b


def pb_str(field: int, s: str) -> bytes:
    return pb_bytes(field, s.encode())


def pb_double(field: int, v: float) -> bytes:
    return _varint(field << 3 | 1) + struct.pack("<d", v)


def pb_float(field: int, v: float) -> bytes:
    return _varint(field << 3 | 5) + struct.pack("<f", v)


# ---------------------------------------------------------------- bản ghi mẫu

_CITIES = ["Ho Chi Minh City", "Hanoi", "Da Nang", "Can Tho", "Hue", "Nha Trang", "Hai Phong"]
_EVENTS = ["page_view", "click", "purchase", "login", "logout", "search", "add_to_cart"]
_PLATFORMS = ["android", "ios", "web"]
_WORDS = ("san pham chat luong cao giao hang nhanh uu dai hom nay khach hang than thiet "
          "thanh toan an toan mien phi van chuyen doi tra de dang").split()


def make_events(n: int, seed: int = 1, id_style: str = "uuid") -> list[dict]:
    """Danh sách sự kiện analytics/telemetry giả lập, có phân phối thực tế (lặp khóa, giá trị rời rạc)."""
    rnd = random.Random(seed)
    t0 = 1_760_000_000
    recs = []
    for i in range(n):
        t0 += rnd.randint(0, 3)
        recs.append(
            {
                "event_id": str(uuid.UUID(int=rnd.getrandbits(128))) if id_style == "uuid" else i,
                "ts": t0,
                "user_id": rnd.randint(1000, 1999),
                "event": rnd.choice(_EVENTS),
                "platform": rnd.choice(_PLATFORMS),
                "city": rnd.choice(_CITIES),
                "lat": round(10.0 + rnd.random() * 11, 5),
                "lon": round(105.0 + rnd.random() * 3, 5),
                "amount": rnd.choice([0, 0, 0, 19000, 49000, 120000, 350000]),
                "note": " ".join(rnd.choices(_WORDS, k=rnd.randint(0, 6))),
                "ok": rnd.random() > 0.05,
            }
        )
    return recs


def encode_json(recs: list[dict], compact: bool = True, ndjson: bool = False) -> bytes:
    if ndjson:
        return "\n".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) for r in recs).encode()
    sep = (",", ":") if compact else (", ", ": ")
    return json.dumps(recs, separators=sep, ensure_ascii=False, indent=None if compact else 2).encode()


def _pb_event(r: dict, geo_fixed: bool = False) -> bytes:
    eid = r["event_id"]
    eid_b = pb_bytes(1, uuid.UUID(eid).bytes) if isinstance(eid, str) else pb_varint(1, eid)
    return b"".join(
        [
            eid_b,
            pb_varint(2, r["ts"]),
            pb_varint(3, r["user_id"]),
            pb_varint(4, _EVENTS.index(r["event"])),       # enum
            pb_varint(5, _PLATFORMS.index(r["platform"])),  # enum
            pb_varint(6, _CITIES.index(r["city"])),         # enum
            # geo_fixed: lưu toạ độ dạng số nguyên ×1e5 (sint, zigzag varint) thay vì double 8 byte
            pb_sint(7, round(r["lat"] * 1e5)) if geo_fixed else pb_double(7, r["lat"]),
            pb_sint(8, round(r["lon"] * 1e5)) if geo_fixed else pb_double(8, r["lon"]),
            pb_varint(9, r["amount"]) if r["amount"] else b"",   # proto3: bỏ giá trị mặc định
            pb_str(10, r["note"]) if r["note"] else b"",
            pb_varint(11, 1) if r["ok"] else b"",
        ]
    )


def encode_protobuf(recs: list[dict], geo_fixed: bool = False) -> bytes:
    """Mỗi event là một thông điệp, đóng khung length-delimited (như gRPC stream / delimited protobuf)."""
    out = bytearray()
    for r in recs:
        m = _pb_event(r, geo_fixed)
        out += _varint(len(m)) + m
    return bytes(out)


def encode_protobuf_columnar(recs: list[dict]) -> bytes:
    """Biến thể 'cột': delta-encode ts, gom từng trường lại – minh hoạ tiền xử lý trước khi nén."""
    cols = {
        "ts": _varint(recs[0]["ts"]) + b"".join(_varint(b["ts"] - a["ts"]) for a, b in zip(recs, recs[1:])),
        "user": b"".join(_varint(r["user_id"]) for r in recs),
        "event": bytes(_EVENTS.index(r["event"]) for r in recs),
        "platform": bytes(_PLATFORMS.index(r["platform"]) for r in recs),
        "city": bytes(_CITIES.index(r["city"]) for r in recs),
        "amount": b"".join(_varint(r["amount"]) for r in recs),
        "latlon": b"".join(struct.pack("<dd", r["lat"], r["lon"]) for r in recs),
        "note": "\n".join(r["note"] for r in recs).encode(),
        "ok": bytes(int(r["ok"]) for r in recs),
        "eid": b"".join(uuid.UUID(r["event_id"]).bytes if isinstance(r["event_id"], str) else _varint(r["event_id"]) for r in recs),
    }
    return b"".join(_varint(len(v)) + v for v in cols.values())


# ---------------------------------------------------------------- dữ liệu tham chiếu khác

def make_http_text(n_lines: int = 400, seed: int = 2) -> bytes:
    rnd = random.Random(seed)
    paths = ["/api/v1/items", "/api/v1/users", "/static/app.js", "/static/app.css", "/img/logo.png"]
    lines = []
    for _ in range(n_lines):
        lines.append(
            f'10.0.{rnd.randint(0,9)}.{rnd.randint(1,254)} - - [28/Nov/2026:13:{rnd.randint(0,59):02d}:{rnd.randint(0,59):02d} +0700] '
            f'"GET {rnd.choice(paths)}?id={rnd.randint(1,9999)} HTTP/1.1" {rnd.choice([200,200,200,304,404,500])} {rnd.randint(100,50000)}'
        )
    return "\n".join(lines).encode()


def make_random(n: int, seed: int = 3) -> bytes:
    return random.Random(seed).randbytes(n)


def make_encrypted_like(n: int) -> bytes:
    return os.urandom(n)
