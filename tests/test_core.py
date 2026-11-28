import os

import pytest

from netentropy import compressors as C
from netentropy import datasets as D
from netentropy import entropy as E


def test_entropy_bounds():
    assert E.shannon_entropy(b"") == 0.0
    assert E.shannon_entropy(b"\x00" * 1000) == 0.0
    assert E.shannon_entropy(bytes(range(256)) * 4) == pytest.approx(8.0)
    assert E.shannon_entropy(b"ab" * 500) == pytest.approx(1.0)


def test_conditional_entropy_detects_structure():
    # "abababab...": H0 = 1 bit nhưng H(X|prev) = 0
    d = b"ab" * 2000
    assert E.shannon_entropy(d) == pytest.approx(1.0)
    assert E.conditional_entropy_order1(d) == pytest.approx(0.0, abs=1e-9)
    assert E.conditional_entropy_order1(b"x") == 0.0


def test_random_data_high_entropy_and_incompressible():
    d = os.urandom(65536)
    assert E.shannon_entropy(d) > 7.95
    for r in C.benchmark(d, C.build_codecs(), repeat=1):
        assert r.ok
        assert r.ratio > 0.99  # không nén được dữ liệu ngẫu nhiên


def test_sliding_entropy_locates_boundary():
    d = b"\x00" * 1024 + os.urandom(1024)
    pts = E.sliding_entropy(d, 256, 256)
    assert pts[0][1] == 0.0 and pts[-1][1] > 7.0


def test_all_codecs_roundtrip():
    d = D.encode_json(D.make_events(50))
    res = C.benchmark(d, C.build_codecs("full"), repeat=1)
    assert res and all(r.ok for r in res)
    assert all(r.compressed < len(d) for r in res)


def test_protobuf_smaller_than_json_and_deterministic():
    ev = D.make_events(100)
    assert len(D.encode_protobuf(ev)) < len(D.encode_json(ev))
    assert D.encode_protobuf(ev) == D.encode_protobuf(ev)


def test_varint_encoding():
    assert D._varint(1) == b"\x01"
    assert D._varint(300) == b"\xac\x02"  # ví dụ chuẩn trong tài liệu protobuf


def test_dictionary_helps_small_messages():
    tr = [D.encode_json([r])[1:-1] for r in D.make_events(300, seed=5)]
    msg = D.encode_json([D.make_events(1, seed=99)[0]])[1:-1]
    zd = C.train_zstd_dictionary(tr, 4096)
    assert len(C.compress_with_dictionary_zstd(msg, zd)) < len(C.zstandard.ZstdCompressor(level=3).compress(msg))


def test_pcap_roundtrip(tmp_path):
    from netentropy.pcap_tools import group_flows, read_packets, write_sample_pcap

    p = str(tmp_path / "s.pcap")
    write_sample_pcap(p)
    flows = group_flows(read_packets(p))
    # 5 luồng TCP + 60 truy vấn DNS (mỗi truy vấn một cổng nguồn) – DNS không được bị bỏ sót
    assert sum(k.startswith("tcp:") for k in flows) == 5
    assert sum(k.startswith("udp:") for k in flows) == 60
    tls = [f for k, f in flows.items() if k.endswith(":443")][0]
    assert E.shannon_entropy(tls.payload) > 7.9
