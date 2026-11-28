"""Dòng lệnh: python -m netentropy {pcap,structured,file,sample-pcap}"""
from __future__ import annotations

import argparse
import csv
import os
import sys

from . import compressors as C
from . import datasets as D
from . import entropy as E
from . import plots as P


def _write_csv(path: str, rows: list[dict]):
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def recommend(h0: float, h1: float, size: int, kind: str, best: dict) -> str:
    """Quy tắc gợi ý hướng nén (xem docs/REPORT.md)."""
    if kind in ("TLS", "gzip") or h0 > 7.5:
        return "KHÔNG nén lại (đã mã hóa/nén). Nén trước khi mã hóa, ở tầng ứng dụng."
    if size < 512:
        return "Thông điệp nhỏ: dùng từ điển (zstd dict / zlib zdict / Brotli built-in) hoặc gộp batch."
    if h1 < h0 - 1.5:
        return f"Cấu trúc lặp mạnh (H1<<H0): {best['name']} cho kết quả tốt nhất; cân nhắc đổi sang định dạng nhị phân/columnar."
    return f"Nén thông thường: {best['name']}."


# ------------------------------------------------------------------ pcap
def cmd_pcap(a):
    from .pcap_tools import group_flows, guess_protocol, read_packets

    os.makedirs(a.out, exist_ok=True)
    pk = read_packets(a.pcap, a.max_packets)
    if not pk:
        print("Không có gói TCP/UDP có payload.", file=sys.stderr)
        return 1
    flows = group_flows(pk)
    codecs = [c for c in C.build_codecs() if c.name in ("gzip-6", "brotli-q5", "brotli-q11", "zstd-3", "zstd-19")]

    rows, plot_rows = [], []
    for key, f in sorted(flows.items(), key=lambda kv: -len(kv[1].payload)):
        data = f.payload
        if len(data) < a.min_bytes:
            continue
        kind = guess_protocol(data)
        h0, h1 = E.shannon_entropy(data), E.conditional_entropy_order1(data)
        res = C.benchmark(data, codecs, repeat=1)
        best = min(res, key=lambda r: r.compressed)
        # nén từng gói riêng lẻ (không chia sẻ ngữ cảnh) để thấy "phạt" khi nén theo gói
        pkts = [p.payload for p in pk if p.flow == key]
        per_pkt = sum(len(C.gzip.compress(p, 6)) for p in pkts)
        row = {
            "flow": key, "proto_guess": kind, "packets": f.packets, "bytes": len(data),
            "H0": round(h0, 3), "H1": round(h1, 3), "class": E.classify_entropy(h0),
            "gzip6_flow": next(r.compressed for r in res if r.codec == "gzip-6"),
            "gzip6_per_packet": per_pkt,
        }
        for r in res:
            row[f"{r.codec}_B"] = r.compressed
        row["best"] = best.codec
        row["recommendation"] = recommend(h0, h1, len(data), kind, {"name": best.codec})
        rows.append(row)
        label = f"{kind}\n{key.split(':',1)[1][:22]}"
        plot_rows.append({"label": label, "h0": h0, "h1": h1, "size": len(data)})
        if a.plots:
            safe = "".join(ch if ch.isalnum() else "_" for ch in key)[:60]
            P.plot_entropy_along(data, os.path.join(a.out, f"entropy_{safe}.png"), f"{kind} – {key}")

    _write_csv(os.path.join(a.out, "flows.csv"), rows)
    if plot_rows:
        P.plot_flow_entropy(plot_rows[:12], os.path.join(a.out, "flow_entropy.png"))
    # tóm tắt entropy theo gói
    s = E.summarize([p.payload for p in pk])
    print(f"{len(pk)} gói có payload, {len(flows)} luồng. Entropy theo gói: " + ", ".join(f"{k}={v:.2f}" for k, v in s.items() if k != "count"))
    for r in rows:
        print(f"- {r['proto_guess']:8s} {r['bytes']:>8d}B H0={r['H0']:.2f} H1={r['H1']:.2f} best={r['best']:<10s} {r['recommendation']}")
    print(f"Kết quả: {a.out}/flows.csv")
    return 0


# ------------------------------------------------------------------ structured
def cmd_structured(a):
    os.makedirs(a.out, exist_ok=True)
    recs = D.make_events(a.n, seed=a.seed, id_style=a.id_style)
    formats = {
        "JSON pretty": D.encode_json(recs, compact=False),
        "JSON compact": D.encode_json(recs, compact=True),
        "NDJSON": D.encode_json(recs, ndjson=True),
        "Protobuf": D.encode_protobuf(recs),
        "Protobuf fixed-geo": D.encode_protobuf(recs, geo_fixed=True),
        "Protobuf columnar": D.encode_protobuf_columnar(recs),
    }
    codecs = [c for c in C.build_codecs("full")
              if c.name in ("gzip-6", "gzip-9", "brotli-q5", "brotli-q11", "zstd-3", "zstd-19", "lzma-6")]
    rows, table = [], {}
    for fmt, data in formats.items():
        h0, h1 = E.shannon_entropy(data), E.conditional_entropy_order1(data)
        res = C.benchmark(data, codecs, repeat=2)
        table[fmt] = {"raw": len(data), **{r.codec: r.compressed for r in res}}
        for r in res:
            rows.append({"format": fmt, "raw_B": len(data), "H0": round(h0, 3), "H1": round(h1, 3), "codec": r.codec,
                         "compressed_B": r.compressed, "saving_pct": round(r.saving_pct, 1),
                         "bits_per_byte": round(r.bits_per_byte, 3), "t_comp_ms": round(r.t_compress_ms, 2),
                         "t_decomp_ms": round(r.t_decompress_ms, 2), "roundtrip_ok": r.ok})
    _write_csv(os.path.join(a.out, "structured.csv"), rows)
    show = {f: {k: v for k, v in t.items() if k in ("raw", "gzip-6", "brotli-q11", "zstd-19")} for f, t in table.items()}
    P.plot_format_matrix(show, os.path.join(a.out, "format_matrix.png"),
                         f"Kích thước sau nén ({a.n} sự kiện)", baseline="JSON pretty")

    # --- thí nghiệm thông điệp nhỏ (1 event/gói) + từ điển
    small = [D.make_events(1, seed=1000 + i)[0] for i in range(400)]
    train, test = small[:300], small[300:]
    small_rows = []
    for fmt, enc in (("JSON", lambda r: D.encode_json([r], True)[1:-1]), ("Protobuf", lambda r: D.encode_protobuf([r]))):
        tr = [enc(r) for r in train]
        te = [enc(r) for r in test]
        zd = C.train_zstd_dictionary(tr, 4096)
        raw = sum(map(len, te))
        gz = sum(len(C.gzip.compress(b, 6)) for b in te)
        br = sum(len(C.brotli.compress(b, quality=11)) for b in te)
        zs = sum(len(C.zstandard.ZstdCompressor(level=19).compress(b)) for b in te)
        zsd = sum(len(C.compress_with_dictionary_zstd(b, zd, 19)) for b in te)
        zl_dict = sum(len(C.compress_with_dictionary_zlib(b, b"".join(tr[:8])[:4096])) for b in te)
        small_rows.append({"format": fmt, "raw_B_per_msg": round(raw / len(te), 1),
                           "gzip6": round(gz / len(te), 1), "brotli11": round(br / len(te), 1),
                           "zstd19": round(zs / len(te), 1), "zstd19+dict": round(zsd / len(te), 1),
                           "zlib+dict": round(zl_dict / len(te), 1)})
    _write_csv(os.path.join(a.out, "small_messages.csv"), small_rows)

    print(f"{'format':20s} {'raw':>8s} {'H0':>5s} {'H1':>5s}  " + "  ".join(f"{c.name:>10s}" for c in codecs))
    for fmt, t in table.items():
        r0 = [x for x in rows if x["format"] == fmt][0]
        print(f"{fmt:20s} {t['raw']:>8d} {r0['H0']:>5.2f} {r0['H1']:>5.2f}  " + "  ".join(f"{t[c.name]:>10d}" for c in codecs))
    print("\nThông điệp nhỏ (byte/thông điệp, trung bình):")
    for r in small_rows:
        print("  ", r)
    return 0


# ------------------------------------------------------------------ file
def cmd_file(a):
    data = open(a.path, "rb").read()
    h0, h1 = E.shannon_entropy(data), E.conditional_entropy_order1(data)
    print(f"{a.path}: {len(data)} B  H0={h0:.3f}  H1={h1:.3f}  → {E.classify_entropy(h0)}")
    for r in C.benchmark(data, C.build_codecs("full"), repeat=1):
        print(f"  {r.codec:16s} {r.compressed:>9d} B  {r.saving_pct:6.1f}%  {r.bits_per_byte:5.2f} b/B  {r.t_compress_ms:8.1f} ms")
    if a.plots:
        os.makedirs(a.out, exist_ok=True)
        P.plot_entropy_along(data, os.path.join(a.out, "file_entropy.png"), os.path.basename(a.path))
        P.plot_histogram(data, os.path.join(a.out, "file_hist.png"), os.path.basename(a.path))
    return 0


def cmd_sample(a):
    from .pcap_tools import write_sample_pcap

    os.makedirs(os.path.dirname(a.path) or ".", exist_ok=True)
    write_sample_pcap(a.path)
    print("Đã tạo", a.path)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="netentropy", description=__doc__)
    sp = ap.add_subparsers(dest="cmd", required=True)

    p = sp.add_parser("pcap", help="phân tích entropy + nén theo gói/luồng của file pcap")
    p.add_argument("pcap")
    p.add_argument("--out", default="results/pcap")
    p.add_argument("--min-bytes", type=int, default=200)
    p.add_argument("--max-packets", type=int)
    p.add_argument("--plots", action="store_true", help="vẽ entropy theo vị trí cho từng luồng")
    p.set_defaults(fn=cmd_pcap)

    p = sp.add_parser("structured", help="so sánh JSON/NDJSON/Protobuf × gzip/Brotli/zstd")
    p.add_argument("--n", type=int, default=1000)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--id-style", choices=["uuid", "int"], default="uuid", help="uuid = trường ngẫu nhiên 128-bit (entropy cao); int = id tuần tự")
    p.add_argument("--out", default="results/structured")
    p.set_defaults(fn=cmd_structured)

    p = sp.add_parser("file", help="đo entropy + nén một file bất kỳ")
    p.add_argument("path")
    p.add_argument("--out", default="results/file")
    p.add_argument("--plots", action="store_true")
    p.set_defaults(fn=cmd_file)

    p = sp.add_parser("sample-pcap", help="tạo pcap tổng hợp để thử")
    p.add_argument("path", nargs="?", default="samples/sample.pcap")
    p.set_defaults(fn=cmd_sample)

    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
