"""Bộ nén dùng để so sánh: gzip, zlib (raw deflate), Brotli, zstd, bz2, lzma.

Mỗi codec được mô tả bằng `Codec(name, compress, decompress)`; `benchmark()` đo
kích thước, tỉ lệ nén, thời gian nén/giải nén và kiểm tra round-trip.
"""
from __future__ import annotations

import bz2
import gzip
import lzma
import time
import zlib
from dataclasses import dataclass
from typing import Callable

try:
    import brotli  # type: ignore
except ImportError:  # pragma: no cover
    brotli = None
try:
    import zstandard  # type: ignore
except ImportError:  # pragma: no cover
    zstandard = None


@dataclass(frozen=True)
class Codec:
    name: str
    compress: Callable[[bytes], bytes]
    decompress: Callable[[bytes], bytes]


@dataclass
class Result:
    codec: str
    original: int
    compressed: int
    ratio: float          # compressed / original (nhỏ hơn = tốt hơn)
    saving_pct: float     # % tiết kiệm
    bits_per_byte: float  # 8 * compressed / original, so sánh trực tiếp với entropy
    t_compress_ms: float
    t_decompress_ms: float
    ok: bool


def _raw_deflate(level: int) -> Codec:
    def c(b: bytes) -> bytes:
        co = zlib.compressobj(level, zlib.DEFLATED, -15)
        return co.compress(b) + co.flush()

    def d(b: bytes) -> bytes:
        return zlib.decompress(b, -15)

    return Codec(f"deflate-raw-{level}", c, d)


def build_codecs(profile: str = "default") -> list[Codec]:
    """profile: 'default' (gọn) hoặc 'full' (nhiều mức)."""
    codecs: list[Codec] = [
        Codec("gzip-1", lambda b: gzip.compress(b, 1, mtime=0), gzip.decompress),
        Codec("gzip-6", lambda b: gzip.compress(b, 6, mtime=0), gzip.decompress),
        Codec("gzip-9", lambda b: gzip.compress(b, 9, mtime=0), gzip.decompress),
        Codec("zlib-6", lambda b: zlib.compress(b, 6), zlib.decompress),
        _raw_deflate(6),
    ]
    if brotli is not None:
        qs = (1, 5, 9, 11) if profile != "full" else (0, 1, 3, 5, 7, 9, 11)
        for q in qs:
            codecs.append(Codec(f"brotli-q{q}", (lambda b, q=q: brotli.compress(b, quality=q)), brotli.decompress))
    if zstandard is not None:
        lv = (1, 3, 9, 19) if profile != "full" else (1, 3, 5, 9, 15, 19)
        for l in lv:
            cctx = zstandard.ZstdCompressor(level=l)
            dctx = zstandard.ZstdDecompressor()
            codecs.append(Codec(f"zstd-{l}", cctx.compress, (lambda b, dctx=dctx: dctx.decompress(b))))
    if profile == "full":
        codecs.append(Codec("bz2-9", lambda b: bz2.compress(b, 9), bz2.decompress))
        codecs.append(Codec("lzma-6", lambda b: lzma.compress(b, preset=6), lzma.decompress))
    return codecs


def benchmark(data: bytes, codecs: list[Codec], repeat: int = 3) -> list[Result]:
    out: list[Result] = []
    n = len(data)
    for c in codecs:
        best_c = best_d = float("inf")
        comp = b""
        for _ in range(repeat):
            t0 = time.perf_counter()
            comp = c.compress(data)
            best_c = min(best_c, time.perf_counter() - t0)
        for _ in range(repeat):
            t0 = time.perf_counter()
            back = c.decompress(comp)
            best_d = min(best_d, time.perf_counter() - t0)
        ratio = len(comp) / n if n else 1.0
        out.append(
            Result(
                codec=c.name,
                original=n,
                compressed=len(comp),
                ratio=ratio,
                saving_pct=(1 - ratio) * 100,
                bits_per_byte=8 * ratio,
                t_compress_ms=best_c * 1000,
                t_decompress_ms=best_d * 1000,
                ok=(back == data),
            )
        )
    return out


def compress_with_dictionary_zlib(data: bytes, dictionary: bytes, level: int = 6) -> bytes:
    """Deflate với từ điển định sẵn (zdict) – hữu ích cho thông điệp nhỏ có schema cố định."""
    co = zlib.compressobj(level, zlib.DEFLATED, 15, 8, zlib.Z_DEFAULT_STRATEGY, dictionary)
    return co.compress(data) + co.flush()


def compress_with_dictionary_zstd(data: bytes, dict_bytes: bytes, level: int = 3) -> bytes:
    zd = zstandard.ZstdCompressionDict(dict_bytes)
    return zstandard.ZstdCompressor(level=level, dict_data=zd).compress(data)


def train_zstd_dictionary(samples: list[bytes], size: int = 4096) -> bytes:
    return zstandard.train_dictionary(size, samples).as_bytes()


def brotli_with_custom_content(data: bytes, quality: int = 11) -> bytes:
    """Brotli có từ điển tĩnh dựng sẵn (trình duyệt dùng) – chỉ ở chế độ text; tham khảo."""
    return brotli.compress(data, quality=quality, mode=brotli.MODE_TEXT)
