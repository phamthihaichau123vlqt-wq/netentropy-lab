"""Các phép đo entropy cho dữ liệu nhị phân / luồng mạng.

Tất cả hàm trả về đơn vị *bit trên byte* (0.0 .. 8.0) trừ khi ghi chú khác.
"""
from __future__ import annotations

import math
from collections import Counter
from typing import Iterator, Sequence

import numpy as np


def shannon_entropy(data: bytes) -> float:
    """Entropy Shannon bậc 0 (H0) theo phân phối byte, đơn vị bit/byte."""
    n = len(data)
    if n == 0:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    p = counts[counts > 0] / n
    return float(-(p * np.log2(p)).sum())


def conditional_entropy_order1(data: bytes) -> float:
    """Entropy có điều kiện H(X_i | X_{i-1}) (bit/byte).

    Thấp hơn H0 nhiều khi dữ liệu có cấu trúc (vd. JSON lặp khóa), cho biết
    mô hình ngữ cảnh bậc 1 (như PPM/Brotli context modeling) có lợi.
    """
    n = len(data)
    if n < 2:
        return 0.0
    arr = np.frombuffer(data, dtype=np.uint8).astype(np.int64)
    pair = arr[:-1] * 256 + arr[1:]
    joint = np.bincount(pair, minlength=65536).reshape(256, 256).astype(np.float64)
    total = joint.sum()
    ctx = joint.sum(axis=1, keepdims=True)
    with np.errstate(divide="ignore", invalid="ignore"):
        p_joint = joint / total
        p_cond = np.where(ctx > 0, joint / ctx, 0.0)
        term = np.where(joint > 0, p_joint * np.log2(p_cond), 0.0)
    return float(-term.sum())


def block_entropy(data: bytes, k: int = 2) -> float:
    """Entropy của k-gram chia cho k (bit/byte) – ước lượng thiên thấp khi mẫu ít."""
    n = len(data) - k + 1
    if n <= 0 or k < 1:
        return 0.0
    grams = Counter(data[i : i + k] for i in range(n))
    p = np.array(list(grams.values()), dtype=np.float64) / n
    return float(-(p * np.log2(p)).sum() / k)


def sliding_entropy(data: bytes, window: int = 256, step: int = 64) -> list[tuple[int, float]]:
    """Entropy cục bộ theo cửa sổ trượt: [(offset, H0), ...]. Dùng để vẽ entropy theo vị trí."""
    out: list[tuple[int, float]] = []
    if len(data) < window:
        return [(0, shannon_entropy(data))] if data else []
    for off in range(0, len(data) - window + 1, step):
        out.append((off, shannon_entropy(data[off : off + window])))
    return out


def byte_histogram(data: bytes) -> np.ndarray:
    return np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)


def theoretical_min_size(data: bytes) -> int:
    """Cận dưới (byte) cho mã hóa theo H0 – chỉ mang tính tham chiếu bậc 0."""
    return math.ceil(shannon_entropy(data) * len(data) / 8)


def classify_entropy(h: float) -> str:
    """Phân loại thô theo H0 để gợi ý hướng xử lý."""
    if h < 1.0:
        return "rất thấp (gần hằng/padding)"
    if h < 4.0:
        return "thấp (text/cấu trúc lặp – nén rất tốt)"
    if h < 6.5:
        return "trung bình (text, binary có cấu trúc)"
    if h < 7.5:
        return "cao (đã nén một phần / mã hóa nhẹ)"
    return "rất cao (đã nén hoặc mã hóa – không nên nén lại)"


def summarize(chunks: Sequence[bytes]) -> dict:
    """Thống kê entropy trên danh sách gói/luồng."""
    hs = [shannon_entropy(c) for c in chunks if c]
    if not hs:
        return {"count": 0}
    a = np.array(hs)
    return {
        "count": len(hs),
        "mean": float(a.mean()),
        "median": float(np.median(a)),
        "min": float(a.min()),
        "max": float(a.max()),
        "p10": float(np.percentile(a, 10)),
        "p90": float(np.percentile(a, 90)),
    }


def iter_chunks(data: bytes, size: int) -> Iterator[bytes]:
    for i in range(0, len(data), size):
        yield data[i : i + size]
