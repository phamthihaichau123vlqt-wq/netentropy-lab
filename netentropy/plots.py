"""Biểu đồ entropy & kết quả nén (matplotlib, không cần giao diện)."""
from __future__ import annotations

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from .entropy import byte_histogram, sliding_entropy

BLUE, ORANGE, GREY = "#2a6fdb", "#e0782b", "#8a8f98"


def _style(ax, title, xlabel, ylabel):
    ax.set_title(title, fontsize=11, loc="left")
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", alpha=0.25)


def plot_entropy_along(data: bytes, path: str, title: str, window: int = 256, step: int = 64):
    pts = sliding_entropy(data, window, step)
    if not pts:
        return
    x, y = zip(*pts)
    fig, ax = plt.subplots(figsize=(8, 3.2))
    ax.plot(x, y, color=BLUE, lw=1.2)
    ax.axhline(8, color=GREY, ls="--", lw=0.8)
    ax.set_ylim(0, 8.3)
    _style(ax, title, f"vị trí byte (cửa sổ {window}B)", "entropy (bit/byte)")
    fig.tight_layout()
    fig.savefig(path, dpi=140)
    plt.close(fig)


def plot_histogram(data: bytes, path: str, title: str):
    h = byte_histogram(data)
    fig, ax = plt.subplots(figsize=(8, 3))
    ax.bar(np.arange(256), h, color=BLUE, width=1.0)
    _style(ax, title, "giá trị byte", "số lần")
    fig.tight_layout()
    fig.savefig(path, dpi=140)
    plt.close(fig)


def plot_flow_entropy(rows: list[dict], path: str, title: str = "Entropy theo luồng"):
    """rows: [{'label','h0','h1','size'}] – cột nhóm H0 vs H1 theo luồng."""
    labels = [r["label"] for r in rows]
    x = np.arange(len(rows))
    fig, ax = plt.subplots(figsize=(max(7, 0.9 * len(rows) + 3), 3.8))
    ax.bar(x - 0.2, [r["h0"] for r in rows], 0.4, label="H0 (bậc 0)", color=BLUE)
    ax.bar(x + 0.2, [r["h1"] for r in rows], 0.4, label="H(X|X-1) (bậc 1)", color=ORANGE)
    ax.set_xticks(x, labels, rotation=25, ha="right", fontsize=8)
    ax.set_ylim(0, 8.3)
    ax.legend(frameon=False, fontsize=8)
    _style(ax, title, "", "bit/byte")
    fig.tight_layout()
    fig.savefig(path, dpi=140)
    plt.close(fig)


def plot_ratio_vs_time(results: dict[str, list], path: str, title: str):
    """results: {dataset: [Result,...]} -> scatter tỉ lệ nén vs thời gian nén cho từng codec (log-x)."""
    fig, ax = plt.subplots(figsize=(8, 4.2))
    fam_color = {"gzip": BLUE, "zlib": BLUE, "deflate": BLUE, "brotli": ORANGE, "zstd": "#2a9d6f", "bz2": GREY, "lzma": "#9b59b6"}
    seen = set()
    for res in results.values():
        for r in res:
            fam = r.codec.split("-")[0]
            lab = fam if fam not in seen else None
            seen.add(fam)
            ax.scatter(max(r.t_compress_ms, 0.01), r.saving_pct, color=fam_color.get(fam, GREY), s=28, label=lab, alpha=0.85)
    ax.set_xscale("log")
    ax.legend(frameon=False, fontsize=8)
    _style(ax, title, "thời gian nén (ms, log)", "tiết kiệm (%)")
    fig.tight_layout()
    fig.savefig(path, dpi=140)
    plt.close(fig)


def plot_format_matrix(table: dict[str, dict[str, int]], path: str, title: str, baseline: str):
    """table[format][codec] = bytes. Vẽ cột nhóm theo format, mỗi cột là một codec."""
    formats = list(table)
    codecs = list(next(iter(table.values())))
    x = np.arange(len(formats))
    w = 0.8 / len(codecs)
    palette = [GREY, BLUE, "#5b9bd5", ORANGE, "#2a9d6f", "#9b59b6"]
    fig, ax = plt.subplots(figsize=(9, 4.2))
    base = table[baseline]["raw"]
    for i, c in enumerate(codecs):
        ax.bar(x + (i - len(codecs) / 2 + 0.5) * w, [table[f][c] / base * 100 for f in formats], w,
               label=c, color=palette[i % len(palette)])
    ax.set_xticks(x, formats, fontsize=8)
    ax.legend(frameon=False, fontsize=8, ncol=len(codecs))
    _style(ax, title, "", f"% so với {baseline} thô")
    fig.tight_layout()
    fig.savefig(path, dpi=140)
    plt.close(fig)
