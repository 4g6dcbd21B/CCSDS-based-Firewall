#!/usr/bin/env python3
"""Single-column fig_breaktime: panel (a) only -- AS-1/AS-2 brute-force break-time heatmap.
break-time = 2^(b-1) / (uplink_bps / frame_bits) for a 64-byte command. Recreates the (a)
panel of the prior two-panel figure (panel (b), attacker injection rate, is dropped) as a
single-column figure. Writes fig_breaktime.pdf into the paper directory."""
import os, math
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

FRAME_BITS = 64 * 8                      # 64-byte TC command
SECONDS_PER_YEAR = 3.15576e7
BITS = [8, 16, 32, 64, 128]
NAMES = ["rand. seed", "TC marker", "TM marker", "trunc. MAC", "AES-GCM tag"]
CRYPTO = {64, 128}                        # crypto-bound rows (SDLS tag) -- box them
RATES_KBPS = [1, 10, 100, 1000, 10000]
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fig_breaktime.pdf")


def break_seconds(b, rate_kbps):
    fps = rate_kbps * 1000.0 / FRAME_BITS
    return (2 ** (b - 1)) / fps


def human_time(s):
    yr = s / SECONDS_PER_YEAR
    if yr >= 1000:
        return f"{yr:.0e} yr".replace("e+0", "e").replace("e+", "e")
    if yr >= 1:
        return f"{yr:.1f} yr"
    d = s / 86400.0
    if d >= 2:
        return f"{d:.0f} d"
    h = s / 3600.0
    if h >= 1:
        return f"{h:.1f} h"
    m = s / 60.0
    if m >= 1:
        return f"{m:.0f} min"
    return f"{s:.0f} s" if s >= 1 else "<1 s"


grid = np.array([[math.log10(break_seconds(b, r) / SECONDS_PER_YEAR) for r in RATES_KBPS] for b in BITS])

BYTES = [1, 2, 4, 8, 16]
plt.rcParams.update({"font.size": 8})
fig, ax = plt.subplots(1, 1, figsize=(3.5, 2.85))
im = ax.imshow(grid, aspect="auto", cmap="RdYlGn", origin="lower", vmin=-5, vmax=30)
ax.set_xticks(range(len(RATES_KBPS))); ax.set_xticklabels(RATES_KBPS, fontsize=7.5)
ax.set_yticks(range(len(BITS)))
ax.set_yticklabels([f"{b} b\n{n}" for b, n in zip(BITS, NAMES)], fontsize=6.3)
ax.set_xlabel("uplink rate (kbps)", fontsize=8.5)
for i, b in enumerate(BITS):
    for j, r in enumerate(RATES_KBPS):
        ax.text(j, i, human_time(break_seconds(b, r)), ha="center", va="center", fontsize=6.0, color="black")
ax.tick_params(length=0)
cb = fig.colorbar(im, ax=ax, fraction=0.045, pad=0.03)
cb.set_label("$\\log_{10}$ (years)", fontsize=6.5); cb.ax.tick_params(labelsize=6)
fig.tight_layout()
fig.savefig(OUT, bbox_inches="tight")
print("[fig]", OUT)
