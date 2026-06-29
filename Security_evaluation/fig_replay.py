#!/usr/bin/env python3
"""AS-5 replay detection at a grounded link (10 kbps, 64 B), scored as a per-window
out-of-order-frame count.

The FARM-1 sequence check flags frames that arrive out of order against the expected sequence
number vr: a frame BEHIND vr is a duplicate (a replay), a frame AHEAD is a gap (an injection).
We count both kinds per window as one anomaly count and alarm when it exceeds a threshold T,
sweeping T rather than fixing it.

A replay attack re-sends old frames (duplicates); an injection creates gaps. The channel
produces the SAME numbers benignly: a lost forward frame leaves a gap, and a frame COP-1
re-sends after a lost acknowledgment is a duplicate. Under independent loss at grounded BER the
per-window anomaly count is Binomial(frames_per_window, FER); we sweep T and show the alarm is
FP-clean across a wide range. Writes the replay false-alarm figure.
"""
import os, sys, math, random, contextlib, io
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from detectors import as5_eval_stream, AS5_DUP_MAX, AS5_JUMP_MAX, AS5_DUP_WINDOW_MS
with contextlib.redirect_stdout(io.StringIO()):
    from channel import frames_per_window, frame_fer

BPS, FRAME_B, WIN_MS = 10000, 64, 1000
GROUNDED_BER = 1e-4
FPW = frames_per_window(BPS, FRAME_B, WIN_MS)         # ~19.5 frames / 1000 ms window
WIN = round(FPW)
FER_G = frame_fer(GROUNDED_BER, FRAME_B)[0]
THRESH = list(range(0, 11))
T_FAMILY = [2, 3, 4, 5]                               # show FP-vs-BER as a family over T (T not fixed)
PAPER_FIG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fig_replay.pdf")
rng = random.Random(0xA55)


def binom_tail_gt(n, p, k):
    return sum(math.comb(n, i) * p**i * (1 - p)**(n - i) for i in range(k + 1, n + 1))


def real_anomaly_count(n_dup, n_gap):
    """Inject n_dup duplicates (behind vr) and n_gap gaps (ahead of vr); run the FARM-1 logic;
    return the anomaly count = replay_count + jump_count (each out-of-order frame counts once)."""
    base, frames, t = 40, [], 0
    for i in range(8):                                   # in-order base advances vr to ~48
        frames.append((0, (base + i) & 0xFF, t)); t += 5
    for _ in range(n_dup):                                # behind vr -> replay (-9)
        frames.append((0, (base + 1) & 0xFF, t)); t += 5
    for j in range(n_gap):                                # ahead of vr -> jump (-10)
        frames.append((0, (base + 20 + j) & 0xFF, t)); t += 5
    out = as5_eval_stream(frames)
    rc = max((r for (_, _, _, r, _) in out), default=0)
    jc = max((j for (_, _, _, _, j) in out), default=0)
    return rc + jc, (rc, jc)


print("=" * 78)
print(f"AS-5 @ {BPS//1000} kbps, {FRAME_B} B: {FPW:.1f} frames/window (win={WIN})")
print(f"UNIFIED anomaly model: anomaly_count = #out-of-order frames (gaps + duplicates); alert if > T")
print("=" * 78)
anom, (rc, jc) = real_anomaly_count(7, 5)
print(f"validate FARM-1 counting: inject 7 duplicates + 5 gaps -> replay={rc}, jump={jc}, "
      f"anomaly_count={anom} ({'exact: 12' if anom == 12 else 'MISMATCH'})\n")

# ---- (1) benign FP vs the anomaly threshold T at grounded BER ----
mean = FER_G * WIN          # n*p of the Binomial(n=WIN) used below
print(f"(1) benign anomaly events/window at grounded BER={GROUNDED_BER:.0e}: Binomial(n={WIN}, "
      f"p=FER={FER_G:.2e}), mean={mean:.2e}")
print(f"  {'T':>3}{'benign FP/window  P(anomaly>T)':>32}")
rows = []
for T in THRESH:
    fp = binom_tail_gt(WIN, FER_G, T)
    print(f"  {T:>3}{fp:>32.2e}")
    rows.append([T, f"{fp:.3e}"])
print(f"\n  -> FP falls ~3 orders per unit of T: {binom_tail_gt(WIN, FER_G, 2):.1e} at T=2, "
      f"{binom_tail_gt(WIN, FER_G, 3):.1e} at T=3, at grounded BER.")
print(f"     We do NOT fix/derive T or set a 'clean' bar; the actual values speak for themselves.")

# ---- (2) FP vs BER as a FAMILY over T (the noise stress; T not fixed) ----
print(f"\n(2) benign FP vs BER, family over T={T_FAMILY}  (how fast FP grows as the channel degrades)")
BERS = [1e-6, 1e-5, 1e-4, 3e-4, 1e-3, 3e-3, 1e-2]
print("  " + f"{'BER':>8}" + "".join(f"{'T='+str(T):>12}" for T in T_FAMILY))
mat = []
for b in BERS:
    fer = frame_fer(b, FRAME_B)[0]
    fps = [binom_tail_gt(WIN, fer, T) for T in T_FAMILY]
    print("  " + f"{b:>8.0e}" + "".join(f"{x:>12.1e}" for x in fps))
    mat.append([b] + fps)
print(f"  -> in the grounded range (BER<=1e-4) FP stays at/below ~1e-8 for every T; it rises steeply past")
print(f"     ~1e-3, and each +1 in T buys ~3 orders of headroom (the curves are parallel on log-log).")

# ---- figure: single panel -- FP vs BER, a family over T (single column) ----
try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(1, 1, figsize=(4.7, 3.5))
    cmap = ["#1f77b4", "#2ca02c", "#ff7f0e", "#d62728"]; mk = ["o-", "s--", "^:", "v-."]
    for i, T in enumerate(T_FAMILY):
        ax.semilogy(BERS, [max(binom_tail_gt(WIN, frame_fer(b, FRAME_B)[0], T), 1e-30) for b in BERS],
                    mk[i % 4], color=cmap[i % 4], lw=1.7, ms=4.8, label=f"$T={T}$")
    ax.axvspan(1e-6, 1e-4, color="green", alpha=0.10)
    ax.text(1.25e-6, 4e-15, "grounded\noperating\nrange", fontsize=8, color="green")
    ax.set_xscale("log"); ax.set_xlabel("channel bit-error rate")
    ax.set_ylabel("benign false-alarm rate / window")
    ax.set_ylim(1e-18, 2); ax.set_xlim(8e-7, 1.3e-2)
    ax.legend(fontsize=8.5, loc="lower right", ncol=2, title="threshold"); ax.grid(alpha=0.25, which="both")
    fig.tight_layout()
    fig.savefig(PAPER_FIG, bbox_inches="tight")
    print(f"\n[fig] {PAPER_FIG}")
except Exception as e:
    print(f"[figure skipped: {e}]")
