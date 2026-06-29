#!/usr/bin/env python3
"""fig_noise.py -- AS-1/AS-2 window-count false-positive robustness vs channel noise.

A benign frame stream is corrupted by the channel and fed to the AS-1 (sync marker) /
AS-2 (de-randomization header) WINDOW detectors, which fire when per-frame failures in a
5000 ms window exceed 60 (of WIN). We ask: does noise alone raise a false alarm?

We sweep the channel bit-error rate, inject independent (BSC) bit errors into the inspected
header bytes of each frame, run the real AS-1/AS-2 window detectors, and measure the window
false-alarm rate (Wilson 95% CI). Across the grounded LEO sweep (1e-6..1e-4, ECSS-E-ST-50C /
CCSDS 230.1-G-3) the FPR is 0; it crosses the >60 count only near a several-percent bit-error
rate, far past any usable link. Byte-faithful (exercises the real detector) and deterministic
(seeded).

Writes the AS-1/AS-2 channel-noise false-alarm figure.
"""
import os, sys, math, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detectors as D
from ccsds_codec import build_tc_tf, encode_cltu, CLTU_START
from noise import bsc_flip

WIN = 100                                  # frames per 5000 ms window
THRESH = D.WINDOW_FAIL_THRESHOLD           # 60 ('>60' fires)
N_TRIALS = 2000
SEED = 0xC0FFEE

# BER sweep (BSC = independent bit flips at the given rate): grounded floor -> intermediate -> extreme
BERS = [1e-6, 1e-5, 1e-4, 1e-3, 1e-2, 3e-2, 5e-2, 7e-2, 1e-1, 3e-1, 5e-1, 0.999]
GROUNDED_HI = 1e-4
EXTREME_LO = 0.5
AS1_CROSSOVER = 1.0 - 0.4 ** (1.0 / 16.0)   # ~0.0557 (16-bit marker, independent flips)


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def fmt_ber(ber):
    return f"{ber:g}" if ber >= 0.1 else f"{ber:.0e}"


# ---- byte-faithful BSC noise: only the inspected header region is flipped per frame ----
_RNG0 = random.Random(SEED)
CLTU_VALID = encode_cltu(build_tc_tf(scid=1, ver=0, payload=bytes(_RNG0.randrange(256) for _ in range(20))))
TF_VALID = build_tc_tf(scid=1, ver=0, vcid=0, seq_num=0,
                       payload=bytes(_RNG0.randrange(256) for _ in range(20)), randomize=True)
assert CLTU_VALID[:2] == CLTU_START and D.as2_header_ok(TF_VALID)


def as1_window(rng, ber):
    fails = sum(1 for _ in range(WIN)
                if not D.as1_marker_ok(bsc_flip(CLTU_VALID, ber, rng, region=(0, 2))[0], "cltu"))
    return fails > THRESH, fails


def as2_window(rng, ber):
    fails = sum(1 for _ in range(WIN)
                if not D.as2_header_ok(bsc_flip(TF_VALID, ber, rng, region=(0, 4))[0]))
    return fails > THRESH, fails


def sweep_ber():
    rng = random.Random(SEED)
    rows = []
    for ber in BERS:
        a1 = a2 = a1f = a2f = 0
        for _ in range(N_TRIALS):
            f1, n1 = as1_window(rng, ber); a1 += f1; a1f += n1
            f2, n2 = as2_window(rng, ber); a2 += f2; a2f += n2
        rows.append({"ber": ber, "as1_fpr": a1 / N_TRIALS, "as1_ci": wilson(a1, N_TRIALS),
                     "as1_mean": a1f / N_TRIALS, "as2_fpr": a2 / N_TRIALS,
                     "as2_ci": wilson(a2, N_TRIALS), "as2_mean": a2f / N_TRIALS})
    return rows


def tag(ber):
    if ber <= GROUNDED_HI:
        return "grounded (ECSS/CCSDS)"
    if ber >= EXTREME_LO:
        return "EXTREME (link unusable)"
    if ber >= AS1_CROSSOVER:
        return "false-alarm onset (independent)"
    return ""


def main():
    print("=" * 100)
    print(f"AS-1 / AS-2 false-alarm rate vs noise  -- FIXED threshold >{THRESH} failures / 5000 ms "
          f"window (WIN={WIN}), N={N_TRIALS}/point")
    print("=" * 100)

    # ---- window false-alarm rate vs channel BER ----
    print(f"\nAS-1/AS-2 window false-alarm rate vs channel BER  (BSC = independent bit flips)")
    rowsA = sweep_ber()
    print(f"  {'BER':<9}{'AS-1 FPR':>10}{'  95% CI':>16}{'AS-1 fail/win':>15}"
          f"{'AS-2 FPR':>10}{'  95% CI':>16}{'AS-2 fail/win':>15}  region")
    print("  " + "-" * 96)
    for r in rowsA:
        a1lo, a1hi = r["as1_ci"]; a2lo, a2hi = r["as2_ci"]
        print(f"  {fmt_ber(r['ber']):<9}{r['as1_fpr']*100:9.1f}%  [{a1lo*100:5.1f},{a1hi*100:5.1f}]"
              f"{r['as1_mean']:14.1f}{r['as2_fpr']*100:9.1f}%  [{a2lo*100:5.1f},{a2hi*100:5.1f}]"
              f"{r['as2_mean']:14.1f}   {tag(r['ber'])}")
    print(f"  -> FPR = 0 across the grounded sweep; independent flips only cross >{THRESH} near "
          f"BER~{AS1_CROSSOVER:.2f} (>500x operational).")

    make_figure(rowsA)


def make_figure(rowsA):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception as e:
        print(f"[figure skipped: {e}]")
        return
    fig, axA = plt.subplots(figsize=(5.8, 3.9))

    # ---- AS-1/AS-2 window false-alarm rate vs channel BER (independent bit errors) ----
    bers = [r["ber"] for r in rowsA]
    axA.semilogx(bers, [r["as1_fpr"] * 100 for r in rowsA], "o-", color="#1f77b4", ms=4, label="AS-1 (sync marker)")
    axA.semilogx(bers, [r["as2_fpr"] * 100 for r in rowsA], "s-", color="#2ca02c", ms=4, label="AS-2 (randomization)")
    axA.axvspan(1e-6, GROUNDED_HI, color="green", alpha=0.10)
    axA.annotate("grounded BER\nFPR = 0", (1.3e-6, 55), fontsize=8.5, color="green")
    axA.set_xlabel("channel bit-error rate"); axA.set_ylabel("false-alarm rate (%)")
    axA.set_ylim(-3, 103)
    axA.legend(loc="lower right", fontsize=9)
    axA.grid(True, which="both", alpha=0.25)

    fig.tight_layout()
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fig_noise.pdf")
    try:
        fig.savefig(out)
        print(f"[figure] wrote {out}")
    except Exception as e:
        print(f"[figure] SKIP {out}: {e}")


if __name__ == "__main__":
    main()
