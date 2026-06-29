#!/usr/bin/env python3
"""Derive defensible link-based values to replace the ARBITRARY AS-rule window/threshold constants.

Inputs are all already-grounded:
  - TC uplink info bit rates: 1.2 / 4.0 / 9.6 kbps (CCSDS 230.1-G-3 worked example uses 4 kbps;
    cubesat dominant 1.2-9.6 kbps).
  - TC frame sizes: 64-octet small command, 300-octet (CCSDS 230.1-G-3 Annex G), 1024-octet max
    (CCSDS 232.0-B-4 sec 4.1).
  - Channel coding: BCH(63,56) single-error-correcting per 63-bit codeword (CCSDS 231.0-B-4 sec 3.2.1):
    a codeword is uncorrectable (frame rejected) iff >= 2 bit errors.
  - BER sweep: 1e-6 / 1e-5 / 1e-4 (ECSS-E-ST-50C / CCSDS 230.1-G-3).

Outputs:
  (1) frames per 5000 ms (AS-1/2) and per 1000 ms (AS-5) window for each (rate, frame size)  -> WIN_FRAMES.
  (2) frame-error rate (FER) after BCH and the EXPECTED failed/retransmitted frames per window at the
      grounded BERs  -> the 'normal' floor the AS-1/2 '>60' and AS-5 '>5 retx' thresholds sit above.
  (3) verdict: is the alarm threshold reachable by the channel, and far above normal traffic?
"""
import math

RATES = {"1.2 kbps (AFSK fallback)": 1200, "4.0 kbps (CCSDS 230.1-G ex.)": 4000,
         "9.6 kbps (typ. cubesat GMSK)": 9600}
FRAMES = {"64 B (small cmd)": 64, "300 B (CCSDS ex.)": 300, "1024 B (max)": 1024}
BERS = [1e-6, 1e-5, 1e-4]
N, K = 63, 56                                 # BCH(63,56), t=1


def cw_fail_prob(p):
    """P(BCH(63,56) codeword uncorrectable) = P(>=2 bit errors in 63 coded bits)."""
    p0 = (1 - p) ** N
    p1 = N * p * (1 - p) ** (N - 1)
    return max(0.0, 1 - p0 - p1)


def frame_fer(p, frame_octets):
    n_cw = math.ceil(frame_octets * 8 / K)    # info bits / 56 -> codewords
    return 1 - (1 - cw_fail_prob(p)) ** n_cw, n_cw


def frames_per_window(info_bps, frame_octets, window_ms):
    frame_time_s = (frame_octets * 8) / info_bps          # info-bit perspective (parity ~ in coded rate)
    return (window_ms / 1000.0) / frame_time_s


print("=" * 96)
print("(1) FRAMES PER WINDOW  (drives WIN_FRAMES; the AS-1/2 rule uses 100 / 5000 ms = 20 fps)")
print("=" * 96)
print(f"  {'link':<30}{'frame':<16}{'frames/5000ms':>15}{'frames/1000ms':>15}")
for rn, bps in RATES.items():
    for fn, foct in FRAMES.items():
        f5 = frames_per_window(bps, foct, 5000)
        f1 = frames_per_window(bps, foct, 1000)
        print(f"  {rn:<30}{fn:<16}{f5:>15.1f}{f1:>15.1f}")
print("  -> WIN_FRAMES=100 corresponds to ~9.6 kbps + 64 B (typical cubesat). Slow links: 3-30 frames/5s.")

print("\n" + "=" * 96)
print("(2) BCH FRAME-ERROR RATE + expected failed frames / window (the 'normal' floor)")
print("=" * 96)
print(f"  {'frame':<16}{'BER':<9}{'cw_fail':>11}{'FER':>12}{'fail/5000ms@worst-rate':>24}{'retx/1000ms':>13}")
for fn, foct in FRAMES.items():
    for ber in BERS:
        fer, ncw = frame_fer(ber, foct)
        # worst case for failures = fastest link (most frames) = 9.6 kbps
        f5 = frames_per_window(9600, foct, 5000)
        f1 = frames_per_window(9600, foct, 1000)
        print(f"  {fn:<16}{ber:<9.0e}{cw_fail_prob(ber):>11.2e}{fer:>12.2e}{fer*f5:>24.3e}{fer*f1:>13.2e}")

print("\n" + "=" * 96)
print("(3) VERDICT vs the AS-rule thresholds")
print("=" * 96)
# AS-1/2 '>60 failures / 5000 ms'
print("  AS-1/2 (>60 fails/5000ms):")
for rn, bps in RATES.items():
    f5 = frames_per_window(bps, 64, 5000)
    note = "REACHABLE by attack" if f5 > 60 else "channel-limited < 60 (unreachable)"
    print(f"    {rn:<30} max {f5:6.1f} bad frames/5s (64B)  -> {note}")
# normal failed frames is ~0, so 60 is far above normal at all grounded BER:
fer_worst, _ = frame_fer(1e-4, 64)
print(f"    normal failed-frames/5000ms at BER=1e-4 (9.6kbps,64B) = {fer_worst*frames_per_window(9600,64,5000):.2e}  (<<60 -> no benign FP)")
print("  AS-5 (>5 retx/1000ms):")
for ber in BERS:
    fer, _ = frame_fer(ber, 300)
    retx = fer * frames_per_window(9600, 300, 1000)
    print(f"    legit retx/1000ms at BER={ber:.0e} (9.6kbps,300B) = {retx:.2e}  -> >5 from normal loss? {'YES' if retx>5 else 'NO (needs deep fade / attack)'}")
print("\n  CONCLUSION: the thresholds 60 and 5 sit FAR above normal traffic (no benign FP at grounded BER),")
print("  but on slow links the channel cannot deliver 60 bad frames/5s -> threshold is channel-limited,")
print("  and >5 legit retx/1000ms is unreachable from normal loss (only deep-fade/attack). The DEFENSIBLE")
print("  framing: set WIN_FRAMES from the link (9.6kbps,64B -> ~94), and present 60/5 as detector trip")
print("  points whose REACHABILITY is bounded by the (grounded) channel, not as standards-mandated values.")
