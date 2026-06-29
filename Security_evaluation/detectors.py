#!/usr/bin/env python3
"""
detectors.py -- byte-faithful Python re-implementation of the CCSDS firewall
benchmark detectors. PAPER numbering:

  AS-1 sync brute-force   (window) WARN_BRUTE_FORCE=3   -- marker failures > 60 / 5000 ms
  AS-2 randomization BF   (window) WARN_RAND_BF=4       -- 4-byte de-rand header failures > 60 / window
  AS-3 improper enc       (packet) WARN_ECB=2 / PLAIN=1 -- ECB repeats > 2 OR (8-entropy)/8 > 0.6
  AS-4 plaintext-via-len  (packet) PLAINTEXT if chain OK -- consistent flength+1==tf_len, tf_len==spp_len+7, flength==spp_len+6 => readable PLAINTEXT (anomaly); mismatch => encrypted (normal). Per-packet: a benign encrypted frame is coincidentally consistent ~1/1024 => natural ~0.1% FP.
  AS-5 TC/TM replay       (window) WARN_REPLAY=5        -- 1000 ms replay > 5 / jump > 3

Re-implemented to match the detectors' *exact* arithmetic (Q10 fixed-point entropy,
4-byte ECB block with the same off-by-one bounds, single-byte FARM-1 seq, etc.).
"""
from __future__ import annotations
import math
from ccsds_codec import CLTU_START, CADU_ASM, xor_with_seq, parse_tf_header_as2

# ---- warning codes ----
OK = 0
WARN_PLAINTEXT = 1   # AS-4
WARN_ECB = 2         # AS-3
WARN_BRUTE_FORCE = 3 # AS-1
WARN_RAND_BF = 4     # AS-2
WARN_REPLAY = 5      # AS-5

# ---- thresholds / window params ----
WINDOW_FAIL_THRESHOLD = 60      # ">60" for AS-1/AS-2
AS4_PLAINTEXT_THRESHOLD = 5     # AS-4 *windowed variant*: >5 plaintext (consistent) frames/window => alert
ECB_BLOCK_SIZE = 4
ECB_REPEAT_THRESHOLD = 2        # ">2"
ENTROPY_SCORE_THRESHOLD = 0.6   # AS-3 entropy: (8-entropy)/8 > 0.6 => entropy < 3.2
ERR_LEN_MISMATCH = -7           # header length mismatch
ERR_INVALID = -3                # invalid length guard (not an alarm)
FARM_PW = 100                   # W=200 -> pw=nw=100
FARM_NW = 100
AS5_DUP_MAX = 5                 # ">5"
AS5_JUMP_MAX = 3               # ">3"
AS5_DUP_WINDOW_MS = 1000

# ---- Q10 fixed-point log2 LUT ----
LOG2_Q10_LUT = [0] + [round(math.log2(i) * 1024) for i in range(1, 256)]
# sanity anchors for the LUT:
assert (LOG2_Q10_LUT[2], LOG2_Q10_LUT[3], LOG2_Q10_LUT[5], LOG2_Q10_LUT[64],
        LOG2_Q10_LUT[128], LOG2_Q10_LUT[254], LOG2_Q10_LUT[255]) == \
       (1024, 1623, 2378, 6144, 7168, 8180, 8186)


def _log2_q10(n: int) -> int:
    """Q10 log2: LUT for n<=255 else normalize n=m*2^shift."""
    if n <= 255:
        return LOG2_Q10_LUT[n]
    shift = 0
    while n > 255:
        n >>= 1
        shift += 1
    return LOG2_Q10_LUT[n] + shift * 1024


def payload_entropy(data: bytes) -> float:
    """Q10 fixed-point payload entropy, integer division floor."""
    if not data:
        return -1.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    weighted = sum(n * _log2_q10(n) for n in freq.values())   # Q10
    log2_n = _log2_q10(len(data))                             # Q10
    entropy_q10 = log2_n - (weighted // len(data))            # C uint division (floor)
    if entropy_q10 < 0:
        entropy_q10 = 0
    return entropy_q10 / 1024.0


def ecb_repeat_count(data: bytes) -> int:
    """4-byte all-pairs ECB repetition count, with bounds
    (i,j < length-ECB_BLOCK_SIZE -> last full block excluded)."""
    n = len(data)
    if n < 8:
        return 0
    rep = 0
    bs = ECB_BLOCK_SIZE
    for i in range(0, n - bs, bs):
        bi = data[i:i + bs]
        for j in range(i + bs, n - bs, bs):
            if bi == data[j:j + bs]:
                rep += 1
    return rep


# ============================== per-packet detectors ==============================
def detect_as3(spp: bytes) -> int:
    """AS-3 improper encryption, on spp[6:].
    Returns WARN_ECB if repeated 4-byte blocks > 2; else WARN_PLAINTEXT if the LUT Shannon
    entropy is low ((8-entropy)/8 > 0.6, i.e. entropy < 3.2); else OK. (No ASCII ratio.)"""
    payload = spp[6:]
    if not payload:
        return OK
    if ecb_repeat_count(payload) > ECB_REPEAT_THRESHOLD:
        return WARN_ECB
    h = payload_entropy(payload)
    if ((8.0 - h) / 8.0) > ENTROPY_SCORE_THRESHOLD:
        return WARN_PLAINTEXT
    return OK


def detect_as4_length(tf: bytes, tf_len: int, spp_len: int) -> int:
    """Length-chain check. flength = low 10 bits of
    (tf[2]<<8 | tf[3]). Returns OK if the chain is consistent (flength+1==tf_len,
    tf_len==spp_len+7, flength==spp_len+6) -> the frame is readable PLAINTEXT; else
    ERR_LEN_MISMATCH -> chain broken = encryption present (the normal state for encrypted TC)."""
    if tf_len < 4 or spp_len < 6 or len(tf) < 4:
        return ERR_INVALID
    flength = ((tf[2] << 8) | tf[3]) & 0x3FF
    if (flength + 1) != tf_len:
        return ERR_LEN_MISMATCH
    if tf_len != (spp_len + 7):
        return ERR_LEN_MISMATCH
    if flength != (spp_len + 6):
        return ERR_LEN_MISMATCH
    return OK


def as3_fired(spp: bytes) -> bool:
    return detect_as3(spp) in (WARN_ECB, WARN_PLAINTEXT)


def as4_plaintext(frame: bytes, tf_len: int = None, spp_len: int = None) -> bool:
    """Per-frame PLAINTEXT indicator: the TF->SPP length chain is consistent (=> readable plaintext;
    encryption would break it). tf_len/spp_len default to the
    frame's own sizes (tf_len=len(frame), spp_len=len-7) so a window can be scored from bytes alone."""
    if tf_len is None:
        tf_len = len(frame)
    if spp_len is None:
        spp_len = tf_len - 7
    return detect_as4_length(frame, tf_len, spp_len) == OK


def as4_fired(tf: bytes, tf_len: int = None, spp_len: int = None) -> bool:
    """AS-4 per-packet verdict: a frame
    is flagged PLAINTEXT iff its TF->SPP length chain is consistent. An encrypted frame is normally a
    mismatch, but its declared length coincidentally equals the actual size with prob ~1/2^10 -> a
    natural ~0.1% false positive (the rare case the paper's "repeating/statistical" sentence notes)."""
    return as4_plaintext(tf, tf_len, spp_len)


def as4_window_fired(frames) -> bool:
    """AS-4 *windowed* variant (paper alg:as4 / "repeating/statistical patterns"): count plaintext
    (length-consistent) frames per window; alert if > AS4_PLAINTEXT_THRESHOLD. Absorbs the ~1/1024
    per-frame coincidental match (a lone coincidence never crosses the threshold) -> 0% FPR, vs the
    per-packet ~0.1%. Reported alongside per-packet AS-4 to compare the two designs."""
    return sum(1 for f in frames if as4_plaintext(f)) > AS4_PLAINTEXT_THRESHOLD


# ============================== window detectors ==============================
def as1_marker_ok(frame: bytes, kind: str = "cltu") -> bool:
    """Marker check: CLTU start (0xEB90) or CADU ASM."""
    if kind == "cltu":
        return frame[:2] == CLTU_START
    return frame[:4] == CADU_ASM


def as1_window_fired(frames, kind: str = "cltu") -> bool:
    """AS-1: count marker failures in one 5000ms window; latch when failures > 60."""
    fails = sum(0 if as1_marker_ok(f, kind) else 1 for f in frames)
    return fails > WINDOW_FAIL_THRESHOLD


def as2_header_ok(tf_randomized: bytes) -> bool:
    """De-randomize first 4 bytes, require
    ver==0 AND scid==1 AND flength==tf_len-1."""
    if len(tf_randomized) < 4:
        return False
    derand4 = xor_with_seq(tf_randomized[:4])           # XOR with rand_seq[0..3]
    ver, scid, flength, _ = parse_tf_header_as2(derand4)
    return (ver == 0) and (scid == 1) and (flength == (len(tf_randomized) - 1))


def as2_window_fired(tfs) -> bool:
    """AS-2: count header failures in one window; latch when failures > 60."""
    fails = sum(0 if as2_header_ok(tf) else 1 for tf in tfs)
    return fails > WINDOW_FAIL_THRESHOLD


# ---- AS-5 FARM-1 replay (stateful per VCID, 1000ms windows) ----
class Farm1:
    """FARM-1 on AD frame: single-byte seq, vr init=first ns, advance on fd==0."""
    def __init__(self, pw=FARM_PW, nw=FARM_NW):
        self.vr = None
        self.pw = pw
        self.nw = nw

    def on_ad(self, ns: int) -> int:
        ns &= 0xFF
        if self.vr is None:
            self.vr = ns                                 # init to first observed N(S)
        fd = (ns - self.vr) & 0xFF
        bd = (self.vr - ns) & 0xFF
        if fd == 0:
            self.vr = (self.vr + 1) & 0xFF
            return OK
        if self.pw > 0 and fd <= (self.pw - 1):
            return -10                                   # sequence mismatch (jump/retx)
        if self.nw > 0 and bd != 0 and bd <= self.nw:
            return -9                                    # replay
        return -10                                       # sequence mismatch


def as5_eval_stream(frames):
    """frames: ordered list of (vcid, seq_num, t_ms). Runs FARM-1 + the AS-5
    window logic; returns list of per-(vcid,1000ms-window) outcomes:
        [(vcid, window_index, fired_bool), ...]
    fired = replay_count>5 OR jump_count>3 within the window (WARN_REPLAY)."""
    farms, wstart, replay, jump, fired_any, widx = {}, {}, {}, {}, {}, {}
    outcomes = []

    def roll(vcid, t_ms):
        if vcid not in wstart:
            wstart[vcid] = t_ms; replay[vcid] = 0; jump[vcid] = 0
            fired_any[vcid] = False; widx[vcid] = 0
        elif (t_ms - wstart[vcid]) >= AS5_DUP_WINDOW_MS:
            outcomes.append((vcid, widx[vcid], fired_any[vcid], replay[vcid], jump[vcid]))
            wstart[vcid] = t_ms; replay[vcid] = 0; jump[vcid] = 0
            fired_any[vcid] = False; widx[vcid] += 1

    for vcid, ns, t_ms in frames:
        roll(vcid, t_ms)
        if vcid not in farms:
            farms[vcid] = Farm1()
        st = farms[vcid].on_ad(ns)
        if st == -9:
            replay[vcid] += 1
        elif st == -10:
            jump[vcid] += 1
        if replay[vcid] > AS5_DUP_MAX or jump[vcid] > AS5_JUMP_MAX:
            fired_any[vcid] = True
    for vcid in wstart:                                  # commit final open windows
        outcomes.append((vcid, widx[vcid], fired_any[vcid], replay[vcid], jump[vcid]))
    return outcomes   # list of (vcid, window_idx, fired, replay_count, jump_count)


if __name__ == "__main__":
    # entropy sanity: uniform 256 bytes -> ~8 bit; constant -> 0
    import os
    assert abs(payload_entropy(bytes(range(256))) - 8.0) < 0.05
    assert payload_entropy(b"\x00" * 64) == 0.0
    assert ecb_repeat_count(b"ABCD" * 6) > 2

    HDR = b"\x00" * 6
    # AS-3: ECB-repeat attack fires; low-entropy attack fires; high-entropy benign does not
    assert as3_fired(HDR + b"ABCD" * 16)            # repeated blocks -> WARN_ECB
    assert as3_fired(HDR + b"\x00" * 64)            # entropy 0 -> WARN_PLAINTEXT
    assert not as3_fired(HDR + os.urandom(64))      # high entropy, no repeats -> OK

    # AS-4 (per-packet plaintext-via-length): consistent chain = plaintext fires; encrypted (mismatch) doesn't
    ok_frame = bytes([0, 0, (36 >> 8) & 0x03, 36 & 0xFF] + [0x55] * 33)    # len=37, flength=36=len-1 -> plaintext
    enc_frame = bytes([0, 0, (40 >> 8) & 0x03, 40 & 0xFF] + [0x55] * 33)   # flength=40 != 36 -> encrypted
    assert as4_fired(ok_frame)                        # consistent -> plaintext (flagged)
    assert not as4_fired(enc_frame)                   # mismatch -> encrypted (normal)

    print("detectors self-test OK; entropy(random256)=%.3f" % payload_entropy(os.urandom(256)))
