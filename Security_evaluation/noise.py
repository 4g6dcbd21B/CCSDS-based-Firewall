#!/usr/bin/env python3
"""
noise.py -- channel-noise models for the NOISY condition.

Grounded in LEO CubeSat link statistics (see README): the primary injected
bit-error rate is 1e-5 (ECSS-E-ST-50C design-basis channel BER at the TC decoder
input; also the CCSDS 230.2-G-1 nominal command-link point), swept across the three
CCSDS 230.1-G-3 reference channel BERs (1e-6/1e-5/1e-4). We model
the *post-FEC residual* error process at the frame layer (what the firewall sees),
as independent bit flips (BSC), optional Gilbert-Elliott bursts, and whole-frame
drops. The sync marker / CRC are handled per the receiver's delimiting/CRC role
(corruptions there become frame drops, not delivered-but-corrupted frames).
"""
from __future__ import annotations


def bsc_flip(data: bytes, ber: float, rng, region=None) -> tuple[bytes, int]:
    """Binary symmetric channel: flip each bit with probability `ber`.
    region=(start,end) byte slice to corrupt (default: whole frame).
    Returns (corrupted_bytes, n_bits_flipped)."""
    b = bytearray(data)
    lo, hi = (0, len(b)) if region is None else region
    flips = 0
    for i in range(lo, hi):
        byte = b[i]
        for bit in range(8):
            if rng.random() < ber:
                byte ^= (1 << bit)
                flips += 1
        b[i] = byte
    return bytes(b), flips


def gilbert_elliott(data: bytes, rng, ber_good=1e-6, ber_bad=1e-1,
                    p_g2b=1e-3, p_b2g=0.3, region=None) -> tuple[bytes, int]:
    """2-state burst-error channel (deep-fade / shadowing analogue)."""
    b = bytearray(data)
    lo, hi = (0, len(b)) if region is None else region
    bad = False
    flips = 0
    for i in range(lo, hi):
        byte = b[i]
        for bit in range(8):
            p = ber_bad if bad else ber_good
            if rng.random() < p:
                byte ^= (1 << bit)
                flips += 1
            # state transition per bit
            if bad:
                if rng.random() < p_b2g:
                    bad = False
            else:
                if rng.random() < p_g2b:
                    bad = True
        b[i] = byte
    return bytes(b), flips


def frame_dropped(rng, drop_prob: float) -> bool:
    """Whole-frame loss (CRC-failed/undecoded). Caller omits the frame if True."""
    return rng.random() < drop_prob
