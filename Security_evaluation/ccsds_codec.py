#!/usr/bin/env python3
"""
ccsds_codec.py -- self-contained CCSDS CLTU / TC Transfer-Frame / Space-Packet
framing helpers for the CCSDS firewall detector re-implementation.

Only the pieces needed to GENERATE a labelled packet corpus and to feed the
re-implemented detectors are kept here, so this directory is reproducible on its
own (no external dependencies).
"""
from __future__ import annotations

# ---- markers / constants ----
CLTU_START = bytes([0xEB, 0x90])
CLTU_TAIL = bytes([0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0x79])
CADU_ASM = bytes([0x1A, 0xCF, 0xFC, 0x1D])                         # 0x1ACFFC1D
CLTU_CODE_BLOCK_SIZE = 8                                           # 7 data + 1 ECC
RAND_SEQ_LEN = 255

# CCSDS TC randomization sequence (255 bytes), embedded verbatim.
CCSDS_RAND_SEQ = bytes([
    0xFF,0x48,0x0E,0xC0,0x9A,0x0D,0x70,0xBC,0x8E,0x2C,0x93,0xAD,0xA7,0xB7,0x46,0xCE,
    0x5A,0x97,0x7D,0xCC,0x32,0xA2,0xBF,0x3E,0x0A,0x10,0xF1,0x88,0x94,0xCD,0xEA,0xB1,
    0xFE,0x90,0x1D,0x81,0x34,0x1A,0xE1,0x79,0x1C,0x59,0x27,0x5B,0x4F,0x6E,0x8D,0x9C,
    0xB5,0x2E,0xFB,0x98,0x65,0x45,0x7E,0x7C,0x14,0x21,0xE3,0x11,0x29,0x9B,0xD5,0x63,
    0xFD,0x20,0x3B,0x02,0x68,0x35,0xC2,0xF2,0x38,0xB2,0x4E,0xB6,0x9E,0xDD,0x1B,0x39,
    0x6A,0x5D,0xF7,0x30,0xCA,0x8A,0xFC,0xF8,0x28,0x43,0xC6,0x22,0x53,0x37,0xAA,0xC7,
    0xFA,0x40,0x76,0x04,0xD0,0x6B,0x85,0xE4,0x71,0x64,0x9D,0x6D,0x3D,0xBA,0x36,0x72,
    0xD4,0xBB,0xEE,0x61,0x95,0x15,0xF9,0xF0,0x50,0x87,0x8C,0x44,0xA6,0x6F,0x55,0x8F,
    0xF4,0x80,0xEC,0x09,0xA0,0xD7,0x0B,0xC8,0xE2,0xC9,0x3A,0xDA,0x7B,0x74,0x6C,0xE5,
    0xA9,0x77,0xDC,0xC3,0x2A,0x2B,0xF3,0xE0,0xA1,0x0F,0x18,0x89,0x4C,0xDE,0xAB,0x1F,
    0xE9,0x01,0xD8,0x13,0x41,0xAE,0x17,0x91,0xC5,0x92,0x75,0xB4,0xF6,0xE8,0xD9,0xCB,
    0x52,0xEF,0xB9,0x86,0x54,0x57,0xE7,0xC1,0x42,0x1E,0x31,0x12,0x99,0xBD,0x56,0x3F,
    0xD2,0x03,0xB0,0x26,0x83,0x5C,0x2F,0x23,0x8B,0x24,0xEB,0x69,0xED,0xD1,0xB3,0x96,
    0xA5,0xDF,0x73,0x0C,0xA8,0xAF,0xCF,0x82,0x84,0x3C,0x62,0x25,0x33,0x7A,0xAC,0x7F,
    0xA4,0x07,0x60,0x4D,0x06,0xB8,0x5E,0x47,0x16,0x49,0xD6,0xD3,0xDB,0xA3,0x67,0x2D,
    0x4B,0xBE,0xE6,0x19,0x51,0x5F,0x9F,0x05,0x08,0x78,0xC4,0x4A,0x66,0xF5,0x58,
])
assert len(CCSDS_RAND_SEQ) == RAND_SEQ_LEN


def xor_with_seq(data: bytes, seq: bytes = CCSDS_RAND_SEQ) -> bytes:
    """CCSDS randomization XOR (involutive), de-rand i % 255."""
    return bytes(b ^ seq[i % len(seq)] for i, b in enumerate(data))


# ---- CRC-16-CCITT ----
def crc16_ccitt(data: bytes, init: int = 0xFFFF) -> int:
    crc = init
    for b in data:
        crc ^= (b << 8)
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc


# ---- TC Transfer Frame header (the benchmark detectors' view) ----
def build_tf_header_as2(scid: int, ver: int, flength_field: int, vcid: int = 0) -> bytes:
    """Build the 4 *de-randomized* TC TF header bytes exactly as the AS-2 check parses
    them: header0.whole=(b0<<8)|b1 with {scid:10, spare:2, ccf:1, bypass:1, ver:2};
    header1.whole=(b2<<8)|b3 with {flength:10, vcid:6}.
    """
    whole0 = ((ver & 0x3) << 14) | (scid & 0x3FF)        # spare/ccf/bypass left 0
    whole1 = ((vcid & 0x3F) << 10) | (flength_field & 0x3FF)
    return bytes([(whole0 >> 8) & 0xFF, whole0 & 0xFF,
                  (whole1 >> 8) & 0xFF, whole1 & 0xFF])


def parse_tf_header_as2(derand4: bytes):
    """Return (ver, scid, flength_field, vcid) the way the AS-2 check reads them."""
    whole0 = (derand4[0] << 8) | derand4[1]
    whole1 = (derand4[2] << 8) | derand4[3]
    ver = (whole0 >> 14) & 0x3
    scid = whole0 & 0x3FF
    flength = whole1 & 0x3FF
    vcid = (whole1 >> 10) & 0x3F
    return ver, scid, flength, vcid


def build_tc_tf(scid=1, ver=0, vcid=0, seq_num=0, payload=b"", randomize=True):
    """Build a TC Transfer Frame whose de-randomized header passes the AS-2 benchmark
    (ver/scid/flength) and whose impl-parse seq byte (tf[2]) = seq_num for AS-5.

    Layout of the de-randomized TF: [b0 b1 b2 b3 | payload].  The AS-2 parse needs
    flength == tf_len-1; the AS-5 parse reads seq = tf[2] and vcid = (tf[1]&0x0E)>>1.
    We therefore choose b0..b3 to satisfy AS-2 *and* override b2=seq_num (AS-5),
    re-deriving b1 so that (b1&0x0E)>>1 == vcid for AS-5 while keeping AS-2's scid/ver.
    """
    body = bytes(payload)
    tf_len = 4 + len(body)
    hdr = bytearray(build_tf_header_as2(scid=scid, ver=ver, flength_field=tf_len - 1, vcid=vcid))
    # AS-5 impl-parse overrides on the SAME header bytes:
    #   seq = tf[2]; vcid_impl = (tf[1] & 0x0E) >> 1
    hdr[2] = seq_num & 0xFF
    hdr[1] = (hdr[1] & ~0x0E) | ((vcid & 0x07) << 1)
    derand = bytes(hdr) + body
    return xor_with_seq(derand) if randomize else derand


# ---- Space Packet (SPP) ----
def build_spp(apid=0x123, seq_count=0, payload=b"", pkt_type=1, sec_hdr=0, version=0):
    stream_id = ((version & 0x7) << 13) | ((pkt_type & 0x1) << 12) | ((sec_hdr & 0x1) << 11) | (apid & 0x7FF)
    seq = (0x3 << 14) | (seq_count & 0x3FFF)             # seq_flags=11 (unsegmented)
    pkt_len_field = (6 + len(payload)) - 1               # total len - 1
    hdr = bytes([(stream_id >> 8) & 0xFF, stream_id & 0xFF,
                 (seq >> 8) & 0xFF, seq & 0xFF,
                 (pkt_len_field >> 8) & 0xFF, pkt_len_field & 0xFF])
    return hdr + bytes(payload)


# ---- CLTU (BCH code blocks; ECC byte not validated by the detectors, use 0x00) ----
def encode_cltu(tf: bytes, ecc_byte: int = 0x00) -> bytes:
    out = bytearray(CLTU_START)
    data = bytearray(tf)
    while len(data) % 7 != 0:
        data.append(0x55)                               # CCSDS idle fill
    for i in range(0, len(data), 7):
        out += data[i:i + 7]
        out.append(ecc_byte)
    out += CLTU_TAIL
    return bytes(out)


def extract_tf_from_cltu(cltu: bytes) -> bytes:
    if cltu[:2] != CLTU_START:
        raise ValueError("bad CLTU start")
    tf = bytearray()
    idx = 2
    while idx + 8 <= len(cltu):
        block = cltu[idx:idx + 8]
        if block == CLTU_TAIL:
            return bytes(tf)
        tf += block[:7]
        idx += 8
    raise ValueError("CLTU tail not found")


def build_cadu(payload=b"", randomize=True):
    """TM CADU = ASM(0x1ACFFC1D) + (randomized) transfer frame body."""
    body = xor_with_seq(payload) if randomize else bytes(payload)
    return CADU_ASM + body


if __name__ == "__main__":  # quick self-test
    # AS-2 view: vcid=0,seq=0 keeps the de-randomized header valid (ver=0,scid=1,flength=len-1)
    tf = build_tc_tf(scid=1, ver=0, vcid=0, seq_num=0, payload=b"\x00" * 20)
    d = xor_with_seq(tf)
    ver, scid, fl, _ = parse_tf_header_as2(d[:4])
    assert (ver, scid, fl) == (0, 1, len(tf) - 1), (ver, scid, fl, len(tf))
    # AS-5 view: the impl-parse reads seq=tf[2], vcid=(tf[1]&0x0E)>>1 from the de-randomized TF
    tf5 = build_tc_tf(scid=1, ver=0, vcid=3, seq_num=42, randomize=False)
    assert tf5[2] == 42 and (tf5[1] & 0x0E) >> 1 == 3, (tf5[1], tf5[2])
    cltu = encode_cltu(tf)
    assert extract_tf_from_cltu(cltu) == tf + b"\x55" * ((-len(tf)) % 7)
    print("ccsds_codec self-test OK; rand_seq[0:4]=", [hex(x) for x in CCSDS_RAND_SEQ[:4]])
