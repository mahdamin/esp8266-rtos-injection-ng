#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Proprietary
# Copyright (c) 2026 Mehdi Mansour. All rights reserved.
# Proprietary — see LICENSE. No use without a signed written license.
"""Genuine SAE Hunting-and-Pecking Commit construction (P-256).

The 802.11 Commit frame carries no "H&P vs H2E" flag: the method is implicit
in *which point* the element is.  A Commit built here is a true H&P Commit:

    k, PWE      = hunting-and-pecking(password, BSSID, STA)
    mask        = random in [1, q-1]
    element     = mask * PWE            (x-coordinate only on the wire)
    body        = group(19, LE) || mask(32, BE) || x(element)(32, BE)

If the AP is configured for H&P with the same password, this Commit is
accepted and a following Confirm would verify.  If the AP is H2E-only it may
still answer the Commit (the method is not visible in the frame) but the
Confirm cannot succeed.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct

P = int("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
A = P - 3
B = int("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)
N = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
GX = int("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296", 16)
GY = int("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5", 16)
G = (GX, GY)


# ───────────────────────────── P-256 arithmetic ─────────────────────
def _inv(a: int) -> int:
    return pow(a, P - 2, P)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A) * _inv(2 * y1) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def mul(k: int, pt):
    out = None
    addend = pt
    while k:
        if k & 1:
            out = _add(out, addend)
        addend = _add(addend, addend)
        k >>= 1
    return out


def decompress(x: int):
    rhs = (pow(x, 3, P) + A * x + B) % P
    y = pow(rhs, (P + 1) // 4, P)
    if (y * y - rhs) % P != 0:
        return None
    return (x, y)


# ───────────────────────────── H&P (hostapd) ────────────────────────
def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _prf(key: bytes, label: bytes, data: bytes, bits: int) -> bytes:
    out = b""
    c = 1
    while len(out) * 8 < bits:
        out += _hmac(key, c.to_bytes(2, "little") + label + data + bits.to_bytes(2, "little"))
        c += 1
    return out[: (bits + 7) // 8]


def hp_pwe(password: str, ap: bytes, sta: bytes, max_iter: int = 200):
    """Return (k, x, y) exactly as hostapd's sae_derive_pwe_ecc() does."""
    key = max(ap, sta) + min(ap, sta)
    pw = password.encode()
    p_be = P.to_bytes(32, "big")
    for c in range(1, max_iter + 1):
        seed = _hmac(key, pw + c.to_bytes(1, "little"))          # 1-octet counter
        value = int.from_bytes(_prf(seed, b"SAE Hunting and Pecking", p_be, 256), "big")
        if value >= P:
            continue
        pt = decompress(value)
        if pt is None:
            continue
        return c, pt[0], pt[1]
    raise RuntimeError("no PWE found")


# ───────────────────────────── frame building ───────────────────────
def build_commit(bssid: bytes, sta: bytes, password: str, token: bytes = b"") -> bytes:
    """True H&P Commit.  For H&P the anti-clogging token is raw bytes placed
    between the group field and the scalar (hostapd sae_write_commit)."""
    _, px, py = hp_pwe(password, bssid, sta)
    mask = int.from_bytes(os.urandom(32), "big") % (N - 2) + 2      # 1 < mask < order
    ex, ey = mul(mask, (px, py))

    body = struct.pack("<H", 19)                 # group 19, P-256
    body += token                                # anti-clogging token (H&P: raw)
    body += mask.to_bytes(32, "big")             # commit-scalar
    body += ex.to_bytes(32, "big")               # commit-element x
    body += ey.to_bytes(32, "big")               # commit-element y (hostapd wants 64 B)

    f = bytearray()
    f += bytes([0xB0, 0x00])                     # auth, flags
    f += b"\x00\x00"                             # duration
    f += bssid + sta + bssid                     # addr1/2/3
    f += b"\x00\x00"                             # seq ctl
    f += struct.pack("<HHH", 3, 1, 0)            # alg SAE, seq commit, status 0
    f += body
    return bytes(f)


def build_deauth(bssid: bytes, sta: bytes) -> bytes:
    f = bytearray()
    f += bytes([0xC0, 0x00])
    f += b"\x00\x00"                             # duration
    f += bssid + sta + bssid
    f += b"\x00\x00"
    f += struct.pack("<H", 3)
    return bytes(f)


if __name__ == "__main__":
    import sys
    pw = sys.argv[1] if len(sys.argv) > 1 else "password"
    ap = bytes.fromhex("021122334455")
    sta = bytes.fromhex("020000007001")
    k, x, y = hp_pwe(pw, ap, sta)
    print(f"password={pw!r} k={k}")
    print(f"PWE.x={x:064x}")
    fr = build_commit(ap, sta, pw)
    print(f"commit {len(fr)} bytes: {fr.hex()}")
