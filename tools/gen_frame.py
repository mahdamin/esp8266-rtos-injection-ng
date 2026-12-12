#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Proprietary
# Copyright (c) 2026 Mehdi Mansour. All rights reserved.
# Proprietary — see LICENSE. No use without a signed written license.
"""Print a C array for an SAE Commit frame (P-256 H&P).

Usage: gen_frame.py <BSSID> <STA_MAC> <password>
Example:
  gen_frame.py 0e:49:4f:17:c8:67 c4:5b:be:c8:fa:f5 123456789
"""
import sys

from sae_hp_commit import build_commit


def mac(s: str) -> bytes:
    b = bytes.fromhex(s.replace(":", "").replace("-", ""))
    if len(b) != 6:
        raise SystemExit("MAC must be 6 bytes")
    return b


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 1
    bssid = mac(sys.argv[1])
    sta = mac(sys.argv[2])
    password = sys.argv[3]
    frame = build_commit(bssid, sta, password)
    print(f"/* SAE Commit: {len(frame)} bytes, group 19 (P-256) */")
    print("static const uint8_t f_sae_commit[] = {")
    for i in range(0, len(frame), 12):
        chunk = frame[i:i + 12]
        print("  " + ",".join(f"0x{b:02x}" for b in chunk) + ",")
    print("};")
    return 0


if __name__ == "__main__":
    sys.exit(main())
