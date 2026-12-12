#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-Proprietary
# Copyright (c) 2026 Mehdi Mansour. All rights reserved.
# Proprietary — see LICENSE. No use without a signed written license.
# Patch the ESP8266 RTOS SDK libnet80211.a so esp_wifi_80211_tx() accepts
# Authentication (SAE), Association, Reassociation, Disassociation and
# Deauthentication frames.
#
# Stock ieee80211_freedom_output() whitelists ProbeReq/Beacon/Action/Data.
# We replace the 3-byte `movnez a6, a7, a2` at
# .text.ieee80211_freedom_output+0xa0 with a `nop`, so the following
# `beqz.n a6` takes every management subtype to the transmit path.
#
# Byte-checked, idempotent, reversible.

set -euo pipefail

SDK="${ESP8266_RTOS_SDK:-$HOME/esp/ESP8266_RTOS_SDK}"
LIB="${LIBNET80211:-$SDK/components/esp8266/lib/libnet80211.a}"
LIB=$(realpath "$LIB")

find_tool() {
    local name=$1
    if command -v "$name" >/dev/null 2>&1; then
        command -v "$name"
        return
    fi
    find "$HOME/.espressif/tools/xtensa-lx106-elf" -name "$name" 2>/dev/null | head -1
}

OBJDUMP="${OBJDUMP:-$(find_tool xtensa-lx106-elf-objdump)}"
[[ -x "$OBJDUMP" ]] || { echo "xtensa-lx106-elf-objdump not found" >&2; exit 1; }

if [[ "${1:-}" == "--revert" ]]; then
    [[ -f "$LIB.bak" ]] || { echo "no backup at $LIB.bak" >&2; exit 1; }
    cp -p "$LIB.bak" "$LIB"
    echo "reverted: $LIB"
    exit 0
fi

[[ -f "$LIB" ]] || { echo "not found: $LIB" >&2; exit 1; }
[[ -f "$LIB.bak" ]] || cp -p "$LIB" "$LIB.bak"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"
ar x "$LIB" ieee80211_output.o

OFF_HEX=$("$OBJDUMP" -h ieee80211_output.o \
          | awk '$2==".text.ieee80211_freedom_output"{print $6}')
[[ -n "$OFF_HEX" ]] || { echo "section not found" >&2; exit 1; }
OFF=$((16#$OFF_HEX))

b8e=$(xxd -p -s $((OFF + 0x8e)) -l 3 ieee80211_output.o)
ba0=$(xxd -p -s $((OFF + 0xa0)) -l 3 ieee80211_output.o)

if [[ "$ba0" == "f02000" && "$b8e" == "268327" ]]; then
    echo "already patched"
    exit 0
fi
if [[ "$b8e" != "268327" || "$ba0" != "206793" ]]; then
    echo "unexpected bytes: +0x8e=$b8e +0xa0=$ba0 (SDK layout changed?)" >&2
    exit 1
fi

printf '\xf0\x20\x00' | dd of=ieee80211_output.o bs=1 \
    seek=$((OFF + 0xa0)) conv=notrunc status=none

ar r "$LIB" ieee80211_output.o >/dev/null
ranlib "$LIB"

# verify: re-extract the patched member and check the bytes
cd "$WORK"
rm -f ieee80211_output.o
ar x "$LIB" ieee80211_output.o
NEW=$(xxd -p -s $((OFF + 0xa0)) -l 3 ieee80211_output.o)
[[ "$NEW" == "f02000" ]] || { echo "patch verification failed" >&2; exit 1; }

echo "patched: movnez -> nop at $LIB (.text.ieee80211_freedom_output+0xa0)"
echo "backup:  $LIB.bak"
