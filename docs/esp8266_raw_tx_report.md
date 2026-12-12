# Raw 802.11 Frame Injection on the ESP8266 (ESP‑01)

**A linker/instruction‑level bypass of the Wi‑Fi blob's management‑frame whitelist**

Mehdi Mansour — Department of Cryptography, Coding and Security, NHSM, Algiers
December 2026

---

## Abstract

The ESP8266 exposes `esp_wifi_80211_tx()` for user‑defined 802.11 frames, but the
shipped `libnet80211.a` silently restricts transmission to a whitelist: Probe
Request, Beacon, Action, and non‑QoS Data. Authentication (including SAE Commit),
Association, Reassociation, Disassociation, and Deauthentication are rejected.

Unlike the ESP32, there is no `ieee80211_raw_frame_sanity_check` symbol to weaken:
the check is **inlined inside `ieee80211_freedom_output()`**. This report reverses
that function, identifies the exact whitelist branches, and replaces one 3‑byte
instruction (`movnez a6, a7, a2`) with a `nop`. The result: every management
subtype reaches the transmit path. We verify six frame types on air, demonstrate
SAE Commit injection against a WPA3 access point, and show that a spoofed `addr2`
survives the TX path. The patch is reproducible, byte‑checked, and reversible.

---

## 1. Result in one page

| Item | Stock ESP8266 RTOS SDK v3.4 | After this patch |
|---|---|---|
| `esp_wifi_80211_tx()` Auth / SAE Commit | `-1` (ESP_FAIL) | `0` (ESP_OK) |
| AssocReq / ReassocReq | `-1` | `0` |
| Disassoc / Deauth | `-1` | `0` |
| ProbeReq / Beacon / Action / Data | `0` | `0` (unchanged) |
| On‑air SAE Commit to a WPA3 AP | not transmitted | transmitted, AP replies |
| Spoofed `addr2` | — | survives TX; AP replies to the spoofed MAC |

The whole change is one 3‑byte instruction in
`.text.ieee80211_freedom_output`:

```text
before:  20 67 93    movnez a6, a7, a2
after:   f0 20 00    nop
```

No source code, no linker override, no symbol rename.

---

## 2. Why the ESP32 technique does not transfer

The companion ESP32 work (`esp-idf-injection-ng`) weakens the blob symbol
`ieee80211_raw_frame_sanity_check` with `objcopy --weaken-symbol` and supplies a
strong definition returning 0. That works because on ESP32 the check is a
**separate function** called from `esp_wifi_80211_tx()`.

On the ESP8266:

- `esp_wifi_80211_tx()` lives in `ieee80211_api.o` and is a thin wrapper around
  `ieee80211_freedom_output()`.
- `ieee80211_freedom_output()` lives in `ieee80211_output.o`; the frame‑type
  check is **inline** in its first ~0x90 bytes.
- There is **no** `ieee80211_raw_frame_sanity_check` symbol in
  `libnet80211.a` (verified with `nm`).
- The wrapper collapses every nonzero return from
  `ieee80211_freedom_output()` to `-1`, so the caller cannot distinguish
  “unsupported type” from “not initialized”.

Therefore the ESP32 patch has nothing to bind to. The equivalent change must be
made at the instruction level.

---

## 3. Testbed

| Component | Value |
|---|---|
| Module | ESP‑01 / ESP‑01S, ESP8266EX, 1 MB flash (Micron `0x20 0x4014`) |
| Serial | CH340 (`1a86:7523`) at `/dev/ttyUSB0` |
| SDK | ESP8266 RTOS SDK **v3.4** |
| Toolchain | `xtensa-lx106-elf-gcc` 8.4.0 (installed by `install.sh`) |
| Target AP | WPA3‑Personal, P‑256, SAE H&P, password in the test frame |
| Capture | MT7612U in monitor mode, channel 1 (`wlan2`) |
| Host | Debian/Kali, Linux 6.16 |

**Power warning.** The ESP8266 draws 300–400 mA peaks during TX. A CH340’s 3.3 V
pin often browns out: the USB device disconnects exactly when the radio starts.
Use a separate stable 3.3 V supply (≥500 mA) with a common ground and a
100–470 µF bulk capacitor. This is the single most common cause of “the flash
worked but nothing transmits”.

---

## 4. Environment from scratch

```bash
# 1. SDK
git clone --depth 1 --branch v3.4 \
  https://github.com/espressif/ESP8266_RTOS_SDK.git "$HOME/esp/ESP8266_RTOS_SDK"
cd "$HOME/esp/ESP8266_RTOS_SDK"

# 2. Toolchain + Python environment (~200 MB download)
./install.sh

# 3. export.sh uses BASH_SOURCE; source it from bash, not zsh
bash -lc 'source "$HOME/esp/ESP8266_RTOS_SDK/export.sh" && xtensa-lx106-elf-gcc --version'

# 4. The v3.4 tools still import pkg_resources, removed in setuptools >= 81
bash -lc 'source "$HOME/esp/ESP8266_RTOS_SDK/export.sh" && \
          python -m pip install "setuptools==80.9.0"'

# 5. kconfig/menuconfig needs ncurses headers
sudo apt-get install -y libncurses-dev

# 6. The SDK build auto-initialises submodules; do it once, sequentially
cd "$HOME/esp/ESP8266_RTOS_SDK"
git submodule update --init components/lwip/lwip \
                              components/mbedtls/mbedtls \
                              components/json/cJSON \
                              components/mqtt/esp-mqtt
```

The `tinydtls` submodule of `libcoap` points at a dead `git.eclipse.org` URL and
is not needed for this work; skip it.

### 4.1 Project configuration for the 1 MB ESP‑01

Create `sdkconfig.defaults` in the project:

```ini
CONFIG_ESPTOOLPY_FLASHSIZE_1MB=y
CONFIG_PARTITION_TABLE_SINGLE_APP=y
CONFIG_ESPTOOLPY_PORT="/dev/ttyUSB0"
CONFIG_ESPTOOLPY_BAUD_115200B=y
```

Then:

```bash
make defconfig
make -j"$(nproc)"
```

The single‑app layout gives ~1 MB for the application. The injector with the
Wi‑Fi blob and supplicant is ~421 KB, so it fits with margin.

---

## 5. Reverse engineering the gate

### 5.1 The wrapper

```bash
TC=$HOME/.espressif/tools/xtensa-lx106-elf/*/xtensa-lx106-elf/bin
ar x "$SDK/components/esp8266/lib/libnet80211.a" ieee80211_api.o
$TC/xtensa-lx106-elf-objdump -dr ieee80211_api.o | sed -n '/<esp_wifi_80211_tx>:/,/^$/p'
```

Relevant tail:

```asm
39:  l32r   a0, ...            ; ieee80211_freedom_output
3c:  callx0 a0
3f:  wsr.ps a12
42:  movi.n a3, 0
44:  movi.n a4, 1
46:  movnez a3, a4, a2         ; a3 = (ret != 0)
49:  neg    a2, a3             ; return -1 on any nonzero
```

So the API returns **-1 for every failure**, hiding the real reason.

### 5.2 `ieee80211_freedom_output()`

```bash
ar x "$SDK/components/esp8266/lib/libnet80211.a" ieee80211_output.o
$TC/xtensa-lx106-elf-objdump -dr ieee80211_output.o \
  | sed -n '/<ieee80211_freedom_output>:/,/^$/p'
```

The function validates the frame before building the management frame:

```asm
; a8 = buffer, a12 = length, a7 = buf[0] (frame control byte 0)
76:  l8ui   a7, a8, 0
79:  l8ui   a9, a8, 1
7c:  movi.n a3, 12
7e:  movi   a4, -16
80:  and    a3, a7, a3         ; a3 = type bits (0 mgmt, 4 ctrl, 8 data)
83:  and    a4, a7, a4         ; a4 = subtype bits
...
8e:  beqi   a3, 8, b9          ; data allowed
91:  bnez   a3, 1f6            ; control rejected; only mgmt/data proceed
94:  movi.n a2, -32
96:  and    a2, a7, a2
99:  addi   a2, a2, -64
9c:  movi.n a7, 1
9e:  mov.n  a6, a3             ; a6 = 0 for management
a0:  movnez a6, a7, a2         ; a6 = 1 unless subtype == 0x40 (ProbeReq)
a3:  beqz.n a6, b9             ; ProbeReq allowed
a5:  addi   a2, a4, -128
a8:  movnez a3, a7, a2
ab:  beqz.n a3, b9             ; Beacon (0x80) allowed
ad:  movi   a3, 208
b0:  movi   a2, -2
b3:  beq    a4, a3, b9         ; Action (0xD0) allowed
b6:  j      1f6                ; everything else -> reject
...
1f6: movi   a2, -2
     ... return
```

### 5.3 The whitelist

| Type | Subtype | FC byte | Stock |
|---|---|---|---|
| Management | 4 ProbeReq | `0x40` | allowed |
| Management | 8 Beacon | `0x80` | allowed |
| Management | 13 Action | `0xD0` | allowed |
| Data | 0–7 | type 8 | allowed |
| Management | 11 Auth (SAE Commit) | `0xB0` | **rejected (-2 → -1)** |
| Management | 0 AssocReq | `0x00` | rejected |
| Management | 2 ReassocReq | `0x20` | rejected |
| Management | 10 Disassoc | `0xA0` | rejected |
| Management | 12 Deauth | `0xC0` | rejected |
| Control | any | type 4 | rejected |

The reject path returns `-2`; the wrapper turns it into `-1`.

---

## 6. The bypass

### 6.1 Why not patch the `beqi` immediate?

The obvious change is `beqi a3, 8` → `beqi a3, 0` at `0x8e`, which would send all
management frames to `0xb9`. The 24‑bit `beqi` immediate encoding in this old
objdump is ambiguous (`0x03` decodes as `-1`), and a wrong byte produces a
branch that never fires. It is not worth the risk.

### 6.2 The robust change

At `0x9e`, `a6` is set to `a3`. For management frames `a3 = 0`, so **`a6 = 0`**.
The next instruction, `a0: movnez a6, a7, a2`, overwrites `a6` with 1 unless the
subtype is ProbeReq. If we replace that `movnez` with a `nop`, `a6` stays 0 and
the following `a3: beqz.n a6, b9` **always branches to the transmit path** for
management frames.

```text
0x9e:  mov.n  a6, a3        ; a6 = 0 (mgmt)
0xa0:  nop                  ; was movnez a6, a7, a2
0xa3:  beqz.n a6, b9        ; taken -> allowed
```

Data frames still use the first `beqi a3, 8, b9`; control frames are still
rejected at `0x91`. This is exactly the desired set: all management, no control.

The instruction is 3 bytes, so no alignment or relocation is disturbed. There is
no relocation on `movnez` (register operands only), which makes the byte patch
safe.

### 6.3 Patch script (byte‑checked, reversible)

Save as `patch_libnet80211_esp8266.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail

LIB="${LIBNET80211:-$HOME/esp/ESP8266_RTOS_SDK/components/esp8266/lib/libnet80211.a}"
LIB=$(realpath "$LIB")
TC="$(dirname "$(find "$HOME/.espressif/tools/xtensa-lx106-elf" \
      -name xtensa-lx106-elf-objdump | head -1)")"
OBJCOPY="$TC/xtensa-lx106-elf-objcopy"

if [[ "${1:-}" == "--revert" ]]; then
    [[ -f "$LIB.bak" ]] && cp -p "$LIB.bak" "$LIB" && echo "reverted" && exit 0
    echo "no backup" >&2; exit 1
fi

[[ -f "$LIB" ]] || { echo "not found: $LIB" >&2; exit 1; }
[[ -f "$LIB.bak" ]] || cp -p "$LIB" "$LIB.bak"

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
cd "$WORK"
ar x "$LIB" ieee80211_output.o

# Locate .text.ieee80211_freedom_output file offset (column 6 of objdump -h)
OFF_HEX=$("$TC/xtensa-lx106-elf-objdump" -h ieee80211_output.o \
          | awk '$2==".text.ieee80211_freedom_output"{print $6}')
OFF=$((16#$OFF_HEX))

# Sanity: the two instructions we rely on
[[ "$(xxd -p -s $((OFF+0x8e)) -l 3 ieee80211_output.o)" == "268327" ]] \
  || { echo "unexpected bytes at 0x8e (SDK layout changed)" >&2; exit 1; }
[[ "$(xxd -p -s $((OFF+0xa0)) -l 3 ieee80211_output.o)" == "206793" ]] \
  || { echo "unexpected bytes at 0xa0 (SDK layout changed)" >&2; exit 1; }

printf '\xf0\x20\x00' | dd of=ieee80211_output.o bs=1 \
  seek=$((OFF+0xa0)) conv=notrunc status=none

ar r "$LIB" ieee80211_output.o
ranlib "$LIB"
echo "patched: movnez -> nop at .text.ieee80211_freedom_output+0xa0"
```

Run:

```bash
chmod +x patch_libnet80211_esp8266.sh
./patch_libnet80211_esp8266.sh
```

Verify in the linked ELF later:

```bash
xtensa-lx106-elf-objdump -d build/wifi_station.elf \
  | sed -n '/<ieee80211_freedom_output>:/,/^$/p' \
  | grep -E 'beqi|nop|beqz.n'
```

Expected:

```text
...: beqi a3, 8, ...          ; data path
...: bnez a3, ...             ; control rejected
...: nop                      ; patched
...: beqz.n a6, ...           ; management -> allowed
```

---

## 7. Demo firmware

The complete project is a copy of
`examples/wifi/getting_started/station` with `main/station_example_main.c`
replaced. The injector sends six frames every 700 ms and logs the return code.

Frame construction (SAE Commit) is done on the host with the reference H&P
implementation:

```python
import sys; sys.path.insert(0, "tools")
from sae_hp_commit import build_commit

BSSID = bytes.fromhex("0e494f17c867")   # your AP
STA   = bytes.fromhex("c45bbec8faf5")   # transmitter / spoofed addr2
f = build_commit(BSSID, STA, "123456789")
print(len(f))
print(",".join(f"0x{b:02x}" for b in f))
```

Paste the 128 bytes into the C array. The frame layout is:

```text
24 B  802.11 header  (FC 0xB0, addr1=BSSID, addr2=STA, addr3=BSSID)
 2 B  auth algorithm 3 (SAE)
 2 B  transaction sequence 1 (Commit)
 2 B  status 0
 2 B  group 19 (P-256)
32 B  commit scalar (big-endian)
64 B  commit element (x||y, big-endian)
```

Minimal `app_main()`:

```c
void app_main(void)
{
    ESP_ERROR_CHECK(nvs_flash_init());
    tcpip_adapter_init();
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_channel(1, WIFI_SECOND_CHAN_NONE));

    vTaskDelay(pdMS_TO_TICKS(1000));
    while (1) {
        esp_err_t r = esp_wifi_80211_tx(WIFI_IF_STA, frame, sizeof(frame), true);
        ESP_LOGI("INJ", "len=%d -> %d", (int)sizeof(frame), r);
        vTaskDelay(pdMS_TO_TICKS(2000));
    }
}
```

The full six‑frame source (Auth‑Open, SAE‑Commit, AssocReq, ReassocReq,
Disassoc, Deauth) is in Appendix A.

> **Console baud.** The ESP8266 RTOS SDK v3.4 logs at **74880** in this build, not
> 115200. Reading at 115200 produces what looks like a crash loop; it is only a
> baud mismatch.

---

## 8. Build and flash

```bash
bash -lc 'source "$HOME/esp/ESP8266_RTOS_SDK/export.sh" && \
          cd "$PROJECT" && make -j"$(nproc)"'

esptool --chip esp8266 --port /dev/ttyUSB0 --baud 115200 \
  --before default-reset --after hard-reset write_flash -z \
  --flash-mode dio --flash-freq 40m --flash-size 1MB \
  0x0     build/bootloader/bootloader.bin \
  0x8000  build/partitions_singleapp.bin \
  0x10000 build/wifi_station.bin
```

`GPIO0` must be low at reset for the ROM loader. After flashing, release
`GPIO0` (high/floating) and reset to run the application.

---

## 9. Observed results

### 9.1 Six‑frame matrix

Serial (`74880`):

```text
INJ: Auth-Open   len= 30 -> 0
INJ: SAE-Commit  len=128 -> 0
INJ: AssocReq    len= 43 -> 0
INJ: ReassocReq  len= 49 -> 0
INJ: Disassoc    len= 26 -> 0
INJ: Deauth      len= 26 -> 0
```

Monitor capture (`wlan2`, channel 1):

| Frame | Count |
|---|---:|
| Auth | 80 |
| AssocReq | 41 |
| ReassocReq | 37 |
| Disassoc | 66 |
| Deauth | 5 |
| AssocResp (AP) | 37 |
| ReassocResp (AP) | 17 |

All six injected types are on air. The AP replies to the Auth/Assoc frames.

### 9.2 SAE Commit and spoofed `addr2`

With a spoofed source `02:aa:bb:cc:dd:ee`:

```text
SPOOF: SAE spoof addr2=02:aa:bb:cc:dd:ee len=128 -> 0
```

Capture:

- 117 Auth frames with `addr2 = 02:aa:bb:cc:dd:ee` → AP.
- 278 AP → `02:aa:bb:cc:dd:ee` replies:

```text
alg=3 seq=1 status=0 group=19 <scalar/element>
```

The AP accepted the Commit and replied with its own Commit. The spoofed source
survives the TX path.

---

## 10. The ACK caveat

`addr2` spoofing changes only the **transmitted** frame. The ESP8266’s RX address
filter and hardware ACK engine still use the real station MAC register. A frame
from the AP addressed to the spoofed MAC is not matched, so:

- no hardware ACK is sent;
- the AP retransmits its Commit (observed ~2.4 copies);
- the ESP stack never sees the AP’s Commit, so it cannot complete the handshake.

For **Commit‑processing timing** this is harmless: the AP computes the PWE
before emitting its first Commit response, and the delta to the first status‑0
response is the processing time. Retransmissions are later duplicates.

For a **complete SAE handshake**, the options are:

1. **Host‑driven Confirm** — the host captures the AP’s Commit, computes the
   shared secret and Confirm with the known password, and injects the Confirm
   through the ESP with the same spoofed `addr2`. The AP processes it; the
   missing ACK only causes retransmissions.
2. **Per‑MAC hardware address** — `esp_wifi_set_mac(WIFI_IF_STA, mac)` before
   each injection, so the hardware MAC equals the cluster MAC and the ACK engine
   matches. Costs an interface restart per MAC and shares the address with the
   stack.
3. **RX/ACK register patch** — point the address‑match/ACK register at the
   spoofed MAC while keeping the TX `addr2`; cleanest at the radio level, but
   requires vendor‑register RE.

---

## 11. Reproduction checklist

1. ESP‑01 with a **stable 3.3 V** supply and common ground; CH340 for UART only.
2. Clone ESP8266 RTOS SDK v3.4; run `install.sh`.
3. Source `export.sh` under **bash**; pin `setuptools==80.9.0`.
4. Install `libncurses-dev`; init `lwip`, `mbedtls`, `cJSON`, `esp-mqtt`
   submodules.
5. Create a project with `sdkconfig.defaults` for 1 MB flash + single app.
6. Build once **before** patching and record the serial `-1` results.
7. Run `patch_libnet80211_esp8266.sh`; it byte‑checks `0x8e` and `0xa0`.
8. Rebuild (`rm -rf build` if the archive change is not picked up).
9. Verify the linked ELF shows `nop` between `bnez` and `beqz.n`.
10. Flash; release GPIO0; read serial at **74880**.
11. Capture on a second adapter in monitor mode, channel 1.
12. For spoofing, generate the frame with the spoofed `addr2`; expect the AP to
    reply to the spoofed MAC with status 0 for SAE Commit.

---

## 12. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `export.sh` sets empty `IDF_PATH` | sourced under zsh; script uses `BASH_SOURCE` | `bash -lc 'source .../export.sh'` |
| `pkg_resources cannot be imported` | setuptools ≥ 81 removed it | `pip install setuptools==80.9.0` in the SDK env |
| `Unable to find the ncurses libraries` | missing headers | `apt install libncurses-dev` |
| `could not lock config file .git/config` | parallel `make` raced submodule init | remove `.git/config.lock`, init submodules sequentially |
| `tinydtls` clone fails | dead `git.eclipse.org` redirect | skip `libcoap`; not needed |
| Flash OK, no serial output | GPIO0 still low / wrong baud | release GPIO0, reset, read **74880** |
| USB disconnects when radio starts | CH340 3.3 V brownout | separate ≥500 mA 3.3 V rail + 100–470 µF |
| `esp_wifi_80211_tx` still `-1` | patch not linked | clean build; verify ELF `nop`; check archive `.bak` |
| AP replies status 17 | injected frame shares the ESP’s real MAC; stack state conflict | spoof a foreign `addr2`; use one‑shot MACs |

---

## 13. Relation to the ESP32 work

| | ESP32 (`esp-idf-injection-ng`) | ESP8266 (this report) |
|---|---|---|
| Gate | separate `ieee80211_raw_frame_sanity_check` | inlined in `ieee80211_freedom_output` |
| Binding | strong `T` symbol | no symbol; instruction‑level |
| Bypass | `objcopy --weaken-symbol` + strong override | 3‑byte `nop` at `+0xa0` |
| Failure code | distinct | wrapper maps any nonzero to `-1` |
| Result | full management/control/data set | all management subtypes |

The two patches are complementary: same objective, different linker/ELF
mechanism.

---

## 14. Ethics

Raw 802.11 transmission enables legitimate research (protocol fuzzing, PMF
testing, side‑channel measurement, laboratory SAE experiments) and abuse
(deauthentication floods, injection against third‑party networks). Operate only
against devices and networks you own or have explicit written authorization to
test. The experiments in this report were performed in an isolated laboratory on
a privately owned access point.

---

## Appendix A — six‑frame injector source

```c
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "tcpip_adapter.h"

static const char *TAG = "INJ";

/* Replace BSSID/STA and regenerate the SAE body for your AP. */
static const uint8_t f_auth_open[] = {
0xb0,0x00,0x00,0x00, 0x0e,0x49,0x4f,0x17,0xc8,0x67, 0xc4,0x5b,0xbe,0xc8,0xfa,0xf5,
0x0e,0x49,0x4f,0x17,0xc8,0x67, 0x00,0x00, 0x00,0x00, 0x01,0x00, 0x00,0x00
};

static const uint8_t f_sae_commit[] = {
0xb0,0x00,0x00,0x00,0x0e,0x49,0x4f,0x17,0xc8,0x67,0xc4,0x5b,0xbe,0xc8,0xfa,0xf5,
0x0e,0x49,0x4f,0x17,0xc8,0x67,0x00,0x00,0x03,0x00,0x01,0x00,0x00,0x00,0x13,0x00,
0xd8,0xed,0xbe,0x3a,0x32,0xa7,0xfa,0x0c,0x9c,0x61,0x92,0x8d,0xa6,0x36,0x7b,0xbf,
0xa6,0x24,0x4f,0x7a,0xcc,0x8b,0x7a,0xa5,0xdc,0xc3,0x0c,0x1b,0xff,0x07,0xf6,0x50,
0xd4,0x61,0x87,0x9a,0x9f,0x79,0x18,0x22,0xbc,0x23,0x42,0x5b,0xf7,0xd7,0xbe,0x65,
0x1a,0x19,0x79,0x7b,0x9f,0x41,0xcd,0x91,0x28,0xf0,0xd2,0xc7,0xf8,0x66,0x83,0xbc,
0x08,0xcb,0xab,0x32,0x8e,0xf1,0x77,0x44,0x9a,0x5f,0x10,0x95,0xd3,0x52,0x71,0x60,
0xb4,0xd6,0x14,0xa5,0xda,0x67,0x8d,0x2e,0xad,0xd7,0xbd,0xa1,0x78,0x45,0xa8,0x32
};

static const uint8_t f_assoc[] = {
0x00,0x00,0x00,0x00, 0x0e,0x49,0x4f,0x17,0xc8,0x67, 0xc4,0x5b,0xbe,0xc8,0xfa,0xf5,
0x0e,0x49,0x4f,0x17,0xc8,0x67, 0x00,0x00,
0x31,0x04, 0x0a,0x00,
0x00,0x07,'I','N','J','T','E','S','T',
0x01,0x04,0x82,0x84,0x8b,0x96
};

static const uint8_t f_reassoc[] = {
0x20,0x00,0x00,0x00, 0x0e,0x49,0x4f,0x17,0xc8,0x67, 0xc4,0x5b,0xbe,0xc8,0xfa,0xf5,
0x0e,0x49,0x4f,0x17,0xc8,0x67, 0x00,0x00,
0x31,0x04, 0x0a,0x00,
0x0e,0x49,0x4f,0x17,0xc8,0x67,
0x00,0x07,'I','N','J','T','E','S','T',
0x01,0x04,0x82,0x84,0x8b,0x96
};

static const uint8_t f_disassoc[] = {
0xa0,0x00,0x00,0x00, 0x0e,0x49,0x4f,0x17,0xc8,0x67, 0xc4,0x5b,0xbe,0xc8,0xfa,0xf5,
0x0e,0x49,0x4f,0x17,0xc8,0x67, 0x00,0x00, 0x08,0x00
};

static const uint8_t f_deauth[] = {
0xc0,0x00,0x00,0x00, 0x0e,0x49,0x4f,0x17,0xc8,0x67, 0xc4,0x5b,0xbe,0xc8,0xfa,0xf5,
0x0e,0x49,0x4f,0x17,0xc8,0x67, 0x00,0x00, 0x03,0x00
};

typedef struct { const uint8_t *buf; int len; const char *name; } inj_t;
static const inj_t frames[] = {
    { f_auth_open,  sizeof(f_auth_open),  "Auth-Open" },
    { f_sae_commit, sizeof(f_sae_commit), "SAE-Commit" },
    { f_assoc,      sizeof(f_assoc),      "AssocReq" },
    { f_reassoc,    sizeof(f_reassoc),    "ReassocReq" },
    { f_disassoc,   sizeof(f_disassoc),   "Disassoc" },
    { f_deauth,     sizeof(f_deauth),     "Deauth" },
};

void app_main(void)
{
    ESP_ERROR_CHECK(nvs_flash_init());
    tcpip_adapter_init();
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_channel(1, WIFI_SECOND_CHAN_NONE));

    vTaskDelay(pdMS_TO_TICKS(1000));
    uint8_t mac[6];
    esp_wifi_get_mac(WIFI_IF_STA, mac);
    ESP_LOGI(TAG, "STA " MACSTR, MAC2STR(mac));

    while (1) {
        for (int i = 0; i < (int)(sizeof(frames)/sizeof(frames[0])); i++) {
            esp_err_t r = esp_wifi_80211_tx(WIFI_IF_STA, frames[i].buf,
                                            frames[i].len, true);
            ESP_LOGI(TAG, "%-10s len=%3d -> %d", frames[i].name,
                     frames[i].len, r);
            vTaskDelay(pdMS_TO_TICKS(700));
        }
        vTaskDelay(pdMS_TO_TICKS(3000));
    }
}
```

## Appendix B — verified addresses for SDK v3.4

```text
archive:      components/esp8266/lib/libnet80211.a
member:       ieee80211_output.o
section:      .text.ieee80211_freedom_output
section off:  0x1efc (this build)
function:     section + 0x2c
whitelist:    section + 0x8e .. 0xb6
patch site:   section + 0xa0
before:       20 67 93   movnez a6, a7, a2
after:        f0 20 00   nop
```

## Appendix C — references

1. IEEE 802.11‑2020, §12.4 (SAE) and §9.4.1.1 (Authentication frame).
2. Vanhoef & Ronen, *Dragonblood: Analyzing the Dragonfly Handshake of WPA3 and
   EAP‑pwd*, IEEE S&P 2020.
3. Espressif, ESP8266 RTOS SDK v3.4 — `components/esp8266/include/esp_wifi.h`.
4. Mehdi Mansour, *Enabling Raw 802.11 Management Frame Injection on ESP‑IDF v6:
   A Linker‑Level Analysis of `ieee80211_raw_frame_sanity_check` and a
   Reproducible Bypass*, NHSM, 2026 (companion ESP32 report).
