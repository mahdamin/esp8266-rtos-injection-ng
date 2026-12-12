# esp8266-rtos-injection-ng

**Raw 802.11 frame injection on the ESP8266 (ESP‑01) with the ESP8266 RTOS SDK.**

A one‑command, reversible patch that re‑enables Authentication (including SAE
Commit), Association, Reassociation, Disassociation, and Deauthentication for
transmission through `esp_wifi_80211_tx()`. The shipped `libnet80211.a`
whitelists only Probe Request, Beacon, Action, and Data.

This is the ESP8266 counterpart of
[`esp-idf-injection-ng`](https://github.com/) (ESP32). The two targets differ:

| | ESP32 / ESP‑IDF | ESP8266 / RTOS SDK |
|---|---|---|
| Gate | separate `ieee80211_raw_frame_sanity_check` | **inlined** in `ieee80211_freedom_output` |
| Bypass | `objcopy --weaken-symbol` + strong override | 3‑byte `nop` in the blob object |
| Failure code | distinct | `esp_wifi_80211_tx` maps any nonzero to `-1` |

The full engineering write‑up is in
[`docs/esp8266_raw_tx_report.md`](docs/esp8266_raw_tx_report.md).

---

## What the patch changes

Inside `ieee80211_output.o` (member of `libnet80211.a`),
`.text.ieee80211_freedom_output`:

```text
0x9e:  mov.n  a6, a3        ; a6 = 0 for management frames
0xa0:  movnez a6, a7, a2    ; a6 = 1 unless subtype == ProbeReq
0xa3:  beqz.n a6, 0xb9      ; only ProbeReq reaches the TX path
```

Patch:

```text
before:  20 67 93   movnez a6, a7, a2
after:   f0 20 00   nop
```

`a6` stays 0 for management, so `beqz.n a6` always branches to the transmit
path. Data frames still use the first `beqi a3, 8`; control frames remain
rejected. No relocation is touched.

---

## Quick start

```bash
# 1. Clone and patch (SDK v3.4)
git clone <this-repo> esp8266-rtos-injection-ng
cd esp8266-rtos-injection-ng
./tool/inj-ng patch --sdk ~/esp/ESP8266_RTOS_SDK

# 2. Create a ready-to-build demo project
./tool/inj-ng demo /tmp/esp8266_inj_demo

# 3. Build
source ~/esp/ESP8266_RTOS_SDK/export.sh   # from bash, not zsh
cd /tmp/esp8266_inj_demo
make -j"$(nproc)"

# 4. Flash (ESP-01 in bootloader mode: GPIO0 low at reset)
../esp8266-rtos-injection-ng/tool/inj-ng flash \
  --project /tmp/esp8266_inj_demo --port /dev/ttyUSB0
```

Console baud for the RTOS SDK v3.4 on this target is **74880**, not 115200.

### Verify

```bash
./tool/inj-ng status --sdk ~/esp/ESP8266_RTOS_SDK
./tool/inj-ng verify-elf --elf /tmp/esp8266_inj_demo/build/wifi_softAP.elf
```

Expected serial output from the demo:

```text
INJ: Auth-Open   len= 30 -> 0
INJ: SAE-Commit  len=128 -> 0
INJ: AssocReq    len= 43 -> 0
INJ: ReassocReq  len= 49 -> 0
INJ: Disassoc    len= 26 -> 0
INJ: Deauth      len= 26 -> 0
```

---

## Enabled frame types

| Type | Subtypes stock | Enabled by this patch |
|---|---|---|
| Management | 4 ProbeReq, 8 Beacon, 13 Action | **0 Assoc, 1 AssocResp, 2 Reassoc, 3 ReassocResp, 10 Disassoc, 11 Auth (SAE), 12 Deauth** |
| Data | 0–7 | unchanged |
| Control | none | still rejected |

---

## Measured result

Six‑frame matrix (ESP‑01, patched SDK v3.4, 1 MB flash):

| Frame | `esp_wifi_80211_tx` | On air |
|---|---:|---:|
| Auth‑Open | 0 | yes |
| SAE‑Commit (P‑256, 128 B) | 0 | yes, AP replied |
| AssocReq | 0 | yes |
| ReassocReq | 0 | yes |
| Disassoc | 0 | yes |
| Deauth | 0 | yes |

Spoofed `addr2 = 02:aa:bb:cc:dd:ee`: the frame is transmitted with the spoofed
source and the AP replies to it with a successful SAE Commit (`status=0`,
`group=19`). The lack of a hardware ACK (the RX filter still uses the real MAC)
causes AP retransmissions but does not affect the first‑response timing.

See [`evidence/`](evidence/) for the raw logs and capture summaries.

---

## Caveats

- **Power.** The ESP8266 draws 300–400 mA on TX. A CH340’s 3.3 V pin browns out;
  use a separate ≥500 mA 3.3 V rail with a common ground and a 100–470 µF
  capacitor.
- **ACK spoofing.** `addr2` spoofing does not change the hardware RX/ACK MAC
  register, so frames addressed to the spoofed MAC are not ACKed. For a complete
  SAE handshake use a host‑driven Confirm or `esp_wifi_set_mac()` per MAC.
- **1 MB flash.** Use `CONFIG_ESPTOOLPY_FLASHSIZE_1MB=y` and
  `CONFIG_PARTITION_TABLE_SINGLE_APP=y`. The injector is ~421 KB.
- **WPA3 softAP is not supported.** The AP config has no PMF field and the AP
  validator accepts only authmode < 5. WPA3 is a station/STA feature on this
  chip. This repo is about raw injection, not softAP SAE.

---

## Repository layout

```text
.
├── README.md
├── LICENSE
├── patch/
│   └── patch_libnet80211_esp8266.sh   # shell patch, byte-checked
├── tool/
│   └── inj-ng                         # Python automation CLI
├── tools/
│   ├── sae_hp_commit.py               # reference H&P commit builder
│   └── gen_frame.py                   # prints a C array for the demo
├── example/
│   ├── Makefile
│   ├── CMakeLists.txt
│   ├── sdkconfig.defaults
│   └── main/
│       ├── CMakeLists.txt
│       ├── component.mk
│       └── main.c                     # six-frame injector demo
├── docs/
│   └── esp8266_raw_tx_report.md       # full RE + reproduction
└── evidence/
    ├── README.md
    ├── serial_six_frame_matrix.txt
    ├── serial_spoof_commit.txt
    └── capture_summary.txt
```

---

## Related work

- `esp-idf-injection-ng` — the ESP32 companion (symbol‑level bypass).
- `risinek/wsl_bypasser`, `esp32-wifi-penetration-tool` — earlier ESP32
  same‑name override.
- Vanhoef & Ronen, *Dragonblood*, IEEE S&P 2020 — the SAE side‑channel that
  motivates SAE Commit injection.

## Citation

```text
Mehdi Mansour. "Raw 802.11 Frame Injection on the ESP8266:
An Instruction-Level Bypass of the libnet80211 Management-Frame Whitelist."
Technical report, NHSM, Algiers, December 2026.
```

## Ethics

Only operate against networks and devices you own or have explicit written
authorization to test. The techniques enable both defensive research (fuzzing,
PMF testing, side‑channel measurement) and abuse; authorization is your
responsibility.

## License

**Proprietary — all rights reserved.** Viewing this repository grants no
license. No use, copying, modification, distribution, sublicensing, publication,
or AI-training use is permitted without a prior written license agreement signed
by the copyright holder. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Licensing: `mahdi.mansour@nhsm.edu.dz`

For maximum protection, keep this repository private and register the work with
the relevant copyright office (e.g. ONDA in Algeria, or the US Copyright
Office). A license cannot be literally bypass-proof; registration, access
control, and contract law are the enforceable layers.
