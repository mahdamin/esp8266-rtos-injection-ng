# Example — six-frame injector

This is a minimal ESP8266 RTOS SDK v3.4 project that transmits:

1. Open Auth
2. SAE Commit (P-256 H&P)
3. Association Request
4. Reassociation Request
5. Disassociation
6. Deauthentication

every 700 ms and logs the `esp_wifi_80211_tx()` return code over UART.

## Adapt the frames

The frame arrays in `main/main.c` are examples. Replace the BSSID, the
transmitter MAC (`addr2`), and the SAE body for your own lab AP:

```bash
# From the repository root
python3 tools/gen_frame.py <BSSID> <STA_MAC> <password>
```

Example (the lab AP used in the report):

```bash
python3 tools/gen_frame.py 0e:49:4f:17:c8:67 c4:5b:be:c8:fa:f5 123456789
```

Paste the printed bytes into the `f_sae_commit[]` array. The Open
Auth/Assoc/Disassoc/Deauth frames use the same BSSID/MAC constants at the top of
the file (`0x0e,0x49,...` and `0xc4,0x5b,...`); update them consistently.

The SAE Commit body is:

```text
group 19 (P-256) || commit scalar (32 B) || commit element x||y (64 B)
```

## Build

```bash
source ~/esp/ESP8266_RTOS_SDK/export.sh   # from bash
make -j"$(nproc)"
```

## Flash

The ESP-01 must be in ROM download mode (GPIO0 low at reset):

```bash
esptool --chip esp8266 --port /dev/ttyUSB0 --baud 115200 \
  --before default-reset --after hard-reset write_flash -z \
  --flash-mode dio --flash-freq 40m --flash-size 1MB \
  0x0 build/bootloader/bootloader.bin \
  0x8000 build/partitions_singleapp.bin \
  0x10000 build/wifi_softAP.bin
```

Release GPIO0 and reset. The SDK console is **74880** baud.

## Expected output

```text
INJ: Auth-Open   len= 30 -> 0
INJ: SAE-Commit  len=128 -> 0
INJ: AssocReq    len= 43 -> 0
INJ: ReassocReq  len= 49 -> 0
INJ: Disassoc    len= 26 -> 0
INJ: Deauth      len= 26 -> 0
```

Before the patch, every one of these returns `-1` except the stock‑allowed
frames.
