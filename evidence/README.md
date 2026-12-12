# Evidence

Serial logs and capture summaries from the ESP-01 (ESP8266EX, 1 MB) running the
patched ESP8266 RTOS SDK v3.4 on channel 1.

- `serial_six_frame_matrix.txt` — `esp_wifi_80211_tx()` return codes for the six
  frame types after the patch.
- `serial_spoof_commit.txt` — SAE Commit with a spoofed `addr2`.
- `capture_summary.txt` — on-air counts from an MT7612U monitor capture.

The full engineering trace is in `docs/esp8266_raw_tx_report.md`.
