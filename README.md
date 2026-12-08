# OpenPKE

Pure Rust Passive Keyless Entry (PKE) firmware for the **ESP32-C3 SuperMini** (`riscv32imc-unknown-none-elf`), built on `esp-hal`, `embassy`, and `trouble-host`.

## Features
- **iOS & Android Phone Support:** PIN-less "Just Works" BLE bonding with real-time AES-128 Resolvable Private Address (RPA) resolution for up to **30 bonded phones** (IRK storage).
- **Watch & Beacon Support:** Static-MAC passive key tracking for up to **30 wearables/beacons** (e.g., Xiaomi, Amazfit, Haylou).
- **Adaptive Duty-Cycle Scanning:** `80 MHz` passive BLE scanning (`100 ms` fast / `500 ms` eco mode) with hysteresis RSSI thresholds and walk-away auto-lock.
- **Captive Portal Web Dashboard:** `160 MHz` hybrid `WIFI_AP_STA` SoftAP (`OpenPKE-Setup` at `192.168.4.1`, `openpke.local`) with live RSSI calibration, key management, and 3-minute auto-timeout.
- **Signed Dual-Slot OTA:** ECDSA P-256 + SHA-256 firmware updates (`.openpke`) with semantic version anti-rollback and a 3-boot stability guard.
- **Android Phone** need an app to enable BLE broadcast like nRF  Connect or OpenPKE Key https://github.com/aditiyamahendra/openpkekey-android.git

## Hardware Pinout (ESP32-C3 SuperMini)
| GPIO | Function |
| :--- | :--- |
| `GPIO 4` | Central Lock Relay (Active-LOW, 400 ms pulse) |
| `GPIO 5` | Central Unlock Relay (Active-LOW, 400 ms pulse) |
| `GPIO 8` | Status LED (Active-LOW) |
| `GPIO 9` | Mode Toggle Button (1-second hold: BLE ↔ Wi-Fi Dashboard) |
