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

<!-- OPENPKE_FLASH_GUIDE_START -->
## Firmware Installation (No Build Tools Required)

You can install **OpenPKE** onto an **ESP32-C3 SuperMini** directly from your web browser using a pre-built release binary—no VS Code, Rust, or command-line tools needed.

### 1. Download the Firmware Release
1. Open the **[OpenPKE Releases](https://github.com/aditiyamahendra/OpenPKE/releases)** page on GitHub.
2. Under the latest release **Assets**, download:
   * **`openpke_vX.Y.Z_factory.bin`** — Use this for **first-time USB installation** on a new or previously used ESP32-C3 board (includes bootloader, partition table, and firmware).
   * **`openpke_vX.Y.Z.openpke`** — Use this only for **wireless OTA updates** on a board already running OpenPKE.

---

### 2. Flash via Browser (ESP Web Flasher)

> **Browser requirement:** Use **Google Chrome**, **Microsoft Edge**, or **Brave** on Windows, macOS, or Linux (Firefox and Safari do not support WebSerial).

1. **Connect the ESP32-C3 via USB:**
   * Plug the ESP32-C3 SuperMini into your computer using a **USB data cable** (not a charge-only cable).
   * *Tip:* If the board is brand new or does not appear in the port list, hold the **`BOOT`** button while plugging in the USB cable, then release **`BOOT`**.
2. **Open ESP Web Flasher:**
   * Go to **[https://web.esphome.io](https://web.esphome.io)** or **[https://esp.huhn.me](https://esp.huhn.me)**.
   * Click **Connect**, select your ESP32-C3 serial port (`USB Serial Device (COMx)` on Windows, `/dev/cu.usbmodem*` on macOS, or `/dev/ttyACM0` on Linux), and click **Connect**.
3. **Select Offset `0x0` and the Factory `.bin` File:**
   * Click **Install** (or **Prepare for first use** / **Choose File**).
   * Set the flash address offset to **`0x0`**.
   * Select the **`openpke_vX.Y.Z_factory.bin`** file you downloaded and click **Install** / **Program**.
4. **Reboot the Board:**
   * Wait until flashing reaches **100%**, then press the **`RST`** button on the ESP32-C3 (or unplug and replug the USB cable).

---

### 3. First-Time Pairing & Setup
* **Bluetooth Pairing:** On first boot with no paired devices, the pairing window stays open automatically. Open Bluetooth settings on your phone and pair with **`OpenPKE Tracker`**.
* **Wi-Fi Setup Portal:** Hold the **`GPIO 9`** button for **1 second** to start the **`OpenPKE-Setup`** Wi-Fi hotspot (`192.168.4.1`) to adjust RSSI thresholds, add passive key fobs, or upload future **`.openpke`** OTA updates wirelessly.
<!-- OPENPKE_FLASH_GUIDE_END -->
