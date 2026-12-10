# OpenPKE

Pure `no_std` Rust Passive Keyless Entry (PKE) firmware for the **ESP32-C3 SuperMini** (`riscv32imc-unknown-none-elf`), built on `esp-hal`, `embassy`, `trouble-host`, and `esp-bootloader-esp-idf`.

OpenPKE automatically unlocks your vehicle when you walk up with an authorized smartphone or wearable and locks it when you walk away—featuring cryptographic address resolution, hardware-timed relay protection, a bilingual (`EN` / `ID`) captive-portal dashboard, an authenticated BLE GATT control/telemetry service, and signed wireless OTA updates.

---

## Features

### Keyless Access & Cryptography
* **iOS & Android Phone Support (IRK + RPA):** PIN-less "Just Works" BLE SMP bonding for up to **30 phones**, persisting both the 16-byte Identity Resolving Key (IRK) and 16-byte Long Term Key (LTK) in flash. Resolves rotating BLE Resolvable Private Addresses (RPAs) in real time using AES-128 `ah(k, r)` with a 5-second negative-match cache.
* **Smartwatch & Beacon Support (Static MAC):** Tracks up to **30 passive BLE wearables or beacons** (e.g., Xiaomi Watch, Haylou, Amazfit) by static MAC address without requiring Bluetooth pairing.
* **Authenticated Bidirectional BLE GATT Service (`v1.1.0`):** Advertises `OpenPKE-Keyless` (`4f504b45-0001-4000-8000-00805f9b34fb`) over an encrypted SMP link (rejecting unencrypted requests and disconnecting unauthenticated peers after 12 seconds) for the **[OpenPKE Key](https://github.com/aditiyamahendra/openpkekey-android)** Android companion app:
  * **Control (`4f504b45-0002-4000-8000-00805f9b34fb`):** Manual Unlock (`0x01`), Manual Lock (`0x02`), Trunk/Aux (`0x03`, no-op), Key Pause/Mute (`0x10`), and Key Resume/Unmute (`0x11`).
  * **Live Telemetry (`4f504b45-0003-4000-8000-00805f9b34fb`):** `400 ms` notifications streaming lock state, key mute state, live RSSI (`dBm`), and active unlock/lock thresholds.
  * **Threshold Config (`4f504b45-0004-4000-8000-00805f9b34fb`):** Read and write `unlock_rssi` and `lock_rssi` thresholds directly over BLE.

### Proximity Engine & Hardware Safety
* **Hysteresis & Multi-Hit Filtering:** Requires consecutive strong RSSI hits (`2` hits within 3 seconds for IRK phones, `3` hits within 3 seconds for static-MAC wearables) at or above `unlock_rssi` (default `-70 dBm`) to prevent false triggers. Enforces at least a `5 dB` deadband (`15 dB` in the web UI) above `lock_rssi` (default `-85 dBm`), a 2-second action cooldown, and a `150 ms` relay dead-time.
* **Walk-Away Auto-Lock:** Evaluates signal absence/weakness every 1 second and locks automatically once the key stays at or below `lock_rssi` (or out of range) for both `weak_scan_limit` (default `8` scans) and `lock_delay_sec` (default `15 s`).
* **Adaptive Duty-Cycle Scanning:** Runs at `80 MHz` CPU clock in PKE mode, switching dynamically between `100 ms` Fast Scan (`95 ms` window, active when unlocked or within 2 minutes of key/relay activity) and `500 ms` Eco Scan (`120 ms` window) to reduce standby current draw.
* **Hardware-Timed Relay Cutoff & Watchdog:** Uses a hardware `SYSTIMER` interrupt to terminate relay pulses at `400 ms` (with a `450 ms` async safety fallback) and a `10 s` hardware watchdog (`TIMG1`) to recover from unexpected faults.

### Setup Portal & OTA Updates
* **Bilingual Captive Portal (`EN` / `ID`):** Launches a `160 MHz` `WIFI_AP_STA` hotspot (`OpenPKE-Setup` at `192.168.4.1`, default password `12345678`, 3-minute inactivity auto-timeout) with live RSSI readings, threshold sliders, per-device enable/disable toggles, manual lock/unlock relay test buttons, and customizable Wi-Fi AP credentials.
* **Signed Dual-Slot Wireless OTA (`.openpke`):** Verifies ECDSA P-256 + SHA-256 signatures before writing to alternating `ota_0` / `ota_1` partitions (`1.875 MB` each), protected by a 3-boot / 60-second stability rollback guard.

---

## Hardware Pinout & Wiring (ESP32-C3 SuperMini)

| GPIO | Function | Electrical Behavior |
| :--- | :--- | :--- |
| `GPIO 4` | Central Lock Relay | **Active-LOW**, `400 ms` hardware-timed pulse |
| `GPIO 5` | Central Unlock Relay | **Active-LOW**, `400 ms` hardware-timed pulse |
| `GPIO 8` | Status LED | **Active-LOW** onboard indicator |
| `GPIO 9` | Mode Toggle Button | **Active-LOW** with internal pull-up (hold **1 second** to enter/exit Wi-Fi Setup Mode) |

> **Automotive Wiring Note:** ESP32-C3 GPIO pins operate at **3.3 V logic** and cannot switch automotive door lock actuators directly. Connect `GPIO 4` and `GPIO 5` to a 2-channel optocoupler/transistor relay module wired to your vehicle's central lock trigger inputs, and power the ESP32-C3 from a regulated 12 V-to-5 V automotive buck converter.

---

## Limitations

* **Android Companion App Required for Background BLE:** Unlike iOS (which broadcasts background BLE advertisements natively with an IRK), Android stops background BLE advertising unless an app runs a foreground service. Android users must install **[OpenPKE Key](https://github.com/aditiyamahendra/openpkekey-android)** (or nRF Connect) and keep its foreground service enabled for hands-free walk-up unlock.
* **Lower Spoofing Resistance on Static-MAC Wearables:** Smartwatches and BLE beacons without IRK bonding are matched by static MAC address (requiring 3 consecutive strong RSSI hits). Use IRK-bonded phones as primary keys and wearables as secondary convenience keys.
* **Single Active GATT Client:** Up to `1` bonded phone can maintain an active BLE GATT control/telemetry connection at a time (`CONNECTIONS_MAX = 1`). Passive BLE scanning for all other paired phones and wearables continues concurrently.
* **Proximity Detection Pauses in Wi-Fi Setup Mode:** While the `OpenPKE-Setup` Wi-Fi portal is active, automatic walk-up/walk-away proximity scanning is paused. Exit the portal (or wait for the 3-minute inactivity timeout) to resume normal keyless operation.
* **Open-Loop Lock State Tracking:** OpenPKE tracks lock/unlock state from its own relay triggers and BLE/web commands; locking or unlocking the doors manually with a physical key or interior switch is not sensed by the module.
* **Cryptographically Signed OTA Only:** Wireless `.openpke` updates must be signed with the ECDSA P-256 private key matching `src/ota_pubkey.rs`. Unsigned `.bin` files cannot be uploaded over Wi-Fi and must be flashed via USB.

---

## User Guide

### 1. Download & Flash Firmware (No Build Tools Required)

You can install **OpenPKE** onto an **ESP32-C3 SuperMini** directly from your web browser—no VS Code, Rust, or command-line tools needed.

1. **Download the Release Binary:**
   * Open the **[OpenPKE Releases](https://github.com/aditiyamahendra/OpenPKE/releases)** page on GitHub.
   * Under the latest release **Assets**, download **`openpke_vX.Y.Z_factory.bin`** (this all-in-one image includes the bootloader, partition table, and firmware for first-time USB installation).
2. **Connect the ESP32-C3 via USB:**
   * Use **Google Chrome**, **Microsoft Edge**, or **Brave** on Windows, macOS, or Linux (Firefox and Safari do not support WebSerial).
   * Plug the ESP32-C3 SuperMini into your computer using a **USB data cable** (not a charge-only cable).
   * *Tip:* If the board is brand new or does not appear in the port list, hold the **`BOOT`** button while plugging in the USB cable, then release **`BOOT`**.
3. **Flash at Offset `0x0` via ESP Web Flasher:**
   * Open **[https://web.esphome.io](https://web.esphome.io)** or **[https://esp.huhn.me](https://esp.huhn.me)**.
   * Click **Connect**, select your ESP32-C3 serial port (`USB Serial Device (COMx)` on Windows, `/dev/cu.usbmodem*` on macOS, or `/dev/ttyACM0` on Linux), and click **Connect**.
   * Click **Install** (or **Prepare for first use** / **Choose File**), set the flash address offset to **`0x0`**, select **`openpke_vX.Y.Z_factory.bin`**, and click **Install** / **Program**.
4. **Reboot:**
   * Wait until flashing reaches **100%**, then press **`RST`** on the ESP32-C3 (or unplug and replug the USB cable).

---

### 2. Pairing Your Phone & Smartwatch

#### A. Pairing a Smartphone (iOS or Android — IRK Bonding)
1. **Open the Pairing Window:**
   * **Brand-new install (0 paired devices):** The Bluetooth pairing window stays open automatically on first boot.
   * **Adding another phone:** Hold **`GPIO 9`** for **1 second** to open Wi-Fi Setup Mode, connect to `OpenPKE-Setup` (`192.168.4.1`), and tap **`+ Pair`** to open a 30-second Bluetooth pairing window.
2. **Pair the Device:**
   * **Android:** Open the **[OpenPKE Key](https://github.com/aditiyamahendra/openpkekey-android)** app, tap **Pair Vehicle**, and select **`OpenPKE Tracker`**. *(If upgrading from v1.0.0 to v1.1.0, forget the old Bluetooth bond first and re-pair once so the LTK is saved.)*
   * **iPhone:** Open **Settings → Bluetooth**, tap **`OpenPKE Tracker`** under Other Devices, and accept the pairing prompt.
3. Once paired, the pairing window closes automatically and your phone's IRK + LTK are saved in flash.

#### B. Adding a Smartwatch or BLE Beacon (Static MAC)
1. Hold the **`GPIO 9`** button for **1 second** to switch the controller into Wi-Fi Setup Mode.
2. On your phone, connect to the **`OpenPKE-Setup`** Wi-Fi network (default password: **`12345678`**) and open **`http://192.168.4.1`** (use the **`EN` | `ID`** toggle in the header to switch between English and Bahasa Indonesia).
3. Open the **Watch / Passive Key** section, scan for nearby BLE devices (or enter your watch's Bluetooth MAC address manually), assign a name, and save.

---

### 3. Daily Operation & Range Calibration

* **Hands-Free Walk-Up / Walk-Away:** Keep Bluetooth enabled on your paired phone (with **OpenPKE Key** active on Android). Walking within the unlock threshold (default `-70 dBm`) pulses `GPIO 5` to unlock; walking beyond the lock threshold (default `-85 dBm`) for `15 seconds` pulses `GPIO 4` to lock.
* **Tuning Sensitivity:** Open either the **OpenPKE Key** Android app (over BLE) or `http://192.168.4.1` (over Wi-Fi) while standing at your preferred unlock and lock distances from the vehicle to view live `dBm` readings and adjust **Unlock RSSI** and **Lock RSSI** (keep at least a `15 dB` gap between them to prevent rapid lock/unlock cycling).
* **Temporary Key Mute:** Pause any phone or watch without unpairing it using the **Master Key** toggle in **OpenPKE Key** or the device toggle in the web dashboard.

---

### 4. Wireless Firmware Updates (OTA)

1. Download **`openpke_vX.Y.Z.openpke`** from **[GitHub Releases](https://github.com/aditiyamahendra/OpenPKE/releases)**.
2. Hold **`GPIO 9`** for **1 second** to start **`OpenPKE-Setup`** and open **`http://192.168.4.1`**.
3. Go to the **Firmware** tab, select the **`.openpke`** file, and start the upload.
4. The device verifies the ECDSA P-256 signature, writes the inactive OTA slot, and reboots. After **60 seconds** of stable uptime, the new slot is permanently confirmed (if a bad build fails to boot 3 times, it automatically rolls back to the previous working firmware).

---

## Building from Source (Developers)

### Prerequisites
* Rust toolchain (`riscv32imc-unknown-none-elf` target + `rust-src`)
* [`espflash`](https://github.com/esp-rs/espflash)
* Python 3 with `cryptography` (`pip install cryptography`) for signing `.openpke` OTA images

### Build & Sign Release Artifacts Locally
```bash
# Generates:
#   release/bin/openpke_vX.Y.Z_factory.bin  (0x0 merged factory image)
#   release/bin/openpke_vX.Y.Z.bin          (0x10000 app-only image)
#   release/signed/openpke_vX.Y.Z.openpke   (signed wireless OTA image)
./tools/build_release.sh
```

### Flash Directly via USB (`espflash`)
```bash
cargo build --release
espflash flash \
  --chip esp32c3 \
  --flash-size 4mb \
  --flash-mode dio \
  --flash-freq 80mhz \
  --partition-table partitions.csv \
  --monitor \
  target/riscv32imc-unknown-none-elf/release/openpke
```
