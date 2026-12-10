use embassy_embedded_hal::adapter::BlockingAsync;
use esp_storage::FlashStorage;
use log::{info, warn};
use sequential_storage::cache::NoCache;
use sequential_storage::erase_all;
use sequential_storage::map::{fetch_item, store_item};

/// Matches `storage` partition in `partitions.csv` (0x3D0000, size 0x30000 = 192 KB)
pub const STORAGE_OFFSET: u32 = 0x3D_0000;
pub const STORAGE_SIZE: u32 = 0x03_0000;
const FLASH_RANGE: core::ops::Range<u32> = STORAGE_OFFSET..(STORAGE_OFFSET + STORAGE_SIZE);

pub const MAX_IRK_DEVICES: usize = 30;
pub const MAX_PASSIVE_KEYS: usize = 30;

// Key namespace tags in sequential-storage
const KEY_SETTINGS: u16 = 0x0001;
const KEY_FLAGS: u16 = 0x0002;
const KEY_IRK_BASE: u16 = 0x0100;     // 0x0100..0x011D (0..29)
const KEY_PASSIVE_BASE: u16 = 0x0200; // 0x0200..0x021D (0..29)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct IrkDevice {
    pub active: bool,
    pub enabled: bool,
    pub irk: [u8; 16],
    pub identity_addr: [u8; 6],
    pub addr_type: u8,
    pub name: [u8; 24],
    pub name_len: u8,
    pub ltk: [u8; 16],
    pub security_level: u8,
}

impl IrkDevice {
    pub const fn empty() -> Self {
        Self {
            active: false,
            enabled: true,
            irk: [0; 16],
            identity_addr: [0; 6],
            addr_type: 0,
            name: [0; 24],
            name_len: 0,
            ltk: [0; 16],
            security_level: 0,
        }
    }

    pub fn set_name(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let len = bytes.len().min(self.name.len());
        self.name = [0; 24];
        self.name[..len].copy_from_slice(&bytes[..len]);
        self.name_len = len as u8;
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("Phone")
    }

    fn to_bytes(&self) -> [u8; 67] {
        let mut buf = [0u8; 67];
        buf[0] = self.active as u8;
        buf[1..17].copy_from_slice(&self.irk);
        buf[17..23].copy_from_slice(&self.identity_addr);
        buf[23] = self.addr_type;
        buf[24..48].copy_from_slice(&self.name);
        buf[48] = self.name_len;
        buf[49] = self.enabled as u8;
        buf[50..66].copy_from_slice(&self.ltk);
        buf[66] = self.security_level;
        buf
    }

    fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < 49 {
            return None;
        }
        let mut d = Self::empty();
        d.active = buf[0] != 0;
        d.irk.copy_from_slice(&buf[1..17]);
        d.identity_addr.copy_from_slice(&buf[17..23]);
        d.addr_type = buf[23];
        d.name.copy_from_slice(&buf[24..48]);
        d.name_len = buf[48].min(24);
        d.enabled = if buf.len() >= 50 { buf[49] != 0 } else { true };
        if buf.len() >= 67 {
            d.ltk.copy_from_slice(&buf[50..66]);
            d.security_level = buf[66];
        }
        if d.active && d.irk == [0u8; 16] && d.identity_addr == [0u8; 6] {
            d.active = false;
        }
        Some(d)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct PassiveKey {
    pub active: bool,
    pub enabled: bool,
    pub mac: [u8; 6],
    pub addr_type: u8,
    pub name: [u8; 24],
    pub name_len: u8,
}

impl PassiveKey {
    pub const fn empty() -> Self {
        Self {
            active: false,
            enabled: true,
            mac: [0; 6],
            addr_type: 0,
            name: [0; 24],
            name_len: 0,
        }
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("KeyFob")
    }

    fn to_bytes(&self) -> [u8; 34] {
        let mut buf = [0u8; 34];
        buf[0] = self.active as u8;
        buf[1..7].copy_from_slice(&self.mac);
        buf[7] = self.addr_type;
        buf[8..32].copy_from_slice(&self.name);
        buf[32] = self.name_len;
        buf[33] = self.enabled as u8;
        buf
    }

    fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < 33 {
            return None;
        }
        let mut k = Self::empty();
        k.active = buf[0] != 0;
        k.mac.copy_from_slice(&buf[1..7]);
        k.addr_type = buf[7];
        k.name.copy_from_slice(&buf[8..32]);
        k.name_len = buf[32].min(24);
        k.enabled = if buf.len() >= 34 { buf[33] != 0 } else { true };
        if k.active && k.mac == [0u8; 6] {
            k.active = false;
        }
        Some(k)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemSettings {
    pub unlock_rssi: i8,       // Default: -70 dBm
    pub lock_rssi: i8,         // Default: -85 dBm
    pub lock_delay_sec: u16,   // Default: 15 s
    pub weak_scan_limit: u8,   // Default: 8 scans
    pub auto_lock_enabled: bool,
    pub wifi_ssid: [u8; 32],
    pub wifi_ssid_len: u8,
    pub wifi_pass: [u8; 64],
    pub wifi_pass_len: u8,
}

impl Default for SystemSettings {
    fn default() -> Self {
        Self {
            unlock_rssi: -70,
            lock_rssi: -85,
            lock_delay_sec: 15,
            weak_scan_limit: 8,
            auto_lock_enabled: true,
            wifi_ssid: [0; 32],
            wifi_ssid_len: 0,
            wifi_pass: [0; 64],
            wifi_pass_len: 0,
        }
    }
}

impl SystemSettings {
    pub fn sanitize(&mut self) {
        self.unlock_rssi = self.unlock_rssi.clamp(-95, -30);
        self.lock_rssi = self
            .lock_rssi
            .clamp(-105, -35)
            .min(self.unlock_rssi.saturating_sub(5));
        self.lock_delay_sec = self.lock_delay_sec.clamp(3, 3600);
        self.weak_scan_limit = self.weak_scan_limit.clamp(2, 60);
    }

    pub fn ap_ssid_str(&self) -> &str {
        let len = (self.wifi_ssid_len as usize).min(self.wifi_ssid.len());
        if len > 0 {
            if let Ok(s) = core::str::from_utf8(&self.wifi_ssid[..len]) {
                if !s.is_empty() {
                    return s;
                }
            }
        }
        "OpenPKE-Setup"
    }

    pub fn ap_pass_str(&self) -> &str {
        let len = (self.wifi_pass_len as usize).min(self.wifi_pass.len());
        if len >= 8 {
            if let Ok(s) = core::str::from_utf8(&self.wifi_pass[..len]) {
                return s;
            }
        }
        "12345678"
    }

    pub fn set_ap_credentials(&mut self, ssid: &str, password: Option<&str>) -> Result<(), ()> {
        let sb = ssid.as_bytes();
        if sb.is_empty() || sb.len() > 32 {
            return Err(());
        }
        if let Some(pass) = password {
            if !pass.is_empty() {
                let pb = pass.as_bytes();
                if pb.len() < 8 || pb.len() > 63 {
                    return Err(());
                }
                self.wifi_pass = [0; 64];
                self.wifi_pass[..pb.len()].copy_from_slice(pb);
                self.wifi_pass_len = pb.len() as u8;
            }
        }
        self.wifi_ssid = [0; 32];
        self.wifi_ssid[..sb.len()].copy_from_slice(sb);
        self.wifi_ssid_len = sb.len() as u8;
        Ok(())
    }

    fn to_bytes(&self) -> [u8; 104] {
        let mut buf = [0u8; 104];
        buf[0] = self.unlock_rssi as u8;
        buf[1] = self.lock_rssi as u8;
        buf[2..4].copy_from_slice(&self.lock_delay_sec.to_le_bytes());
        buf[4] = self.weak_scan_limit;
        buf[5] = self.auto_lock_enabled as u8;
        buf[6] = self.wifi_ssid_len;
        buf[7..39].copy_from_slice(&self.wifi_ssid);
        buf[39] = self.wifi_pass_len;
        buf[40..104].copy_from_slice(&self.wifi_pass);
        buf
    }

    fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < 104 {
            return None;
        }
        let mut s = Self::default();
        s.unlock_rssi = buf[0] as i8;
        s.lock_rssi = buf[1] as i8;
        s.lock_delay_sec = u16::from_le_bytes([buf[2], buf[3]]);
        s.weak_scan_limit = buf[4];
        s.auto_lock_enabled = buf[5] != 0;
        s.wifi_ssid_len = buf[6].min(32);
        s.wifi_ssid.copy_from_slice(&buf[7..39]);
        s.wifi_pass_len = buf[39].min(64);
        s.wifi_pass.copy_from_slice(&buf[40..104]);
        s.sanitize();
        Some(s)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BootFlags {
    pub wifi_mode: bool, // Next boot enters Wi-Fi Dashboard Mode
    pub pair_req: bool,  // Next boot opens 30s BLE pairing window
    pub ota_pend: bool,  // New OTA slot awaiting 60s stability confirmation
    pub bt_try: u8,      // Consecutive failed/short boot counter (rollback at >= 3)
}

impl BootFlags {
    fn to_bytes(&self) -> [u8; 4] {
        [
            self.wifi_mode as u8,
            self.pair_req as u8,
            self.ota_pend as u8,
            self.bt_try,
        ]
    }

    fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < 4 {
            return None;
        }
        Some(Self {
            wifi_mode: buf[0] != 0,
            pair_req: buf[1] != 0,
            ota_pend: buf[2] != 0,
            bt_try: buf[3],
        })
    }
}

pub struct OpenPkeStore<'a> {
    flash: BlockingAsync<FlashStorage<'a>>,
    pub settings: SystemSettings,
    pub flags: BootFlags,
    pub irks: [IrkDevice; MAX_IRK_DEVICES],
    pub passive_keys: [PassiveKey; MAX_PASSIVE_KEYS],
}

impl<'a> OpenPkeStore<'a> {
    pub fn new(raw_flash: FlashStorage<'a>) -> Self {
        Self {
            flash: BlockingAsync::new(raw_flash),
            settings: SystemSettings::default(),
            flags: BootFlags::default(),
            irks: [IrkDevice::empty(); MAX_IRK_DEVICES],
            passive_keys: [PassiveKey::empty(); MAX_PASSIVE_KEYS],
        }
    }

    pub fn total_active_keys(&self) -> usize {
        self.irks.iter().filter(|d| d.active).count()
            + self.passive_keys.iter().filter(|k| k.active).count()
    }

    pub async fn factory_reset(&mut self) {
        let _ = erase_all(&mut self.flash, FLASH_RANGE).await;
        self.settings = SystemSettings::default();
        self.flags = BootFlags::default();
        self.irks = [IrkDevice::empty(); MAX_IRK_DEVICES];
        self.passive_keys = [PassiveKey::empty(); MAX_PASSIVE_KEYS];
        self.save_settings().await;
        self.save_flags().await;
    }

    pub async fn load_all(&mut self) {
        let mut data_buf = [0u8; 160];

        match fetch_item::<u16, &[u8], _>(
            &mut self.flash,
            FLASH_RANGE,
            &mut NoCache::new(),
            &mut data_buf,
            &KEY_SETTINGS,
        )
        .await
        {
            Ok(Some(bytes)) => {
                if let Some(s) = SystemSettings::from_bytes(bytes) {
                    self.settings = s;
                }
            }
            Ok(None) => {}
            Err(e) => {
                warn!("Storage partition unformatted ({:?}) — formatting 192 KB...", e);
                let _ = erase_all(&mut self.flash, FLASH_RANGE).await;
                self.save_settings().await;
            }
        }

        if let Ok(Some(bytes)) = fetch_item::<u16, &[u8], _>(
            &mut self.flash,
            FLASH_RANGE,
            &mut NoCache::new(),
            &mut data_buf,
            &KEY_FLAGS,
        )
        .await
        {
            if let Some(f) = BootFlags::from_bytes(bytes) {
                self.flags = f;
            }
        }

        let mut irk_count = 0usize;
        for i in 0..MAX_IRK_DEVICES {
            let key = KEY_IRK_BASE + i as u16;
            if let Ok(Some(bytes)) = fetch_item::<u16, &[u8], _>(
                &mut self.flash,
                FLASH_RANGE,
                &mut NoCache::new(),
                &mut data_buf,
                &key,
            )
            .await
            {
                if let Some(dev) = IrkDevice::from_bytes(bytes) {
                    self.irks[i] = dev;
                    if dev.active {
                        irk_count += 1;
                    }
                }
            }
        }

        let mut passive_count = 0usize;
        for i in 0..MAX_PASSIVE_KEYS {
            let key = KEY_PASSIVE_BASE + i as u16;
            if let Ok(Some(bytes)) = fetch_item::<u16, &[u8], _>(
                &mut self.flash,
                FLASH_RANGE,
                &mut NoCache::new(),
                &mut data_buf,
                &key,
            )
            .await
            {
                if let Some(pk) = PassiveKey::from_bytes(bytes) {
                    self.passive_keys[i] = pk;
                    if pk.active {
                        passive_count += 1;
                    }
                }
            }
        }

        info!(
            "Flash loaded: {} IRK phones, {} passive keys, unlock={} dBm, lock={} dBm",
            irk_count, passive_count, self.settings.unlock_rssi, self.settings.lock_rssi
        );
    }

    pub async fn save_flags(&mut self) {
        let mut data_buf = [0u8; 160];
        let raw = self.flags.to_bytes();
        if let Err(e) = store_item(
            &mut self.flash,
            FLASH_RANGE,
            &mut NoCache::new(),
            &mut data_buf,
            &KEY_FLAGS,
            &raw.as_slice(),
        )
        .await
        {
            warn!("Failed to save BootFlags: {:?}", e);
        }
    }

    pub async fn save_settings(&mut self) {
        self.settings.sanitize();
        let mut data_buf = [0u8; 160];
        let raw = self.settings.to_bytes();
        if let Err(e) = store_item(
            &mut self.flash,
            FLASH_RANGE,
            &mut NoCache::new(),
            &mut data_buf,
            &KEY_SETTINGS,
            &raw.as_slice(),
        )
        .await
        {
            warn!("Failed to save SystemSettings: {:?}", e);
        }
    }

    pub async fn upsert_irk(&mut self, mut dev: IrkDevice) -> Option<usize> {
        let existing = self
            .irks
            .iter()
            .position(|d| d.active && (d.irk == dev.irk || d.identity_addr == dev.identity_addr));
        let slot = existing.or_else(|| self.irks.iter().position(|d| !d.active))?;

        if let Some(prev_idx) = existing {
            if dev.name_len == 0 && self.irks[prev_idx].name_len > 0 {
                dev.name = self.irks[prev_idx].name;
                dev.name_len = self.irks[prev_idx].name_len;
            }
            if dev.ltk == [0u8; 16] && self.irks[prev_idx].ltk != [0u8; 16] {
                dev.ltk = self.irks[prev_idx].ltk;
                dev.security_level = self.irks[prev_idx].security_level;
            }
            dev.enabled = self.irks[prev_idx].enabled;
        } else if dev.name_len == 0 {
            let mut buf = [0u8; 16];
            let n = slot + 1;
            buf[..6].copy_from_slice(b"Phone_");
            buf[6] = b'0' + ((n / 10) as u8);
            buf[7] = b'0' + ((n % 10) as u8);
            if let Ok(s) = core::str::from_utf8(&buf[..8]) {
                dev.set_name(s);
            }
        }

        self.irks[slot] = dev;
        let mut data_buf = [0u8; 96];
        let raw = dev.to_bytes();
        let key = KEY_IRK_BASE + slot as u16;
        if let Err(e) = store_item(
            &mut self.flash,
            FLASH_RANGE,
            &mut NoCache::new(),
            &mut data_buf,
            &key,
            &raw.as_slice(),
        )
        .await
        {
            warn!("Failed to store IRK slot {}: {:?}", slot, e);
            return None;
        }
        Some(slot)
    }

    pub async fn delete_irk(&mut self, slot: usize) {
        if slot >= MAX_IRK_DEVICES {
            return;
        }
        self.irks[slot] = IrkDevice::empty();
        let mut data_buf = [0u8; 96];
        let raw = self.irks[slot].to_bytes();
        let key = KEY_IRK_BASE + slot as u16;
        let _ = store_item(
            &mut self.flash,
            FLASH_RANGE,
            &mut NoCache::new(),
            &mut data_buf,
            &key,
            &raw.as_slice(),
        )
        .await;
    }

    pub async fn upsert_passive_key(&mut self, pk: PassiveKey) -> Option<usize> {
        let slot = self
            .passive_keys
            .iter()
            .position(|k| k.active && k.mac == pk.mac)
            .or_else(|| self.passive_keys.iter().position(|k| !k.active))?;

        self.passive_keys[slot] = pk;
        let mut data_buf = [0u8; 96];
        let raw = pk.to_bytes();
        let key = KEY_PASSIVE_BASE + slot as u16;
        if let Err(e) = store_item(
            &mut self.flash,
            FLASH_RANGE,
            &mut NoCache::new(),
            &mut data_buf,
            &key,
            &raw.as_slice(),
        )
        .await
        {
            warn!("Failed to store PassiveKey slot {}: {:?}", slot, e);
            return None;
        }
        Some(slot)
    }

    pub async fn delete_passive_key(&mut self, slot: usize) {
        if slot >= MAX_PASSIVE_KEYS {
            return;
        }
        self.passive_keys[slot] = PassiveKey::empty();
        let mut data_buf = [0u8; 96];
        let raw = self.passive_keys[slot].to_bytes();
        let key = KEY_PASSIVE_BASE + slot as u16;
        let _ = store_item(
            &mut self.flash,
            FLASH_RANGE,
            &mut NoCache::new(),
            &mut data_buf,
            &key,
            &raw.as_slice(),
        )
        .await;
    }
}
