use core::cell::RefCell;
use core::fmt::Write as _;
use embassy_futures::join::{join, join4};
use embassy_net::tcp::TcpSocket;
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{Config as NetConfig, IpEndpoint, Ipv4Address, Ipv4Cidr, StackResources, StaticConfigV4};
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::{Duration, Instant, Timer};
use embedded_io_async::Write;
use embedded_storage::{ReadStorage, Storage};
use esp_hal::gpio::{Input, Output};
use esp_hal::peripherals::{BT, WIFI};
use esp_hal::rng::Trng;
use esp_hal::system::software_reset;
use esp_hal::timer::timg::Wdt;
use esp_radio::Controller;
use esp_radio::ble::controller::BleConnector;
use esp_radio::wifi::{AccessPointConfig, AuthMethod, Config as WifiConfig, ModeConfig};
use log::{info, warn};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use rand_core::RngCore;
use sha2::{Digest, Sha256};
use trouble_host::prelude::*;

use crate::keyless::KeylessEngine;
use crate::ota_pubkey::OTA_PUBKEY;
use crate::storage::{IrkDevice, OpenPkeStore, PassiveKey, MAX_IRK_DEVICES, MAX_PASSIVE_KEYS};

static INDEX_HTML: &str = include_str!("../index.html");

const OTA_0_OFFSET: u32 = 0x01_0000;
const OTA_1_OFFSET: u32 = 0x1F_0000;
const OTA_SLOT_SIZE: usize = 0x1E_0000;
const OTADATA_OFFSET: u32 = 0x00_E000;

struct StringBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StringBuf<N> {
    const fn new() -> Self {
        Self { buf: [0; N], len: 0 }
    }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> core::fmt::Write for StringBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let avail = N.saturating_sub(self.len);
        let n = bytes.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct ScannedBleDevice {
    active: bool,
    mac: [u8; 6], // big-endian human order
    rssi: i8,
    name: [u8; 24],
    name_len: u8,
    last_seen_ms: u64,
}

impl ScannedBleDevice {
    const fn empty() -> Self {
        Self {
            active: false,
            mac: [0; 6],
            rssi: -127,
            name: [0; 24],
            name_len: 0,
            last_seen_ms: 0,
        }
    }
}

struct PortalBleCache {
    irks: [IrkDevice; MAX_IRK_DEVICES],
    passive_keys: [PassiveKey; MAX_PASSIVE_KEYS],
    nearby: [ScannedBleDevice; 16],
    last_paired_rssi: Option<i8>,
    last_paired_name: [u8; 24],
    last_paired_name_len: u8,
    last_paired_ms: u64,
}

fn parse_adv_local_name(data: &[u8]) -> Option<&[u8]> {
    let mut i = 0;
    while i + 1 < data.len() {
        let len = data[i] as usize;
        if len == 0 || i + len >= data.len() {
            break;
        }
        let ad_type = data[i + 1];
        if ad_type == 0x09 || ad_type == 0x08 {
            return Some(&data[i + 2..i + 1 + len]);
        }
        i += 1 + len;
    }
    None
}

struct PortalBleHandler<'a> {
    cache: &'a RefCell<PortalBleCache>,
}

impl EventHandler for PortalBleHandler<'_> {
    fn on_adv_reports(&self, mut reports: bt_hci::param::LeAdvReportsIter) {
        let now_ms = Instant::now().as_millis();
        let mut c = self.cache.borrow_mut();

        while let Some(Ok(report)) = reports.next() {
            let Ok(raw_addr): Result<[u8; 6], _> = report.addr.raw().try_into() else {
                continue;
            };
            let rssi = report.rssi;

            // 1. Check if this packet belongs to an already-paired IRK phone or passive key
            let mut tmp_name = [0u8; 24];
            let mut tmp_len = 0u8;
            if let Some(matched_name) =
                KeylessEngine::match_device(&raw_addr, &c.irks, &c.passive_keys)
            {
                let nb = matched_name.as_bytes();
                let nl = nb.len().min(24);
                tmp_name[..nl].copy_from_slice(&nb[..nl]);
                tmp_len = nl as u8;
            }
            if tmp_len > 0 {
                c.last_paired_rssi = Some(rssi);
                c.last_paired_ms = now_ms;
                c.last_paired_name = tmp_name;
                c.last_paired_name_len = tmp_len;
            }

            // 2. Record in nearby passive advertiser table (MAC stored big-endian for UI)
            let mut be_mac = raw_addr;
            be_mac.reverse();

            let adv_name = parse_adv_local_name(report.data);
            let slot = c
                .nearby
                .iter()
                .position(|d| d.active && d.mac == be_mac)
                .or_else(|| {
                    c.nearby
                        .iter()
                        .position(|d| !d.active || now_ms.saturating_sub(d.last_seen_ms) > 20_000)
                });

            if let Some(idx) = slot {
                let entry = &mut c.nearby[idx];
                entry.active = true;
                entry.mac = be_mac;
                entry.rssi = rssi;
                entry.last_seen_ms = now_ms;
                if let Some(nb) = adv_name {
                    let nl = nb.len().min(24);
                    entry.name = [0; 24];
                    entry.name[..nl].copy_from_slice(&nb[..nl]);
                    entry.name_len = nl as u8;
                }
            }
        }
    }
}

fn active_ota_slot() -> u8 {
    let mut flash = esp_storage::FlashStorage::new(unsafe { esp_hal::peripherals::FLASH::steal() });
    let mut sec0 = [0u8; 32];
    let mut sec1 = [0u8; 32];
    let _ = flash.read(OTADATA_OFFSET, &mut sec0);
    let _ = flash.read(OTADATA_OFFSET + 0x1000, &mut sec1);

    let seq0 = u32::from_le_bytes([sec0[0], sec0[1], sec0[2], sec0[3]]);
    let seq1 = u32::from_le_bytes([sec1[0], sec1[1], sec1[2], sec1[3]]);

    let valid0 = seq0 != 0xFFFF_FFFF && seq0 > 0;
    let valid1 = seq1 != 0xFFFF_FFFF && seq1 > 0;

    match (valid0, valid1) {
        (true, true) => {
            if seq1 > seq0 { 1 } else { 0 }
        }
        (false, true) => 1,
        _ => 0,
    }
}

fn set_next_ota_slot(target_slot: u8) -> Result<(), ()> {
    let mut flash = esp_storage::FlashStorage::new(unsafe { esp_hal::peripherals::FLASH::steal() });
    let mut sec0 = [0u8; 32];
    let mut sec1 = [0u8; 32];
    let _ = flash.read(OTADATA_OFFSET, &mut sec0);
    let _ = flash.read(OTADATA_OFFSET + 0x1000, &mut sec1);

    let seq0 = u32::from_le_bytes([sec0[0], sec0[1], sec0[2], sec0[3]]);
    let seq1 = u32::from_le_bytes([sec1[0], sec1[1], sec1[2], sec1[3]]);
    let max_seq = [seq0, seq1]
        .into_iter()
        .filter(|&s| s != 0xFFFF_FFFF)
        .max()
        .unwrap_or(0);
    let new_seq = max_seq.wrapping_add(1).max(1);

    let mut entry = [0xFFu8; 32];
    entry[0..4].copy_from_slice(&new_seq.to_le_bytes());
    entry[4..24].fill(0);
    entry[24..28].copy_from_slice(&0x0000_0002u32.to_le_bytes());
    let crc = esp_crc32_le(0xFFFF_FFFF, &new_seq.to_le_bytes());
    entry[28..32].copy_from_slice(&crc.to_le_bytes());

    let sector_offset = if target_slot == 0 {
        OTADATA_OFFSET
    } else {
        OTADATA_OFFSET + 0x1000
    };
    flash.write(sector_offset, &entry).map_err(|_| ())
}

fn esp_crc32_le(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Embedded DHCPv4 Server (UDP 67 -> 68)
async fn run_dhcp_server(stack: embassy_net::Stack<'_>) {
    let mut rx_meta = [PacketMetadata::EMPTY; 4];
    let mut tx_meta = [PacketMetadata::EMPTY; 4];
    let mut sock_rx = [0u8; 600];
    let mut sock_tx = [0u8; 600];
    let mut rx_buf = [0u8; 600];

    let mut sock = UdpSocket::new(stack, &mut rx_meta, &mut sock_rx, &mut tx_meta, &mut sock_tx);
    if sock.bind(67).is_err() {
        warn!("DHCP bind failed");
        return;
    }

    let mut next_host: u8 = 2;
    let mut out = [0u8; 320];

    loop {
        let Ok((n, _src)) = sock.recv_from(&mut rx_buf).await else {
            continue;
        };
        if n < 240 || rx_buf[0] != 1 || rx_buf[236..240] != [99, 130, 83, 99] {
            continue;
        }

        let mut msg_type = 0u8;
        let mut i = 240;
        while i < n {
            let opt = rx_buf[i];
            if opt == 255 {
                break;
            }
            if opt == 0 {
                i += 1;
                continue;
            }
            if i + 1 >= n {
                break;
            }
            let len = rx_buf[i + 1] as usize;
            if opt == 53 && len >= 1 && i + 2 < n {
                msg_type = rx_buf[i + 2];
            }
            i += 2 + len;
        }

        let reply_type = match msg_type {
            1 => 2,
            3 => 5,
            _ => continue,
        };

        let assigned_ip = [192, 168, 4, next_host];
        if msg_type == 3 {
            next_host = if next_host >= 20 { 2 } else { next_host + 1 };
        }

        out.fill(0);
        out[0] = 2;
        out[1] = 1;
        out[2] = 6;
        out[4..8].copy_from_slice(&rx_buf[4..8]);
        out[10..12].copy_from_slice(&[0x80, 0x00]);
        out[16..20].copy_from_slice(&assigned_ip);
        out[20..24].copy_from_slice(&[192, 168, 4, 1]);
        out[28..44].copy_from_slice(&rx_buf[28..44]);
        out[236..240].copy_from_slice(&[99, 130, 83, 99]);

        let mut p = 240;
        out[p..p + 3].copy_from_slice(&[53, 1, reply_type]);
        p += 3;
        out[p..p + 6].copy_from_slice(&[54, 4, 192, 168, 4, 1]);
        p += 6;
        out[p..p + 6].copy_from_slice(&[51, 4, 0, 0, 0x0E, 0x10]);
        p += 6;
        out[p..p + 6].copy_from_slice(&[1, 4, 255, 255, 255, 0]);
        p += 6;
        out[p..p + 6].copy_from_slice(&[3, 4, 192, 168, 4, 1]);
        p += 6;
        out[p..p + 6].copy_from_slice(&[6, 4, 192, 168, 4, 1]);
        p += 6;
        out[p] = 255;
        p += 1;

        let dest = IpEndpoint::new(Ipv4Address::new(255, 255, 255, 255).into(), 68);
        let _ = sock.send_to(&out[..p], dest).await;
    }
}

/// Captive Portal DNS Hijacker (UDP 53 -> resolves all A queries to 192.168.4.1)
async fn run_dns_server(stack: embassy_net::Stack<'_>) {
    let mut rx_meta = [PacketMetadata::EMPTY; 4];
    let mut tx_meta = [PacketMetadata::EMPTY; 4];
    let mut sock_rx = [0u8; 512];
    let mut sock_tx = [0u8; 512];
    let mut q_buf = [0u8; 512];
    let mut resp = [0u8; 512];

    let mut sock = UdpSocket::new(stack, &mut rx_meta, &mut sock_rx, &mut tx_meta, &mut sock_tx);
    if sock.bind(53).is_err() {
        warn!("DNS bind failed");
        return;
    }

    loop {
        let Ok((n, src)) = sock.recv_from(&mut q_buf).await else {
            continue;
        };
        if n < 12 || n + 16 > resp.len() {
            continue;
        }
        // Only answer standard queries (QR == 0)
        if (q_buf[2] & 0x80) != 0 {
            continue;
        }

        resp[..n].copy_from_slice(&q_buf[..n]);
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT = 1
        resp[8..12].fill(0); // NSCOUNT = 0, ARCOUNT = 0

        // Append Answer RR pointing to QNAME at offset 0x0C (192.168.4.1)
        let mut p = n;
        resp[p..p + 16].copy_from_slice(&[
            0xC0, 0x0C, // Name pointer to offset 12
            0x00, 0x01, // Type A
            0x00, 0x01, // Class IN
            0x00, 0x00, 0x00, 0x3C, // TTL 60s
            0x00, 0x04, // RDLENGTH 4
            192, 168, 4, 1, // RDATA: 192.168.4.1
        ]);
        p += 16;

        let _ = sock.send_to(&resp[..p], src).await;
    }
}

fn parse_json_i32(body: &str, key: &str) -> Option<i32> {
    let idx = body.find(key)?;
    let rest = &body[idx + key.len()..];
    let colon = rest.find(':')?;
    let val_str = rest[colon + 1..].trim_start();
    let end = val_str
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(val_str.len());
    val_str[..end].parse().ok()
}

fn parse_json_bool(body: &str, key: &str) -> Option<bool> {
    let idx = body.find(key)?;
    let rest = &body[idx + key.len()..];
    let colon = rest.find(':')?;
    let val_str = rest[colon + 1..].trim_start();
    if val_str.starts_with("true") {
        Some(true)
    } else if val_str.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn parse_json_str<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let idx = body.find(key)?;
    let rest = &body[idx + key.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    let quote1 = after_colon.strip_prefix('"')?;
    let end_quote = quote1.find('"')?;
    Some(&quote1[..end_quote])
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = s.split(':');
    for b in &mut mac {
        let hex = parts.next()?;
        if hex.len() != 2 {
            return None;
        }
        *b = u8::from_str_radix(hex, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(mac)
}

async fn write_http_response(
    sock: &mut TcpSocket<'_>,
    status: &str,
    content_type: &str,
    body: &[u8],
) {
    let mut hdr = StringBuf::<256>::new();
    let _ = write!(
        hdr,
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let _ = sock.write_all(hdr.as_bytes()).await;
    let _ = sock.write_all(body).await;
    let _ = sock.flush().await;
}

async fn write_captive_redirect(sock: &mut TcpSocket<'_>) {
    let msg = b"HTTP/1.1 302 Found\r\nLocation: http://192.168.4.1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = sock.write_all(msg).await;
    let _ = sock.flush().await;
}

async fn scan_ble_burst<'d>(
    radio_init: &'d Controller<'d>,
    bt_dev: &mut BT<'d>,
    trng: &mut Trng,
    cache: &RefCell<PortalBleCache>,
    duration_ms: u64,
) {
    let Ok(ble_conn) = BleConnector::new(radio_init, bt_dev.reborrow(), Default::default()) else {
        warn!("BLE burst init skipped (low heap)");
        return;
    };
    let ble_ctrl: ExternalController<_, 4> = ExternalController::new(ble_conn);
    let mut bd_addr_bytes = [0u8; 6];
    trng.fill_bytes(&mut bd_addr_bytes);
    bd_addr_bytes[5] |= 0xC0;

    let mut ble_resources: HostResources<DefaultPacketPool, 0, 0> = HostResources::new();
    let ble_stack = trouble_host::new(ble_ctrl, &mut ble_resources)
        .set_random_address(Address::random(bd_addr_bytes))
        .set_random_generator_seed(trng);
    let Host {
        central,
        runner: mut ble_runner_inst,
        ..
    } = ble_stack.build();
    let mut scanner = Scanner::new(central);
    let ble_handler = PortalBleHandler { cache };

    let mut scan_cfg = ScanConfig::default();
    scan_cfg.active = false;
    scan_cfg.interval = Duration::from_millis(200);
    scan_cfg.window = Duration::from_millis(30);

    let scan_op = async {
        let _scan_session = scanner.scan(&scan_cfg).await;
        Timer::after(Duration::from_millis(duration_ms)).await;
    };
    let run_op = async {
        let _ = ble_runner_inst.run_with_handler(&ble_handler).await;
    };
    embassy_futures::select::select(scan_op, run_op).await;
}

pub async fn run_wifi_portal<'d>(
    radio_init: &'d Controller<'d>,
    wifi_dev: WIFI<'d>,
    bt_dev: BT<'d>,
    trng: Trng,
    store_mutex: &'d Mutex<NoopRawMutex, OpenPkeStore<'d>>,
    lock_relay: &'d mut Output<'d>,
    unlock_relay: &'d mut Output<'d>,
    status_led: &'d mut Output<'d>,
    mode_btn: &'d Input<'d>,
    wdt: &'d mut Wdt<esp_hal::peripherals::TIMG1<'d>>,
) -> ! {
    info!("Starting Wi-Fi SoftAP Dashboard Mode + BLE Coexistence Scanner (160 MHz)...");

    let ap_cfg = AccessPointConfig::default()
        .with_ssid("OpenPKE-Setup".into())
        .with_channel(6)
        .with_auth_method(AuthMethod::None);

    let (mut wifi_ctrl, interfaces) =
        esp_radio::wifi::new(radio_init, wifi_dev, WifiConfig::default())
            .expect("Failed to init Wi-Fi");
    wifi_ctrl
        .set_config(&ModeConfig::AccessPoint(ap_cfg))
        .expect("Failed to set SoftAP config");
    wifi_ctrl
        .start_async()
        .await
        .expect("Failed to start SoftAP");
    unsafe extern "C" {
        fn esp_wifi_set_max_tx_power(power: i8) -> i32;
    }
    unsafe {
        esp_wifi_set_max_tx_power(34);
    }
    info!("SoftAP 'OpenPKE-Setup' active at http://192.168.4.1");

    // Initialize BLE coexistence observer for Watch Discovery (/api/ble/scan) & RSSI Measure (/api/rssi/measure)
    let ble_cache = {
        let st = store_mutex.lock().await;
        RefCell::new(PortalBleCache {
            irks: st.irks,
            passive_keys: st.passive_keys,
            nearby: [ScannedBleDevice::empty(); 16],
            last_paired_rssi: None,
            last_paired_name: [0; 24],
            last_paired_name_len: 0,
            last_paired_ms: 0,
        })
    };

    let bt_cell = RefCell::new(bt_dev);
    let trng_cell = RefCell::new(trng);

    let mut seed_bytes = [0u8; 8];
    trng_cell.borrow_mut().fill_bytes(&mut seed_bytes);
    let seed = u64::from_le_bytes(seed_bytes);

    let net_cfg = NetConfig::ipv4_static(StaticConfigV4 {
        address: Ipv4Cidr::new(Ipv4Address::new(192, 168, 4, 1), 24),
        gateway: Some(Ipv4Address::new(192, 168, 4, 1)),
        dns_servers: Default::default(),
    });

    let mut stack_resources = StackResources::<8>::new();
    let (stack, mut runner) = embassy_net::new(interfaces.ap, net_cfg, &mut stack_resources, seed);

    let wdt_cell = RefCell::new(wdt);
    let ap_deadline_ms: Mutex<NoopRawMutex, u64> = Mutex::new(180_000);
    let vehicle_locked: Mutex<NoopRawMutex, bool> = Mutex::new(true);
    let boot_instant = Instant::now();

    let net_and_services = async {
        join(
            async { runner.run().await },
            join(run_dhcp_server(stack), run_dns_server(stack)),
        )
        .await;
    };

    let housekeeping = async {
        let mut press_start: Option<Instant> = None;
        let mut blink = false;
        loop {
            Timer::after(Duration::from_millis(250)).await;
            wdt_cell.borrow_mut().feed();
            blink = !blink;
            if blink {
                status_led.set_low();
            } else {
                status_led.set_high();
            }

            // Long-press GPIO 9 (3s) exits Wi-Fi mode back to BLE PKE
            if mode_btn.is_low() {
                let start = *press_start.get_or_insert_with(Instant::now);
                if Instant::now().duration_since(start) >= Duration::from_secs(3) {
                    info!("GPIO 9 held 3s -> Exiting Wi-Fi mode back to BLE PKE...");
                    {
                        let mut st = store_mutex.lock().await;
                        st.flags.wifi_mode = false;
                        st.save_flags().await;
                    }
                    software_reset();
                }
            } else {
                press_start = None;
            }

            // Auto-timeout back to BLE PKE mode
            let elapsed_ms = Instant::now().duration_since(boot_instant).as_millis();
            let deadline = *ap_deadline_ms.lock().await;
            if elapsed_ms >= deadline {
                info!("AP session timeout reached -> Returning to BLE PKE mode...");
                {
                    let mut st = store_mutex.lock().await;
                    st.flags.wifi_mode = false;
                    st.save_flags().await;
                }
                software_reset();
            }
        }
    };

    let http_server = async {
        let mut rx_buf = [0u8; 4096];
        let mut tx_buf = [0u8; 4096];
        let mut req_buf = [0u8; 2048];

        loop {
            let mut socket = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
            socket.set_timeout(Some(Duration::from_secs(15)));

            if socket.accept(80).await.is_err() {
                continue;
            }

            let mut total = 0usize;
            let mut hdr_end = None;
            while total < req_buf.len() {
                match socket.read(&mut req_buf[total..]).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        total += n;
                        if let Some(pos) = req_buf[..total]
                            .windows(4)
                            .position(|w| w == b"\r\n\r\n")
                        {
                            hdr_end = Some(pos + 4);
                            break;
                        }
                    }
                }
            }

            let Some(body_start) = hdr_end else {
                socket.close();
                continue;
            };

            let mut method_buf = StringBuf::<16>::new();
            let mut path_buf = StringBuf::<96>::new();
            let mut host_is_foreign = false;
            let mut content_length = 0usize;
            {
                let hdr_str = core::str::from_utf8(&req_buf[..body_start]).unwrap_or("");
                let mut lines = hdr_str.lines();
                let first_line = lines.next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let _ = method_buf.write_str(parts.next().unwrap_or(""));
                let _ = path_buf.write_str(parts.next().unwrap_or("/"));

                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim();
                        let val = v.trim();
                        if key.eq_ignore_ascii_case("content-length") {
                            content_length = val.parse().unwrap_or(0);
                        } else if key.eq_ignore_ascii_case("host")
                            && !val.starts_with("192.168.4.1")
                        {
                            host_is_foreign = true;
                        }
                    }
                }
            }
            let method = method_buf.as_str();
            let path = path_buf.as_str();

            // Captive portal probe intercept (iOS CNA, Android connectivitycheck, Windows NCSI)
            if method == "GET"
                && (host_is_foreign
                    || path == "/generate_204"
                    || path == "/gen_204"
                    || path == "/hotspot-detect.html"
                    || path == "/library/test/success.html"
                    || path == "/ncsi.txt"
                    || path == "/connecttest.txt"
                    || path == "/redirect"
                    || path == "/canonical.html")
            {
                write_captive_redirect(&mut socket).await;
                socket.close();
                continue;
            }

            // Streaming ECDSA P-256 + SHA-256 OTA Firmware Upload (`POST /api/ota`)
            if method == "POST" && path == "/api/ota" {
                wdt_cell.borrow_mut().feed();
                if content_length <= 64 || content_length > OTA_SLOT_SIZE {
                    write_http_response(
                        &mut socket,
                        "400 Bad Request",
                        "application/json",
                        b"{\"error\":\"invalid size\"}",
                    )
                    .await;
                    socket.close();
                    continue;
                }

                let fw_len = content_length - 64;
                let target_slot = if active_ota_slot() == 0 { 1 } else { 0 };
                let target_offset = if target_slot == 0 {
                    OTA_0_OFFSET
                } else {
                    OTA_1_OFFSET
                };
                info!(
                    "OTA start: {} bytes -> ota_{} (0x{:06X})",
                    fw_len, target_slot, target_offset
                );

                let mut hasher = Sha256::new();
                let mut sig_bytes = [0u8; 64];
                let mut sig_filled = 0usize;
                let mut written = 0usize;
                let mut page_buf = [0xFFu8; 256];
                let mut page_fill = 0usize;
                let mut flash_err = false;

                let initial_body = &req_buf[body_start..total];
                for &b in initial_body {
                    if written < fw_len {
                        hasher.update([b]);
                        page_buf[page_fill] = b;
                        page_fill += 1;
                        written += 1;
                        if page_fill == 256 {
                            let addr = target_offset + (written - 256) as u32;
                            let _st = store_mutex.lock().await;
                            let mut flash = esp_storage::FlashStorage::new(unsafe {
                                esp_hal::peripherals::FLASH::steal()
                            });
                            if flash.write(addr, &page_buf).is_err() {
                                flash_err = true;
                            }
                            page_fill = 0;
                        }
                    } else if sig_filled < 64 {
                        sig_bytes[sig_filled] = b;
                        sig_filled += 1;
                    }
                }

                let mut stream_buf = [0u8; 1024];
                while (written + sig_filled) < content_length && !flash_err {
                    wdt_cell.borrow_mut().feed();
                    match socket.read(&mut stream_buf).await {
                        Ok(0) | Err(_) => {
                            flash_err = true;
                            break;
                        }
                        Ok(n) => {
                            for &b in &stream_buf[..n] {
                                if written < fw_len {
                                    hasher.update([b]);
                                    page_buf[page_fill] = b;
                                    page_fill += 1;
                                    written += 1;
                                    if page_fill == 256 {
                                        let addr = target_offset + (written - 256) as u32;
                                        let _st = store_mutex.lock().await;
                                        let mut flash = esp_storage::FlashStorage::new(unsafe {
                                            esp_hal::peripherals::FLASH::steal()
                                        });
                                        if flash.write(addr, &page_buf).is_err() {
                                            flash_err = true;
                                            break;
                                        }
                                        page_fill = 0;
                                    }
                                } else if sig_filled < 64 {
                                    sig_bytes[sig_filled] = b;
                                    sig_filled += 1;
                                }
                            }
                        }
                    }
                }

                if !flash_err && page_fill > 0 {
                    let addr = target_offset + (written - page_fill) as u32;
                    let _st = store_mutex.lock().await;
                    let mut flash = esp_storage::FlashStorage::new(unsafe {
                        esp_hal::peripherals::FLASH::steal()
                    });
                    if flash.write(addr, &page_buf[..page_fill]).is_err() {
                        flash_err = true;
                    }
                }

                if flash_err || written != fw_len || sig_filled != 64 {
                    warn!("OTA stream/flash incomplete");
                    write_http_response(
                        &mut socket,
                        "500 Internal Server Error",
                        "application/json",
                        b"{\"error\":\"flash failed\"}",
                    )
                    .await;
                    socket.close();
                    continue;
                }

                let digest = hasher.finalize();
                let sig_ok = match (
                    VerifyingKey::from_sec1_bytes(&OTA_PUBKEY),
                    Signature::from_slice(&sig_bytes),
                ) {
                    (Ok(vk), Ok(sig)) => vk.verify(&digest, &sig).is_ok(),
                    _ => false,
                };

                if !sig_ok {
                    warn!("OTA ECDSA P-256 signature verification FAILED!");
                    write_http_response(
                        &mut socket,
                        "401 Unauthorized",
                        "application/json",
                        b"{\"error\":\"bad signature\"}",
                    )
                    .await;
                    socket.close();
                    continue;
                }

                {
                    let mut st = store_mutex.lock().await;
                    if set_next_ota_slot(target_slot).is_err() {
                        write_http_response(
                            &mut socket,
                            "500 Internal Server Error",
                            "application/json",
                            b"{\"error\":\"otadata\"}",
                        )
                        .await;
                        socket.close();
                        continue;
                    }
                    st.flags.wifi_mode = false;
                    st.flags.ota_pend = true;
                    st.flags.bt_try = 0;
                    st.save_flags().await;
                }

                write_http_response(&mut socket, "200 OK", "application/json", b"{\"ok\":true}")
                    .await;
                socket.close();
                Timer::after(Duration::from_millis(500)).await;
                software_reset();
            }

            while total < body_start + content_length && total < req_buf.len() {
                match socket.read(&mut req_buf[total..]).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
            let body = core::str::from_utf8(&req_buf[body_start..total]).unwrap_or("");

            match (method, path) {
                ("GET", "/") | ("GET", "/index.html") => {
                    write_http_response(
                        &mut socket,
                        "200 OK",
                        "text/html; charset=utf-8",
                        INDEX_HTML.as_bytes(),
                    )
                    .await;
                }
                ("GET", "/api/status") => {
                    let mut json = StringBuf::<4096>::new();
                    let locked = *vehicle_locked.lock().await;
                    let elapsed_s = Instant::now().duration_since(boot_instant).as_secs();
                    let deadline_s = (*ap_deadline_ms.lock().await) / 1000;
                    let rem = deadline_s.saturating_sub(elapsed_s);

                    let st = store_mutex.lock().await;
                    let slot = active_ota_slot();
                    let _ = write!(
                        json,
                        "{{\"locked\":{},\"mode\":\"ap\",\"ap_remaining\":{},\"unlock_dbm\":{},\"lock_dbm\":{},\"lock_delay\":{},\"adaptive_scan\":{},\"fw_version\":\"OpenPKE v{}\",\"fw_slot\":\"ota_{} • Verified\",\"devices\":[",
                        locked,
                        rem,
                        st.settings.unlock_rssi,
                        st.settings.lock_rssi,
                        st.settings.lock_delay_sec,
                        st.settings.auto_lock_enabled,
                        env!("CARGO_PKG_VERSION"),
                        slot
                    );

                    let mut first = true;
                    for i in 0..MAX_IRK_DEVICES {
                        if st.irks[i].active {
                            if !first {
                                let _ = json.write_str(",");
                            }
                            first = false;
                            let d = &st.irks[i];
                            let _ = write!(
                                json,
                                "{{\"id\":\"irk-{}\",\"name\":\"{}\",\"type\":\"irk\",\"identifier\":\"{:02X}{:02X}:{:02X}{:02X}\",\"slot\":{},\"enabled\":true,\"rssi\":null}}",
                                i,
                                d.name_str(),
                                d.irk[0],
                                d.irk[1],
                                d.irk[14],
                                d.irk[15],
                                i + 1
                            );
                        }
                    }
                    for i in 0..MAX_PASSIVE_KEYS {
                        if st.passive_keys[i].active {
                            if !first {
                                let _ = json.write_str(",");
                            }
                            first = false;
                            let pk = &st.passive_keys[i];
                            let name = core::str::from_utf8(&pk.name[..pk.name_len as usize])
                                .unwrap_or("Beacon");
                            let _ = write!(
                                json,
                                "{{\"id\":\"pas-{}\",\"name\":\"{}\",\"type\":\"passive\",\"identifier\":\"{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}\",\"slot\":{},\"enabled\":true,\"rssi\":null}}",
                                i,
                                name,
                                pk.mac[5],
                                pk.mac[4],
                                pk.mac[3],
                                pk.mac[2],
                                pk.mac[1],
                                pk.mac[0],
                                i + 1
                            );
                        }
                    }
                    let _ = json.write_str("]}");
                    write_http_response(&mut socket, "200 OK", "application/json", json.as_bytes())
                        .await;
                }
                ("POST", "/api/unlock") => {
                    *vehicle_locked.lock().await = false;
                    unlock_relay.set_low();
                    Timer::after(Duration::from_millis(400)).await;
                    unlock_relay.set_high();
                    write_http_response(&mut socket, "200 OK", "application/json", b"{\"ok\":true}")
                        .await;
                }
                ("POST", "/api/lock") => {
                    *vehicle_locked.lock().await = true;
                    lock_relay.set_low();
                    Timer::after(Duration::from_millis(400)).await;
                    lock_relay.set_high();
                    write_http_response(&mut socket, "200 OK", "application/json", b"{\"ok\":true}")
                        .await;
                }
                ("POST", "/api/settings") => {
                    let mut st = store_mutex.lock().await;
                    if let Some(u) = parse_json_i32(body, "unlock_dbm") {
                        st.settings.unlock_rssi = u.clamp(-85, -40) as i8;
                    }
                    if let Some(l) = parse_json_i32(body, "lock_dbm") {
                        st.settings.lock_rssi = l.clamp(-100, -55) as i8;
                    }
                    if st.settings.unlock_rssi - st.settings.lock_rssi < 15 {
                        st.settings.lock_rssi = st.settings.unlock_rssi - 15;
                    }
                    if let Some(d) = parse_json_i32(body, "lock_delay") {
                        st.settings.lock_delay_sec = d.clamp(0, 300) as u16;
                    }
                    if let Some(a) = parse_json_bool(body, "adaptive_scan") {
                        st.settings.auto_lock_enabled = a;
                    }
                    st.save_settings().await;
                    write_http_response(&mut socket, "200 OK", "application/json", b"{\"ok\":true}")
                        .await;
                }
                ("GET", "/api/ble/scan") => {
                    wdt_cell.borrow_mut().feed();
                    scan_ble_burst(
                        radio_init,
                        &mut *bt_cell.borrow_mut(),
                        &mut *trng_cell.borrow_mut(),
                        &ble_cache,
                        1200,
                    )
                    .await;
                    let now_ms = Instant::now().as_millis();
                    let c = ble_cache.borrow();
                    let mut json = StringBuf::<2048>::new();
                    let _ = json.write_str("{\"devices\":[");
                    let mut first = true;
                    for d in &c.nearby {
                        if d.active && now_ms.saturating_sub(d.last_seen_ms) <= 20_000 {
                            if !first {
                                let _ = json.write_str(",");
                            }
                            first = false;
                            let name = core::str::from_utf8(&d.name[..d.name_len as usize])
                                .unwrap_or("")
                                .trim();
                            let _ = write!(
                                json,
                                "{{\"mac\":\"{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}\",\"name\":\"{}\",\"rssi\":{}}}",
                                d.mac[0], d.mac[1], d.mac[2], d.mac[3], d.mac[4], d.mac[5], name, d.rssi
                            );
                        }
                    }
                    let _ = json.write_str("]}");
                    write_http_response(&mut socket, "200 OK", "application/json", json.as_bytes())
                        .await;
                }
                ("POST", "/api/rssi/measure") => {
                    wdt_cell.borrow_mut().feed();
                    scan_ble_burst(
                        radio_init,
                        &mut *bt_cell.borrow_mut(),
                        &mut *trng_cell.borrow_mut(),
                        &ble_cache,
                        1800,
                    )
                    .await;
                    let now_ms = Instant::now().as_millis();
                    let c = ble_cache.borrow();
                    if let Some(rssi) = c.last_paired_rssi {
                        if now_ms.saturating_sub(c.last_paired_ms) <= 10_000 {
                            let name = core::str::from_utf8(
                                &c.last_paired_name[..c.last_paired_name_len as usize],
                            )
                            .unwrap_or("Paired key");
                            let mut resp = StringBuf::<128>::new();
                            let _ = write!(resp, "{{\"rssi\":{},\"name\":\"{}\"}}", rssi, name);
                            write_http_response(
                                &mut socket,
                                "200 OK",
                                "application/json",
                                resp.as_bytes(),
                            )
                            .await;
                            socket.close();
                            continue;
                        }
                    }
                    write_http_response(
                        &mut socket,
                        "200 OK",
                        "application/json",
                        b"{\"rssi\":null}",
                    )
                    .await;
                }
                ("POST", "/api/devices/passive") => {
                    if let (Some(name), Some(mac_str)) =
                        (parse_json_str(body, "name"), parse_json_str(body, "mac"))
                    {
                        if let Some(mut mac) = parse_mac(mac_str) {
                            mac.reverse();
                            let mut pk = PassiveKey::empty();
                            pk.active = true;
                            pk.mac = mac;
                            let bytes = name.as_bytes();
                            let len = bytes.len().min(24);
                            pk.name[..len].copy_from_slice(&bytes[..len]);
                            pk.name_len = len as u8;

                            let mut st = store_mutex.lock().await;
                            if let Some(slot) = st.upsert_passive_key(pk).await {
                                ble_cache.borrow_mut().passive_keys = st.passive_keys;
                                let mut resp = StringBuf::<256>::new();
                                let _ = write!(
                                    resp,
                                    "{{\"device\":{{\"id\":\"pas-{}\",\"name\":\"{}\",\"type\":\"passive\",\"identifier\":\"{}\",\"slot\":{},\"enabled\":true,\"rssi\":null}}}}",
                                    slot,
                                    name,
                                    mac_str,
                                    slot + 1
                                );
                                write_http_response(
                                    &mut socket,
                                    "200 OK",
                                    "application/json",
                                    resp.as_bytes(),
                                )
                                .await;
                                socket.close();
                                continue;
                            }
                        }
                    }
                    write_http_response(
                        &mut socket,
                        "400 Bad Request",
                        "application/json",
                        b"{\"error\":\"invalid\"}",
                    )
                    .await;
                }
                ("PUT", p) if p.starts_with("/api/devices/") => {
                    let id = &p["/api/devices/".len()..];
                    let new_name = parse_json_str(body, "name");
                    let mut st = store_mutex.lock().await;
                    if let Some(idx_str) = id.strip_prefix("irk-") {
                        if let Ok(idx) = idx_str.parse::<usize>() {
                            if idx < MAX_IRK_DEVICES && st.irks[idx].active {
                                let mut dev = st.irks[idx];
                                if let Some(n) = new_name {
                                    dev.set_name(n);
                                }
                                let _ = st.upsert_irk(dev).await;
                                ble_cache.borrow_mut().irks = st.irks;
                            }
                        }
                    } else if let Some(idx_str) = id.strip_prefix("pas-") {
                        if let Ok(idx) = idx_str.parse::<usize>() {
                            if idx < MAX_PASSIVE_KEYS && st.passive_keys[idx].active {
                                let mut pk = st.passive_keys[idx];
                                if let Some(n) = new_name {
                                    let b = n.as_bytes();
                                    let l = b.len().min(24);
                                    pk.name = [0; 24];
                                    pk.name[..l].copy_from_slice(&b[..l]);
                                    pk.name_len = l as u8;
                                }
                                let _ = st.upsert_passive_key(pk).await;
                                ble_cache.borrow_mut().passive_keys = st.passive_keys;
                            }
                        }
                    }
                    write_http_response(&mut socket, "200 OK", "application/json", b"{\"ok\":true}")
                        .await;
                }
                ("DELETE", p) if p.starts_with("/api/devices/") => {
                    let id = &p["/api/devices/".len()..];
                    let mut st = store_mutex.lock().await;
                    if let Some(idx_str) = id.strip_prefix("irk-") {
                        if let Ok(idx) = idx_str.parse::<usize>() {
                            st.delete_irk(idx).await;
                            ble_cache.borrow_mut().irks = st.irks;
                        }
                    } else if let Some(idx_str) = id.strip_prefix("pas-") {
                        if let Ok(idx) = idx_str.parse::<usize>() {
                            if idx < MAX_PASSIVE_KEYS {
                                let mut empty = PassiveKey::empty();
                                empty.mac = st.passive_keys[idx].mac;
                                let _ = st.upsert_passive_key(empty).await;
                                ble_cache.borrow_mut().passive_keys = st.passive_keys;
                            }
                        }
                    }
                    write_http_response(&mut socket, "200 OK", "application/json", b"{\"ok\":true}")
                        .await;
                }
                ("POST", "/api/pair/irk") => {
                    crate::set_next_boot_cmd(2);
                    write_http_response(&mut socket, "200 OK", "application/json", b"{\"ok\":true}")
                        .await;
                    socket.close();
                    Timer::after(Duration::from_millis(400)).await;
                    software_reset();
                }
                ("POST", "/api/ap/extend") => {
                    let mut dl = ap_deadline_ms.lock().await;
                    *dl += 180_000;
                    let rem = dl
                        .saturating_sub(Instant::now().duration_since(boot_instant).as_millis())
                        / 1000;
                    let mut resp = StringBuf::<64>::new();
                    let _ = write!(resp, "{{\"ap_remaining\":{}}}", rem);
                    write_http_response(&mut socket, "200 OK", "application/json", resp.as_bytes())
                        .await;
                }
                ("POST", "/api/reboot") => {
                    {
                        let mut st = store_mutex.lock().await;
                        st.flags.wifi_mode = false;
                        st.save_flags().await;
                    }
                    write_http_response(&mut socket, "200 OK", "application/json", b"{\"ok\":true}")
                        .await;
                    socket.close();
                    Timer::after(Duration::from_millis(400)).await;
                    software_reset();
                }
                ("GET", "/api/wifi/scan") => {
                    write_http_response(
                        &mut socket,
                        "200 OK",
                        "application/json",
                        b"{\"networks\":[]}",
                    )
                    .await;
                }
                _ => {
                    write_http_response(
                        &mut socket,
                        "404 Not Found",
                        "application/json",
                        b"{\"error\":\"not found\"}",
                    )
                    .await;
                }
            }

            socket.close();
        }
    };

    join4(
        net_and_services,
        housekeeping,
        http_server,
        async { core::future::pending::<()>().await },
    )
    .await;
    unreachable!()
}
