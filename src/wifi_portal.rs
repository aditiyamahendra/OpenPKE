use core::cell::RefCell;
use core::fmt::Write as _;
use embassy_futures::join::join;
use embassy_net::tcp::TcpSocket;
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{Config as NetConfig, Ipv4Address, Ipv4Cidr, StackResources, StaticConfigV4};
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
use p256::ecdsa::{Signature, VerifyingKey, signature::DigestVerifier};
use rand_core::RngCore;
use sha2::{Digest, Sha256};
use trouble_host::prelude::*;

use crate::keyless::KeylessEngine;
use crate::ota_pubkey::OTA_PUBKEY;
use crate::storage::{IrkDevice, OpenPkeStore, PassiveKey, MAX_IRK_DEVICES, MAX_PASSIVE_KEYS};

include!(concat!(env!("OUT_DIR"), "/dashboard_gz.rs"));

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


fn write_json_escaped<const N: usize>(out: &mut StringBuf<N>, s: &str) {
    for b in s.bytes() {
        match b {
            b'"' => { let _ = out.write_str("\\\""); }
            b'\\' => { let _ = out.write_str("\\\\"); }
            b'\n' => { let _ = out.write_str("\\n"); }
            b'\r' => { let _ = out.write_str("\\r"); }
            b'\t' => { let _ = out.write_str("\\t"); }
            0x00..=0x1F => {}
            _ => {
                if out.len < N {
                    out.buf[out.len] = b;
                    out.len += 1;
                }
            }
        }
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

#[gatt_server]
struct PortalGattServer {
    _heart_rate: PortalHeartRateService,
}

#[gatt_service(uuid = service::HEART_RATE)]
struct PortalHeartRateService {
    #[characteristic(uuid = characteristic::HEART_RATE_MEASUREMENT, read, notify)]
    measurement: [u8; 2],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IrkPairPhase {
    Idle,
    Advertising,
    Connecting,
    Success,
    Timeout,
    ErrorNoIrk,
    ErrorDisconnected,
}

#[derive(Clone, Copy)]
struct IrkPairState {
    phase: IrkPairPhase,
    deadline_ms: u64,
    slot: usize,
    name: [u8; 24],
    name_len: u8,
    fingerprint: [u8; 4],
}

impl IrkPairState {
    const fn idle() -> Self {
        Self {
            phase: IrkPairPhase::Idle,
            deadline_ms: 0,
            slot: 0,
            name: [0; 24],
            name_len: 0,
            fingerprint: [0; 4],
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
    rssi_burst_active: bool,
    rssi_samples: [i8; 32],
    rssi_sample_count: usize,
}

enum AdvResolve {
    SkipBeacon,
    Name([u8; 24], u8),
    None,
}

fn copy_utf8_name(src: &[u8]) -> ([u8; 24], u8) {
    let mut buf = [0u8; 24];
    let mut len = src.len().min(24);
    while len > 0 && core::str::from_utf8(&src[..len]).is_err() {
        len -= 1;
    }
    buf[..len].copy_from_slice(&src[..len]);
    (buf, len as u8)
}

fn resolve_adv_name(data: &[u8]) -> AdvResolve {
    let mut i = 0;
    let mut fallback_hint: Option<&[u8]> = None;
    let mut mfg_id: Option<u16> = None;

    while i + 1 < data.len() {
        let len = data[i] as usize;
        if len == 0 || i + len >= data.len() {
            break;
        }
        let ad_type = data[i + 1];
        let payload = &data[i + 2..i + 1 + len];

        if (ad_type == 0x09 || ad_type == 0x08) && !payload.is_empty() {
            let (buf, nl) = copy_utf8_name(payload);
            return AdvResolve::Name(buf, nl);
        } else if (ad_type == 0x02 || ad_type == 0x03) && payload.len() >= 2 {
            let mut j = 0;
            while j + 1 < payload.len() {
                let svc = u16::from_le_bytes([payload[j], payload[j + 1]]);
                if svc == 0xFD6F {
                    return AdvResolve::SkipBeacon;
                } else if svc == 0xFEE0 || svc == 0xFEE1 {
                    fallback_hint = Some(b"Mi / Amazfit Watch");
                } else if svc == 0x180D && fallback_hint.is_none() {
                    fallback_hint = Some(b"HR Fitness Watch");
                } else if svc == 0x1812 && fallback_hint.is_none() {
                    fallback_hint = Some(b"BLE HID Remote");
                }
                j += 2;
            }
        } else if ad_type == 0xFF && payload.len() >= 2 {
            mfg_id = Some(u16::from_le_bytes([payload[0], payload[1]]));
        }
        i += 1 + len;
    }

    if let Some(hint) = fallback_hint {
        let mut buf = [0u8; 24];
        let nl = hint.len().min(24);
        buf[..nl].copy_from_slice(&hint[..nl]);
        return AdvResolve::Name(buf, nl as u8);
    }

    if let Some(cid) = mfg_id {
        let label: &[u8] = match cid {
            0x038F => b"Xiaomi Device",
            0x0157 => b"Amazfit / Zepp",
            0x027D => b"Huawei Device",
            0x0075 => b"Samsung Device",
            0x004C => b"Apple Device",
            0x00E0 => b"Google Device",
            0x0059 => b"RTOS Watch (Nordic)",
            0x534C | 0x0822 => b"Haylou / Liesheng",
            _ => b"",
        };
        if !label.is_empty() {
            let mut buf = [0u8; 24];
            let nl = label.len().min(24);
            buf[..nl].copy_from_slice(&label[..nl]);
            return AdvResolve::Name(buf, nl as u8);
        }
    }

    AdvResolve::None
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
                if c.rssi_burst_active && c.rssi_sample_count < 32 {
                    let idx = c.rssi_sample_count;
                    c.rssi_samples[idx] = rssi;
                    c.rssi_sample_count += 1;
                }
            }

            // 2. Match C++ snapshotGapCallback: keep Public (0x00) or Random Static (top 2 bits == 11)
            let mut be_mac = raw_addr;
            be_mac.reverse();
            let is_public = report.addr_kind == bt_hci::param::AddrKind::PUBLIC;
            if !is_public && (be_mac[0] & 0xC0) != 0xC0 {
                continue;
            }

            let resolved = resolve_adv_name(report.data);
            if matches!(resolved, AdvResolve::SkipBeacon) {
                continue;
            }

            let slot = c
                .nearby
                .iter()
                .position(|d| d.active && d.mac == be_mac)
                .or_else(|| c.nearby.iter().position(|d| !d.active))
                .or_else(|| {
                    c.nearby
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, d)| d.last_seen_ms)
                        .map(|(i, _)| i)
                });

            if let Some(idx) = slot {
                let entry = &mut c.nearby[idx];
                let is_new = !entry.active || entry.mac != be_mac;
                entry.active = true;
                entry.mac = be_mac;
                if is_new || rssi > entry.rssi {
                    entry.rssi = rssi;
                }
                entry.last_seen_ms = now_ms;
                if let AdvResolve::Name(nb, nl) = resolved {
                    entry.name = nb;
                    entry.name_len = nl;
                }
            }
        }
    }
}

fn read_otadata_seqs(flash: &mut esp_storage::FlashStorage<'_>) -> (u32, u32) {
    let mut sec0 = [0u8; 32];
    let mut sec1 = [0u8; 32];
    let _ = flash.read(OTADATA_OFFSET, &mut sec0);
    let _ = flash.read(OTADATA_OFFSET + 0x1000, &mut sec1);

    let parse_valid = |sec: &[u8; 32]| -> u32 {
        let seq = u32::from_le_bytes([sec[0], sec[1], sec[2], sec[3]]);
        let crc = u32::from_le_bytes([sec[28], sec[29], sec[30], sec[31]]);
        if seq == 0 || seq == 0xFFFF_FFFF {
            return 0;
        }
        if esp_crc32_le(0xFFFF_FFFF, &seq.to_le_bytes()) == crc {
            seq
        } else {
            0
        }
    };
    (parse_valid(&sec0), parse_valid(&sec1))
}



fn generate_api_token(trng: &mut Trng) -> StringBuf<36> {
    let mut raw = [0u8; 16];
    trng.fill_bytes(&mut raw);
    let mut tok = StringBuf::<36>::new();
    for b in raw {
        let _ = write!(tok, "{:02x}", b);
    }
    tok
}

pub fn active_ota_slot() -> u8 {
    let mut flash = esp_storage::FlashStorage::new(unsafe { esp_hal::peripherals::FLASH::steal() });
    let (seq0, seq1) = read_otadata_seqs(&mut flash);
    let max_seq = seq0.max(seq1);
    if max_seq == 0 {
        0
    } else {
        ((max_seq - 1) % 2) as u8
    }
}

fn set_next_ota_slot(target_slot: u8) -> Result<(), ()> {
    let mut flash = esp_storage::FlashStorage::new(unsafe { esp_hal::peripherals::FLASH::steal() });
    let (seq0, seq1) = read_otadata_seqs(&mut flash);
    let max_seq = seq0.max(seq1);
    // ESP-IDF bootloader picks (max_seq - 1) % 2; advance seq so it maps to target_slot
    let mut new_seq = if max_seq == 0 { 1 } else { max_seq.wrapping_add(1) };
    if ((new_seq - 1) % 2) as u8 != (target_slot % 2) {
        new_seq = new_seq.wrapping_add(1);
    }

    let mut entry = [0xFFu8; 32];
    entry[0..4].copy_from_slice(&new_seq.to_le_bytes());
    entry[4..24].fill(0);
    entry[24..28].copy_from_slice(&0x0000_0002u32.to_le_bytes());
    let crc = esp_crc32_le(0xFFFF_FFFF, &new_seq.to_le_bytes());
    entry[28..32].copy_from_slice(&crc.to_le_bytes());

    // Write to the older otadata sector (matches ESP-IDF esp_ota_set_boot_partition)
    let sector_offset = if seq0 <= seq1 {
        OTADATA_OFFSET
    } else {
        OTADATA_OFFSET + 0x1000
    };
    flash.write(sector_offset, &entry).map_err(|_| ())
}

pub fn rollback_ota_slot() -> Result<(), ()> {
    let prev_slot = if active_ota_slot() == 0 { 1 } else { 0 };
    set_next_ota_slot(prev_slot)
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
type DhcpL2Frame = ([u8; 360], usize);

struct L2InjectDriver<'a, D> {
    inner: D,
    rx: embassy_sync::channel::Receiver<'a, NoopRawMutex, DhcpL2Frame, 2>,
    waker: &'a embassy_sync::waitqueue::AtomicWaker,
}

impl<'a, D: embassy_net::driver::Driver> L2InjectDriver<'a, D> {
    fn flush_l2(&mut self, cx: &mut core::task::Context) {
        self.waker.register(cx.waker());
        while let Ok((frame, len)) = self.rx.try_receive() {
            if let Some(tok) = self.inner.transmit(cx) {
                use embassy_net::driver::TxToken;
                tok.consume(len, |buf| buf.copy_from_slice(&frame[..len]));
                info!("DHCP L2 frame transmitted ({}B)", len);
            } else {
                warn!("DHCP L2 inner.transmit returned None");
            }
        }
    }
}

impl<'a, D: embassy_net::driver::Driver> embassy_net::driver::Driver for L2InjectDriver<'a, D> {
    type RxToken<'b> = D::RxToken<'b> where Self: 'b;
    type TxToken<'b> = D::TxToken<'b> where Self: 'b;

    fn receive(
        &mut self,
        cx: &mut core::task::Context,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.flush_l2(cx);
        self.inner.receive(cx)
    }

    fn transmit(&mut self, cx: &mut core::task::Context) -> Option<Self::TxToken<'_>> {
        self.flush_l2(cx);
        self.inner.transmit(cx)
    }

    fn link_state(&mut self, cx: &mut core::task::Context) -> embassy_net::driver::LinkState {
        self.inner.link_state(cx)
    }

    fn capabilities(&self) -> embassy_net::driver::Capabilities {
        self.inner.capabilities()
    }

    fn hardware_address(&self) -> embassy_net::driver::HardwareAddress {
        self.inner.hardware_address()
    }
}

async fn run_dhcp_server(
    stack: embassy_net::Stack<'_>,
    l2_tx: embassy_sync::channel::Sender<'_, NoopRawMutex, DhcpL2Frame, 2>,
    l2_waker: &embassy_sync::waitqueue::AtomicWaker,
) {
    let mut rx_meta = [PacketMetadata::EMPTY; 4];
    let mut tx_meta = [PacketMetadata::EMPTY; 4];
    let mut sock_rx = [0u8; 1024];
    let mut sock_tx = [0u8; 1024];
    let mut rx_buf = [0u8; 1024];

    let mut sock = UdpSocket::new(stack, &mut rx_meta, &mut sock_rx, &mut tx_meta, &mut sock_tx);
    if sock.bind(67).is_err() {
        warn!("DHCP bind failed");
        return;
    }

    let ap_mac = match stack.hardware_address() {
        embassy_net::HardwareAddress::Ethernet(mac) => mac.0,
    };

    let mut leases: [([u8; 6], u8); 8] = [([0u8; 6], 0); 8];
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

        let mut client_mac = [0u8; 6];
        client_mac.copy_from_slice(&rx_buf[28..34]);

        let host_octet = if let Some(&(_, ip)) = leases
            .iter()
            .find(|&&(mac, ip)| ip != 0 && mac == client_mac)
        {
            ip
        } else {
            let ip = next_host;
            next_host = if next_host >= 20 { 2 } else { next_host + 1 };
            if let Some(slot) = leases.iter_mut().find(|&&mut (_, existing)| existing == 0) {
                *slot = (client_mac, ip);
            } else {
                leases[0] = (client_mac, ip);
            }
            ip
        };
        let assigned_ip = [192, 168, 4, host_octet];

        out.fill(0);
        out[0] = 2; // BOOTREPLY
        out[1] = 1; // Ethernet
        out[2] = 6; // MAC len
        out[4..8].copy_from_slice(&rx_buf[4..8]); // XID
        out[10..12].copy_from_slice(&rx_buf[10..12]); // Echo client flags
        out[16..20].copy_from_slice(&assigned_ip); // YIADDR
        out[20..24].copy_from_slice(&[192, 168, 4, 1]); // SIADDR
        out[28..44].copy_from_slice(&rx_buf[28..44]); // CHADDR
        out[236..240].copy_from_slice(&[99, 130, 83, 99]); // Magic cookie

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

        let dhcp_len = p.max(300);
        let udp_len = (8 + dhcp_len) as u16;
        let ip_len = (20 + udp_len) as u16;
        let total_len = 14 + ip_len as usize;

        let bcast = (rx_buf[10] & 0x80) != 0;
        let mut eth_frame = [0u8; 360];
        if bcast {
            eth_frame[0..6].fill(0xFF);
        } else {
            eth_frame[0..6].copy_from_slice(&client_mac);
        }
        eth_frame[6..12].copy_from_slice(&ap_mac);
        eth_frame[12..14].copy_from_slice(&[0x08, 0x00]); // IPv4

        let ip = &mut eth_frame[14..34];
        ip[0] = 0x45;
        ip[1] = 0x00;
        ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
        ip[4..6].copy_from_slice(&[0x00, 0x01]);
        ip[6..8].copy_from_slice(&[0x00, 0x00]);
        ip[8] = 64; // TTL
        ip[9] = 17; // UDP
        ip[10..12].copy_from_slice(&[0x00, 0x00]);
        ip[12..16].copy_from_slice(&[192, 168, 4, 1]);
        if bcast {
            ip[16..20].fill(0xFF);
        } else {
            ip[16..20].copy_from_slice(&assigned_ip);
        }
        let mut sum: u32 = 0;
        for chunk in ip.chunks_exact(2) {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        let csum = !(sum as u16);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());

        let udp = &mut eth_frame[34..42];
        udp[0..2].copy_from_slice(&67u16.to_be_bytes());
        udp[2..4].copy_from_slice(&68u16.to_be_bytes());
        udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
        udp[6..8].copy_from_slice(&[0x00, 0x00]);

        eth_frame[42..42 + dhcp_len].copy_from_slice(&out[..dhcp_len]);

        info!(
            "DHCP L2 unicast msg={} -> reply={} to {:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X} (192.168.4.{})",
            msg_type,
            reply_type,
            client_mac[0],
            client_mac[1],
            client_mac[2],
            client_mac[3],
            client_mac[4],
            client_mac[5],
            assigned_ip[3]
        );
        let _ = l2_tx.try_send((eth_frame, total_len));
        l2_waker.wake();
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

fn parse_json_unescaped<const N: usize>(body: &str, key: &str) -> Option<StringBuf<N>> {
    let idx = body.find(key)?;
    let rest = &body[idx + key.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    let inner = after_colon.strip_prefix('"')?;
    let mut out = StringBuf::<N>::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            return Some(out);
        }
        if c == '\\' {
            let esc = chars.next()?;
            let unesc = match esc {
                '"' => '"',
                '\\' => '\\',
                '/' => '/',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                other => other,
            };
            let _ = out.write_char(unesc);
        } else {
            let _ = out.write_char(c);
        }
    }
    None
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

fn format_nearby_json(cache: &PortalBleCache, json: &mut StringBuf<2048>) {
    let _ = json.write_str("{\"devices\":[");
    let mut first = true;
    for d in &cache.nearby {
        if d.active {
            if !first {
                let _ = json.write_str(",");
            }
            first = false;
            let name = core::str::from_utf8(&d.name[..d.name_len as usize])
                .unwrap_or("")
                .trim();
            let _ = write!(
                json,
                "{{\"mac\":\"{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}\",\"name\":\"",
                d.mac[0], d.mac[1], d.mac[2], d.mac[3], d.mac[4], d.mac[5]
            );
            write_json_escaped(json, name);
            let _ = write!(json, "\",\"rssi\":{}}}", d.rssi);
        }
    }
    let _ = json.write_str("]}");
}

pub async fn run_wifi_portal<'d>(
    radio_init: &'d Controller<'d>,
    wifi_dev: WIFI<'d>,
    bt_dev: BT<'d>,
    mut trng: Trng,
    store_mutex: &'d Mutex<NoopRawMutex, OpenPkeStore<'d>>,
    lock_relay: &'d mut Output<'d>,
    unlock_relay: &'d mut Output<'d>,
    status_led: &'d mut Output<'d>,
    mode_btn: &'d Input<'d>,
    wdt: &'d mut Wdt<esp_hal::peripherals::TIMG1<'d>>,
) -> ! {
    info!("Starting Wi-Fi SoftAP Configuration Portal (160 MHz)...");

    let (ble_cache, ap_ssid, ap_pass) = {
        let st = store_mutex.lock().await;
        let mut ssid_buf = StringBuf::<32>::new();
        let _ = ssid_buf.write_str(st.settings.ap_ssid_str());
        let mut pass_buf = StringBuf::<64>::new();
        let _ = pass_buf.write_str(st.settings.ap_pass_str());
        (
            RefCell::new(PortalBleCache {
                irks: st.irks,
                passive_keys: st.passive_keys,
                nearby: [ScannedBleDevice::empty(); 16],
                last_paired_rssi: None,
                last_paired_name: [0; 24],
                last_paired_name_len: 0,
                last_paired_ms: 0,
                rssi_burst_active: false,
                rssi_samples: [-127; 32],
                rssi_sample_count: 0,
            }),
            ssid_buf,
            pass_buf,
        )
    };

    // Single persistent BleConnector for the entire portal lifetime (never torn down mid-session)
    let ble_conn = BleConnector::new(radio_init, bt_dev, Default::default())
        .expect("Failed to init portal BLE connector");
    let ble_ctrl: ExternalController<_, 4> = ExternalController::new(ble_conn);
    let mut bd_addr_bytes = [0u8; 6];
    trng.fill_bytes(&mut bd_addr_bytes);
    bd_addr_bytes[5] |= 0xC0;

    let ble_resources = crate::HOST_RES_CELL.init(HostResources::new());
    let ble_stack = trouble_host::new(ble_ctrl, ble_resources)
        .set_random_address(Address::random(bd_addr_bytes))
        .set_random_generator_seed(&mut trng)
        .set_io_capabilities(IoCapabilities::NoInputNoOutput);
    let Host {
        mut peripheral,
        central,
        runner: mut ble_runner,
        ..
    } = ble_stack.build();
    let portal_server = PortalGattServer::new_with_config(GapConfig::Peripheral(PeripheralConfig {
        name: "OpenPKE Tracker",
        appearance: &appearance::heart_rate_sensor::GENERIC_HEART_RATE_SENSOR,
    }))
    .expect("Failed to build portal GATT server");
    let mut scanner = Scanner::new(central);
    let ble_handler = PortalBleHandler { cache: &ble_cache };

    // 2-second active BLE discovery snapshot with 100% radio access before starting Wi-Fi
    {
        let mut init_cfg = ScanConfig::default();
        init_cfg.active = true;
        init_cfg.interval = Duration::from_millis(120);
        init_cfg.window = Duration::from_millis(60);

        let pre_scan = async {
            let _session = scanner.scan(&init_cfg).await;
            Timer::after(Duration::from_millis(2000)).await;
        };
        let pre_run = async {
            let _ = ble_runner.run_with_handler(&ble_handler).await;
        };
        embassy_futures::select::select(pre_scan, pre_run).await;
    }

    let portal_scan_active = core::sync::atomic::AtomicBool::new(false);
    let irk_pair_active = core::sync::atomic::AtomicBool::new(false);
    let irk_pair_state = RefCell::new(IrkPairState::idle());
    let irk_pair_signal: embassy_sync::signal::Signal<NoopRawMutex, ()> =
        embassy_sync::signal::Signal::new();
    let irk_cancel_signal: embassy_sync::signal::Signal<NoopRawMutex, ()> =
        embassy_sync::signal::Signal::new();

    let api_token = generate_api_token(&mut trng);

    let ap_cfg = AccessPointConfig::default()
        .with_ssid(ap_ssid.as_str().into())
        .with_password(ap_pass.as_str().into())
        .with_channel(6)
        .with_auth_method(AuthMethod::Wpa2Personal);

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
        esp_wifi_set_max_tx_power(52);
    }
    info!("Free heap after SoftAP start: {} bytes", esp_alloc::HEAP.free());
    info!(
        "SoftAP '{}' (WPA2: '{}') active at http://192.168.4.1",
        ap_ssid.as_str(),
        ap_pass.as_str()
    );



    let mut seed_bytes = [0u8; 8];
    trng.fill_bytes(&mut seed_bytes);
    let seed = u64::from_le_bytes(seed_bytes);

    let net_cfg = NetConfig::ipv4_static(StaticConfigV4 {
        address: Ipv4Cidr::new(Ipv4Address::new(192, 168, 4, 1), 24),
        gateway: None,
        dns_servers: Default::default(),
    });

    static PORTAL_NET_RES: static_cell::StaticCell<StackResources<12>> =
        static_cell::StaticCell::new();
    let stack_resources = PORTAL_NET_RES.init(StackResources::<12>::new());
    let dhcp_l2_ch: embassy_sync::channel::Channel<NoopRawMutex, DhcpL2Frame, 2> =
        embassy_sync::channel::Channel::new();
    let dhcp_l2_waker = embassy_sync::waitqueue::AtomicWaker::new();
    let ap_driver = L2InjectDriver {
        inner: interfaces.ap,
        rx: dhcp_l2_ch.receiver(),
        waker: &dhcp_l2_waker,
    };
    let (stack, mut runner) = embassy_net::new(ap_driver, net_cfg, stack_resources, seed);

    let wdt_cell = RefCell::new(wdt);
    let lock_cell = RefCell::new(lock_relay);
    let unlock_cell = RefCell::new(unlock_relay);
    static OTA_SECTOR_CELL: static_cell::StaticCell<RefCell<[u8; 4096]>> =
        static_cell::StaticCell::new();
    let ota_sector_buf = OTA_SECTOR_CELL.init(RefCell::new([0xFFu8; 4096]));
    let ap_deadline_ms: Mutex<NoopRawMutex, u64> = Mutex::new(180_000);
    let vehicle_locked: Mutex<NoopRawMutex, bool> = Mutex::new(true);
    let boot_instant = Instant::now();

    let net_and_services = async {
        join(
            async { runner.run().await },
            join(run_dhcp_server(stack, dhcp_l2_ch.sender(), &dhcp_l2_waker), run_dns_server(stack)),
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

            // GPIO 9 in Setup mode:
            // - Hold 5s continuously -> Reset SoftAP SSID/password to default & reboot into Setup mode
            // - Hold 1..4s and release -> Exit Setup mode back to BLE PKE
            if mode_btn.is_low() {
                let start = *press_start.get_or_insert_with(Instant::now);
                if Instant::now().duration_since(start) >= Duration::from_secs(5) {
                    info!("GPIO 9 held 5s -> Resetting SoftAP credentials to default...");
                    {
                        let mut st = store_mutex.lock().await;
                        st.settings.wifi_ssid = [0; 32];
                        st.settings.wifi_ssid_len = 0;
                        st.settings.wifi_pass = [0; 64];
                        st.settings.wifi_pass_len = 0;
                        st.save_settings().await;
                        st.flags.wifi_mode = true;
                        st.save_flags().await;
                    }
                    software_reset();
                }
            } else if let Some(start) = press_start.take() {
                if Instant::now().duration_since(start) >= Duration::from_secs(1) {
                    info!("GPIO 9 released -> Exiting Wi-Fi mode back to BLE PKE...");
                    {
                        let mut st = store_mutex.lock().await;
                        st.flags.wifi_mode = false;
                        st.save_flags().await;
                    }
                    software_reset();
                }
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

    async fn serve_http_worker<'d>(
        stack: embassy_net::Stack<'_>,
        store_mutex: &'d Mutex<NoopRawMutex, OpenPkeStore<'d>>,
        ble_cache: &RefCell<PortalBleCache>,
        portal_scan_active: &core::sync::atomic::AtomicBool,
        irk_pair_active: &core::sync::atomic::AtomicBool,
        irk_pair_state: &RefCell<IrkPairState>,
        irk_pair_signal: &embassy_sync::signal::Signal<NoopRawMutex, ()>,
        irk_cancel_signal: &embassy_sync::signal::Signal<NoopRawMutex, ()>,
        wdt_cell: &RefCell<&'d mut Wdt<esp_hal::peripherals::TIMG1<'d>>>,
        lock_cell: &RefCell<&'d mut Output<'d>>,
        unlock_cell: &RefCell<&'d mut Output<'d>>,
        ota_sector_buf: &RefCell<[u8; 4096]>,
        ap_deadline_ms: &Mutex<NoopRawMutex, u64>,
        vehicle_locked: &Mutex<NoopRawMutex, bool>,
        boot_instant: Instant,
        api_token: &str,
        ap_pass: &str,
    ) {
        let mut rx_buf = [0u8; 1024];
        let mut tx_buf = [0u8; 4096];
        let mut req_buf = [0u8; 1536];
        stack.wait_config_up().await;

        loop {
            let mut socket = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
            socket.set_timeout(Some(Duration::from_secs(3)));

            info!("HTTP worker listening on :80");
            if socket.accept(80).await.is_err() {
                Timer::after(Duration::from_millis(10)).await;
                continue;
            }

            info!("TCP client accepted on :80");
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
            let mut auth_tok_buf = StringBuf::<40>::new();
            let mut host_is_foreign = false;
            let mut if_none_match = false;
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
                        } else if key.eq_ignore_ascii_case("x-api-token") {
                            let _ = auth_tok_buf.write_str(val);
                        } else if key.eq_ignore_ascii_case("if-none-match")
                            && val.contains(INDEX_HTML_ETAG.trim_matches('"'))
                        {
                            if_none_match = true;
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
            let is_authorized = auth_tok_buf.as_str() == api_token;

            // C2: Require valid API token on all state-mutating /api/* routes (except /api/auth)
            if path.starts_with("/api/") && method != "GET" && path != "/api/auth" && !is_authorized {
                write_http_response(
                    &mut socket,
                    "401 Unauthorized",
                    "application/json",
                    br#"{"error":"unauthorized"}"#,
                )
                .await;
                Timer::after(Duration::from_millis(25)).await;
                socket.close();
                continue;
            }

            // Captive portal probe intercept (iOS CNA, Android connectivitycheck, Windows NCSI)
            if method == "GET"
                && !path.starts_with("/api/")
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
                socket.set_timeout(Some(Duration::from_secs(15)));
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
                let mut sector_buf = ota_sector_buf.borrow_mut();
                sector_buf.fill(0xFF);
                let mut sector_fill = 0usize;
                let mut flash_err = false;
                let mut ota_flash = esp_storage::FlashStorage::new(unsafe {
                    esp_hal::peripherals::FLASH::steal()
                });

                let initial_body = &req_buf[body_start..total];
                for &b in initial_body {
                    if written < fw_len {
                        hasher.update([b]);
                        sector_buf[sector_fill] = b;
                        sector_fill += 1;
                        written += 1;
                        if sector_fill == 4096 {
                            let addr = target_offset + (written - 4096) as u32;
                            let _st = store_mutex.lock().await;
                            if ota_flash.write(addr, &*sector_buf).is_err() {
                                flash_err = true;
                            }
                            sector_buf.fill(0xFF);
                            sector_fill = 0;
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
                                    sector_buf[sector_fill] = b;
                                    sector_fill += 1;
                                    written += 1;
                                    if sector_fill == 4096 {
                                        let addr = target_offset + (written - 4096) as u32;
                                        let _st = store_mutex.lock().await;
                                        if ota_flash.write(addr, &*sector_buf).is_err() {
                                            flash_err = true;
                                            break;
                                        }
                                        sector_buf.fill(0xFF);
                                        sector_fill = 0;
                                    }
                                } else if sig_filled < 64 {
                                    sig_bytes[sig_filled] = b;
                                    sig_filled += 1;
                                }
                            }
                        }
                    }
                }

                if !flash_err && sector_fill > 0 {
                    let addr = target_offset + (written - sector_fill) as u32;
                    let _st = store_mutex.lock().await;
                    if ota_flash.write(addr, &*sector_buf).is_err() {
                        flash_err = true;
                    }
                }

                if flash_err || written != fw_len || sig_filled != 64 {
                    warn!("OTA stream/flash incomplete");
                    write_http_response(
                        &mut socket,
                        "500 Internal Server Error",
                        "application/json",
                        br#"{"error":"flash failed"}"#,
                    )
                    .await;
                    socket.close();
                    continue;
                }

                // C5: Single-hash ECDSA P-256 verification over the running SHA-256 digest
                let sig_ok = match (
                    VerifyingKey::from_sec1_bytes(&OTA_PUBKEY),
                    Signature::from_slice(&sig_bytes),
                ) {
                    (Ok(vk), Ok(sig)) => vk.verify_digest(hasher, &sig).is_ok(),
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
                    let mut hdr = StringBuf::<384>::new();
                    if if_none_match {
                        let _ = write!(
                            hdr,
                            "HTTP/1.1 304 Not Modified\r\nETag: {}\r\nSet-Cookie: openpke_tok={}; Path=/; SameSite=Strict\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
                            INDEX_HTML_ETAG,
                            api_token
                        );
                        let _ = socket.write_all(hdr.as_bytes()).await;
                        let _ = socket.flush().await;
                    } else {
                        let _ = write!(
                            hdr,
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nETag: {}\r\nSet-Cookie: openpke_tok={}; Path=/; SameSite=Strict\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
                            INDEX_HTML_GZ.len(),
                            INDEX_HTML_ETAG,
                            api_token
                        );
                        let _ = socket.write_all(hdr.as_bytes()).await;
                        let _ = socket.write_all(INDEX_HTML_GZ).await;
                        let _ = socket.flush().await;
                    }
                }
                ("POST", "/api/auth") => {
                    if parse_json_str(body, "password") == Some(ap_pass) {
                        let mut resp = StringBuf::<96>::new();
                        let _ = write!(resp, "{{\"token\":\"{}\"}}", api_token);
                        write_http_response(&mut socket, "200 OK", "application/json", resp.as_bytes())
                            .await;
                    } else {
                        write_http_response(
                            &mut socket,
                            "401 Unauthorized",
                            "application/json",
                            b"{\"error\":\"invalid password\"}",
                        )
                        .await;
                    }
                }
                ("GET", "/api/status") => {
                    let mut json = StringBuf::<4096>::new();
                    let locked = *vehicle_locked.lock().await;
                    let elapsed_s = Instant::now().duration_since(boot_instant).as_secs();
                    let deadline_s = (*ap_deadline_ms.lock().await) / 1000;
                    let rem = deadline_s.saturating_sub(elapsed_s);

                    let (last_rssi_opt, last_dev_buf, last_dev_len) = {
                        let c = ble_cache.borrow();
                        (c.last_paired_rssi, c.last_paired_name, c.last_paired_name_len)
                    };
                    let last_dev_str = core::str::from_utf8(&last_dev_buf[..last_dev_len as usize]).unwrap_or("");

                    let st = store_mutex.lock().await;
                    let slot = active_ota_slot();
                    let _ = write!(
                        json,
                        "{{\"locked\":{},\"mode\":\"ap\",\"ap_remaining\":{},\"unlock_dbm\":{},\"lock_dbm\":{},\"lock_delay\":{},\"adaptive_scan\":{},\"fw_version\":\"OpenPKE v{}\",\"fw_slot\":\"Bank {} • Verified\",\"ap_ssid\":\"",
                        locked,
                        rem,
                        st.settings.unlock_rssi,
                        st.settings.lock_rssi,
                        st.settings.lock_delay_sec,
                        st.settings.auto_lock_enabled,
                        env!("CARGO_PKG_VERSION"),
                        if slot == 0 { 'A' } else { 'B' }
                    );
                    write_json_escaped(&mut json, st.settings.ap_ssid_str());
                    let _ = json.write_str("\",");
                    if let Some(lr) = last_rssi_opt {
                        let _ = write!(json, "\"lastRssi\":{},\"lastDeviceName\":\"", lr);
                        write_json_escaped(&mut json, last_dev_str);
                        let _ = json.write_str("\",");
                    } else {
                        let _ = json.write_str("\"lastRssi\":null,\"lastDeviceName\":null,");
                    }
                    let _ = json.write_str("\"devices\":[");

                    let mut first = true;
                    for i in 0..MAX_IRK_DEVICES {
                        if st.irks[i].active {
                            if !first {
                                let _ = json.write_str(",");
                            }
                            first = false;
                            let d = &st.irks[i];
                            let _ = write!(json, "{{\"id\":\"irk-{}\",\"name\":\"", i);
                            write_json_escaped(&mut json, d.name_str());
                            let _ = write!(
                                json,
                                "\",\"type\":\"irk\",\"identifier\":\"{:02X}{:02X}:{:02X}{:02X}\",\"slot\":{},\"enabled\":{},\"rssi\":null}}",
                                d.irk[0],
                                d.irk[1],
                                d.irk[14],
                                d.irk[15],
                                i + 1,
                                d.enabled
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
                            let _ = write!(json, "{{\"id\":\"pas-{}\",\"name\":\"", i);
                            write_json_escaped(&mut json, name);
                            let _ = write!(
                                json,
                                "\",\"type\":\"passive\",\"identifier\":\"{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}\",\"slot\":{},\"enabled\":{},\"rssi\":null}}",
                                pk.mac[5],
                                pk.mac[4],
                                pk.mac[3],
                                pk.mac[2],
                                pk.mac[1],
                                pk.mac[0],
                                i + 1,
                                pk.enabled
                            );
                        }
                    }
                    let _ = json.write_str("]}");
                    write_http_response(&mut socket, "200 OK", "application/json", json.as_bytes())
                        .await;
                }
                ("POST", "/api/unlock") => {
                    *vehicle_locked.lock().await = false;
                    unlock_cell.borrow_mut().set_low();
                    Timer::after(Duration::from_millis(400)).await;
                    unlock_cell.borrow_mut().set_high();
                    write_http_response(&mut socket, "200 OK", "application/json", b"{\"ok\":true}")
                        .await;
                }
                ("POST", "/api/lock") => {
                    *vehicle_locked.lock().await = true;
                    lock_cell.borrow_mut().set_low();
                    Timer::after(Duration::from_millis(400)).await;
                    lock_cell.borrow_mut().set_high();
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
                ("POST", "/api/wifi/ap") => {
                    let ssid_opt = parse_json_unescaped::<36>(body, "\"ssid\"");
                    let pass_opt = parse_json_unescaped::<68>(body, "\"password\"");
                    if let Some(ssid_buf) = ssid_opt {
                        let pass_slice = pass_opt.as_ref().map(|p| p.as_str());
                        let mut st = store_mutex.lock().await;
                        if st.settings.set_ap_credentials(ssid_buf.as_str(), pass_slice).is_ok() {
                            st.save_settings().await;
                            info!(
                                "Updated SoftAP credentials in flash (ssid='{}', takes effect next Setup boot)",
                                st.settings.ap_ssid_str()
                            );
                            write_http_response(
                                &mut socket,
                                "200 OK",
                                "application/json",
                                b"{\"ok\":true}",
                            )
                            .await;
                            socket.close();
                            continue;
                        }
                    }
                    write_http_response(
                        &mut socket,
                        "400 Bad Request",
                        "application/json",
                        b"{\"error\":\"invalid hotspot settings\"}",
                    )
                    .await;
                }
                ("GET", "/api/ble/cached") => {
                    let c = ble_cache.borrow();
                    let mut json = StringBuf::<2048>::new();
                    format_nearby_json(&c, &mut json);
                    write_http_response(&mut socket, "200 OK", "application/json", json.as_bytes())
                        .await;
                }
                ("GET", "/api/ble/scan") => {
                    socket.set_timeout(Some(Duration::from_secs(10)));
                    wdt_cell.borrow_mut().feed();
                    ble_cache.borrow_mut().nearby = [ScannedBleDevice::empty(); 16];
                    portal_scan_active.store(true, core::sync::atomic::Ordering::Release);
                    Timer::after(Duration::from_millis(3000)).await;
                    portal_scan_active.store(false, core::sync::atomic::Ordering::Release);
                    Timer::after(Duration::from_millis(40)).await;
                    let c = ble_cache.borrow();
                    let mut json = StringBuf::<2048>::new();
                    format_nearby_json(&c, &mut json);
                    write_http_response(&mut socket, "200 OK", "application/json", json.as_bytes())
                        .await;
                }
                ("POST", "/api/rssi/measure") | ("POST", "/api/live-rssi") => {
                    socket.set_timeout(Some(Duration::from_secs(10)));
                    wdt_cell.borrow_mut().feed();
                    {
                        let mut c = ble_cache.borrow_mut();
                        c.rssi_sample_count = 0;
                        c.rssi_burst_active = true;
                    }
                    portal_scan_active.store(true, core::sync::atomic::Ordering::Release);
                    Timer::after(Duration::from_millis(3000)).await;
                    portal_scan_active.store(false, core::sync::atomic::Ordering::Release);
                    Timer::after(Duration::from_millis(40)).await;
                    let mut c = ble_cache.borrow_mut();
                    c.rssi_burst_active = false;
                    let count = c.rssi_sample_count;
                    if count > 0 {
                        let samples = &mut c.rssi_samples[..count];
                        for i in 1..count {
                            let key = samples[i];
                            let mut j = i;
                            while j > 0 && samples[j - 1] > key {
                                samples[j] = samples[j - 1];
                                j -= 1;
                            }
                            samples[j] = key;
                        }
                        let median = samples[count / 2];
                        c.last_paired_rssi = Some(median);
                        let name = core::str::from_utf8(
                            &c.last_paired_name[..c.last_paired_name_len as usize],
                        )
                        .unwrap_or("Authorized key");
                        let mut resp = StringBuf::<128>::new();
                        let _ = write!(
                            resp,
                            "{{\"rssi\":{},\"samples\":{},\"name\":\"{}\"}}",
                            median, count, name
                        );
                        write_http_response(
                            &mut socket,
                            "200 OK",
                            "application/json",
                            resp.as_bytes(),
                        )
                        .await;
                    } else {
                        write_http_response(
                            &mut socket,
                            "200 OK",
                            "application/json",
                            b"{\"rssi\":null}",
                        )
                        .await;
                    }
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
                            let (pk_name, pk_len) = copy_utf8_name(name.as_bytes());
                            pk.name = pk_name;
                            pk.name_len = pk_len;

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
                    let new_enabled = parse_json_bool(body, "enabled");
                    let mut st = store_mutex.lock().await;
                    if let Some(idx_str) = id.strip_prefix("irk-") {
                        if let Ok(idx) = idx_str.parse::<usize>() {
                            if idx < MAX_IRK_DEVICES && st.irks[idx].active {
                                let mut dev = st.irks[idx];
                                if let Some(n) = new_name {
                                    dev.set_name(n);
                                }
                                if let Some(en) = new_enabled {
                                    dev.enabled = en;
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
                                if let Some(en) = new_enabled {
                                    pk.enabled = en;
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
                            st.delete_passive_key(idx).await;
                            ble_cache.borrow_mut().passive_keys = st.passive_keys;
                        }
                    }
                    write_http_response(&mut socket, "200 OK", "application/json", b"{\"ok\":true}")
                        .await;
                }
                ("POST", "/api/factory-reset") => {
                    {
                        let mut st = store_mutex.lock().await;
                        st.factory_reset().await;
                    }
                    write_http_response(&mut socket, "200 OK", "application/json", b"{\"ok\":true}")
                        .await;
                    socket.close();
                    Timer::after(Duration::from_millis(400)).await;
                    software_reset();
                }
                ("POST", "/api/pair/irk") => {
                    let has_slot = {
                        let st = store_mutex.lock().await;
                        st.irks.iter().any(|d| !d.active)
                    };
                    if !has_slot {
                        write_http_response(
                            &mut socket,
                            "409 Conflict",
                            "application/json",
                            br#"{"error":"irk slots full"}"#,
                        )
                        .await;
                    } else {
                        portal_scan_active.store(false, core::sync::atomic::Ordering::Release);
                        irk_cancel_signal.reset();
                        irk_pair_signal.reset();
                        {
                            let mut ps = irk_pair_state.borrow_mut();
                            *ps = IrkPairState::idle();
                            ps.phase = IrkPairPhase::Advertising;
                            ps.deadline_ms = Instant::now().as_millis() + 30_000;
                        }
                        irk_pair_active.store(true, core::sync::atomic::Ordering::Release);
                        irk_pair_signal.signal(());
                        write_http_response(
                            &mut socket,
                            "200 OK",
                            "application/json",
                            br#"{"ok":true,"remaining":30}"#,
                        )
                        .await;
                    }
                }
                ("GET", "/api/pair/irk/status") => {
                    let st = *irk_pair_state.borrow();
                    let now_ms = Instant::now().as_millis();
                    let rem = st.deadline_ms.saturating_sub(now_ms).div_ceil(1000).min(30);
                    let mut resp = StringBuf::<320>::new();
                    match st.phase {
                        IrkPairPhase::Idle => {
                            let _ = resp.write_str(r#"{"state":"idle"}"#);
                        }
                        IrkPairPhase::Advertising => {
                            let _ = write!(
                                resp,
                                "{{\"state\":\"advertising\",\"remaining\":{}}}",
                                rem
                            );
                        }
                        IrkPairPhase::Connecting => {
                            let _ = write!(
                                resp,
                                "{{\"state\":\"connecting\",\"remaining\":{}}}",
                                rem
                            );
                        }
                        IrkPairPhase::Success => {
                            let name = core::str::from_utf8(&st.name[..st.name_len as usize])
                                .unwrap_or("iPhone");
                            let _ = write!(
                                resp,
                                "{{\"state\":\"success\",\"device\":{{\"id\":\"irk-{}\",\"name\":\"",
                                st.slot
                            );
                            write_json_escaped(&mut resp, name);
                            let _ = write!(
                                resp,
                                "\",\"type\":\"irk\",\"identifier\":\"{:02X}{:02X}:{:02X}{:02X}\",\"slot\":{},\"enabled\":true,\"rssi\":null}}}}",
                                st.fingerprint[0],
                                st.fingerprint[1],
                                st.fingerprint[2],
                                st.fingerprint[3],
                                st.slot + 1
                            );
                        }
                        IrkPairPhase::Timeout => {
                            let _ = resp.write_str(r#"{"state":"timeout"}"#);
                        }
                        IrkPairPhase::ErrorNoIrk => {
                            let _ = resp.write_str(r#"{"state":"error","reason":"no_irk"}"#);
                        }
                        IrkPairPhase::ErrorDisconnected => {
                            let _ = resp.write_str(r#"{"state":"error","reason":"disconnected"}"#);
                        }
                    }
                    write_http_response(&mut socket, "200 OK", "application/json", resp.as_bytes())
                        .await;
                }
                ("DELETE", "/api/pair/irk") => {
                    irk_pair_active.store(false, core::sync::atomic::Ordering::Release);
                    irk_pair_state.borrow_mut().phase = IrkPairPhase::Idle;
                    irk_cancel_signal.signal(());
                    write_http_response(&mut socket, "200 OK", "application/json", b"{\"ok\":true}")
                        .await;
                }
                ("POST", "/api/ap/extend") => {
                    let mut dl = ap_deadline_ms.lock().await;
                    let now_ms = Instant::now().duration_since(boot_instant).as_millis();
                    let max_dl = now_ms + 900_000; // C2: cap max remaining AP session to 15 minutes
                    *dl = (*dl + 180_000).min(max_dl);
                    let rem = dl.saturating_sub(now_ms) / 1000;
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
            let _ = socket.flush().await;
        }
    }

    let portal_ble_task = async {
        let mut scan_cfg = ScanConfig::default();
        scan_cfg.active = true;
        scan_cfg.interval = Duration::from_millis(160);
        scan_cfg.window = Duration::from_millis(50);

        let scan_ctrl = async {
            loop {
                if !portal_scan_active.load(core::sync::atomic::Ordering::Acquire)
                    || irk_pair_active.load(core::sync::atomic::Ordering::Acquire)
                {
                    Timer::after(Duration::from_millis(100)).await;
                    continue;
                }
                {
                    let Ok(_session) = scanner.scan(&scan_cfg).await else {
                        Timer::after(Duration::from_millis(100)).await;
                        continue;
                    };
                    let started = Instant::now();
                    while Instant::now().duration_since(started) < Duration::from_millis(1200) {
                        Timer::after(Duration::from_millis(100)).await;
                        if !portal_scan_active.load(core::sync::atomic::Ordering::Acquire)
                            || irk_pair_active.load(core::sync::atomic::Ordering::Acquire)
                        {
                            break;
                        }
                    }
                }
            }
        };

        let pair_ctrl = async {
            let mut adv_data = [0u8; 31];
            let adv_len = AdStructure::encode_slice(
                &[
                    AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED),
                    AdStructure::ServiceUuids16(&[[0x0D, 0x18]]),
                    AdStructure::Unknown {
                        ty: 0x19,
                        data: &[0x40, 0x03],
                    },
                ],
                &mut adv_data,
            )
            .expect("Failed to encode portal ADV data");

            let mut scan_data = [0u8; 31];
            let scan_len = AdStructure::encode_slice(
                &[AdStructure::CompleteLocalName(b"OpenPKE Tracker")],
                &mut scan_data,
            )
            .expect("Failed to encode portal SCAN_RSP data");

            let mut adv_params = AdvertisementParameters::default();
            adv_params.interval_min = Duration::from_millis(40);
            adv_params.interval_max = Duration::from_millis(60);

            loop {
                irk_pair_signal.wait().await;
                if !irk_pair_active.load(core::sync::atomic::Ordering::Acquire) {
                    continue;
                }
                // Allow any in-flight scan session to release the radio cleanly
                Timer::after(Duration::from_millis(150)).await;
                if !irk_pair_active.load(core::sync::atomic::Ordering::Acquire) {
                    continue;
                }

                info!("Portal live IRK pairing window OPEN (30s)...");
                let adv_and_accept = async {
                    let advertiser = peripheral
                        .advertise(
                            &adv_params,
                            Advertisement::ConnectableScannableUndirected {
                                adv_data: &adv_data[..adv_len],
                                scan_data: &scan_data[..scan_len],
                            },
                        )
                        .await
                        .ok()?;
                    advertiser.accept().await.ok()
                };

                let accepted = match embassy_futures::select::select3(
                    adv_and_accept,
                    Timer::after(Duration::from_secs(30)),
                    irk_cancel_signal.wait(),
                )
                .await
                {
                    embassy_futures::select::Either3::First(Some(raw_conn)) => Some(raw_conn),
                    embassy_futures::select::Either3::Second(_) => {
                        info!("Portal live IRK pairing timed out (30s).");
                        irk_pair_state.borrow_mut().phase = IrkPairPhase::Timeout;
                        None
                    }
                    _ => None,
                };

                if let Some(raw_conn) = accepted {
                    irk_pair_state.borrow_mut().phase = IrkPairPhase::Connecting;
                    if let Ok(conn) = raw_conn.with_attribute_server(&portal_server) {
                        info!("Portal pairing central connected -> requesting Just Works bond...");
                        let _ = conn.raw().set_bondable(true);
                        let _ = conn.raw().request_security();
                        let conn_deadline = Instant::now() + Duration::from_secs(15);

                        loop {
                            let now = Instant::now();
                            if now >= conn_deadline {
                                warn!("Portal pairing connection timed out (15s).");
                                irk_pair_state.borrow_mut().phase = IrkPairPhase::Timeout;
                                break;
                            }
                            match embassy_futures::select::select3(
                                conn.next(),
                                Timer::after(conn_deadline - now),
                                irk_cancel_signal.wait(),
                            )
                            .await
                            {
                                embassy_futures::select::Either3::Third(_) => {
                                    break;
                                }
                                embassy_futures::select::Either3::Second(_) => {
                                    warn!("Portal pairing connection timed out (15s).");
                                    irk_pair_state.borrow_mut().phase = IrkPairPhase::Timeout;
                                    break;
                                }
                                embassy_futures::select::Either3::First(
                                    GattConnectionEvent::Disconnected { reason },
                                ) => {
                                    warn!("Portal pairing disconnected: {:?}", reason);
                                    let mut ps = irk_pair_state.borrow_mut();
                                    if ps.phase != IrkPairPhase::Success
                                        && ps.phase != IrkPairPhase::ErrorNoIrk
                                    {
                                        ps.phase = IrkPairPhase::ErrorDisconnected;
                                    }
                                    break;
                                }
                                embassy_futures::select::Either3::First(
                                    GattConnectionEvent::PairingComplete {
                                        security_level,
                                        bond,
                                    },
                                ) => {
                                    info!(
                                        "Portal SMP pairing complete (security: {:?}, bonded: {})",
                                        security_level,
                                        bond.is_some()
                                    );
                                    if let Some(bond_info) = bond {
                                        if let Some(irk) = bond_info.identity.irk {
                                            let irk_bytes = irk.0.to_le_bytes();
                                            let mut dev = IrkDevice::empty();
                                            dev.active = true;
                                            dev.irk = irk_bytes;
                                            dev.identity_addr.copy_from_slice(
                                                bond_info.identity.bd_addr.raw(),
                                            );
                                            dev.addr_type =
                                                if bond_info.identity.bd_addr.raw()[5] >= 0xC0 {
                                                    1
                                                } else {
                                                    0
                                                };
                                            dev.set_name("iPhone");
                                            let mut st = store_mutex.lock().await;
                                            if let Some(slot) = st.upsert_irk(dev).await {
                                                ble_cache.borrow_mut().irks = st.irks;
                                                let saved = st.irks[slot];
                                                let mut ps = irk_pair_state.borrow_mut();
                                                ps.phase = IrkPairPhase::Success;
                                                ps.slot = slot;
                                                ps.name = saved.name;
                                                ps.name_len = saved.name_len;
                                                ps.fingerprint = [
                                                    saved.irk[0],
                                                    saved.irk[1],
                                                    saved.irk[14],
                                                    saved.irk[15],
                                                ];
                                                info!(
                                                    "Portal live pairing saved IRK to slot {}!",
                                                    slot + 1
                                                );
                                            }
                                        } else {
                                            warn!("Portal bonded device provided no IRK");
                                            irk_pair_state.borrow_mut().phase =
                                                IrkPairPhase::ErrorNoIrk;
                                        }
                                        let _ =
                                            ble_stack.remove_bond_information(bond_info.identity);
                                        break;
                                    }
                                }
                                embassy_futures::select::Either3::First(
                                    GattConnectionEvent::Gatt { event },
                                ) => {
                                    if let Ok(reply) = event.accept() {
                                        reply.send().await;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                irk_pair_active.store(false, core::sync::atomic::Ordering::Release);
            }
        };

        let host_loop = async {
            loop {
                if let Err(e) = ble_runner.run_with_handler(&ble_handler).await {
                    warn!("Portal BLE runner error: {:?}", e);
                    Timer::after(Duration::from_millis(200)).await;
                }
            }
        };

        join(join(scan_ctrl, pair_ctrl), host_loop).await;
    };

    let call_worker = || {
        serve_http_worker(
            stack,
            store_mutex,
            &ble_cache,
            &portal_scan_active,
            &irk_pair_active,
            &irk_pair_state,
            &irk_pair_signal,
            &irk_cancel_signal,
            &wdt_cell,
            &lock_cell,
            &unlock_cell,
            &ota_sector_buf,
            &ap_deadline_ms,
            &vehicle_locked,
            boot_instant,
            api_token.as_str(),
            ap_pass.as_str(),
        )
    };

    let http_pool = embassy_futures::join::join3(
        call_worker(),
        call_worker(),
        call_worker(),
    );

    embassy_futures::join::join4(
        net_and_services,
        housekeeping,
        portal_ble_task,
        http_pool,
    )
    .await;
    unreachable!()
}
