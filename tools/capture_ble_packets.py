#!/usr/bin/env python3
"""Capture OpenPKE BLE advertising trace lines into a Wireshark-compatible .pcap file."""

import argparse
import os
import struct
import sys
import termios
import time

PCAP_GLOBAL_HEADER = struct.pack(
    "<IHHiIII",
    0xA1B2C3D4,  # libpcap microsecond magic
    2,           # major version
    4,           # minor version
    0,           # GMT to local correction
    0,           # accuracy of timestamps
    65535,       # max length of captured packets
    201,         # LINKTYPE_BLUETOOTH_HCI_H4
)


def build_hci_le_adv_packet(addr_type: int, mac_bytes: bytes, adv_bytes: bytes, rssi: int) -> bytes:
    """Wrap raw BLE advertisement fields into an HCI H4 LE Advertising Report (0x04 0x3E)."""
    param_len = 12 + len(adv_bytes)
    return (
        b"\x04\x3E"
        + struct.pack("<BBBB", param_len, 0x02, 0x01, 0x00)
        + struct.pack("<B", addr_type & 0xFF)
        + mac_bytes[:6]
        + struct.pack("<B", len(adv_bytes))
        + adv_bytes
        + struct.pack("<b", max(-127, min(20, rssi)))
    )


def parse_trace_line(line: str, base_epoch: float) -> bytes | None:
    line = line.strip()
    if not line.startswith("BLE_HCI|"):
        return None
    parts = line.split("|")
    if len(parts) != 6:
        return None
    try:
        ts_ms = int(parts[1])
        addr_type = int(parts[2])
        mac_bytes = bytes.fromhex(parts[3])
        rssi = int(parts[4])
        adv_bytes = bytes.fromhex(parts[5]) if parts[5] else b""
    except ValueError:
        return None

    if len(mac_bytes) != 6:
        return None

    pkt = build_hci_le_adv_packet(addr_type, mac_bytes, adv_bytes, rssi)
    abs_ts = base_epoch + (ts_ms / 1000.0)
    ts_sec = int(abs_ts)
    ts_usec = int((abs_ts - ts_sec) * 1_000_000)
    return struct.pack("<IIII", ts_sec, ts_usec, len(pkt), len(pkt)) + pkt


def open_serial_lines(port: str, baud: int = 115200):
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY)
    attrs = termios.tcgetattr(fd)
    baud_const = getattr(termios, f"B{baud}", termios.B115200)
    attrs[0] = 0
    attrs[1] = 0
    attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    attrs[3] = 0
    attrs[4] = baud_const
    attrs[5] = baud_const
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            yield line


def main():
    parser = argparse.ArgumentParser(description="Capture OpenPKE BLE packets to Wireshark PCAP")
    parser.add_argument("-p", "--port", help="Serial device (e.g. /dev/ttyACM0 or /dev/ttyUSB0)")
    parser.add_argument("-b", "--baud", type=int, default=115200, help="Serial baud rate (default: 115200)")
    parser.add_argument("-o", "--output", default="ble_esp.pcap", help="Output .pcap path")
    args = parser.parse_args()

    source = open_serial_lines(args.port, args.baud) if args.port else sys.stdin
    base_epoch = time.time()
    count = 0

    with open(args.output, "wb") as out:
        out.write(PCAP_GLOBAL_HEADER)
        out.flush()
        print(f"Capturing BLE packets to {args.output} (Ctrl+C to stop)...", file=sys.stderr)
        try:
            for line in source:
                record = parse_trace_line(line, base_epoch)
                if record:
                    out.write(record)
                    count += 1
                    if count % 25 == 0:
                        out.flush()
                        print(f"\rCaptured {count} BLE packets...", end="", file=sys.stderr)
                elif not line.startswith("BLE_HCI|"):
                    sys.stdout.write(line)
                    sys.stdout.flush()
        except KeyboardInterrupt:
            pass

    print(f"\nSaved {count} BLE packets to {args.output}", file=sys.stderr)


if __name__ == "__main__":
    main()
