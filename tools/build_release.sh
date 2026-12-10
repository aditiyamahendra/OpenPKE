#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(grep -m1 '^version' Cargo.toml | cut -d '"' -f 2)"
TAG="${1:-v${VERSION}}"

BIN_DIR="$ROOT_DIR/release/bin"
SIGNED_DIR="$ROOT_DIR/release/signed"
mkdir -p "$BIN_DIR" "$SIGNED_DIR"

ELF_PATH="$ROOT_DIR/target/riscv32imc-unknown-none-elf/release/openpke"
FACTORY_FILE="$BIN_DIR/openpke_${TAG}_factory.bin"
BIN_FILE="$BIN_DIR/openpke_${TAG}.bin"
TMP_SIGNED="$BIN_DIR/openpke_${TAG}.openpke"
SIGNED_FILE="$SIGNED_DIR/openpke_${TAG}.openpke"
MAX_OTA_BYTES=$((0x1E0000)) # 1,966,080 bytes (ota_0 / ota_1 slot size in partitions.csv)

echo "[1/5] Building release firmware (openpke ${TAG})..."
cargo build --release

echo "[2/5] Exporting factory image (0x0) -> release/bin/openpke_${TAG}_factory.bin..."
espflash save-image \
  --chip esp32c3 \
  --merge \
  --flash-size 4mb \
  --flash-mode dio \
  --flash-freq 80mhz \
  --partition-table "$ROOT_DIR/partitions.csv" \
  "$ELF_PATH" \
  "$FACTORY_FILE"

echo "[3/5] Exporting app image (0x10000) -> release/bin/openpke_${TAG}.bin..."
espflash save-image \
  --chip esp32c3 \
  --flash-size 4mb \
  --flash-mode dio \
  --flash-freq 80mhz \
  "$ELF_PATH" \
  "$BIN_FILE"

BIN_SIZE=$(stat -c%s "$BIN_FILE")
if (( BIN_SIZE > MAX_OTA_BYTES )); then
  echo "ERROR: $BIN_FILE ($BIN_SIZE bytes) exceeds OTA slot limit ($MAX_OTA_BYTES bytes)." >&2
  exit 1
fi

echo "[4/5] Signing OTA image -> release/signed/openpke_${TAG}.openpke..."
rm -f "$TMP_SIGNED" "$SIGNED_FILE"
python3 "$ROOT_DIR/tools/openpke_tool.py" sign "$BIN_FILE"
mv -f "$TMP_SIGNED" "$SIGNED_FILE"

echo "[5/5] Verifying ECDSA P-256 signature..."
python3 "$ROOT_DIR/tools/openpke_tool.py" verify "$SIGNED_FILE"

FACTORY_SIZE=$(stat -c%s "$FACTORY_FILE")
SIGNED_SIZE=$(stat -c%s "$SIGNED_FILE")
echo ""
echo "Build & sign complete:"
echo "  Factory (0x0) : $FACTORY_FILE ($FACTORY_SIZE bytes)"
echo "  App (0x10000) : $BIN_FILE ($BIN_SIZE bytes)"
echo "  Signed OTA    : $SIGNED_FILE ($SIGNED_SIZE bytes)"
