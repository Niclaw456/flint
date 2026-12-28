#!/usr/bin/env bash
# Merge the built ESP32-C5 slave firmware into a single image the on-device
# flasher writes at offset 0x0. Shared by build-c5-firmware.yml and release.yml.
#
# Offsets are the ESP32-C5 / arduino-esp32 defaults: second-stage bootloader at
# 0x2000 (the C5/C6/H2/P4 family, unlike the 0x0 of C3/S3), the partition table
# at 0x8000, the OTA-data initializer (boot_app0) at 0xe000, and the app at
# 0x10000. flash-mode/size are left to the bootloader header the build produced
# (qio per platformio.ini), so we don't override and risk a mismatch.
set -euo pipefail

BUILD_DIR="${1:-firmware/c5-slave/.pio/build/esp32-c5-devkitc-1}"
OUT="${2:-flint/resources/c5-slave.bin}"

mkdir -p "$(dirname "$OUT")"
echo "Build dir contents:"
ls -la "$BUILD_DIR"

# boot_app0.bin ships inside the arduino framework package, not the build dir.
BOOT_APP0="$(find "${HOME}/.platformio" -name boot_app0.bin 2>/dev/null | head -1 || true)"

ARGS=(0x2000 "$BUILD_DIR/bootloader.bin"
      0x8000 "$BUILD_DIR/partitions.bin")
if [ -n "$BOOT_APP0" ]; then
  ARGS+=(0xe000 "$BOOT_APP0")
else
  echo "WARN: boot_app0.bin not found — merging without OTA-data init"
fi
ARGS+=(0x10000 "$BUILD_DIR/firmware.bin")

# esptool v5 renamed merge_bin -> merge-bin; v4 still accepts merge_bin.
if esptool merge-bin --help >/dev/null 2>&1; then
  esptool --chip esp32c5 merge-bin -o "$OUT" "${ARGS[@]}"
else
  esptool --chip esp32c5 merge_bin -o "$OUT" "${ARGS[@]}"
fi
ls -l "$OUT"
