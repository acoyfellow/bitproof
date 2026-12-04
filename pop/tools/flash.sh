#!/usr/bin/env bash
# Build once and flash 1 or 2 M5StickC Plus PoPs.
# Usage:
#   bash pop/tools/flash.sh                        # app only (~55s per stick at 115200)
#   bash pop/tools/flash.sh ~/pocket/blocklist.bin # app + 2.27 MB 454k-domain blocklist (~4m per stick)
#   PORT=/dev/cu.usbserial-... bash pop/tools/flash.sh [blocklist.bin]
export PATH="/opt/homebrew/bin:$PATH"
source "${IDF_PATH:-$HOME/esp/esp-idf}/export.sh" >/dev/null
set -euo pipefail
PROJ="${PROJ:-$HOME/esp/nano-worker-esp32}"
BAUD="${BAUD:-115200}"
BL="${1:-}"

if [ -n "${PORT:-}" ]; then
  PORTS=("$PORT")
else
  PORTS=()
  for p in /dev/cu.usbserial-*; do [ -e "$p" ] && PORTS+=("$p"); done
fi
[ "${#PORTS[@]}" -gt 0 ] || { echo "no /dev/cu.usbserial-* stick found" >&2; exit 1; }

cd "$PROJ"
idf.py build

for p in "${PORTS[@]}"; do
  echo "== flashing app -> $p (baud $BAUD)"
  idf.py -p "$p" -b "$BAUD" flash
  if [ -n "$BL" ]; then
    echo "== flashing blocklist ($BL) -> $p @ 0x160000"
    python "$IDF_PATH/components/esptool_py/esptool/esptool.py" --chip esp32 -p "$p" -b "$BAUD" \
      --before default_reset --after hard_reset write_flash -z --flash_mode dio --flash_freq 40m --flash_size 4MB 0x160000 "$BL"
  fi
  echo "POP_FLASH_OK $p"
done
