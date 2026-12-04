#!/usr/bin/env bash
# Build + flash bootloader, partition table, app, and (optionally) the blocklist partition at 921600 baud.
export PATH="/opt/homebrew/bin:$PATH"
source ~/esp/esp-idf/export.sh > /dev/null
set -e
cd ~/esp/nano-worker-esp32
idf.py build
idf.py -p /dev/cu.usbserial-7952011438 -b 921600 flash
if [ -n "$1" ]; then
  python ~/esp/esp-idf/components/esptool_py/esptool/esptool.py --chip esp32 -p /dev/cu.usbserial-7952011438 -b 921600 \
    --before=default_reset --after=hard_reset write_flash 0x160000 "$1"
fi
echo POCKET_FLASH_OK
