#!/usr/bin/env bash
# Deploy the cloud PoP to pop.customer0.dev. Fetches the exact blocklist the sticks flash and checks its hash.
set -euo pipefail
cd "$(dirname "$0")"
SHA16=1d6c8abf24b15e95
sha() { shasum -a 256 "$1" 2>/dev/null | cut -c1-16 || sha256sum "$1" | cut -c1-16; }
if [ ! -f blocklist.bin ] || [ "$(sha blocklist.bin)" != "$SHA16" ]; then
  curl -fsSL -o blocklist.bin https://github.com/acoyfellow/bitproof/releases/download/pop-blocklist-v1/blocklist.bin
fi
[ "$(sha blocklist.bin)" = "$SHA16" ] || { echo "blocklist sha mismatch"; exit 1; }
if command -v wrangler >/dev/null; then wrangler deploy; else npx --yes wrangler@4 deploy; fi
