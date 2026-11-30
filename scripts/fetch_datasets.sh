#!/usr/bin/env bash
set -euo pipefail

# Reproducible acquisition helper for the Kodak Lossless True Color Image Suite (24 PNGs).
# Usage: bash scripts/fetch_datasets.sh

TARGET_DIR="data/raw/kodak"
mkdir -p "$TARGET_DIR"

echo "[*] Fetching Kodak Lossless True Color Image Suite (24 PNGs) into $TARGET_DIR..."
for i in $(seq -w 1 24); do
  OUT="$TARGET_DIR/kodim${i}.png"
  if [ -f "$OUT" ] && [ -s "$OUT" ]; then
    echo "  [skip] kodim${i}.png already present"
  else
    echo "  [get]  kodim${i}.png"
    curl -fsSL -o "$OUT" "https://r0k.us/graphics/kodak/kodak/kodim${i}.png"
  fi
done
echo "[+] Kodak suite ready in $TARGET_DIR"
