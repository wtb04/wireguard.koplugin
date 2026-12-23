#!/usr/bin/env bash
set -euo pipefail

# Script to generate the KoboRoot.tgz update package containing WireGuard binaries (wg & wireguard-go)
# Sources and output directories
WORK_DIR="/home/cageo/.hermes/profiles/cagette/cache/scratch"
BIN_DIR="$WORK_DIR/kobo_binaries"
ROOTFS_DIR="$WORK_DIR/kobo_rootfs"
OUTPUT_TGZ="$WORK_DIR/KoboRoot.tgz"

echo "[*] Checking source binaries in $BIN_DIR..."
for bin in wg wireguard-go; do
    if [ ! -f "$BIN_DIR/$bin" ]; then
        echo "[ERROR] Binary $bin not found in $BIN_DIR."
        echo "Please run the Podman cross-compilation procedure first."
        exit 1
    fi
done

echo "[*] Cleaning and preparing rootfs directory structure..."
rm -rf "$ROOTFS_DIR"
mkdir -p "$ROOTFS_DIR/usr/bin"

echo "[*] Copying binaries and setting execution permissions..."
cp "$BIN_DIR/wg" "$ROOTFS_DIR/usr/bin/"
cp "$BIN_DIR/wireguard-go" "$ROOTFS_DIR/usr/bin/"
chmod 755 "$ROOTFS_DIR/usr/bin/wg"
chmod 755 "$ROOTFS_DIR/usr/bin/wireguard-go"

echo "[*] Generating KoboRoot.tgz archive..."
tar -C "$ROOTFS_DIR" -czvf "$OUTPUT_TGZ" usr/

echo "[SUCCESS] KoboRoot.tgz successfully generated at: $OUTPUT_TGZ"
ls -lh "$OUTPUT_TGZ"
