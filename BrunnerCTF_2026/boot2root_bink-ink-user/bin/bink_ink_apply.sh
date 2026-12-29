#!/bin/bash
set -euo pipefail

VERIFY=/home/brunner_operator/bink_ink_verify.sh

usage() {
    echo "Usage: $0 <update.tar>" >&2
    exit 2
}

if [ "$#" -ne 1 ]; then
    usage
fi

TARBALL="$1"

if [ ! -f "$TARBALL" ]; then
    echo "Error: '$TARBALL' is not a file" >&2
    exit 1
fi

WORKDIR="$(mktemp -d)"
cleanup() {
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

echo "[*] Unpacking update into $WORKDIR"
tar -xf "$TARBALL" -C "$WORKDIR"

FIRMWARE="$WORKDIR/firmware.bin"

if [ ! -f "$FIRMWARE" ]; then
    echo "Error: update does not contain firmware.bin" >&2
    exit 1
fi

echo "[*] Verifying firmware signature"
if ! "sudo" "-u"  "$SUDO_USER"  "$VERIFY" "$TARBALL"; then
    echo "Error: firmware verification failed, aborting" >&2
    exit 1
fi

echo "[*] Verification succeeded, applying updated firmware to /"
unsquashfs -f -d / "$FIRMWARE"

echo "[*] Firmware applied successfully"
