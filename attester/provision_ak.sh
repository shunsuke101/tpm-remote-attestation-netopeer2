#!/bin/bash
set -euo pipefail

AK=0x81010002
OUT=${1:-"$(cd "$(dirname "$0")" && pwd)/keys"}

export TPM2TOOLS_TCTI=${TPM2TOOLS_TCTI:-device:/dev/tpmrm0}

dev=${TPM2TOOLS_TCTI#device:}
if [ "$dev" != "$TPM2TOOLS_TCTI" ] && { [ ! -r "$dev" ] || [ ! -w "$dev" ]; }; then
    echo "$(id -un) cannot read/write $dev." >&2
    echo "add the user to the tss group and log in again: sudo usermod -aG tss $(id -un)" >&2
    exit 1
fi

mkdir -p "$OUT"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

handles=$(tpm2_getcap handles-persistent)
is_persistent() { grep -qi -- "$1" <<< "$handles"; }

if ! is_persistent "$AK"; then
    tpm2_createek -c "$TMP/ek.ctx" -G ecc
    tpm2_createak -C "$TMP/ek.ctx" -c "$TMP/ak.ctx" -G ecc -g sha256 -s ecdsa
    tpm2_evictcontrol -C o -c "$TMP/ak.ctx" "$AK"
fi

tpm2_readpublic -c "$AK" -f tss -o "$OUT/ak.pub" > /dev/null
tpm2_readpublic -c "$AK" -f pem -o "$OUT/ak-cert-0.pem" -q "$OUT/ak-cert-0.qname" > /dev/null

echo "files written to $OUT"
