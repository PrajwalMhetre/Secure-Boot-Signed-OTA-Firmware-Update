#!/usr/bin/env sh
set -eu

OTA_DEMO=$1
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

cd "$WORK"
openssl ecparam -name prime256v1 -genkey -noout -out signing-key.pem 2>/dev/null
openssl ec -in signing-key.pem -pubout -out public-key.pem 2>/dev/null

printf 'firmware-v2' > firmware.bin
python3 /Users/apple/Secure-Boot-Signed-OTA-Firmware-Update/tools/sign_firmware.py \
    firmware.bin signing-key.pem firmware-v2.bin --version 2
"$OTA_DEMO" verify firmware-v2.bin public-key.pem
"$OTA_DEMO" install firmware-v2.bin public-key.pem staging.bin pending.txt counter.txt
"$OTA_DEMO" boot staging.bin active.bin pending.txt counter.txt
test "$(cat active.bin)" = "firmware-v2"
test "$(cat counter.txt)" = "2"

# A validly signed older version must be rejected after the version counter advances.
printf 'firmware-v1' > firmware.bin
python3 /Users/apple/Secure-Boot-Signed-OTA-Firmware-Update/tools/sign_firmware.py \
    firmware.bin signing-key.pem firmware-v1.bin --version 1
if "$OTA_DEMO" install firmware-v1.bin public-key.pem staging.bin pending.txt counter.txt; then
    echo "old firmware was accepted" >&2
    exit 1
fi

# Flipping firmware payload must invalidate the package hash and signature.
cp firmware-v2.bin modified.bin
python3 - <<'PY'
import struct
p = "modified.bin"
data = bytearray(open(p, "rb").read())
data[-1] ^= 1
open(p, "wb").write(data)
PY
if "$OTA_DEMO" verify modified.bin public-key.pem; then
    echo "modified firmware was accepted" >&2
    exit 1
fi

echo "OTA integration tests passed"
