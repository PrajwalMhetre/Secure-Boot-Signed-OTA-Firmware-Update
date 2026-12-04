# Secure-Boot-Signed-OTA-Firmware-Update

A small, host-runnable secure OTA implementation in C with ECDSA signature
verification, SHA-256 firmware integrity, an anti-rollback counter, and staged
power-failure recovery.

## Features

- NIST P-256 ECDSA verification using OpenSSL
- SHA-256 payload hash verification
- Signed package format with an embedded firmware version
- Anti-rollback enforcement
- Staging area and pending-update state for recovery after interrupted writes
- Negative tests for modified firmware and old firmware

## Package format

All integer fields use little-endian byte order.

| Offset | Size | Field |
|---|---:|---|
| 0 | 8 | Magic: `SOTAOTA1` |
| 8 | 4 | Firmware version |
| 12 | 4 | Firmware size |
| 16 | 32 | SHA-256 of firmware |
| 48 | 4 | DER signature size |
| 52 | 4 | Reserved, must be zero |
| 56 | signature size | DER ECDSA signature |
| rest | firmware size | Firmware bytes |

The signature covers bytes 0-47 and the firmware bytes.

## Build

Requires CMake and OpenSSL development libraries.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

## Create a key and signed package

```sh
openssl ecparam -name prime256v1 -genkey -noout -out signing-key.pem
openssl ec -in signing-key.pem -pubout -out public-key.pem

printf 'example firmware' > firmware.bin
python3 tools/sign_firmware.py firmware.bin signing-key.pem firmware-v2.bin --version 2
```

Keep `signing-key.pem` private. Only `public-key.pem` belongs in the bootloader.

## Demo

```sh
./build/ota_demo verify firmware-v2.bin public-key.pem
./build/ota_demo install firmware-v2.bin public-key.pem staging.bin pending.txt counter.txt
./build/ota_demo boot staging.bin active.bin pending.txt counter.txt
./build/ota_demo boot staging.bin active.bin pending.txt counter.txt
```

The `install` command verifies and stages the image but does not advance the
rollback counter. The `boot` command copies staged firmware to the active slot
and commits the counter only after the copy succeeds. Re-running `boot` is safe
after a power failure because it retries pending recovery before normal boot.
