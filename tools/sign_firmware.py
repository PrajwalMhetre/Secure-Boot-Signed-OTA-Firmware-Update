#!/usr/bin/env python3
import argparse
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

OTA_MAGIC = b"SOTAOTA1"
OTA_HEADER_SIZE = 56


def run(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def main():
    parser = argparse.ArgumentParser(description="Sign and package firmware")
    parser.add_argument("firmware", type=Path)
    parser.add_argument("private_key", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--version", type=int, required=True)
    args = parser.parse_args()

    firmware = args.firmware.read_bytes()
    if not firmware:
        raise SystemExit("firmware is empty")
    if len(firmware) > 16 * 1024 * 1024:
        raise SystemExit("firmware exceeds 16 MiB")
    firmware_hash = hashlib.sha256(firmware).digest()

    prefix = OTA_MAGIC + struct.pack("<II", args.version, len(firmware)) + firmware_hash
    signed_data = prefix + firmware

    with tempfile.NamedTemporaryFile() as signature_file:
        subprocess.run(
            [
                "openssl",
                "dgst",
                "-sha256",
                "-sign",
                str(args.private_key),
                "-out",
                signature_file.name,
            ],
            input=signed_data,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        signature = Path(signature_file.name).read_bytes()

    header = prefix + struct.pack("<II", len(signature), 0)
    args.output.write_bytes(header + signature + firmware)
    print(f"Signed firmware v{args.version}: {args.output}")


if __name__ == "__main__":
    main()
