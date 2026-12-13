#!/usr/bin/env python3
"""Sign a firmware binary into the .ph32 signed image format.

Usage:
    python3 scripts/sign_firmware.py firmware.bin keys/phantom32_signing.pem output.ph32

Image format:
    [0..3]   magic   0x50 0x48 0x33 0x32  ("PH32")
    [4..5]   version major.minor (uint8 each)
    [6..9]   payload size (little-endian uint32)
    [10..41] SHA-256 of the payload bytes
    [42..105] Ed25519 signature over header[0..41]
    [106..]  payload (the actual firmware binary)
"""

import argparse
import hashlib
import struct
import sys

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
except ImportError:
    print("ERROR: pip install cryptography", file=sys.stderr)
    sys.exit(1)

MAGIC = b"PH32"
HEADER_PREFIX_LEN = 4 + 2 + 4 + 32  # magic + version + size + sha256 = 42
MAX_PAYLOAD = 2048 * 1024  # 2 MiB — fits PSRAM S3 images (~1.64 MB); must match FV_MAX_PAYLOAD


def sign_firmware(firmware_path, key_path, output_path, major=1, minor=0):
    with open(key_path, "rb") as f:
        private_key = load_pem_private_key(f.read(), password=None)

    if not isinstance(private_key, Ed25519PrivateKey):
        print("ERROR: Key is not Ed25519", file=sys.stderr)
        sys.exit(1)

    with open(firmware_path, "rb") as f:
        payload = f.read()

    if len(payload) > MAX_PAYLOAD:
        print(f"ERROR: Firmware too large ({len(payload)} > {MAX_PAYLOAD})", file=sys.stderr)
        sys.exit(1)

    sha256 = hashlib.sha256(payload).digest()

    header_prefix = MAGIC
    header_prefix += struct.pack("BB", major, minor)
    header_prefix += struct.pack("<I", len(payload))
    header_prefix += sha256

    assert len(header_prefix) == HEADER_PREFIX_LEN

    signature = private_key.sign(header_prefix)
    assert len(signature) == 64

    image = header_prefix + signature + payload

    with open(output_path, "wb") as f:
        f.write(image)

    print(f"Signed: {output_path}")
    print(f"  Payload: {len(payload)} bytes")
    print(f"  Version: {major}.{minor}")
    print(f"  SHA-256: {sha256.hex()}")
    print(f"  Image:   {len(image)} bytes")


def main():
    parser = argparse.ArgumentParser(description="Sign firmware into .ph32 format")
    parser.add_argument("firmware", help="Input firmware binary (.bin)")
    parser.add_argument("key", help="Ed25519 private key (.pem)")
    parser.add_argument("output", help="Output signed image (.ph32)")
    parser.add_argument("--major", type=int, default=1, help="Version major (default: 1)")
    parser.add_argument("--minor", type=int, default=0, help="Version minor (default: 0)")
    args = parser.parse_args()
    sign_firmware(args.firmware, args.key, args.output, args.major, args.minor)


if __name__ == "__main__":
    main()
