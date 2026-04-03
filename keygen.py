#!/usr/bin/env python3
"""
btc-keygen — Bitcoin keypair generator
Generates private keys, public keys, and Bitcoin addresses using standard cryptographic primitives.
Supports both compressed and uncompressed public keys, WIF encoding, and batch generation.
"""

import hashlib
import secrets
import argparse
import json
import sys

import ecdsa
import base58


# ──────────────────────────────────────────────
# Core Cryptographic Functions
# ──────────────────────────────────────────────

def generate_private_key() -> bytes:
    """Generate a cryptographically secure 256-bit private key."""
    # secrets.token_bytes is the correct way to generate secure random bytes in Python 3
    # It uses os.urandom() under the hood — much better than randrange()
    private_key = secrets.token_bytes(32)

    # Validate the key is within the valid secp256k1 range (1 to n-1)
    n = ecdsa.SECP256k1.order
    key_int = int.from_bytes(private_key, "big")
    if not (1 <= key_int < n):
        # Extremely unlikely, but handle it properly
        return generate_private_key()

    return private_key


def derive_public_key(private_key_bytes: bytes, compressed: bool = True) -> bytes:
    """
    Derive the public key from a private key using ECDSA secp256k1.

    Args:
        private_key_bytes: 32-byte private key
        compressed: If True, return 33-byte compressed key (02/03 prefix).
                    If False, return 65-byte uncompressed key (04 prefix).
    """
    signing_key = ecdsa.SigningKey.from_string(private_key_bytes, curve=ecdsa.SECP256k1)
    verifying_key = signing_key.get_verifying_key()

    if compressed:
        # Compressed format: prefix 02 if y is even, 03 if y is odd
        x = verifying_key.pubkey.point.x()
        y = verifying_key.pubkey.point.y()
        prefix = b"\x02" if y % 2 == 0 else b"\x03"
        return prefix + x.to_bytes(32, "big")
    else:
        # Uncompressed format: 04 || x || y
        return b"\x04" + verifying_key.to_string()


def hash160(data: bytes) -> bytes:
    """
    Apply SHA-256 then RIPEMD-160 — known as HASH160 in Bitcoin.
    This is used to derive the public key hash for address generation.
    """
    sha256 = hashlib.sha256(data).digest()
    ripemd160 = hashlib.new("ripemd160")
    ripemd160.update(sha256)
    return ripemd160.digest()


def double_sha256(data: bytes) -> bytes:
    """Apply SHA-256 twice — used for checksums throughout Bitcoin."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def derive_address(public_key: bytes, network: str = "mainnet") -> str:
    """
    Derive a Base58Check Bitcoin address from a public key.

    Args:
        public_key: Compressed or uncompressed public key bytes
        network: 'mainnet' (prefix 0x00) or 'testnet' (prefix 0x6F)
    """
    network_byte = b"\x00" if network == "mainnet" else b"\x6f"

    # HASH160 of the public key
    pubkey_hash = hash160(public_key)

    # Prepend the network byte
    payload = network_byte + pubkey_hash

    # Compute checksum: first 4 bytes of double SHA-256
    checksum = double_sha256(payload)[:4]

    # Encode the full binary address in Base58Check
    return base58.b58encode(payload + checksum).decode("utf-8")


def encode_wif(private_key_bytes: bytes, compressed: bool = True, network: str = "mainnet") -> str:
    """
    Encode a private key in WIF (Wallet Import Format).

    Args:
        private_key_bytes: 32-byte raw private key
        compressed: Whether the corresponding public key is compressed
        network: 'mainnet' (prefix 0x80) or 'testnet' (prefix 0xEF)
    """
    prefix = b"\x80" if network == "mainnet" else b"\xef"

    payload = prefix + private_key_bytes

    # Append 0x01 if using compressed public key — this tells wallets which format to expect
    if compressed:
        payload += b"\x01"

    checksum = double_sha256(payload)[:4]
    return base58.b58encode(payload + checksum).decode("utf-8")


# ──────────────────────────────────────────────
# Keypair Generation
# ──────────────────────────────────────────────

def generate_keypair(compressed: bool = True, network: str = "mainnet") -> dict:
    """
    Generate a complete Bitcoin keypair.

    Returns a dict with:
        - private_key_hex: raw private key as hex string
        - public_key_hex: public key as hex string
        - address: Bitcoin address (Base58Check)
        - wif: private key in WIF format
        - compressed: whether compressed key format was used
        - network: mainnet or testnet
    """
    private_key_bytes = generate_private_key()
    public_key_bytes = derive_public_key(private_key_bytes, compressed=compressed)
    address = derive_address(public_key_bytes, network=network)
    wif = encode_wif(private_key_bytes, compressed=compressed, network=network)

    return {
        "private_key_hex": private_key_bytes.hex(),
        "public_key_hex": public_key_bytes.hex(),
        "address": address,
        "wif": wif,
        "compressed": compressed,
        "network": network,
    }


# ──────────────────────────────────────────────
# Output Formatting
# ──────────────────────────────────────────────

def print_keypair(keypair: dict) -> None:
    """Print a keypair to stdout in a readable format."""
    print()
    print(f"  Network        : {keypair['network']}")
    print(f"  Key Format     : {'compressed' if keypair['compressed'] else 'uncompressed'}")
    print(f"  Bitcoin Address: {keypair['address']}")
    print(f"  Public Key     : {keypair['public_key_hex']}")
    print(f"  Private Key    : {keypair['private_key_hex']}")
    print(f"  WIF            : {keypair['wif']}")
    print()


# ──────────────────────────────────────────────
# CLI Entry Point
# ──────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="btc-keygen — Generate Bitcoin keypairs from the command line.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python keygen.py                        # Generate one mainnet keypair (compressed)
  python keygen.py --count 5              # Generate 5 keypairs
  python keygen.py --uncompressed         # Use uncompressed public key format
  python keygen.py --testnet              # Generate testnet keypair
  python keygen.py --count 3 --json       # Output as JSON
        """
    )
    parser.add_argument(
        "--count", "-n",
        type=int,
        default=1,
        metavar="N",
        help="Number of keypairs to generate (default: 1)"
    )
    parser.add_argument(
        "--uncompressed",
        action="store_true",
        help="Use uncompressed public key format (not recommended for modern wallets)"
    )
    parser.add_argument(
        "--testnet",
        action="store_true",
        help="Generate testnet keypair instead of mainnet"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Output results as JSON"
    )
    return parser.parse_args()


def main():
    args = parse_args()

    if args.count < 1 or args.count > 1000:
        print("Error: --count must be between 1 and 1000.", file=sys.stderr)
        sys.exit(1)

    compressed = not args.uncompressed
    network = "testnet" if args.testnet else "mainnet"

    keypairs = [generate_keypair(compressed=compressed, network=network) for _ in range(args.count)]

    if args.json_output:
        print(json.dumps(keypairs if args.count > 1 else keypairs[0], indent=2))
    else:
        label = "mainnet" if network == "mainnet" else "TESTNET"
        fmt = "compressed" if compressed else "uncompressed"
        print(f"\n[bitcoin-address-generator] Generating {args.count} {label} keypair(s) [{fmt}]")
        print("─" * 60)
        for i, kp in enumerate(keypairs, 1):
            if args.count > 1:
                print(f"  Keypair #{i}")
                print("  " + "─" * 56)
            print_keypair(kp)


if __name__ == "__main__":
    main()
