# bitcoin-address-generator

A Python tool for generating Bitcoin addresses and keypairs from scratch — private key, public key, Bitcoin address, and WIF — using standard cryptographic primitives with no external wallet dependencies.

> Generate a Bitcoin address from the command line in seconds.

## What It Does

Takes a cryptographically secure 256-bit private key, derives the corresponding secp256k1 public key via ECDSA, and produces a valid Base58Check-encoded Bitcoin address along with the private key in WIF (Wallet Import Format). Implements the full Bitcoin address derivation pipeline transparently — no black boxes.

Supports compressed and uncompressed public keys, mainnet and testnet, batch generation, and JSON output.

## Features

- Cryptographically secure private key generation via `secrets` (OS-level CSPRNG)
- ECDSA public key derivation using the secp256k1 curve
- Full Bitcoin address derivation: SHA-256 → RIPEMD-160 → Base58Check
- Compressed public keys by default (`02`/`03` prefix) — wallet-compatible
- WIF (Wallet Import Format) private key encoding
- Mainnet and testnet support
- Batch generation (`--count N`)
- JSON output for scripting (`--json`)
- No external wallet dependencies — pure cryptographic primitives

## How Bitcoin Address Generation Works

```
Private Key (256-bit secure random)
        ↓
ECDSA secp256k1 → Compressed Public Key (02/03 || x)
        ↓
SHA-256 → RIPEMD-160  (HASH160)
        ↓
Network Byte Prefix (0x00 mainnet / 0x6F testnet)
        ↓
Double SHA-256 Checksum (first 4 bytes)
        ↓
Base58Check Encode → Bitcoin Address (1xxx...)
```

WIF encoding follows the same path: prepend `0x80`, append `0x01` for compressed, double SHA-256 checksum, Base58Check encode.

## Requirements

- Python 3.6+
- `ecdsa`
- `base58`

## Installation

```bash
git clone https://github.com/yourusername/bitcoin-address-generator.git
cd bitcoin-address-generator
pip install ecdsa base58
```

## Usage

```bash
# Generate one Bitcoin address (mainnet, compressed)
python keygen.py

# Generate 5 addresses
python keygen.py --count 5

# Generate a testnet address
python keygen.py --testnet

# Output as JSON (for scripting)
python keygen.py --json

# Uncompressed public key format
python keygen.py --uncompressed

# Combine flags
python keygen.py --count 10 --testnet --json
```

**Example output:**
```
[bitcoin-address-generator] Generating 1 mainnet keypair(s) [compressed]
────────────────────────────────────────────────────────────

  Network        : mainnet
  Key Format     : compressed
  Bitcoin Address: 1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf6R
  Public Key     : 02a1b2c3d4...
  Private Key    : 3a4b5c6d7e...
  WIF            : KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFY...
```

Each run generates a fresh keypair. The WIF private key can be imported directly into any standard Bitcoin wallet (Electrum, Bitcoin Core, etc.).

## Security Notes

> ⚠️ **This tool is for educational and research purposes.**

- Keys are generated in memory and printed to stdout — there is no persistence, encryption, or secure storage
- Do not use this to generate keys for wallets holding real funds without a full security audit
- Entropy comes from Python's `secrets` module (`os.urandom`) — cryptographically secure on all major platforms
- Always verify the integrity of this tool before using it for anything sensitive

## Roadmap

- [ ] SegWit / Bech32 address format (P2WPKH / `bc1` addresses)
- [ ] HD wallet derivation (BIP-32 / BIP-39 mnemonic phrases)
- [ ] Secure encrypted keystore export
- [ ] Vanity address generation

## References

- [Bitcoin Wiki — Technical Background of Bitcoin Addresses](https://en.bitcoin.it/wiki/Technical_background_of_version_1_Bitcoin_addresses)
- [BIP-0032 — HD Wallets](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)
- [BIP-0173 — Bech32 Address Format](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki)
- [secp256k1 curve parameters](https://en.bitcoin.it/wiki/Secp256k1)

## License

MIT
