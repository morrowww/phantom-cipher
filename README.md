# PHANTOM-CIPHER

> **Applied Cryptography, `GF(256)` Shamir Threshold Secret Sharing, RFC 6962 Merkle Audit Proofs, Authenticated Envelopes & Cryptanalysis Workbench** — featuring a zero-dependency CLI and an animated Matrix digital-rain Web Crypto UI.

```mermaid
flowchart LR
    Secret["Secret Material / Audit Events"] --> SSS["Shamir GF(256) Polynomial Split (k-of-n)"]
    Secret --> AEAD["PBKDF2 + HKDF-SHA256 Encrypt-then-MAC"]
    Secret --> Merkle["Domain-Separated SHA-256 Merkle Tree"]
    SSS & AEAD & Merkle --> UI["Matrix Web Crypto Workbench + CLI"]
```

## Cryptographic Primitives Implemented

- **Galois Field $\text{GF}(2^8)$ Threshold Secret Sharing**: Full polynomial evaluation and Lagrange interpolation at $x=0$ modulo the AES irreducible polynomial $x^8 + x^4 + x^3 + x + 1$ (`0x11B`), implemented from scratch.
- **Encrypt-then-MAC Authenticated Envelopes**: PBKDF2-HMAC-SHA256 (200,000 iterations) + RFC 5869 HKDF-SHA256 key separation (`enc_key`, `mac_key`) + constant-time HMAC-SHA256 tag verification (`hmac.compare_digest`).
- **RFC 6962 Merkle Audit Trees**: Domain-separated leaf (`0x00`) and internal node (`0x01`) hashing with compact logarithmic inclusion proofs.
- **Cryptanalysis & Entropy Profiler**: Shannon entropy $H(X)$, Index of Coincidence ($\text{IoC}$), and $\chi^2$ byte-uniformity test for distinguishing plaintext, encoded payloads, and encrypted/CSPRNG blobs.
- **Interactive Matrix Web UI**: Uses browser-native Web Crypto API (`AES-256-GCM`) + live `GF(256)` Shamir splitting over an animated Matrix digital rain canvas.

## Quick Start

```bash
# Run CLI showcase
python3 phantom_cipher.py

# Split a secret into 5 shares (any 3 required to recover)
python3 phantom_cipher.py split "ROOT-RECOVERY-KEY" -k 3 -n 5

# Launch the Matrix Web Crypto Workbench in your browser
python3 phantom_cipher.py ui --port 8441

# Run unit tests
python3 -m unittest -v
```

## License

MIT
