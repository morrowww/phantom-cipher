#!/usr/bin/env python3
"""
PHANTOM-CIPHER // Applied Cryptography, GF(256) Threshold Secret Sharing,
Merkle Inclusion Proofs, HKDF-SHA256 Stream AEAD & Cryptanalysis Engine.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.server
import json
import math
import os
import secrets
import socketserver
import sys
from collections import Counter
from typing import Dict, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# Galois Field GF(2^8) Arithmetic (AES irreducible polynomial x^8+x^4+x^3+x+1)
# ---------------------------------------------------------------------------

GF_POLY = 0x11B


def gf_mul(a: int, b: int) -> int:
    """Constant-structure Russian peasant multiplication in GF(2^8)."""
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= (GF_POLY & 0xFF)
        b >>= 1
    return res


def gf_pow(a: int, power: int) -> int:
    res = 1
    base = a
    while power > 0:
        if power & 1:
            res = gf_mul(res, base)
        base = gf_mul(base, base)
        power >>= 1
    return res


def gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("0 has no multiplicative inverse in GF(2^8)")
    return gf_pow(a, 254)  # Fermat's little theorem in GF(2^8)


def gf_div(a: int, b: int) -> int:
    return gf_mul(a, gf_inv(b))


# ---------------------------------------------------------------------------
# Shamir's Secret Sharing over GF(2^8)
# ---------------------------------------------------------------------------

def shamir_split(secret: bytes, threshold: int, total_shares: int) -> List[Tuple[int, bytes]]:
    """Split secret bytes into (n) shares requiring any (k=threshold) shares to recover."""
    if not (2 <= threshold <= total_shares <= 255):
        raise ValueError("Require 2 <= threshold <= total_shares <= 255")
    shares = [bytearray() for _ in range(total_shares)]
    for byte in secret:
        coeffs = [byte] + [secrets.randbelow(256) for _ in range(threshold - 1)]
        for x in range(1, total_shares + 1):
            y = 0
            for c in reversed(coeffs):
                y = gf_mul(y, x) ^ c
            shares[x - 1].append(y)
    return [(i + 1, bytes(s)) for i, s in enumerate(shares)]


def shamir_combine(shares: Sequence[Tuple[int, bytes]]) -> bytes:
    """Reconstruct secret bytes via Lagrange interpolation at x=0 in GF(2^8)."""
    if len(shares) < 2:
        raise ValueError("At least 2 shares required")
    length = len(shares[0][1])
    if any(len(s) != length for _, s in shares):
        raise ValueError("All shares must have identical byte length")
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("Duplicate share indices detected")

    out = bytearray(length)
    for pos in range(length):
        acc = 0
        for i, (xi, si) in enumerate(shares):
            num = 1
            den = 1
            for j, (xj, _) in enumerate(shares):
                if i == j:
                    continue
                num = gf_mul(num, xj)
                den = gf_mul(den, xi ^ xj)
            lagrange_basis = gf_div(num, den)
            acc ^= gf_mul(si[pos], lagrange_basis)
        out[pos] = acc
    return bytes(out)


# ---------------------------------------------------------------------------
# HKDF-SHA256 & Encrypt-then-MAC Authenticated Envelope (CTR-HMAC-SHA256)
# ---------------------------------------------------------------------------

def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF using HMAC-SHA256."""
    prk = hmac.new(salt or (b"\x00" * 32), ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    block = 0
    while len(out) < length:
        out.extend(hashlib.sha256(enc_key + nonce + block.to_bytes(8, "big")).digest())
        block += 1
    return bytes(out[:length])


def seal_envelope(plaintext: bytes, passphrase: str, aad: bytes = b"phantom-cipher-v2") -> Dict[str, str]:
    """Authenticated Encrypt-then-MAC envelope using PBKDF2-HMAC-SHA256 + HKDF-SHA256."""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    master = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 200_000, dklen=32)
    keys = hkdf_sha256(master, salt, b"phantom-cipher:aead-keys", 64)
    enc_key, mac_key = keys[:32], keys[32:]

    ks = _keystream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, ks))
    tag = hmac.new(mac_key, aad + salt + nonce + ciphertext, hashlib.sha256).digest()
    return {
        "alg": "PBKDF2-HKDF-SHA256-EtM",
        "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "aad": base64.b64encode(aad).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "tag": base64.b64encode(tag).decode(),
    }


def open_envelope(envelope: Dict[str, str], passphrase: str) -> bytes:
    """Verify HMAC-SHA256 tag in constant time before decrypting."""
    salt = base64.b64decode(envelope["salt"])
    nonce = base64.b64decode(envelope["nonce"])
    aad = base64.b64decode(envelope["aad"])
    ciphertext = base64.b64decode(envelope["ciphertext"])
    tag = base64.b64decode(envelope["tag"])

    master = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 200_000, dklen=32)
    keys = hkdf_sha256(master, salt, b"phantom-cipher:aead-keys", 64)
    enc_key, mac_key = keys[:32], keys[32:]

    expected = hmac.new(mac_key, aad + salt + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, tag):
        raise ValueError("Authentication tag verification failed (tampering or wrong passphrase)")

    ks = _keystream(enc_key, nonce, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, ks))


# ---------------------------------------------------------------------------
# Merkle Audit Tree & Inclusion Proof Verifier
# ---------------------------------------------------------------------------

def _hash_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


class MerkleTree:
    """Domain-separated SHA-256 Merkle tree (RFC 6962 style leaf/node prefixes)."""

    def __init__(self, records: Sequence[bytes]) -> None:
        if not records:
            raise ValueError("Merkle tree requires at least one record")
        self.levels: List[List[bytes]] = [[_hash_leaf(r) for r in records]]
        while len(self.levels[-1]) > 1:
            cur = self.levels[-1]
            nxt: List[bytes] = []
            for i in range(0, len(cur), 2):
                left = cur[i]
                right = cur[i + 1] if i + 1 < len(cur) else left
                nxt.append(_hash_node(left, right))
            self.levels.append(nxt)

    @property
    def root_hex(self) -> str:
        return self.levels[-1][0].hex()

    def proof(self, index: int) -> List[Tuple[str, str]]:
        """Return list of (direction, sibling_hex) steps for leaf at index."""
        proof_steps: List[Tuple[str, str]] = []
        idx = index
        for level in self.levels[:-1]:
            if idx % 2 == 0:
                sib = level[idx + 1] if idx + 1 < len(level) else level[idx]
                proof_steps.append(("R", sib.hex()))
            else:
                sib = level[idx - 1]
                proof_steps.append(("L", sib.hex()))
            idx //= 2
        return proof_steps

    @staticmethod
    def verify_proof(record: bytes, proof_steps: Sequence[Tuple[str, str]], expected_root_hex: str) -> bool:
        cur = _hash_leaf(record)
        for direction, sib_hex in proof_steps:
            sib = bytes.fromhex(sib_hex)
            cur = _hash_node(sib, cur) if direction == "L" else _hash_node(cur, sib)
        return hmac.compare_digest(cur.hex(), expected_root_hex)


# ---------------------------------------------------------------------------
# Cryptanalysis & Entropy Telemetry
# ---------------------------------------------------------------------------

def analyze_blob(data: bytes) -> Dict[str, object]:
    """Compute Shannon entropy, Index of Coincidence, chi-squared uniformity & byte spread."""
    if not data:
        return {"bytes": 0, "entropy_bits": 0.0, "index_of_coincidence": 0.0, "classification": "EMPTY"}
    n = len(data)
    counts = Counter(data)
    ent = -sum((c / n) * math.log2(c / n) for c in counts.values())
    ioc = sum(c * (c - 1) for c in counts.values()) / (n * (n - 1)) if n > 1 else 0.0
    expected = n / 256.0
    chi2 = sum(((counts.get(b, 0) - expected) ** 2) / expected for b in range(256)) if expected > 0 else 0.0

    if ent >= 7.5:
        classification = "HIGH_ENTROPY (Encrypted / Compressed / CSPRNG)"
    elif ent >= 5.2:
        classification = "MEDIUM_ENTROPY (Encoded / Structured Binary / Base64)"
    else:
        classification = "LOW_ENTROPY (Plaintext / Natural Language / Sparse)"

    return {
        "bytes": n,
        "unique_bytes": len(counts),
        "entropy_bits": round(ent, 4),
        "index_of_coincidence": round(ioc, 6),
        "chi_squared_uniformity": round(chi2, 2),
        "classification": classification,
    }


def serve_web_ui(port: int) -> None:
    web_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=web_dir, **kwargs)

    print(f"\033[38;2;0;255;120m[PHANTOM-CIPHER] Matrix Crypto Workbench live at http://127.0.0.1:{port}\033[0m")
    with socketserver.TCPServer(("127.0.0.1", port), Handler) as httpd:
        httpd.serve_forever()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Phantom-Cipher — Applied Cryptography & Threshold Secret Workbench")
    sub = parser.add_subparsers(dest="cmd")

    p_split = sub.add_parser("split", help="Shamir GF(256) split secret into k-of-n shares")
    p_split.add_argument("secret", help="Secret string to split")
    p_split.add_argument("-k", "--threshold", type=int, default=3)
    p_split.add_argument("-n", "--shares", type=int, default=5)

    p_comb = sub.add_parser("combine", help="Recover secret from hex shares (idx:hex ...)")
    p_comb.add_argument("shares", nargs="+")

    p_seal = sub.add_parser("seal", help="Encrypt plaintext with PBKDF2+HKDF-SHA256 EtM")
    p_seal.add_argument("plaintext")
    p_seal.add_argument("-p", "--passphrase", required=True)

    p_open = sub.add_parser("open", help="Decrypt JSON envelope")
    p_open.add_argument("envelope_json")
    p_open.add_argument("-p", "--passphrase", required=True)

    p_merkle = sub.add_parser("merkle", help="Compute Merkle root & inclusion proof")
    p_merkle.add_argument("records", nargs="+")

    p_analyze = sub.add_parser("analyze", help="Cryptanalysis entropy & IoC profiler")
    p_analyze.add_argument("file_path")

    p_ui = sub.add_parser("ui", help="Launch Matrix Web Crypto Workbench")
    p_ui.add_argument("--port", type=int, default=8441)

    args = parser.parse_args(argv)
    if args.cmd == "split":
        shares = shamir_split(args.secret.encode("utf-8"), args.threshold, args.shares)
        for idx, data in shares:
            print(f"{idx}:{data.hex()}")
    elif args.cmd == "combine":
        parsed = [(int(s.split(":")[0]), bytes.fromhex(s.split(":")[1])) for s in args.shares]
        print(shamir_combine(parsed).decode("utf-8", errors="replace"))
    elif args.cmd == "seal":
        print(json.dumps(seal_envelope(args.plaintext.encode("utf-8"), args.passphrase), indent=2))
    elif args.cmd == "open":
        env = json.loads(args.envelope_json)
        print(open_envelope(env, args.passphrase).decode("utf-8"))
    elif args.cmd == "merkle":
        tree = MerkleTree([r.encode("utf-8") for r in args.records])
        print(json.dumps({"root": tree.root_hex, "proof_leaf_0": tree.proof(0)}, indent=2))
    elif args.cmd == "analyze":
        with open(args.file_path, "rb") as f:
            print(json.dumps(analyze_blob(f.read()), indent=2))
    elif args.cmd == "ui":
        serve_web_ui(args.port)
    else:
        # Interactive Matrix demo summary
        print("\033[38;2;0;255;120mPHANTOM-CIPHER v2.1 // GF(256) THRESHOLD · MERKLE · AEAD · CRYPTANALYSIS\033[0m")
        shares = shamir_split(b"ZERO-KNOWLEDGE-ROOT-KEY-2026", 3, 5)
        rec = shamir_combine(shares[:3])
        tree = MerkleTree([b"evt:auth:ok", b"evt:key:rotate", b"evt:policy:seal"])
        print(f"Shamir 3-of-5 GF(256) recovery : {rec.decode()} (OK)")
        print(f"Merkle Audit Root (RFC 6962)   : {tree.root_hex}")
        print(f"Inclusion Proof Leaf #1 Valid  : {MerkleTree.verify_proof(b'evt:key:rotate', tree.proof(1), tree.root_hex)}")
        print("Launch Matrix Web UI           : python3 phantom_cipher.py ui")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
