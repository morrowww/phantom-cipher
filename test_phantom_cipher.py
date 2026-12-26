import unittest

from phantom_cipher import (
    MerkleTree,
    analyze_blob,
    gf_div,
    gf_mul,
    open_envelope,
    seal_envelope,
    shamir_combine,
    shamir_split,
)


class TestPhantomCipher(unittest.TestCase):
    def test_gf256_field_laws(self):
        for a in (1, 7, 42, 137, 255):
            for b in (1, 13, 99, 200):
                prod = gf_mul(a, b)
                self.assertEqual(gf_div(prod, b), a)

    def test_shamir_threshold_recovery(self):
        secret = b"phantom-root-ca-seed-0xdeadbeef"
        shares = shamir_split(secret, threshold=3, total_shares=5)
        self.assertEqual(shamir_combine(shares[:3]), secret)
        self.assertEqual(shamir_combine([shares[0], shares[2], shares[4]]), secret)
        self.assertNotEqual(shamir_combine(shares[:2]), secret)

    def test_authenticated_envelope_detects_tampering(self):
        env = seal_envelope(b"classified-telemetry", "s3cr3t-pass")
        self.assertEqual(open_envelope(env, "s3cr3t-pass"), b"classified-telemetry")
        with self.assertRaises(ValueError):
            open_envelope(env, "wrong-pass")

    def test_merkle_inclusion_proof(self):
        records = [b"log-0", b"log-1", b"log-2", b"log-3", b"log-4"]
        tree = MerkleTree(records)
        for idx, rec in enumerate(records):
            self.assertTrue(MerkleTree.verify_proof(rec, tree.proof(idx), tree.root_hex))
        self.assertFalse(MerkleTree.verify_proof(b"tampered", tree.proof(2), tree.root_hex))

    def test_entropy_profiler(self):
        low = analyze_blob(b"A" * 100)
        self.assertEqual(low["entropy_bits"], 0.0)


if __name__ == "__main__":
    unittest.main()
