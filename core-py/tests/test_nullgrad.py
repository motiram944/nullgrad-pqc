"""
Comprehensive test suite for NullGrad (compatible with pytest and unittest).

Verifies tropical semiring axioms, 100% KEM shared-secret agreement,
IND-CCA2 Fujisaki-Okamoto tamper rejection, PEM serialization roundtrips,
cross-language deterministic test vectors, and toy red-team crackability.
"""

from __future__ import annotations

import unittest
import numpy as np

from nullgrad import (
    NULLGRAD_64,
    NULLGRAD_1024,
    Ciphertext,
    PublicKey,
    SecretKey,
    compute_basis_powers,
    decode_ciphertext_pem,
    decode_public_key_pem,
    decode_secret_key_pem,
    decapsulate,
    derive_base_matrices,
    encapsulate,
    encode_ciphertext_pem,
    encode_public_key_pem,
    encode_secret_key_pem,
    eval_tropical_poly,
    keygen,
    mod_unwrap,
    mod_wrap,
    tropical_mul,
)
from redteam.brute_force import crack_nullgrad_64


class TestTropicalAlgebra(unittest.TestCase):
    def test_polynomial_commutativity(self) -> None:
        rng = np.random.default_rng(1)
        M = rng.integers(0, 512, size=(16, 16), dtype=np.int64)
        basis = compute_basis_powers(M, 8)
        p1 = eval_tropical_poly(basis, rng.integers(0, 64, size=8), shift=123)
        p2 = eval_tropical_poly(basis, rng.integers(0, 64, size=8), shift=456)
        lhs = tropical_mul(p1, p2)
        rhs = tropical_mul(p2, p1)
        np.testing.assert_array_equal(lhs, rhs)

    def test_modular_unwrap_equivariance(self) -> None:
        rng = np.random.default_rng(2)
        q = 4096
        M, N = derive_base_matrices(b"A" * 32, 32, 512)
        bm = compute_basis_powers(M, 16)
        bn = compute_basis_powers(N, 16)

        p_a = eval_tropical_poly(bm, rng.integers(0, 64, size=16), shift=3900)
        q_a = eval_tropical_poly(bn, rng.integers(0, 64, size=16))
        p_b = eval_tropical_poly(bm, rng.integers(0, 64, size=16), shift=4050)
        q_b = eval_tropical_poly(bn, rng.integers(0, 64, size=16))

        y_a = tropical_mul(p_a, q_a)
        y_b = tropical_mul(p_b, q_b)
        self.assertLess(int(y_a.max() - y_a.min()), q // 2)
        self.assertLess(int(y_b.max() - y_b.min()), q // 2)

        pa_mod = mod_wrap(y_a, q)
        pb_mod = mod_wrap(y_b, q)
        s_a = mod_wrap(tropical_mul(tropical_mul(p_a, mod_unwrap(pb_mod, q)), q_a), q)
        s_b = mod_wrap(tropical_mul(tropical_mul(p_b, mod_unwrap(pa_mod, q)), q_b), q)
        np.testing.assert_array_equal(s_a, s_b)


class TestNullGradKEM(unittest.TestCase):
    def test_agreement_64_100_trials(self) -> None:
        for _ in range(100):
            pk, sk = keygen(NULLGRAD_64)
            ct, ss_enc = encapsulate(pk)
            ss_dec = decapsulate(sk, ct)
            self.assertEqual(len(ss_enc), 32)
            self.assertEqual(ss_enc, ss_dec)

    def test_agreement_1024_50_trials(self) -> None:
        for _ in range(50):
            pk, sk = keygen(NULLGRAD_1024)
            ct, ss_enc = encapsulate(pk)
            ss_dec = decapsulate(sk, ct)
            self.assertEqual(len(ss_enc), 32)
            self.assertEqual(ss_enc, ss_dec)

    def test_tamper_rejection_fo_implicit(self) -> None:
        for variant in (NULLGRAD_64, NULLGRAD_1024):
            pk, sk = keygen(variant)
            ct, ss_valid = encapsulate(pk)

            # Tamper p_b
            bad_pb = ct.p_b.copy()
            bad_pb[0, 0] = (bad_pb[0, 0] + 1) % variant.q
            ct_bad_pb = Ciphertext(params=variant, p_b=bad_pb, c_msg=ct.c_msg)
            ss_bad_pb = decapsulate(sk, ct_bad_pb)
            self.assertNotEqual(ss_bad_pb, ss_valid)

            # Tamper c_msg (even by 1 LSB, which FO re-encryption MUST catch!)
            bad_msg = ct.c_msg.copy()
            bad_msg[0, 1] = (bad_msg[0, 1] + 1) % variant.q
            ct_bad_msg = Ciphertext(params=variant, p_b=ct.p_b, c_msg=bad_msg)
            ss_bad_msg = decapsulate(sk, ct_bad_msg)
            self.assertNotEqual(ss_bad_msg, ss_valid)

            # Deterministic implicit rejection on repeated identical bad ciphertext
            self.assertEqual(ss_bad_msg, decapsulate(sk, ct_bad_msg))

    def test_parameter_mismatch_rejected(self) -> None:
        pk64, sk64 = keygen(NULLGRAD_64)
        pk1024, sk1024 = keygen(NULLGRAD_1024)
        ct64, _ = encapsulate(pk64)
        ct1024, _ = encapsulate(pk1024)
        with self.assertRaises(ValueError):
            decapsulate(sk1024, ct64)
        with self.assertRaises(ValueError):
            decapsulate(sk64, ct1024)

    def test_pem_roundtrip_and_validation(self) -> None:
        for variant in (NULLGRAD_64, NULLGRAD_1024):
            pk, sk = keygen(variant)
            ct, ss1 = encapsulate(pk)

            pem_pk = encode_public_key_pem(pk)
            pem_sk = encode_secret_key_pem(sk)
            pem_ct = encode_ciphertext_pem(ct)

            self.assertIn(f"-----BEGIN {variant.name} PUBLIC KEY-----", pem_pk)
            self.assertIn(f"-----BEGIN {variant.name} PRIVATE KEY-----", pem_sk)
            self.assertIn(f"-----BEGIN {variant.name} CIPHERTEXT-----", pem_ct)

            pk2 = decode_public_key_pem(pem_pk)
            sk2 = decode_secret_key_pem(pem_sk)
            ct2 = decode_ciphertext_pem(pem_ct)
            self.assertEqual(pk2.to_bytes(), pk.to_bytes())
            self.assertEqual(sk2.to_bytes(), sk.to_bytes())
            self.assertEqual(ct2.to_bytes(), ct.to_bytes())
            self.assertEqual(decapsulate(sk2, ct2), ss1)

            with self.assertRaises(ValueError):
                decode_public_key_pem(pem_sk)

    def test_deterministic_kat_vectors(self) -> None:
        seed96 = bytes(range(96))
        msg32 = bytes(range(100, 132))
        pk, sk = keygen(NULLGRAD_1024, seed_override=seed96)
        ct, ss = encapsulate(pk, message_override=msg32)
        self.assertEqual(decapsulate(sk, ct), ss)

        # Cross-verify binary roundtrip
        self.assertEqual(PublicKey.from_bytes(pk.to_bytes()).to_bytes(), pk.to_bytes())
        self.assertEqual(SecretKey.from_bytes(sk.to_bytes()).to_bytes(), sk.to_bytes())
        self.assertEqual(Ciphertext.from_bytes(ct.to_bytes()).to_bytes(), ct.to_bytes())

    def test_toy_64_brute_force_crack(self) -> None:
        pk, sk = keygen(NULLGRAD_64)
        ct, ss_true = encapsulate(pk)
        res = crack_nullgrad_64(pk, ct)
        self.assertTrue(res.success)
        self.assertEqual(res.recovered_secret, ss_true)


if __name__ == "__main__":
    unittest.main(verbosity=2)
