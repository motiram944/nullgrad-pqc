"""
Red-Team Brute-Force Solver for NullGrad-64 (4x4 Toy Profile).

Demonstrates why NullGrad-64 is strictly educational/insecure:
by canonicalizing secret tropical polynomials modulo global shift
(min(c) = 0, min(d) = 0), the effective search space shrinks to
(8^3 - 7^3)^2 = 169^2 = 28,561 candidate matrix pairs, which a
vectorized NumPy solver exhaustively checks in under a second to
recover the exact encapsulated message m and shared secret ss.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
import numpy as np

from nullgrad.algebra import (
    compute_basis_powers,
    derive_base_matrices,
    eval_tropical_poly,
    mod_unwrap,
    mod_wrap,
    tropical_mul,
)
from nullgrad.kem import (
    Ciphertext,
    PublicKey,
    _decode_message,
    _encapsulate_deterministic,
    decapsulate,
    encapsulate,
    keygen,
)


@dataclass(frozen=True)
class CrackResult:
    success: bool
    elapsed_seconds: float
    candidates_tested: int
    surviving_candidates: int
    recovered_secret: bytes | None
    recovered_c: tuple[int, ...] | None
    recovered_d: tuple[int, ...] | None


def _canonical_coeff_tuples(deg: int, coeff_bound: int) -> list[tuple[int, ...]]:
    """Enumerate all coefficient tuples in [0, coeff_bound)^deg with min == 0."""
    tuples: list[tuple[int, ...]] = []
    # Recursive or nested product
    def rec(idx: int, cur: list[int], has_zero: bool) -> None:
        if idx == deg:
            if has_zero:
                tuples.append(tuple(cur))
            return
        for val in range(coeff_bound):
            cur.append(val)
            rec(idx + 1, cur, has_zero or (val == 0))
            cur.pop()

    rec(0, [], False)
    return tuples


def crack_nullgrad_64(pk: PublicKey, ct: Ciphertext) -> CrackResult:
    """
    Exhaustively recover the shared secret from a NullGrad-64 (pk, ct) pair
    without access to the secret key.
    """
    params = pk.params
    if params.param_id != 1:
        raise ValueError(
            f"Brute-force solver only targets NullGrad-64 (got {params.name}; "
            f"NullGrad-1024 space is ~2^180 and computationally infeasible)."
        )

    t0 = time.perf_counter()
    q = params.q
    M, N = derive_base_matrices(pk.seed, params.n, params.base_bound)
    bm = compute_basis_powers(M, params.deg)
    bn = compute_basis_powers(N, params.deg)

    u_pa = mod_unwrap(pk.p_a, q)
    rel_pa = u_pa - u_pa[0, 0]
    u_pb = mod_unwrap(ct.p_b, q)
    ct_bytes = ct.to_bytes()
    pk_hash = hashlib.sha3_256(pk.to_bytes()).digest()

    coeff_tuples = _canonical_coeff_tuples(params.deg, params.coeff_bound)
    p_cands = np.stack([eval_tropical_poly(bm, c) for c in coeff_tuples], axis=0)  # (K, 4, 4)
    q_cands = np.stack([eval_tropical_poly(bn, d) for d in coeff_tuples], axis=0)  # (K, 4, 4)
    num_k = len(coeff_tuples)

    # Vectorized batched tropical product across all K x K pairs:
    # X[a, b, i, j] = min_r (p_cands[a, i, r] + q_cands[b, r, j])
    # Memory: 169 * 169 * 4 * 4 * 4 * 8 bytes ~ 14.6 MB (instant in NumPy).
    X_all = np.min(
        p_cands[:, None, :, :, None] + q_cands[None, :, None, :, :],
        axis=3,
    )  # (K, K, 4, 4)

    rel_X = X_all - X_all[:, :, 0:1, 0:1]
    err = np.max(np.abs(rel_X - rel_pa[None, None, :, :]), axis=(2, 3))
    matches = np.argwhere(err <= 2 * params.noise_bound)

    for a_idx, b_idx in matches:
        p_cand = p_cands[a_idx]
        q_cand = q_cands[b_idx]
        x_cand = X_all[a_idx, b_idx]

        # Recover global modular shift up to +/- noise_bound via centered difference
        diff_mod = (pk.p_a - x_cand + q // 2) % q - q // 2
        # Account for potential +/- q//2 wrap relative to entry [0, 0]
        base_diff = int(pk.p_a[0, 0] - x_cand[0, 0]) % q
        centered = (pk.p_a - x_cand - base_diff + q // 2) % q - q // 2
        shift_est = (base_diff + int(np.round(np.mean(centered)))) % q

        s_est = mod_wrap(
            tropical_mul(tropical_mul(p_cand + shift_est, u_pb), q_cand),
            q,
        )
        m_cand = _decode_message(ct.c_msg, s_est, params)
        g_cand = hashlib.sha3_512(m_cand + pk_hash).digest()
        ct_check, _ = _encapsulate_deterministic(pk, m_cand, g_cand[:32])
        if ct_check.to_bytes() == ct_bytes:
            ct_hash = hashlib.sha3_256(ct_bytes).digest()
            ss = hashlib.sha3_256(g_cand[32:] + ct_hash).digest()
            elapsed = time.perf_counter() - t0
            return CrackResult(
                success=True,
                elapsed_seconds=elapsed,
                candidates_tested=num_k * num_k,
                surviving_candidates=len(matches),
                recovered_secret=ss,
                recovered_c=coeff_tuples[a_idx],
                recovered_d=coeff_tuples[b_idx],
            )

    elapsed = time.perf_counter() - t0
    return CrackResult(
        success=False,
        elapsed_seconds=elapsed,
        candidates_tested=num_k * num_k,
        surviving_candidates=len(matches),
        recovered_secret=None,
        recovered_c=None,
        recovered_d=None,
    )


def main() -> None:
    print("=== NullGrad-64 Red-Team Brute-Force Solver ===")
    pk, sk = keygen("NULLGRAD-64")
    ct, ss_true = encapsulate(pk)
    ss_dec = decapsulate(sk, ct)
    assert ss_true == ss_dec

    res = crack_nullgrad_64(pk, ct)
    print(f"Candidates tested    : {res.candidates_tested:,}")
    print(f"Noise-consistent hits: {res.surviving_candidates}")
    print(f"Elapsed time         : {res.elapsed_seconds:.4f}s")
    print(f"Crack success        : {res.success}")
    print(f"True secret (hex)    : {ss_true.hex()}")
    print(f"Cracked secret (hex) : {res.recovered_secret.hex() if res.recovered_secret else None}")
    assert res.success and res.recovered_secret == ss_true
    print("VERDICT: NullGrad-64 broken completely (as expected for 4x4 toy parameters).")


if __name__ == "__main__":
    main()
