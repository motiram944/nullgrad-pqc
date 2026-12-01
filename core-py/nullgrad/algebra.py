"""
Tropical Semiring Algebra & Modular Reconciliation Primitives for NullGrad.

Implements operations over the (min, +) tropical semiring extended with
centered basis normalization, bounded Centered Binomial Distribution (CBD)
error injection, and exact relative modular unwrapping over Z_Q.
"""

from __future__ import annotations

import hashlib
import numpy as np
from numpy.typing import NDArray


IntMatrix = NDArray[np.int64]


def tropical_add(A: IntMatrix, B: IntMatrix) -> IntMatrix:
    """Elementwise tropical addition: (A (+) B)[i, j] = min(A[i, j], B[i, j])."""
    return np.minimum(A, B)


def tropical_mul(A: IntMatrix, B: IntMatrix) -> IntMatrix:
    """
    Tropical matrix multiplication over (min, +):
        (A (*) B)[i, j] = min_k (A[i, k] + B[k, j]).
    """
    return np.min(A[:, :, None] + B[None, :, :], axis=1)


def tropical_scalar_mul(scalar: int, A: IntMatrix) -> IntMatrix:
    """Tropical scalar action: (c (.) A)[i, j] = c + A[i, j]."""
    return A + int(scalar)


def mod_wrap(A: IntMatrix, q: int) -> IntMatrix:
    """Reduce matrix entries into canonical residues [0, q)."""
    return np.mod(A, q)


def mod_unwrap(P: IntMatrix, q: int) -> IntMatrix:
    """
    Unwrap a modular matrix P in Z_q^{n x n} relative to its anchor P[0, 0].

    When the underlying integer matrix Y satisfies spread(Y) < q / 2,
    all entries satisfy Y[i, j] - Y[0, 0] in (-q / 2, q / 2). The returned
    matrix U equals Y - k * q for a single integer k = floor(Y[0, 0] / q),
    so subsequent tropical multiplications preserve exact congruence mod q.
    """
    half_q = q // 2
    ref = int(P[0, 0])
    centered_diff = ((P - ref + half_q) % q) - half_q
    return centered_diff + ref


def compute_basis_powers(M: IntMatrix, deg: int) -> list[IntMatrix]:
    """
    Compute normalized tropical powers B_d = M^{(*) d} - min(M^{(*) d}) for d = 1..deg.

    Because subtracting a scalar constant from M^{(*) d} commutes with all
    tropical matrix multiplications, polynomials evaluated on {B_d} preserve
    exact commutativity p(M) (*) p'(M) = p'(M) (*) p(M) while keeping all
    powers in an overlapping dynamic range.
    """
    powers: list[IntMatrix] = []
    cur = M.astype(np.int64, copy=True)
    for d in range(deg):
        powers.append(cur - int(cur.min()))
        if d + 1 < deg:
            cur = tropical_mul(cur, M)
    return powers


def eval_tropical_poly(
    basis_powers: list[IntMatrix],
    coeffs: list[int] | NDArray[np.int64],
    shift: int = 0,
) -> IntMatrix:
    """
    Evaluate a tropical polynomial on precomputed normalized basis powers:
        p(M) = shift + min_{d=0..deg-1} (coeffs[d] + B_d).
    """
    if len(coeffs) != len(basis_powers):
        raise ValueError(
            f"Coefficient count {len(coeffs)} != basis degree {len(basis_powers)}"
        )
    acc = basis_powers[0] + int(coeffs[0])
    for d in range(1, len(coeffs)):
        term = basis_powers[d] + int(coeffs[d])
        acc = np.minimum(acc, term)
    if shift:
        acc = acc + int(shift)
    return acc


def derive_base_matrices(seed: bytes, n: int, base_bound: int) -> tuple[IntMatrix, IntMatrix]:
    """
    Deterministically expand a 32-byte public seed into base matrices M, N in [0, base_bound)^{n x n}
    using SHAKE-256. Assumes base_bound is a power of 2 for unbiased masking.
    """
    mask = base_bound - 1
    if base_bound & mask != 0:
        raise ValueError("base_bound must be a power of 2")
    total_entries = 2 * n * n
    digest = hashlib.shake_256(b"NULLGRAD-BASE-v1" + seed).digest(2 * total_entries)
    raw = np.frombuffer(digest, dtype="<u2").astype(np.int64) & mask
    M = raw[: n * n].reshape((n, n)).copy()
    N = raw[n * n :].reshape((n, n)).copy()
    return M, N


def _popcount_4bit(val: int) -> int:
    return bin(val & 0xF).count("1")


def sample_cbd_matrix(stream: bytes, n: int, eta: int) -> IntMatrix:
    """
    Sample an n x n matrix from Centered Binomial Distribution CBD_eta in [-eta, +eta].
    Supports eta=2 (4 bits per entry) and eta=4 (8 bits per entry).
    """
    count = n * n
    out = np.empty(count, dtype=np.int64)
    if eta == 4:
        if len(stream) < count:
            raise ValueError("Insufficient XOF bytes for CBD_4")
        for i in range(count):
            b = stream[i]
            out[i] = _popcount_4bit(b & 0xF) - _popcount_4bit(b >> 4)
    elif eta == 2:
        needed = (count + 1) // 2
        if len(stream) < needed:
            raise ValueError("Insufficient XOF bytes for CBD_2")
        for i in range(count):
            b = stream[i // 2]
            nibble = (b & 0xF) if (i % 2 == 0) else (b >> 4)
            a = (nibble & 1) + ((nibble >> 1) & 1)
            c = ((nibble >> 2) & 1) + ((nibble >> 3) & 1)
            out[i] = a - c
    else:
        raise ValueError(f"Unsupported CBD eta={eta}")
    return out.reshape((n, n))


def sample_party_secrets(
    coins: bytes,
    tag: bytes,
    deg: int,
    coeff_bound: int,
    n: int,
    noise_bound: int,
    q: int,
    extra_noise: bool = False,
) -> tuple[list[int], list[int], int, IntMatrix, IntMatrix | None]:
    """
    Deterministically sample secret tropical polynomial coefficients (c, d),
    secret modular shift, and bounded LWE noise matrix E (plus optional E_prime).
    """
    coeff_mask = coeff_bound - 1
    q_mask = q - 1
    noise_bytes = (n * n) if noise_bound == 4 else ((n * n + 1) // 2)
    total_len = 2 * deg + 2 + noise_bytes * (2 if extra_noise else 1)
    stream = hashlib.shake_256(b"NULLGRAD-SAMPLE-v1" + tag + coins).digest(total_len)

    pos = 0
    c = [int(stream[pos + i] & coeff_mask) for i in range(deg)]
    pos += deg
    d = [int(stream[pos + i] & coeff_mask) for i in range(deg)]
    pos += deg
    shift = int.from_bytes(stream[pos : pos + 2], "little") & q_mask
    pos += 2
    E = sample_cbd_matrix(stream[pos : pos + noise_bytes], n, noise_bound)
    pos += noise_bytes
    E_prime = (
        sample_cbd_matrix(stream[pos : pos + noise_bytes], n, noise_bound)
        if extra_noise
        else None
    )
    return c, d, shift, E, E_prime


def pack_12bit(mat: IntMatrix) -> bytes:
    """Pack an even-length matrix with entries in [0, 4096) into 12-bit packed bytes."""
    flat = mat.reshape(-1)
    if len(flat) % 2 != 0:
        raise ValueError("Matrix entry count must be even for 12-bit packing")
    out = bytearray((len(flat) * 3) // 2)
    j = 0
    for i in range(0, len(flat), 2):
        a = int(flat[i]) & 0xFFF
        b = int(flat[i + 1]) & 0xFFF
        out[j] = a & 0xFF
        out[j + 1] = ((a >> 8) & 0xF) | ((b & 0xF) << 4)
        out[j + 2] = (b >> 4) & 0xFF
        j += 3
    return bytes(out)


def unpack_12bit(data: bytes, n: int) -> IntMatrix:
    """Unpack 12-bit packed bytes into an n x n matrix."""
    expected = (n * n * 3) // 2
    if len(data) != expected:
        raise ValueError(f"Expected {expected} packed bytes for {n}x{n}, got {len(data)}")
    out = np.empty(n * n, dtype=np.int64)
    j = 0
    for i in range(0, n * n, 2):
        b0 = data[j]
        b1 = data[j + 1]
        b2 = data[j + 2]
        out[i] = b0 | ((b1 & 0xF) << 8)
        out[i + 1] = (b1 >> 4) | (b2 << 4)
        j += 3
    return out.reshape((n, n))
