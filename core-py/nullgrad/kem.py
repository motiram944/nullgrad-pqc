"""
NullGrad Key Encapsulation Mechanism (KEM).

Implements IND-CCA2 key encapsulation via Fujisaki-Okamoto (FO) transform
over noisy tropical matrix polynomials with bounded LWE-style CBD noise.

Two parameter sets are provided:
  - NULLGRAD_64:   4x4 toy profile (deliberately weak; crackable in seconds)
  - NULLGRAD_1024: 32x32 hardened research profile
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
import numpy as np

from .algebra import (
    IntMatrix,
    compute_basis_powers,
    derive_base_matrices,
    eval_tropical_poly,
    mod_unwrap,
    mod_wrap,
    pack_12bit,
    sample_party_secrets,
    tropical_mul,
    unpack_12bit,
)


@dataclass(frozen=True)
class Params:
    name: str
    param_id: int
    n: int
    q: int
    deg: int
    base_bound: int
    coeff_bound: int
    noise_bound: int
    msg_bytes: int

    @property
    def packed_matrix_bytes(self) -> int:
        return (self.n * self.n * 3) // 2


NULLGRAD_64 = Params(
    name="NULLGRAD-64",
    param_id=1,
    n=4,
    q=4096,
    deg=3,
    base_bound=128,
    coeff_bound=8,
    noise_bound=2,
    msg_bytes=8,
)

NULLGRAD_1024 = Params(
    name="NULLGRAD-1024",
    param_id=2,
    n=32,
    q=4096,
    deg=16,
    base_bound=512,
    coeff_bound=64,
    noise_bound=4,
    msg_bytes=32,
)

PARAM_REGISTRY: dict[str | int, Params] = {
    "NULLGRAD-64": NULLGRAD_64,
    "NullGrad-64": NULLGRAD_64,
    "64": NULLGRAD_64,
    1: NULLGRAD_64,
    "NULLGRAD-1024": NULLGRAD_1024,
    "NullGrad-1024": NULLGRAD_1024,
    "1024": NULLGRAD_1024,
    2: NULLGRAD_1024,
}


def get_params(variant: str | int | Params = "NULLGRAD-1024") -> Params:
    """Resolve a NullGrad parameter set by name, bit-size, or id."""
    if isinstance(variant, Params):
        return variant
    if variant in PARAM_REGISTRY:
        return PARAM_REGISTRY[variant]
    if isinstance(variant, str):
        upper = variant.upper()
        if upper in PARAM_REGISTRY:
            return PARAM_REGISTRY[upper]
    raise ValueError(f"Unknown NullGrad parameter set: {variant!r}")


@dataclass(frozen=True)
class PublicKey:
    params: Params
    seed: bytes
    p_a: IntMatrix

    def to_bytes(self) -> bytes:
        header = b"NG1" + bytes([self.params.param_id])
        return header + self.seed + pack_12bit(self.p_a)

    @classmethod
    def from_bytes(cls, data: bytes) -> PublicKey:
        if len(data) < 36 or data[:3] != b"NG1":
            raise ValueError("Invalid NullGrad public key header")
        params = get_params(data[3])
        expected_len = 4 + 32 + params.packed_matrix_bytes
        if len(data) != expected_len:
            raise ValueError(
                f"Expected {expected_len} bytes for {params.name} public key, got {len(data)}"
            )
        seed = data[4:36]
        p_a = unpack_12bit(data[36:], params.n)
        return cls(params=params, seed=seed, p_a=p_a)


@dataclass(frozen=True)
class SecretKey:
    params: Params
    c_a: list[int]
    d_a: list[int]
    shift_a: int
    z: bytes
    pk_hash: bytes
    pk: PublicKey

    def to_bytes(self) -> bytes:
        header = b"NS1" + bytes([self.params.param_id])
        return (
            header
            + bytes(self.c_a)
            + bytes(self.d_a)
            + int(self.shift_a).to_bytes(2, "little")
            + self.z
            + self.pk_hash
            + self.pk.to_bytes()
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> SecretKey:
        if len(data) < 70 or data[:3] != b"NS1":
            raise ValueError("Invalid NullGrad secret key header")
        params = get_params(data[3])
        deg = params.deg
        pk_len = 4 + 32 + params.packed_matrix_bytes
        expected_len = 4 + 2 * deg + 2 + 32 + 32 + pk_len
        if len(data) != expected_len:
            raise ValueError(
                f"Expected {expected_len} bytes for {params.name} secret key, got {len(data)}"
            )
        pos = 4
        c_a = list(data[pos : pos + deg])
        pos += deg
        d_a = list(data[pos : pos + deg])
        pos += deg
        shift_a = int.from_bytes(data[pos : pos + 2], "little")
        pos += 2
        z = data[pos : pos + 32]
        pos += 32
        pk_hash = data[pos : pos + 32]
        pos += 32
        pk = PublicKey.from_bytes(data[pos:])
        return cls(
            params=params,
            c_a=c_a,
            d_a=d_a,
            shift_a=shift_a,
            z=z,
            pk_hash=pk_hash,
            pk=pk,
        )


@dataclass(frozen=True)
class Ciphertext:
    params: Params
    p_b: IntMatrix
    c_msg: IntMatrix

    def to_bytes(self) -> bytes:
        header = b"NC1" + bytes([self.params.param_id])
        return header + pack_12bit(self.p_b) + pack_12bit(self.c_msg)

    @classmethod
    def from_bytes(cls, data: bytes) -> Ciphertext:
        if len(data) < 4 or data[:3] != b"NC1":
            raise ValueError("Invalid NullGrad ciphertext header")
        params = get_params(data[3])
        mat_bytes = params.packed_matrix_bytes
        expected_len = 4 + 2 * mat_bytes
        if len(data) != expected_len:
            raise ValueError(
                f"Expected {expected_len} bytes for {params.name} ciphertext, got {len(data)}"
            )
        p_b = unpack_12bit(data[4 : 4 + mat_bytes], params.n)
        c_msg = unpack_12bit(data[4 + mat_bytes :], params.n)
        return cls(params=params, p_b=p_b, c_msg=c_msg)


def _encode_message(m: bytes, s_b: IntMatrix, params: Params) -> IntMatrix:
    """Encode plaintext message m into noisy matrix s_b mod q."""
    if len(m) != params.msg_bytes:
        raise ValueError(f"Message must be {params.msg_bytes} bytes, got {len(m)}")
    flat_s = s_b.reshape(-1)
    out = np.empty(params.n * params.n, dtype=np.int64)
    q = params.q
    if params.param_id == 1:
        # 16 entries x 4 bits/entry = 64 bits (step = 4096 // 16 = 256)
        step = q // 16
        for i in range(16):
            nib = (m[i // 2] >> (4 * (i % 2))) & 0xF
            out[i] = (int(flat_s[i]) + nib * step) % q
    else:
        # 256 bits x 4x repetition across 1024 entries (step = 4096 // 2 = 2048)
        half_q = q // 2
        for b in range(256):
            bit = (m[b // 8] >> (b % 8)) & 1
            offset = bit * half_q
            for rep in range(4):
                idx = b + 256 * rep
                out[idx] = (int(flat_s[idx]) + offset) % q
    return out.reshape((params.n, params.n))


def _decode_message(c_msg: IntMatrix, s_a: IntMatrix, params: Params) -> bytes:
    """Decode plaintext message m from c_msg and Alice's shared matrix s_a."""
    flat_c = c_msg.reshape(-1)
    flat_s = s_a.reshape(-1)
    q = params.q
    if params.param_id == 1:
        step = q // 16
        half_step = step // 2
        buf = bytearray(8)
        for i in range(16):
            diff = (int(flat_c[i]) - int(flat_s[i])) % q
            nib = ((diff + half_step) // step) % 16
            if i % 2 == 0:
                buf[i // 2] |= nib
            else:
                buf[i // 2] |= nib << 4
        return bytes(buf)
    else:
        half_q = q // 2
        buf = bytearray(32)
        for b in range(256):
            dist_to_0 = 0
            dist_to_1 = 0
            for rep in range(4):
                idx = b + 256 * rep
                d = (int(flat_c[idx]) - int(flat_s[idx])) % q
                dist_to_0 += min(d, q - d)
                dist_to_1 += abs(d - half_q)
            if dist_to_1 < dist_to_0:
                buf[b // 8] |= 1 << (b % 8)
        return bytes(buf)


def keygen(
    variant: str | int | Params = "NULLGRAD-1024",
    seed_override: bytes | None = None,
) -> tuple[PublicKey, SecretKey]:
    """
    Generate a NullGrad (PublicKey, SecretKey) pair.

    If seed_override (96 bytes: 32 public seed + 32 keygen coins + 32 FO z)
    is provided, key generation is fully deterministic (useful for test vectors).
    """
    params = get_params(variant)
    if seed_override is not None:
        if len(seed_override) != 96:
            raise ValueError("seed_override must be 96 bytes")
        pub_seed = seed_override[:32]
        coins = seed_override[32:64]
        z = seed_override[64:96]
    else:
        pub_seed = secrets.token_bytes(32)
        coins = secrets.token_bytes(32)
        z = secrets.token_bytes(32)

    M, N = derive_base_matrices(pub_seed, params.n, params.base_bound)
    bm = compute_basis_powers(M, params.deg)
    bn = compute_basis_powers(N, params.deg)

    c_a, d_a, shift_a, e_a, _ = sample_party_secrets(
        coins=coins,
        tag=b"KEYGEN",
        deg=params.deg,
        coeff_bound=params.coeff_bound,
        n=params.n,
        noise_bound=params.noise_bound,
        q=params.q,
        extra_noise=False,
    )

    p_a_poly = eval_tropical_poly(bm, c_a, shift=shift_a)
    q_a_poly = eval_tropical_poly(bn, d_a, shift=0)
    x_a = tropical_mul(p_a_poly, q_a_poly)
    p_a = mod_wrap(x_a + e_a, params.q)

    pk = PublicKey(params=params, seed=pub_seed, p_a=p_a)
    pk_hash = hashlib.sha3_256(pk.to_bytes()).digest()
    sk = SecretKey(
        params=params,
        c_a=c_a,
        d_a=d_a,
        shift_a=shift_a,
        z=z,
        pk_hash=pk_hash,
        pk=pk,
    )
    return pk, sk


def _encapsulate_deterministic(
    pk: PublicKey, m: bytes, coins: bytes
) -> tuple[Ciphertext, IntMatrix]:
    params = pk.params
    M, N = derive_base_matrices(pk.seed, params.n, params.base_bound)
    bm = compute_basis_powers(M, params.deg)
    bn = compute_basis_powers(N, params.deg)

    c_b, d_b, shift_b, e_b, e_b_prime = sample_party_secrets(
        coins=coins,
        tag=b"ENCAPS",
        deg=params.deg,
        coeff_bound=params.coeff_bound,
        n=params.n,
        noise_bound=params.noise_bound,
        q=params.q,
        extra_noise=True,
    )
    assert e_b_prime is not None

    p_b_poly = eval_tropical_poly(bm, c_b, shift=shift_b)
    q_b_poly = eval_tropical_poly(bn, d_b, shift=0)
    x_b = tropical_mul(p_b_poly, q_b_poly)
    p_b = mod_wrap(x_b + e_b, params.q)

    u_pa = mod_unwrap(pk.p_a, params.q)
    s_b = mod_wrap(tropical_mul(tropical_mul(p_b_poly, u_pa), q_b_poly) + e_b_prime, params.q)
    c_msg = _encode_message(m, s_b, params)
    return Ciphertext(params=params, p_b=p_b, c_msg=c_msg), s_b


def encapsulate(
    pk: PublicKey, message_override: bytes | None = None
) -> tuple[Ciphertext, bytes]:
    """
    Encapsulate a fresh shared secret under public key pk using the FO transform.

    Returns (ciphertext, shared_secret_32_bytes).
    """
    params = pk.params
    if message_override is not None:
        if len(message_override) != params.msg_bytes:
            raise ValueError(f"message_override must be {params.msg_bytes} bytes")
        m = message_override
    else:
        m = secrets.token_bytes(params.msg_bytes)

    pk_hash = hashlib.sha3_256(pk.to_bytes()).digest()
    g = hashlib.sha3_512(m + pk_hash).digest()
    coins = g[:32]
    k_pre = g[32:]

    ct, _ = _encapsulate_deterministic(pk, m, coins)
    ct_hash = hashlib.sha3_256(ct.to_bytes()).digest()
    ss = hashlib.sha3_256(k_pre + ct_hash).digest()
    return ct, ss


def decapsulate(sk: SecretKey, ct: Ciphertext) -> bytes:
    """
    Decapsulate ciphertext ct using secret key sk with constant-time FO verification.

    If ct fails re-encryption verification (tampered ciphertext), returns a
    pseudorandom implicit-rejection key derived from sk.z and H(ct).
    """
    params = sk.params
    if ct.params.param_id != params.param_id:
        raise ValueError(
            f"Parameter mismatch: sk is {params.name}, ct is {ct.params.name}"
        )

    M, N = derive_base_matrices(sk.pk.seed, params.n, params.base_bound)
    bm = compute_basis_powers(M, params.deg)
    bn = compute_basis_powers(N, params.deg)

    p_a_poly = eval_tropical_poly(bm, sk.c_a, shift=sk.shift_a)
    q_a_poly = eval_tropical_poly(bn, sk.d_a, shift=0)

    u_pb = mod_unwrap(ct.p_b, params.q)
    s_a = mod_wrap(tropical_mul(tropical_mul(p_a_poly, u_pb), q_a_poly), params.q)
    m_prime = _decode_message(ct.c_msg, s_a, params)

    g_prime = hashlib.sha3_512(m_prime + sk.pk_hash).digest()
    coins_prime = g_prime[:32]
    k_pre_prime = g_prime[32:]

    ct_prime, _ = _encapsulate_deterministic(sk.pk, m_prime, coins_prime)

    ct_bytes = ct.to_bytes()
    ct_prime_bytes = ct_prime.to_bytes()
    ct_hash = hashlib.sha3_256(ct_bytes).digest()

    if hmac.compare_digest(ct_bytes, ct_prime_bytes):
        return hashlib.sha3_256(k_pre_prime + ct_hash).digest()
    return hashlib.sha3_256(sk.z + ct_hash).digest()
