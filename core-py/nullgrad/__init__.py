"""
NullGrad: Experimental Anti-AI & Post-Quantum Key Encapsulation Mechanism
built on Noisy Tropical Matrix Algebra.
"""

from .algebra import (
    compute_basis_powers,
    derive_base_matrices,
    eval_tropical_poly,
    mod_unwrap,
    mod_wrap,
    tropical_add,
    tropical_mul,
    tropical_scalar_mul,
)
from .kem import (
    NULLGRAD_64,
    NULLGRAD_1024,
    Ciphertext,
    Params,
    PublicKey,
    SecretKey,
    decapsulate,
    encapsulate,
    get_params,
    keygen,
)
from .serialization import (
    decode_ciphertext_pem,
    decode_public_key_pem,
    decode_secret_key_pem,
    encode_ciphertext_pem,
    encode_public_key_pem,
    encode_secret_key_pem,
)

__all__ = [
    "NULLGRAD_64",
    "NULLGRAD_1024",
    "Params",
    "PublicKey",
    "SecretKey",
    "Ciphertext",
    "get_params",
    "keygen",
    "encapsulate",
    "decapsulate",
    "tropical_add",
    "tropical_mul",
    "tropical_scalar_mul",
    "mod_wrap",
    "mod_unwrap",
    "compute_basis_powers",
    "eval_tropical_poly",
    "derive_base_matrices",
    "encode_public_key_pem",
    "decode_public_key_pem",
    "encode_secret_key_pem",
    "decode_secret_key_pem",
    "encode_ciphertext_pem",
    "decode_ciphertext_pem",
]
