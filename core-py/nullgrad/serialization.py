"""
PEM Serialization & Deserialization for NullGrad Keys and Ciphertexts.

Supports standard RFC-7468-style PEM armor:
    -----BEGIN NULLGRAD-1024 PUBLIC KEY-----
    ...
    -----END NULLGRAD-1024 PUBLIC KEY-----
"""

from __future__ import annotations

import base64
import re

from .kem import Ciphertext, PublicKey, SecretKey


_PEM_RE = re.compile(
    r"-----BEGIN (?P<label>[A-Z0-9 -]+)-----\s*(?P<body>[A-Za-z0-9+/=\s]+?)\s*-----END (?P=label)-----",
    re.MULTILINE,
)


def _wrap_pem(label: str, raw: bytes) -> str:
    b64 = base64.b64encode(raw).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def _unwrap_pem(pem_text: str, expected_suffix: str) -> tuple[str, bytes]:
    match = _PEM_RE.search(pem_text.strip())
    if not match:
        raise ValueError("Invalid PEM armor format")
    label = match.group("label").strip()
    if not label.startswith("NULLGRAD-") or not label.endswith(expected_suffix):
        raise ValueError(f"Unexpected PEM label {label!r}, expected NULLGRAD-* {expected_suffix}")
    body = "".join(match.group("body").split())
    try:
        raw = base64.b64decode(body, validate=True)
    except Exception as exc:
        raise ValueError("Invalid base64 payload in PEM") from exc
    return label, raw


def encode_public_key_pem(pk: PublicKey) -> str:
    """Serialize a NullGrad PublicKey to PEM format."""
    return _wrap_pem(f"{pk.params.name} PUBLIC KEY", pk.to_bytes())


def decode_public_key_pem(pem_text: str) -> PublicKey:
    """Deserialize a NullGrad PublicKey from PEM format."""
    label, raw = _unwrap_pem(pem_text, "PUBLIC KEY")
    pk = PublicKey.from_bytes(raw)
    expected_label = f"{pk.params.name} PUBLIC KEY"
    if label != expected_label:
        raise ValueError(f"PEM label {label!r} mismatches payload {expected_label!r}")
    return pk


def encode_secret_key_pem(sk: SecretKey) -> str:
    """Serialize a NullGrad SecretKey to PEM format."""
    return _wrap_pem(f"{sk.params.name} PRIVATE KEY", sk.to_bytes())


def decode_secret_key_pem(pem_text: str) -> SecretKey:
    """Deserialize a NullGrad SecretKey from PEM format."""
    label, raw = _unwrap_pem(pem_text, "PRIVATE KEY")
    sk = SecretKey.from_bytes(raw)
    expected_label = f"{sk.params.name} PRIVATE KEY"
    if label != expected_label:
        raise ValueError(f"PEM label {label!r} mismatches payload {expected_label!r}")
    return sk


def encode_ciphertext_pem(ct: Ciphertext) -> str:
    """Serialize a NullGrad Ciphertext to PEM format."""
    return _wrap_pem(f"{ct.params.name} CIPHERTEXT", ct.to_bytes())


def decode_ciphertext_pem(pem_text: str) -> Ciphertext:
    """Deserialize a NullGrad Ciphertext from PEM format."""
    label, raw = _unwrap_pem(pem_text, "CIPHERTEXT")
    ct = Ciphertext.from_bytes(raw)
    expected_label = f"{ct.params.name} CIPHERTEXT"
    if label != expected_label:
        raise ValueError(f"PEM label {label!r} mismatches payload {expected_label!r}")
    return ct
