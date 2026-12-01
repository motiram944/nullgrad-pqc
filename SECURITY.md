# Security Policy & Experimental Research Disclaimer

## ⚠️ DO NOT USE IN PRODUCTION

**NullGrad** (`NullGrad-64` and `NullGrad-1024`) is an **experimental academic & cryptographic research prototype** exploring noisy tropical $(\min, +)$ matrix algebra and gradient-resistant key encapsulation.

- **Not Standardized:** NullGrad has **not** been evaluated by NIST, IETF, or any formal cryptographic standardization body.
- **No Formal Worst-Case Security Proof:** Unlike lattice-based primitives (ML-KEM / Kyber) or code-based KEMs, noisy two-sided tropical matrix polynomials with bounded error lack a proven worst-case-to-average-case reduction and may be vulnerable to future algebraic, mixed-integer linear programming (MILP), or quantum attacks.
- **`NullGrad-64` is Intentionally Broken:** The $4 \times 4$ `NullGrad-64` parameter set is a toy educational profile whose canonical keyspace ($28,561$ pairs) is cracked in under 0.1 seconds by `core-py/redteam/brute_force.py`.
- **No Side-Channel Hardening:** The Python and TypeScript implementations are reference prototypes and do not provide hardware-level constant-time guarantees against cache-timing, power, or EM side-channel attacks.

---

## Recommended Production Alternatives

For production post-quantum or classical key exchange and signatures, use vetted standards:

| Use Case | Recommended Standard |
| :--- | :--- |
| Post-Quantum Key Encapsulation | **ML-KEM** (FIPS 203 / Kyber-768 or Kyber-1024) |
| Post-Quantum Digital Signatures | **ML-DSA** (FIPS 204 / Dilithium) or **SLH-DSA** (FIPS 205) |
| Classical Key Exchange | **X25519** (RFC 7748) — or hybrid **X25519MLKEM768** |
| Classical Signatures | **Ed25519** (RFC 8032) |

---

## Reporting Cryptanalysis & Vulnerabilities

We enthusiastically welcome cryptanalytic breaks, improved algebraic/MILP/quantum attacks, and implementation bug reports! If you discover an attack against `NullGrad-1024`, please open an issue or pull request documenting the attack complexity and reproduction script in `core-py/redteam/`.
