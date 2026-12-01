# NullGrad — Experimental Anti-AI & Post-Quantum Key Exchange Prototype

> **Research Disclaimer:** NullGrad is an experimental cryptographic research prototype. **Do not use in production.** See [SECURITY.md](SECURITY.md) — use **ML-KEM (FIPS 203)** and **Ed25519 / X25519** for production systems.

**NullGrad** is an asymmetric Key Encapsulation Mechanism (KEM) built on **Noisy Tropical Matrix Algebra** — combining the $(\min, +)$ tropical semiring, centered basis normalization, bounded Centered Binomial Distribution (CBD) LWE-style error injection, relative modular unwrapping $\bmod\ 4096$, and an IND-CCA2 Fujisaki-Okamoto (FO) transform.

Because tropical $\min$ operations route derivatives only along discrete winning paths, modular wrap-around creates sawtooth discontinuities, and bounded CBD noise masks active monomials, gradient-based and neural cryptanalysis stall at random-chance (~50%) accuracy — hence **NullGrad**.

---

## Architecture Overview

```text
                        ┌───────────────────────────────────────┐
                        │  Public Seed ρ (32 B) ──► SHAKE-256   │
                        │       Base Matrices M, N ∈ [0, B_M)   │
                        └───────────────┬───────────────────────┘
                                        │
              ┌─────────────────────────┴─────────────────────────┐
              ▼                                                   ▼
   Alice (KeyGen)                                       Bob (Encapsulate)
   ──────────────                                       ─────────────────
   p_A = s_A ⊙ ⊕ c_d ⊙ B_d(M)                           m ← {0,1}^(8·msg_bytes)
   q_A = ⊕ d_d ⊙ B_d(N)                                 (r, K_pre) = SHA3-512(m || H(pk))
   P_A = (p_A ⊗ q_A + E_A) mod Q                        P_B = (p_B ⊗ q_B + E_B) mod Q
   pk  = (ρ, P_A)  ───────────────────────────►         S_B = (p_B ⊗ Unwrap(P_A) ⊗ q_B + E'_B) mod Q
                                                        C_msg = Encode(m, S_B)
                   ◄───────────────────────────         ct = (P_B, C_msg)
   Alice (Decapsulate)                                  ss = SHA3-256(K_pre || H(ct))
   ───────────────────
   S_A = (p_A ⊗ Unwrap(P_B) ⊗ q_A) mod Q
   m'  = Decode(C_msg, S_A)   [||S_B - S_A||_∞ ≤ 3η]
   Re-encrypt m' → ct' ; constant-time check ct == ct'
   ss  = SHA3-256(K'_pre || H(ct))  [or implicit reject SHA3-256(z || H(ct))]
```

### Repository Layout

```text
├── core-py/
│   ├── nullgrad/
│   │   ├── algebra.py        # Tropical (min, +), basis normalization, mod wrap/unwrap, CBD noise
│   │   ├── kem.py            # KeyGen, Encapsulate, Decapsulate (NullGrad-64 & NullGrad-1024)
│   │   └── serialization.py  # RFC-7468-style PEM encoder/decoder
│   ├── redteam/
│   │   ├── brute_force.py    # Exhaustive solver cracking NullGrad-64 (4×4 toy) in < 0.05s
│   │   └── ai_attacker.py    # PyTorch MLP/Transformer & SoftMin GD (~50% accuracy on 32×32)
│   ├── bench/
│   │   └── benchmark.py      # Latency, key/ciphertext byte sizes, NIST-style entropy & chi-square
│   ├── tests/
│   │   └── test_nullgrad.py  # Unit/Pytest suite (100% agreement, FO tamper rejection, KATs)
│   └── pyproject.toml
├── web/                      # Next.js 15 + TypeScript + Tailwind CSS interactive workbench
│   └── src/
│       ├── lib/nullgrad.ts   # Pure TypeScript client-side implementation (bit-for-bit compatible)
│       └── components/       # KeyGenerator, MatrixHeatmap, CrackSimulator
├── docs/
│   └── MATH_SPEC.md          # Formal mathematical specification & proofs
└── SECURITY.md               # Research disclaimer & production alternatives
```

---

## Benchmarks & Cryptanalysis Summary

Measured on Python 3.14 + NumPy (`core-py/bench/benchmark.py`):

| Profile | Matrix | KeyGen | Encaps | Decaps | Public Key | Secret Key | Ciphertext |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`NullGrad-64`** (Toy) | $4 \times 4$ | `0.06 ms` | `0.07 ms` | `0.11 ms` | `60 B` | `136 B` | `52 B` |
| **`NullGrad-1024`** (Hardened) | $32 \times 32$ | `3.17 ms` | `4.78 ms` | `7.66 ms` | `1,572 B` | `1,674 B` | `3,076 B` |

### Statistical Randomness (`NullGrad-1024`, 64,000 shared-secret bits)

| Metric | Observed | Pass Threshold / Ideal |
| :--- | :---: | :---: |
| Bit Shannon Entropy | `1.000000` bits/bit | `1.000000` |
| Byte Shannon Entropy | `7.978650` bits/byte | `8.000000` |
| NIST Monobit $p$-value | `0.8433` | $\ge 0.01$ |
| NIST Runs Test $p$-value | `0.8870` | $\ge 0.01$ |
| Byte Chi-Square ($df = 255$) | `238.78` ($p = 0.7594$) | Uniform $\ge 0.01$ |

### Red-Team Attack Results

- **Brute-Force (`core-py/redteam/brute_force.py`)**: Cracks `NullGrad-64` ($28,561$ canonical polynomial pairs) in **~0.03s**, recovering the exact 32-byte shared secret. Infeasible on `NullGrad-1024` ($\sim 2^{180}$ canonical pairs).
- **AI / SoftMin Gradient Attacks (`core-py/redteam/ai_attacker.py`)**: Neural bit-prediction and SoftMin gradient descent on `NullGrad-1024` stall at **~50%** (coin-flip) accuracy.

---

## Quickstart

```bash
git clone https://github.com/motiram944/nullgrad-pqc.git
cd nullgrad-pqc
```

### 1. Python Reference Implementation (`core-py`)

```bash
cd core-py
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
# Optional for full PyTorch MLP & Transformer red-team run:
# pip install -e ".[redteam]"

# Run unit tests
PYTHONPATH=. python3 -m unittest discover -s tests -v
# Or with pytest:
pytest -v

# Run benchmarks & NIST-style randomness checks
PYTHONPATH=. python3 bench/benchmark.py

# Run red-team attacks
PYTHONPATH=. python3 redteam/brute_force.py
PYTHONPATH=. python3 redteam/ai_attacker.py --samples 300
```

### 2. Interactive Web Workbench (`web`)

```bash
cd web
npm install
npm run dev
# Open http://localhost:3000
```

---

## License

MIT License — provided strictly for cryptographic research and educational exploration.
