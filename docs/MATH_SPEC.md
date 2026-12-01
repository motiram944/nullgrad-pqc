# NullGrad Mathematical Specification (v0.1-experimental)

> **Status:** Experimental Research Prototype — NOT standardized, NOT vetted for production cryptography.

---

## 1. Algebraic Preliminaries: The Tropical $(\min, +)$ Semiring

Let $\mathbb{T} = (\mathbb{Z} \cup \{+\infty\}, \oplus, \otimes)$ denote the tropical min-plus semiring over integers, where:

- **Tropical Addition:** $a \oplus b := \min(a, b)$, with additive identity $+\infty$.
- **Tropical Multiplication:** $a \otimes b := a + b$, with multiplicative identity $0$.
- **Scalar Action:** For $c \in \mathbb{Z}$ and matrix $A \in \mathbb{Z}^{n \times n}$, $(c \odot A)_{ij} := c + A_{ij}$.

For $n \times n$ matrices $A, B \in \mathbb{Z}^{n \times n}$, tropical matrix multiplication is defined as:

$$(A \otimes B)_{ij} = \min_{0 \le k < n} \left(A_{ik} + B_{kj}\right).$$

Tropical matrix multiplication is associative and distributes over $\oplus$, and scalar addition commutes with matrix multiplication:

$$(c \odot A) \otimes B = A \otimes (c \odot B) = c \odot (A \otimes B).$$

### Normalized Tropical Matrix Polynomials

Given a public base matrix $M \in [0, B_M)^{n \times n}$ and degree $D$, we define the **normalized tropical basis powers** for $d \in \{1, \dots, D\}$:

$$B_d(M) := M^{\otimes d} - \min_{i,j} \left(M^{\otimes d}\right)_{ij}.$$

Because subtracting a scalar constant $\alpha_d = \min(M^{\otimes d})$ from $M^{\otimes d}$ commutes with $\otimes$, any two tropical polynomials evaluated over $\{B_d(M)\}$ commute:

$$p_1(M) \otimes p_2(M) = p_2(M) \otimes p_1(M), \quad \text{where } p(M) := s \odot \bigoplus_{d=1}^{D} \left(c_d \odot B_d(M)\right).$$

Normalizing each power $B_d(M)$ by its minimum entry ensures all $D$ basis terms share an overlapping dynamic range near $[0, \sim 200]$ rather than drifting linearly to $+\infty$ with $d$, guaranteeing that multiple degrees actively compete inside $\min$.

---

## 2. Parameter Sets

| Parameter | Symbol | `NullGrad-64` (Toy) | `NullGrad-1024` (Hardened) |
| :--- | :---: | :---: | :---: |
| Matrix dimension | $n$ | $4$ ($4 \times 4 = 16$ entries) | $32$ ($32 \times 32 = 1024$ entries) |
| Ciphertext modulus | $Q$ | $4096$ ($2^{12}$) | $4096$ ($2^{12}$) |
| Polynomial degree | $D$ | $3$ | $16$ |
| Base matrix bound | $B_M$ | $128$ ($M, N \in [0, 127]$) | $512$ ($M, N \in [0, 511]$) |
| Secret coeff bound | $B_c$ | $8$ ($c_d, d_d \in [0, 7]$) | $64$ ($c_d, d_d \in [0, 63]$) |
| CBD noise parameter | $\eta$ | $2$ ($E \in [-2, +2]^{4 \times 4}$) | $4$ ($E \in [-4, +4]^{32 \times 32}$) |
| Plaintext message | $|m|$ | $64$ bits ($8$ bytes, $4$ bits/entry) | $256$ bits ($32$ bytes, $4\times$ rep) |
| Public key size | $\|\mathrm{pk}\|$ | $60$ bytes | $1,572$ bytes |
| Ciphertext size | $\|\mathrm{ct}\|$ | $52$ bytes | $3,076$ bytes |

---

## 3. Trapdoor Definition & Relative Modular Unwrapping

### Trapdoor Structure

1. **Public Base Matrices:** Expand a 32-byte seed $\rho \in \{0,1\}^{256}$ via $\mathrm{SHAKE\text{-}256}$ into $M, N \in [0, B_M)^{n \times n}$ (note $M$ and $N$ need **not** commute).
2. **Alice's Secret:** Sample tropical polynomial coefficients $\mathbf{c}_A, \mathbf{d}_A \in [0, B_c)^D$, modular shift $s_A \in [0, Q)$, and bounded noise $E_A \leftarrow \mathrm{CBD}_\eta^{n \times n}$.
3. **One-Way Public Map:**
   $$p_A = p_{\mathbf{c}_A, s_A}(M), \qquad q_A = q_{\mathbf{d}_A, 0}(N), \qquad X_A = p_A \otimes q_A,$$
   $$P_A = (X_A + E_A) \bmod Q.$$
   The public key is $\mathrm{pk} = (\rho, P_A)$.

### Why Relative Unwrapping Preserves Exact Congruence Mod $Q$

Direct modular reduction inside $\otimes$ breaks tropical distributivity. Instead, NullGrad constrains the **spread** $\mathrm{spread}(Y) := \max(Y) - \min(Y)$ of $Y_A = X_A + E_A$ while letting the global offset $s_A \in [0, Q)$ wrap entries across $Q$:

**Lemma 1 (Spread Bound).**
For $B_d(M) \in [0, B_M - 1]$ and $c_d \in [0, B_c - 1]$, $\mathrm{spread}(p_A) \le (B_M - 1) + (D\text{-dep}) \le B_M + B_c$. Since $\mathrm{spread}(A \otimes B) \le \mathrm{spread}(A) + \mathrm{spread}(B)$, we have:
- `NullGrad-64`: $\mathrm{spread}(Y_A) \le 2(128 + 8) + 4 = 276 \ll Q/2 = 2048$.
- `NullGrad-1024`: $\mathrm{spread}(Y_A) \le 2(512 + 64) + 8 = 1160 < Q/2 = 2048$ (empirically $\sim 166$).

**Theorem 1 (Exact Unwrapping).**
Define the relative unwrap operator anchored at entry $(0, 0)$:
$$\mathrm{Unwrap}_Q(P)_{ij} := P_{00} + \left(\left(P_{ij} - P_{00} + \frac{Q}{2}\right) \bmod Q\right) - \frac{Q}{2}.$$
Whenever $\mathrm{spread}(Y) < Q/2$, every difference $Y_{ij} - Y_{00} \in (-Q/2, Q/2)$, so $\mathrm{Unwrap}_Q(Y \bmod Q) = Y - kQ$ for the exact integer $k = \lfloor Y_{00} / Q \rfloor$. Consequently, for any $p_B, q_B$:
$$\left(p_B \otimes \mathrm{Unwrap}_Q(P_A) \otimes q_B\right) \bmod Q \equiv \left(p_B \otimes (X_A + E_A) \otimes q_B\right) \bmod Q.$$

---

## 4. LWE-Style Error Non-Amplification & Decryption Margin

Unlike standard ring/matrix LWE where matrix multiplication amplifies noise proportional to $\sqrt{n} \cdot \|\mathbf{s}\|_2$, tropical $(\min, +)$ multiplication **never amplifies $\ell_\infty$ noise**:

**Theorem 2 (Tropical Error Stability).**
For any matrices $A, B \in \mathbb{Z}^{n \times n}$, $X \in \mathbb{Z}^{n \times n}$, and perturbation $\|E\|_\infty \le \eta$:
$$\left\| A \otimes (X + E) \otimes B - A \otimes X \otimes B \right\|_\infty \le \eta.$$

*Proof.* For each $(i, j)$ and every $(u, v)$:
$$(A_{iu} + X_{uv} + B_{vj}) - \eta \le A_{iu} + X_{uv} + E_{uv} + B_{vj} \le (A_{iu} + X_{uv} + B_{vj}) + \eta.$$
Taking $\min_{u,v}$ over all pairs preserves both inequalities. $\square$

During encapsulation, Bob computes $S_B = (p_B \otimes \mathrm{Unwrap}_Q(P_A) \otimes q_B + E'_B) \bmod Q$ with $\|E_A\|_\infty, \|E_B\|_\infty, \|E'_B\|_\infty \le \eta$. Alice computes $S_A = (p_A \otimes \mathrm{Unwrap}_Q(P_B) \otimes q_A) \bmod Q$. By Theorem 2 and commutativity of $p_A, p_B$ and $q_A, q_B$:
$$\left\| (S_B - S_A) \bmod^\pm Q \right\|_\infty \le 3\eta.$$

- In `NullGrad-64`: max discrepancy is $3\eta = 6$, while 4-bit symbol spacing is $Q/16 = 256$ (tolerance $\pm 127 \gg 6$).
- In `NullGrad-1024`: max discrepancy is $3\eta = 12$, while 1-bit spacing is $Q/2 = 2048$ (tolerance $\pm 1023 \gg 12$, plus $4\times$ soft-decision repetition).

Thus, decryption failure probability is **strictly $0$** ($\mathrm{DFR} = 0$).

---

## 5. IND-CCA2 Fujisaki-Okamoto (FO) Transform

NullGrad upgrades the underlying IND-CPA noisy tropical encryption to an IND-CCA2 KEM using an ML-KEM-style implicit-rejection Fujisaki-Okamoto transform:

1. **KeyGen:** Sample $\rho, \mathrm{coins}, z \leftarrow \{0,1\}^{256}$. Compute $\mathrm{pk} = (\rho, P_A)$ and store $\mathrm{sk} = (\mathbf{c}_A, \mathbf{d}_A, s_A, z, H(\mathrm{pk}), \mathrm{pk})$, where $H = \mathrm{SHA3\text{-}256}$.
2. **Encapsulate($\mathrm{pk}$):**
   - Sample $m \leftarrow \{0,1\}^{8 \cdot \text{msg\_bytes}}$.
   - Compute $(r, K_{\text{pre}}) = \mathrm{SHA3\text{-}512}(m \,\|\, H(\mathrm{pk}))$.
   - Deterministically run $\mathrm{ct} = (P_B, C_{\text{msg}}) \leftarrow \mathrm{Enc}(\mathrm{pk}, m; r)$.
   - Output $(\mathrm{ct}, \mathrm{ss})$ where $\mathrm{ss} = \mathrm{SHA3\text{-}256}(K_{\text{pre}} \,\|\, H(\mathrm{ct}))$.
3. **Decapsulate($\mathrm{sk}, \mathrm{ct}$):**
   - Recover $m' = \mathrm{Dec}(\mathrm{sk}, \mathrm{ct})$ using $S_A$.
   - Recompute $(r', K'_{\text{pre}}) = \mathrm{SHA3\text{-}512}(m' \,\|\, H(\mathrm{pk}))$ and $\mathrm{ct}' = \mathrm{Enc}(\mathrm{pk}, m'; r')$.
   - Perform constant-time comparison `ct == ct'`:
     - If equal: return $\mathrm{SHA3\text{-}256}(K'_{\text{pre}} \,\|\, H(\mathrm{ct}))$.
     - If tampered: return **implicit rejection** key $\mathrm{SHA3\text{-}256}(z \,\|\, H(\mathrm{ct}))$.

---

## 6. Why Gradient-Based & Algebraic Solvers Stall ("NullGrad")

1. **Sparse / Zero Gradients:** The $\min$ operator routes derivatives solely through a single winning index $k^* = \arg\min_k$; integer quantization and discrete CBD noise cause straight-through / SoftMin relaxations to stall at local plateaus (~50% coefficient-bit accuracy).
2. **Modular Sawtooth Discontinuities:** Wrapping $P_A$ modulo $Q$ creates jump discontinuities of magnitude $Q$, destroying global smoothness for continuous optimizers.
3. **Kotov-Ushakov Inequality Breaking:** Classical tropical attacks exploit tight equality $P_{ij} - M^r_{ik} - N^s_{kj} = c_r + d_s$ at the attaining pair $(r, s)$. Bounded CBD noise $E_{ij} \in [-\eta, +\eta]$ perturbs all candidate upper bounds simultaneously, making the tropical linear system inconsistent.
4. **Open Research Warning:** While empirical AI/GD attacks and naïve Kotov-Ushakov projections fail, formal worst-case-to-average-case reductions and quantum cryptanalysis of noisy two-sided tropical polynomials remain **open research problems** (e.g., whether structural properties of $\mathrm{Unwrap}_Q(P_A)$ leak partial information under specialized tropical SDP/MILP attacks).
