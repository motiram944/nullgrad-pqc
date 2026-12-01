"""
Performance, Key-Size, and NIST-Style Randomness Benchmark for NullGrad.

Measures KeyGen, Encapsulate, and Decapsulate throughput alongside
serialized byte sizes and statistical entropy / monobit / runs / chi-square
tests on generated shared secrets.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
import numpy as np

from nullgrad.kem import NULLGRAD_64, NULLGRAD_1024, Params, decapsulate, encapsulate, keygen


@dataclass(frozen=True)
class PerfMetrics:
    variant: str
    iterations: int
    keygen_ms: float
    encaps_ms: float
    decaps_ms: float
    pk_bytes: int
    sk_bytes: int
    ct_bytes: int
    ss_bytes: int


@dataclass(frozen=True)
class RandomnessMetrics:
    total_bits: int
    bit_entropy: float
    byte_entropy: float
    monobit_p: float
    runs_p: float
    chi2_stat: float
    chi2_p_approx: float


def _chi2_p_value_wilson_hilferty(chi2: float, df: int) -> float:
    """Upper-tail chi-square p-value via Wilson-Hilferty cube-root normal approx."""
    if chi2 <= 0:
        return 1.0
    k = float(df)
    z = ((chi2 / k) ** (1.0 / 3.0) - (1.0 - 2.0 / (9.0 * k))) / math.sqrt(2.0 / (9.0 * k))
    # Upper tail of standard normal: 0.5 * erfc(z / sqrt(2))
    return 0.5 * math.erfc(z / math.sqrt(2.0))


def benchmark_variant(params: Params, iterations: int = 50) -> PerfMetrics:
    """Measure KeyGen / Encaps / Decaps latencies and byte sizes."""
    t_kg = 0.0
    t_enc = 0.0
    t_dec = 0.0
    pk_len = sk_len = ct_len = ss_len = 0

    for _ in range(iterations):
        t0 = time.perf_counter()
        pk, sk = keygen(params)
        t1 = time.perf_counter()
        ct, ss1 = encapsulate(pk)
        t2 = time.perf_counter()
        ss2 = decapsulate(sk, ct)
        t3 = time.perf_counter()
        assert ss1 == ss2

        t_kg += t1 - t0
        t_enc += t2 - t1
        t_dec += t3 - t2
        pk_len = len(pk.to_bytes())
        sk_len = len(sk.to_bytes())
        ct_len = len(ct.to_bytes())
        ss_len = len(ss1)

    return PerfMetrics(
        variant=params.name,
        iterations=iterations,
        keygen_ms=(t_kg / iterations) * 1000.0,
        encaps_ms=(t_enc / iterations) * 1000.0,
        decaps_ms=(t_dec / iterations) * 1000.0,
        pk_bytes=pk_len,
        sk_bytes=sk_len,
        ct_bytes=ct_len,
        ss_bytes=ss_len,
    )


def evaluate_randomness(params: Params = NULLGRAD_1024, num_secrets: int = 250) -> RandomnessMetrics:
    """
    Collect num_secrets shared secrets and run NIST-style monobit, runs,
    Shannon entropy, and byte-level chi-square uniformity tests.
    """
    pk, sk = keygen(params)
    chunks: list[bytes] = []
    for _ in range(num_secrets):
        ct, ss = encapsulate(pk)
        ss2 = decapsulate(sk, ct)
        assert ss == ss2
        chunks.append(ss)

    raw = np.frombuffer(b"".join(chunks), dtype=np.uint8)
    bits = np.unpackbits(raw)
    n_bits = len(bits)
    ones = int(bits.sum())
    p1 = ones / n_bits
    p0 = 1.0 - p1

    # Bit-level Shannon entropy
    bit_entropy = 0.0
    for p in (p0, p1):
        if p > 0:
            bit_entropy -= p * math.log2(p)

    # Byte-level Shannon entropy
    counts = np.bincount(raw, minlength=256).astype(np.float64)
    probs = counts / len(raw)
    nz = probs[probs > 0]
    byte_entropy = float(-np.sum(nz * np.log2(nz)))

    # NIST SP 800-22 Monobit test
    s_obs = abs(2 * ones - n_bits) / math.sqrt(n_bits)
    monobit_p = math.erfc(s_obs / math.sqrt(2.0))

    # NIST SP 800-22 Runs test
    tau = 2.0 / math.sqrt(n_bits)
    if abs(p1 - 0.5) >= tau:
        runs_p = 0.0
    else:
        v_obs = 1 + int(np.sum(bits[1:] != bits[:-1]))
        num = abs(v_obs - 2.0 * n_bits * p1 * (1.0 - p1))
        den = 2.0 * math.sqrt(2.0 * n_bits) * p1 * (1.0 - p1)
        runs_p = math.erfc(num / den)

    # Byte-level Chi-square uniformity test (df = 255)
    expected = len(raw) / 256.0
    chi2_stat = float(np.sum(((counts - expected) ** 2) / expected))
    chi2_p = _chi2_p_value_wilson_hilferty(chi2_stat, 255)

    return RandomnessMetrics(
        total_bits=n_bits,
        bit_entropy=bit_entropy,
        byte_entropy=byte_entropy,
        monobit_p=monobit_p,
        runs_p=runs_p,
        chi2_stat=chi2_stat,
        chi2_p_approx=chi2_p,
    )


def main() -> None:
    print("=== NullGrad Performance & Size Benchmark ===")
    for params, iters in ((NULLGRAD_64, 100), (NULLGRAD_1024, 50)):
        m = benchmark_variant(params, iterations=iters)
        print(
            f"{m.variant:<14} | "
            f"KeyGen: {m.keygen_ms:6.2f} ms | "
            f"Encaps: {m.encaps_ms:6.2f} ms | "
            f"Decaps: {m.decaps_ms:6.2f} ms | "
            f"PK: {m.pk_bytes:4d} B | SK: {m.sk_bytes:4d} B | CT: {m.ct_bytes:4d} B"
        )

    print("\n=== NIST-Style Shared-Secret Randomness Checks (NullGrad-1024) ===")
    r = evaluate_randomness(NULLGRAD_1024, num_secrets=250)
    print(f"Total bits sampled : {r.total_bits:,}")
    print(f"Bit Shannon entropy: {r.bit_entropy:.6f} bits/bit (ideal = 1.000000)")
    print(f"Byte entropy       : {r.byte_entropy:.6f} bits/byte (ideal = 8.000000)")
    print(f"Monobit p-value    : {r.monobit_p:.4f} (pass >= 0.01)")
    print(f"Runs test p-value  : {r.runs_p:.4f} (pass >= 0.01)")
    print(f"Byte Chi-Square    : {r.chi2_stat:.2f} (df=255, p={r.chi2_p_approx:.4f})")


if __name__ == "__main__":
    main()
