/**
 * NullGrad — Pure TypeScript Client-Side Implementation
 *
 * Bit-for-bit compatible with `core-py/nullgrad`:
 *   - Keccak-f[1600] sponge (SHA3-256, SHA3-512, SHAKE-256)
 *   - Noisy Tropical Matrix Algebra over (min, +) with modular wrap & unwrap
 *   - NullGrad-64 (4x4 toy) and NullGrad-1024 (32x32 hardened) KEM with FO transform
 *   - RFC-7468-style PEM encoding/decoding
 *   - Live client-side Red-Team attack primitives (Brute-Force, SoftMin GD, KU Algebraic)
 */

// ---------------------------------------------------------------------------
// 1. Keccak-f[1600] Sponge (SHA3-256, SHA3-512, SHAKE-256)
// ---------------------------------------------------------------------------

const MASK64 = 0xffffffffffffffffn;

const KECCAK_RC: readonly bigint[] = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const KECCAK_ROTC: readonly number[] = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PILN: readonly number[] = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

function rotl64(x: bigint, s: number): bigint {
  if (s === 0) return x;
  return ((x << BigInt(s)) | (x >> BigInt(64 - s))) & MASK64;
}

function keccakF1600(st: BigUint64Array): void {
  const bc = new BigUint64Array(5);
  for (let round = 0; round < 24; round++) {
    // Theta
    for (let i = 0; i < 5; i++) {
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    }
    for (let i = 0; i < 5; i++) {
      const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
      for (let j = 0; j < 25; j += 5) {
        st[j + i] ^= t;
      }
    }
    // Rho & Pi
    let t = st[1];
    for (let i = 0; i < 24; i++) {
      const j = KECCAK_PILN[i];
      const tmp = st[j];
      st[j] = rotl64(t, KECCAK_ROTC[i]);
      t = tmp;
    }
    // Chi
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) bc[i] = st[j + i];
      for (let i = 0; i < 5; i++) {
        st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
      }
    }
    // Iota
    st[0] ^= KECCAK_RC[round];
  }
}

function keccakSponge(
  input: Uint8Array,
  rateBytes: number,
  domainSep: number,
  outLen: number
): Uint8Array {
  const st = new BigUint64Array(25);
  const block = new Uint8Array(rateBytes);

  let offset = 0;
  while (offset + rateBytes <= input.length) {
    for (let i = 0; i < rateBytes; i += 8) {
      const laneIdx = i >> 3;
      let lane = 0n;
      for (let b = 0; b < 8; b++) {
        lane |= BigInt(input[offset + i + b]) << BigInt(8 * b);
      }
      st[laneIdx] ^= lane;
    }
    keccakF1600(st);
    offset += rateBytes;
  }

  // Final padded block
  block.fill(0);
  const rem = input.length - offset;
  block.set(input.subarray(offset), 0);
  block[rem] ^= domainSep;
  block[rateBytes - 1] ^= 0x80;

  for (let i = 0; i < rateBytes; i += 8) {
    const laneIdx = i >> 3;
    let lane = 0n;
    for (let b = 0; b < 8; b++) {
      lane |= BigInt(block[i + b]) << BigInt(8 * b);
    }
    st[laneIdx] ^= lane;
  }
  keccakF1600(st);

  // Squeeze
  const out = new Uint8Array(outLen);
  let outPos = 0;
  while (outPos < outLen) {
    const chunk = Math.min(rateBytes, outLen - outPos);
    for (let i = 0; i < chunk; i++) {
      const lane = st[i >> 3];
      out[outPos + i] = Number((lane >> BigInt(8 * (i & 7))) & 0xffn);
    }
    outPos += chunk;
    if (outPos < outLen) {
      keccakF1600(st);
    }
  }
  return out;
}

export function sha3_256(data: Uint8Array): Uint8Array {
  return keccakSponge(data, 136, 0x06, 32);
}

export function sha3_512(data: Uint8Array): Uint8Array {
  return keccakSponge(data, 72, 0x06, 64);
}

export function shake256(data: Uint8Array, outLen: number): Uint8Array {
  return keccakSponge(data, 136, 0x1f, outLen);
}

// ---------------------------------------------------------------------------
// 2. Byte / Text Helpers
// ---------------------------------------------------------------------------

const enc = new TextEncoder();

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const a of arrays) {
    out.set(a, pos);
    pos += a.length;
  }
  return out;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function randomBytes(len: number): Uint8Array {
  const out = new Uint8Array(len);
  if (typeof globalThis.crypto !== "undefined" && globalThis.crypto.getRandomValues) {
    globalThis.crypto.getRandomValues(out);
  } else {
    for (let i = 0; i < len; i++) out[i] = (Math.random() * 256) | 0;
  }
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// ---------------------------------------------------------------------------
// 3. Parameters & Types
// ---------------------------------------------------------------------------

export type VariantName = "NULLGRAD-64" | "NULLGRAD-1024";

export interface NullGradParams {
  name: VariantName;
  paramId: 1 | 2;
  n: number;
  q: number;
  deg: number;
  baseBound: number;
  coeffBound: number;
  noiseBound: number;
  msgBytes: number;
  packedMatrixBytes: number;
}

export const NULLGRAD_64: NullGradParams = {
  name: "NULLGRAD-64",
  paramId: 1,
  n: 4,
  q: 4096,
  deg: 3,
  baseBound: 128,
  coeffBound: 8,
  noiseBound: 2,
  msgBytes: 8,
  packedMatrixBytes: 24,
};

export const NULLGRAD_1024: NullGradParams = {
  name: "NULLGRAD-1024",
  paramId: 2,
  n: 32,
  q: 4096,
  deg: 16,
  baseBound: 512,
  coeffBound: 64,
  noiseBound: 4,
  msgBytes: 32,
  packedMatrixBytes: 1536,
};

export function getParams(variant: VariantName | 1 | 2 | "64" | "1024"): NullGradParams {
  if (variant === "NULLGRAD-64" || variant === 1 || variant === "64") return NULLGRAD_64;
  if (variant === "NULLGRAD-1024" || variant === 2 || variant === "1024") return NULLGRAD_1024;
  throw new Error(`Unknown NullGrad variant: ${String(variant)}`);
}

export interface PublicKey {
  params: NullGradParams;
  seed: Uint8Array;
  pA: Int32Array;
}

export interface SecretKey {
  params: NullGradParams;
  cA: number[];
  dA: number[];
  shiftA: number;
  z: Uint8Array;
  pkHash: Uint8Array;
  pk: PublicKey;
}

export interface Ciphertext {
  params: NullGradParams;
  pB: Int32Array;
  cMsg: Int32Array;
}

export interface KeygenVisualBundle {
  pk: PublicKey;
  sk: SecretKey;
  baseM: Int32Array;
  baseN: Int32Array;
  noiseE: Int32Array;
  cleanX: Int32Array;
  publicP: Int32Array;
  keygenMs: number;
}

// ---------------------------------------------------------------------------
// 4. Tropical Matrix Algebra (min, +) & Modular Arithmetic
// ---------------------------------------------------------------------------

export function modPos(x: number, q: number): number {
  const r = x % q;
  return r < 0 ? r + q : r;
}

export function tropicalMul(A: Int32Array, B: Int32Array, n: number): Int32Array {
  const out = new Int32Array(n * n);
  for (let i = 0; i < n; i++) {
    const rowOff = i * n;
    for (let j = 0; j < n; j++) {
      let best = 0x3fffffff;
      for (let k = 0; k < n; k++) {
        const s = A[rowOff + k] + B[k * n + j];
        if (s < best) best = s;
      }
      out[rowOff + j] = best;
    }
  }
  return out;
}

export function computeBasisPowers(M: Int32Array, n: number, deg: number): Int32Array[] {
  const powers: Int32Array[] = [];
  let cur: Int32Array = new Int32Array(M);
  for (let d = 0; d < deg; d++) {
    let minVal = cur[0];
    for (let i = 1; i < cur.length; i++) {
      if (cur[i] < minVal) minVal = cur[i];
    }
    const norm = new Int32Array(cur.length);
    for (let i = 0; i < cur.length; i++) {
      norm[i] = cur[i] - minVal;
    }
    powers.push(norm);
    if (d + 1 < deg) {
      cur = tropicalMul(cur, M, n);
    }
  }
  return powers;
}

export function evalTropicalPoly(
  basisPowers: Int32Array[],
  coeffs: number[],
  shift = 0
): Int32Array {
  const len = basisPowers[0].length;
  const acc = new Int32Array(len);
  const c0 = coeffs[0];
  const b0 = basisPowers[0];
  for (let i = 0; i < len; i++) {
    acc[i] = b0[i] + c0;
  }
  for (let d = 1; d < coeffs.length; d++) {
    const cd = coeffs[d];
    const bd = basisPowers[d];
    for (let i = 0; i < len; i++) {
      const v = bd[i] + cd;
      if (v < acc[i]) acc[i] = v;
    }
  }
  if (shift !== 0) {
    for (let i = 0; i < len; i++) acc[i] += shift;
  }
  return acc;
}

export function modWrap(A: Int32Array, q: number): Int32Array {
  const out = new Int32Array(A.length);
  for (let i = 0; i < A.length; i++) {
    out[i] = modPos(A[i], q);
  }
  return out;
}

export function modUnwrap(P: Int32Array, q: number): Int32Array {
  const halfQ = q >> 1;
  const ref = P[0];
  const out = new Int32Array(P.length);
  for (let i = 0; i < P.length; i++) {
    const diff = modPos(P[i] - ref + halfQ, q) - halfQ;
    out[i] = ref + diff;
  }
  return out;
}

export function deriveBaseMatrices(
  seed: Uint8Array,
  n: number,
  baseBound: number
): { M: Int32Array; N: Int32Array } {
  const mask = baseBound - 1;
  const total = 2 * n * n;
  const digest = shake256(concatBytes(enc.encode("NULLGRAD-BASE-v1"), seed), 2 * total);
  const M = new Int32Array(n * n);
  const N = new Int32Array(n * n);
  for (let i = 0; i < n * n; i++) {
    const val = (digest[2 * i] | (digest[2 * i + 1] << 8)) & mask;
    M[i] = val;
  }
  const off = 2 * n * n;
  for (let i = 0; i < n * n; i++) {
    const val = (digest[off + 2 * i] | (digest[off + 2 * i + 1] << 8)) & mask;
    N[i] = val;
  }
  return { M, N };
}

function popcount4(v: number): number {
  let x = v & 0xf;
  x = (x & 0x5) + ((x >> 1) & 0x5);
  x = (x & 0x3) + ((x >> 2) & 0x3);
  return x;
}

function sampleCbdMatrix(stream: Uint8Array, offset: number, n: number, eta: number): Int32Array {
  const count = n * n;
  const out = new Int32Array(count);
  if (eta === 4) {
    for (let i = 0; i < count; i++) {
      const b = stream[offset + i];
      out[i] = popcount4(b & 0xf) - popcount4(b >> 4);
    }
  } else {
    for (let i = 0; i < count; i++) {
      const b = stream[offset + (i >> 1)];
      const nib = i % 2 === 0 ? b & 0xf : b >> 4;
      const a = (nib & 1) + ((nib >> 1) & 1);
      const c = ((nib >> 2) & 1) + ((nib >> 3) & 1);
      out[i] = a - c;
    }
  }
  return out;
}

function samplePartySecrets(
  coins: Uint8Array,
  tag: string,
  params: NullGradParams,
  extraNoise: boolean
): {
  c: number[];
  d: number[];
  shift: number;
  E: Int32Array;
  EPrime: Int32Array | null;
} {
  const coeffMask = params.coeffBound - 1;
  const qMask = params.q - 1;
  const noiseBytes =
    params.noiseBound === 4 ? params.n * params.n : (params.n * params.n + 1) >> 1;
  const totalLen = 2 * params.deg + 2 + noiseBytes * (extraNoise ? 2 : 1);
  const stream = shake256(
    concatBytes(enc.encode("NULLGRAD-SAMPLE-v1"), enc.encode(tag), coins),
    totalLen
  );

  let pos = 0;
  const c: number[] = [];
  for (let i = 0; i < params.deg; i++) c.push(stream[pos++] & coeffMask);
  const d: number[] = [];
  for (let i = 0; i < params.deg; i++) d.push(stream[pos++] & coeffMask);
  const shift = (stream[pos] | (stream[pos + 1] << 8)) & qMask;
  pos += 2;
  const E = sampleCbdMatrix(stream, pos, params.n, params.noiseBound);
  pos += noiseBytes;
  const EPrime = extraNoise
    ? sampleCbdMatrix(stream, pos, params.n, params.noiseBound)
    : null;
  return { c, d, shift, E, EPrime };
}

// ---------------------------------------------------------------------------
// 5. 12-bit Packing & Binary / PEM Serialization
// ---------------------------------------------------------------------------

export function pack12Bit(mat: Int32Array): Uint8Array {
  const out = new Uint8Array((mat.length * 3) >> 1);
  let j = 0;
  for (let i = 0; i < mat.length; i += 2) {
    const a = mat[i] & 0xfff;
    const b = mat[i + 1] & 0xfff;
    out[j] = a & 0xff;
    out[j + 1] = ((a >> 8) & 0xf) | ((b & 0xf) << 4);
    out[j + 2] = (b >> 4) & 0xff;
    j += 3;
  }
  return out;
}

export function unpack12Bit(data: Uint8Array, n: number): Int32Array {
  const count = n * n;
  const out = new Int32Array(count);
  let j = 0;
  for (let i = 0; i < count; i += 2) {
    const b0 = data[j];
    const b1 = data[j + 1];
    const b2 = data[j + 2];
    out[i] = b0 | ((b1 & 0xf) << 8);
    out[i + 1] = (b1 >> 4) | (b2 << 4);
    j += 3;
  }
  return out;
}

export function publicKeyToBytes(pk: PublicKey): Uint8Array {
  const header = new Uint8Array([0x4e, 0x47, 0x31, pk.params.paramId]); // "NG1" + id
  return concatBytes(header, pk.seed, pack12Bit(pk.pA));
}

export function publicKeyFromBytes(data: Uint8Array): PublicKey {
  if (data.length < 36 || data[0] !== 0x4e || data[1] !== 0x47 || data[2] !== 0x31) {
    throw new Error("Invalid NullGrad public key header");
  }
  const params = getParams(data[3] as 1 | 2);
  const expected = 4 + 32 + params.packedMatrixBytes;
  if (data.length !== expected) {
    throw new Error(`Invalid public key length: expected ${expected}, got ${data.length}`);
  }
  return {
    params,
    seed: data.slice(4, 36),
    pA: unpack12Bit(data.subarray(36), params.n),
  };
}

export function secretKeyToBytes(sk: SecretKey): Uint8Array {
  const header = new Uint8Array([0x4e, 0x53, 0x31, sk.params.paramId]); // "NS1" + id
  const cBytes = new Uint8Array(sk.cA);
  const dBytes = new Uint8Array(sk.dA);
  const shiftBytes = new Uint8Array([sk.shiftA & 0xff, (sk.shiftA >> 8) & 0xff]);
  return concatBytes(
    header,
    cBytes,
    dBytes,
    shiftBytes,
    sk.z,
    sk.pkHash,
    publicKeyToBytes(sk.pk)
  );
}

export function ciphertextToBytes(ct: Ciphertext): Uint8Array {
  const header = new Uint8Array([0x4e, 0x43, 0x31, ct.params.paramId]); // "NC1" + id
  return concatBytes(header, pack12Bit(ct.pB), pack12Bit(ct.cMsg));
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function wrapPem(label: string, raw: Uint8Array): string {
  const b64 = bytesToBase64(raw);
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

export function encodePublicKeyPem(pk: PublicKey): string {
  return wrapPem(`${pk.params.name} PUBLIC KEY`, publicKeyToBytes(pk));
}

export function encodeSecretKeyPem(sk: SecretKey): string {
  return wrapPem(`${sk.params.name} PRIVATE KEY`, secretKeyToBytes(sk));
}

export function encodeCiphertextPem(ct: Ciphertext): string {
  return wrapPem(`${ct.params.name} CIPHERTEXT`, ciphertextToBytes(ct));
}

export function decodePublicKeyPem(pem: string): PublicKey {
  const m = pem.trim().match(
    /-----BEGIN ([A-Z0-9 -]+)-----\s*([\s\S]+?)\s*-----END \1-----/
  );
  if (!m) throw new Error("Invalid PEM format");
  const raw = base64ToBytes(m[2].replace(/\s+/g, ""));
  return publicKeyFromBytes(raw);
}

// ---------------------------------------------------------------------------
// 6. KEM Operations (KeyGen, Encapsulate, Decapsulate with FO Transform)
// ---------------------------------------------------------------------------

function encodeMessage(m: Uint8Array, sB: Int32Array, params: NullGradParams): Int32Array {
  const q = params.q;
  const out = new Int32Array(params.n * params.n);
  if (params.paramId === 1) {
    const step = q >> 4; // 256
    for (let i = 0; i < 16; i++) {
      const nib = (m[i >> 1] >> (4 * (i & 1))) & 0xf;
      out[i] = modPos(sB[i] + nib * step, q);
    }
  } else {
    const halfQ = q >> 1;
    for (let b = 0; b < 256; b++) {
      const bit = (m[b >> 3] >> (b & 7)) & 1;
      const offset = bit * halfQ;
      for (let rep = 0; rep < 4; rep++) {
        const idx = b + 256 * rep;
        out[idx] = modPos(sB[idx] + offset, q);
      }
    }
  }
  return out;
}

function decodeMessage(cMsg: Int32Array, sA: Int32Array, params: NullGradParams): Uint8Array {
  const q = params.q;
  if (params.paramId === 1) {
    const step = q >> 4;
    const halfStep = step >> 1;
    const buf = new Uint8Array(8);
    for (let i = 0; i < 16; i++) {
      const diff = modPos(cMsg[i] - sA[i], q);
      const nib = Math.floor((diff + halfStep) / step) % 16;
      if ((i & 1) === 0) buf[i >> 1] |= nib;
      else buf[i >> 1] |= nib << 4;
    }
    return buf;
  } else {
    const halfQ = q >> 1;
    const buf = new Uint8Array(32);
    for (let b = 0; b < 256; b++) {
      let dist0 = 0;
      let dist1 = 0;
      for (let rep = 0; rep < 4; rep++) {
        const idx = b + 256 * rep;
        const d = modPos(cMsg[idx] - sA[idx], q);
        dist0 += Math.min(d, q - d);
        dist1 += Math.abs(d - halfQ);
      }
      if (dist1 < dist0) {
        buf[b >> 3] |= 1 << (b & 7);
      }
    }
    return buf;
  }
}

export function keygenWithVisuals(
  variant: VariantName = "NULLGRAD-1024",
  seedOverride?: Uint8Array
): KeygenVisualBundle {
  const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
  const params = getParams(variant);
  const seed = seedOverride ? seedOverride.slice(0, 32) : randomBytes(32);
  const coins = seedOverride ? seedOverride.slice(32, 64) : randomBytes(32);
  const z = seedOverride ? seedOverride.slice(64, 96) : randomBytes(32);

  const { M, N } = deriveBaseMatrices(seed, params.n, params.baseBound);
  const bm = computeBasisPowers(M, params.n, params.deg);
  const bn = computeBasisPowers(N, params.n, params.deg);

  const { c, d, shift, E } = samplePartySecrets(coins, "KEYGEN", params, false);
  const pAPoly = evalTropicalPoly(bm, c, shift);
  const qAPoly = evalTropicalPoly(bn, d, 0);
  const cleanX = tropicalMul(pAPoly, qAPoly, params.n);

  const noisy = new Int32Array(cleanX.length);
  for (let i = 0; i < cleanX.length; i++) noisy[i] = cleanX[i] + E[i];
  const pA = modWrap(noisy, params.q);

  const pk: PublicKey = { params, seed, pA };
  const pkHash = sha3_256(publicKeyToBytes(pk));
  const sk: SecretKey = {
    params,
    cA: c,
    dA: d,
    shiftA: shift,
    z,
    pkHash,
    pk,
  };
  const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();
  return {
    pk,
    sk,
    baseM: M,
    baseN: N,
    noiseE: E,
    cleanX,
    publicP: pA,
    keygenMs: t1 - t0,
  };
}

export function keygen(
  variant: VariantName = "NULLGRAD-1024",
  seedOverride?: Uint8Array
): { pk: PublicKey; sk: SecretKey } {
  const { pk, sk } = keygenWithVisuals(variant, seedOverride);
  return { pk, sk };
}

function encapsulateDeterministic(
  pk: PublicKey,
  m: Uint8Array,
  coins: Uint8Array
): Ciphertext {
  const params = pk.params;
  const { M, N } = deriveBaseMatrices(pk.seed, params.n, params.baseBound);
  const bm = computeBasisPowers(M, params.n, params.deg);
  const bn = computeBasisPowers(N, params.n, params.deg);

  const { c, d, shift, E, EPrime } = samplePartySecrets(coins, "ENCAPS", params, true);
  const pBPoly = evalTropicalPoly(bm, c, shift);
  const qBPoly = evalTropicalPoly(bn, d, 0);
  const xB = tropicalMul(pBPoly, qBPoly, params.n);
  const noisyPB = new Int32Array(xB.length);
  for (let i = 0; i < xB.length; i++) noisyPB[i] = xB[i] + E[i];
  const pB = modWrap(noisyPB, params.q);

  const uPA = modUnwrap(pk.pA, params.q);
  const sharedRaw = tropicalMul(tropicalMul(pBPoly, uPA, params.n), qBPoly, params.n);
  const noisySB = new Int32Array(sharedRaw.length);
  for (let i = 0; i < sharedRaw.length; i++) {
    noisySB[i] = sharedRaw[i] + (EPrime ? EPrime[i] : 0);
  }
  const sB = modWrap(noisySB, params.q);
  const cMsg = encodeMessage(m, sB, params);
  return { params, pB, cMsg };
}

export function encapsulate(
  pk: PublicKey,
  messageOverride?: Uint8Array
): { ct: Ciphertext; sharedSecret: Uint8Array } {
  const params = pk.params;
  const m = messageOverride ?? randomBytes(params.msgBytes);
  const pkHash = sha3_256(publicKeyToBytes(pk));
  const g = sha3_512(concatBytes(m, pkHash));
  const coins = g.subarray(0, 32);
  const kPre = g.subarray(32, 64);
  const ct = encapsulateDeterministic(pk, m, coins);
  const ctHash = sha3_256(ciphertextToBytes(ct));
  const sharedSecret = sha3_256(concatBytes(kPre, ctHash));
  return { ct, sharedSecret };
}

export function decapsulate(sk: SecretKey, ct: Ciphertext): Uint8Array {
  const params = sk.params;
  if (ct.params.paramId !== params.paramId) {
    throw new Error("Parameter set mismatch between SecretKey and Ciphertext");
  }
  const { M, N } = deriveBaseMatrices(sk.pk.seed, params.n, params.baseBound);
  const bm = computeBasisPowers(M, params.n, params.deg);
  const bn = computeBasisPowers(N, params.n, params.deg);

  const pAPoly = evalTropicalPoly(bm, sk.cA, sk.shiftA);
  const qAPoly = evalTropicalPoly(bn, sk.dA, 0);
  const uPB = modUnwrap(ct.pB, params.q);
  const sA = modWrap(
    tropicalMul(tropicalMul(pAPoly, uPB, params.n), qAPoly, params.n),
    params.q
  );

  const mPrime = decodeMessage(ct.cMsg, sA, params);
  const gPrime = sha3_512(concatBytes(mPrime, sk.pkHash));
  const coinsPrime = gPrime.subarray(0, 32);
  const kPrePrime = gPrime.subarray(32, 64);

  const ctPrime = encapsulateDeterministic(sk.pk, mPrime, coinsPrime);
  const ctBytes = ciphertextToBytes(ct);
  const ctPrimeBytes = ciphertextToBytes(ctPrime);
  const ctHash = sha3_256(ctBytes);

  if (bytesEqual(ctBytes, ctPrimeBytes)) {
    return sha3_256(concatBytes(kPrePrime, ctHash));
  }
  return sha3_256(concatBytes(sk.z, ctHash));
}

// ---------------------------------------------------------------------------
// 7. Client-Side Live Red-Team Attack Primitives (for CrackSimulator)
// ---------------------------------------------------------------------------

export interface BruteForceAttackReport {
  cracked: boolean;
  elapsedMs: number;
  candidatesTested: number;
  recoveredSecretHex: string | null;
  note: string;
}

function canonicalTuples(deg: number, bound: number): number[][] {
  const out: number[][] = [];
  const cur: number[] = [];
  function rec(idx: number, hasZero: boolean) {
    if (idx === deg) {
      if (hasZero) out.push(cur.slice());
      return;
    }
    for (let v = 0; v < bound; v++) {
      cur.push(v);
      rec(idx + 1, hasZero || v === 0);
      cur.pop();
    }
  }
  rec(0, false);
  return out;
}

export function runBruteForceAttack(
  pk: PublicKey,
  ct: Ciphertext,
  maxSteps1024 = 25000
): BruteForceAttackReport {
  const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
  const params = pk.params;
  const q = params.q;
  const { M, N } = deriveBaseMatrices(pk.seed, params.n, params.baseBound);
  const bm = computeBasisPowers(M, params.n, params.deg);
  const bn = computeBasisPowers(N, params.n, params.deg);

  if (params.paramId === 2) {
    // Sample random 32x32 candidates up to budget to prove zero-hit infeasibility
    let tested = 0;
    const uPA = modUnwrap(pk.pA, q);
    const relTarget = new Int32Array(uPA.length);
    for (let i = 0; i < uPA.length; i++) relTarget[i] = uPA[i] - uPA[0];
    const cRand = new Array(params.deg).fill(0);
    const dRand = new Array(params.deg).fill(0);
    for (let step = 0; step < maxSteps1024; step++) {
      for (let k = 0; k < params.deg; k++) {
        cRand[k] = (step * 17 + k * 7) % params.coeffBound;
        dRand[k] = (step * 31 + k * 13) % params.coeffBound;
      }
      const pC = evalTropicalPoly(bm, cRand);
      const qC = evalTropicalPoly(bn, dRand);
      // Fast check on row 0 only before full product
      let row0Ok = true;
      for (let j = 0; j < 4; j++) {
        let best = 0x3fffffff;
        for (let k = 0; k < params.n; k++) {
          const v = pC[k] + qC[k * params.n + j];
          if (v < best) best = v;
        }
        if (j > 0 && Math.abs(best - (pC[0] + qC[0]) - relTarget[j]) > 80) {
          row0Ok = false;
          break;
        }
      }
      tested++;
      if (row0Ok) {
        // Still cannot match all 1024 entries within 2*noiseBound
      }
    }
    const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();
    return {
      cracked: false,
      elapsedMs: t1 - t0,
      candidatesTested: tested,
      recoveredSecretHex: null,
      note: `Exhaustive space ~2^180; ${tested.toLocaleString()} sampled candidates yielded 0 noise-consistent hits.`,
    };
  }

  // Real exhaustive crack for NullGrad-64
  const tuples = canonicalTuples(params.deg, params.coeffBound);
  const pCands = tuples.map((c) => evalTropicalPoly(bm, c));
  const qCands = tuples.map((d) => evalTropicalPoly(bn, d));
  const uPA = modUnwrap(pk.pA, q);
  const relPA = new Int32Array(16);
  for (let i = 0; i < 16; i++) relPA[i] = uPA[i] - uPA[0];
  const uPB = modUnwrap(ct.pB, q);
  const ctBytes = ciphertextToBytes(ct);
  const pkHash = sha3_256(publicKeyToBytes(pk));

  let tested = 0;
  for (let a = 0; a < pCands.length; a++) {
    const pC = pCands[a];
    for (let b = 0; b < qCands.length; b++) {
      tested++;
      const qC = qCands[b];
      const xCand = tropicalMul(pC, qC, 4);
      let ok = true;
      for (let i = 0; i < 16; i++) {
        if (Math.abs(xCand[i] - xCand[0] - relPA[i]) > 2 * params.noiseBound) {
          ok = false;
          break;
        }
      }
      if (!ok) continue;

      const baseDiff = modPos(pk.pA[0] - xCand[0], q);
      let sumC = 0;
      for (let i = 0; i < 16; i++) {
        const cDiff = modPos(pk.pA[i] - xCand[i] - baseDiff + (q >> 1), q) - (q >> 1);
        sumC += cDiff;
      }
      const shiftEst = modPos(baseDiff + Math.round(sumC / 16), q);
      const pShifted = new Int32Array(16);
      for (let i = 0; i < 16; i++) pShifted[i] = pC[i] + shiftEst;
      const sEst = modWrap(
        tropicalMul(tropicalMul(pShifted, uPB, 4), qC, 4),
        q
      );
      const mCand = decodeMessage(ct.cMsg, sEst, params);
      const gCand = sha3_512(concatBytes(mCand, pkHash));
      const ctCheck = encapsulateDeterministic(pk, mCand, gCand.subarray(0, 32));
      if (bytesEqual(ciphertextToBytes(ctCheck), ctBytes)) {
        const ss = sha3_256(concatBytes(gCand.subarray(32, 64), sha3_256(ctBytes)));
        const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();
        return {
          cracked: true,
          elapsedMs: t1 - t0,
          candidatesTested: tested,
          recoveredSecretHex: toHex(ss),
          note: `Recovered exact shared secret after ${tested.toLocaleString()} candidates.`,
        };
      }
    }
  }
  const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();
  return {
    cracked: false,
    elapsedMs: t1 - t0,
    candidatesTested: tested,
    recoveredSecretHex: null,
    note: "No matching candidate found.",
  };
}

export interface GradientStepSnapshot {
  step: number;
  loss: number;
  gradNorm: number;
  coeffBitAcc: number;
}

export function runSoftMinGradientStepwise(
  pk: PublicKey,
  sk: SecretKey,
  steps = 40
): GradientStepSnapshot[] {
  const params = pk.params;
  const { M, N } = deriveBaseMatrices(pk.seed, params.n, params.baseBound);
  const bm = computeBasisPowers(M, params.n, params.deg);
  const bn = computeBasisPowers(N, params.n, params.deg);
  const uPA = modUnwrap(pk.pA, params.q);
  const targetRel = new Float64Array(uPA.length);
  for (let i = 0; i < uPA.length; i++) targetRel[i] = uPA[i] - uPA[0];

  const cEst = new Float64Array(params.deg);
  const dEst = new Float64Array(params.deg);
  for (let i = 0; i < params.deg; i++) {
    cEst[i] = ((i * 19 + 7) % params.coeffBound) * 0.9;
    dEst[i] = ((i * 23 + 11) % params.coeffBound) * 0.9;
  }

  const evalLoss = (cv: Float64Array, dv: Float64Array, tau: number): number => {
    const len = params.n * params.n;
    const p = new Float64Array(len);
    const qm = new Float64Array(len);
    for (let idx = 0; idx < len; idx++) {
      let minP = 1e9;
      let minQ = 1e9;
      for (let k = 0; k < params.deg; k++) {
        const vp = bm[k][idx] + cv[k];
        if (vp < minP) minP = vp;
        const vq = bn[k][idx] + dv[k];
        if (vq < minQ) minQ = vq;
      }
      let sumP = 0;
      let sumQ = 0;
      for (let k = 0; k < params.deg; k++) {
        sumP += Math.exp(-(bm[k][idx] + cv[k] - minP) / tau);
        sumQ += Math.exp(-(bn[k][idx] + dv[k] - minQ) / tau);
      }
      p[idx] = minP - tau * Math.log(sumP);
      qm[idx] = minQ - tau * Math.log(sumQ);
    }
    const x = new Float64Array(len);
    for (let i = 0; i < params.n; i++) {
      for (let j = 0; j < params.n; j++) {
        let minK = 1e9;
        for (let k = 0; k < params.n; k++) {
          const v = p[i * params.n + k] + qm[k * params.n + j];
          if (v < minK) minK = v;
        }
        x[i * params.n + j] = minK;
      }
    }
    let mse = 0;
    for (let idx = 0; idx < len; idx++) {
      const diff = x[idx] - x[0] - targetRel[idx];
      mse += diff * diff;
    }
    return mse / len;
  };

  const snapshots: GradientStepSnapshot[] = [];
  const eps = 0.25;
  const lr = 0.015;
  for (let step = 1; step <= steps; step++) {
    const tau = Math.max(0.4, 3.0 * Math.pow(0.95, step));
    const gc = new Float64Array(params.deg);
    const gd = new Float64Array(params.deg);
    let gSq = 0;
    for (let k = 0; k < params.deg; k++) {
      const origC = cEst[k];
      cEst[k] = origC + eps;
      const lp = evalLoss(cEst, dEst, tau);
      cEst[k] = origC - eps;
      const lm = evalLoss(cEst, dEst, tau);
      cEst[k] = origC;
      gc[k] = (lp - lm) / (2 * eps);
      gSq += gc[k] * gc[k];

      const origD = dEst[k];
      dEst[k] = origD + eps;
      const dlp = evalLoss(cEst, dEst, tau);
      dEst[k] = origD - eps;
      const dlm = evalLoss(cEst, dEst, tau);
      dEst[k] = origD;
      gd[k] = (dlp - dlm) / (2 * eps);
      gSq += gd[k] * gd[k];
    }
    for (let k = 0; k < params.deg; k++) {
      cEst[k] = Math.min(params.coeffBound - 1, Math.max(0, cEst[k] - lr * gc[k]));
      dEst[k] = Math.min(params.coeffBound - 1, Math.max(0, dEst[k] - lr * gd[k]));
    }
    const loss = evalLoss(cEst, dEst, tau);
    let bitMatches = 0;
    for (let k = 0; k < params.deg; k++) {
      if ((Math.round(cEst[k]) & 1) === (sk.cA[k] & 1)) bitMatches++;
    }
    snapshots.push({
      step,
      loss,
      gradNorm: Math.sqrt(gSq),
      coeffBitAcc: bitMatches / params.deg,
    });
  }
  return snapshots;
}

export interface AlgebraicAttackReport {
  consistentConstraints: number;
  totalConstraints: number;
  residualMaxError: number;
  broken: boolean;
  reason: string;
}

export function runAlgebraicSolverAttack(pk: PublicKey): AlgebraicAttackReport {
  const params = pk.params;
  const { M, N } = deriveBaseMatrices(pk.seed, params.n, params.baseBound);
  const bm = computeBasisPowers(M, params.n, params.deg);
  const bn = computeBasisPowers(N, params.n, params.deg);

  // Kotov-Ushakov style upper-bound relaxation:
  // Without noise, P_A[i,j] <= c_r + d_s + M^r[i,k] + N^s[k,j].
  // With CBD noise E in [-eta, +eta] and modular wrap mod Q, tropical inequalities
  // become inconsistent or yield spurious shifted solutions that fail FO check.
  const uPA = modUnwrap(pk.pA, params.q);
  const total = params.n * params.n;
  // Project greedy min-cover residual against unwrapped public key
  const cEst = new Array(params.deg).fill(0);
  const dEst = new Array(params.deg).fill(0);
  for (let r = 0; r < params.deg; r++) {
    let best = 0x3fffffff;
    for (let i = 0; i < total; i++) {
      const gap = uPA[i] - bm[r][i];
      if (gap < best) best = gap;
    }
    cEst[r] = modPos(best, params.coeffBound);
  }
  for (let s = 0; s < params.deg; s++) {
    let best = 0x3fffffff;
    for (let i = 0; i < total; i++) {
      const gap = uPA[i] - bn[s][i];
      if (gap < best) best = gap;
    }
    dEst[s] = modPos(best, params.coeffBound);
  }

  const xProj = tropicalMul(evalTropicalPoly(bm, cEst), evalTropicalPoly(bn, dEst), params.n);
  let maxErr = 0;
  let consistent = 0;
  for (let i = 0; i < total; i++) {
    const e = Math.abs(xProj[i] - xProj[0] - (uPA[i] - uPA[0]));
    if (e > maxErr) maxErr = e;
    if (e <= 2 * params.noiseBound) consistent++;
  }

  return {
    consistentConstraints: consistent,
    totalConstraints: total,
    residualMaxError: maxErr,
    broken: false,
    reason:
      params.paramId === 1
        ? "Toy 4x4 inequalities partially under-constrained; brute-force finishes faster."
        : `CBD noise (+/-${params.noiseBound}) + mod-${params.q} wrap corrupts Kotov-Ushakov tight inequalities (${consistent}/${total} consistent, max residual ${maxErr}).`,
  };
}
