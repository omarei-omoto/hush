/**
 * Pure zero-dependency FIPS 203 ML-KEM-768 (NIST Module-Lattice-Based Key
 * Encapsulation Mechanism, Parameter Set ML-KEM-768, Security Category 3).
 *
 * Why a pure implementation alongside Node's `node:crypto`?
 *   - Node 22.x (our minimum supported runtime) and Bun 1.3.x (which builds
 *     hush's standalone single-file binaries) do NOT expose `ml-kem-768` in
 *     `node:crypto`, whereas BOTH support `sha3-256`, `sha3-512`, `shake128`,
 *     and `shake256` with `{ outputLength }` via OpenSSL / BoringSSL.
 *   - Implementing FIPS 203 directly over `node:crypto`'s SHA-3 / SHAKE
 *     primitives keeps zero runtime dependencies AND guarantees identical
 *     post-quantum security across Node 22, Node 24, Node 25, and every
 *     standalone Bun binary.
 *
 * Verified byte-for-byte against OpenSSL 3.6's native `ml-kem-768` in
 * `test/pq-conformance.test.ts` (encapsulation and decapsulation in both
 * directions, plus implicit rejection and modulus checks).
 */
import { createHash, randomBytes } from "node:crypto";

const Q = 3329;
const N = 256;
const K = 3; // ML-KEM-768
const ETA1 = 2;
const ETA2 = 2;
const DU = 10;
const DV = 4;

export const MLKEM768_EK_BYTES = 384 * K + 32; // 1184
export const MLKEM768_DK_BYTES = 768 * K + 96; // 2400
export const MLKEM768_CT_BYTES = 32 * (DU * K + DV); // 1088
export const MLKEM768_SS_BYTES = 32;

// ------------------------------------------------------------------ hash / XOF

const sha3_256 = (data: Uint8Array): Buffer => createHash("sha3-256").update(data).digest();
const sha3_512 = (data: Uint8Array): Buffer => createHash("sha3-512").update(data).digest();
const shake256 = (data: Uint8Array, outputLength: number): Buffer =>
  createHash("shake256", { outputLength }).update(data).digest();
const shake128 = (data: Uint8Array, outputLength: number): Buffer =>
  createHash("shake128", { outputLength }).update(data).digest();

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

// ------------------------------------------------------------------ arithmetic

const modQ = (x: number): number => {
  const r = x % Q;
  return r < 0 ? r + Q : r;
};

/** 7-bit reversal for FIPS 203 NTT root indexing. */
function bitRev7(x: number): number {
  let r = 0;
  for (let i = 0; i < 7; i++) r = (r << 1) | ((x >> i) & 1);
  return r;
}

function powMod(base: number, exp: number, mod: number): number {
  let result = 1;
  let b = base % mod;
  let e = exp;
  while (e > 0) {
    if (e & 1) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1;
  }
  return result;
}

/** ZETAS[i] = 17^{BitRev7(i)} mod 3329 for i = 0..127 (FIPS 203 Section 4.3). */
const ZETAS = new Int32Array(128);
/** GAMMAS[i] = 17^{2*BitRev7(i) + 1} mod 3329 for i = 0..127 (Algorithm 11). */
const GAMMAS = new Int32Array(128);
for (let i = 0; i < 128; i++) {
  const br = bitRev7(i);
  ZETAS[i] = powMod(17, br, Q);
  GAMMAS[i] = powMod(17, 2 * br + 1, Q);
}

/** FIPS 203 Algorithm 9: NTT(f). Returns a new Int32Array(256). */
function ntt(input: Int32Array): Int32Array {
  const f = Int32Array.from(input);
  let i = 1;
  for (let len = 128; len >= 2; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS[i++];
      for (let j = start; j < start + len; j++) {
        const t = (zeta * f[j + len]) % Q;
        let diff = f[j] - t;
        if (diff < 0) diff += Q;
        let sum = f[j] + t;
        if (sum >= Q) sum -= Q;
        f[j + len] = diff;
        f[j] = sum;
      }
    }
  }
  return f;
}

/** FIPS 203 Algorithm 10: NTT^{-1}(f). Returns a new Int32Array(256). */
function invNtt(input: Int32Array): Int32Array {
  const f = Int32Array.from(input);
  let i = 127;
  for (let len = 2; len <= 128; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS[i--];
      for (let j = start; j < start + len; j++) {
        const t = f[j];
        let sum = t + f[j + len];
        if (sum >= Q) sum -= Q;
        f[j] = sum;
        let diff = f[j + len] - t;
        if (diff < 0) diff += Q;
        f[j + len] = (diff * zeta) % Q;
      }
    }
  }
  // 3303 === 128^{-1} mod 3329
  for (let j = 0; j < N; j++) f[j] = (f[j] * 3303) % Q;
  return f;
}

/** FIPS 203 Algorithms 11 & 12: MultiplyNTTs(f, g). */
function multiplyNtts(f: Int32Array, g: Int32Array): Int32Array {
  const h = new Int32Array(N);
  for (let i = 0; i < 128; i++) {
    const a0 = f[2 * i];
    const a1 = f[2 * i + 1];
    const b0 = g[2 * i];
    const b1 = g[2 * i + 1];
    const gamma = GAMMAS[i];
    h[2 * i] = (a0 * b0 + ((a1 * b1) % Q) * gamma) % Q;
    h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q;
  }
  return h;
}

function polyAdd(a: Int32Array, b: Int32Array): Int32Array {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    const s = a[i] + b[i];
    out[i] = s >= Q ? s - Q : s;
  }
  return out;
}

function polySub(a: Int32Array, b: Int32Array): Int32Array {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    const d = a[i] - b[i];
    out[i] = d < 0 ? d + Q : d;
  }
  return out;
}

// ------------------------------------------------------------------ sampling

/** FIPS 203 Algorithm 7: SampleNTT(XOF(rho || b1 || b2)). */
function sampleNtt(rho: Uint8Array, b1: number, b2: number): Int32Array {
  const seed = new Uint8Array(34);
  seed.set(rho, 0);
  seed[32] = b1;
  seed[33] = b2;
  // 840 bytes yields 560 12-bit candidates (expected ~455 accepted; >256 w.p. 1 - 2^-100).
  // Extend outputLength if a degenerate seed ever falls short.
  for (let outLen = 840; ; outLen += 336) {
    const buf = shake128(seed, outLen);
    const a = new Int32Array(N);
    let i = 0;
    let j = 0;
    while (j < N && i + 2 < buf.length) {
      const d1 = buf[i] + 256 * (buf[i + 1] & 0x0f);
      const d2 = (buf[i + 1] >> 4) + 16 * buf[i + 2];
      if (d1 < Q) a[j++] = d1;
      if (d2 < Q && j < N) a[j++] = d2;
      i += 3;
    }
    if (j === N) return a;
  }
}

/** FIPS 203 Algorithm 8: SamplePolyCBD_eta(B) for eta = 2 (128 bytes). */
function samplePolyCbd2(bytes: Uint8Array): Int32Array {
  const f = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    const bitOff = i * 4;
    const byte = bytes[bitOff >> 3];
    const nib = (byte >> (bitOff & 7)) & 0x0f;
    const x = (nib & 1) + ((nib >> 1) & 1);
    const y = ((nib >> 2) & 1) + ((nib >> 3) & 1);
    f[i] = modQ(x - y);
  }
  return f;
}

function prf(eta: number, s: Uint8Array, b: number): Buffer {
  const input = new Uint8Array(33);
  input.set(s, 0);
  input[32] = b & 0xff;
  return shake256(input, 64 * eta);
}

// ------------------------------------------------------------------ codecs

/** Exact integer Compress_d(x) = round((2^d / q) * x) mod 2^d (FIPS 203 §4.2.1). */
function compress(x: number, d: number): number {
  const mask = (1 << d) - 1;
  return Math.floor((x * (1 << (d + 1)) + Q) / (2 * Q)) & mask;
}

/** Exact integer Decompress_d(y) = round((q / 2^d) * y) (FIPS 203 §4.2.1). */
function decompress(y: number, d: number): number {
  return (y * Q + (1 << (d - 1))) >> d;
}

/** FIPS 203 Algorithm 5: ByteEncode_d(F). */
function byteEncode(f: Int32Array, d: number): Uint8Array {
  const out = new Uint8Array(32 * d);
  let bitPos = 0;
  for (let i = 0; i < N; i++) {
    let a = f[i];
    for (let j = 0; j < d; j++) {
      if (a & 1) out[bitPos >> 3] |= 1 << (bitPos & 7);
      a >>= 1;
      bitPos++;
    }
  }
  return out;
}

/** FIPS 203 Algorithm 6: ByteDecode_d(B). For d = 12, enforces modulus check (< Q) when `strict` is true. */
function byteDecode(bytes: Uint8Array, offset: number, d: number, strict = false): Int32Array {
  const f = new Int32Array(N);
  let bitPos = offset * 8;
  for (let i = 0; i < N; i++) {
    let v = 0;
    for (let j = 0; j < d; j++) {
      const bit = (bytes[bitPos >> 3] >> (bitPos & 7)) & 1;
      v |= bit << j;
      bitPos++;
    }
    if (d === 12) {
      if (strict && v >= Q) throw new Error("ML-KEM-768 public key failed FIPS 203 modulus check");
      v %= Q;
    }
    f[i] = v;
  }
  return f;
}

// ------------------------------------------------------------------ K-PKE

function kpkeKeyGen(d: Uint8Array): { ekPke: Uint8Array; dkPke: Uint8Array } {
  const expanded = sha3_512(concatBytes(d, Uint8Array.of(K)));
  const rho = expanded.subarray(0, 32);
  const sigma = expanded.subarray(32, 64);

  const aHat: Int32Array[][] = [];
  for (let i = 0; i < K; i++) {
    aHat[i] = [];
    for (let j = 0; j < K; j++) aHat[i][j] = sampleNtt(rho, j, i);
  }

  let nonce = 0;
  const sHat: Int32Array[] = [];
  for (let i = 0; i < K; i++) sHat.push(ntt(samplePolyCbd2(prf(ETA1, sigma, nonce++))));
  const eHat: Int32Array[] = [];
  for (let i = 0; i < K; i++) eHat.push(ntt(samplePolyCbd2(prf(ETA1, sigma, nonce++))));

  const tHat: Int32Array[] = [];
  for (let i = 0; i < K; i++) {
    let acc = eHat[i];
    for (let j = 0; j < K; j++) acc = polyAdd(acc, multiplyNtts(aHat[i][j], sHat[j]));
    tHat.push(acc);
  }

  const ekParts: Uint8Array[] = tHat.map((p) => byteEncode(p, 12));
  ekParts.push(rho);
  const dkParts: Uint8Array[] = sHat.map((p) => byteEncode(p, 12));
  return { ekPke: concatBytes(...ekParts), dkPke: concatBytes(...dkParts) };
}

function kpkeEncrypt(ekPke: Uint8Array, m: Uint8Array, r: Uint8Array, strictEk = false): Uint8Array {
  const tHat: Int32Array[] = [];
  for (let i = 0; i < K; i++) tHat.push(byteDecode(ekPke, i * 384, 12, strictEk));
  const rho = ekPke.subarray(384 * K, 384 * K + 32);

  const aHatT: Int32Array[][] = [];
  for (let i = 0; i < K; i++) {
    aHatT[i] = [];
    // Transpose of A: SampleNTT(rho, i, j)
    for (let j = 0; j < K; j++) aHatT[i][j] = sampleNtt(rho, i, j);
  }

  let nonce = 0;
  const yHat: Int32Array[] = [];
  for (let i = 0; i < K; i++) yHat.push(ntt(samplePolyCbd2(prf(ETA1, r, nonce++))));
  const e1: Int32Array[] = [];
  for (let i = 0; i < K; i++) e1.push(samplePolyCbd2(prf(ETA2, r, nonce++)));
  const e2 = samplePolyCbd2(prf(ETA2, r, nonce++));

  // u = NTT^{-1}(A^T * yHat) + e1
  const u: Int32Array[] = [];
  for (let i = 0; i < K; i++) {
    let acc: Int32Array = new Int32Array(N);
    for (let j = 0; j < K; j++) acc = polyAdd(acc, multiplyNtts(aHatT[i][j], yHat[j]));
    u.push(polyAdd(invNtt(acc), e1[i]));
  }

  // mu = Decompress_1(ByteDecode_1(m))
  const mBits = byteDecode(m, 0, 1);
  const mu = new Int32Array(N);
  for (let i = 0; i < N; i++) mu[i] = decompress(mBits[i], 1);

  // v = NTT^{-1}(tHat^T * yHat) + e2 + mu
  let vAcc: Int32Array = new Int32Array(N);
  for (let i = 0; i < K; i++) vAcc = polyAdd(vAcc, multiplyNtts(tHat[i], yHat[i]));
  const v = polyAdd(polyAdd(invNtt(vAcc), e2), mu);

  const cParts: Uint8Array[] = [];
  for (let i = 0; i < K; i++) {
    const cu = new Int32Array(N);
    for (let j = 0; j < N; j++) cu[j] = compress(u[i][j], DU);
    cParts.push(byteEncode(cu, DU));
  }
  const cv = new Int32Array(N);
  for (let j = 0; j < N; j++) cv[j] = compress(v[j], DV);
  cParts.push(byteEncode(cv, DV));
  return concatBytes(...cParts);
}

function kpkeDecrypt(dkPke: Uint8Array, c: Uint8Array): Uint8Array {
  const u: Int32Array[] = [];
  for (let i = 0; i < K; i++) {
    const raw = byteDecode(c, i * 32 * DU, DU);
    const du = new Int32Array(N);
    for (let j = 0; j < N; j++) du[j] = decompress(raw[j], DU);
    u.push(du);
  }
  const rawV = byteDecode(c, 32 * DU * K, DV);
  const v = new Int32Array(N);
  for (let j = 0; j < N; j++) v[j] = decompress(rawV[j], DV);

  const sHat: Int32Array[] = [];
  for (let i = 0; i < K; i++) sHat.push(byteDecode(dkPke, i * 384, 12));

  let acc: Int32Array = new Int32Array(N);
  for (let i = 0; i < K; i++) acc = polyAdd(acc, multiplyNtts(sHat[i], ntt(u[i])));
  const w = polySub(v, invNtt(acc));

  const m = new Int32Array(N);
  for (let j = 0; j < N; j++) m[j] = compress(w[j], 1);
  return byteEncode(m, 1);
}

// ------------------------------------------------------------------ ML-KEM-768

/** FIPS 203 Algorithm 16: ML-KEM.KeyGen_internal(d, z). */
export function mlkem768KeyGenFromSeed(d: Uint8Array, z: Uint8Array): { ek: Buffer; dk: Buffer } {
  if (d.length !== 32 || z.length !== 32) throw new Error("ML-KEM-768 seed requires 32-byte d and 32-byte z");
  const { ekPke, dkPke } = kpkeKeyGen(d);
  const hEk = sha3_256(ekPke);
  const dk = concatBytes(dkPke, ekPke, hEk, z);
  return { ek: Buffer.from(ekPke), dk: Buffer.from(dk) };
}

/** Validate an ML-KEM-768 encapsulation key (FIPS 203 Section 7.2). */
export function validateMlkem768Ek(ek: Uint8Array): void {
  if (ek.length !== MLKEM768_EK_BYTES) {
    throw new Error(`ML-KEM-768 encapsulation key must be ${MLKEM768_EK_BYTES} bytes`);
  }
  for (let i = 0; i < K; i++) byteDecode(ek, i * 384, 12, true);
}

/** FIPS 203 Algorithm 17: ML-KEM.Encaps_internal(ek, m). */
export function mlkem768Encapsulate(ek: Uint8Array, seedM?: Uint8Array): { ct: Buffer; ss: Buffer } {
  validateMlkem768Ek(ek);
  const m = seedM ?? randomBytes(32);
  if (m.length !== 32) throw new Error("ML-KEM-768 encapsulation randomness must be 32 bytes");
  const g = sha3_512(concatBytes(m, sha3_256(ek)));
  const ss = Buffer.from(g.subarray(0, 32));
  const r = g.subarray(32, 64);
  const ct = Buffer.from(kpkeEncrypt(ek, m, r, false));
  return { ct, ss };
}

/** FIPS 203 Algorithm 18: ML-KEM.Decaps_internal(dk, c) with constant-time implicit rejection. */
export function mlkem768Decapsulate(dk: Uint8Array, ct: Uint8Array): Buffer {
  if (dk.length !== MLKEM768_DK_BYTES) throw new Error(`ML-KEM-768 decapsulation key must be ${MLKEM768_DK_BYTES} bytes`);
  if (ct.length !== MLKEM768_CT_BYTES) throw new Error(`ML-KEM-768 ciphertext must be ${MLKEM768_CT_BYTES} bytes`);

  const dkPke = dk.subarray(0, 384 * K);
  const ekPke = dk.subarray(384 * K, 768 * K + 32);
  const h = dk.subarray(768 * K + 32, 768 * K + 64);
  const z = dk.subarray(768 * K + 64, 768 * K + 96);

  const mPrime = kpkeDecrypt(dkPke, ct);
  const gPrime = sha3_512(concatBytes(mPrime, h));
  const kPrime = gPrime.subarray(0, 32);
  const rPrime = gPrime.subarray(32, 64);
  const kBar = shake256(concatBytes(z, ct), 32);
  const cPrime = kpkeEncrypt(ekPke, mPrime, rPrime, false);

  // Constant-time comparison and selection (implicit rejection on mismatch).
  let diff = 0;
  for (let i = 0; i < MLKEM768_CT_BYTES; i++) diff |= ct[i] ^ cPrime[i];
  // eqMask = 0xff when diff === 0, else 0x00
  const eqBit = ((diff | -diff) >>> 31) ^ 1;
  const eqMask = -eqBit & 0xff;
  const neqMask = ~eqMask & 0xff;
  const out = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    out[i] = (kPrime[i] & eqMask) | (kBar[i] & neqMask);
  }
  return out;
}
