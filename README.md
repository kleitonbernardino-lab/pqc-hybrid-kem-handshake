# pqc-hybrid-kem-handshake

[![CI](https://github.com/kleitonbernardino-lab/pqc-hybrid-kem-handshake/actions/workflows/ci.yml/badge.svg)](https://github.com/kleitonbernardino-lab/pqc-hybrid-kem-handshake/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Standalone educational & engineering reference demonstration of a fail-closed `X25519 + ML-KEM-768` (NIST FIPS 203) hybrid post-quantum key encapsulation handshake in TypeScript / Node.js 22.**

*Scope note: This repository is a cleanroom educational demonstration of the hybrid classical + post-quantum key-establishment pattern used in my systems; production configurations, key-rotation policies, and private services are not public.*

---

## 1. Security Architecture & Combiner Design

To defend against harvest-now-decrypt-later quantum adversaries without sacrificing classical elliptic-curve assurances, this module pairs:
- **Classical ECDH:** Native OpenSSL/Node.js `X25519` (`node:crypto`, RFC 7748 / RFC 8410) with explicit all-zero shared-secret rejection.
- **Post-Quantum KEM:** Audited [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) `ML-KEM-768` (NIST FIPS 203, Module-LWE security category 3) — zero custom lattice arithmetic.
- **Transcript-Bound Combiner (`HKDF-SHA256`):** Concatenates `ss_mlkem || ss_x25519` as input keying material and binds a length-delimited `SHA-256` transcript digest over `(protocol_label, pk_eph_x25519, pk_rec_x25519, ct_mlkem, pk_rec_mlkem, context_info)`, deriving disjoint 256-bit `sessionKey` and `confirmKey` outputs.
- **Fail-Closed Key Confirmation (`HMAC-SHA256` + `timingSafeEqual`):** Because FIPS 203 `ML-KEM.Decaps` uses implicit rejection (returning a pseudorandom key on tampered ciphertexts), `hybridDecapsulate` verifies a constant-time `HMAC-SHA256` confirmation tag and zeroizes buffers before throwing on any ciphertext, public-key, or context mismatch.

---

## 2. Quickstart

Prerequisites: Node.js ≥ 22.

```bash
git clone https://github.com/kleitonbernardino-lab/pqc-hybrid-kem-handshake.git
cd pqc-hybrid-kem-handshake
npm install
npm test
npm run bench
```

```typescript
import {
  generateHybridKeyPair,
  hybridEncapsulate,
  hybridDecapsulate,
} from "./src/hybrid_kem.js";

const recipient = generateHybridKeyPair();
const context = Buffer.from("api-channel-v1:/session", "utf8");

const bundle = hybridEncapsulate(recipient, context);
const recoveredSecret = hybridDecapsulate(recipient, bundle, context);
// recoveredSecret matches bundle.sharedSecret (32 bytes); any bit flip throws fail-closed
```

---

## 3. Reproducible Wire Sizes & Host Benchmark (`npm run bench`, 250 iterations, Node.js 22)

| Artifact / Operation | Measured Value | Notes |
|---|---:|---|
| Recipient Public Bundle (`X25519` 32 B + `ML-KEM-768` 1,184 B) | **`1,216 bytes`** | Static/semi-static recipient advertisement |
| Encapsulation Wire Payload (`eph X25519` 32 B + `ML-KEM ct` 1,088 B + `HMAC` 32 B) | **`1,152 bytes`** | Single-flight client->server handshake payload |
| Derived Session Secret | **`32 bytes`** | 256-bit `HKDF-SHA256` session key |
| `generateHybridKeyPair()` mean latency | **`1.067 ms`** | Pure JS `@noble/post-quantum` + native `X25519` |
| `hybridEncapsulate()` mean latency | **`1.533 ms`** | Ephemeral `X25519` + `ML-KEM.Encaps` + `HKDF` + `HMAC` |
| `hybridDecapsulate()` mean latency | **`1.478 ms`** | `X25519` + `ML-KEM.Decaps` + `HKDF` + constant-time `HMAC` |
| Full Keygen + Encap + Decap Round-Trip | **`4.077 ms`** | Single core on Intel Core i5-10400F (Windows x64) |

---

## 4. Verification Suite (`6/6` Node.js Test Runner Suites)
- Deterministic 64-byte `ML-KEM-768` + 32-byte `X25519` seed reproducibility check (note: tests internal determinism rather than an external NIST ACVP vector file).
- End-to-end encapsulate/decapsulate session key equality with channel-binding context.
- Fail-closed rejection on 1-bit tampered `ML-KEM-768` ciphertext.
- Fail-closed rejection on substituted `X25519` ephemeral public key.
- Fail-closed rejection on mismatched transcript context or wrong recipient keypair.
- Fail-closed rejection on all-zero low-order `X25519` public key and truncated buffers.

---

## 5. License

MIT License. See [LICENSE](LICENSE) for details.
