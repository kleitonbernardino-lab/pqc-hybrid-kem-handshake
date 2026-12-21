import { performance } from "node:perf_hooks";
import {
  CONFIRMATION_TAG_BYTES,
  MLKEM768_CIPHERTEXT_BYTES,
  MLKEM768_PUBLIC_KEY_BYTES,
  MLKEM768_SECRET_KEY_BYTES,
  SHARED_SECRET_BYTES,
  X25519_PKCS8_PRIVATE_BYTES,
  X25519_RAW_PUBLIC_BYTES,
  generateHybridKeyPair,
  hybridDecapsulate,
  hybridEncapsulate,
} from "../src/hybrid_kem.js";

const N = 250;
const ctx = Buffer.from("benchmark-context-v1", "utf8");

// Warmup
const warmKp = generateHybridKeyPair();
const warmEnc = hybridEncapsulate(warmKp, ctx);
hybridDecapsulate(warmKp, warmEnc, ctx);

const tKey0 = performance.now();
const keypairs = Array.from({ length: N }, () => generateHybridKeyPair());
const keygenMs = (performance.now() - tKey0) / N;

const tEnc0 = performance.now();
const bundles = keypairs.map((kp) => hybridEncapsulate(kp, ctx));
const encapMs = (performance.now() - tEnc0) / N;

const tDec0 = performance.now();
for (let i = 0; i < N; i++) {
  hybridDecapsulate(keypairs[i], bundles[i], ctx);
}
const decapMs = (performance.now() - tDec0) / N;

const pubWireBytes = X25519_RAW_PUBLIC_BYTES + MLKEM768_PUBLIC_KEY_BYTES;
const ctWireBytes = X25519_RAW_PUBLIC_BYTES + MLKEM768_CIPHERTEXT_BYTES + CONFIRMATION_TAG_BYTES;

console.log(
  JSON.stringify(
    {
      iterations: N,
      sizes_bytes: {
        recipient_public_bundle: pubWireBytes,
        recipient_private_storage: X25519_PKCS8_PRIVATE_BYTES + MLKEM768_SECRET_KEY_BYTES,
        encapsulation_wire_payload: ctWireBytes,
        derived_session_secret: SHARED_SECRET_BYTES,
      },
      mean_latency_ms: {
        keygen: Number(keygenMs.toFixed(3)),
        encapsulate: Number(encapMs.toFixed(3)),
        decapsulate: Number(decapMs.toFixed(3)),
        full_roundtrip: Number((keygenMs + encapMs + decapMs).toFixed(3)),
      },
    },
    null,
    2
  )
);
