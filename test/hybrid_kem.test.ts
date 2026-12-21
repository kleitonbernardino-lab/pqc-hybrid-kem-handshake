import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import {
  CONFIRMATION_TAG_BYTES,
  MLKEM768_CIPHERTEXT_BYTES,
  MLKEM768_PUBLIC_KEY_BYTES,
  MLKEM768_SECRET_KEY_BYTES,
  SHARED_SECRET_BYTES,
  X25519_RAW_PUBLIC_BYTES,
  generateHybridKeyPair,
  hybridDecapsulate,
  hybridEncapsulate,
} from "../src/hybrid_kem.js";

test("deterministic FIPS 203 ML-KEM-768 + X25519 KAT seed reproducibility", () => {
  const mlkemSeed64 = new Uint8Array(64);
  const x25519Seed32 = new Uint8Array(32);
  for (let i = 0; i < 64; i++) mlkemSeed64[i] = (i * 7 + 3) & 0xff;
  for (let i = 0; i < 32; i++) x25519Seed32[i] = (i * 11 + 5) & 0xff;

  const kp1 = generateHybridKeyPair({ mlkemSeed64, x25519Seed32 });
  const kp2 = generateHybridKeyPair({ mlkemSeed64, x25519Seed32 });

  assert.equal(kp1.mlkemPublicKey.byteLength, MLKEM768_PUBLIC_KEY_BYTES);
  assert.equal(kp1.mlkemSecretKey.byteLength, MLKEM768_SECRET_KEY_BYTES);
  assert.equal(kp1.x25519PublicKey.byteLength, X25519_RAW_PUBLIC_BYTES);

  const d1 = createHash("sha256").update(kp1.mlkemPublicKey).digest("hex");
  const d2 = createHash("sha256").update(kp2.mlkemPublicKey).digest("hex");
  assert.equal(d1, d2);
  assert.deepEqual(kp1.x25519PublicKey, kp2.x25519PublicKey);
});

test("end-to-end hybrid encapsulate and decapsulate round-trip", () => {
  const alice = generateHybridKeyPair();
  const ctx = Buffer.from("channel-binding:/v1/session:client-hello-hash", "utf8");

  const enc = hybridEncapsulate(alice, ctx);
  assert.equal(enc.ephemeralX25519PublicKey.byteLength, X25519_RAW_PUBLIC_BYTES);
  assert.equal(enc.mlkemCiphertext.byteLength, MLKEM768_CIPHERTEXT_BYTES);
  assert.equal(enc.confirmationTag.byteLength, CONFIRMATION_TAG_BYTES);
  assert.equal(enc.sharedSecret.byteLength, SHARED_SECRET_BYTES);

  const decSecret = hybridDecapsulate(
    alice,
    {
      ephemeralX25519PublicKey: enc.ephemeralX25519PublicKey,
      mlkemCiphertext: enc.mlkemCiphertext,
      confirmationTag: enc.confirmationTag,
    },
    ctx
  );
  assert.deepEqual(decSecret, enc.sharedSecret);
});

test("fail-closed rejection on tampered ML-KEM-768 ciphertext", () => {
  const alice = generateHybridKeyPair();
  const enc = hybridEncapsulate(alice);
  const tamperedCt = new Uint8Array(enc.mlkemCiphertext);
  tamperedCt[411] ^= 0x01;

  assert.throws(
    () =>
      hybridDecapsulate(alice, {
        ephemeralX25519PublicKey: enc.ephemeralX25519PublicKey,
        mlkemCiphertext: tamperedCt,
        confirmationTag: enc.confirmationTag,
      }),
    /Fail-closed rejection/
  );
});

test("fail-closed rejection on tampered X25519 ephemeral public key", () => {
  const alice = generateHybridKeyPair();
  const enc = hybridEncapsulate(alice);
  const other = generateHybridKeyPair();

  assert.throws(
    () =>
      hybridDecapsulate(alice, {
        ephemeralX25519PublicKey: other.x25519PublicKey,
        mlkemCiphertext: enc.mlkemCiphertext,
        confirmationTag: enc.confirmationTag,
      }),
    /Fail-closed rejection/
  );
});

test("fail-closed rejection on mismatched transcript context or wrong recipient", () => {
  const alice = generateHybridKeyPair();
  const mallory = generateHybridKeyPair();
  const ctxA = Buffer.from("session-a", "utf8");
  const ctxB = Buffer.from("session-b", "utf8");
  const enc = hybridEncapsulate(alice, ctxA);

  assert.throws(
    () => hybridDecapsulate(alice, enc, ctxB),
    /Fail-closed rejection/
  );
  assert.throws(
    () => hybridDecapsulate(mallory, enc, ctxA),
    /Fail-closed rejection/
  );
});

test("fail-closed rejection on all-zero X25519 public key and truncated buffers", () => {
  const alice = generateHybridKeyPair();
  const enc = hybridEncapsulate(alice);

  assert.throws(
    () =>
      hybridEncapsulate({
        x25519PublicKey: new Uint8Array(32),
        mlkemPublicKey: alice.mlkemPublicKey,
      }),
    /all-zero/
  );

  assert.throws(
    () =>
      hybridDecapsulate(alice, {
        ephemeralX25519PublicKey: enc.ephemeralX25519PublicKey.slice(0, 31),
        mlkemCiphertext: enc.mlkemCiphertext,
        confirmationTag: enc.confirmationTag,
      }),
    RangeError
  );
});
