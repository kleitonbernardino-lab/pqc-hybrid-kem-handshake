/**
 * Educational reference demonstration of a hybrid classical + post-quantum
 * Key Encapsulation Mechanism (X25519 + NIST FIPS 203 ML-KEM-768) with a
 * transcript-bound HKDF-SHA256 combiner and authenticated confirmation tag.
 *
 * Uses standard audited primitives only (`node:crypto` X25519/HKDF/HMAC and
 * `@noble/post-quantum` ML-KEM-768) — zero custom lattice or curve arithmetic.
 */
import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { ml_kem768 } from "@noble/post-quantum/ml-kem";

export const MLKEM768_PUBLIC_KEY_BYTES = 1184;
export const MLKEM768_SECRET_KEY_BYTES = 2400;
export const MLKEM768_CIPHERTEXT_BYTES = 1088;
export const X25519_RAW_PUBLIC_BYTES = 32;
export const X25519_PKCS8_PRIVATE_BYTES = 48;
export const SHARED_SECRET_BYTES = 32;
export const CONFIRMATION_TAG_BYTES = 32;
export const PROTOCOL_LABEL = "HYBRID-X25519-MLKEM768-HKDF-SHA256-V1";

// ASN.1 DER prefixes for raw 32-byte X25519 SPKI public and PKCS#8 private keys (RFC 8410)
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");

export interface HybridKeyPair {
  readonly x25519PublicKey: Uint8Array;   // 32 bytes raw
  readonly x25519PrivateKey: Uint8Array;  // 48 bytes PKCS#8 DER
  readonly mlkemPublicKey: Uint8Array;    // 1,184 bytes FIPS 203 ek
  readonly mlkemSecretKey: Uint8Array;    // 2,400 bytes FIPS 203 dk
}

export interface HybridEncapsulationBundle {
  readonly ephemeralX25519PublicKey: Uint8Array; // 32 bytes
  readonly mlkemCiphertext: Uint8Array;          // 1,088 bytes
  readonly confirmationTag: Uint8Array;          // 32 bytes HMAC-SHA256 key-confirmation tag
  readonly sharedSecret: Uint8Array;             // 32 bytes session secret
}

function assertExactLength(name: string, buf: unknown, expected: number): Uint8Array {
  if (!(buf instanceof Uint8Array)) {
    throw new TypeError(`${name} must be a Uint8Array`);
  }
  if (buf.byteLength !== expected) {
    throw new RangeError(`${name} must be exactly ${expected} bytes, got ${buf.byteLength}`);
  }
  return buf;
}

function assertNonZero32(name: string, buf: Uint8Array): void {
  let acc = 0;
  for (let i = 0; i < buf.byteLength; i++) {
    acc |= buf[i];
  }
  if (acc === 0) {
    throw new Error(`Fail-closed rejection: ${name} collapsed to all-zero bytes`);
  }
}

function deriveX25519Shared(pkcs8Private: Uint8Array, rawPeerPublic: Uint8Array): Uint8Array {
  const privObj = createPrivateKey({
    key: Buffer.from(pkcs8Private),
    format: "der",
    type: "pkcs8",
  });
  const spkiDer = Buffer.concat([X25519_SPKI_PREFIX, Buffer.from(rawPeerPublic)]);
  const pubObj = createPublicKey({
    key: spkiDer,
    format: "der",
    type: "spki",
  });
  const secret = new Uint8Array(diffieHellman({ privateKey: privObj, publicKey: pubObj }));
  assertExactLength("x25519SharedSecret", secret, 32);
  assertNonZero32("x25519SharedSecret", secret);
  return secret;
}

function combineHybridSecrets(
  mlkemShared: Uint8Array,
  x25519Shared: Uint8Array,
  mlkemCiphertext: Uint8Array,
  mlkemRecipientPublic: Uint8Array,
  ephemeralX25519Public: Uint8Array,
  recipientX25519Public: Uint8Array,
  contextInfo: Uint8Array
): { sessionKey: Uint8Array; confirmKey: Uint8Array } {
  const ikm = Buffer.concat([Buffer.from(mlkemShared), Buffer.from(x25519Shared)]);
  const ctxLenBuf = Buffer.alloc(4);
  ctxLenBuf.writeUInt32BE(contextInfo.byteLength, 0);

  // Length-delimited SHA-256 transcript hash (70-byte HKDF info <= OpenSSL 1024-byte HKDF info bound)
  const transcriptDigest = createHash("sha256")
    .update(PROTOCOL_LABEL, "utf8")
    .update(Buffer.from(ephemeralX25519Public))
    .update(Buffer.from(recipientX25519Public))
    .update(Buffer.from(mlkemCiphertext))
    .update(Buffer.from(mlkemRecipientPublic))
    .update(ctxLenBuf)
    .update(Buffer.from(contextInfo))
    .digest();

  const hkdfInfo = Buffer.concat([
    Buffer.from(PROTOCOL_LABEL + ":", "utf8"),
    transcriptDigest,
  ]);

  const derived64 = new Uint8Array(
    hkdfSync("sha256", ikm, Buffer.from(PROTOCOL_LABEL, "utf8"), hkdfInfo, 64)
  );
  ikm.fill(0);
  return {
    sessionKey: derived64.slice(0, 32),
    confirmKey: derived64.slice(32, 64),
  };
}

/**
 * Generates a hybrid X25519 + ML-KEM-768 recipient keypair.
 * Optional deterministic seeds (64B ML-KEM seed + 32B X25519 seed) are supported
 * strictly for reproducible Known-Answer Test (KAT) verification.
 */
export function generateHybridKeyPair(deterministicSeeds?: {
  mlkemSeed64: Uint8Array;
  x25519Seed32: Uint8Array;
}): HybridKeyPair {
  let mlkemKeys: { publicKey: Uint8Array; secretKey: Uint8Array };
  let xPubRaw: Uint8Array;
  let xPrivPkcs8: Uint8Array;

  if (deterministicSeeds) {
    const mSeed = assertExactLength("mlkemSeed64", deterministicSeeds.mlkemSeed64, 64);
    const xSeed = assertExactLength("x25519Seed32", deterministicSeeds.x25519Seed32, 32);
    mlkemKeys = ml_kem768.keygen(mSeed);
    xPrivPkcs8 = new Uint8Array(Buffer.concat([X25519_PKCS8_PREFIX, Buffer.from(xSeed)]));
    const privObj = createPrivateKey({ key: Buffer.from(xPrivPkcs8), format: "der", type: "pkcs8" });
    const spki = createPublicKey(privObj).export({ format: "der", type: "spki" }) as Buffer;
    xPubRaw = new Uint8Array(spki.subarray(X25519_SPKI_PREFIX.byteLength));
  } else {
    mlkemKeys = ml_kem768.keygen(new Uint8Array(randomBytes(64)));
    const { publicKey, privateKey } = generateKeyPairSync("x25519");
    const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
    xPubRaw = new Uint8Array(spki.subarray(X25519_SPKI_PREFIX.byteLength));
    xPrivPkcs8 = new Uint8Array(privateKey.export({ format: "der", type: "pkcs8" }) as Buffer);
  }

  assertExactLength("mlkemPublicKey", mlkemKeys.publicKey, MLKEM768_PUBLIC_KEY_BYTES);
  assertExactLength("mlkemSecretKey", mlkemKeys.secretKey, MLKEM768_SECRET_KEY_BYTES);
  assertExactLength("x25519PublicKey", xPubRaw, X25519_RAW_PUBLIC_BYTES);
  assertExactLength("x25519PrivateKey", xPrivPkcs8, X25519_PKCS8_PRIVATE_BYTES);

  return {
    x25519PublicKey: xPubRaw,
    x25519PrivateKey: xPrivPkcs8,
    mlkemPublicKey: mlkemKeys.publicKey,
    mlkemSecretKey: mlkemKeys.secretKey,
  };
}

/**
 * Encapsulates a hybrid 256-bit session secret to the recipient's public keys,
 * returning the wire payload (ephemeral X25519 public key + ML-KEM-768 ciphertext
 * + HMAC-SHA256 confirmation tag) and the derived session key.
 */
export function hybridEncapsulate(
  recipient: Pick<HybridKeyPair, "x25519PublicKey" | "mlkemPublicKey">,
  contextInfo: Uint8Array = new Uint8Array(0)
): HybridEncapsulationBundle {
  const recXPub = assertExactLength("recipient.x25519PublicKey", recipient.x25519PublicKey, X25519_RAW_PUBLIC_BYTES);
  const recMPub = assertExactLength("recipient.mlkemPublicKey", recipient.mlkemPublicKey, MLKEM768_PUBLIC_KEY_BYTES);
  if (!(contextInfo instanceof Uint8Array)) {
    throw new TypeError("contextInfo must be a Uint8Array");
  }
  assertNonZero32("recipient.x25519PublicKey", recXPub);

  const { publicKey: ephPubObj, privateKey: ephPrivObj } = generateKeyPairSync("x25519");
  const ephSpki = ephPubObj.export({ format: "der", type: "spki" }) as Buffer;
  const ephXPub = new Uint8Array(ephSpki.subarray(X25519_SPKI_PREFIX.byteLength));
  const ephXPkcs8 = new Uint8Array(ephPrivObj.export({ format: "der", type: "pkcs8" }) as Buffer);

  const xShared = deriveX25519Shared(ephXPkcs8, recXPub);
  ephXPkcs8.fill(0);

  const { cipherText, sharedSecret: mShared } = ml_kem768.encapsulate(recMPub, new Uint8Array(randomBytes(32)));
  assertExactLength("mlkemCiphertext", cipherText, MLKEM768_CIPHERTEXT_BYTES);
  assertExactLength("mlkemSharedSecret", mShared, 32);

  const { sessionKey, confirmKey } = combineHybridSecrets(
    mShared,
    xShared,
    cipherText,
    recMPub,
    ephXPub,
    recXPub,
    contextInfo
  );
  mShared.fill(0);
  xShared.fill(0);

  const tag = new Uint8Array(
    createHmac("sha256", Buffer.from(confirmKey))
      .update(PROTOCOL_LABEL)
      .update(Buffer.from(ephXPub))
      .update(Buffer.from(cipherText))
      .update(Buffer.from(contextInfo))
      .digest()
  );
  confirmKey.fill(0);

  return {
    ephemeralX25519PublicKey: ephXPub,
    mlkemCiphertext: cipherText,
    confirmationTag: tag,
    sharedSecret: sessionKey,
  };
}

/**
 * Decapsulates and authenticates a hybrid encapsulation payload.
 * Enforces fail-closed semantics: any length mismatch, low-order X25519 point,
 * tampered ML-KEM ciphertext (implicit rejection -> mismatched confirmKey),
 * tampered ephemeral public key, or mismatched context throws an Error and
 * never returns an unauthenticated key.
 */
export function hybridDecapsulate(
  recipient: HybridKeyPair,
  wirePayload: Pick<HybridEncapsulationBundle, "ephemeralX25519PublicKey" | "mlkemCiphertext" | "confirmationTag">,
  contextInfo: Uint8Array = new Uint8Array(0)
): Uint8Array {
  const recXPub = assertExactLength("recipient.x25519PublicKey", recipient.x25519PublicKey, X25519_RAW_PUBLIC_BYTES);
  const recXPriv = assertExactLength("recipient.x25519PrivateKey", recipient.x25519PrivateKey, X25519_PKCS8_PRIVATE_BYTES);
  const recMPub = assertExactLength("recipient.mlkemPublicKey", recipient.mlkemPublicKey, MLKEM768_PUBLIC_KEY_BYTES);
  const recMSec = assertExactLength("recipient.mlkemSecretKey", recipient.mlkemSecretKey, MLKEM768_SECRET_KEY_BYTES);

  const ephXPub = assertExactLength(
    "wirePayload.ephemeralX25519PublicKey",
    wirePayload.ephemeralX25519PublicKey,
    X25519_RAW_PUBLIC_BYTES
  );
  const mCt = assertExactLength("wirePayload.mlkemCiphertext", wirePayload.mlkemCiphertext, MLKEM768_CIPHERTEXT_BYTES);
  const tag = assertExactLength("wirePayload.confirmationTag", wirePayload.confirmationTag, CONFIRMATION_TAG_BYTES);
  if (!(contextInfo instanceof Uint8Array)) {
    throw new TypeError("contextInfo must be a Uint8Array");
  }
  assertNonZero32("wirePayload.ephemeralX25519PublicKey", ephXPub);

  const xShared = deriveX25519Shared(recXPriv, ephXPub);
  const mShared = ml_kem768.decapsulate(mCt, recMSec);

  const { sessionKey, confirmKey } = combineHybridSecrets(
    mShared,
    xShared,
    mCt,
    recMPub,
    ephXPub,
    recXPub,
    contextInfo
  );
  mShared.fill(0);
  xShared.fill(0);

  const expectedTag = new Uint8Array(
    createHmac("sha256", Buffer.from(confirmKey))
      .update(PROTOCOL_LABEL)
      .update(Buffer.from(ephXPub))
      .update(Buffer.from(mCt))
      .update(Buffer.from(contextInfo))
      .digest()
  );
  confirmKey.fill(0);

  if (!timingSafeEqual(Buffer.from(expectedTag), Buffer.from(tag))) {
    sessionKey.fill(0);
    throw new Error("Fail-closed rejection: hybrid key confirmation tag mismatch");
  }

  return sessionKey;
}
