/**
 *
 * Registered CWT header keys
 *
 */
export enum RegisteredCwtHeaderClaimKey {
  Algorithm = 1,
  Critical = 2,
  ContentType = 3,
  KeyId = 4,
  Iv = 5,
  PartialIv = 6,
  CounterSignature = 7,
  CounterSignature0 = 9,
  CounterSignatureV2 = 11,
  CounterSignature0V2 = 12,
  Typ = 16,
  X5Bag = 32,
  X5Chain = 33,
  X5T = 34,
  X5U = 35,
}

export enum SignatureAlgorithm {
  EdDSA = -8,
  ES256 = -7,
  ES384 = -35,
  ES512 = -36,
  /** RFC 9864 § 2.1: ECDSA using P-256 and SHA-256. */
  ESP256 = -9,
  /** RFC 9864 § 2.1: ECDSA using P-384 and SHA-384. */
  ESP384 = -51,
  /** RFC 9864 § 2.1: ECDSA using P-521 and SHA-512. */
  ESP512 = -52,
  /** RFC 9864 § 2.1: ECDSA using BrainpoolP256r1 and SHA-256. */
  ESB256 = -265,
  /** RFC 9864 § 2.1: ECDSA using BrainpoolP320r1 and SHA-384. */
  ESB320 = -266,
  /** RFC 9864 § 2.1: ECDSA using BrainpoolP384r1 and SHA-384. */
  ESB384 = -267,
  /** RFC 9864 § 2.1: ECDSA using BrainpoolP512r1 and SHA-512. */
  ESB512 = -268,
  /** RFC 9864 § 2.2: EdDSA using the Ed25519 parameter set. */
  Ed25519 = -19,
  /** RFC 9864 § 2.2: EdDSA using the Ed448 parameter set. */
  Ed448 = -53,
  /** RFC 9964 § 5: ML-DSA with an empty context string. */
  'ML-DSA-44' = -48,
  'ML-DSA-65' = -49,
  'ML-DSA-87' = -50,
  PS256 = -37,
  PS384 = -38,
  PS512 = -39,
  RS256 = -257,
  RS384 = -258,
  RS512 = -259,
}

export enum MacAlgorithm {
  HS256 = 5,
  HS384 = 6,
  HS512 = 7,
}

/** Hash algorithms, as registered in RFC 9054, e.g. for the `x5t` header (RFC 9360). */
export enum HashAlgorithm {
  SHA256 = -16,
}

export enum EncryptionAlgorithm {
  A128GCM = 1,
  A192GCM = 2,
  A256GCM = 3,
  Direct = -6,
}

export type DigestAlgorithm = 'SHA-256' | 'SHA-384' | 'SHA-512'
