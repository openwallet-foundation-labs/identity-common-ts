export enum Curve {
  'P-256' = 1,
  'P-384' = 2,
  'P-521' = 3,
  X25519 = 4,
  X448 = 5,
  Ed25519 = 6,
  Ed448 = 7,
  /** The brainpool curves are registered for EC2 keys by ISO/IEC 18013-5:2021 § 9.1.5.2. */
  BrainpoolP256r1 = 256,
  BrainpoolP320r1 = 257,
  BrainpoolP384r1 = 258,
  BrainpoolP512r1 = 259,
}
