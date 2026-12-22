import { base64url, zBase64Url } from '@owf/identity-common'
import { CoseError } from '../error'
import { EncryptionAlgorithm, MacAlgorithm, SignatureAlgorithm } from '../headers/defaults'
import { Curve } from './curve'
import type { CoseKeyOptions } from './key'
import { KeyOps } from './key-operation'
import { KeyType } from './key-type'

const swapMap = (map: Record<string, string>) =>
  Object.fromEntries(Object.entries(map).map(([key, value]) => [value, key]))

const swapNestedMap = (nestedMap: Record<string, Record<string, unknown>>) =>
  Object.fromEntries(
    Object.entries(nestedMap).map(([category, mappings]) => [
      category,
      Object.fromEntries(Object.entries(mappings).map(([key, value]) => [value, key])),
    ])
  )

const jwkCoseKeyMap = {
  kty: {
    OKP: KeyType.Okp,
    EC: KeyType.Ec,
    OCT: KeyType.Oct,
    AKP: KeyType.Akp,
  },
  crv: {
    'P-256': Curve['P-256'],
    'P-384': Curve['P-384'],
    'P-521': Curve['P-521'],
    X25519: Curve.X25519,
    X448: Curve.X448,
    Ed25519: Curve.Ed25519,
    Ed448: Curve.Ed448,
  },
  alg: {
    EdDSA: SignatureAlgorithm.EdDSA,
    // RFC 9864 § 2.2: JOSE and COSE use the same names for the fully-specified EdDSA algorithms.
    Ed25519: SignatureAlgorithm.Ed25519,
    Ed448: SignatureAlgorithm.Ed448,
    // RFC 9964 § 5: JOSE and COSE use the same names for the ML-DSA algorithms.
    'ML-DSA-44': SignatureAlgorithm['ML-DSA-44'],
    'ML-DSA-65': SignatureAlgorithm['ML-DSA-65'],
    'ML-DSA-87': SignatureAlgorithm['ML-DSA-87'],
    ES256: SignatureAlgorithm.ES256,
    ES384: SignatureAlgorithm.ES384,
    ES512: SignatureAlgorithm.ES512,
    PS256: SignatureAlgorithm.PS256,
    PS384: SignatureAlgorithm.PS384,
    PS512: SignatureAlgorithm.PS512,
    RS256: SignatureAlgorithm.RS256,
    RS384: SignatureAlgorithm.RS384,
    RS512: SignatureAlgorithm.RS512,

    HS256: MacAlgorithm.HS256,
    HS384: MacAlgorithm.HS384,
    HS512: MacAlgorithm.HS512,

    A128GCM: EncryptionAlgorithm.A128GCM,
    A192GCM: EncryptionAlgorithm.A192GCM,
    A256GCM: EncryptionAlgorithm.A256GCM,
    Direct: EncryptionAlgorithm.Direct,
  },
  keyOps: {
    sign: KeyOps.Sign,
    verify: KeyOps.Verify,
    encrypt: KeyOps.Encrypt,
    decrypt: KeyOps.Decrypt,
    wrapKey: KeyOps.WrapKey,
    unwrapKey: KeyOps.UnwrapKey,
    deriveKey: KeyOps.DeriveKey,
    deriveBits: KeyOps.DeriveBits,
  },
}

const swappedJwkCoseKeyMap = swapNestedMap(jwkCoseKeyMap)

// RFC 9864 § 2.1: the JOSE ECDSA algorithms are fully specified, so the fully-specified COSE ECDSA
// algorithms convert to the same JWA names. They are kept out of `jwkCoseKeyMap`, so that a JWA
// `ES256` converts to the COSE `ES256` (-7) and not to `ESP256` (-9).
const coseKeyJwkMap: typeof swappedJwkCoseKeyMap = {
  ...swappedJwkCoseKeyMap,
  alg: {
    ...swappedJwkCoseKeyMap.alg,
    [SignatureAlgorithm.ESP256]: 'ES256',
    [SignatureAlgorithm.ESP384]: 'ES384',
    [SignatureAlgorithm.ESP512]: 'ES512',
  },
}

// A value that is not base64url is kept as is, so that the validation of the key rejects it instead of
// the parameter being dropped: an AKP key without its `priv` would be a valid public key.
const decodeAkpParameter = (value?: unknown) => {
  const { success, data } = zBase64Url.safeParse(value)
  return success ? base64url.decode(data) : value
}

// JWK has no MAC key operations: a MAC key uses sign and verify (RFC 7517 Section 4.3, RFC 9052 Table 5)
const jwkMacKeyOps: Record<string, KeyOps> = { sign: KeyOps.MacCreate, verify: KeyOps.MacVerify }
const coseMacKeyOps: Record<number, string> = { [KeyOps.MacCreate]: 'sign', [KeyOps.MacVerify]: 'verify' }

export const jwkCoseOptionsMap: Record<string, keyof CoseKeyOptions> = {
  kty: 'keyType',
  kid: 'keyId',
  alg: 'algorithm',
  key_ops: 'keyOps',
  baseIv: 'baseIv',
  crv: 'curve',
  x: 'x',
  y: 'y',
  d: 'd',
  k: 'k',
  pub: 'pub',
  priv: 'priv',
}

export const coseOptionsJwkMap = swapMap(jwkCoseOptionsMap)

export const jwkToCoseKey = {
  kty: (kty?: unknown) =>
    jwkCoseKeyMap.kty[(kty as string).toUpperCase() as keyof (typeof jwkCoseKeyMap)['kty']] ?? kty,
  crv: (crv?: unknown) => jwkCoseKeyMap.crv[crv as keyof (typeof jwkCoseKeyMap)['crv']] ?? crv,
  alg: (alg?: unknown) => jwkCoseKeyMap.alg[alg as keyof (typeof jwkCoseKeyMap)['alg']] ?? alg,
  kid: (kid?: unknown) => kid,
  key_ops: (keyOps?: unknown, jwk?: Record<string, unknown>) =>
    Array.isArray(keyOps)
      ? keyOps.map(
          (ko) =>
            (jwk?.kty === 'oct' ? jwkMacKeyOps[ko] : undefined) ??
            jwkCoseKeyMap.keyOps[ko as keyof (typeof jwkCoseKeyMap)['keyOps']] ??
            ko
        )
      : undefined,
  x: (s?: unknown) => (s && typeof s === 'string' ? base64url.decode(s) : undefined),
  y: (s?: unknown) => (s && typeof s === 'string' ? base64url.decode(s) : undefined),
  d: (s?: unknown) => (s && typeof s === 'string' ? base64url.decode(s) : undefined),
  k: (s?: unknown) => (s && typeof s === 'string' ? base64url.decode(s) : undefined),
  pub: decodeAkpParameter,
  priv: decodeAkpParameter,
}

export const coseKeyToJwkClaim = {
  keyType: (keyType: KeyType) => coseKeyJwkMap.kty[keyType],
  keyId: (keyId: unknown) => keyId,
  algorithm: (algorithm?: SignatureAlgorithm | MacAlgorithm) => (algorithm ? coseKeyJwkMap.alg[algorithm] : undefined),
  keyOps: (keyOps?: unknown) =>
    keyOps && Array.isArray(keyOps) ? keyOps.map((ko) => coseMacKeyOps[ko] ?? coseKeyJwkMap.keyOps[ko]) : undefined,
  baseIv: (baseIv?: unknown) => baseIv,
  curve: (curve?: Curve) => {
    if (!curve) return undefined

    const crv = coseKeyJwkMap.crv[curve]
    // The brainpool curves are not in the IANA "JSON Web Key Elliptic Curve" registry
    if (!crv) throw new CoseError(`Cose curve ${Curve[curve] ?? curve} does not have a corresponding JWK crv`)
    return crv
  },
  x: (x?: Uint8Array) => (x ? base64url.encode(x) : undefined),
  y: (y?: Uint8Array) => (y ? base64url.encode(y) : undefined),
  d: (d?: Uint8Array) => (d ? base64url.encode(d) : undefined),
  k: (k?: Uint8Array) => (k ? base64url.encode(k) : undefined),
  pub: (pub?: Uint8Array) => (pub ? base64url.encode(pub) : undefined),
  priv: (priv?: Uint8Array) => (priv ? base64url.encode(priv) : undefined),
}
