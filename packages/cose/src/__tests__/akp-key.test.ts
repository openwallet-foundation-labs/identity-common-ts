import { createPrivateKey, createPublicKey, sign as nodeSign, verify as nodeVerify } from 'node:crypto'
import { base64url, hex } from '@owf/identity-common'
import { describe, expect, test, vi } from 'vitest'
import {
  CoseError,
  CoseKey,
  type CoseKeyOptions,
  CoseKeyParameter,
  Curve,
  cborDecode,
  cborEncode,
  KeyType,
  RegisteredCwtHeaderClaimKey,
  Sign1,
  type Sign1Context,
  SignatureAlgorithm,
} from '..'
import { coseIssue } from './context'
import { rfc9964Vectors } from './rfc9964-vectors'

const vectors = rfc9964Vectors.map((vector) => ({
  ...vector,
  alg: vector.jwk.alg,
  algorithm: SignatureAlgorithm[vector.jwk.alg],
  pub: hex.decode(vector.publicKey),
}))
const [mlDsa44, mlDsa65] = vectors
const seed = new Uint8Array(32)

const nodeSupportsMlDsa = (() => {
  try {
    const key: Record<string, string> = { kty: 'AKP', alg: 'ML-DSA-44', pub: base64url.encode(mlDsa44.pub) }
    createPublicKey({ format: 'jwk', key })
    return true
  } catch {
    // Node.js supports ML-DSA from 24.7
    return false
  }
})()

const nodeContext: Sign1Context = {
  sign: async ({ key, toBeSigned }) =>
    nodeSign(null, toBeSigned, createPrivateKey({ format: 'jwk', key: key.jwk as Record<string, string> })),
  verify: async ({ key, toBeVerified, signature }) =>
    nodeVerify(
      null,
      toBeVerified,
      createPublicKey({ format: 'jwk', key: key.jwk as Record<string, string> }),
      signature
    ),
}

describe('AKP keys (RFC 9964)', () => {
  test('have the values of RFC 9964 § 8.1', () => {
    expect(KeyType.Akp).toBe(7)
    expect(SignatureAlgorithm['ML-DSA-44']).toBe(-48)
    expect(SignatureAlgorithm['ML-DSA-65']).toBe(-49)
    expect(SignatureAlgorithm['ML-DSA-87']).toBe(-50)
  })

  describe.each(vectors)('the $alg vector of RFC 9964 Appendix A', ({ jwk, alg, algorithm, pub, ...vector }) => {
    test('decodes and encodes the COSE_Key', () => {
      const key = CoseKey.decode(hex.decode(vector.key))

      expect(key.keyType).toBe(KeyType.Akp)
      expect(key.algorithm).toBe(algorithm)
      expect(key.pub).toEqual(pub)
      expect(key.publicKey).toEqual(pub)
      expect(key.priv).toEqual(seed)
      expect(cborDecode(key.encode())).toEqual(cborDecode(hex.decode(vector.key)))
    })

    test('does not expose the parameters as the ones of another key type', () => {
      const key = CoseKey.decode(hex.decode(vector.key))

      expect(key.curve).toBeUndefined()
      expect(key.k).toBeUndefined()
      expect(key.x).toBeUndefined()
    })

    test('converts the JWK in both directions', () => {
      const akpJwk = { ...jwk, pub: base64url.encode(pub) }
      const key = CoseKey.fromJwk(akpJwk)

      expect(cborDecode<Map<number, unknown>>(key.encode())).toEqual(
        new Map<number, unknown>([
          [1, 7],
          [2, new TextEncoder().encode(jwk.kid)],
          [3, algorithm],
          [-1, pub],
          [-2, seed],
        ])
      )
      expect(key.jwk).toEqual(akpJwk)
    })

    test('passes the Sig_structure, key and algorithm to the verify callback', async () => {
      const key = CoseKey.decode(hex.decode(vector.key))
      const sign1 = Sign1.decode(hex.decode(vector.sign1))
      const verify = vi.fn(async () => true)

      expect(sign1.algorithm).toBe(algorithm)
      expect(sign1.jwaAlgorithm).toBe(alg)
      expect(await sign1.verifySignature({ key }, { verify })).toBe(true)
      expect(verify).toHaveBeenCalledWith({
        toBeVerified: hex.decode(vector.toBeSigned),
        signature: sign1.signature,
        key,
        algorithm,
      })
    })

    test.skipIf(!nodeSupportsMlDsa)('verifies the COSE_Sign1 and a new signature', async () => {
      const key = CoseKey.decode(hex.decode(vector.key))
      const sign1 = Sign1.decode(hex.decode(vector.sign1))
      expect(await sign1.verifySignature({ key }, nodeContext)).toBe(true)

      const signed = await Sign1.create({
        protectedHeaders: new Map([[RegisteredCwtHeaderClaimKey.Algorithm, algorithm]]),
        payload: new Uint8Array([1]),
      }).sign({ signingKey: key }, nodeContext)
      expect(await Sign1.decode(signed.encode()).verifySignature({ key }, nodeContext)).toBe(true)
    })
  })

  test('a public key has no priv', () => {
    const key = CoseKey.create({ keyType: KeyType.Akp, algorithm: mlDsa44.algorithm, pub: mlDsa44.pub })

    expect(key.priv).toBeUndefined()
    expect(key.jwk).toEqual({ kty: 'AKP', alg: 'ML-DSA-44', pub: base64url.encode(mlDsa44.pub) })
  })

  const validJwk = { kty: 'AKP', alg: 'ML-DSA-44', pub: base64url.encode(mlDsa44.pub) }

  test.each([
    { name: 'no alg', jwk: { ...validJwk, alg: undefined } },
    { name: 'an unknown alg', jwk: { ...validJwk, alg: 'ML-DSA-45' } },
    { name: 'the alg of another key type', jwk: { ...validJwk, alg: 'ES256' } },
    { name: 'the alg of another pub length', jwk: { ...validJwk, alg: 'ML-DSA-65' } },
    { name: 'no pub', jwk: { kty: 'AKP', alg: 'ML-DSA-44' } },
    { name: 'an empty pub', jwk: { ...validJwk, pub: '' } },
    { name: 'a pub that is not a string', jwk: { ...validJwk, pub: 1 } },
    { name: 'a pub that is not base64url', jwk: { ...validJwk, pub: `${validJwk.pub.slice(0, -1)}=` } },
    { name: 'a pub with an invalid base64url length', jwk: { ...validJwk, pub: 'AAAAA' } },
    { name: 'an empty priv', jwk: { ...validJwk, priv: '' } },
    { name: 'a priv that is null', jwk: { ...validJwk, priv: null } },
    { name: 'a priv that is not base64url', jwk: { ...validJwk, priv: '+' } },
    { name: 'an expanded priv', jwk: { ...validJwk, priv: base64url.encode(new Uint8Array(2560)) } },
  ])('fromJwk rejects an AKP JWK with $name', ({ jwk }) => {
    expect(() => CoseKey.fromJwk(jwk)).toThrow(CoseError)
  })

  test('fromJwk ignores the parameters of another key type, which share their COSE labels', () => {
    const other = base64url.encode(new Uint8Array(32).fill(1))

    expect(CoseKey.fromJwk({ ...validJwk, crv: 'P-256', x: other, k: other }).jwk).toEqual(validJwk)

    const ecJwk = { kty: 'EC', crv: 'P-256', x: other, y: other }
    expect(CoseKey.fromJwk({ ...ecJwk, pub: other, priv: other }).jwk).toEqual(ecJwk)
  })

  test.each<{ name: string; parameters: [number, unknown][] }>([
    { name: 'no alg', parameters: [[-1, mlDsa44.pub]] },
    {
      name: 'a text alg',
      parameters: [
        [3, 'ML-DSA-44'],
        [-1, mlDsa44.pub],
      ],
    },
    { name: 'no pub', parameters: [[3, -48]] },
    {
      name: 'a curve instead of a pub',
      parameters: [
        [3, -48],
        [-1, Curve['P-256']],
      ],
    },
    {
      name: 'a pub of another length',
      parameters: [
        [3, -48],
        [-1, mlDsa65.pub],
      ],
    },
    {
      name: 'a priv that is not 32 bytes',
      parameters: [
        [3, -48],
        [-1, mlDsa44.pub],
        [-2, new Uint8Array(31)],
      ],
    },
  ])('decode rejects an AKP COSE_Key with $name', ({ parameters }) => {
    expect(() => CoseKey.decode(cborEncode(new Map<number, unknown>([[1, 7], ...parameters])))).toThrow(CoseError)
  })

  test.each<{ name: string; parameters: [number, unknown][]; issues: string[] }>([
    {
      name: 'no alg and no pub',
      parameters: [],
      issues: [
        "Algorithm (3): Expected key 'Algorithm (3)' to be defined. (missing_value)",
        "Pub (-1): Expected key 'Pub (-1)' to be defined. (missing_value)",
      ],
    },
    {
      name: 'a curve instead of a pub',
      parameters: [
        [3, -48],
        [-1, Curve['P-256']],
      ],
      issues: ['Pub (-1): expected Uint8Array, received number (invalid_type)'],
    },
  ])('decode names each parameter of an AKP COSE_Key with $name once', ({ parameters, issues }) => {
    expect(() => CoseKey.decode(cborEncode(new Map<number, unknown>([[1, 7], ...parameters])))).toThrow(
      expect.objectContaining({ message: `Error decoding CoseKey${issues.map((issue) => `\n  - ${issue}`).join('')}` })
    )
  })

  test('names the invalid parameters', () => {
    expect(() =>
      CoseKey.create({ keyType: KeyType.Akp, algorithm: -48, pub: new Uint8Array(1), priv: new Uint8Array(1) })
    ).toThrow(
      'Error decoding CoseKey\n  - Pub (-1): Expected 1312 bytes for ML-DSA-44 (invalid_value)\n  - Priv (-2): Expected 32 bytes for ML-DSA-44 (invalid_value)'
    )
  })

  test.each<{ name: string; key: CoseKeyOptions }>([
    {
      name: 'an AKP key with another alg',
      key: { keyType: KeyType.Akp, algorithm: mlDsa65.algorithm, pub: mlDsa65.pub },
    },
    {
      name: 'an EC2 key with its alg',
      key: { keyType: KeyType.Ec, algorithm: mlDsa44.algorithm, curve: Curve['P-256'] },
    },
  ])('ML-DSA-44 rejects $name', async ({ key: options }) => {
    const key = CoseKey.create(options)
    const verify = vi.fn(async () => true)
    const sign = vi.fn(async () => new Uint8Array(2420))
    const message = 'Algorithm ML-DSA-44 requires an AKP key with alg ML-DSA-44'

    await expect(Sign1.decode(hex.decode(mlDsa44.sign1)).verifySignature({ key }, { verify })).rejects.toThrow(message)
    await expect(
      Sign1.create({ payload: new Uint8Array([1]) }).sign({ signingKey: key, algorithm: mlDsa44.algorithm }, { sign })
    ).rejects.toThrow(message)
    expect(verify).not.toHaveBeenCalled()
    expect(sign).not.toHaveBeenCalled()
  })

  test('ES256 rejects an AKP key', async () => {
    const key = CoseKey.create({ keyType: KeyType.Akp, algorithm: mlDsa44.algorithm, pub: mlDsa44.pub })
    const sign1 = Sign1.create({
      protectedHeaders: new Map([[RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256]]),
      payload: new Uint8Array([1]),
      signature: new Uint8Array(64),
    })

    await expect(sign1.verifySignature({ key }, { verify: async () => true })).rejects.toEqual(
      coseIssue(['key', CoseKeyParameter.KeyType], 'invalid_value', { allowed: [KeyType.Ec] })
    )
  })
})
