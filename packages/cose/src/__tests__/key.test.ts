import { base64url } from '@owf/identity-common'
import { describe, expect, test } from 'vitest'
import { Curve } from '../../src/cose/key/curve'
import { KeyOps } from '../../src/cose/key/key-operation'
import { KeyType } from '../../src/cose/key/key-type'
import { cborEncode } from '../cbor'
import { CoseKey, type CoseKeyOptions, CoseKeyParameter, EcKeyParameter, SignatureAlgorithm } from '../cose'
import { coseIssue } from './context'

describe('cose key', () => {
  test('create ec key instance', () => {
    const key = CoseKey.create({
      keyType: KeyType.Ec,
    })

    expect(key.keyType).toStrictEqual(KeyType.Ec)
    expect(key.x).toBeUndefined()
    expect(key.y).toBeUndefined()
    expect(key.d).toBeUndefined()
    expect(() => key.publicKey).toThrow(coseIssue([EcKeyParameter.X], 'missing_value'))
  })

  test('does not support a raw or private key for a key type without one', () => {
    const key = CoseKey.create({ keyType: 'unknown' })

    expect(() => key.publicKey).toThrow(coseIssue([CoseKeyParameter.KeyType], 'unsupported'))
    expect(() => CoseKey.fromJwk({ crv: 'P-256' })).toThrow(coseIssue(['kty'], 'missing_value'))
  })

  test('throws validation error if invalid values provided', () => {
    expect(() =>
      CoseKey.create({
        keyType: KeyType.Ec,
        // @ts-expect-error
        x: 'should be uint8array',
      })
    ).toThrow('Error decoding CoseKey\n  - X (-2): expected Uint8Array, received string')
  })

  test('create ec key instance with public key', () => {
    const key = CoseKey.create({
      keyType: KeyType.Ec,
      curve: Curve['P-256'],
      keyOps: [KeyOps.Verify],
      x: base64url.decode('TgXwg173AdoB8XPXrF6d9QomYdvSFiMDM0vGH3pbvSw'),
      y: base64url.decode('RvP1wJCz8Bcywp9KGXE3UxtnMK4h-BU0j12XLPsxM4Y'),
    })

    expect(key.keyType).toStrictEqual(KeyType.Ec)
    expect(key.keyOps).toStrictEqual([KeyOps.Verify])
    expect(key.curve).toStrictEqual(Curve['P-256'])
    expect(key.x).toBeDefined()
    expect(key.y).toBeDefined()
    expect(key.d).toBeUndefined()
    expect(base64url.encode(key.publicKey)).toStrictEqual(
      'BE4F8INe9wHaAfFz16xenfUKJmHb0hYjAzNLxh96W70sRvP1wJCz8Bcywp9KGXE3UxtnMK4h-BU0j12XLPsxM4Y'
    )
  })

  test('create ec key instance with private key', () => {
    const key = CoseKey.create({
      keyType: KeyType.Ec,
      curve: Curve['P-256'],
      keyOps: [KeyOps.Sign],
      d: base64url.decode('wOSo__ixR1AmrohLvcXpy-q5cK28TFwb4cDasS-qEZo'),
    })

    expect(key.keyType).toStrictEqual(KeyType.Ec)
    expect(key.keyOps).toStrictEqual([KeyOps.Sign])
    expect(key.curve).toStrictEqual(Curve['P-256'])
    expect(key.x).toBeUndefined()
    expect(key.y).toBeUndefined()
    expect(key.d).toBeDefined()
    expect(base64url.encode(key.d as Uint8Array)).toStrictEqual('wOSo__ixR1AmrohLvcXpy-q5cK28TFwb4cDasS-qEZo')
  })

  test('create cose key from jwk', () => {
    const jwk = {
      kty: 'EC',
      d: 'hGc90b8KMIjIpZos81yEFbOMc0Ww3k5ZNWICzDwtFV4',
      use: 'sig',
      crv: 'P-256',
      x: 'eBUFGSPkdYwJ9TqYpcNxhAyr-A8wlWzrLQJppSi3x0E',
      y: 'Jnf8v4steg6Gr4IEFpg_xcM5xdHKdngbQN9ERJbJvl8',
      alg: 'ES256',
    }

    const coseKey = CoseKey.fromJwk(jwk)

    expect(coseKey.keyType).toBeDefined()
    expect(coseKey.curve).toStrictEqual(Curve['P-256'])
    expect(coseKey.algorithm).toStrictEqual(SignatureAlgorithm.ES256)
    expect(coseKey.x).toBeDefined()
    expect(coseKey.y).toBeDefined()
    expect(coseKey.d).toBeDefined()
  })

  test('uses registered jwk crv names', () => {
    const p384Coordinate = base64url.encode(new Uint8Array(48).fill(1))
    const p521Coordinate = base64url.encode(new Uint8Array(66).fill(1))

    expect(CoseKey.fromJwk({ kty: 'EC', crv: 'P-384', x: p384Coordinate, y: p384Coordinate }).curve).toStrictEqual(
      Curve['P-384']
    )
    expect(CoseKey.fromJwk({ kty: 'EC', crv: 'P-521', x: p521Coordinate, y: p521Coordinate }).curve).toStrictEqual(
      Curve['P-521']
    )
    expect(CoseKey.create({ keyType: KeyType.Ec, curve: Curve['P-384'] }).jwk.crv).toStrictEqual('P-384')
  })

  test('create jwk from cose key', () => {
    const jwk = {
      kty: 'EC',
      d: 'hGc90b8KMIjIpZos81yEFbOMc0Ww3k5ZNWICzDwtFV4',
      use: 'sig',
      crv: 'P-256',
      x: 'eBUFGSPkdYwJ9TqYpcNxhAyr-A8wlWzrLQJppSi3x0E',
      y: 'Jnf8v4steg6Gr4IEFpg_xcM5xdHKdngbQN9ERJbJvl8',
      alg: 'ES256',
    }

    const newJwk = CoseKey.fromJwk(jwk).jwk

    expect(newJwk.kty).toStrictEqual(jwk.kty)
    expect(newJwk.d).toStrictEqual(jwk.d)
    expect(newJwk.crv).toStrictEqual(jwk.crv)
    expect(newJwk.x).toStrictEqual(jwk.x)
    expect(newJwk.y).toStrictEqual(jwk.y)
    expect(newJwk.alg).toStrictEqual(jwk.alg)
  })

  test('converts jwk key_ops (RFC 7517 Section 4.3)', () => {
    const coordinate = base64url.encode(new Uint8Array(32).fill(1))
    const coseKey = CoseKey.fromJwk({ kty: 'EC', crv: 'P-256', x: coordinate, y: coordinate, key_ops: ['verify'] })

    expect(coseKey.keyOps).toStrictEqual([KeyOps.Verify])
    expect(coseKey.jwk.key_ops).toStrictEqual(['verify'])
    expect(coseKey.jwk).not.toHaveProperty('keyOps')
  })

  test('converts jwk sign and verify of a MAC key to COSE MAC create and MAC verify (RFC 9052 Table 5)', () => {
    const coseKey = CoseKey.fromJwk({
      kty: 'oct',
      k: base64url.encode(new Uint8Array(32)),
      key_ops: ['sign', 'verify'],
    })

    expect(coseKey.keyOps).toStrictEqual([KeyOps.MacCreate, KeyOps.MacVerify])
    expect(coseKey.jwk.key_ops).toStrictEqual(['sign', 'verify'])
  })

  const coordinate = base64url.encode(new Uint8Array(32).fill(1))
  const ecJwk = { kty: 'EC', crv: 'P-256', x: coordinate, y: coordinate }

  // A parameter that is dropped would turn a private key into a public key
  test.each([
    { name: 'a d that is a number', jwk: { ...ecJwk, d: 1 }, issue: 'D (-4): expected Uint8Array, received number' },
    { name: 'an empty d', jwk: { ...ecJwk, d: '' }, issue: 'D (-4): expected Uint8Array, received string' },
    { name: 'a d that is null', jwk: { ...ecJwk, d: null }, issue: 'D (-4): expected Uint8Array, received null' },
    {
      name: 'a d that is not base64url',
      jwk: { ...ecJwk, d: '+' },
      issue: 'D (-4): expected Uint8Array, received string',
    },
    { name: 'a k that is a number', jwk: { kty: 'oct', k: 1 }, issue: 'K (-1): expected Uint8Array, received number' },
  ])('fromJwk rejects a JWK with $name', ({ jwk, issue }) => {
    expect(() => CoseKey.fromJwk(jwk)).toThrow(
      expect.objectContaining({ message: `Error decoding CoseKey\n  - ${issue} (invalid_type)` })
    )
  })

  // RFC 9053 § 7.1: the curve must be one of the key type
  test.each<{ name: string; parameters: [number, unknown][]; issue: string }>([
    {
      name: 'an EC2 key on an OKP curve',
      parameters: [
        [1, KeyType.Ec],
        [-1, Curve.Ed25519],
      ],
      issue: 'Curve (-1): expected one of 1|2|3|256|257|258|259 (invalid_value)',
    },
    {
      name: 'an EC2 key with a k',
      parameters: [
        [1, KeyType.Ec],
        [-1, new Uint8Array(32)],
      ],
      issue: 'Curve (-1): expected one of 1|2|3|256|257|258|259 (invalid_value)',
    },
    {
      name: 'an OKP key on an EC2 curve',
      parameters: [
        [1, KeyType.Okp],
        [-1, Curve['P-256']],
      ],
      issue: 'Curve (-1): expected one of 4|5|6|7 (invalid_value)',
    },
    {
      name: 'a symmetric key with a curve',
      parameters: [
        [1, KeyType.Oct],
        [-1, Curve['P-256']],
      ],
      issue: 'K (-1): expected Uint8Array, received number (invalid_type)',
    },
  ])('decode rejects $name', ({ parameters, issue }) => {
    expect(() => CoseKey.decode(cborEncode(new Map(parameters)))).toThrow(
      expect.objectContaining({ message: `Error decoding CoseKey\n  - ${issue}` })
    )
  })

  // RFC 9053 § 7.1.1 for x and y, RFC 8032 § 5.1.5 and § 5.2.5 and RFC 7748 § 6 for an OKP key
  test.each<{ name: string; key: CoseKeyOptions; issues: string[] }>([
    {
      name: 'a P-256 key with an x and a y without their leading zero',
      key: { keyType: KeyType.Ec, curve: Curve['P-256'], x: new Uint8Array(31), y: new Uint8Array(31) },
      issues: ['X (-2): Expected 32 bytes for P-256', 'Y (-3): Expected 32 bytes for P-256'],
    },
    {
      name: 'a P-521 key with the coordinates of P-384',
      key: { keyType: KeyType.Ec, curve: Curve['P-521'], x: new Uint8Array(48), y: new Uint8Array(66) },
      issues: ['X (-2): Expected 66 bytes for P-521'],
    },
    {
      name: 'an Ed25519 key with a 31 byte x',
      key: { keyType: KeyType.Okp, curve: Curve.Ed25519, x: new Uint8Array(31) },
      issues: ['X (-2): Expected 32 bytes for Ed25519'],
    },
    {
      name: 'an X448 key with the d of Ed448',
      key: { keyType: KeyType.Okp, curve: Curve.X448, x: new Uint8Array(56), d: new Uint8Array(57) },
      issues: ['D (-4): Expected 56 bytes for X448'],
    },
  ])('rejects $name', ({ key, issues }) => {
    expect(() => CoseKey.create(key)).toThrow(
      expect.objectContaining({
        message: `Error decoding CoseKey${issues.map((issue) => `\n  - ${issue} (invalid_value)`).join('')}`,
      })
    )
  })

  test('does not check the length of d of an EC2 key, or of a key without a curve', () => {
    const d = new Uint8Array(31)

    expect(CoseKey.create({ keyType: KeyType.Ec, curve: Curve['P-256'], d }).d).toBe(d)
    expect(CoseKey.create({ keyType: KeyType.Ec, x: new Uint8Array(1), y: new Uint8Array(1) }).x).toHaveLength(1)
    expect(CoseKey.create({ keyType: KeyType.Okp, x: new Uint8Array(1) }).x).toHaveLength(1)
  })

  test('reads only the parameters of its key type', () => {
    const bytes = new Uint8Array(32)
    const okp = CoseKey.decode(
      cborEncode(
        new Map<number, unknown>([
          [1, KeyType.Okp],
          [-1, Curve.Ed25519],
          [-3, bytes],
        ])
      )
    )
    const oct = CoseKey.decode(
      cborEncode(
        new Map<number, unknown>([
          [1, KeyType.Oct],
          [-1, bytes],
          [-2, bytes],
          [-4, bytes],
        ])
      )
    )

    expect(okp.y).toBeUndefined()
    expect(oct.curve).toBeUndefined()
    expect(oct.x).toBeUndefined()
    expect(oct.d).toBeUndefined()
  })

  test('validates only the common parameters of an unknown key type', () => {
    const key = CoseKey.decode(
      cborEncode(
        new Map<number, unknown>([
          [1, 'private'],
          [-1, 'text'],
          [-2, 1],
        ])
      )
    )

    expect(key.keyType).toBe('private')
    expect(key.curve).toBeUndefined()
    expect(key.x).toBeUndefined()
  })
})
