import { generateKeyPairSync, sign as nodeSign, verify as nodeVerify } from 'node:crypto'
import { base64url } from '@owf/identity-common'
import { describe, expect, test, vi } from 'vitest'
import {
  CoseError,
  CoseKey,
  Curve,
  cborEncode,
  EcKeyParameter,
  KeyType,
  RegisteredCwtHeaderClaimKey,
  Sign1,
  type Sign1Context,
  SignatureAlgorithm,
} from '..'
import { coseIssue } from './context'

const curves = [
  {
    crv: 'brainpoolP256r1',
    name: 'BrainpoolP256r1',
    curve: 256,
    alg: 'ESB256',
    algorithm: -265,
    hash: 'sha256',
    size: 32,
  },
  {
    crv: 'brainpoolP320r1',
    name: 'BrainpoolP320r1',
    curve: 257,
    alg: 'ESB320',
    algorithm: -266,
    hash: 'sha384',
    size: 40,
  },
  {
    crv: 'brainpoolP384r1',
    name: 'BrainpoolP384r1',
    curve: 258,
    alg: 'ESB384',
    algorithm: -267,
    hash: 'sha384',
    size: 48,
  },
  {
    crv: 'brainpoolP512r1',
    name: 'BrainpoolP512r1',
    curve: 259,
    alg: 'ESB512',
    algorithm: -268,
    hash: 'sha512',
    size: 64,
  },
] as const

const createKey = ({ crv, curve, hash, size }: (typeof curves)[number]) => {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: crv })
  // The SPKI ends with the uncompressed SEC1 point: 0x04 || x || y.
  const point = new Uint8Array(publicKey.export({ format: 'der', type: 'spki' })).slice(-(1 + 2 * size))
  const encodedKey = cborEncode(
    new Map<number, unknown>([
      [1, KeyType.Ec],
      [-1, curve],
      [-2, point.slice(1, 1 + size)],
      [-3, point.slice(1 + size)],
    ])
  )
  const context: Sign1Context = {
    sign: async ({ toBeSigned }) => nodeSign(hash, toBeSigned, { key: privateKey, dsaEncoding: 'ieee-p1363' }),
    verify: async ({ toBeVerified, signature }) =>
      nodeVerify(hash, toBeVerified, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature),
  }

  return { key: CoseKey.decode(encodedKey), point, context }
}

const createSign1 = (algorithm: SignatureAlgorithm, signature?: Uint8Array) =>
  Sign1.create({
    protectedHeaders: new Map([[RegisteredCwtHeaderClaimKey.Algorithm, algorithm]]),
    payload: new Uint8Array([1]),
    signature,
  })

describe('brainpool EC2 keys', () => {
  test.each(curves)('$crv and $alg have their registered values', ({ name, curve, alg, algorithm }) => {
    expect(Curve[name]).toBe(curve)
    expect(SignatureAlgorithm[alg]).toBe(algorithm)
  })

  test.each(curves)('signs and verifies $alg with a key on $crv', async (options) => {
    const { key, point, context } = createKey(options)
    expect(key.curve).toBe(options.curve)
    expect(key.publicKey).toEqual(point)

    const signed = await createSign1(options.algorithm).sign({ signingKey: key, algorithm: options.algorithm }, context)
    const decoded = Sign1.decode(signed.encode())

    expect(decoded.algorithm).toBe(options.algorithm)
    expect(await decoded.verifySignature({ key }, context)).toBe(true)
  })

  test.each(curves)('$alg rejects a key on every other curve', async ({ curve, algorithm }) => {
    const verify = vi.fn(async () => true)
    const others = [Curve['P-256'], Curve['P-384'], Curve['P-521'], ...curves.map((other) => other.curve)]

    for (const other of others.filter((other) => other !== curve)) {
      const key = CoseKey.create({ keyType: KeyType.Ec, curve: other })
      await expect(createSign1(algorithm, new Uint8Array(1)).verifySignature({ key }, { verify })).rejects.toEqual(
        coseIssue(['key', EcKeyParameter.Curve], 'invalid_value')
      )
    }
    expect(verify).not.toHaveBeenCalled()
  })

  test.each(curves)('the polymorphic ECDSA algorithms accept a key on $crv, and ESP* do not', async (options) => {
    const { key } = createKey(options)
    const verify = vi.fn(async () => true)

    for (const algorithm of [SignatureAlgorithm.ES256, SignatureAlgorithm.ES384, SignatureAlgorithm.ES512]) {
      expect(await createSign1(algorithm, new Uint8Array(1)).verifySignature({ key }, { verify })).toBe(true)
    }
    for (const algorithm of [SignatureAlgorithm.ESP256, SignatureAlgorithm.ESP384, SignatureAlgorithm.ESP512]) {
      await expect(createSign1(algorithm, new Uint8Array(1)).verifySignature({ key }, { verify })).rejects.toEqual(
        coseIssue(['key', EcKeyParameter.Curve], 'invalid_value')
      )
    }
  })

  // The curves and the ESB* algorithms are only registered for COSE, not for JOSE.
  test.each(curves)('$crv and $alg have no JWK equivalent', (options) => {
    const { key } = createKey(options)
    const coordinate = base64url.encode(new Uint8Array(options.size))

    expect(() => key.jwk).toThrow(`Cose curve ${options.name} does not have a corresponding JWK crv`)
    expect(() => key.jwk).toThrow(coseIssue([], 'unsupported'))
    expect(() => createSign1(options.algorithm).jwaAlgorithm).toThrow(
      coseIssue(['protectedHeaders', RegisteredCwtHeaderClaimKey.Algorithm], 'unsupported')
    )
    expect(() => CoseKey.fromJwk({ kty: 'EC', crv: options.crv, x: coordinate, y: coordinate })).toThrow(CoseError)
  })

  test('X448 converts to its JWK crv (RFC 8037 § 3.2)', () => {
    const jwk = { kty: 'OKP', crv: 'X448', x: base64url.encode(new Uint8Array(56)) }

    expect(CoseKey.fromJwk(jwk).curve).toBe(Curve.X448)
    expect(CoseKey.fromJwk(jwk).jwk).toEqual(jwk)
  })
})
