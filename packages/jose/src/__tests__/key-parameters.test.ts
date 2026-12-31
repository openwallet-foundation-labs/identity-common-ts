import { fc, test } from '@fast-check/vitest'
import { base64url, parseWithSchema } from '@owf/identity-common'
import { describe, expect, it } from 'vitest'
import { zJwk, zJwkSet, zPublicJwkSet } from '../jwk/z-jwk'
import { p256PublicJwk } from './context'

const bytes = (length: number) => base64url.encode(new Uint8Array(length).fill(1))

/** RFC 7517 Appendix A.2 */
const p256PrivateJwk = { ...p256PublicJwk, d: '870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE' }

/** RFC 8037 Appendix A.1 */
const ed25519PrivateJwk = {
  kty: 'OKP',
  crv: 'Ed25519',
  d: 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A',
  x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
}

const rsaPublicJwk = { kty: 'RSA', n: bytes(256), e: 'AQAB' }
const crtParameters = { p: bytes(128), q: bytes(128), dp: bytes(128), dq: bytes(128), qi: bytes(128) }
const rsaPrivateJwk = { ...rsaPublicJwk, d: bytes(256), ...crtParameters }
const otherPrime = { r: bytes(128), d: bytes(128), t: bytes(128) }

const mlDsa44PrivateJwk = { kty: 'AKP', alg: 'ML-DSA-44', pub: bytes(1312), priv: bytes(32) }

const issuesOf = (jwk: unknown) => {
  const result = parseWithSchema(zJwk, jwk)
  return result.success ? [] : result.issues.map(({ code, path }) => ({ code, path }))
}

describe('zJwk', () => {
  it.each([
    ['a P-256 key (RFC 7517 Appendix A.2)', p256PrivateJwk],
    ['a P-384 key', { kty: 'EC', crv: 'P-384', x: bytes(48), y: bytes(48), d: bytes(48) }],
    ['a P-521 key', { kty: 'EC', crv: 'P-521', x: bytes(66), y: bytes(66), d: bytes(66) }],
    ['a secp256k1 key', { kty: 'EC', crv: 'secp256k1', x: bytes(32), y: bytes(32), d: bytes(32) }],
    ['an Ed25519 key (RFC 8037 Appendix A.1)', ed25519PrivateJwk],
    ['an Ed448 key', { kty: 'OKP', crv: 'Ed448', x: bytes(57), d: bytes(57) }],
    ['an X25519 key', { kty: 'OKP', crv: 'X25519', x: bytes(32), d: bytes(32) }],
    ['an X448 key', { kty: 'OKP', crv: 'X448', x: bytes(56), d: bytes(56) }],
    ['an RSA public key', rsaPublicJwk],
    ['an RSA private key with only d', { ...rsaPublicJwk, d: bytes(256) }],
    ['an RSA private key with all of its parameters', rsaPrivateJwk],
    ['an RSA private key with three primes', { ...rsaPrivateJwk, oth: [otherPrime] }],
    ['a symmetric key (RFC 7517 Appendix A.3)', { kty: 'oct', alg: 'A128KW', k: 'GawgguFyGrWKav7AX4VKUg' }],
    ['an ML-DSA-44 key', mlDsa44PrivateJwk],
    ['an ML-DSA-65 key', { ...mlDsa44PrivateJwk, alg: 'ML-DSA-65', pub: bytes(1952) }],
    ['an ML-DSA-87 key', { ...mlDsa44PrivateJwk, alg: 'ML-DSA-87', pub: bytes(2592) }],
    ['an EC key on an unknown curve, without y', { kty: 'EC', crv: 'example', x: bytes(20) }],
    ['an OKP key on an unknown curve', { kty: 'OKP', crv: 'example', x: bytes(20) }],
    ['an EC key on a curve named as an object property', { kty: 'EC', crv: 'constructor', x: bytes(20) }],
    ['an AKP key for an unknown alg', { kty: 'AKP', alg: 'example', pub: bytes(20), priv: bytes(20) }],
    ['a key of an unknown type', { kty: 'example', crv: 'P-256', x: 'not base64url', pub: { nested: true } }],
    ['a kty in another casing, which is another kty', { kty: 'ec' }],
  ])('accepts %s and returns it unchanged', (_, jwk) => {
    expect(parseWithSchema(zJwk, jwk)).toEqual({ success: true, data: jwk })
  })

  it.each([
    // RFC 7518 section 6.2.1, RFC 8037 section 2, RFC 7518 sections 6.3.1 and 6.4, RFC 9964 section 3
    ['EC', ['crv', 'x']],
    ['OKP', ['crv', 'x']],
    ['RSA', ['n', 'e']],
    ['oct', ['k']],
    ['AKP', ['alg', 'pub']],
  ])('reports the required members of an %s key that are missing', (kty, members) => {
    expect(issuesOf({ kty })).toEqual(members.map((member) => ({ code: 'missing_value', path: [member] })))
  })

  it.each([
    // RFC 7518 section 6.2.1
    ['a P-256 key without y', { ...p256PublicJwk, y: undefined }, 'missing_value', ['y']],
    // RFC 7518 sections 6.2.1.2, 6.2.1.3 and 6.2.2.1
    ['a P-256 key with a short x', { ...p256PublicJwk, x: bytes(31) }, 'invalid_value', ['x']],
    ['a P-256 key with a long y', { ...p256PublicJwk, y: bytes(33) }, 'invalid_value', ['y']],
    ['a P-256 key with a short d', { ...p256PublicJwk, d: bytes(31) }, 'invalid_value', ['d']],
    ['an EC key with an OKP curve', { ...p256PublicJwk, crv: 'Ed25519' }, 'invalid_value', ['crv']],
    ['an OKP key with an EC curve', { kty: 'OKP', crv: 'P-256', x: bytes(32) }, 'invalid_value', ['crv']],
    ['an Ed25519 key with a short x', { ...ed25519PrivateJwk, x: bytes(31) }, 'invalid_value', ['x']],
    ['an Ed25519 key with a long d', { ...ed25519PrivateJwk, d: bytes(64) }, 'invalid_value', ['d']],
    // RFC 7518 section 6.3.1.1
    [
      'an RSA key with a leading zero in n',
      { ...rsaPublicJwk, n: base64url.encode(Uint8Array.from([0, 1, 2])) },
      'invalid_value',
      ['n'],
    ],
    // RFC 7518 section 6.3.2
    ['an RSA key with p and no d', { ...rsaPrivateJwk, d: undefined }, 'missing_value', ['d']],
    ['an RSA key with p and no qi', { ...rsaPrivateJwk, qi: undefined }, 'missing_value', ['qi']],
    // RFC 7518 section 6.3.2.7
    ['an RSA key with an empty oth', { ...rsaPrivateJwk, oth: [] }, 'too_small', ['oth']],
    [
      'an RSA key with another prime without t',
      { ...rsaPrivateJwk, oth: [{ ...otherPrime, t: undefined }] },
      'missing_value',
      ['oth', 0, 't'],
    ],
    // RFC 9964 sections 4 and 5
    [
      'an ML-DSA-44 key with the pub of ML-DSA-65',
      { ...mlDsa44PrivateJwk, pub: bytes(1952) },
      'invalid_value',
      ['pub'],
    ],
    ['an ML-DSA-44 key with an expanded priv', { ...mlDsa44PrivateJwk, priv: bytes(2560) }, 'invalid_value', ['priv']],
    ['a pub that is not a string', { ...mlDsa44PrivateJwk, pub: 1 }, 'invalid_format', ['pub']],
    ['a k in standard base64', { kty: 'oct', k: '+/+/' }, 'invalid_format', ['k']],
    ['an x with padding', { ...p256PublicJwk, x: `${p256PublicJwk.x}=` }, 'invalid_format', ['x']],
  ])('rejects %s', (_, jwk, code, path) => {
    expect(issuesOf(jwk)).toEqual([{ code, path }])
  })

  it('keeps key material out of the messages', () => {
    const secret = 'c2VjcmV0'
    for (const jwk of [
      { ...p256PublicJwk, d: secret },
      { ...mlDsa44PrivateJwk, priv: secret },
      { kty: 'oct', k: `${secret}=` },
    ]) {
      const error = zJwk.safeParse(jwk).error
      expect(error?.issues).toHaveLength(1)
      expect(JSON.stringify(error?.issues)).not.toContain(secret)
    }
  })

  test.prop([
    fc.constantFrom('EC', 'OKP', 'RSA', 'oct', 'AKP'),
    fc.dictionary(
      fc.constantFrom('crv', 'alg', 'x', 'y', 'd', 'n', 'e', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'pub', 'priv'),
      fc.oneof(fc.anything(), fc.string(), fc.constantFrom('P-256', 'Ed25519', 'ML-DSA-44', '__proto__'))
    ),
  ])('never throws on untrusted members', (kty, members) => {
    expect(() => zJwk.safeParse({ ...members, kty })).not.toThrow()
  })
})

/**
 * RFC 7517 section 5: a key with a `kty` that is not understood, without a required member or with a value
 * out of the supported ranges SHOULD be ignored.
 */
describe('a JWK Set with a key that is not valid for its key type', () => {
  const unknownKey = { kty: 'example' }
  const keys = [{ kty: 'EC', crv: 'P-256' }, p256PublicJwk, { ...ed25519PrivateJwk, d: undefined, x: 'eA' }, unknownKey]

  it.each([
    ['zJwkSet', zJwkSet],
    ['zPublicJwkSet', zPublicJwkSet],
  ])('is parsed by %s without that key', (_, schema) => {
    expect(parseWithSchema(schema, { keys, other: 'kept' })).toEqual({
      success: true,
      data: { keys: [p256PublicJwk, unknownKey], other: 'kept' },
    })
  })

  it('is still rejected by zPublicJwkSet when that key has a private member', () => {
    expect(parseWithSchema(zPublicJwkSet, { keys: [p256PublicJwk, { kty: 'EC', d: 'ZA' }] })).toMatchObject({
      success: false,
      issues: [{ code: 'not_allowed', path: ['keys', 1, 'd'] }],
    })
  })
})
