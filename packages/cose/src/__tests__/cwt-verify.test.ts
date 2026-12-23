import { describe, expect, test } from 'vitest'
import { CoseError, CoseKey, Cwt, CwtPayload, MacAlgorithm, RegisteredCwtClaimKey, SignatureAlgorithm } from '../cose'
import { coseIssue, mac0Context, macKey, sign1Context, signKey } from './context'

// A second key pair, to check that a token does not verify against a key that did not sign it.
const otherSignKey = CoseKey.fromJwk({
  kty: 'EC',
  crv: 'P-256',
  alg: 'ES256',
  x: 'R7D-W2d9MEVRN_5P23yN9SodkjMEHI2Np_YHD02eTCQ',
  y: 'c5Ynunf6XyarMKXt0hWEezNzsZv01uQpCnpT-qJoll8',
})

const now = new Date('2026-01-01T12:00:00.000Z')
const minutes = (count: number) => new Date(now.getTime() + count * 60_000)

enum ExampleClaimKey {
  Nickname = 65000,
}

const payload = (options: Parameters<typeof CwtPayload.create>[0] = {}) =>
  CwtPayload.create({
    issuer: 'https://issuer.example',
    subject: 'https://subject.example',
    audience: ['https://verifier.example'],
    issuedAt: minutes(-5),
    notBefore: minutes(-5),
    expirationTime: minutes(5),
    additionalClaims: new Map([[ExampleClaimKey.Nickname, 'lamp']]),
    ...options,
  })

describe('CwtPayload.verifyClaims', () => {
  test('accepts a token whose claims are in order', () => {
    expect(() =>
      payload().verifyClaims({
        now,
        expectedIssuer: 'https://issuer.example',
        expectedSubject: 'https://subject.example',
        expectedAudience: ['https://other.example', 'https://verifier.example'],
        requiredClaims: [RegisteredCwtClaimKey.Issuer, RegisteredCwtClaimKey.IssuedAt],
      })
    ).not.toThrow()
  })

  test('requires nothing by default, since the cwt type decides what a token must carry', () => {
    expect(() => CwtPayload.create().verifyClaims()).not.toThrow()
    expect(() => CwtPayload.create().verifyClaims({ now })).not.toThrow()
  })

  test('rejects a token that does not carry a claim the caller expects a value for', () => {
    // An absent claim does not hold the expected value, so it is a mismatch rather than a claim to
    // skip: a token that does not say who issued it is not a token issued by the expected issuer
    expect(() => CwtPayload.create().verifyClaims({ now, expectedIssuer: 'https://issuer.example' })).toThrow(
      "The token has no 'Issuer (1)' claim, which is required to match the expected value 'https://issuer.example'"
    )
    expect(() => CwtPayload.create().verifyClaims({ now, expectedAudience: 'https://verifier.example' })).toThrow(
      "The token has no 'Audience (3)' claim, which is required to match the expected value 'https://verifier.example'"
    )
  })

  test('rejects a token without a sub when a subject is expected', () => {
    expect(() => payload({ subject: undefined }).verifyClaims({ now, expectedSubject: 'https://s.example' })).toThrow(
      "The token has no 'Subject (2)' claim, which is required to match the expected value 'https://s.example'"
    )
  })

  test('names every expected value when an absent claim was expected to hold one of them', () => {
    expect(() =>
      CwtPayload.create().verifyClaims({ now, expectedIssuer: ['https://a.example', 'https://b.example'] })
    ).toThrow(
      "The token has no 'Issuer (1)' claim, which is required to match the expected value 'https://a.example', 'https://b.example'"
    )
  })

  test('accepts an iss that is one of several expected issuers', () => {
    expect(() =>
      payload().verifyClaims({ now, expectedIssuer: ['https://other.example', 'https://issuer.example'] })
    ).not.toThrow()
  })

  test.each([
    ['iss', { expectedIssuer: [] }],
    ['sub', { expectedSubject: [] }],
    ['aud', { expectedAudience: [] }],
  ])('rejects a token that carries an %s when the list of expected values is empty', (_, options) => {
    expect(() => payload().verifyClaims({ now, ...options })).toThrow(CoseError)
  })

  test.each([
    ['iss', { expectedIssuer: [] }],
    ['sub', { expectedSubject: [] }],
    ['aud', { expectedAudience: [] }],
  ])('rejects a token without an %s when the list of expected values is empty', (_, options) => {
    expect(() => CwtPayload.create().verifyClaims({ now, ...options })).toThrow(CoseError)
  })

  test('reports each claim that does not verify as an issue with its code', () => {
    const verification = () =>
      payload({ subject: 'https://other.example', expirationTime: minutes(-5) }).verifyClaims({
        now,
        expectedSubject: 'https://subject.example',
        requiredClaims: [ExampleClaimKey.Nickname, RegisteredCwtClaimKey.CwtId],
        keyLabels: ExampleClaimKey,
      })

    expect(verification).toThrow(
      expect.objectContaining({
        issues: [
          expect.objectContaining({ code: 'claim_missing', path: [7], pathLabels: ['CwtId (7)'] }),
          expect.objectContaining({
            code: 'claim_value_mismatch',
            path: [2],
            context: { expected: ['https://subject.example'], actual: 'https://other.example' },
          }),
          expect.objectContaining({ code: 'expired', path: [4], context: { expiredAt: minutes(-5) } }),
        ],
      })
    )
  })

  test('rejects a required claim that is absent, naming it', () => {
    const options = { now, requiredClaims: [RegisteredCwtClaimKey.ExpirationTime] }

    expect(() => CwtPayload.create().verifyClaims(options)).toThrow(CoseError)
    expect(() => CwtPayload.create().verifyClaims(options)).toThrow(
      "The token has no 'ExpirationTime (4)' claim, which is required"
    )
  })

  test('can require a claim the cwt type adds, and names it from keyLabels', () => {
    const options = { now, requiredClaims: [ExampleClaimKey.Nickname], keyLabels: ExampleClaimKey }

    expect(() => payload().verifyClaims(options)).not.toThrow()
    expect(() => CwtPayload.create().verifyClaims(options)).toThrow(
      "The token has no 'Nickname (65000)' claim, which is required"
    )
  })

  test.each([
    ['iss', { expectedIssuer: 'https://other.example' }, "'Issuer (1)'"],
    ['sub', { expectedSubject: 'https://other.example' }, "'Subject (2)'"],
    ['aud', { expectedAudience: 'https://other.example' }, "'Audience (3)'"],
  ])('rejects a %s that is not the expected one', (_, options, label) => {
    expect(() => payload().verifyClaims({ now, ...options })).toThrow('does not match the expected value')
    expect(() => payload().verifyClaims({ now, ...options })).toThrow(label)
  })

  test('accepts an audience that contains one of the expected values', () => {
    expect(() =>
      payload({ audience: ['https://other.example', 'https://verifier.example'] }).verifyClaims({
        now,
        expectedAudience: 'https://verifier.example',
      })
    ).not.toThrow()
  })

  test('reports each claim that does not verify as an issue at its key', () => {
    const error = (() => {
      try {
        payload({ expirationTime: minutes(-5), notBefore: minutes(5) }).verifyClaims({
          now,
          expectedSubject: 'https://other.example',
        })
      } catch (error) {
        return error as CoseError
      }
    })()

    expect(error?.issues.map(({ code, path, pathLabels }) => [code, path, pathLabels])).toEqual([
      ['claim_value_mismatch', [2], ['Subject (2)']],
      ['expired', [4], ['ExpirationTime (4)']],
      ['not_yet_valid', [5], ['NotBefore (5)']],
    ])
    expect(error?.findIssue('expired')?.context).toEqual({ expiredAt: minutes(-5) })
  })

  test('reports a claim that is both required and expected missing once', () => {
    expect(() =>
      CwtPayload.create({}).verifyClaims({ now, requiredClaims: [2], expectedSubject: 'https://other.example' })
    ).toThrow(expect.objectContaining({ issues: [expect.objectContaining({ code: 'claim_missing', path: [2] })] }))
  })

  test('applies the clock skew to the expiration', () => {
    const expirationTime = minutes(-0.25)
    const expired = payload({ expirationTime })

    expect(() => expired.verifyClaims({ now })).not.toThrow()
    expect(() => expired.verifyClaims({ now, skewSeconds: 1 })).toThrow(
      `The 'ExpirationTime (4)' claim '${expirationTime.toISOString()}' is in the past (compared to '${now.toISOString()}'), and therefore not valid`
    )
    expect(() => expired.verifyClaims({ now, skewSeconds: 1, checkExpirationTime: false })).not.toThrow()
  })

  // RFC 8392 section 3.1.4 gives `exp` the meaning of RFC 7519 section 4.1.4: the time "on or after
  // which the JWT MUST NOT be accepted"
  test.each([0, 30])('rejects a token at the instant it expires, with a skew of %i seconds', (skewSeconds) => {
    const expirationTime = minutes(5)
    const atExpiration = (offsetMs: number) => ({
      now: new Date(expirationTime.getTime() + skewSeconds * 1000 + offsetMs),
      skewSeconds,
    })

    expect(() => payload({ expirationTime }).verifyClaims(atExpiration(0))).toThrow('is in the past')
    expect(() => payload({ expirationTime }).verifyClaims(atExpiration(-1))).not.toThrow()
  })

  // `nbf` and `iat` are the first instant the token is valid, so the token is accepted from that
  // instant on
  test.each([
    ['nbf', 'notBefore'],
    ['iat', 'issuedAt'],
  ] as const)('accepts a token at exactly its %s when there is no skew', (_, claim) => {
    expect(() => payload({ [claim]: now }).verifyClaims({ now, skewSeconds: 0 })).not.toThrow()
  })

  test.each([
    ['nbf', 'notBefore', "'NotBefore (5)'"],
    ['iat', 'issuedAt', "'IssuedAt (6)'"],
  ] as const)('rejects a token a millisecond before its %s when there is no skew', (_, claim, label) => {
    const justBefore = new Date(now.getTime() - 1)

    expect(() => payload({ [claim]: now }).verifyClaims({ now: justBefore, skewSeconds: 0 })).toThrow(
      `The ${label} claim '${now.toISOString()}' is in the future`
    )
  })

  test.each([
    ['nbf', 'notBefore', "'NotBefore (5)'", 'checkNotBefore'],
    ['iat', 'issuedAt', "'IssuedAt (6)'", 'checkIssuedAt'],
  ] as const)('applies the clock skew to %s', (_, claim, label, check) => {
    const notYetValid = payload({ [claim]: minutes(0.25) })

    expect(() => notYetValid.verifyClaims({ now })).not.toThrow()
    expect(() => notYetValid.verifyClaims({ now, skewSeconds: 1 })).toThrow('is in the future')
    expect(() => notYetValid.verifyClaims({ now, skewSeconds: 1 })).toThrow(label)
    expect(() => notYetValid.verifyClaims({ now, skewSeconds: 1, [check]: false })).not.toThrow()
  })
})

describe('Cwt.verify', () => {
  const signedToken = async () =>
    await Cwt.create({ payload: payload() }).signAndEncode(
      { signingKey: signKey, algorithm: SignatureAlgorithm.ES256 },
      sign1Context
    )

  const macedToken = async () => {
    const cwt = Cwt.create({ payload: payload() })
    cwt.protectedHeaders.headers.set(1, MacAlgorithm.HS256)
    return await cwt.authenticateAndEncode({ key: macKey }, mac0Context)
  }

  test('verifies the signature and the claims of a signed cwt', async () => {
    const cwt = Cwt.fromToken(await signedToken(), { payload: CwtPayload })

    expect(cwt.signature).toBeDefined()
    expect(cwt.tag).toBeUndefined()
    await expect(
      cwt.verify({ key: signKey, now, expectedSubject: 'https://subject.example' }, { sign1: sign1Context })
    ).resolves.toBeUndefined()
  })

  test('verifies the authentication tag and the claims of a maced cwt', async () => {
    const cwt = Cwt.fromToken(await macedToken(), { payload: CwtPayload })

    expect(cwt.tag).toBeDefined()
    expect(cwt.signature).toBeUndefined()
    await expect(cwt.verify({ key: macKey, now }, { mac0: mac0Context })).resolves.toBeUndefined()
  })

  test('rejects a token it has no verification context for', async () => {
    const signed = Cwt.fromToken(await signedToken(), { payload: CwtPayload })
    const maced = Cwt.fromToken(await macedToken(), { payload: CwtPayload })

    // The context carries both, so a caller does not have to know which structure a token turned
    // out to be; one that only carries the other is a mismatch the CWT reports rather than uses.
    await expect(signed.verify({ key: signKey, now }, { mac0: mac0Context })).rejects.toEqual(
      coseIssue([], 'invalid_argument', { argument: 'ctx.sign1' })
    )
    await expect(maced.verify({ key: macKey, now }, { sign1: sign1Context })).rejects.toEqual(
      coseIssue([], 'invalid_argument', { argument: 'ctx.mac0' })
    )
    await expect(
      signed.verify({ key: signKey, now }, { sign1: sign1Context, mac0: mac0Context })
    ).resolves.toBeUndefined()
    await expect(
      maced.verify({ key: macKey, now }, { sign1: sign1Context, mac0: mac0Context })
    ).resolves.toBeUndefined()
  })

  test('rejects a token that does not verify with the given key', async () => {
    const cwt = Cwt.fromToken(await signedToken(), { payload: CwtPayload })

    await expect(cwt.verify({ key: otherSignKey, now }, { sign1: sign1Context })).rejects.toEqual(
      coseIssue(['signature'], 'invalid_signature')
    )
  })

  test('rejects the claims only once the signature is established', async () => {
    const cwt = Cwt.fromToken(await signedToken(), { payload: CwtPayload })

    // A token whose signature does not verify is rejected for that, not for its claims
    await expect(cwt.verify({ key: otherSignKey, now: minutes(60) }, { sign1: sign1Context })).rejects.toEqual(
      coseIssue(['signature'], 'invalid_signature')
    )
    await expect(cwt.verify({ key: signKey, now: minutes(60) }, { sign1: sign1Context })).rejects.toEqual(
      coseIssue([RegisteredCwtClaimKey.ExpirationTime], 'expired')
    )
  })
})

describe('Cwt with an external aad', () => {
  const externalAad = new Uint8Array([1, 2, 3])

  test('round-trips the aad through signing and verification', async () => {
    const token = await Cwt.create({ payload: payload() }).signAndEncode(
      { signingKey: signKey, algorithm: SignatureAlgorithm.ES256, externalAad },
      sign1Context
    )
    const cwt = Cwt.fromToken(token, { payload: CwtPayload })

    // Regression: the aad used to live on the structure, and `signAndEncode` did not pass it into
    // signing, so a CWT signed with an aad did not verify against that same aad.
    await expect(cwt.verify({ key: signKey, now, externalAad }, { sign1: sign1Context })).resolves.toBeUndefined()
    await expect(cwt.verify({ key: signKey, now }, { sign1: sign1Context })).rejects.toEqual(
      coseIssue(['signature'], 'invalid_signature')
    )
  })

  test('round-trips the aad for a maced cwt', async () => {
    const cwt = Cwt.create({ payload: payload() })
    cwt.protectedHeaders.headers.set(1, MacAlgorithm.HS256)
    const token = await cwt.authenticateAndEncode({ key: macKey, externalAad }, mac0Context)
    const decoded = Cwt.fromToken(token, { payload: CwtPayload })

    await expect(decoded.verify({ key: macKey, now, externalAad }, { mac0: mac0Context })).resolves.toBeUndefined()
    await expect(decoded.verify({ key: macKey, now }, { mac0: mac0Context })).rejects.toEqual(
      coseIssue(['tag'], 'invalid_signature')
    )
  })
})

describe('Cwt.verify without a signature or tag', () => {
  test('reports that there is nothing to verify', async () => {
    const cwt = Cwt.create({ payload: payload() })

    expect(cwt.signature).toBeUndefined()
    expect(cwt.tag).toBeUndefined()
    await expect(cwt.verify({ key: signKey, now }, { sign1: sign1Context })).rejects.toEqual(
      coseIssue([], 'missing_value')
    )
  })

  test('rejects a cwt built with both a signature and a tag', () => {
    expect(() => new Cwt({ payload: payload(), signature: new Uint8Array([1]), tag: new Uint8Array([2]) })).toThrow(
      coseIssue([], 'invalid_argument', { argument: 'tag' })
    )
  })
})
