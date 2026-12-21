import { nowInSeconds, secondsToDate } from '@owf/identity-common'
import { JoseError } from '@owf/jose'
import { describe, expect, test } from 'vitest'
import { Jwt } from '../jwt'
import { base64urlEncode, SdJwtError } from '../utils'
import { claimIssue, validationIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'

describe('JWT', () => {
  test('create', async () => {
    const jwt = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { foo: 'bar' },
    })

    expect(jwt.header).toEqual({ alg: 'EdDSA' })
    expect(jwt.payload).toEqual({ foo: 'bar' })
  })

  test('returns decoded JWT when correct JWT string is provided', () => {
    const jwt = `${base64urlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))}.${base64urlEncode(
      JSON.stringify({ sub: '1234567890', name: 'John Doe' })
    )}.sig`
    const result = Jwt.decodeJwt(jwt)
    expect(result).toEqual({
      header: { alg: 'HS256', typ: 'JWT' },
      payload: { sub: '1234567890', name: 'John Doe' },
      signature: 'sig',
    })
  })

  test('throws an error when JWT string is not correctly formed', () => {
    const jwt = 'abc.def'
    expect(() => Jwt.decodeJwt(jwt)).toThrow(validationIssue([], 'invalid_format'))
  })

  test('throws an error when JWT parts are missing', () => {
    const jwt = `${base64urlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))}`
    expect(() => Jwt.decodeJwt(jwt)).toThrow(validationIssue([], 'invalid_format'))
  })

  test('set', async () => {
    const jwt = new Jwt()
    expect(jwt.setHeader({ alg: 'EdDSA' })).toBe(jwt)
    expect(jwt.setPayload({ foo: 'bar' })).toBe(jwt)

    expect(jwt.header).toEqual({ alg: 'EdDSA' })
    expect(jwt.payload).toEqual({ foo: 'bar' })
  })

  test('sign', async () => {
    const { signJws, signer } = createTestKey()
    const jwt = new Jwt({ header: {}, payload: { foo: 'bar' } })

    const encodedJwt = await jwt.sign({ signJws, signer })
    expect(typeof encodedJwt).toBe('string')
    // `alg` is taken from the signer
    expect(jwt.header).toEqual({ alg: 'EdDSA' })
    expect(Jwt.decodeJwt(encodedJwt).header).toEqual({ alg: 'EdDSA' })
  })

  test('sign takes alg from the signer, not from the header', async () => {
    const { signJws, signer } = createTestKey()
    const jwt = new Jwt({ header: { alg: 'ES256' }, payload: { foo: 'bar' } })

    const encodedJwt = await jwt.sign({ signJws, signer })
    expect(Jwt.decodeJwt(encodedJwt).header.alg).toBe('EdDSA')
  })

  test('verify', async () => {
    const { signJws, verifyJws, signer, publicJwk } = createTestKey()

    const jwt = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { foo: 'bar' },
    })

    const encodedJwt = await jwt.sign({ signJws, signer })
    const newJwt = Jwt.fromEncode(encodedJwt)
    const verified = await newJwt.verify({ verifyJws, signer })
    expect(verified).toStrictEqual({
      header: { alg: 'EdDSA' },
      payload: { foo: 'bar' },
      signer: { ...signer, publicJwk },
    })
    await expect(newJwt.verify({ verifyJws: () => ({ verified: false }), signer })).rejects.toThrow(
      validationIssue([], 'invalid_signature')
    )
  })

  test('verify with a signer established from the header', async () => {
    const { signJws, verifyJws, publicJwk } = createTestKey()

    const encodedJwt = await new Jwt({ header: {}, payload: { foo: 'bar' } }).sign({
      signJws,
      signer: { method: 'custom', alg: 'EdDSA' },
    })
    const verified = await Jwt.fromEncode(encodedJwt).verify({ verifyJws })
    expect(verified.signer).toMatchObject({ method: 'custom', alg: 'EdDSA', publicJwk })
  })

  test('verify rejects critical header parameters', async () => {
    const { signJws, verifyJws, signer } = createTestKey()

    const jwt = new Jwt({
      header: { crit: ['urn:example:ext'], 'urn:example:ext': true },
      payload: { foo: 'bar' },
    })
    const newJwt = Jwt.fromEncode(await jwt.sign({ signJws, signer }))
    await expect(newJwt.verify({ verifyJws, signer })).rejects.toThrow(SdJwtError)
    await expect(newJwt.verify({ verifyJws, signer })).rejects.toEqual(validationIssue(['crit', 0], 'unsupported_crit'))
  })

  test('encode', async () => {
    const { signJws, signer } = createTestKey()

    const jwt = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { foo: 'bar' },
    })

    const encodedJwt = await jwt.sign({ signJws, signer })
    expect(jwt.encodeJwt()).toBe(encodedJwt)
    const newJwt = Jwt.fromEncode(encodedJwt)
    const newEncodedJwt = newJwt.encodeJwt()
    expect(newEncodedJwt).toBe(encodedJwt)
  })

  test('decode failed', () => {
    expect(() => Jwt.fromEncode('asfasfas')).toThrow()
  })

  test('encode failed', async () => {
    const jwt = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { foo: 'bar' },
    })

    expect(() => jwt.encodeJwt()).toThrow(SdJwtError)
  })

  test('sign fails without a payload', async () => {
    const { signJws, signer } = createTestKey()

    const jwt = new Jwt({
      header: { alg: 'EdDSA' },
    })

    await expect(jwt.sign({ signJws, signer })).rejects.toThrow(SdJwtError)
  })

  test('verify failed no signature', async () => {
    const { verifyJws } = createTestKey()

    const jwt = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { foo: 'bar' },
    })

    await expect(jwt.verify({ verifyJws })).rejects.toThrow(SdJwtError)
  })

  test.each([
    ['issuance date', { iat: Math.floor(Date.now() / 1000) + 100 }, "The 'iat' claim"],
    ['not before', { nbf: Math.floor(Date.now() / 1000) + 100 }, "The 'nbf' claim"],
  ])('verify with %s in the future', async (_, payload, message) => {
    const { signJws, verifyJws, signer } = createTestKey()

    const jwt = new Jwt({ header: { alg: 'EdDSA' }, payload })
    await jwt.sign({ signJws, signer })

    const error = await jwt.verify({ verifyJws, signer }).catch((e) => e)
    expect(error).toBeInstanceOf(SdJwtError)
    expect(error.cause).toBeInstanceOf(JoseError)
    expect(error.message).toContain(message)
    expect(error.message).toContain('is in the future')
  })

  test('verify with issuance date in the future', async () => {
    const { signJws, verifyJws, signer } = createTestKey()

    const jwt = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { iat: 1100 },
    })
    await jwt.sign({ signJws, signer })

    const error = await jwt
      .verify({ verifyJws, signer }, { now: secondsToDate(1000), skewSeconds: 0 })
      .catch((e: unknown) => e)
    expect(error).toBeInstanceOf(SdJwtError)
    expect(error).toMatchObject({
      code: 'JWT_NOT_YET_VALID',
      issues: [
        expect.objectContaining({
          code: 'not_yet_valid',
          path: ['iat'],
          context: { validFrom: secondsToDate(1100), now: secondsToDate(1000), skewSeconds: 0 },
        }),
      ],
    })
  })

  test('verify with not before in the future', async () => {
    const { signJws, verifyJws, signer } = createTestKey()

    const jwt = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { nbf: 1100 },
    })
    await jwt.sign({ signJws, signer })

    const error = await jwt
      .verify({ verifyJws, signer }, { now: secondsToDate(1000), skewSeconds: 0 })
      .catch((e: unknown) => e)
    expect(error).toBeInstanceOf(SdJwtError)
    expect(error).toMatchObject({
      code: 'JWT_NOT_YET_VALID',
      issues: [
        expect.objectContaining({
          code: 'not_yet_valid',
          path: ['nbf'],
          context: { validFrom: secondsToDate(1100), now: secondsToDate(1000), skewSeconds: 0 },
        }),
      ],
    })
  })

  test('verify with expired', async () => {
    const { signJws, verifyJws, signer } = createTestKey()

    const jwt = new Jwt({ header: { alg: 'EdDSA' }, payload: { exp: Math.floor(Date.now() / 1000) } })
    await jwt.sign({ signJws, signer })

    await expect(jwt.verify({ verifyJws, signer }, { now: new Date(Date.now() + 100_000) })).rejects.toThrow(
      'is in the past'
    )
  })

  test('verify with expired reports the claim, its value and the current time', async () => {
    const { signJws, verifyJws, signer } = createTestKey()

    const jwt = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { exp: 1000 },
    })
    await jwt.sign({ signJws, signer })

    const error = await jwt
      .verify({ verifyJws, signer }, { now: secondsToDate(1100), skewSeconds: 0 })
      .catch((e: unknown) => e)
    // A claim that does not verify is an `SdJwtError` with the issues of `@owf/jose`, whichever claim it is
    expect(error).toBeInstanceOf(SdJwtError)
    expect((error as SdJwtError).cause).toBeInstanceOf(JoseError)
    expect(error).toMatchObject({
      name: 'SdJwtError',
      message: expect.stringContaining(`The 'exp' claim`),
      code: 'JWT_EXPIRED',
      issues: [
        expect.objectContaining({
          code: 'expired',
          path: ['exp'],
          context: { expiredAt: secondsToDate(1000), now: secondsToDate(1100), skewSeconds: 0 },
        }),
      ],
    })
  })

  test('verify with expired reports the default skew of 30 seconds', async () => {
    const { signJws, verifyJws, signer } = createTestKey()

    const jwt = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { exp: 1000 },
    })
    await jwt.sign({ signJws, signer })

    const error = await jwt.verify({ verifyJws, signer }, { now: secondsToDate(1100) }).catch((e: unknown) => e)
    expect((error as SdJwtError).findIssue('expired')?.context).toEqual({
      expiredAt: secondsToDate(1000),
      now: secondsToDate(1100),
      skewSeconds: 30,
    })
  })

  test('verify requires a signed or decoded JWT', async () => {
    const { verifyJws } = createTestKey()
    const jwt = new Jwt({ header: { alg: 'EdDSA' }, payload: { foo: 'bar' } })
    jwt.signature = 'c2ln'

    await expect(jwt.verify({ verifyJws })).rejects.toThrow('the JWT is not signed')
  })

  test('setPayload clears the signature, so a stale signature is never encoded', async () => {
    const { signJws, signer } = createTestKey()

    const jwt = new Jwt({ header: { alg: 'EdDSA' }, payload: { foo: 'bar' } })
    await jwt.sign({ signJws, signer })
    jwt.setPayload({ foo: 'changed' })

    expect(jwt.signature).toBeUndefined()
    expect(() => jwt.encodeJwt()).toThrow(SdJwtError)
  })

  test('setHeader clears the signature, so a stale signature is never encoded', async () => {
    const { signJws, signer } = createTestKey()

    const jwt = new Jwt({ header: { alg: 'EdDSA' }, payload: { foo: 'bar' } })
    await jwt.sign({ signJws, signer })
    jwt.setHeader({ kid: 'other' })

    expect(jwt.signature).toBeUndefined()
    expect(() => jwt.encodeJwt()).toThrow(SdJwtError)
  })

  test('verify with skew', async () => {
    const { signJws, verifyJws, signer } = createTestKey()

    const jwt = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { exp: nowInSeconds() - 1 },
    })

    await jwt.sign({ signJws, signer })
    await expect(jwt.verify({ verifyJws, signer }, { skewSeconds: 2 })).resolves.toBeDefined()
    await expect(jwt.verify({ verifyJws, signer }, { skewSeconds: 0 })).rejects.toEqual(claimIssue('exp', 'expired'))
  })

  test('verify with expectedIssuer', async () => {
    const { signJws, verifyJws, signer } = createTestKey()

    const jwt = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { iss: 'https://issuer.example.com' },
    })
    await jwt.sign({ signJws, signer })

    // matching string
    await expect(
      jwt.verify({ verifyJws, signer }, { expectedIssuer: 'https://issuer.example.com' })
    ).resolves.toBeDefined()

    // matching array
    await expect(
      jwt.verify({ verifyJws, signer }, { expectedIssuer: ['https://other.example.com', 'https://issuer.example.com'] })
    ).resolves.toBeDefined()

    // mismatching string
    const mismatch = jwt.verify({ verifyJws, signer }, { expectedIssuer: 'https://other.example.com' })
    await expect(mismatch).rejects.toThrow(SdJwtError)
    await expect(mismatch).rejects.toEqual(claimIssue('iss', 'claim_value_mismatch'))

    // missing iss claim
    const jwtNoIss = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { foo: 'bar' },
    })
    await jwtNoIss.sign({ signJws, signer })
    const missing = jwtNoIss.verify({ verifyJws, signer }, { expectedIssuer: 'https://issuer.example.com' })
    await expect(missing).rejects.toThrow(SdJwtError)
    await expect(missing).rejects.toEqual(claimIssue('iss', 'claim_missing'))
  })

  test('verify with expectedSubject', async () => {
    const { signJws, verifyJws, signer } = createTestKey()

    const jwt = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { sub: 'user-123' },
    })
    await jwt.sign({ signJws, signer })

    // matching string
    await expect(jwt.verify({ verifyJws, signer }, { expectedSubject: 'user-123' })).resolves.toBeDefined()

    // matching array
    await expect(
      jwt.verify({ verifyJws, signer }, { expectedSubject: ['user-456', 'user-123'] })
    ).resolves.toBeDefined()

    // mismatching string
    const mismatch = jwt.verify({ verifyJws, signer }, { expectedSubject: 'user-456' })
    await expect(mismatch).rejects.toThrow(SdJwtError)
    await expect(mismatch).rejects.toEqual(claimIssue('sub', 'claim_value_mismatch'))

    // missing sub claim
    const jwtNoSub = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { foo: 'bar' },
    })
    await jwtNoSub.sign({ signJws, signer })
    const missing = jwtNoSub.verify({ verifyJws, signer }, { expectedSubject: 'user-123' })
    await expect(missing).rejects.toThrow(SdJwtError)
    await expect(missing).rejects.toEqual(claimIssue('sub', 'claim_missing'))
  })

  test('verify with maxAgeSeconds', async () => {
    const { signJws, verifyJws, signer } = createTestKey()

    const jwt = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { iat: 1000 },
    })
    await jwt.sign({ signJws, signer })

    // within maxAge
    await expect(
      jwt.verify({ verifyJws, signer }, { now: secondsToDate(1050), maxAgeSeconds: 60, skewSeconds: 0 })
    ).resolves.toBeDefined()

    // exactly at limit
    await expect(
      jwt.verify({ verifyJws, signer }, { now: secondsToDate(1060), maxAgeSeconds: 60, skewSeconds: 0 })
    ).resolves.toBeDefined()

    // exceeded maxAge
    await expect(
      jwt.verify({ verifyJws, signer }, { now: secondsToDate(1061), maxAgeSeconds: 60, skewSeconds: 0 })
    ).rejects.toMatchObject({
      message: expect.stringContaining('is more than 60 seconds in the past'),
      code: 'JWT_TOO_OLD',
      issues: [
        expect.objectContaining({
          code: 'expired',
          path: ['iat'],
          context: { expiredAt: secondsToDate(1060), now: secondsToDate(1061), skewSeconds: 0, maxAgeSeconds: 60 },
        }),
      ],
    })

    // exceeded maxAge but saved by skew
    await expect(
      jwt.verify({ verifyJws, signer }, { now: secondsToDate(1065), maxAgeSeconds: 60, skewSeconds: 10 })
    ).resolves.toBeDefined()

    // missing iat claim
    const jwtNoIat = new Jwt({
      header: { alg: 'EdDSA' },
      payload: { foo: 'bar' },
    })
    await jwtNoIat.sign({ signJws, signer })
    const missing = jwtNoIat.verify(
      { verifyJws, signer },
      { now: secondsToDate(1000), maxAgeSeconds: 60, skewSeconds: 0 }
    )
    await expect(missing).rejects.toThrow(SdJwtError)
    await expect(missing).rejects.toEqual(claimIssue('iat', 'claim_missing'))
  })
})
