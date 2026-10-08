import { hasher as digest, generateSalt } from '@owf/crypto'
import { base64urlEncode, nowInSeconds, uint8ArrayToBase64Url } from '@owf/identity-common'
import { describe, expect, test } from 'vitest'
import z from 'zod'
import { Jwt, SdJwtInstance, zSdJwtDecodedPayload } from '../index'
import type { SdJwtConfig, VerificationErrorCode } from '../types'
import { certificateChain } from './helpers/certificates'
import { validationIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'

/** An issuer and a holder, and an instance that issues, presents and verifies with their keys. */
const createInstance = (config: SdJwtConfig = {}) => {
  const issuer = createTestKey()
  const holder = createTestKey()
  const instance = new SdJwtInstance({
    hasher: digest,
    saltGenerator: generateSalt,
    signJws: issuer.signJws,
    signAlg: 'EdDSA',
    verifyJws: issuer.verifyJws,
    keyBinding: { signJws: holder.signJws, signAlg: 'EdDSA', verifyJws: holder.verifyJws },
    ...config,
  })
  return { issuer, holder, instance }
}

const codesOf = (result: { errors?: Array<{ code: VerificationErrorCode }> }) =>
  result.errors?.map((error) => error.code)

/**
 * A presentation that discloses `a` and `b`, with a key binding JWT whose `sd_hash` is over the
 * presentation of `a` alone.
 */
const presentWithWrongSdHash = async (instance: SdJwtInstance, credential: string) => {
  const presentationOfA = await instance.present(
    credential,
    { a: true },
    { kb: { payload: { iat: nowInSeconds(), aud: 'verifier', nonce: 'nonce' } } }
  )
  const keyBindingJwt = presentationOfA.slice(presentationOfA.lastIndexOf('~') + 1)
  const presentationOfAAndB = await instance.present(credential, { a: true, b: true })
  return `${presentationOfAAndB}${keyBindingJwt}`
}

describe('safeVerify error codes for an SD-JWT that cannot be decoded', () => {
  test('reports an issuer-signed JWT that is not a JWT as INVALID_JWT_FORMAT', async () => {
    const { instance } = createInstance()

    const result = await instance.safeVerify('not.a.jwt~')
    expect(codesOf(result)).toEqual(['INVALID_JWT_FORMAT'])
  })

  test('reports an issuer-signed JWT with typ kb+jwt as INVALID_JWT_FORMAT', async () => {
    const { instance, issuer } = createInstance()
    const jwt = await new Jwt({ header: { typ: 'kb+jwt' }, payload: { name: 'Ada' } }).sign({
      signJws: issuer.signJws,
      signer: { method: 'custom', alg: 'EdDSA' },
    })

    const result = await instance.safeVerify(`${jwt}~`)
    expect(codesOf(result)).toEqual(['INVALID_JWT_FORMAT'])
    expect(result.errors?.[0].details).toEqual(validationIssue(['typ'], 'invalid_value'))
  })

  test('reports a token without the SD-JWT separator as INVALID_SD_JWT', async () => {
    const { instance } = createInstance()
    const credential = await instance.issue({ name: 'Ada' })

    const result = await instance.safeVerify(credential.slice(0, -1))
    expect(codesOf(result)).toEqual(['INVALID_SD_JWT'])
  })

  test('reports a disclosure that is not base64url encoded JSON as INVALID_SD_JWT', async () => {
    const { instance } = createInstance()
    const credential = await instance.issue({ name: 'Ada' })

    const result = await instance.safeVerify(`${credential}not-a-disclosure~`)
    expect(codesOf(result)).toEqual(['INVALID_SD_JWT'])
  })
})

describe('safeVerify error codes for an issuer-signed JWT that does not verify', () => {
  test('reports a header that identifies the signer in two ways as INVALID_JWT_SIGNATURE', async () => {
    const { instance, issuer } = createInstance()
    // A custom signer, as a jwk signer can't sign a header that also identifies it by an x5c
    const credential = await instance.issue({ name: 'Ada' }, undefined, {
      signer: { method: 'custom', alg: 'EdDSA' },
      header: { jwk: issuer.publicJwk, x5c: certificateChain },
    })

    const result = await instance.safeVerify(credential)
    expect(codesOf(result)).toEqual(['INVALID_JWT_SIGNATURE'])
    expect(result.errors?.[0].details).toEqual(validationIssue([], 'key_not_found'))
  })
})

describe('safeVerify error codes for claims that do not verify', () => {
  test('reports a disclosed exp that is not a NumericDate as INVALID_JWT_FORMAT', async () => {
    const { instance, issuer } = createInstance()
    // A disclosure that `issue` would refuse to produce, so the issuer-signed JWT is signed directly
    const disclosure = base64urlEncode(JSON.stringify(['salt-of-exp', 'exp', 'tomorrow']))
    const digestOfDisclosure = uint8ArrayToBase64Url(await digest(disclosure, 'sha-256'))
    const jwt = await new Jwt({ header: {}, payload: { _sd: [digestOfDisclosure], _sd_alg: 'sha-256' } }).sign({
      signJws: issuer.signJws,
      signer: { method: 'custom', alg: 'EdDSA' },
    })

    const result = await instance.safeVerify(`${jwt}~${disclosure}~`)
    expect(codesOf(result)).toEqual(['INVALID_JWT_FORMAT'])
  })

  // `@owf/jose` compares a NumericDate outside the range of a `Date` as a number of seconds, like any
  // other, so it is a time far in the future or far in the past rather than a malformed claim
  test('reports no error for an exp beyond the range of a date, as the token has not expired', async () => {
    const { instance } = createInstance()
    const credential = await instance.issue({ exp: 1e16, name: 'Ada' })

    const result = await instance.safeVerify(credential)
    expect(result.success).toBe(true)
  })

  test('reports an exp before the range of a date as JWT_EXPIRED', async () => {
    const { instance } = createInstance()
    const credential = await instance.issue({ exp: -1e16, name: 'Ada' })

    const result = await instance.safeVerify(credential)
    expect(codesOf(result)).toEqual(['JWT_EXPIRED'])
  })

  test('reports an iat in the future as JWT_NOT_YET_VALID', async () => {
    const { instance } = createInstance()
    const credential = await instance.issue({ iat: nowInSeconds() + 3600, name: 'Ada' })

    const result = await instance.safeVerify(credential)
    expect(codesOf(result)).toEqual(['JWT_NOT_YET_VALID'])
  })

  test('reports claims the decoded payload schema rejects as INVALID_SD_JWT', async () => {
    const { instance, issuer } = createInstance()
    const credential = await instance.issue({ name: 'Ada' }, { _sd: ['name'] })
    const verifier = new SdJwtInstance({
      hasher: digest,
      verifyJws: issuer.verifyJws,
      decodedPayloadSchema: z.object({ ...zSdJwtDecodedPayload.shape, name: z.number() }).loose(),
    })

    const result = await verifier.safeVerify(credential)
    expect(codesOf(result)).toEqual(['INVALID_SD_JWT'])
  })
})

describe('safeVerify error codes for a key binding JWT that does not verify', () => {
  const presentationWithKeyBinding = async (keyBindingPayload: Record<string, unknown>) => {
    const { instance, holder } = createInstance()
    const credential = await instance.issue({ cnf: { jwk: holder.publicJwk }, name: 'Ada' })
    const presentation = await instance.present(credential, undefined, {
      kb: { payload: { iat: nowInSeconds(), aud: 'verifier', nonce: 'nonce', ...keyBindingPayload } },
    })
    return { instance, presentation }
  }

  test('reports a presentation without a key binding JWT as KEY_BINDING_JWT_MISSING', async () => {
    const { instance, holder } = createInstance()
    const credential = await instance.issue({ cnf: { jwk: holder.publicJwk }, name: 'Ada' })

    const result = await instance.safeVerify(credential, { keyBinding: { nonce: 'nonce' } })
    expect(codesOf(result)).toEqual(['KEY_BINDING_JWT_MISSING'])
  })

  test('reports an expired key binding JWT as KEY_BINDING_JWT_EXPIRED', async () => {
    const { instance, presentation } = await presentationWithKeyBinding({ exp: nowInSeconds() - 60 })

    const result = await instance.safeVerify(presentation, { keyBinding: { nonce: 'nonce' } })
    expect(codesOf(result)).toEqual(['KEY_BINDING_JWT_EXPIRED'])
  })

  test('reports a key binding JWT issued in the future as KEY_BINDING_JWT_NOT_YET_VALID', async () => {
    const { instance, presentation } = await presentationWithKeyBinding({ iat: nowInSeconds() + 3600 })

    const result = await instance.safeVerify(presentation, { keyBinding: { nonce: 'nonce' } })
    expect(codesOf(result)).toEqual(['KEY_BINDING_JWT_NOT_YET_VALID'])
  })

  test('reports a key binding JWT older than keyBinding.maxAgeSeconds as KEY_BINDING_JWT_TOO_OLD', async () => {
    const { instance, presentation } = await presentationWithKeyBinding({ iat: nowInSeconds() - 600 })

    const result = await instance.safeVerify(presentation, { keyBinding: { nonce: 'nonce', maxAgeSeconds: 60 } })
    expect(codesOf(result)).toEqual(['KEY_BINDING_JWT_TOO_OLD'])
  })

  // A maximum age it cannot be verified with is a mistake of the caller, not a key binding JWT that
  // does not verify
  test('reports a keyBinding.maxAgeSeconds of NaN as UNKNOWN_ERROR', async () => {
    const { instance, presentation } = await presentationWithKeyBinding({})

    const result = await instance.safeVerify(presentation, {
      keyBinding: { nonce: 'nonce', maxAgeSeconds: Number.NaN },
    })
    expect(codesOf(result)).toEqual(['UNKNOWN_ERROR'])
    expect(result.errors?.[0].details).toEqual(
      validationIssue(['kbJwt'], 'invalid_argument', { argument: 'maxAgeSeconds' })
    )
  })

  test('reports a skewSeconds of NaN as UNKNOWN_ERROR for the credential and the key binding JWT', async () => {
    const { instance, presentation } = await presentationWithKeyBinding({})

    const result = await instance.safeVerify(presentation, { keyBinding: { nonce: 'nonce' }, skewSeconds: Number.NaN })
    expect(codesOf(result)).toEqual(['UNKNOWN_ERROR', 'UNKNOWN_ERROR'])
    expect(result.errors?.[0].details).toEqual(validationIssue([], 'invalid_argument', { argument: 'skewSeconds' }))
    expect(result.errors?.[1].details).toEqual(
      validationIssue(['kbJwt'], 'invalid_argument', { argument: 'skewSeconds' })
    )
  })

  test('reports a key binding JWT with another nonce as KEY_BINDING_SIGNATURE_INVALID', async () => {
    const { instance, presentation } = await presentationWithKeyBinding({})

    const result = await instance.safeVerify(presentation, { keyBinding: { nonce: 'other-nonce' } })
    expect(codesOf(result)).toEqual(['KEY_BINDING_SIGNATURE_INVALID'])
  })

  test('reports a key binding JWT signed by another key than the cnf key as KEY_BINDING_SIGNATURE_INVALID', async () => {
    const { instance } = createInstance()
    const credential = await instance.issue({ cnf: { jwk: createTestKey().publicJwk }, name: 'Ada' })
    const presentation = await instance.present(credential, undefined, {
      kb: { payload: { iat: nowInSeconds(), aud: 'verifier', nonce: 'nonce' } },
    })

    const result = await instance.safeVerify(presentation, { keyBinding: { nonce: 'nonce' } })
    expect(codesOf(result)).toEqual(['KEY_BINDING_SIGNATURE_INVALID'])
  })

  test('reports a key binding JWT whose sd_hash is over other disclosures as KEY_BINDING_SD_HASH_INVALID', async () => {
    const { instance, holder } = createInstance()
    const credential = await instance.issue({ cnf: { jwk: holder.publicJwk }, a: 'x', b: 'y' }, { _sd: ['a', 'b'] })

    const result = await instance.safeVerify(await presentWithWrongSdHash(instance, credential), {
      keyBinding: { nonce: 'nonce' },
    })
    expect(codesOf(result)).toEqual(['KEY_BINDING_SD_HASH_INVALID'])
  })
})

describe('safeVerify collects the key binding errors of a credential whose claims do not verify', () => {
  test('reports an expired credential together with a key binding JWT over other disclosures', async () => {
    const { instance, holder } = createInstance()
    const now = nowInSeconds()
    const credential = await instance.issue(
      { iat: now - 100, exp: now - 50, cnf: { jwk: holder.publicJwk }, a: 'x', b: 'y' },
      { _sd: ['a', 'b'] }
    )

    const result = await instance.safeVerify(await presentWithWrongSdHash(instance, credential), {
      keyBinding: { nonce: 'nonce' },
    })
    expect(codesOf(result)).toEqual(['JWT_EXPIRED', 'KEY_BINDING_SD_HASH_INVALID'])
  })

  test('reports a mismatching issuer together with a key binding JWT with another nonce', async () => {
    const { instance, holder } = createInstance()
    const credential = await instance.issue({ iss: 'https://issuer.example', cnf: { jwk: holder.publicJwk } })
    const presentation = await instance.present(credential, undefined, {
      kb: { payload: { iat: nowInSeconds(), aud: 'verifier', nonce: 'nonce' } },
    })

    const result = await instance.safeVerify(presentation, {
      expectedIssuer: 'https://other.example',
      keyBinding: { nonce: 'other-nonce' },
    })
    expect(codesOf(result)).toEqual(['INVALID_ISSUER', 'KEY_BINDING_SIGNATURE_INVALID'])
  })

  test('reports claims the decoded payload schema rejects together with the key binding error', async () => {
    const { instance, holder, issuer } = createInstance()
    const credential = await instance.issue({ cnf: { jwk: holder.publicJwk }, a: 'x', b: 'y' }, { _sd: ['a', 'b'] })
    const verifier = new SdJwtInstance({
      hasher: digest,
      verifyJws: issuer.verifyJws,
      keyBinding: { verifyJws: holder.verifyJws },
      decodedPayloadSchema: z.object({ ...zSdJwtDecodedPayload.shape, a: z.number() }).loose(),
    })

    const result = await verifier.safeVerify(await presentWithWrongSdHash(instance, credential), {
      keyBinding: { nonce: 'nonce' },
    })
    expect(codesOf(result)).toEqual(['INVALID_SD_JWT', 'KEY_BINDING_SD_HASH_INVALID'])
  })

  test('reports the required claims a credential whose signature does not verify does not disclose', async () => {
    const { instance } = createInstance()
    const credential = await instance.issue({ a: 'x', b: 'y' }, { _sd: ['a', 'b'] })
    const presentation = await instance.present(credential, { a: true })
    const verifier = new SdJwtInstance({ hasher: digest, verifyJws: createTestKey().verifyJws })

    const result = await verifier.safeVerify(presentation, { requiredClaimKeys: ['a', 'b'] })
    expect(result.errors?.map(({ code, details }) => ({ code, details }))).toEqual([
      { code: 'INVALID_JWT_SIGNATURE', details: validationIssue([], 'invalid_signature') },
      { code: 'MISSING_REQUIRED_CLAIMS', details: { missingKeys: ['b'] } },
    ])
  })

  test('does not verify the key binding JWT of a credential whose signature does not verify', async () => {
    const { instance, holder } = createInstance()
    const credential = await instance.issue({ cnf: { jwk: holder.publicJwk }, a: 'x', b: 'y' }, { _sd: ['a', 'b'] })
    const verifier = new SdJwtInstance({
      hasher: digest,
      verifyJws: createTestKey().verifyJws,
      keyBinding: { verifyJws: holder.verifyJws },
    })

    const result = await verifier.safeVerify(await presentWithWrongSdHash(instance, credential), {
      keyBinding: { nonce: 'nonce' },
    })
    expect(codesOf(result)).toEqual(['INVALID_JWT_SIGNATURE'])
  })
})
