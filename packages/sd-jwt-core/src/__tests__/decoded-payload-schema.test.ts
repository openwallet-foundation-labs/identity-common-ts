import { hasher as digest, generateSalt } from '@owf/crypto'
import { nowInSeconds } from '@owf/identity-common'
import { describe, expect, test } from 'vitest'
import z from 'zod'
import { SdJwtInstance, zSdJwtDecodedPayload } from '../index'
import { validationIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'

/** An issuer with the default decoded payload schema, and a holder. */
const createIssuer = () => {
  const issuerKey = createTestKey()
  const holderKey = createTestKey()
  const issuer = new SdJwtInstance({
    hasher: digest,
    saltGenerator: generateSalt,
    signJws: issuerKey.signJws,
    signAlg: 'EdDSA',
    keyBinding: { signJws: holderKey.signJws, signAlg: 'EdDSA' },
  })

  /** A verifier of the credentials of this issuer, which validates the claims with `decodedPayloadSchema`. */
  const createVerifier = (decodedPayloadSchema: z.ZodType) =>
    new SdJwtInstance({
      hasher: digest,
      verifyJws: issuerKey.verifyJws,
      keyBinding: { verifyJws: holderKey.verifyJws },
      decodedPayloadSchema,
    })

  return { issuer, issuerKey, holderKey, createVerifier }
}

// A schema that fills in a claim the holder may not have disclosed
const zWithDefault = z.object({ ...zSdJwtDecodedPayload.shape, age_over_18: z.boolean().default(true) }).loose()

// A schema that strips the claims it does not describe, which is what a zod object does by default
const zStripping = z.object({ ...zSdJwtDecodedPayload.shape, given_name: z.string() })

/** The error of an instance whose decodedPayloadSchema removes claims it would issue */
const removesClaims = validationIssue([], 'invalid_argument', { argument: 'decodedPayloadSchema' })

describe('requiredClaimKeys with a decoded payload schema', () => {
  test('rejects a required claim that the holder did not disclose but the schema fills in', async () => {
    const { issuer, createVerifier } = createIssuer()
    const credential = await issuer.issue({ age_over_18: false, given_name: 'Ada' }, { _sd: ['age_over_18'] })
    const presentation = await issuer.present(credential, {})

    const verification = createVerifier(zWithDefault).verify(presentation, { requiredClaimKeys: ['age_over_18'] })
    await expect(verification).rejects.toEqual(validationIssue(['age_over_18'], 'claim_missing'))
    await expect(verification).rejects.toMatchObject({ code: 'MISSING_REQUIRED_CLAIMS' })
  })

  test('safeVerify rejects a required claim that the holder did not disclose but the schema fills in', async () => {
    const { issuer, createVerifier } = createIssuer()
    const credential = await issuer.issue({ age_over_18: false, given_name: 'Ada' }, { _sd: ['age_over_18'] })
    const presentation = await issuer.present(credential, {})

    const result = await createVerifier(zWithDefault).safeVerify(presentation, { requiredClaimKeys: ['age_over_18'] })
    expect(result.errors?.map((error) => error.code)).toEqual(['MISSING_REQUIRED_CLAIMS'])
  })

  test('accepts a required claim that the holder disclosed but the schema strips', async () => {
    const { issuer, createVerifier } = createIssuer()
    const credential = await issuer.issue({ given_name: 'Ada', family_name: 'Lovelace' }, { _sd: ['family_name'] })
    const presentation = await issuer.present(credential, { family_name: true })

    const { payload } = await createVerifier(zStripping).verify(presentation, { requiredClaimKeys: ['family_name'] })
    // The payload is what the schema returns, which does not describe family_name
    expect(payload).toEqual({ given_name: 'Ada' })
  })

  test('safeVerify accepts a required claim that the holder disclosed but the schema strips', async () => {
    const { issuer, createVerifier } = createIssuer()
    const credential = await issuer.issue({ given_name: 'Ada', family_name: 'Lovelace' }, { _sd: ['family_name'] })
    const presentation = await issuer.present(credential, { family_name: true })

    const result = await createVerifier(zStripping).safeVerify(presentation, { requiredClaimKeys: ['family_name'] })
    expect(result.success).toBe(true)
  })
})

describe('key binding with a decoded payload schema', () => {
  test('verifies the key binding JWT against the cnf the issuer signed when the schema strips cnf', async () => {
    const { issuer, holderKey, createVerifier } = createIssuer()
    const credential = await issuer.issue({ given_name: 'Ada', cnf: { jwk: holderKey.publicJwk } })
    const presentation = await issuer.present(credential, undefined, {
      kb: { payload: { iat: nowInSeconds(), aud: 'verifier', nonce: 'nonce' } },
    })

    const { kb } = await createVerifier(z.object({ given_name: z.string() })).verify(presentation, {
      keyBinding: { nonce: 'nonce' },
    })
    expect(kb?.signer).toEqual({ method: 'jwk', alg: 'EdDSA', publicJwk: holderKey.publicJwk })
  })

  test('safeVerify verifies the key binding JWT against the cnf the issuer signed when the schema strips cnf', async () => {
    const { issuer, holderKey, createVerifier } = createIssuer()
    const credential = await issuer.issue({ given_name: 'Ada', cnf: { jwk: holderKey.publicJwk } })
    const presentation = await issuer.present(credential, undefined, {
      kb: { payload: { iat: nowInSeconds(), aud: 'verifier', nonce: 'nonce' } },
    })

    const result = await createVerifier(z.object({ given_name: z.string() })).safeVerify(presentation, {
      keyBinding: { nonce: 'nonce' },
    })
    expect(result.data?.kb?.payload.nonce).toBe('nonce')
  })
})

describe('issuing with a decoded payload schema', () => {
  const createInstance = (decodedPayloadSchema: z.ZodType) => {
    const key = createTestKey()
    return new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: key.signJws,
      signAlg: 'EdDSA',
      verifyJws: key.verifyJws,
      decodedPayloadSchema,
    })
  }

  test('rejects a schema that removes a claim the disclosure frame lists', async () => {
    const instance = createInstance(zStripping)

    await expect(instance.issue({ given_name: 'Ada', secret: 's' }, { _sd: ['secret'] })).rejects.toEqual(removesClaims)
  })

  test('rejects a schema that removes a claim in the clear', async () => {
    const instance = createInstance(zStripping)

    await expect(instance.issue({ given_name: 'Ada', family_name: 'Lovelace' })).rejects.toEqual(removesClaims)
  })

  test('rejects a schema that removes a nested claim', async () => {
    const instance = createInstance(
      z.object({ ...zSdJwtDecodedPayload.shape, address: z.object({ street: z.string() }) }).loose()
    )

    await expect(instance.issue({ address: { street: 'Main St', country: 'NL' } })).rejects.toEqual(removesClaims)
  })

  test('issues the default a schema fills in', async () => {
    const instance = createInstance(zWithDefault)

    const credential = await instance.issue({ given_name: 'Ada' })
    // The claims as they are in the SD-JWT, rather than as the schema returns them once verified
    expect(await instance.getClaims(credential)).toEqual({ given_name: 'Ada', age_over_18: true })
  })

  test('issues every claim with a schema that keeps the claims it does not describe', async () => {
    const instance = createInstance(z.object({ ...zSdJwtDecodedPayload.shape, given_name: z.string() }).loose())

    const credential = await instance.issue({ given_name: 'Ada', secret: 's' }, { _sd: ['secret'] })
    expect(await instance.getClaims(credential)).toEqual({ given_name: 'Ada', secret: 's' })
  })
})
