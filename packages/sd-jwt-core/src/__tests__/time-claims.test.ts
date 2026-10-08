import { hasher as digest, generateSalt } from '@owf/crypto'
import { describe, expect, test } from 'vitest'
import { SdJwtInstance } from '../index'
import type { VerifierOptions } from '../jwt'
import { validationIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'

// Every time is given explicitly, so that the boundaries are exact
const NOW = 1_700_000_000

/** The date of a NumericDate, as the context of a time issue has it */
const at = (seconds: number) => new Date(seconds * 1000)

const createInstance = () => {
  const issuer = createTestKey()
  const holder = createTestKey()
  const instance = new SdJwtInstance({
    hasher: digest,
    saltGenerator: generateSalt,
    signJws: issuer.signJws,
    signAlg: 'EdDSA',
    verifyJws: issuer.verifyJws,
    keyBinding: { signJws: holder.signJws, signAlg: 'EdDSA', verifyJws: holder.verifyJws },
  })
  return { instance, holder }
}

/** A credential with the time claims given, verified at `currentDate`. */
const verifyCredential = async (claims: Record<string, number>, options: Record<string, number>) => {
  const { instance } = createInstance()
  const credential = await instance.issue({ ...claims, name: 'Ada' })
  return instance.verify(credential, options)
}

/** A presentation whose key binding JWT has the `iat` given, verified at `currentDate`. */
const verifyKeyBinding = async (iat: number, options: VerifierOptions) => {
  const { instance, holder } = createInstance()
  const credential = await instance.issue({ cnf: { jwk: holder.publicJwk }, name: 'Ada' })
  const presentation = await instance.present(credential, undefined, {
    kb: { payload: { iat, aud: 'verifier', nonce: 'nonce' } },
  })
  return instance.verify(presentation, { ...options, keyBinding: { nonce: 'nonce', ...options.keyBinding } })
}

describe('time claims of the credential', () => {
  test('rejects a credential at exactly its exp, with the values that were compared', async () => {
    const verification = verifyCredential({ exp: NOW }, { currentDate: NOW })

    await expect(verification).rejects.toEqual(
      validationIssue(['exp'], 'expired', { expiredAt: at(NOW), now: at(NOW), skewSeconds: 0 })
    )
    await expect(verification).rejects.toMatchObject({ code: 'JWT_EXPIRED' })
  })

  test('accepts a credential one second before its exp', async () => {
    const { payload } = await verifyCredential({ exp: NOW + 1 }, { currentDate: NOW })
    expect(payload.exp).toBe(NOW + 1)
  })

  test('accepts a credential past its exp by less than skewSeconds', async () => {
    const { payload } = await verifyCredential({ exp: NOW - 10 }, { currentDate: NOW, skewSeconds: 11 })
    expect(payload.exp).toBe(NOW - 10)
  })

  test('reports the skew that was allowed for a credential past its exp by more than skewSeconds', async () => {
    await expect(verifyCredential({ exp: NOW - 10 }, { currentDate: NOW, skewSeconds: 10 })).rejects.toEqual(
      validationIssue(['exp'], 'expired', { expiredAt: at(NOW - 10), now: at(NOW), skewSeconds: 10 })
    )
  })

  test('accepts a credential at exactly its nbf', async () => {
    const { payload } = await verifyCredential({ nbf: NOW }, { currentDate: NOW })
    expect(payload.nbf).toBe(NOW)
  })

  test('rejects a credential one second before its nbf', async () => {
    const verification = verifyCredential({ nbf: NOW + 1 }, { currentDate: NOW })

    await expect(verification).rejects.toEqual(
      validationIssue(['nbf'], 'not_yet_valid', { validFrom: at(NOW + 1), now: at(NOW), skewSeconds: 0 })
    )
    await expect(verification).rejects.toMatchObject({ code: 'JWT_NOT_YET_VALID' })
  })

  test('rejects a credential issued one second in the future', async () => {
    const verification = verifyCredential({ iat: NOW + 1 }, { currentDate: NOW })

    await expect(verification).rejects.toEqual(
      validationIssue(['iat'], 'not_yet_valid', { validFrom: at(NOW + 1), now: at(NOW), skewSeconds: 0 })
    )
    await expect(verification).rejects.toMatchObject({ code: 'JWT_NOT_YET_VALID' })
  })

  test('accepts a credential that is exactly maxAgeSeconds old', async () => {
    const { payload } = await verifyCredential({ iat: NOW - 60 }, { currentDate: NOW, maxAgeSeconds: 60 })
    expect(payload.iat).toBe(NOW - 60)
  })

  test('rejects a credential that is one second older than maxAgeSeconds, with the maximum age', async () => {
    const verification = verifyCredential({ iat: NOW - 61 }, { currentDate: NOW, maxAgeSeconds: 60 })

    await expect(verification).rejects.toEqual(
      validationIssue(['iat'], 'expired', { expiredAt: at(NOW - 1), now: at(NOW), skewSeconds: 0, maxAgeSeconds: 60 })
    )
    await expect(verification).rejects.toMatchObject({ code: 'JWT_TOO_OLD' })
  })
})

describe('time claims of the key binding JWT', () => {
  test('accepts a key binding JWT that is exactly keyBinding.maxAgeSeconds old', async () => {
    const { kb } = await verifyKeyBinding(NOW - 60, { currentDate: NOW, keyBinding: { maxAgeSeconds: 60 } })
    expect(kb?.payload.iat).toBe(NOW - 60)
  })

  test('rejects a key binding JWT that is one second older than keyBinding.maxAgeSeconds', async () => {
    const verification = verifyKeyBinding(NOW - 61, { currentDate: NOW, keyBinding: { maxAgeSeconds: 60 } })

    await expect(verification).rejects.toEqual(
      validationIssue(['kbJwt', 'iat'], 'expired', {
        expiredAt: at(NOW - 1),
        now: at(NOW),
        skewSeconds: 0,
        maxAgeSeconds: 60,
      })
    )
    await expect(verification).rejects.toMatchObject({ code: 'KEY_BINDING_JWT_TOO_OLD' })
  })

  test('rejects a key binding JWT issued one second in the future', async () => {
    const verification = verifyKeyBinding(NOW + 1, { currentDate: NOW })

    await expect(verification).rejects.toEqual(
      validationIssue(['kbJwt', 'iat'], 'not_yet_valid', { validFrom: at(NOW + 1), now: at(NOW), skewSeconds: 0 })
    )
    await expect(verification).rejects.toMatchObject({ code: 'KEY_BINDING_JWT_NOT_YET_VALID' })
  })

  test('accepts a key binding JWT issued in the future by less than skewSeconds', async () => {
    const { kb } = await verifyKeyBinding(NOW + 5, { currentDate: NOW, skewSeconds: 5 })
    expect(kb?.payload.iat).toBe(NOW + 5)
  })
})

describe('time options that cannot be used to verify the time claims', () => {
  test('rejects a skewSeconds of NaN instead of accepting an expired credential', async () => {
    await expect(verifyCredential({ exp: NOW - 3600 }, { currentDate: NOW, skewSeconds: Number.NaN })).rejects.toEqual(
      validationIssue([], 'invalid_argument', { argument: 'skewSeconds' })
    )
  })

  test('rejects a negative skewSeconds', async () => {
    await expect(verifyCredential({ exp: NOW + 3600 }, { currentDate: NOW, skewSeconds: -1 })).rejects.toEqual(
      validationIssue([], 'invalid_argument', { argument: 'skewSeconds' })
    )
  })

  test('rejects a currentDate of NaN instead of accepting an expired credential', async () => {
    await expect(verifyCredential({ exp: NOW - 3600 }, { currentDate: Number.NaN })).rejects.toEqual(
      validationIssue([], 'invalid_argument', { argument: 'now' })
    )
  })

  test('rejects a maxAgeSeconds of Infinity instead of accepting a credential of any age', async () => {
    await expect(
      verifyCredential({ iat: 0 }, { currentDate: NOW, maxAgeSeconds: Number.POSITIVE_INFINITY })
    ).rejects.toEqual(validationIssue([], 'invalid_argument', { argument: 'maxAgeSeconds' }))
  })

  test('rejects a keyBinding.maxAgeSeconds of NaN instead of accepting a key binding JWT of any age', async () => {
    await expect(verifyKeyBinding(0, { currentDate: NOW, keyBinding: { maxAgeSeconds: Number.NaN } })).rejects.toEqual(
      validationIssue(['kbJwt'], 'invalid_argument', { argument: 'maxAgeSeconds' })
    )
  })
})
