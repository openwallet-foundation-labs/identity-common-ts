import { hasher as digest } from '@owf/crypto'
import { JoseError, type Jwk, type JwtConfirmation, type SignJwsCallback, type VerifyJwsCallback } from '@owf/jose'
import { describe, expect, test, vi } from 'vitest'
import { Jwt } from '../jwt'
import { KbJwt } from '../kbjwt'
import { type Hasher, KB_JWT_TYP } from '../types'
import { SdJwtError } from '../utils'
import { validationIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'

const kbPayload = {
  iat: 1,
  aud: 'aud',
  nonce: 'nonce',
  sd_hash: 'hash',
}

/** Signs a key binding JWT with a fresh key, and returns it decoded together with the key. */
const createSignedKbJwt = async (
  payload: Record<string, unknown> = kbPayload,
  header: { typ: typeof KB_JWT_TYP } = { typ: KB_JWT_TYP }
) => {
  const key = createTestKey()
  const kbJwt = new KbJwt({ header, payload: payload as typeof kbPayload })
  const encodedKbJwt = await kbJwt.sign({ signJws: key.signJws, signer: key.signer })
  return { key, encodedKbJwt, decoded: KbJwt.fromKbEncode(encodedKbJwt), cnf: { jwk: key.publicJwk } }
}

describe('KB JWT', () => {
  test('create', async () => {
    const kbJwt = new KbJwt({
      header: {
        typ: KB_JWT_TYP,
        alg: 'EdDSA',
      },
      payload: kbPayload,
    })

    expect(kbJwt.header).toEqual({
      typ: KB_JWT_TYP,
      alg: 'EdDSA',
    })
    expect(kbJwt.payload).toEqual(kbPayload)
  })

  test('decode', async () => {
    const { decoded } = await createSignedKbJwt()

    expect(decoded.header).toEqual({
      typ: KB_JWT_TYP,
      alg: 'EdDSA',
    })
    expect(decoded.payload).toEqual(kbPayload)
  })

  test('verify', async () => {
    const { key, decoded, cnf } = await createSignedKbJwt()
    const verifyJws = vi.fn(key.verifyJws)

    const verified = await decoded.verifyKb({
      verifyJws,
      cnf,
      nonce: 'nonce',
    })
    expect(verified).toEqual({
      header: {
        typ: KB_JWT_TYP,
        alg: 'EdDSA',
      },
      payload: kbPayload,
      signer: { method: 'jwk', alg: 'EdDSA', publicJwk: key.publicJwk },
    })

    // The callback is asked to verify against the key in the cnf claim
    expect(verifyJws).toHaveBeenCalledTimes(1)
    expect(verifyJws.mock.calls[0][0]).toEqual({ method: 'jwk', alg: 'EdDSA', publicJwk: key.publicJwk })
  })

  test('rejects an empty sd_hash when signing and when decoding', async () => {
    const key = createTestKey()

    const kbJwt = new KbJwt({
      header: { typ: KB_JWT_TYP },
      payload: { ...kbPayload, sd_hash: '' },
    })
    await expect(kbJwt.sign({ signJws: key.signJws, signer: key.signer })).rejects.toEqual(
      validationIssue(['kbJwt', 'sd_hash'], 'too_small')
    )

    // A token with an empty sd_hash, signed without the key binding schemas
    const encoded = await new Jwt({ header: { typ: KB_JWT_TYP }, payload: { ...kbPayload, sd_hash: '' } }).sign({
      signJws: key.signJws,
      signer: key.signer,
    })
    expect(() => KbJwt.fromKbEncode(encoded)).toThrow(validationIssue(['kbJwt', 'sd_hash'], 'too_small'))
  })

  test('rejects a token that is not a key binding JWT when decoding', async () => {
    const key = createTestKey()
    const encoded = await new Jwt({ header: { typ: 'JWT' }, payload: kbPayload }).sign({
      signJws: key.signJws,
      signer: key.signer,
    })

    expect(() => KbJwt.fromKbEncode(encoded)).toThrow(validationIssue(['kbJwt', 'typ'], 'invalid_typ'))
  })

  test.each(['application/kb+jwt', 'KB+JWT'])('verify accepts the typ %s (RFC 7515 Section 4.1.9)', async (typ) => {
    const { key, decoded, cnf } = await createSignedKbJwt(kbPayload, { typ: typ as typeof KB_JWT_TYP })

    await expect(decoded.verifyKb({ verifyJws: key.verifyJws, cnf, nonce: 'nonce' })).resolves.toMatchObject({
      header: { typ },
    })
  })

  test('verify rejects critical header parameters', async () => {
    const key = createTestKey()
    const cnf = { jwk: key.publicJwk }

    for (const { header, accepted } of [
      { header: {}, accepted: true },
      { header: { crit: ['urn:example:ext'], 'urn:example:ext': true }, accepted: false },
    ]) {
      const kbJwt = new KbJwt({ header: { typ: KB_JWT_TYP, ...header }, payload: kbPayload })
      const decoded = KbJwt.fromKbEncode(await kbJwt.sign({ signJws: key.signJws, signer: key.signer }))
      const verification = decoded.verifyKb({ verifyJws: key.verifyJws, cnf, nonce: 'nonce' })
      if (accepted) {
        await expect(verification).resolves.toHaveProperty('payload')
      } else {
        await expect(verification).rejects.toEqual(validationIssue(['kbJwt', 'crit', 0], 'unsupported_crit'))
      }
    }
  })

  test('verify failed with verifier return false', async () => {
    const { decoded, cnf } = await createSignedKbJwt()
    const verifyJws: VerifyJwsCallback = () => ({ verified: false })

    const error = await decoded.verifyKb({ verifyJws, cnf, nonce: 'nonce' }).catch((e) => e)
    expect(error).toEqual(validationIssue(['kbJwt'], 'invalid_signature'))
    expect(error).toMatchObject({ code: 'KEY_BINDING_SIGNATURE_INVALID', cause: expect.any(JoseError) })
    expect(error.message).toContain('Verify Error: Invalid Key Binding JWT.')
  })

  test('verify failed with invalid jwt', async () => {
    const { key, cnf } = await createSignedKbJwt()

    // Without an alg, as it is only known once signed or decoded
    await expect(
      new KbJwt({ header: { typ: KB_JWT_TYP }, payload: kbPayload }).verifyKb({
        verifyJws: key.verifyJws,
        cnf,
        nonce: 'nonce',
      })
    ).rejects.toEqual(validationIssue(['kbJwt', 'alg'], 'missing_value'))

    // With an alg, but never signed
    await expect(
      new KbJwt({ header: { typ: KB_JWT_TYP, alg: 'EdDSA' }, payload: kbPayload }).verifyKb({
        verifyJws: key.verifyJws,
        cnf,
        nonce: 'nonce',
      })
    ).rejects.toEqual(validationIssue(['kbJwt', 'signature'], 'missing_value'))
  })

  test('verify fails when the SD-JWT has no cnf claim', async () => {
    const { key, decoded } = await createSignedKbJwt()

    await expect(decoded.verifyKb({ verifyJws: key.verifyJws, cnf: undefined, nonce: 'nonce' })).rejects.toEqual(
      validationIssue(['kbJwt'], 'key_not_found')
    )
  })

  test('verify fails when the cnf claim names no key it can be verified against', async () => {
    const { key, decoded } = await createSignedKbJwt()
    const verifyKb = (cnf: JwtConfirmation, hasher?: Hasher) =>
      decoded.verifyKb({ verifyJws: key.verifyJws, cnf, nonce: 'nonce', hasher })

    await expect(verifyKb({ jku: 'https://holder.example/jwks' })).rejects.toEqual(
      validationIssue(['kbJwt', 'cnf'], 'key_not_found')
    )
    await expect(verifyKb({ jkt: 'dGh1bWJwcmludA' })).rejects.toEqual(
      validationIssue(['kbJwt'], 'invalid_argument', { argument: 'hasher' })
    )
    await expect(verifyKb({ jkt: 'dGh1bWJwcmludA' }, digest)).rejects.toMatchObject({
      code: 'KEY_BINDING_SIGNATURE_INVALID',
      issues: [expect.objectContaining({ code: 'invalid_signature', path: ['kbJwt'] })],
    })
  })

  test('verify fails when the key binding JWT is not verified with the cnf key', async () => {
    const { key, decoded } = await createSignedKbJwt()
    const other = createTestKey()

    // The callback verifies with its own key, and reports it: that is not the key in cnf
    await expect(
      decoded.verifyKb({ verifyJws: key.verifyJws, cnf: { jwk: other.publicJwk }, nonce: 'nonce' })
    ).rejects.toEqual(validationIssue(['kbJwt'], 'invalid_signature'))
  })

  test('verify rejects a cnf that names the key by none of jwk, jkt and kid, without calling the callback', async () => {
    const { key, decoded } = await createSignedKbJwt()
    const verifyJws = vi.fn(key.verifyJws)

    // RFC 8705 Section 3.1: a certificate thumbprint, which the Key Binding JWT cannot be verified against
    await expect(
      decoded.verifyKb({
        verifyJws,
        cnf: { 'x5t#S256': 'bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2' },
        nonce: 'nonce',
      })
    ).rejects.toThrow(`The key has to be named by a 'jwk', 'jkt' or 'kid'`)
    expect(verifyJws).not.toHaveBeenCalled()
  })

  test('verify passes the kid of the cnf claim to the callback as a custom signer', async () => {
    const { key, decoded } = await createSignedKbJwt()
    const verifyJws = vi.fn(key.verifyJws)

    await expect(decoded.verifyKb({ verifyJws, cnf: { kid: 'holder-key' }, nonce: 'nonce' })).resolves.toMatchObject({
      signer: { method: 'custom', kid: 'holder-key', publicJwk: key.publicJwk },
    })
    expect(verifyJws.mock.calls[0][0]).toEqual({ method: 'custom', alg: 'EdDSA', kid: 'holder-key' })
  })

  test('verify compares a cnf key of a type RFC 7638 has no thumbprint members for by all its members', async () => {
    const akpJwk = { kty: 'AKP', alg: 'ML-DSA-44', pub: 'bWwtZHNhLXB1YmxpYy1rZXk' }
    // The callbacks stand in for ML-DSA, which only the callback implements
    const signJws: SignJwsCallback = () => ({ signature: 'c2lnbmF0dXJl', signerJwk: akpJwk })
    const verifyJws: VerifyJwsCallback = () => ({ verified: true, signerJwk: akpJwk })
    const kbJwt = new KbJwt({ header: { typ: KB_JWT_TYP }, payload: kbPayload })
    const decoded = KbJwt.fromKbEncode(await kbJwt.sign({ signJws, signer: { method: 'custom', alg: 'ML-DSA-44' } }))
    const verify = (jwk: Jwk) => decoded.verifyKb({ verifyJws, cnf: { jwk }, nonce: 'nonce' })

    await expect(verify(akpJwk)).resolves.toHaveProperty('payload')
    await expect(verify({ ...akpJwk, pub: 'b3RoZXIta2V5' })).rejects.toThrow(
      validationIssue(['kbJwt'], 'invalid_signature')
    )
  })

  test('verify fails with a different nonce', async () => {
    const { key, decoded, cnf } = await createSignedKbJwt()

    await expect(decoded.verifyKb({ verifyJws: key.verifyJws, cnf, nonce: 'other' })).rejects.toThrow(
      `The 'nonce' claim`
    )
  })

  test('verify failed with expired exp claim', async () => {
    // expired one hour before the current date used below
    const { key, decoded, cnf } = await createSignedKbJwt({ ...kbPayload, exp: 1000 })

    const verification = decoded.verifyKb({
      verifyJws: key.verifyJws,
      cnf,
      nonce: 'nonce',
      now: new Date(5000 * 1000),
    })
    await expect(verification).rejects.toThrow(`The 'exp' claim`)
    await expect(verification).rejects.toBeInstanceOf(SdJwtError)
    await expect(verification).rejects.toMatchObject({
      message: expect.stringContaining('Key Binding JWT'),
      code: 'KEY_BINDING_JWT_EXPIRED',
    })
    await expect(verification).rejects.toEqual(
      validationIssue(['kbJwt', 'exp'], 'expired', {
        expiredAt: new Date(1000 * 1000),
        now: new Date(5000 * 1000),
        skewSeconds: 0,
      })
    )
  })

  test('verify failed with iat in the future', async () => {
    const { key, decoded, cnf } = await createSignedKbJwt({ ...kbPayload, iat: 5000 })

    const error = await decoded
      .verifyKb({
        verifyJws: key.verifyJws,
        cnf,
        nonce: 'nonce',
        // iat (5000) is after the current date (1000)
        now: new Date(1000 * 1000),
      })
      .catch((e) => e)
    expect(error).toBeInstanceOf(SdJwtError)
    expect(error.message).toContain('is in the future')
    expect(error).toMatchObject({
      message: expect.stringContaining('Key Binding JWT'),
      code: 'KEY_BINDING_JWT_NOT_YET_VALID',
    })
    expect(error).toEqual(
      validationIssue(['kbJwt', 'iat'], 'not_yet_valid', {
        validFrom: new Date(5000 * 1000),
        now: new Date(1000 * 1000),
        skewSeconds: 0,
      })
    )
  })

  test('verify failed with nbf in the future', async () => {
    const { key, decoded, cnf } = await createSignedKbJwt({ ...kbPayload, nbf: 5000 })

    const verification = decoded.verifyKb({
      verifyJws: key.verifyJws,
      cnf,
      nonce: 'nonce',
      now: new Date(1000 * 1000),
    })
    await expect(verification).rejects.toThrow('is in the future')
    await expect(verification).rejects.toMatchObject({
      message: expect.stringContaining('Key Binding JWT'),
      code: 'KEY_BINDING_JWT_NOT_YET_VALID',
    })
    await expect(verification).rejects.toEqual(validationIssue(['kbJwt', 'nbf'], 'not_yet_valid'))
  })

  test('verify applies no clock skew by default', async () => {
    const { key, decoded, cnf } = await createSignedKbJwt({ ...kbPayload, exp: 1000 })

    // exp (1000) is only one second before the current date (1001)
    await expect(
      decoded.verifyKb({ verifyJws: key.verifyJws, cnf, nonce: 'nonce', now: new Date(1001 * 1000) })
    ).rejects.toEqual(validationIssue(['kbJwt', 'exp'], 'expired', { skewSeconds: 0 }))
  })

  test('verify succeeds for expired exp within the allowed skew', async () => {
    const { key, decoded, cnf } = await createSignedKbJwt({ ...kbPayload, exp: 1000 })

    // exp (1000) is before the current date (1100) but within the 200s skew
    const verified = await decoded.verifyKb({
      verifyJws: key.verifyJws,
      cnf,
      nonce: 'nonce',
      now: new Date(1100 * 1000),
      skewSeconds: 200,
    })

    expect(verified.payload.exp).toBe(1000)
  })

  test('rejects draft-era _sd_hash without sd_hash', async () => {
    const key = createTestKey()
    const { sd_hash: _sdHash, ...withoutSdHash } = kbPayload
    const draftPayload = { ...withoutSdHash, _sd_hash: 'hash' }

    // Refused before it is signed
    await expect(
      new KbJwt({
        header: { typ: KB_JWT_TYP },
        payload: draftPayload as unknown as typeof kbPayload,
      }).sign({ signJws: key.signJws, signer: key.signer })
    ).rejects.toEqual(validationIssue(['kbJwt', 'sd_hash'], 'missing_value'))

    // And refused when decoded, when signed without the key binding schemas
    const encoded = await new Jwt({ header: { typ: KB_JWT_TYP }, payload: draftPayload }).sign({
      signJws: key.signJws,
      signer: key.signer,
    })
    expect(() => KbJwt.fromKbEncode(encoded)).toThrow(validationIssue(['kbJwt', 'sd_hash'], 'missing_value'))
  })

  test('verify checks keyBinding.allowedAlgorithms instead of allowedIssuerAlgorithms', async () => {
    const { key, decoded, cnf } = await createSignedKbJwt()
    // `keyBinding.allowedAlgorithms` of the verifier options is passed to verifyKb as `allowedAlgorithms`
    const verifyKb = (allowedAlgorithms?: string[]) =>
      decoded.verifyKb({ verifyJws: key.verifyJws, cnf, nonce: 'nonce', allowedAlgorithms })

    // The holder may use other algorithms than the issuer: only the algorithms allowed for the key
    // binding JWT restrict it
    await expect(verifyKb()).resolves.toBeDefined()
    await expect(verifyKb(['EdDSA'])).resolves.toBeDefined()
    const disallowed = verifyKb(['ES256'])
    await expect(disallowed).rejects.toThrow(validationIssue(['kbJwt', 'alg'], 'invalid_value'))
    await expect(disallowed).rejects.toThrow("The JWS uses alg 'EdDSA', but the allowed algorithms are 'ES256'.")
  })
})
