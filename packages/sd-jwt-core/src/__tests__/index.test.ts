import Crypto from 'node:crypto'
import { hasher as digest, generateSalt } from '@owf/crypto'
import { base64url, nowInSeconds } from '@owf/identity-common'
import { calculateJwkThumbprint, JoseError, type Jwk, type SignJwsCallback, type VerifyJwsCallback } from '@owf/jose'
import { describe, expect, test } from 'vitest'
import { SdJwtGeneralJsonInstance, SdJwtInstance, type SdJwtPayload } from '../index'
import { Jwt, type VerifierOptions } from '../jwt'
import { KbJwt } from '../kbjwt'
import { KB_JWT_TYP, type VerificationErrorCode } from '../types'
import { Disclosure, SdJwtError } from '../utils'
import { claimIssue, validationIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'

// Extract the major version as a number
const nodeVersionMajor = Number.parseInt(process.version.split('.')[0].substring(1), 10)

/** A verify callback for an ES256 public key, which only verifies with that key. */
const createEs256Verifier = (publicJwk: Jwk): VerifyJwsCallback => {
  const publicKey = Crypto.createPublicKey({ key: publicJwk as Crypto.webcrypto.JsonWebKey, format: 'jwk' })
  return (_signer, { signingInputBytes, signature }) =>
    Crypto.verify(
      'sha256',
      signingInputBytes,
      { key: publicKey, dsaEncoding: 'ieee-p1363' },
      base64url.decode(signature)
    )
      ? { verified: true, signerJwk: publicJwk }
      : { verified: false }
}

/** An ES256 key with `@owf/jose` sign and verify callbacks. */
const createEs256Key = () => {
  const { privateKey, publicKey } = Crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const publicJwk = publicKey.export({ format: 'jwk' }) as Jwk

  const signJws: SignJwsCallback = (_signer, { signingInputBytes }) => ({
    signature: base64url.encode(
      Crypto.sign('sha256', signingInputBytes, { key: privateKey, dsaEncoding: 'ieee-p1363' })
    ),
    signerJwk: publicJwk,
  })

  return { publicJwk, signJws, verifyJws: createEs256Verifier(publicJwk) }
}

const credentialClaims = () => ({
  foo: 'bar',
  iss: 'Issuer',
  iat: nowInSeconds(),
  vct: '',
})

/**
 * A presentation with a key binding JWT, of a credential with `iss`, `sub`, `aud`, `vct` and `iat`
 * claims that the key binding JWT does not carry, or carries with other values.
 */
const createKeyBoundPresentation = async (settings?: {
  credentialIat?: number
  keyBindingIat?: number
  keyBindingAlgorithm?: 'EdDSA' | 'ES256'
}) => {
  const issuer = createTestKey()
  const algorithm = settings?.keyBindingAlgorithm ?? 'EdDSA'
  const holder = algorithm === 'ES256' ? createEs256Key() : createTestKey()
  const sdjwt = new SdJwtInstance({
    signJws: issuer.signJws,
    signAlg: 'EdDSA',
    verifyJws: issuer.verifyJws,
    hasher: digest,
    saltGenerator: generateSalt,
    keyBinding: { signJws: holder.signJws, verifyJws: holder.verifyJws, signAlg: algorithm },
  })
  const now = nowInSeconds()
  const credential = await sdjwt.issue({
    iss: 'Issuer',
    sub: 'alice',
    aud: 'credential-audience',
    vct: 'urn:vct',
    iat: settings?.credentialIat ?? now - 10,
    cnf: { jwk: holder.publicJwk },
  })
  const presentation = await sdjwt.present(
    credential,
    {},
    {
      kb: {
        payload: {
          aud: 'key-binding-audience',
          iat: settings?.keyBindingIat ?? now - 10,
          nonce: 'nonce',
        },
      },
    }
  )
  const options: VerifierOptions = { currentDate: now, keyBinding: { nonce: 'nonce' } }
  return { sdjwt, presentation, options, verifyJws: issuer.verifyJws, verifyKeyBindingJws: holder.verifyJws }
}

describe('index', () => {
  test('create', async () => {
    const sdjwt = new SdJwtInstance()
    expect(sdjwt).toBeDefined()
  })

  test('kbJwt', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      keyBinding: { signJws, signAlg: 'EdDSA' },
    })
    const credential = await sdjwt.issue(credentialClaims(), {
      _sd: ['foo'],
    })

    expect(credential).toBeDefined()

    const presentation = await sdjwt.present(
      credential,
      { foo: true },
      {
        kb: {
          payload: {
            aud: '1',
            iat: 1,
            nonce: '342',
          },
        },
      }
    )

    expect(presentation).toBeDefined()
  })

  test('issue', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })
    const credential = await sdjwt.issue(credentialClaims(), {
      _sd: ['foo'],
    })

    expect(credential).toBeDefined()
  })

  test('issue rejects reserved disclosure frame keys', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })

    await expect(
      sdjwt.issue(
        {
          foo: 'bar',
          _sd: 'reserved',
          iss: 'Issuer',
          iat: nowInSeconds(),
          vct: '',
        },
        {
          // @ts-expect-error the reserved _sd claim in the payload makes the frame type unsatisfiable
          _sd: ['foo'],
        }
      )
    ).rejects.toEqual(validationIssue(['_sd'], 'not_allowed'))
  })

  test('issue rejects a selectively disclosable registered claim that verify would reject, compact and General JSON', async () => {
    const { signJws, verifyJws, signer } = createTestKey()
    const config = { signJws, verifyJws, signAlg: 'EdDSA', hasher: digest, saltGenerator: generateSalt }
    const payload = { exp: 'tomorrow' }
    const invalidExp = validationIssue(['exp'], 'invalid_type')

    // @ts-expect-error the claims of the instance type exp as a number
    await expect(new SdJwtInstance(config).issue(payload, { _sd: ['exp'] })).rejects.toEqual(invalidExp)
    await expect(
      new SdJwtGeneralJsonInstance<SdJwtPayload>(config).issue(payload, { _sd: ['exp'] }, { signatures: [{ signer }] })
    ).rejects.toEqual(invalidExp)
  })

  test('issue rejects a disclosure frame whose _sd is not an array, compact and General JSON', async () => {
    const { signJws, verifyJws, signer } = createTestKey()
    const config = { signJws, verifyJws, signAlg: 'EdDSA', hasher: digest, saltGenerator: generateSalt }
    const invalidFrame = validationIssue([], 'invalid_argument', { argument: 'disclosureFrame' })

    // A string would be matched with String.includes, so `_sd: 'firstname'` would also disclose `first`
    // @ts-expect-error _sd is an array
    await expect(new SdJwtInstance(config).issue({ firstname: 'John' }, { _sd: 'firstname' })).rejects.toEqual(
      invalidFrame
    )
    await expect(
      new SdJwtGeneralJsonInstance<SdJwtPayload>(config).issue(
        { firstname: 'John' },
        // @ts-expect-error _sd is an array
        { _sd: 'firstname' },
        { signatures: [{ signer }] }
      )
    ).rejects.toEqual(invalidFrame)
  })

  test.each(['_sd', '...'])('rejects disclosure resolving to reserved claim name %s', async (reservedClaimName) => {
    // RFC 9901 Section 7.1 step 3.c.ii.2
    expect(() => new Disclosure(['salt', reservedClaimName, 'reserved'])).toThrow(validationIssue([1], 'not_allowed'))
  })

  test('verify failed', async () => {
    const { signJws } = createTestKey()
    const { verifyJws: failedVerifyJws } = createTestKey()

    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws: failedVerifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })

    const credential = await sdjwt.issue(credentialClaims(), {
      _sd: ['foo'],
    })

    await expect(sdjwt.verify(credential)).rejects.toMatchObject({
      code: 'INVALID_JWT_SIGNATURE',
      cause: expect.any(JoseError),
      issues: [expect.objectContaining({ code: 'invalid_signature', path: [] })],
    })
  })

  test('verify failed with kbJwt', async () => {
    const issuer = createTestKey()
    const holder = createTestKey()
    const { verifyJws: failedVerifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws: issuer.signJws,
      signAlg: 'EdDSA',
      verifyJws: issuer.verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      keyBinding: { signJws: holder.signJws, verifyJws: failedVerifyJws, signAlg: 'EdDSA' },
    })

    const credential = await sdjwt.issue(
      { ...credentialClaims(), cnf: { jwk: holder.publicJwk } },
      {
        _sd: ['foo'],
      }
    )

    const presentation = await sdjwt.present(
      credential,
      { foo: true },
      {
        kb: {
          payload: {
            aud: '1',
            iat: 1,
            nonce: '342',
          },
        },
      }
    )

    await expect(sdjwt.verify(presentation, { keyBinding: { nonce: '342' } })).rejects.toEqual(
      validationIssue(['kbJwt'], 'invalid_signature')
    )
  })

  test('verify with kbJwt', async () => {
    const issuer = createTestKey()
    const holder = createTestKey()

    const sdjwt = new SdJwtInstance({
      signJws: issuer.signJws,
      signAlg: 'EdDSA',
      verifyJws: issuer.verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      keyBinding: { signJws: holder.signJws, verifyJws: holder.verifyJws },
    })
    const credential = await sdjwt.issue(
      {
        foo: 'bar',
        iat: nowInSeconds(),
        cnf: {
          jwk: holder.publicJwk,
        },
      },
      {
        _sd: ['foo'],
      }
    )

    const presentation = await sdjwt.present(
      credential,
      { foo: true },
      {
        kb: {
          payload: {
            aud: '1',
            iat: 1,
            nonce: '342',
          },
          signer: holder.signer,
        },
      }
    )

    const results = await sdjwt.verify(presentation, {
      requiredClaimKeys: ['foo'],
      keyBinding: { nonce: '342' },
    })
    expect(results).toBeDefined()
    expect(results.kb?.signer).toEqual(expect.objectContaining({ publicJwk: holder.publicJwk }))
  })

  test('verify rejects an expired kbJwt during full verification', async () => {
    const issuer = createTestKey()
    const holder = createTestKey()

    const sdjwt = new SdJwtInstance({
      signJws: issuer.signJws,
      signAlg: 'EdDSA',
      verifyJws: issuer.verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      keyBinding: { signJws: holder.signJws, verifyJws: holder.verifyJws, signAlg: 'EdDSA' },
    })

    const now = nowInSeconds()
    const credential = await sdjwt.issue(
      {
        foo: 'bar',
        iat: now,
        cnf: { jwk: holder.publicJwk },
      },
      { _sd: ['foo'] }
    )

    const presentation = await sdjwt.present(
      credential,
      { foo: true },
      {
        kb: {
          payload: {
            aud: '1',
            iat: now - 7200,
            nonce: '342',
            // kb+jwt expired one hour ago
            exp: now - 3600,
          },
        },
      }
    )

    const verification = sdjwt.verify(presentation, {
      requiredClaimKeys: ['foo'],
      keyBinding: { nonce: '342' },
    })
    await expect(verification).rejects.toThrow(`The 'exp' claim`)
    await expect(verification).rejects.toMatchObject({
      code: 'KEY_BINDING_JWT_EXPIRED',
      message: expect.stringContaining('Key Binding JWT'),
    })

    // safeVerify reports the time check's own code rather than an invalid key binding signature
    const result = await sdjwt.safeVerify(presentation, { keyBinding: { nonce: '342' } })
    expect(result.success).toBe(false)
    expect(result.errors?.map((e) => e.code)).toEqual(['KEY_BINDING_JWT_EXPIRED'])
  })

  test('verify accepts a kbJwt with a future exp during full verification', async () => {
    const issuer = createTestKey()
    const holder = createTestKey()

    const sdjwt = new SdJwtInstance({
      signJws: issuer.signJws,
      signAlg: 'EdDSA',
      verifyJws: issuer.verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      keyBinding: { signJws: holder.signJws, verifyJws: holder.verifyJws, signAlg: 'EdDSA' },
    })

    const now = nowInSeconds()
    const credential = await sdjwt.issue(
      {
        foo: 'bar',
        iat: now,
        cnf: { jwk: holder.publicJwk },
      },
      { _sd: ['foo'] }
    )

    const presentation = await sdjwt.present(
      credential,
      { foo: true },
      {
        kb: {
          payload: {
            aud: '1',
            iat: now,
            nonce: '342',
            exp: now + 3600,
          },
        },
      }
    )

    const results = await sdjwt.verify(presentation, {
      requiredClaimKeys: ['foo'],
      keyBinding: { nonce: '342' },
    })
    expect(results.kb).toBeDefined()
  })

  test('Hasher not found', async () => {
    const sdjwt = new SdJwtInstance({})
    await expect(
      sdjwt.issue(credentialClaims(), {
        _sd: ['foo'],
      })
    ).rejects.toEqual(validationIssue([], 'invalid_argument', { argument: 'hasher' }))
  })

  test('decode rejects invalid _sd_alg values', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })

    const credential = await sdjwt.issue(credentialClaims(), {
      _sd: ['foo'],
    })

    const parts = credential.split('.')
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString())
    payload._sd_alg = 'SHA-256'
    parts[1] = Buffer.from(JSON.stringify(payload)).toString('base64url')

    await expect(sdjwt.decode(parts.join('.'))).rejects.toEqual(validationIssue(['_sd_alg'], 'invalid_value'))
  })

  test('SaltGenerator not found', async () => {
    const sdjwt = new SdJwtInstance({
      hasher: digest,
    })
    await expect(
      sdjwt.issue(credentialClaims(), {
        _sd: ['foo'],
      })
    ).rejects.toEqual(validationIssue([], 'invalid_argument', { argument: 'saltGenerator' }))
  })

  test('Signer not found', async () => {
    const sdjwt = new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
    })
    await expect(
      sdjwt.issue(credentialClaims(), {
        _sd: ['foo'],
      })
    ).rejects.toEqual(validationIssue([], 'invalid_argument', { argument: 'signJws' }))
  })

  test('Verifier not found', async () => {
    const { signJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      hasher: digest,
      saltGenerator: generateSalt,
      signAlg: 'EdDSA',
      keyBinding: { signAlg: 'EdDSA' },
    })

    const credential = await sdjwt.issue(credentialClaims(), {
      _sd: ['foo'],
    })

    const presentation = await sdjwt.present(
      credential,
      { foo: true },
      {
        kb: {
          payload: {
            aud: '1',
            iat: 1,
            nonce: '342',
          },
        },
      }
    )
    await expect(sdjwt.verify(presentation, { requiredClaimKeys: ['foo'] })).rejects.toMatchObject({
      code: 'VERIFIER_NOT_FOUND',
      issues: [expect.objectContaining({ code: 'invalid_argument', context: { argument: 'verifyJws' } })],
    })
  })

  test('kbSigner not found', async () => {
    const { signJws, verifyJws } = createTestKey()
    const issuer = new SdJwtInstance({
      signJws,
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      signAlg: 'EdDSA',
    })

    const credential = await issuer.issue(credentialClaims(), {
      _sd: ['foo'],
    })

    // `keyBinding.signJws` defaults to `signJws`, so a holder without either cannot sign a key binding JWT
    const holder = new SdJwtInstance({
      verifyJws,
      hasher: digest,
      keyBinding: { signAlg: 'EdDSA' },
    })
    await expect(
      holder.present(
        credential,
        { foo: true },
        {
          kb: {
            payload: {
              aud: '1',
              iat: 1,
              nonce: '342',
            },
          },
        }
      )
    ).rejects.toEqual(validationIssue(['kbJwt'], 'invalid_argument', { argument: 'keyBinding.signJws' }))
  })

  test('keyBinding.signAlg not found', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      keyBinding: { signJws },
      signAlg: 'EdDSA',
    })

    const credential = await sdjwt.issue(credentialClaims(), {
      _sd: ['foo'],
    })

    const presentation = sdjwt.present(
      credential,
      { foo: true },
      {
        kb: {
          payload: {
            aud: '1',
            iat: 1,
            nonce: '342',
          },
        },
      }
    )
    await expect(presentation).rejects.toEqual(
      validationIssue(['kbJwt'], 'invalid_argument', { argument: 'keyBinding.signAlg' })
    )
  })

  test('config applies the keyBinding options over those of the instance', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      signAlg: 'EdDSA',
      keyBinding: { signAlg: 'EdDSA' },
    })
    sdjwt.config({ keyBinding: { signJws } })

    const credential = await sdjwt.issue(credentialClaims(), { _sd: ['foo'] })
    const presentation = await sdjwt.present(
      credential,
      { foo: true },
      { kb: { payload: { aud: '1', iat: 1, nonce: '342' } } }
    )
    expect(presentation.endsWith('~')).toBe(false)
  })

  test('hasher is not found', async () => {
    const { signJws } = createTestKey()
    const sdjwt_create = new SdJwtInstance({
      signJws,
      hasher: digest,
      saltGenerator: generateSalt,
      signAlg: 'EdDSA',
    })
    const credential = await sdjwt_create.issue(credentialClaims(), {
      _sd: ['foo'],
    })
    const sdjwt = new SdJwtInstance({})
    const hasherNotFound = expect.objectContaining({
      code: 'HASHER_NOT_FOUND',
      issues: [expect.objectContaining({ code: 'invalid_argument', context: { argument: 'hasher' } })],
    })
    await expect(sdjwt.keys('')).rejects.toEqual(hasherNotFound)
    await expect(sdjwt.presentableKeys('')).rejects.toEqual(hasherNotFound)
    await expect(sdjwt.getClaims('')).rejects.toEqual(hasherNotFound)
    expect(() => sdjwt.decode('')).toThrow(hasherNotFound)
    await expect(sdjwt.present(credential, { foo: true })).rejects.toEqual(hasherNotFound)
  })

  test('presentableKeys', async () => {
    const { signJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      hasher: digest,
      saltGenerator: generateSalt,
      signAlg: 'EdDSA',
    })
    const credential = await sdjwt.issue(credentialClaims(), {
      _sd: ['foo'],
    })
    const keys = await sdjwt.presentableKeys(credential)
    expect(keys).toBeDefined()
    expect(keys).toEqual(['foo'])
  })

  test('present all disclosures with kb jwt', async () => {
    const { signJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      hasher: digest,
      saltGenerator: generateSalt,
      signAlg: 'EdDSA',
      keyBinding: { signJws, signAlg: 'EdDSA' },
    })
    const credential = await sdjwt.issue(credentialClaims(), {
      _sd: ['foo'],
    })

    const presentation = await sdjwt.present(credential, undefined, {
      kb: {
        payload: {
          aud: '1',
          iat: 1,
          nonce: '342',
        },
      },
    })

    const decoded = await sdjwt.decode(presentation)
    expect(decoded.jwt).toBeDefined()
    expect(decoded.disclosures).toBeDefined()
    expect(decoded.kbJwt).toBeDefined()
  })

  ;(nodeVersionMajor < 20 ? test.skip : test)('validate sd-jwt that created in other implemenation', async () => {
    const publicKeyExampleJwt: Jwk = {
      kty: 'EC',
      crv: 'P-256',
      x: 'b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ',
      y: 'Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8',
    }
    const kbPubkey: Jwk = {
      kty: 'EC',
      crv: 'P-256',
      x: 'TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc',
      y: 'ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ',
    }
    const encodedJwt =
      'eyJhbGciOiAiRVMyNTYiLCAidHlwIjogInZjK3NkLWp3dCIsICJraWQiOiAiZG9jLXNpZ25lci0wNS0yNS0yMDIyIn0.eyJfc2QiOiBbIjA5dktySk1PbHlUV00wc2pwdV9wZE9CVkJRMk0xeTNLaHBINTE1blhrcFkiLCAiMnJzakdiYUMwa3k4bVQwcEpyUGlvV1RxMF9kYXcxc1g3NnBvVWxnQ3diSSIsICJFa084ZGhXMGRIRUpidlVIbEVfVkNldUM5dVJFTE9pZUxaaGg3WGJVVHRBIiwgIklsRHpJS2VpWmREd3BxcEs2WmZieXBoRnZ6NUZnbldhLXNONndxUVhDaXciLCAiSnpZakg0c3ZsaUgwUjNQeUVNZmVadTZKdDY5dTVxZWhabzdGN0VQWWxTRSIsICJQb3JGYnBLdVZ1Nnh5bUphZ3ZrRnNGWEFiUm9jMkpHbEFVQTJCQTRvN2NJIiwgIlRHZjRvTGJnd2Q1SlFhSHlLVlFaVTlVZEdFMHc1cnREc3JaemZVYW9tTG8iLCAiamRyVEU4WWNiWTRFaWZ1Z2loaUFlX0JQZWt4SlFaSUNlaVVRd1k5UXF4SSIsICJqc3U5eVZ1bHdRUWxoRmxNXzNKbHpNYVNGemdsaFFHMERwZmF5UXdMVUs0Il0sICJpc3MiOiAiaHR0cHM6Ly9leGFtcGxlLmNvbS9pc3N1ZXIiLCAiaWF0IjogMTY4MzAwMDAwMCwgImV4cCI6IDE4ODMwMDAwMDAsICJ2Y3QiOiAiaHR0cHM6Ly9jcmVkZW50aWFscy5leGFtcGxlLmNvbS9pZGVudGl0eV9jcmVkZW50aWFsIiwgIl9zZF9hbGciOiAic2hhLTI1NiIsICJjbmYiOiB7Imp3ayI6IHsia3R5IjogIkVDIiwgImNydiI6ICJQLTI1NiIsICJ4IjogIlRDQUVSMTladnUzT0hGNGo0VzR2ZlNWb0hJUDFJTGlsRGxzN3ZDZUdlbWMiLCAieSI6ICJaeGppV1diWk1RR0hWV0tWUTRoYlNJaXJzVmZ1ZWNDRTZ0NGpUOUYySFpRIn19fQ.QXgzrePAdq_WZVGCwDxP-l8h0iyckrHBNidxVqGtKJ0LMzObqgaXUD1cgGEf7d9TexPkBcgQYqjuzlfbeCxxuA~WyJRZ19PNjR6cUF4ZTQxMmExMDhpcm9BIiwgImFkZHJlc3MiLCB7InN0cmVldF9hZGRyZXNzIjogIjEyMyBNYWluIFN0IiwgImxvY2FsaXR5IjogIkFueXRvd24iLCAicmVnaW9uIjogIkFueXN0YXRlIiwgImNvdW50cnkiOiAiVVMifV0~WyI2SWo3dE0tYTVpVlBHYm9TNXRtdlZBIiwgImVtYWlsIiwgImpvaG5kb2VAZXhhbXBsZS5jb20iXQ~WyJlbHVWNU9nM2dTTklJOEVZbnN4QV9BIiwgImZhbWlseV9uYW1lIiwgIkRvZSJd~WyIyR0xDNDJzS1F2ZUNmR2ZyeU5STjl3IiwgImdpdmVuX25hbWUiLCAiSm9obiJd~eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL2V4YW1wbGUuY29tL3ZlcmlmaWVyIiwgImlhdCI6IDE3MDk5OTYxODUsICJzZF9oYXNoIjogIjc4cFFEazJOblNEM1dKQm5SN015aWpmeUVqcGJ5a01yRnlpb2ZYSjlsN0kifQ.7k4goAlxM4a3tHnvCBCe70j_I-BCwtzhBRXQNk9cWJnQWxxt2kIqCyzcwzzUc0gTwtbGWVQoeWCiL5K6y3a4VQ'

    const sdjwt = new SdJwtInstance({
      hasher: digest,
      verifyJws: createEs256Verifier(publicKeyExampleJwt),
      keyBinding: { verifyJws: createEs256Verifier(kbPubkey) },
    })

    const decode = await sdjwt.verify(encodedJwt)
    expect(decode).toBeDefined()
  })

  test('safeVerify - success case', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })

    const credential = await sdjwt.issue(
      {
        foo: 'bar',
        iss: 'Issuer',
        iat: nowInSeconds(),
      },
      {
        _sd: ['foo'],
      }
    )

    const result = await sdjwt.safeVerify(credential)

    expect(result.success).toBe(true)
    if (result.success) {
      expect(result.data.payload).toBeDefined()
      expect(result.data.payload.foo).toBe('bar')
    }
  })

  test('safeVerify - collect multiple errors', async () => {
    const sdjwt = new SdJwtInstance({})

    const result = await sdjwt.safeVerify('invalid.jwt.token')

    expect(result.success).toBe(false)
    if (!result.success) {
      // Should have multiple errors: hasher not found, verifier not found
      expect(result.errors.length).toBeGreaterThanOrEqual(2)
      const errorCodes = result.errors.map((e) => e.code)
      expect(errorCodes).toContain('HASHER_NOT_FOUND')
      expect(errorCodes).toContain('VERIFIER_NOT_FOUND')
    }
  })

  test('safeVerify - invalid signature error', async () => {
    const { signJws } = createTestKey()
    const { verifyJws: wrongVerifyJws } = createTestKey() // Different key pair

    const issuer = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      hasher: digest,
      saltGenerator: generateSalt,
    })

    const verifierInstance = new SdJwtInstance({
      verifyJws: wrongVerifyJws,
      hasher: digest,
    })

    const credential = await issuer.issue(
      {
        foo: 'bar',
        iss: 'Issuer',
        iat: nowInSeconds(),
      },
      {
        _sd: ['foo'],
      }
    )

    const result = await verifierInstance.safeVerify(credential)

    expect(result.success).toBe(false)
    if (!result.success) {
      expect(result.errors.some((e) => e.code === 'INVALID_JWT_SIGNATURE')).toBe(true)
    }
  })

  test('safeVerify - uses the error code instead of matching the error message', async () => {
    const { signJws } = createTestKey()
    // A verify callback whose message happens to contain words like 'expired' and 'signature'
    const throwingVerifyJws: VerifyJwsCallback = async () => {
      throw new Error('signature key for issuer has expired in the key store')
    }

    const issuer = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      hasher: digest,
      saltGenerator: generateSalt,
    })
    const verifierInstance = new SdJwtInstance({
      verifyJws: throwingVerifyJws,
      hasher: digest,
    })

    const credential = await issuer.issue({ foo: 'bar', iss: 'Issuer', iat: nowInSeconds() }, { _sd: ['foo'] })

    const result = await verifierInstance.safeVerify(credential)

    expect(result.success).toBe(false)
    if (!result.success) {
      expect(result.errors.map((e) => e.code)).toEqual(['UNKNOWN_ERROR'])
    }
  })

  test('safeVerify - an error thrown by a verify callback keeps only the code it carries', async () => {
    const { presentation, options, verifyJws } = await createKeyBoundPresentation()
    // e.g. a trust chain the callback verified has expired, while the credential has not
    const throwingVerifyJws: VerifyJwsCallback = () => {
      throw new JoseError('Invalid trust chain', {
        issues: [
          {
            severity: 'error',
            code: 'expired',
            path: ['exp'],
            message: 'The entity statement has expired',
            context: { expiredAt: new Date() },
          },
        ],
      })
    }

    const issuerResult = await new SdJwtInstance({ hasher: digest, verifyJws: throwingVerifyJws }).safeVerify(
      presentation,
      options
    )
    expect(issuerResult.errors?.map((e) => e.code)).toEqual(['UNKNOWN_ERROR'])

    const keyBindingResult = await new SdJwtInstance({
      hasher: digest,
      verifyJws,
      keyBinding: { verifyJws: throwingVerifyJws },
    }).safeVerify(presentation, options)
    expect(keyBindingResult.errors?.map((e) => e.code)).toEqual(['UNKNOWN_ERROR'])

    const codedVerifyJws: VerifyJwsCallback = () => {
      throw new SdJwtError('The issuer is not trusted', {
        code: 'untrusted_signer',
        verificationErrorCode: 'INVALID_ISSUER',
      })
    }
    const codedResult = await new SdJwtInstance({ hasher: digest, verifyJws: codedVerifyJws }).safeVerify(
      presentation,
      options
    )
    expect(codedResult.errors?.map((e) => e.code)).toEqual(['INVALID_ISSUER'])
  })

  test('safeVerify - reports a key binding JWT that does not decode as an invalid key binding', async () => {
    const issuer = createTestKey()
    const holder = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws: issuer.signJws,
      signAlg: 'EdDSA',
      verifyJws: issuer.verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      keyBinding: { verifyJws: holder.verifyJws },
    })
    const now = nowInSeconds()
    const credential = await sdjwt.issue({ foo: 'bar', iat: now, cnf: { jwk: holder.publicJwk } }, { _sd: ['foo'] })
    const sdHash = base64url.encode(await digest(credential, 'sha-256'))
    const kbJwt = await new Jwt({
      header: { typ: 'JWT' },
      payload: { iat: now, aud: 'aud', nonce: 'nonce', sd_hash: sdHash },
    }).sign({ signJws: holder.signJws, signer: { method: 'custom', alg: 'EdDSA' } })
    const presentation = `${credential}${kbJwt}`

    await expect(sdjwt.verify(presentation, { keyBinding: { nonce: 'nonce' } })).rejects.toEqual(
      validationIssue(['kbJwt', 'typ'], 'invalid_typ')
    )
    const result = await sdjwt.safeVerify(presentation, { keyBinding: { nonce: 'nonce' } })
    expect(result.errors?.map((e) => e.code)).toEqual(['KEY_BINDING_SIGNATURE_INVALID'])
  })

  test('safeVerify - reports a key binding JWT that is not well-formed as an invalid JWT format', async () => {
    const { presentation, options, verifyJws } = await createKeyBoundPresentation()
    const malformed = `${presentation.slice(0, presentation.lastIndexOf('~') + 1)}not-a-jwt`

    const result = await new SdJwtInstance({ hasher: digest, verifyJws }).safeVerify(malformed, options)
    expect(result.errors?.map((e) => e.code)).toEqual(['INVALID_JWT_FORMAT'])
  })

  test('safeVerify - reports a verify callback that does not return the key as an invalid signature', async () => {
    const { presentation, options } = await createKeyBoundPresentation()
    const withoutKey = (() => ({ verified: true })) as unknown as VerifyJwsCallback

    const result = await new SdJwtInstance({ hasher: digest, verifyJws: withoutKey }).safeVerify(presentation, options)
    expect(result.errors?.map((e) => e.code)).toEqual(['INVALID_JWT_SIGNATURE'])
  })

  test('safeVerify - reports a disclosure that no digest references as an invalid SD-JWT', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })
    const credential = await sdjwt.issue({ foo: 'bar', iat: nowInSeconds() }, { _sd: ['foo'] })
    const unreferenced = new Disclosure(['salt', 'baz', 'qux']).encode()

    const result = await sdjwt.safeVerify(`${credential}${unreferenced}~`)
    expect(result.errors?.map((e) => e.code)).toEqual(['INVALID_SD_JWT'])
  })

  test('safeVerify - rejects a key-bound presentation from which a disclosure was dropped', async () => {
    const issuer = createTestKey()
    const holder = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws: issuer.signJws,
      signAlg: 'EdDSA',
      verifyJws: issuer.verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      keyBinding: { signJws: holder.signJws, verifyJws: holder.verifyJws, signAlg: 'EdDSA' },
    })
    const now = nowInSeconds()
    const credential = await sdjwt.issue({ a: 1, b: 2, iat: now, cnf: { jwk: holder.publicJwk } }, { _sd: ['a', 'b'] })
    const presentation = await sdjwt.present(
      credential,
      { a: true, b: true },
      { kb: { payload: { iat: now, aud: 'aud', nonce: 'nonce' } } }
    )
    // The sd_hash of the key binding JWT covers the disclosures the holder presented
    const [jwt, first, , kbJwt] = presentation.split('~')
    const dropped = [jwt, first, kbJwt].join('~')

    await expect(sdjwt.safeVerify(presentation, { keyBinding: { nonce: 'nonce' } })).resolves.toMatchObject({
      success: true,
    })
    const result = await sdjwt.safeVerify(dropped, { keyBinding: { nonce: 'nonce' } })
    expect(result.errors?.map((e) => e.code)).toEqual(['KEY_BINDING_SD_HASH_INVALID'])
  })

  test('safeVerify - verifies a key binding JWT against the jkt of the cnf claim', async () => {
    const issuer = createTestKey()
    const holder = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws: issuer.signJws,
      signAlg: 'EdDSA',
      verifyJws: issuer.verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      keyBinding: { signJws: holder.signJws, verifyJws: holder.verifyJws, signAlg: 'EdDSA' },
    })
    const now = nowInSeconds()
    const present = async (jwk: Jwk) => {
      const jkt = await calculateJwkThumbprint({ jwk, hashAlgorithm: 'sha-256', hashCallback: digest })
      const credential = await sdjwt.issue({ foo: 'bar', iat: now, cnf: { jkt } }, { _sd: ['foo'] })
      return sdjwt.present(credential, { foo: true }, { kb: { payload: { iat: now, aud: 'aud', nonce: 'nonce' } } })
    }

    const bound = await sdjwt.safeVerify(await present(holder.publicJwk), { keyBinding: { nonce: 'nonce' } })
    expect(bound.success).toBe(true)

    const otherKey = await sdjwt.safeVerify(await present(createTestKey().publicJwk), {
      keyBinding: { nonce: 'nonce' },
    })
    expect(otherKey.errors?.map((e) => e.code)).toEqual(['KEY_BINDING_SIGNATURE_INVALID'])
  })

  test('safeVerify - rejects a DID kid that is not of the selectively disclosed iss', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({ signJws, verifyJws, hasher: digest, saltGenerator: generateSalt })
    const credential = await sdjwt.issue(
      { iss: 'did:example:victim', iat: nowInSeconds() },
      { _sd: ['iss'] },
      { signer: { method: 'did', alg: 'EdDSA', didUrl: 'did:example:attacker#k' } }
    )

    const result = await sdjwt.safeVerify(credential)
    expect(result.errors?.map((e) => e.code)).toEqual(['INVALID_JWT_SIGNATURE'])
  })

  test('safeVerify - disallowed algorithm error', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })

    const credential = await sdjwt.issue({ foo: 'bar', iss: 'Issuer', iat: nowInSeconds() }, { _sd: ['foo'] })

    const result = await sdjwt.safeVerify(credential, { allowedIssuerAlgorithms: ['ES256'] })

    expect(result.success).toBe(false)
    if (!result.success) {
      expect(result.errors.map((e) => e.code)).toEqual(['INVALID_JWT_SIGNATURE'])
    }
  })

  test('safeVerify - expired JWT error', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })

    const credential = await sdjwt.issue(
      {
        foo: 'bar',
        iss: 'Issuer',
        iat: nowInSeconds() - 3600, // 1 hour ago
        exp: nowInSeconds() - 1800, // Expired 30 min ago
      },
      {
        _sd: ['foo'],
      }
    )

    const result = await sdjwt.safeVerify(credential)

    expect(result.success).toBe(false)
    if (!result.success) {
      expect(result.errors.some((e) => e.code === 'JWT_EXPIRED')).toBe(true)
    }
  })

  // Classified by the code of the issue, not by its wording
  test('safeVerify - not yet valid error', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })

    const credential = await sdjwt.issue(
      {
        foo: 'bar',
        iss: 'Issuer',
        iat: nowInSeconds(),
        nbf: nowInSeconds() + 3600, // Valid in an hour
      },
      {
        _sd: ['foo'],
      }
    )

    const result = await sdjwt.safeVerify(credential)

    expect(result.success).toBe(false)
    if (!result.success) {
      expect(result.errors.some((e) => e.code === 'JWT_NOT_YET_VALID')).toBe(true)
    }
  })

  test('safeVerify - missing required claims error', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })

    const credential = await sdjwt.issue(
      {
        foo: 'bar',
        iss: 'Issuer',
        iat: nowInSeconds(),
      },
      {
        _sd: ['foo'],
      }
    )

    // Present without disclosing 'foo'
    const presentation = await sdjwt.present(credential, {})

    const result = await sdjwt.safeVerify(presentation, {
      requiredClaimKeys: ['foo', 'missing_claim'],
    })

    expect(result.success).toBe(false)
    if (!result.success) {
      expect(result.errors.some((e) => e.code === 'MISSING_REQUIRED_CLAIMS')).toBe(true)
    }
  })

  test('safeVerify - invalid issuer, subject, audience, maxAge, and vct errors', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })

    const credential = await sdjwt.issue({
      iss: 'https://issuer.example.com',
      sub: 'user-123',
      aud: 'https://aud.example.com',
      vct: 'https://vct.example.com',
      iat: 1000,
    })

    // invalid issuer
    const resultIssuer = await sdjwt.safeVerify(credential, {
      expectedIssuer: 'https://wrong-issuer.example.com',
    })
    expect(resultIssuer.success).toBe(false)
    if (!resultIssuer.success) {
      expect(resultIssuer.errors.some((e) => e.code === 'INVALID_ISSUER')).toBe(true)
    }

    // invalid subject
    const resultSubject = await sdjwt.safeVerify(credential, {
      expectedSubject: 'user-wrong',
    })
    expect(resultSubject.success).toBe(false)
    if (!resultSubject.success) {
      expect(resultSubject.errors.some((e) => e.code === 'INVALID_SUBJECT')).toBe(true)
    }

    // invalid audience
    const resultAudience = await sdjwt.safeVerify(credential, {
      expectedAudience: 'https://wrong-aud.example.com',
    })
    expect(resultAudience.success).toBe(false)
    if (!resultAudience.success) {
      expect(resultAudience.errors.some((e) => e.code === 'INVALID_AUDIENCE')).toBe(true)
    }

    // jwt too old
    const resultTooOld = await sdjwt.safeVerify(credential, {
      currentDate: 2000,
      maxAgeSeconds: 50,
    })
    expect(resultTooOld.success).toBe(false)
    if (!resultTooOld.success) {
      expect(resultTooOld.errors.some((e) => e.code === 'JWT_TOO_OLD')).toBe(true)
    }

    // invalid vct
    const resultVct = await sdjwt.safeVerify(credential, {
      expectedVct: 'https://wrong-vct.example.com',
    })
    expect(resultVct.success).toBe(false)
    if (!resultVct.success) {
      expect(resultVct.errors.some((e) => e.code === 'INVALID_VCT')).toBe(true)
    }
  })

  // A credential that does not carry a claim does not have the expected value either, so it is reported
  // like a mismatch. Only the `iat` that a maximum age needs is a missing required claim.
  const missingClaimCases: Array<[VerificationErrorCode, VerifierOptions]> = [
    ['INVALID_ISSUER', { expectedIssuer: 'https://issuer.example.com' }],
    ['INVALID_SUBJECT', { expectedSubject: 'user-123' }],
    ['INVALID_AUDIENCE', { expectedAudience: 'https://aud.example.com' }],
    ['INVALID_VCT', { expectedVct: 'https://vct.example.com' }],
    ['MISSING_REQUIRED_CLAIMS', { maxAgeSeconds: 60 }],
  ]
  test.each(missingClaimCases)('safeVerify - reports %s for a credential without the claim', async (code, options) => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })

    // No iss, sub, aud, vct or iat
    const credential = await sdjwt.issue({ foo: 'bar' })

    const result = await sdjwt.safeVerify(credential, options)
    expect(result.success).toBe(false)
    expect(result.errors?.map((e) => e.code)).toEqual([code])
  })

  test('verify with expectedVct', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })

    const credential = await sdjwt.issue({ vct: 'https://credentials.example.com/identity_credential' })

    // matching string
    await expect(
      sdjwt.verify(credential, { expectedVct: 'https://credentials.example.com/identity_credential' })
    ).resolves.toBeDefined()

    // matching array
    await expect(
      sdjwt.verify(credential, {
        expectedVct: ['https://other.example.com', 'https://credentials.example.com/identity_credential'],
      })
    ).resolves.toBeDefined()

    // mismatch
    const mismatch = sdjwt.verify(credential, { expectedVct: 'https://other.example.com' })
    await expect(mismatch).rejects.toThrow(SdJwtError)
    await expect(mismatch).rejects.toEqual(claimIssue('vct', 'claim_value_mismatch'))

    // missing vct claim
    const withoutVct = await sdjwt.issue({ foo: 'bar' })
    await expect(sdjwt.verify(withoutVct, { expectedVct: 'https://other.example.com' })).rejects.toEqual(
      claimIssue('vct', 'claim_missing')
    )
  })

  describe('issuer options on key-bound presentations', () => {
    const expectKeyBoundVerification = async (expected: VerifierOptions) => {
      const { sdjwt, presentation, options, verifyJws, verifyKeyBindingJws } = await createKeyBoundPresentation()
      const verificationOptions = { ...options, ...expected }

      await expect(sdjwt.verify(presentation, verificationOptions)).resolves.toHaveProperty('kb')
      await expect(sdjwt.safeVerify(presentation, verificationOptions)).resolves.toMatchObject({ success: true })

      const general = new SdJwtGeneralJsonInstance<SdJwtPayload>({
        verifyJws,
        keyBinding: { verifyJws: verifyKeyBindingJws },
        hasher: digest,
      })
      await expect(general.verify(sdjwt.toGeneralJson(presentation), verificationOptions)).resolves.toHaveProperty('kb')
    }

    test('expectedIssuer constrains the credential, not the key binding JWT', async () => {
      await expectKeyBoundVerification({ expectedIssuer: 'Issuer' })
    })

    test('expectedSubject constrains the credential, not the key binding JWT', async () => {
      await expectKeyBoundVerification({ expectedSubject: 'alice' })
    })

    test('expectedVct constrains the credential, not the key binding JWT', async () => {
      await expectKeyBoundVerification({ expectedVct: 'urn:vct' })
    })

    test('maxAgeSeconds constrains the credential, not the key binding JWT', async () => {
      await expectKeyBoundVerification({ maxAgeSeconds: 60 })
    })

    test('safeVerify accepts matching issuer with key binding', async () => {
      const { sdjwt, presentation, options } = await createKeyBoundPresentation()
      await expect(sdjwt.safeVerify(presentation, { ...options, expectedIssuer: 'Issuer' })).resolves.toMatchObject({
        success: true,
      })
    })

    test('General JSON verification accepts matching issuer with key binding', async () => {
      const { sdjwt, presentation, options, verifyJws, verifyKeyBindingJws } = await createKeyBoundPresentation()
      const general = new SdJwtGeneralJsonInstance<SdJwtPayload>({
        verifyJws,
        keyBinding: { verifyJws: verifyKeyBindingJws },
        hasher: digest,
      })
      await expect(
        general.verify(sdjwt.toGeneralJson(presentation), { ...options, expectedIssuer: 'Issuer' })
      ).resolves.toHaveProperty('kb')
    })

    /** The credential is rejected for the claim, and the key binding JWT is not blamed for it. */
    const expectCredentialRejection = async (
      expected: VerifierOptions,
      code: VerificationErrorCode,
      error: unknown
    ) => {
      const { sdjwt, presentation, options } = await createKeyBoundPresentation()
      const verificationOptions = { ...options, ...expected }

      const verification = sdjwt.verify(presentation, verificationOptions)
      await expect(verification).rejects.toThrow(SdJwtError)
      await expect(verification).rejects.toMatchObject({ code })
      await expect(verification).rejects.toEqual(error)
      const result = await sdjwt.safeVerify(presentation, verificationOptions)
      expect(result.success).toBe(false)
      if (!result.success) {
        expect(result.errors).toContainEqual(expect.objectContaining({ code }))
        expect(result.errors.some((error) => error.code === 'KEY_BINDING_SIGNATURE_INVALID')).toBe(false)
      }
    }

    test('rejects a mismatching credential issuer', async () => {
      await expectCredentialRejection(
        { expectedIssuer: 'other' },
        'INVALID_ISSUER',
        claimIssue('iss', 'claim_value_mismatch')
      )
    })

    test('rejects a mismatching credential subject', async () => {
      await expectCredentialRejection(
        { expectedSubject: 'other' },
        'INVALID_SUBJECT',
        claimIssue('sub', 'claim_value_mismatch')
      )
    })

    test('rejects a mismatching credential VCT', async () => {
      await expectCredentialRejection(
        { expectedVct: 'other' },
        'INVALID_VCT',
        claimIssue('vct', 'claim_value_mismatch')
      )
    })

    test('rejects a credential older than maxAgeSeconds', async () => {
      await expectCredentialRejection(
        { maxAgeSeconds: 5 },
        'JWT_TOO_OLD',
        validationIssue(['iat'], 'expired', { maxAgeSeconds: 5 })
      )
    })

    test('uses credential maxAgeSeconds independently of keyBinding.maxAgeSeconds', async () => {
      const now = nowInSeconds()
      const { sdjwt, presentation, options } = await createKeyBoundPresentation({
        credentialIat: now - 10,
        keyBindingIat: now - 200,
      })
      const verificationOptions = {
        ...options,
        maxAgeSeconds: 60,
        keyBinding: { ...options.keyBinding, maxAgeSeconds: 300 },
      }

      await expect(sdjwt.verify(presentation, verificationOptions)).resolves.toHaveProperty('kb')
      await expect(sdjwt.safeVerify(presentation, verificationOptions)).resolves.toMatchObject({ success: true })
    })

    test('still rejects a stale key binding JWT with a generous credential age', async () => {
      const now = nowInSeconds()
      const { sdjwt, presentation, options } = await createKeyBoundPresentation({
        keyBindingIat: now - 200,
      })

      const verification = sdjwt.verify(presentation, {
        ...options,
        maxAgeSeconds: 3600,
        keyBinding: { ...options.keyBinding, maxAgeSeconds: 60 },
      })
      await expect(verification).rejects.toBeInstanceOf(SdJwtError)
      await expect(verification).rejects.toMatchObject({
        code: 'KEY_BINDING_JWT_TOO_OLD',
        message: expect.stringContaining('Key Binding JWT'),
      })
      await expect(verification).rejects.toEqual(validationIssue(['kbJwt', 'iat'], 'expired', { maxAgeSeconds: 60 }))
    })

    test('does not apply the credential audience to the key binding JWT', async () => {
      const { sdjwt, presentation, options } = await createKeyBoundPresentation()
      await expect(
        sdjwt.verify(presentation, {
          ...options,
          expectedAudience: 'credential-audience',
          keyBinding: { ...options.keyBinding, expectedAudience: 'key-binding-audience' },
        })
      ).resolves.toHaveProperty('kb')
    })

    test('rejects a mismatching key binding audience even when the credential audience matches', async () => {
      const { sdjwt, presentation, options } = await createKeyBoundPresentation()
      await expect(
        sdjwt.verify(presentation, {
          ...options,
          expectedAudience: 'credential-audience',
          keyBinding: { ...options.keyBinding, expectedAudience: 'other-audience' },
        })
      ).rejects.toMatchObject({
        message: expect.stringContaining('Verify Error: Invalid Key Binding JWT.'),
        code: 'KEY_BINDING_SIGNATURE_INVALID',
        issues: [expect.objectContaining({ code: 'claim_value_mismatch', path: ['kbJwt', 'aud'] })],
      })
    })

    test('verifies an ES256 key binding JWT with an EdDSA issuer', async () => {
      const { sdjwt, presentation, options } = await createKeyBoundPresentation({ keyBindingAlgorithm: 'ES256' })
      await expect(sdjwt.verify(presentation, options)).resolves.toHaveProperty('kb')
    })

    test('does not apply the issuer algorithm to the key binding JWT', async () => {
      const { sdjwt, presentation, options } = await createKeyBoundPresentation({ keyBindingAlgorithm: 'ES256' })
      await expect(
        sdjwt.verify(presentation, {
          ...options,
          allowedIssuerAlgorithms: ['EdDSA'],
        })
      ).resolves.toHaveProperty('kb')
    })

    test('applies keyBinding.allowedAlgorithms to the key binding JWT', async () => {
      const { sdjwt, presentation, options } = await createKeyBoundPresentation({ keyBindingAlgorithm: 'ES256' })
      await expect(
        sdjwt.verify(presentation, {
          ...options,
          allowedIssuerAlgorithms: ['EdDSA'],
          keyBinding: { ...options.keyBinding, allowedAlgorithms: ['ES256'] },
        })
      ).resolves.toHaveProperty('kb')
      await expect(
        sdjwt.verify(presentation, {
          ...options,
          allowedIssuerAlgorithms: ['EdDSA'],
          keyBinding: { ...options.keyBinding, allowedAlgorithms: ['EdDSA'] },
        })
      ).rejects.toThrow(
        "Verify Error: Invalid Key Binding JWT. The JWS uses alg 'ES256', but the allowed algorithms are 'EdDSA'."
      )
    })

    test('does not apply keyBinding.allowedAlgorithms to the issuer-signed JWT', async () => {
      const { sdjwt, presentation, options } = await createKeyBoundPresentation({ keyBindingAlgorithm: 'ES256' })
      await expect(
        sdjwt.verify(presentation, { ...options, keyBinding: { ...options.keyBinding, allowedAlgorithms: ['ES256'] } })
      ).resolves.toHaveProperty('kb')
    })
  })
})

describe('critical header parameters (RFC 7515 Section 4.1.11)', () => {
  const crit = { crit: ['urn:example:ext'], 'urn:example:ext': true }

  test('verify and safeVerify reject an issuer-signed JWT with crit', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })
    const payload = { foo: 'bar', iat: nowInSeconds() }

    const control = await sdjwt.issue(payload, { _sd: ['foo'] })
    await expect(sdjwt.verify(control)).resolves.toHaveProperty('payload')

    const credential = await sdjwt.issue(payload, { _sd: ['foo'] }, { header: crit })
    await expect(sdjwt.verify(credential)).rejects.toEqual(validationIssue(['crit', 0], 'unsupported_crit'))
    const result = await sdjwt.safeVerify(credential)
    expect(result.success).toBe(false)
    expect(result.errors?.map((e) => e.code)).toEqual(['INVALID_JWT_SIGNATURE'])
  })

  test('safeVerify reports an invalid crit found when decoding with the code of a crit that is not understood', async () => {
    const { verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({ verifyJws, hasher: digest })
    const encode = (value: unknown) => base64url.encode(new TextEncoder().encode(JSON.stringify(value)))
    // A registered header parameter must not be listed in crit
    const credential = `${encode({ alg: 'EdDSA', crit: ['alg'] })}.${encode({ iat: nowInSeconds() })}.c2lnbmF0dXJl~`

    const result = await sdjwt.safeVerify(credential)
    expect(result.errors?.map((e) => e.code)).toEqual(['INVALID_JWT_SIGNATURE'])
  })

  test('verify and safeVerify reject a Key Binding JWT with crit', async () => {
    const issuer = createTestKey()
    const holder = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws: issuer.signJws,
      signAlg: 'EdDSA',
      verifyJws: issuer.verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      keyBinding: { verifyJws: holder.verifyJws },
    })
    const now = nowInSeconds()
    const credential = await sdjwt.issue({ foo: 'bar', iat: now, cnf: { jwk: holder.publicJwk } }, { _sd: ['foo'] })
    const sdHash = base64url.encode(await digest(credential, 'sha-256'))
    const present = async (header: Record<string, unknown>) => {
      const kbJwt = new KbJwt({
        header: { typ: KB_JWT_TYP, alg: 'EdDSA', ...header },
        payload: { iat: now, aud: 'aud', nonce: 'nonce', sd_hash: sdHash },
      })
      return `${credential}${await kbJwt.sign({ signJws: holder.signJws, signer: { method: 'custom', alg: 'EdDSA' } })}`
    }

    await expect(sdjwt.verify(await present({}), { keyBinding: { nonce: 'nonce' } })).resolves.toHaveProperty('kb')

    const presentation = await present(crit)
    await expect(sdjwt.verify(presentation, { keyBinding: { nonce: 'nonce' } })).rejects.toEqual(
      validationIssue(['kbJwt', 'crit', 0], 'unsupported_crit')
    )
    const result = await sdjwt.safeVerify(presentation, { keyBinding: { nonce: 'nonce' } })
    expect(result.success).toBe(false)
    expect(result.errors?.map((e) => e.code)).toEqual(['KEY_BINDING_SIGNATURE_INVALID'])
  })

  test('General JSON verify rejects a signature whose protected header has crit', async () => {
    const { signJws, verifyJws, signer } = createTestKey()
    const sdjwt = new SdJwtGeneralJsonInstance<SdJwtPayload>({
      signJws,
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })
    const payload = { foo: 'bar', iat: nowInSeconds() }
    const issue = (header?: Record<string, unknown>) =>
      sdjwt.issue(payload, { _sd: ['foo'] }, { signatures: [{ signer, header }] })

    await expect(sdjwt.verify(await issue())).resolves.toHaveProperty('payload')
    await expect(sdjwt.verify(await issue(crit))).rejects.toEqual(validationIssue(['crit', 0], 'unsupported_crit'))
  })
})

describe('the issues of an SD-JWT that does not verify', () => {
  test('a presentation without the key binding JWT', async () => {
    const { sdjwt, presentation, options } = await createKeyBoundPresentation()
    const withoutKeyBinding = presentation.slice(0, presentation.lastIndexOf('~') + 1)

    await expect(sdjwt.verify(withoutKeyBinding, options)).rejects.toMatchObject({
      code: 'KEY_BINDING_JWT_MISSING',
      issues: [expect.objectContaining({ code: 'missing_value', path: ['kbJwt'] })],
    })
  })

  test('a key binding JWT whose sd_hash is not over the presentation', async () => {
    const issuer = createTestKey()
    const holder = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws: issuer.signJws,
      signAlg: 'EdDSA',
      verifyJws: issuer.verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
      keyBinding: { signJws: holder.signJws, verifyJws: holder.verifyJws, signAlg: 'EdDSA' },
    })
    const now = nowInSeconds()
    const credential = await sdjwt.issue({ a: 1, b: 2, cnf: { jwk: holder.publicJwk } }, { _sd: ['a', 'b'] })
    const presentation = await sdjwt.present(
      credential,
      { a: true, b: true },
      { kb: { payload: { iat: now, aud: 'aud', nonce: 'nonce' } } }
    )
    const [jwt, first, , kbJwt] = presentation.split('~')

    await expect(sdjwt.verify([jwt, first, kbJwt].join('~'), { keyBinding: { nonce: 'nonce' } })).rejects.toMatchObject(
      {
        code: 'KEY_BINDING_SD_HASH_INVALID',
        issues: [expect.objectContaining({ code: 'claim_value_mismatch', path: ['kbJwt', 'sd_hash'] })],
      }
    )
  })

  test('required claim keys that were not disclosed', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })
    const credential = await sdjwt.issue({ 'a.b': 1, address: { street: 'Main' } }, { address: { _sd: ['street'] } })
    const presentation = await sdjwt.present(credential, {})

    await expect(
      sdjwt.verify(presentation, { requiredClaimKeys: ['a~1b', 'address.street', 'name'] })
    ).rejects.toMatchObject({
      code: 'MISSING_REQUIRED_CLAIMS',
      issues: [
        expect.objectContaining({ code: 'claim_missing', path: ['address', 'street'] }),
        expect.objectContaining({ code: 'claim_missing', path: ['name'] }),
      ],
    })
  })

  test('a disclosure that does not decode, at its index', async () => {
    const { signJws, verifyJws } = createTestKey()
    const sdjwt = new SdJwtInstance({
      signJws,
      signAlg: 'EdDSA',
      verifyJws,
      hasher: digest,
      saltGenerator: generateSalt,
    })
    const credential = await sdjwt.issue({ a: 1, b: 2 }, { _sd: ['a', 'b'] })
    const [jwt, first] = credential.split('~')
    const notAnArray = base64url.encode(new TextEncoder().encode('{"salt":"s"}'))

    await expect(sdjwt.verify(`${jwt}~${first}~${notAnArray}~`)).rejects.toMatchObject({
      code: 'INVALID_SD_JWT',
      issues: [
        expect.objectContaining({
          code: 'invalid_format',
          path: ['disclosures', 1],
          context: { format: 'disclosure' },
        }),
      ],
    })
    await expect(sdjwt.verify(`${jwt}~${first}~${first}~`)).rejects.toEqual(
      validationIssue(['disclosures', 1], 'duplicate_digest')
    )
  })

  test('a presentation that is presented again', async () => {
    const { sdjwt, presentation } = await createKeyBoundPresentation()

    await expect(sdjwt.present(presentation, {})).rejects.toEqual(validationIssue(['kbJwt'], 'not_allowed'))
  })
})
