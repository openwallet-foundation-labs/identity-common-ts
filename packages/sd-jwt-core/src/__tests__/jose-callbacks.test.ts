import { hasher as digest, generateSalt } from '@owf/crypto'
import { base64url } from '@owf/identity-common'
import type { Jwk, SignJwsCallback, VerifyJwsCallback } from '@owf/jose'
import { describe, expect, test, vi } from 'vitest'
import { Jwt, SdJwtGeneralJsonInstance, SdJwtInstance } from '../index'
import type { SdJwtConfig } from '../types'
import { validationIssue } from './helpers/issues'

/** An ES256 key with jose sign and verify callbacks, built on WebCrypto. */
async function createKey() {
  const keyPair = await globalThis.crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])
  const {
    ext: _ext,
    key_ops: _keyOps,
    ...publicJwk
  } = (await globalThis.crypto.subtle.exportKey('jwk', keyPair.publicKey)) as Jwk

  const signJws: SignJwsCallback = async (_signer, { signingInputBytes }) => {
    const signature = await globalThis.crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.privateKey,
      signingInputBytes as Uint8Array<ArrayBuffer>
    )
    return { signature: base64url.encode(new Uint8Array(signature)), signerJwk: publicJwk }
  }

  const verifyJws: VerifyJwsCallback = async (_signer, { signingInputBytes, signature }) => {
    const verified = await globalThis.crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.publicKey,
      base64url.decode(signature) as Uint8Array<ArrayBuffer>,
      signingInputBytes as Uint8Array<ArrayBuffer>
    )
    return verified ? { verified: true, signerJwk: publicJwk } : { verified: false }
  }

  return { publicJwk, signJws, verifyJws }
}

const now = () => Math.floor(Date.now() / 1000)

describe('SD-JWT with @owf/jose callbacks', () => {
  test('issues, presents and verifies with jose callbacks, and returns the verified signers', async () => {
    const issuer = await createKey()
    const holder = await createKey()

    const instance = new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: issuer.signJws,
      verifyJws: issuer.verifyJws,
      keyBinding: { signJws: holder.signJws, verifyJws: holder.verifyJws },
    })

    const credential = await instance.issue(
      { iss: 'https://issuer.example', cnf: { jwk: holder.publicJwk }, given_name: 'Ada' },
      { _sd: ['given_name'] },
      { signer: { method: 'jwk', alg: 'ES256', publicJwk: issuer.publicJwk } }
    )

    const presentation = await instance.present(
      credential,
      { given_name: true },
      {
        kb: {
          payload: { iat: now(), aud: 'https://verifier.example', nonce: 'n-1' },
          signer: { method: 'jwk', alg: 'ES256', publicJwk: holder.publicJwk },
        },
      }
    )

    const result = await instance.verify(presentation, {
      keyBinding: { nonce: 'n-1', expectedAudience: 'https://verifier.example' },
    })

    // The header parameters that identify the jose signer are added to the header
    expect(result.header).toEqual({ alg: 'ES256', jwk: issuer.publicJwk })
    expect(result.signer).toEqual({ method: 'jwk', alg: 'ES256', publicJwk: issuer.publicJwk })
    expect(result.payload.given_name).toBe('Ada')
    expect(result.kb?.payload.nonce).toBe('n-1')
  })

  test('rejects a key binding JWT that was not signed with the cnf key', async () => {
    const issuer = await createKey()
    const holder = await createKey()
    const attacker = await createKey()

    const instance = new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: issuer.signJws,
      signAlg: 'ES256',
      verifyJws: issuer.verifyJws,
      // A verification callback that verifies against its own key, rather than the one it is given
      keyBinding: { signJws: attacker.signJws, signAlg: 'ES256', verifyJws: attacker.verifyJws },
    })

    const credential = await instance.issue({ cnf: { jwk: holder.publicJwk }, name: 'Ada' })
    const presentation = await instance.present(credential, undefined, {
      kb: { payload: { iat: now(), aud: 'verifier', nonce: 'n' } },
    })

    await expect(instance.verify(presentation, { keyBinding: { nonce: 'n' } })).rejects.toEqual(
      validationIssue(['kbJwt'], 'invalid_signature')
    )
  })

  test('requires a cnf claim to verify a key binding JWT with a jose callback', async () => {
    const key = await createKey()
    const instance = new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: key.signJws,
      signAlg: 'ES256',
      verifyJws: key.verifyJws,
      keyBinding: { signAlg: 'ES256' },
    })

    const credential = await instance.issue({ name: 'Ada' })
    const presentation = await instance.present(credential, undefined, {
      kb: { payload: { iat: now(), aud: 'verifier', nonce: 'n' } },
    })

    await expect(instance.verify(presentation, { keyBinding: { nonce: 'n' } })).rejects.toEqual(
      validationIssue(['kbJwt'], 'key_not_found')
    )
  })

  test('uses keyBinding.verifyJws for the key binding JWT and verifyJws for the issuer-signed JWT', async () => {
    const issuer = await createKey()
    const holder = await createKey()
    const signJws = vi.fn(issuer.signJws)
    const verifyJws = vi.fn(issuer.verifyJws)
    const signKbJws = vi.fn(holder.signJws)
    const verifyKbJws = vi.fn(holder.verifyJws)

    const instance = new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws,
      signAlg: 'ES256',
      verifyJws,
      keyBinding: { signJws: signKbJws, signAlg: 'ES256', verifyJws: verifyKbJws },
    })

    const credential = await instance.issue({ cnf: { jwk: holder.publicJwk }, name: 'Ada' })
    const presentation = await instance.present(credential, undefined, {
      kb: { payload: { iat: now(), aud: 'verifier', nonce: 'n' } },
    })
    await instance.verify(presentation, { keyBinding: { nonce: 'n' } })

    expect(signJws).toHaveBeenCalledTimes(1)
    expect(signKbJws).toHaveBeenCalledTimes(1)
    expect(verifyJws).toHaveBeenCalledTimes(1)
    expect(verifyJws.mock.calls[0][0]).toMatchObject({ method: 'custom', alg: 'ES256' })
    expect(verifyKbJws).toHaveBeenCalledTimes(1)
    // The key binding JWT is verified against the key in the cnf claim
    expect(verifyKbJws.mock.calls[0][0]).toEqual({ method: 'jwk', alg: 'ES256', publicJwk: holder.publicJwk })
  })

  test('keyBinding.signJws and keyBinding.verifyJws default to signJws and verifyJws', async () => {
    // One key that is both the issuer and the holder, so that the default callbacks can verify both
    const key = await createKey()
    const signJws = vi.fn(key.signJws)
    const verifyJws = vi.fn(key.verifyJws)

    const instance = new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws,
      signAlg: 'ES256',
      verifyJws,
      keyBinding: { signAlg: 'ES256' },
    })

    const credential = await instance.issue({ cnf: { jwk: key.publicJwk }, name: 'Ada' })
    const presentation = await instance.present(credential, undefined, {
      kb: { payload: { iat: now(), aud: 'verifier', nonce: 'n' } },
    })
    const result = await instance.verify(presentation, { keyBinding: { nonce: 'n' } })

    expect(result.kb?.payload.nonce).toBe('n')
    expect(signJws).toHaveBeenCalledTimes(2)
    expect(verifyJws).toHaveBeenCalledTimes(2)
    expect(verifyJws.mock.calls[1][0]).toEqual({ method: 'jwk', alg: 'ES256', publicJwk: key.publicJwk })
  })
})

describe('SD-JWT verification gaps', () => {
  const createInstance = async (config: SdJwtConfig = {}) => {
    const key = await createKey()
    return new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: key.signJws,
      signAlg: 'ES256',
      verifyJws: key.verifyJws,
      keyBinding: { signAlg: 'ES256' },
      ...config,
    })
  }

  test('does not accept a key binding JWT as the issuer-signed JWT', async () => {
    const instance = await createInstance()

    await expect(instance.issue({ name: 'Ada' }, undefined, { header: { typ: 'kb+jwt' } })).rejects.toEqual(
      validationIssue(['typ'], 'invalid_value')
    )

    // Not even when the instance omits the typ it would otherwise add
    const withoutTyp = await createInstance({ omitTyp: true })
    await expect(
      withoutTyp.issue({ name: 'Ada' }, undefined, { header: { typ: 'application/kb+jwt' } })
    ).rejects.toEqual(validationIssue(['typ'], 'invalid_value'))

    // A JWT signed outside of the instance, so without the SD-JWT header rules
    const key = await createKey()
    const jwt = await new Jwt({ header: { typ: 'application/kb+jwt' }, payload: { name: 'Ada' } }).sign({
      signJws: key.signJws,
      signer: { method: 'custom', alg: 'ES256' },
    })
    await expect(instance.verify(`${jwt}~`)).rejects.toEqual(validationIssue(['typ'], 'invalid_value'))
  })

  test('enforces allowedDisclosureHashAlgorithms when verifying', async () => {
    const issuer = await createInstance()
    const credential = await issuer.issue({ name: 'Ada' }, { _sd: ['name'] })

    const verifier = await createInstance({ allowedDisclosureHashAlgorithms: ['sha-512'] })
    // The instance's own hashAlg must be allowed, so it is only used for verification here
    await expect(verifier.verify(credential)).rejects.toEqual(
      validationIssue(['_sd_alg'], 'invalid_value', { allowed: ['sha-512'] })
    )
  })

  test('applies expectedAudience to the SD-JWT and keyBinding.expectedAudience to the key binding JWT', async () => {
    const key = await createKey()
    const instance = await createInstance({ signJws: key.signJws, verifyJws: key.verifyJws })
    const credential = await instance.issue({
      aud: 'https://issuer-aud.example',
      cnf: { jwk: key.publicJwk },
      name: 'Ada',
    })
    const presentation = await instance.present(credential, undefined, {
      kb: { payload: { iat: now(), aud: 'https://verifier.example', nonce: 'n' } },
    })

    await expect(
      instance.verify(presentation, {
        keyBinding: { nonce: 'n', expectedAudience: 'https://verifier.example' },
        expectedAudience: 'https://issuer-aud.example',
      })
    ).resolves.toBeDefined()

    await expect(
      instance.verify(presentation, { keyBinding: { nonce: 'n', expectedAudience: 'https://other.example' } })
    ).rejects.toEqual(validationIssue(['kbJwt', 'aud'], 'claim_value_mismatch'))
  })

  test('rejects a critical header parameter that is not understood', async () => {
    const instance = await createInstance()
    const credential = await instance.issue({ name: 'Ada' }, undefined, { header: { crit: ['ext'], ext: true } })

    await expect(instance.verify(credential)).rejects.toEqual(validationIssue(['crit', 0], 'unsupported_crit'))
    await expect(instance.verify(credential, { understoodCriticalParameters: ['ext'] })).resolves.toBeDefined()
  })

  test('rejects symmetric algorithms unless allowed', async () => {
    // A callback that accepts any signature, and reports a symmetric key
    const instance = await createInstance({
      signAlg: 'HS256',
      verifyJws: () => ({ verified: true, signerJwk: { kty: 'oct', k: 'c2VjcmV0' } }),
    })
    const credential = await instance.issue({ name: 'Ada' })

    await expect(instance.verify(credential)).rejects.toEqual(validationIssue(['alg'], 'invalid_value'))
    await expect(instance.verify(credential, { allowSymmetricAlgorithms: true })).resolves.toBeDefined()
  })

  test('safeVerify rejects reserved claim names in disclosed claims, as verify does', async () => {
    const key = await createKey()
    const instance = await createInstance({ signJws: key.signJws, verifyJws: key.verifyJws })

    // A plain claim that is reserved, which `issue` would refuse to produce
    const jwt = await new Jwt({ header: {}, payload: { nested: { _sd_decoy: 1 } } }).sign({
      signJws: key.signJws,
      signer: { method: 'custom', alg: 'ES256' },
    })
    const credential = `${jwt}~`

    const reservedName = validationIssue(['nested', '_sd_decoy'], 'not_allowed')
    await expect(instance.verify(credential)).rejects.toEqual(reservedName)
    const result = await instance.safeVerify(credential)
    expect(result.success).toBe(false)
    expect(result.errors?.[0]).toMatchObject({ code: 'INVALID_SD_JWT', details: reservedName })
  })

  test('safeVerify reports a signature that does not verify as INVALID_JWT_SIGNATURE, with the error', async () => {
    const instance = await createInstance({ verifyJws: () => ({ verified: false }) })
    const credential = await instance.issue({ name: 'Ada' })

    const result = await instance.safeVerify(credential)
    expect(result.errors?.[0]).toMatchObject({ code: 'INVALID_JWT_SIGNATURE' })
    expect(result.errors?.[0].details).toEqual(validationIssue([], 'invalid_signature'))
  })
})

describe('General JSON SD-JWT', () => {
  test('applies the algorithm policy before the verifier is called', async () => {
    const key = await createKey()
    const verifier = vi.fn(key.verifyJws)
    const instance = new SdJwtGeneralJsonInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: key.signJws,
      verifyJws: verifier,
    })

    const credential = await instance.issue(
      { name: 'Ada' },
      { _sd: ['name'] },
      { signatures: [{ signer: { method: 'custom', alg: 'ES256' }, header: { kid: 'key-1' } }] }
    )

    await expect(instance.verify(credential)).resolves.toBeDefined()
    expect(verifier).toHaveBeenCalledTimes(1)

    verifier.mockClear()
    await expect(instance.verify(credential, { allowedIssuerAlgorithms: ['EdDSA'] })).rejects.toEqual(
      validationIssue(['alg'], 'invalid_value', { allowed: ['EdDSA'] })
    )
    expect(verifier).not.toHaveBeenCalled()
  })

  test('issues and verifies with jose callbacks', async () => {
    const key = await createKey()
    const instance = new SdJwtGeneralJsonInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: key.signJws,
      verifyJws: key.verifyJws,
    })

    const credential = await instance.issue(
      { name: 'Ada' },
      { _sd: ['name'] },
      { signatures: [{ signer: { method: 'jwk', alg: 'ES256', publicJwk: key.publicJwk } }] }
    )

    const { payload, headers } = await instance.verify(credential)
    expect(payload.name).toBe('Ada')
    expect(headers[0]).toMatchObject({ alg: 'ES256', jwk: key.publicJwk })
  })
})
