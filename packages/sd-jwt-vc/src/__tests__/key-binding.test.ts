import Crypto from 'node:crypto'
import { hasher as digest, generateSalt } from '@owf/crypto'
import { base64url } from '@owf/identity-common'
import { calculateJwkThumbprint, type VerifyJwsCallback } from '@owf/jose'
import { StatusList, StatusType } from '@owf/token-status-list'
import { describe, expect, test, vi } from 'vitest'
import z from 'zod'
import { type SdJwtVcConfig, SdJwtVcInstance } from '..'
import { sdJwtIssue, statusListIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'
import { nowInSeconds, signStatusList, statusListUri } from './helpers/status-list'

const vct = 'https://credentials.example.com/identity_credential'
const nonce = 'nonce-1234'
const verifierAudience = 'https://verifier.example.com'

const issuer = createTestKey()
const holder = createTestKey()
const otherHolder = createTestKey()

/**
 * Verifies a key binding JWT with the key of a `jwk` signer, the way a verifier does when the key is
 * in the `cnf` claim of the credential.
 */
const verifyWithSignerJwk: VerifyJwsCallback = (signer, { signingInputBytes, signature }) => {
  if (signer.method !== 'jwk') return { verified: false }
  const publicKey = Crypto.createPublicKey({ key: signer.publicJwk, format: 'jwk' } as Crypto.JsonWebKeyInput)
  return Crypto.verify(null, signingInputBytes, publicKey, base64url.decode(signature))
    ? { verified: true, signerJwk: signer.publicJwk }
    : { verified: false }
}

const createInstance = (config: Partial<SdJwtVcConfig> = {}) =>
  new SdJwtVcInstance({
    hasher: digest,
    saltGenerator: generateSalt,
    signJws: issuer.signJws,
    signAlg: 'EdDSA',
    verifyJws: issuer.verifyJws,
    ...config,
    keyBinding: { verifyJws: verifyWithSignerJwk, ...config.keyBinding },
  })

const issuerInstance = createInstance()

/** Presents `credential` with a key binding JWT signed by `key`. */
const presentWithKeyBinding = (credential: string, key = holder) =>
  createInstance({ keyBinding: { signJws: key.signJws } }).present(
    credential,
    {},
    { kb: { payload: { iat: nowInSeconds(), aud: verifierAudience, nonce }, signer: key.signer } }
  )

describe('key binding to the key in cnf.jwk', () => {
  const issueBoundCredential = () => issuerInstance.issue({ vct, cnf: { jwk: holder.publicJwk } })

  test('verifies a presentation whose key binding JWT is signed by the holder', async () => {
    const presentation = await presentWithKeyBinding(await issueBoundCredential())

    const { kb } = await issuerInstance.verify(presentation, { keyBinding: { nonce } })

    expect(kb?.signer.publicJwk).toEqual(holder.publicJwk)
    expect(kb?.payload).toMatchObject({ nonce, aud: verifierAudience })
  })

  test('rejects a key binding JWT that keyBinding.verifyJws verified with another key than the one in cnf.jwk', async () => {
    const presentation = await presentWithKeyBinding(await issueBoundCredential(), otherHolder)
    // A careless callback, that verifies with its own key rather than the one it is given
    const verifier = createInstance({ keyBinding: { verifyJws: otherHolder.verifyJws } })

    await expect(verifier.verify(presentation, { keyBinding: { nonce } })).rejects.toEqual(
      sdJwtIssue(['kbJwt'], 'invalid_signature')
    )
  })

  test('safeVerify reports a key binding JWT signed with another key as KEY_BINDING_SIGNATURE_INVALID', async () => {
    const presentation = await presentWithKeyBinding(await issueBoundCredential(), otherHolder)

    const result = await issuerInstance.safeVerify(presentation, { keyBinding: { nonce } })

    expect(result.errors?.map((error) => error.code)).toEqual(['KEY_BINDING_SIGNATURE_INVALID'])
  })

  test('rejects a key binding JWT for another nonce', async () => {
    const presentation = await presentWithKeyBinding(await issueBoundCredential())

    await expect(issuerInstance.verify(presentation, { keyBinding: { nonce: 'another-nonce' } })).rejects.toEqual(
      sdJwtIssue(['kbJwt', 'nonce'], 'claim_value_mismatch')
    )
  })

  test('rejects a key binding JWT for another audience than the expected one', async () => {
    const presentation = await presentWithKeyBinding(await issueBoundCredential())

    await expect(
      issuerInstance.verify(presentation, {
        keyBinding: { nonce, expectedAudience: 'https://other-verifier.example.com' },
      })
    ).rejects.toEqual(sdJwtIssue(['kbJwt', 'aud'], 'claim_value_mismatch'))
  })

  test('safeVerify reports a presentation without a key binding JWT as KEY_BINDING_JWT_MISSING', async () => {
    const result = await issuerInstance.safeVerify(await issueBoundCredential(), { keyBinding: { nonce } })

    expect(result.errors?.map((error) => error.code)).toEqual(['KEY_BINDING_JWT_MISSING'])
  })

  test('verifies key binding when the decodedPayloadSchema does not describe cnf', async () => {
    const verifier = new SdJwtVcInstance({
      hasher: digest,
      verifyJws: issuer.verifyJws,
      keyBinding: { verifyJws: verifyWithSignerJwk },
      decodedPayloadSchema: z.object({ vct: z.string() }),
    })
    const presentation = await presentWithKeyBinding(await issueBoundCredential())

    const { kb, payload } = await verifier.verify(presentation, { keyBinding: { nonce } })

    expect(kb?.signer.publicJwk).toEqual(holder.publicJwk)
    expect(payload).toEqual({ vct })
  })
})

describe('key binding to the key whose thumbprint is cnf.jkt', () => {
  const thumbprintOf = (key: ReturnType<typeof createTestKey>) =>
    calculateJwkThumbprint({ jwk: key.publicJwk, hashAlgorithm: 'sha-256', hashCallback: digest })

  // The credential does not carry the key, so the callback is what resolves it
  const verifier = createInstance({ keyBinding: { verifyJws: holder.verifyJws } })

  test('verifies a presentation whose key binding JWT is signed with the key with that thumbprint', async () => {
    const credential = await issuerInstance.issue({ vct, cnf: { jkt: await thumbprintOf(holder) } })

    const { kb } = await verifier.verify(await presentWithKeyBinding(credential), { keyBinding: { nonce } })

    expect(kb?.signer.publicJwk).toEqual(holder.publicJwk)
  })

  test('rejects a key binding JWT verified with a key with another thumbprint', async () => {
    const credential = await issuerInstance.issue({ vct, cnf: { jkt: await thumbprintOf(otherHolder) } })

    await expect(verifier.verify(await presentWithKeyBinding(credential), { keyBinding: { nonce } })).rejects.toEqual(
      sdJwtIssue(['kbJwt'], 'invalid_signature')
    )
  })
})

describe('key binding to the key with the kid in cnf.kid', () => {
  test('is verified against a custom signer with that kid', async () => {
    const verifyKbJws = vi.fn(holder.verifyJws)
    const verifier = createInstance({ keyBinding: { verifyJws: verifyKbJws } })
    const credential = await issuerInstance.issue({ vct, cnf: { kid: 'holder-key-1' } })

    await verifier.verify(await presentWithKeyBinding(credential), { keyBinding: { nonce } })

    expect(verifyKbJws.mock.calls[0][0]).toEqual({ method: 'custom', alg: 'EdDSA', kid: 'holder-key-1' })
  })
})

describe('key binding to a credential without cnf', () => {
  test('is rejected, as there is no key the key binding JWT can be verified against', async () => {
    const presentation = await presentWithKeyBinding(await issuerInstance.issue({ vct }))

    await expect(issuerInstance.verify(presentation, { keyBinding: { nonce } })).rejects.toEqual(
      sdJwtIssue(['kbJwt'], 'key_not_found')
    )
  })
})

describe('key binding together with the status of the credential', () => {
  test('a revoked credential is rejected even when its key binding verifies', async () => {
    const statusListIssuer = createTestKey()
    const statusListJwt = await signStatusList(statusListIssuer, new StatusList([1], 1))
    const verifier = createInstance({
      status: { verifyJws: statusListIssuer.verifyJws, fetchStatusList: async () => statusListJwt },
    })
    const credential = await issuerInstance.issue({
      vct,
      cnf: { jwk: holder.publicJwk },
      status: { status_list: { uri: statusListUri, idx: 0 } },
    })

    await expect(verifier.verify(await presentWithKeyBinding(credential), { keyBinding: { nonce } })).rejects.toEqual(
      statusListIssue([], 'status_not_valid', { idx: 0, status: StatusType.Invalid })
    )
  })
})
