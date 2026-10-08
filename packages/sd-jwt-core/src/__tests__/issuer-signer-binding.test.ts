import { hasher as digest, generateSalt } from '@owf/crypto'
import type { Jwk, JwsSigner, SignJwsCallback } from '@owf/jose'
import { describe, expect, test } from 'vitest'
import { SdJwtGeneralJsonInstance, SdJwtInstance, type SdJwtPayload } from '../index'
import { validationIssue } from './helpers/issues'
import { createKeyResolvingVerifyJws, createTestKey } from './helpers/keys'

/**
 * Issuers identified by a DID, with a verify callback that resolves the DID in the `kid` of the issuer
 * and verifies with its key: it accepts every DID it knows, and leaves it to `iss` to say which one
 * issued the credential.
 */
const createDidIssuers = () => {
  const keys = {
    'did:example:a': createTestKey(),
    'did:example:b': createTestKey(),
    'did:web:example.com': createTestKey(),
    'did:web:example.com.evil.org': createTestKey(),
  }
  type Did = keyof typeof keys
  const didOf = (didUrl: string) => didUrl.split('#')[0] as Did

  // Signs with the key of the DID the signer names
  const signJws: SignJwsCallback = (signer, context) => {
    if (signer.method !== 'did') throw new Error('Expected a did signer')
    return keys[didOf(signer.didUrl)].signJws(signer, context)
  }

  const resolveKey = (signer: JwsSigner): Jwk | undefined =>
    signer.method === 'did' ? keys[didOf(signer.didUrl)]?.publicJwk : undefined
  const verifyJws = createKeyResolvingVerifyJws(resolveKey)

  const issuer = new SdJwtInstance({ hasher: digest, saltGenerator: generateSalt, signJws })
  const verifier = new SdJwtInstance({ hasher: digest, verifyJws })
  const didSigner = (didUrl: string): JwsSigner => ({ method: 'did', alg: 'EdDSA', didUrl })

  return { keys, signJws, verifyJws, issuer, verifier, didSigner }
}

/** The issue of a kid with the DID `actual`, when `iss` is the DID `expected` */
const bindingIssue = (expected: string, actual: string) =>
  validationIssue(['kid'], 'claim_value_mismatch', { expected: [expected], actual })

describe('binding the did signer of the issuer-signed JWT to a disclosed iss', () => {
  test('rejects a disclosed iss that is another DID than the DID of the kid', async () => {
    const { issuer, verifier, didSigner } = createDidIssuers()
    const credential = await issuer.issue(
      { iss: 'did:example:b', name: 'Ada' },
      { _sd: ['iss'] },
      { signer: didSigner('did:example:a#key-1') }
    )

    await expect(verifier.verify(credential, { expectedIssuer: 'did:example:b' })).rejects.toEqual(
      bindingIssue('did:example:b', 'did:example:a')
    )
  })

  test('validate rejects a disclosed iss that is another DID than the DID of the kid', async () => {
    const { issuer, verifier, didSigner } = createDidIssuers()
    const credential = await issuer.issue(
      { iss: 'did:example:b', name: 'Ada' },
      { _sd: ['iss'] },
      { signer: didSigner('did:example:a#key-1') }
    )

    await expect(verifier.validate(credential)).rejects.toEqual(bindingIssue('did:example:b', 'did:example:a'))
  })

  test('rejects a disclosed iss whose DID only starts with the DID of the kid', async () => {
    const { issuer, verifier, didSigner } = createDidIssuers()
    const credential = await issuer.issue(
      { iss: 'did:web:example.com', name: 'Ada' },
      { _sd: ['iss'] },
      { signer: didSigner('did:web:example.com.evil.org#key-1') }
    )

    await expect(verifier.verify(credential, { expectedIssuer: 'did:web:example.com' })).rejects.toEqual(
      bindingIssue('did:web:example.com', 'did:web:example.com.evil.org')
    )
  })

  test('rejects an iss in the clear that is another DID than the DID of the kid', async () => {
    const { issuer, verifier, didSigner } = createDidIssuers()
    const credential = await issuer.issue(
      { iss: 'did:example:b', name: 'Ada' },
      { _sd: ['name'] },
      { signer: didSigner('did:example:a#key-1') }
    )

    await expect(verifier.verify(credential)).rejects.toEqual(bindingIssue('did:example:b', 'did:example:a'))
  })

  test('accepts a disclosed iss that is the DID of the kid, and returns the did signer', async () => {
    const { keys, issuer, verifier, didSigner } = createDidIssuers()
    const credential = await issuer.issue(
      { iss: 'did:example:a', name: 'Ada' },
      { _sd: ['iss'] },
      { signer: didSigner('did:example:a#key-1') }
    )

    const { payload, signer } = await verifier.verify(credential, { expectedIssuer: 'did:example:a' })
    expect(payload.iss).toBe('did:example:a')
    expect(signer).toEqual({
      method: 'did',
      alg: 'EdDSA',
      didUrl: 'did:example:a#key-1',
      publicJwk: keys['did:example:a'].publicJwk,
    })
  })

  test('accepts a credential whose iss is not disclosed, as there is no iss to bind the signer to', async () => {
    const { issuer, verifier, didSigner } = createDidIssuers()
    const credential = await issuer.issue(
      { iss: 'did:example:b', name: 'Ada' },
      { _sd: ['iss', 'name'] },
      { signer: didSigner('did:example:a#key-1') }
    )
    const presentation = await issuer.present(credential, { name: true })

    const { payload } = await verifier.verify(presentation)
    expect(payload).toEqual({ name: 'Ada' })
  })

  test('rejects a relative kid that was verified without the disclosed did iss it is relative to', async () => {
    const issuerKey = createTestKey()
    // A callback that resolves a key id it knows, without knowing which DID the key belongs to
    const verifyJws = createKeyResolvingVerifyJws((signer) =>
      signer.method === 'custom' && signer.kid === '#key-1' ? issuerKey.publicJwk : undefined
    )
    const issuer = new SdJwtInstance({ hasher: digest, saltGenerator: generateSalt, signJws: issuerKey.signJws })
    const verifier = new SdJwtInstance({ hasher: digest, verifyJws })

    const credential = await issuer.issue(
      { iss: 'did:example:a', name: 'Ada' },
      { _sd: ['iss'] },
      { signer: { method: 'custom', alg: 'EdDSA', kid: '#key-1' } }
    )

    await expect(verifier.verify(credential)).rejects.toEqual(validationIssue([], 'key_not_found', { kid: '#key-1' }))
  })

  test('accepts the jwk next to a kid of another DID when only jwk signers are allowed, as with an iss in the clear', async () => {
    const { keys, verifier } = createDidIssuers()
    const key = keys['did:example:a']
    // A custom signer, as a did signer can't sign a header that also identifies it by a jwk
    const issuer = new SdJwtInstance({ hasher: digest, saltGenerator: generateSalt, signJws: key.signJws })
    // The header identifies the signer by its jwk, and by a kid with the DID of another issuer
    const credential = await issuer.issue(
      { iss: 'did:example:b', name: 'Ada' },
      { _sd: ['iss'] },
      { signer: { method: 'custom', alg: 'EdDSA' }, header: { kid: 'did:example:a#key-1', jwk: key.publicJwk } }
    )

    // Only the jwk is accepted, so the kid is not what identifies the signer, as with an iss in the clear
    const { signer } = await verifier.verify(credential, { allowedIssuerSignerMethods: ['jwk'] })
    expect(signer).toEqual({ method: 'jwk', alg: 'EdDSA', publicJwk: keys['did:example:a'].publicJwk })
  })

  test('accepts a disclosed iss for a signer that is identified by its jwk', async () => {
    const key = createTestKey()
    const instance = new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: key.signJws,
      verifyJws: createKeyResolvingVerifyJws(),
    })
    const credential = await instance.issue(
      { iss: 'https://issuer.example', name: 'Ada' },
      { _sd: ['iss'] },
      { signer: key.signer }
    )

    const { payload } = await instance.verify(credential, { expectedIssuer: 'https://issuer.example' })
    expect(payload.iss).toBe('https://issuer.example')
  })
})

describe('binding the did signers of a General JSON SD-JWT to a disclosed iss', () => {
  const createGeneralInstance = () => {
    const { keys, signJws, verifyJws, didSigner } = createDidIssuers()
    const instance = new SdJwtGeneralJsonInstance<SdJwtPayload>({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws,
      verifyJws,
    })
    return { keys, instance, didSigner }
  }

  test('rejects a disclosed iss that is another DID than the DID of the kid of one signature', async () => {
    const { instance, didSigner } = createGeneralInstance()
    const credential = await instance.issue(
      { iss: 'did:example:b', name: 'Ada' },
      { _sd: ['iss'] },
      { signatures: [{ signer: didSigner('did:example:b#key-1') }, { signer: didSigner('did:example:a#key-1') }] }
    )

    await expect(instance.verify(credential, { expectedIssuer: 'did:example:b' })).rejects.toEqual(
      bindingIssue('did:example:b', 'did:example:a')
    )
  })

  test('accepts a disclosed iss that is the DID of the kid of every signature', async () => {
    const { keys, instance, didSigner } = createGeneralInstance()
    const credential = await instance.issue(
      { iss: 'did:example:a', name: 'Ada' },
      { _sd: ['iss'] },
      { signatures: [{ signer: didSigner('did:example:a#key-1') }, { signer: didSigner('did:example:a#key-2') }] }
    )

    const { payload, signers } = await instance.verify(credential, { expectedIssuer: 'did:example:a' })
    expect(payload.iss).toBe('did:example:a')
    expect(signers).toEqual([
      { method: 'did', alg: 'EdDSA', didUrl: 'did:example:a#key-1', publicJwk: keys['did:example:a'].publicJwk },
      { method: 'did', alg: 'EdDSA', didUrl: 'did:example:a#key-2', publicJwk: keys['did:example:a'].publicJwk },
    ])
  })
})
