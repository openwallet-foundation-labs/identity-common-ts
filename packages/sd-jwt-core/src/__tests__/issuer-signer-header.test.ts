import { hasher as digest, generateSalt } from '@owf/crypto'
import { base64urlDecodeJson } from '@owf/identity-common'
import type { JwsSigner } from '@owf/jose'
import { describe, expect, test } from 'vitest'
import { SdJwtGeneralJsonInstance, SdJwtInstance, type SdJwtPayload } from '../index'
import { certificateChain } from './helpers/certificates'
import { validationIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'

const key = createTestKey()

const createInstance = () =>
  new SdJwtInstance({ hasher: digest, saltGenerator: generateSalt, signJws: key.signJws, signAlg: 'EdDSA' })

/** The header of the issuer-signed JWT that `issue` produces for a signer. */
const issuedHeader = async (signer?: JwsSigner, header?: Record<string, unknown>) => {
  const credential = await createInstance().issue({ name: 'Ada' }, undefined, { signer, header })
  return base64urlDecodeJson(credential.split('.')[0])
}

describe('the header parameters issue adds for the signer of the issuer-signed JWT', () => {
  test('adds the kid of a custom signer', async () => {
    expect(await issuedHeader({ method: 'custom', alg: 'EdDSA', kid: 'issuer-key-1' })).toEqual({
      alg: 'EdDSA',
      kid: 'issuer-key-1',
    })
  })

  test('adds only the alg of a custom signer without a kid', async () => {
    expect(await issuedHeader({ method: 'custom', alg: 'EdDSA' })).toEqual({ alg: 'EdDSA' })
  })

  test('adds only the alg of the custom signer that signAlg stands for', async () => {
    expect(await issuedHeader()).toEqual({ alg: 'EdDSA' })
  })

  test('adds the DID URL of a did signer as kid', async () => {
    expect(await issuedHeader({ method: 'did', alg: 'EdDSA', didUrl: 'did:example:issuer#key-1' })).toEqual({
      alg: 'EdDSA',
      kid: 'did:example:issuer#key-1',
    })
  })

  test('adds the certificate chain of an x5c signer, and not its kid', async () => {
    expect(await issuedHeader({ method: 'x5c', alg: 'EdDSA', x5c: certificateChain, kid: 'k' })).toEqual({
      alg: 'EdDSA',
      x5c: certificateChain,
    })
  })

  test('adds the jwk of a jwk signer, and not its kid', async () => {
    expect(await issuedHeader({ ...key.signer, kid: 'k' })).toEqual({ alg: 'EdDSA', jwk: key.publicJwk })
  })

  test('adds the kid and the trust chain of a federation signer', async () => {
    expect(
      await issuedHeader({
        method: 'federation',
        alg: 'EdDSA',
        kid: 'federation-key-1',
        trustChain: ['entity-statement', 'trust-anchor-statement'],
      })
    ).toEqual({ alg: 'EdDSA', kid: 'federation-key-1', trust_chain: ['entity-statement', 'trust-anchor-statement'] })
  })

  test('rejects a header option that identifies another signer', async () => {
    await expect(
      issuedHeader({ method: 'did', alg: 'EdDSA', didUrl: 'did:example:issuer#key-1' }, { kid: 'other-key' })
    ).rejects.toEqual(validationIssue(['kid'], 'invalid_argument', { argument: 'signer' }))
  })
})

describe('the header parameters General JSON issue adds for each signer', () => {
  test('adds the kid of a custom signer, and the DID URL of a did signer, to their own protected header', async () => {
    const instance = new SdJwtGeneralJsonInstance<SdJwtPayload>({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: key.signJws,
    })

    const credential = await instance.issue({ name: 'Ada' }, undefined, {
      signatures: [
        { signer: { method: 'custom', alg: 'EdDSA', kid: 'issuer-key-1' } },
        { signer: { method: 'did', alg: 'EdDSA', didUrl: 'did:example:issuer#key-2' } },
      ],
    })

    expect(credential.signatures.map(({ protected: header }) => base64urlDecodeJson(header))).toEqual([
      { alg: 'EdDSA', kid: 'issuer-key-1' },
      { alg: 'EdDSA', kid: 'did:example:issuer#key-2' },
    ])
  })
})
