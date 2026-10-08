import { hasher as digest, generateSalt } from '@owf/crypto'
import type { JwsSigner } from '@owf/jose'
import { describe, expect, test } from 'vitest'
import { SdJwtGeneralJsonInstance, SdJwtInstance, type SdJwtPayload } from '../index'
import { certificateChain } from './helpers/certificates'
import { validationIssue } from './helpers/issues'
import { createKeyResolvingVerifyJws, createTestKey } from './helpers/keys'

const X5C = certificateChain

/**
 * An issuer, and a verify callback that resolves the key of an x5c signer from its chain and of a jwk
 * signer from its jwk. It records every signer it is asked to verify for.
 */
const createIssuer = () => {
  const key = createTestKey()
  const askedFor: JwsSigner[] = []
  const resolveKey = createKeyResolvingVerifyJws((signer) =>
    signer.method === 'x5c' && signer.x5c[0] === X5C[0] ? key.publicJwk : undefined
  )
  const verifyJws: typeof resolveKey = (signer, context) => {
    askedFor.push(signer)
    return resolveKey(signer, context)
  }

  const instance = new SdJwtInstance({ hasher: digest, saltGenerator: generateSalt, signJws: key.signJws, verifyJws })
  const general = new SdJwtGeneralJsonInstance<SdJwtPayload>({
    hasher: digest,
    saltGenerator: generateSalt,
    signJws: key.signJws,
    verifyJws,
  })
  return { key, askedFor, instance, general }
}

describe('allowedIssuerSignerMethods', () => {
  test('rejects an issuer-signed JWT whose header identifies the signer by a method that is not allowed, before the callback is asked', async () => {
    const { key, askedFor, instance } = createIssuer()
    const credential = await instance.issue({ name: 'Ada' }, undefined, { signer: key.signer })

    const verification = instance.verify(credential, { allowedIssuerSignerMethods: ['x5c'] })
    await expect(verification).rejects.toEqual(validationIssue([], 'key_not_found'))
    expect(askedFor).toEqual([])
  })

  test('safeVerify reports a signer method that is not allowed as INVALID_JWT_SIGNATURE', async () => {
    const { key, instance } = createIssuer()
    const credential = await instance.issue({ name: 'Ada' }, undefined, { signer: key.signer })

    const result = await instance.safeVerify(credential, { allowedIssuerSignerMethods: ['x5c'] })
    expect(result.errors?.map((error) => error.code)).toEqual(['INVALID_JWT_SIGNATURE'])
  })

  test('verifies with the x5c signer the header identifies when x5c is allowed, and returns it', async () => {
    const { key, instance } = createIssuer()
    const credential = await instance.issue({ name: 'Ada' }, undefined, {
      signer: { method: 'x5c', alg: 'EdDSA', x5c: X5C },
    })

    const { signer } = await instance.verify(credential, { allowedIssuerSignerMethods: ['x5c'] })
    expect(signer).toEqual({ method: 'x5c', alg: 'EdDSA', x5c: X5C, publicJwk: key.publicJwk })
  })

  test('rejects a header that identifies the signer by a jwk and an x5c unless one of them is allowed', async () => {
    const { key, instance } = createIssuer()
    // A custom signer, as a jwk signer can't sign a header that also identifies it by an x5c
    const credential = await instance.issue({ name: 'Ada' }, undefined, {
      signer: { method: 'custom', alg: 'EdDSA' },
      header: { jwk: key.publicJwk, x5c: X5C },
    })

    await expect(instance.verify(credential)).rejects.toEqual(validationIssue([], 'key_not_found'))
    const { signer } = await instance.verify(credential, { allowedIssuerSignerMethods: ['x5c'] })
    expect(signer.method).toBe('x5c')
  })

  test('rejects a General JSON signature whose signer method is not allowed, before the callback is asked', async () => {
    const { key, askedFor, general } = createIssuer()
    const credential = await general.issue({ name: 'Ada' }, undefined, { signatures: [{ signer: key.signer }] })

    await expect(general.verify(credential, { allowedIssuerSignerMethods: ['x5c'] })).rejects.toEqual(
      validationIssue([], 'key_not_found')
    )
    expect(askedFor).toEqual([])
  })

  test('verifies a General JSON signature with the x5c signer its header identifies when x5c is allowed', async () => {
    const { key, general } = createIssuer()
    const credential = await general.issue({ name: 'Ada' }, undefined, {
      signatures: [{ signer: { method: 'x5c', alg: 'EdDSA', x5c: X5C } }],
    })

    const { signers } = await general.verify(credential, { allowedIssuerSignerMethods: ['x5c'] })
    expect(signers).toEqual([{ method: 'x5c', alg: 'EdDSA', x5c: X5C, publicJwk: key.publicJwk }])
  })
})
