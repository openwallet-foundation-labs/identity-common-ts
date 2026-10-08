import { hasher as digest, generateSalt } from '@owf/crypto'
import { describe, expect, test } from 'vitest'
import { SdJwtInstance } from '../index'
import { claimIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'

const createInstance = () => {
  const key = createTestKey()
  return new SdJwtInstance({
    hasher: digest,
    saltGenerator: generateSalt,
    signJws: key.signJws,
    signAlg: 'EdDSA',
    verifyJws: key.verifyJws,
  })
}

describe('the expected claims of the credential', () => {
  test('accepts a credential whose iss is one of the expected issuers', async () => {
    const instance = createInstance()
    const credential = await instance.issue({ iss: 'https://b.example' })

    const { payload } = await instance.verify(credential, {
      expectedIssuer: ['https://a.example', 'https://b.example'],
    })
    expect(payload.iss).toBe('https://b.example')
  })

  test('accepts a credential whose sub is one of the expected subjects', async () => {
    const instance = createInstance()
    const credential = await instance.issue({ sub: 'bob' })

    const { payload } = await instance.verify(credential, { expectedSubject: ['alice', 'bob'] })
    expect(payload.sub).toBe('bob')
  })

  test('accepts a credential when one of its audiences is the expected audience', async () => {
    const instance = createInstance()
    const credential = await instance.issue({ aud: ['https://a.example', 'https://b.example'] })

    const { payload } = await instance.verify(credential, { expectedAudience: 'https://b.example' })
    expect(payload.aud).toEqual(['https://a.example', 'https://b.example'])
  })

  test('compares the iss that is disclosed with the expected issuer', async () => {
    const instance = createInstance()
    const credential = await instance.issue({ iss: 'https://a.example', name: 'Ada' }, { _sd: ['iss'] })

    await expect(instance.verify(credential, { expectedIssuer: 'https://b.example' })).rejects.toEqual(
      claimIssue('iss', 'claim_value_mismatch')
    )
  })

  test('rejects a credential whose iss is not disclosed when an issuer is expected', async () => {
    const instance = createInstance()
    const credential = await instance.issue({ iss: 'https://a.example', name: 'Ada' }, { _sd: ['iss'] })
    const presentation = await instance.present(credential, {})

    await expect(instance.verify(presentation, { expectedIssuer: 'https://a.example' })).rejects.toEqual(
      claimIssue('iss', 'claim_missing')
    )
  })

  test('safeVerify reports a credential whose iss is not disclosed when an issuer is expected as INVALID_ISSUER', async () => {
    const instance = createInstance()
    const credential = await instance.issue({ iss: 'https://a.example', name: 'Ada' }, { _sd: ['iss'] })
    const presentation = await instance.present(credential, {})

    const result = await instance.safeVerify(presentation, { expectedIssuer: 'https://a.example' })
    expect(result.errors?.map((error) => error.code)).toEqual(['INVALID_ISSUER'])
  })
})
