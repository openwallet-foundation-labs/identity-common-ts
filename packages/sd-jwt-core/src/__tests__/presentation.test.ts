import { hasher as digest, generateSalt } from '@owf/crypto'
import { describe, expect, test } from 'vitest'
import { SdJwtInstance } from '../index'
import { createTestKey } from './helpers/keys'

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
  return { instance, issuer, holder }
}

describe('presenting a compact SD-JWT', () => {
  test('lists the keys of the claims of an SD-JWT, including the ones that are not disclosed', async () => {
    const { instance } = createInstance()
    const credential = await instance.issue(
      { given_name: 'Ada', address: { street: 'Main St', country: 'NL' } },
      { _sd: ['given_name'], address: { _sd: ['street'] } }
    )

    expect(await instance.keys(credential)).toEqual(['address', 'address.country', 'address.street', 'given_name'])
  })

  test('verifies with a verifyJws callback that config adds after the instance is created', async () => {
    const { instance, issuer } = createInstance()
    const credential = await instance.issue({ name: 'Ada' })
    const verifier = new SdJwtInstance({ hasher: digest })

    verifier.config({ verifyJws: issuer.verifyJws })
    const { payload } = await verifier.verify(credential)
    expect(payload).toEqual({ name: 'Ada' })
  })
})
