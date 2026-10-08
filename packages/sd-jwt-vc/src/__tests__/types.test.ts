import { generateSalt, hasher } from '@owf/crypto'
import { SdJwtInstance } from '@sd-jwt/core'
import { describe, expect, expectTypeOf, test } from 'vitest'
import z from 'zod'
import { SdJwtVcInstance } from '../sd-jwt-vc-instance'
import { zSdJwtVcDecodedPayload } from '../z-sd-jwt-vc'
import { sdJwtIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'

const zPidClaims = z
  .object({
    ...zSdJwtVcDecodedPayload.shape,
    vct: z.literal('urn:eudi:pid:1'),
    given_name: z.string(),
  })
  .loose()

describe('SdJwtVcInstance types', () => {
  test('a decoded payload schema types, and validates, the claims', async () => {
    const { signJws, verifyJws, signer } = createTestKey()
    const pid = new SdJwtVcInstance({
      hasher,
      saltGenerator: generateSalt,
      signJws,
      verifyJws,
      decodedPayloadSchema: zPidClaims,
    })

    // A claim the decoded payload schema requires can be selectively disclosable
    const credential = await pid.issue(
      { vct: 'urn:eudi:pid:1', given_name: 'Ada', family_name: 'Lovelace' },
      { _sd: ['given_name', 'family_name'] },
      { signer }
    )
    const { payload, header } = await pid.verify(credential)

    expectTypeOf(payload.vct).toEqualTypeOf<'urn:eudi:pid:1'>()
    expectTypeOf(payload.given_name).toEqualTypeOf<string>()
    expectTypeOf(header.typ).toEqualTypeOf<string>()
    expect(payload).toMatchObject({ vct: 'urn:eudi:pid:1', given_name: 'Ada', family_name: 'Lovelace' })

    // A presentation that does not disclose it is not a valid PID
    const withoutGivenName = await pid.present(credential, { family_name: true })
    await expect(pid.verify(withoutGivenName)).rejects.toEqual(sdJwtIssue(['given_name'], 'missing_value'))
  })

  test('the payload as signed is still an SD-JWT VC payload, whatever the decoded payload schema', async () => {
    const { signJws, verifyJws } = createTestKey()
    const core = new SdJwtInstance({ hasher, saltGenerator: generateSalt, signJws, signAlg: 'EdDSA' })
    const pid = new SdJwtVcInstance({
      hasher,
      saltGenerator: generateSalt,
      verifyJws,
      decodedPayloadSchema: zPidClaims,
    })

    // The claims satisfy the decoded payload schema once disclosed, but `vct` is not in the clear
    const credential = await core.issue(
      { vct: 'urn:eudi:pid:1', given_name: 'Ada' },
      { _sd: ['vct'] },
      { header: { typ: 'dc+sd-jwt' } }
    )

    await expect(pid.verify(credential)).rejects.toEqual(sdJwtIssue(['vct'], 'missing_value'))
  })

  test('the default instance types vct and typ as string', async () => {
    const { signJws, verifyJws, signer } = createTestKey()
    const instance = new SdJwtVcInstance({ hasher, saltGenerator: generateSalt, signJws, verifyJws })

    const credential = await instance.issue({ vct: 'https://example.com/credential' }, undefined, { signer })
    const { payload, header, signer: verifiedSigner } = await instance.verify(credential)

    expectTypeOf(payload.vct).toEqualTypeOf<string>()
    expectTypeOf(header.typ).toEqualTypeOf<string>()
    expectTypeOf(verifiedSigner.publicJwk).not.toBeUndefined()

    expect(payload.vct).toBe('https://example.com/credential')
    expect(header.typ).toBe('dc+sd-jwt')
  })

  test('a decoded payload schema without vct is rejected', () => {
    const createInstance = () =>
      new SdJwtVcInstance({
        // @ts-expect-error the output of the decoded payload schema must be SD-JWT VC claims, with a vct
        decodedPayloadSchema: z.object({ given_name: z.string() }),
      })

    expectTypeOf(createInstance).toBeFunction()
  })
})
