import { hasher as digest, generateSalt } from '@owf/crypto'
import { zJwtHeader } from '@owf/jose'
import { SdJwtInstance } from '@sd-jwt/core'
import { describe, expect, test } from 'vitest'
import z from 'zod'
import { SdJwtVcInstance } from '..'
import { sdJwtIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'

const vct = 'https://credentials.example.com/identity_credential'
const issuer = createTestKey()

/** A header schema for a credential type, which requires a `kid` and allows any `typ`. */
const zKeyIdHeader = z.object({ ...zJwtHeader.shape, typ: z.string(), kid: z.string() }).loose()

const vcInstance = new SdJwtVcInstance({
  hasher: digest,
  saltGenerator: generateSalt,
  signJws: issuer.signJws,
  signAlg: 'EdDSA',
  verifyJws: issuer.verifyJws,
  headerSchema: zKeyIdHeader,
})

const coreInstance = new SdJwtInstance({
  hasher: digest,
  saltGenerator: generateSalt,
  signJws: issuer.signJws,
  signAlg: 'EdDSA',
})

const issueWithHeader = (header: { typ: string; kid?: string }) => coreInstance.issue({ vct }, undefined, { header })

describe('an SD-JWT VC instance with a narrower header schema', () => {
  test('verifies a credential whose header satisfies both its schema and that of an SD-JWT VC', async () => {
    const { header } = await vcInstance.verify(await issueWithHeader({ typ: 'dc+sd-jwt', kid: 'issuer-key-1' }))

    expect(header).toMatchObject({ typ: 'dc+sd-jwt', kid: 'issuer-key-1' })
  })

  test('rejects a credential whose header does not satisfy its schema', async () => {
    const credential = await issueWithHeader({ typ: 'dc+sd-jwt' })

    await expect(vcInstance.verify(credential)).rejects.toEqual(sdJwtIssue(['kid'], 'missing_value'))
  })

  test('still refuses to issue a credential without the typ of an SD-JWT VC', async () => {
    const issuing = vcInstance.issue({ vct }, undefined, { header: { typ: 'JWT', kid: 'issuer-key-1' } })

    await expect(issuing).rejects.toEqual(sdJwtIssue(['typ'], 'invalid_typ'))
  })
})
