import { hasher as digest, generateSalt } from '@owf/crypto'
import { StatusList, StatusType } from '@owf/token-status-list'
import { describe, expect, test } from 'vitest'
import { type SdJwtVcConfig, SdJwtVcInstance, type TypeMetadataFormat } from '..'
import { sdJwtIssue, statusListIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'
import { signStatusList, statusListUri } from './helpers/status-list'

const vct = 'https://credentials.example.com/identity_credential'
const issuer = createTestKey()
const statusListIssuer = createTestKey()
const typeMetadata: TypeMetadataFormat = { vct, name: 'Identity Credential' }

// Index 0 is valid, index 1 is revoked
const statusListJwt = await signStatusList(statusListIssuer, new StatusList([0, 1], 1))

const createInstance = (config: Partial<SdJwtVcConfig> = {}) =>
  new SdJwtVcInstance({
    hasher: digest,
    saltGenerator: generateSalt,
    signJws: issuer.signJws,
    signAlg: 'EdDSA',
    verifyJws: issuer.verifyJws,
    status: { verifyJws: statusListIssuer.verifyJws, fetchStatusList: async () => statusListJwt },
    loadTypeMetadataFormat: true,
    vctFetcher: async () => typeMetadata,
    ...config,
  })

const instance = createInstance()

const issueWithStatus = (idx: number) => instance.issue({ vct, status: { status_list: { uri: statusListUri, idx } } })

describe('safeVerify of an SD-JWT VC', () => {
  test('returns the verified credential with its type metadata', async () => {
    const result = await instance.safeVerify(await issueWithStatus(0))

    expect(result.success).toBe(true)
    expect(result.data?.payload).toMatchObject({ vct, status: { status_list: { uri: statusListUri, idx: 0 } } })
    expect(result.data?.typeMetadata?.mergedTypeMetadata).toEqual(typeMetadata)
  })

  test('reports a revoked credential whose type metadata cannot be resolved with both errors', async () => {
    const notFound = new Error('Type metadata not found')
    const verifier = createInstance({
      vctFetcher: async () => {
        throw notFound
      },
    })

    const result = await verifier.safeVerify(await issueWithStatus(1))

    expect(result.errors?.map(({ code, details }) => ({ code, details }))).toEqual([
      {
        code: 'STATUS_INVALID',
        details: statusListIssue([], 'status_not_valid', { idx: 1, status: StatusType.Invalid }),
      },
      { code: 'VCT_VERIFICATION_FAILED', details: notFound },
    ])
  })

  test('reports type metadata that is not a type metadata document as VCT_VERIFICATION_FAILED', async () => {
    const verifier = createInstance({ vctFetcher: async () => ({ name: 'No vct' }) as unknown as TypeMetadataFormat })

    const result = await verifier.safeVerify(await issueWithStatus(0))

    expect(result.errors).toEqual([
      expect.objectContaining({
        code: 'VCT_VERIFICATION_FAILED',
        details: sdJwtIssue(['typeMetadata', 'vct'], 'missing_value'),
      }),
    ])
  })
})
