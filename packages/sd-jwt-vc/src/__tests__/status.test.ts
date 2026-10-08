import { hasher as digest, generateSalt } from '@owf/crypto'
import { StatusList, StatusType } from '@owf/token-status-list'
import { SdJwtError } from '@sd-jwt/core'
import { describe, expect, test, vi } from 'vitest'
import { type SdJwtVcConfig, SdJwtVcInstance, type StatusValueChecker } from '..'
import { statusListIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'
import { signStatusList, statusListUri } from './helpers/status-list'

const vct = 'https://credentials.example.com/identity_credential'
const issuer = createTestKey()
const statusListIssuer = createTestKey()

// A list with two bits per status, so it can carry suspended credentials too
const statusListJwt = await signStatusList(
  statusListIssuer,
  new StatusList([StatusType.Valid, StatusType.Invalid, StatusType.Suspended, StatusType.Valid], 2)
)
const validIdx = 0
const revokedIdx = 1
const suspendedIdx = 2

const createInstance = (config: Partial<SdJwtVcConfig> = {}) =>
  new SdJwtVcInstance({
    hasher: digest,
    saltGenerator: generateSalt,
    signJws: issuer.signJws,
    signAlg: 'EdDSA',
    verifyJws: issuer.verifyJws,
    ...config,
    status: { verifyJws: statusListIssuer.verifyJws, fetchStatusList: async () => statusListJwt, ...config.status },
  })

const instance = createInstance()

const issueWithStatus = (idx: number) => instance.issue({ vct, status: { status_list: { uri: statusListUri, idx } } })

describe('the status of a credential', () => {
  test('a valid credential verifies, and its payload carries the status reference', async () => {
    const { payload } = await instance.verify(await issueWithStatus(validIdx))

    expect(payload.status).toEqual({ status_list: { uri: statusListUri, idx: validIdx } })
  })

  test('a suspended credential is rejected with the status it has', async () => {
    await expect(instance.verify(await issueWithStatus(suspendedIdx))).rejects.toEqual(
      statusListIssue([], 'status_not_valid', { idx: suspendedIdx, status: StatusType.Suspended })
    )
  })

  test('safeVerify reports a suspended credential as STATUS_INVALID', async () => {
    const result = await instance.safeVerify(await issueWithStatus(suspendedIdx))

    expect(result.errors).toEqual([
      expect.objectContaining({
        code: 'STATUS_INVALID',
        details: statusListIssue([], 'status_not_valid', { idx: suspendedIdx, status: StatusType.Suspended }),
      }),
    ])
  })

  test('a credential whose index is outside the status list is rejected', async () => {
    await expect(instance.verify(await issueWithStatus(100))).rejects.toEqual(statusListIssue([], 'index_out_of_range'))
  })

  test('safeVerify reports a credential whose index is outside the status list as STATUS_VERIFICATION_FAILED', async () => {
    const result = await instance.safeVerify(await issueWithStatus(100))

    expect(result.errors?.map((error) => error.code)).toEqual(['STATUS_VERIFICATION_FAILED'])
  })

  test('no status list is fetched for a credential without a status', async () => {
    const statusListFetcher = vi.fn(async () => statusListJwt)
    const verifier = createInstance({ status: { fetchStatusList: statusListFetcher } })

    await expect(verifier.verify(await instance.issue({ vct }))).resolves.toMatchObject({ payload: { vct } })
    expect(statusListFetcher).not.toHaveBeenCalled()
  })

  test('no status list is fetched for a credential whose status uses another mechanism', async () => {
    const statusListFetcher = vi.fn(async () => statusListJwt)
    const verifier = createInstance({ status: { fetchStatusList: statusListFetcher } })
    const credential = await instance.issue({ vct, status: { other_mechanism: { id: 'urn:example:status:1' } } })

    const { payload } = await verifier.verify(credential)

    expect(payload.status).toEqual({ other_mechanism: { id: 'urn:example:status:1' } })
    expect(statusListFetcher).not.toHaveBeenCalled()
  })

  test('no status list is fetched when status.disableValidation is set', async () => {
    const statusListFetcher = vi.fn(async () => statusListJwt)
    const verifier = createInstance({ status: { fetchStatusList: statusListFetcher } })

    await expect(
      verifier.verify(await issueWithStatus(revokedIdx), { status: { disableValidation: true } })
    ).resolves.toMatchObject({ payload: { vct } })
    expect(statusListFetcher).not.toHaveBeenCalled()
  })
})

describe('a custom status.checkStatusValue', () => {
  /** Accepts a suspended credential, as a verifier might for a check that tolerates suspension. */
  const acceptSuspended: StatusValueChecker = async (status, { uri, idx }) => {
    if (status !== StatusType.Valid && status !== StatusType.Suspended) {
      throw new SdJwtError('Credential is revoked', {
        details: { uri, idx, status },
        code: 'invalid_value',
        path: ['status'],
        verificationErrorCode: 'STATUS_INVALID',
      })
    }
  }

  test('decides that a suspended credential is accepted', async () => {
    const verifier = createInstance({ status: { checkStatusValue: acceptSuspended } })

    await expect(verifier.verify(await issueWithStatus(suspendedIdx))).resolves.toMatchObject({
      payload: { status: { status_list: { idx: suspendedIdx } } },
    })
  })

  test('decides that a revoked credential is rejected', async () => {
    const verifier = createInstance({ status: { checkStatusValue: acceptSuspended } })

    await expect(verifier.verify(await issueWithStatus(revokedIdx))).rejects.toMatchObject({
      code: 'STATUS_INVALID',
      details: { uri: statusListUri, idx: revokedIdx, status: StatusType.Invalid },
    })
  })

  test('an error without a code it throws is what verify rejects with', async () => {
    const thrown = new Error('Status service unavailable')
    const verifier = createInstance({
      status: {
        checkStatusValue: async () => {
          throw thrown
        },
      },
    })

    await expect(verifier.verify(await issueWithStatus(validIdx))).rejects.toBe(thrown)
  })

  test('safeVerify reports an error without a code it throws as STATUS_VERIFICATION_FAILED', async () => {
    const thrown = new Error('Status service unavailable')
    const verifier = createInstance({
      status: {
        checkStatusValue: async () => {
          throw thrown
        },
      },
    })

    const result = await verifier.safeVerify(await issueWithStatus(validIdx))

    expect(result.errors).toEqual([expect.objectContaining({ code: 'STATUS_VERIFICATION_FAILED', details: thrown })])
  })
})

describe('configuring the status verification after the instance is created', () => {
  test('config sets the status list fetcher and the status verifier', async () => {
    const verifier = new SdJwtVcInstance({ hasher: digest, verifyJws: issuer.verifyJws })
    verifier.config({ status: { fetchStatusList: async () => statusListJwt, verifyJws: statusListIssuer.verifyJws } })

    await expect(verifier.verify(await issueWithStatus(revokedIdx))).rejects.toEqual(
      statusListIssue([], 'status_not_valid', { idx: revokedIdx, status: StatusType.Invalid })
    )
  })
})
