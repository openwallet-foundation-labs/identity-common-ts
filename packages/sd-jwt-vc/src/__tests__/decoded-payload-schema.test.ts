import { hasher as digest, generateSalt, integrity } from '@owf/crypto'
import { StatusList, StatusType } from '@owf/token-status-list'
import { SdJwtInstance } from '@sd-jwt/core'
import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, describe, expect, test, vi } from 'vitest'
import z from 'zod'
import { type SdJwtVcConfig, SdJwtVcInstance, zSdJwtVcDecodedPayload } from '..'
import { sdJwtIssue, statusListIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'
import { signStatusList, statusListUri } from './helpers/status-list'

const vct = 'https://credentials.example.com/identity_credential'
const issuer = createTestKey()
const statusListIssuer = createTestKey()

// Index 0 is revoked, index 1 is valid
const statusListJwt = await signStatusList(statusListIssuer, new StatusList([1, 0], 1))

const baseConfig = {
  hasher: digest,
  saltGenerator: generateSalt,
  signJws: issuer.signJws,
  signAlg: 'EdDSA',
  verifyJws: issuer.verifyJws,
  status: { verifyJws: statusListIssuer.verifyJws },
} satisfies SdJwtVcConfig

/** Issues credentials with the default schema, so they carry whatever claims the test gives them. */
const issuerInstance = new SdJwtVcInstance(baseConfig)

/**
 * A schema for a credential type that does not describe `status` or `vct#integrity`. Like any
 * `z.object` that is not `.loose()`, it strips the claims it does not describe.
 */
const zStrippingClaims = z.object({ vct: z.string(), given_name: z.string() })

/** The schema the documentation recommends, which keeps the claims it does not describe. */
const zLooseClaims = z.object({ ...zSdJwtVcDecodedPayload.shape, vct: z.literal(vct), given_name: z.string() }).loose()

const issueWithStatus = (idx: number) =>
  issuerInstance.issue(
    { vct, given_name: 'Ada', status: { status_list: { uri: statusListUri, idx } } },
    { _sd: ['given_name'] }
  )

describe('status check with a decodedPayloadSchema that does not describe status', () => {
  const createVerifier = (config: Partial<SdJwtVcConfig> = {}) =>
    new SdJwtVcInstance({
      ...baseConfig,
      ...config,
      status: { ...baseConfig.status, ...config.status },
      decodedPayloadSchema: zStrippingClaims,
    })

  test('fetches the status list of the credential', async () => {
    const statusListFetcher = vi.fn(async () => statusListJwt)
    const verifier = createVerifier({ status: { fetchStatusList: statusListFetcher } })

    await verifier.verify(await issueWithStatus(1))

    expect(statusListFetcher).toHaveBeenCalledWith(statusListUri)
  })

  test('returns the claims as the decodedPayloadSchema returns them', async () => {
    const verifier = createVerifier({ status: { fetchStatusList: async () => statusListJwt } })

    const { payload } = await verifier.verify(await issueWithStatus(1))

    expect(payload).toEqual({ vct, given_name: 'Ada' })
  })
})

describe('SD-JWT VC claims that a decodedPayloadSchema does not describe', () => {
  // An issuer that does not follow the rules of an SD-JWT VC: it hides the status list reference in a
  // disclosure, where it is not validated as part of the payload as signed. The verifier refuses the
  // selectively disclosable part of `status` before it gets to validate the reference.
  const nonConformingIssuer = new SdJwtInstance({
    hasher: digest,
    saltGenerator: generateSalt,
    signJws: issuer.signJws,
    signAlg: 'EdDSA',
  })
  const issueWithInvalidStatusReference = () =>
    nonConformingIssuer.issue(
      { vct, given_name: 'Ada', status: { status_list: { uri: 42, idx: 0 } } },
      { status: { _sd: ['status_list'] } },
      { header: { typ: 'dc+sd-jwt' } }
    )

  const verifier = new SdJwtVcInstance({ ...baseConfig, decodedPayloadSchema: zStrippingClaims })

  test('are still checked, so a credential that hides an invalid status list reference in a disclosure is rejected', async () => {
    const verification = verifier.verify(await issueWithInvalidStatusReference())

    await expect(verification).rejects.toEqual(sdJwtIssue(['status'], 'not_allowed'))
    await expect(verification).rejects.toMatchObject({ code: 'INVALID_SD_JWT' })
  })

  test('safeVerify reports a credential whose status is not a status list reference as INVALID_SD_JWT', async () => {
    const result = await verifier.safeVerify(await issueWithInvalidStatusReference())

    expect(result.errors?.map((error) => error.code)).toEqual(['INVALID_SD_JWT'])
  })
})

describe('status check with the documented loose decodedPayloadSchema', () => {
  test('rejects a revoked credential', async () => {
    const verifier = new SdJwtVcInstance({
      ...baseConfig,
      status: { ...baseConfig.status, fetchStatusList: async () => statusListJwt },
      decodedPayloadSchema: zLooseClaims,
    })

    await expect(verifier.verify(await issueWithStatus(0))).rejects.toEqual(
      statusListIssue([], 'status_not_valid', { idx: 0, status: StatusType.Invalid })
    )
  })

  test('accepts a valid credential and returns its status', async () => {
    const verifier = new SdJwtVcInstance({
      ...baseConfig,
      status: { ...baseConfig.status, fetchStatusList: async () => statusListJwt },
      decodedPayloadSchema: zLooseClaims,
    })

    const { payload } = await verifier.verify(await issueWithStatus(1))

    expect(payload.status).toEqual({ status_list: { uri: statusListUri, idx: 1 } })
  })
})

describe('type metadata integrity with a decodedPayloadSchema that does not describe vct#integrity', () => {
  const genuineTypeMetadata = { vct, name: 'Identity Credential' }
  const tamperedTypeMetadata = { vct, name: 'Tampered Credential' }

  const server = setupServer(http.get(vct, () => HttpResponse.json(tamperedTypeMetadata)))
  beforeAll(() => server.listen({ onUnhandledFrame: 'error' }))
  afterEach(() => server.resetHandlers())
  afterAll(() => server.close())

  const issueWithIntegrity = () =>
    issuerInstance.issue(
      { vct, 'vct#integrity': integrity(JSON.stringify(genuineTypeMetadata)), given_name: 'Ada' },
      { _sd: ['given_name'] }
    )

  test('rejects type metadata that does not match vct#integrity', async () => {
    const verifier = new SdJwtVcInstance({
      ...baseConfig,
      loadTypeMetadataFormat: true,
      decodedPayloadSchema: zStrippingClaims,
    })

    await expect(verifier.verify(await issueWithIntegrity())).rejects.toEqual(
      sdJwtIssue(['typeMetadata'], 'integrity_mismatch', { uri: vct })
    )
  })

  test('safeVerify reports type metadata that does not match vct#integrity as VCT_VERIFICATION_FAILED', async () => {
    const verifier = new SdJwtVcInstance({
      ...baseConfig,
      loadTypeMetadataFormat: true,
      decodedPayloadSchema: zStrippingClaims,
    })

    const result = await verifier.safeVerify(await issueWithIntegrity())

    expect(result.errors?.map((error) => error.code)).toEqual(['VCT_VERIFICATION_FAILED'])
  })

  test('passes vct#integrity to the vctFetcher', async () => {
    const vctFetcher = vi.fn(async () => genuineTypeMetadata)
    const verifier = new SdJwtVcInstance({
      ...baseConfig,
      loadTypeMetadataFormat: true,
      vctFetcher,
      decodedPayloadSchema: zStrippingClaims,
    })

    const { typeMetadata } = await verifier.verify(await issueWithIntegrity())

    expect(vctFetcher).toHaveBeenCalledWith(vct, integrity(JSON.stringify(genuineTypeMetadata)))
    expect(typeMetadata?.mergedTypeMetadata).toEqual(genuineTypeMetadata)
  })
})
