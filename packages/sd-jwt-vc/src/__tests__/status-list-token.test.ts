import { hasher as digest, generateSalt } from '@owf/crypto'
import { base64url } from '@owf/identity-common'
import { JoseError, signJwt } from '@owf/jose'
import { StatusList, type StatusListError } from '@owf/token-status-list'
import { describe, expect, test } from 'vitest'
import { SdJwtVcInstance } from '..'
import { statusListIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'
import { signStatusList, statusListUri } from './helpers/status-list'

const vct = 'https://credentials.example.com/identity_credential'
const issuer = createTestKey()
const statusListIssuer = createTestKey()
const otherKey = createTestKey()

// The time the credentials are verified at, in seconds
const currentDate = 1_800_000_000

/** The date of a NumericDate, as the context of a time issue has it */
const at = (seconds: number) => new Date(seconds * 1000)

const statusList = new StatusList([0, 1], 1)

const issuerInstance = new SdJwtVcInstance({
  hasher: digest,
  saltGenerator: generateSalt,
  signJws: issuer.signJws,
  signAlg: 'EdDSA',
})

const credential = await issuerInstance.issue({ vct, status: { status_list: { uri: statusListUri, idx: 0 } } })

/** A verifier that fetches `statusListJwt`, and verifies it with the key of the status list issuer. */
const createVerifier = (statusListJwt: string) =>
  new SdJwtVcInstance({
    hasher: digest,
    verifyJws: issuer.verifyJws,
    status: { verifyJws: statusListIssuer.verifyJws, fetchStatusList: async () => statusListJwt },
  })

/** Verifies the credential with a verifier that fetches `statusListJwt`, and returns what it threw. */
const verificationError = async (statusListJwt: string, options: { skewSeconds?: number } = {}) =>
  createVerifier(statusListJwt)
    .verify(credential, { currentDate, ...options })
    .catch((error: unknown) => error)

/** A Status List Token whose `status_list` claim is `statusListClaim`, signed by `key` with the `typ` given. */
const signStatusListClaim = async (
  key: ReturnType<typeof createTestKey>,
  statusListClaim: Record<string, unknown>,
  typ = 'statuslist+jwt'
) => {
  const { jwt } = await signJwt({
    header: { typ },
    payload: { iss: 'https://example.com', sub: statusListUri, iat: currentDate, status_list: statusListClaim },
    signer: { method: 'custom', alg: 'EdDSA' },
    signJwsCallback: key.signJws,
  })
  return jwt
}

describe('the signature of the Status List Token', () => {
  test('a token signed by another key is rejected with the signature error of @owf/jose as cause', async () => {
    const error = await verificationError(await signStatusList(otherKey, statusList, { payload: { iat: currentDate } }))

    expect(error).toEqual(statusListIssue([], 'invalid_signature'))
    expect((error as StatusListError).cause).toBeInstanceOf(JoseError)
  })

  test('safeVerify reports a token signed by another key as STATUS_VERIFICATION_FAILED', async () => {
    const verifier = createVerifier(await signStatusList(otherKey, statusList, { payload: { iat: currentDate } }))

    const result = await verifier.safeVerify(credential, { currentDate })

    expect(result.errors).toEqual([
      expect.objectContaining({
        code: 'STATUS_VERIFICATION_FAILED',
        details: statusListIssue([], 'invalid_signature'),
      }),
    ])
  })

  test('a token that is not signed by the status list issuer is rejected before its status list is decompressed', async () => {
    // 'AAAA' is not a compressed status list, so decompressing it fails
    const error = await verificationError(await signStatusListClaim(otherKey, { bits: 1, lst: 'AAAA' }))

    expect((error as StatusListError).issues.map(({ code, path }) => ({ code, path }))).toEqual([
      { code: 'invalid_signature', path: [] },
    ])
  })

  test('a token signed by the status list issuer whose status list cannot be decompressed is rejected', async () => {
    const error = await verificationError(await signStatusListClaim(statusListIssuer, { bits: 1, lst: 'AAAA' }))

    expect(error).toEqual(statusListIssue([], 'invalid_status_list'))
  })
})

describe('the type of the Status List Token', () => {
  test('a token whose typ is the full media type application/statuslist+jwt is accepted', async () => {
    // Signed with @owf/jose, as only statuslist+jwt is signed by @owf/token-status-list
    const statusListJwt = await signStatusListClaim(
      statusListIssuer,
      { bits: 1, lst: base64url.encode(statusList.compressStatusListToBytes()) },
      'application/statuslist+jwt'
    )

    await expect(createVerifier(statusListJwt).verify(credential, { currentDate })).resolves.toMatchObject({
      payload: { vct },
    })
  })
})

describe('the time claims of the Status List Token', () => {
  test('a token issued after the current date is rejected, as no clock skew is allowed by default', async () => {
    const error = await verificationError(
      await signStatusList(statusListIssuer, statusList, { payload: { iat: currentDate + 5 } })
    )

    expect(error).toEqual(
      statusListIssue(['iat'], 'not_yet_valid', {
        validFrom: at(currentDate + 5),
        now: at(currentDate),
        skewSeconds: 0,
      })
    )
  })

  test('a token issued within the clock skew of the credential verification is accepted', async () => {
    const statusListJwt = await signStatusList(statusListIssuer, statusList, { payload: { iat: currentDate + 5 } })

    await expect(
      createVerifier(statusListJwt).verify(credential, { currentDate, skewSeconds: 10 })
    ).resolves.toMatchObject({ payload: { vct } })
  })

  test('a token that is not valid before a later date is rejected', async () => {
    const error = await verificationError(
      await signStatusList(statusListIssuer, statusList, { payload: { iat: currentDate, nbf: currentDate + 60 } })
    )

    expect(error).toEqual(
      statusListIssue(['nbf'], 'not_yet_valid', {
        validFrom: at(currentDate + 60),
        now: at(currentDate),
        skewSeconds: 0,
      })
    )
  })

  test('a token is rejected at exactly its expiration time', async () => {
    const error = await verificationError(
      await signStatusList(statusListIssuer, statusList, { payload: { iat: currentDate - 60, exp: currentDate } })
    )

    expect(error).toEqual(
      statusListIssue(['exp'], 'expired', { expiredAt: at(currentDate), now: at(currentDate), skewSeconds: 0 })
    )
  })

  test('a token is accepted until its expiration time', async () => {
    const statusListJwt = await signStatusList(statusListIssuer, statusList, {
      payload: { iat: currentDate - 60, exp: currentDate + 1 },
    })

    await expect(createVerifier(statusListJwt).verify(credential, { currentDate })).resolves.toMatchObject({
      payload: { vct },
    })
  })

  test('safeVerify reports an expired token as STATUS_VERIFICATION_FAILED, not as an expired credential', async () => {
    const verifier = createVerifier(
      await signStatusList(statusListIssuer, statusList, { payload: { iat: currentDate - 60, exp: currentDate } })
    )

    const result = await verifier.safeVerify(credential, { currentDate })

    expect(result.errors?.map((error) => error.code)).toEqual(['STATUS_VERIFICATION_FAILED'])
  })
})
