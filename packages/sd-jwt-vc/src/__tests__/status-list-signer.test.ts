import { hasher as digest, generateSalt } from '@owf/crypto'
import { JoseError } from '@owf/jose'
import { StatusList, type StatusListError } from '@owf/token-status-list'
import { describe, expect, test, vi } from 'vitest'
import { type SdJwtVcConfig, SdJwtVcInstance } from '..'
import { statusListIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'
import { signStatusList, statusListUri } from './helpers/status-list'

const vct = 'https://credentials.example.com/identity_credential'
const issuer = createTestKey()
const statusListIssuer = createTestKey()

/**
 * A certificate chain. `@owf/jose` only checks that each entry is base64 encoded DER and leaves the
 * certificate to the verification callback, which these tests stub, so the chain holds the smallest
 * value that passes: base64 of an empty DER SEQUENCE.
 */
const x5c = ['MAA=']
const didKid = 'did:example:123#key-1'

const statusList = new StatusList([0, 1], 1)

const issuerInstance = new SdJwtVcInstance({
  hasher: digest,
  saltGenerator: generateSalt,
  signJws: issuer.signJws,
  signAlg: 'EdDSA',
})

const issueCredential = () => issuerInstance.issue({ vct, status: { status_list: { uri: statusListUri, idx: 0 } } })

/** A verifier that fetches `statusListJwt`, and verifies it with the key of the status list issuer. */
const createVerifier = (statusListJwt: string, config: Partial<SdJwtVcConfig> = {}) => {
  const verifyStatusJws = vi.fn(statusListIssuer.verifyJws)
  const verifier = new SdJwtVcInstance({
    hasher: digest,
    verifyJws: issuer.verifyJws,
    ...config,
    status: { verifyJws: verifyStatusJws, fetchStatusList: async () => statusListJwt, ...config.status },
  })
  return { verifier, verifyStatusJws }
}

const verificationError = async (verifier: SdJwtVcInstance) =>
  verifier.verify(await issueCredential()).catch((error: unknown) => error)

describe('a Status List Token whose header identifies the signer by both x5c and jwk', () => {
  const ambiguousStatusListJwt = signStatusList(statusListIssuer, statusList, {
    header: { x5c, jwk: statusListIssuer.publicJwk },
  })

  test('is rejected without being passed to status.verifyJws', async () => {
    const { verifier, verifyStatusJws } = createVerifier(await ambiguousStatusListJwt)

    const error = await verificationError(verifier)

    expect(error).toEqual(statusListIssue([], 'key_not_found'))
    expect((error as StatusListError).cause).toBeInstanceOf(JoseError)
    expect(verifyStatusJws).not.toHaveBeenCalled()
  })

  test('is verified against the x5c signer when allowedSignerMethods is x5c', async () => {
    const { verifier, verifyStatusJws } = createVerifier(await ambiguousStatusListJwt, {
      status: { allowedSignerMethods: ['x5c'] },
    })

    await expect(verifier.verify(await issueCredential())).resolves.toMatchObject({ payload: { vct } })
    expect(verifyStatusJws.mock.calls[0][0]).toEqual({ method: 'x5c', alg: 'EdDSA', x5c })
  })

  test('is verified against the x5c signer, which comes first, when allowMultipleSignerMethods is set', async () => {
    const { verifier, verifyStatusJws } = createVerifier(await ambiguousStatusListJwt, {
      status: { allowMultipleSignerMethods: true },
    })

    await expect(verifier.verify(await issueCredential())).resolves.toMatchObject({ payload: { vct } })
    expect(verifyStatusJws.mock.calls[0][0]).toEqual({ method: 'x5c', alg: 'EdDSA', x5c })
  })

  test('is verified against the configured signer, whatever the header identifies', async () => {
    const signer = { method: 'custom', alg: 'EdDSA', kid: 'status-list-key' } as const
    const { verifier, verifyStatusJws } = createVerifier(await ambiguousStatusListJwt, {
      status: { signer },
    })

    await expect(verifier.verify(await issueCredential())).resolves.toMatchObject({ payload: { vct } })
    expect(verifyStatusJws.mock.calls[0][0]).toEqual(signer)
  })
})

describe('a Status List Token signed with the key in its own jwk header', () => {
  const selfSignedStatusListJwt = signStatusList(statusListIssuer, statusList, {
    header: { jwk: statusListIssuer.publicJwk },
  })

  test('is passed to status.verifyJws as a jwk signer by default', async () => {
    const { verifier, verifyStatusJws } = createVerifier(await selfSignedStatusListJwt)

    await verifier.verify(await issueCredential())

    expect(verifyStatusJws.mock.calls[0][0]).toEqual({
      method: 'jwk',
      alg: 'EdDSA',
      publicJwk: statusListIssuer.publicJwk,
    })
  })

  test('is rejected when only x5c signers are allowed', async () => {
    const { verifier, verifyStatusJws } = createVerifier(await selfSignedStatusListJwt, {
      status: { allowedSignerMethods: ['x5c'] },
    })

    const error = await verificationError(verifier)

    expect(error).toEqual(statusListIssue([], 'key_not_found'))
    expect(verifyStatusJws).not.toHaveBeenCalled()
  })
})

describe('a Status List Token whose kid is a DID other than its iss', () => {
  // The token is issued by 'https://example.com', see signStatusList
  const mismatchingDidStatusListJwt = signStatusList(statusListIssuer, statusList, { header: { kid: didKid } })

  test('is rejected by default', async () => {
    const { verifier } = createVerifier(await mismatchingDidStatusListJwt)

    const error = await verificationError(verifier)

    expect(error).toEqual(
      statusListIssue(['kid'], 'claim_value_mismatch', { expected: ['https://example.com'], actual: 'did:example:123' })
    )
  })
})

describe('the algorithms of a Status List Token', () => {
  test('a token signed with an algorithm that is not allowed is rejected without being passed to status.verifyJws', async () => {
    const { verifier, verifyStatusJws } = createVerifier(await signStatusList(statusListIssuer, statusList), {
      status: { allowedAlgorithms: ['ES256'] },
    })

    const error = await verificationError(verifier)

    expect(error).toEqual(statusListIssue(['alg'], 'invalid_value', { allowed: ['ES256'] }))
    expect(verifyStatusJws).not.toHaveBeenCalled()
  })

  test('a token signed with an allowed algorithm is accepted', async () => {
    const { verifier } = createVerifier(await signStatusList(statusListIssuer, statusList), {
      status: { allowedAlgorithms: ['ES256', 'EdDSA'] },
    })

    await expect(verifier.verify(await issueCredential())).resolves.toMatchObject({ payload: { vct } })
  })
})

describe('the status list verification options', () => {
  test('do not narrow the signer of the credential', async () => {
    const { verifier } = createVerifier(await signStatusList(statusListIssuer, statusList, { header: { x5c } }), {
      status: { allowedSignerMethods: ['x5c'] },
    })
    const credentialSignedWithJwk = await issuerInstance.issue(
      { vct, status: { status_list: { uri: statusListUri, idx: 0 } } },
      undefined,
      { signer: issuer.signer }
    )

    const { signer } = await verifier.verify(credentialSignedWithJwk)

    expect(signer).toEqual({ ...issuer.signer, publicJwk: issuer.publicJwk })
  })

  test('safeVerify reports a token whose signer cannot be established as STATUS_VERIFICATION_FAILED', async () => {
    const { verifier } = createVerifier(
      await signStatusList(statusListIssuer, statusList, { header: { x5c, jwk: statusListIssuer.publicJwk } })
    )

    const result = await verifier.safeVerify(await issueCredential())

    expect(result.errors?.map((error) => error.code)).toEqual(['STATUS_VERIFICATION_FAILED'])
  })
})
