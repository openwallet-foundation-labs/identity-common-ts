import { IdentityCommonError } from '@owf/identity-common'
import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import {
  BitstringStatusList,
  BitstringStatusListError,
  BitstringStatusListValidationError,
  type BitstringStatusListValidationIssue,
  type VerifyBitstringStatusListCredentialCallback,
  type VerifyBitstringStatusListEntryOptions,
  verifyBitstringStatusListEntry,
} from '../index'

// W3C Bitstring Status List v1.0 Appendix A.1
const ENTRY = {
  id: 'https://example.com/credentials/status/3#94567',
  type: 'BitstringStatusListEntry',
  statusPurpose: 'revocation',
  statusListIndex: '94567',
  statusListCredential: 'https://example.com/credentials/status/3',
}

// Appendix A.2
const STATUS_LIST_CREDENTIAL = {
  '@context': ['https://www.w3.org/ns/credentials/v2', 'https://www.w3.org/ns/credentials/examples/v2'],
  id: 'https://example.com/credentials/status/3',
  type: ['VerifiableCredential', 'BitstringStatusListCredential'],
  issuer: 'did:example:12345',
  validFrom: '2021-04-05T14:27:40Z',
  credentialSubject: {
    id: 'https://example.com/status/3#list',
    type: 'BitstringStatusList',
    statusPurpose: 'revocation',
    encodedList: 'uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA',
  },
}

const STATUS_LIST_URL = ENTRY.statusListCredential
const URL_PATH = ['credentialStatus', 'statusListCredential']
const NOW = new Date('2026-01-01T00:00:00Z')

/** A fetch callback that responds with `body` */
function fetchResponding(
  body: BodyInit | null,
  init: ResponseInit = { headers: { 'Content-Type': 'application/vc' } }
) {
  return vi.fn(async (_input: string, _init: RequestInit, _context: { type: string }) => new Response(body, init))
}

/** A callback that takes a credential served as JSON as verified */
const parseJson = ({ body }: { body: Uint8Array }) => JSON.parse(new TextDecoder().decode(body))

function optionsFor(
  statusListCredential: unknown,
  options: Partial<VerifyBitstringStatusListEntryOptions> = {}
): VerifyBitstringStatusListEntryOptions {
  return {
    credentialStatus: ENTRY,
    fetch: fetchResponding(JSON.stringify(statusListCredential)),
    verifyStatusListCredential: parseJson,
    now: NOW,
    ...options,
  }
}

async function verificationError(options: VerifyBitstringStatusListEntryOptions) {
  const error = await verifyBitstringStatusListEntry(options).then(
    () => {
      throw new Error('Expected the verification to fail')
    },
    (error: unknown) => error
  )
  expect(error).toBeInstanceOf(BitstringStatusListValidationError)
  return error as BitstringStatusListValidationError
}

async function verificationIssues(options: VerifyBitstringStatusListEntryOptions) {
  return (await verificationError(options)).issues as BitstringStatusListValidationIssue[]
}

// Section 3.2 Validate Algorithm
describe('verifyBitstringStatusListEntry', () => {
  it('fetches the status list credential of Appendix A.2, has the callback verify it, and reads the status', async () => {
    const fetch = fetchResponding(JSON.stringify(STATUS_LIST_CREDENTIAL))
    const verifyStatusListCredential = vi.fn(parseJson)

    expect(
      await verifyBitstringStatusListEntry({ credentialStatus: ENTRY, fetch, verifyStatusListCredential, now: NOW })
    ).toEqual({ status: 0, purpose: 'revocation', valid: true, issuer: 'did:example:12345' })

    expect(fetch).toHaveBeenCalledOnce()
    const [input, init, context] = fetch.mock.calls[0]
    expect(input).toBe(STATUS_LIST_URL)
    expect(context).toEqual({ type: 'statusListCredential' })
    // Section 4: the media types of a verifiable credential with a proof, within the 128 bytes of an Accept header that
    // a browser sends without a CORS preflight request
    const accept = new Headers(init.headers).get('Accept')
    expect(accept).toBe(
      'application/vc, application/vc+jwt, application/vc+sd-jwt, application/sd-jwt, application/vc+cose, */*;q=0.1'
    )
    expect(accept?.length).toBeLessThanOrEqual(128)
    expect(verifyStatusListCredential).toHaveBeenCalledWith({
      url: STATUS_LIST_URL,
      body: new TextEncoder().encode(JSON.stringify(STATUS_LIST_CREDENTIAL)),
      contentType: 'application/vc',
    })
  })

  it('returns the id of an issuer object and the ttl of the list, with the status of a revoked credential', async () => {
    const statusList = BitstringStatusList.create()
    statusList.setStatus(94567, 1)
    const statusListCredential = {
      ...STATUS_LIST_CREDENTIAL,
      issuer: { id: 'did:example:12345', name: 'Example University' },
      credentialSubject: {
        ...STATUS_LIST_CREDENTIAL.credentialSubject,
        encodedList: statusList.toEncodedList(),
        ttl: 300_000,
      },
    }

    expect(await verifyBitstringStatusListEntry(optionsFor(statusListCredential))).toEqual({
      status: 1,
      purpose: 'revocation',
      valid: false,
      issuer: 'did:example:12345',
      ttl: 300_000,
    })
  })

  it('passes the body to the callback as it was served, e.g. an enveloped credential', async () => {
    const jwt = 'eyJhbGciOiJFUzI1NiIsInR5cCI6InZjK2p3dCJ9.e30.c2ln'
    const verifyStatusListCredential = vi.fn(() => STATUS_LIST_CREDENTIAL)

    await verifyBitstringStatusListEntry(
      optionsFor(undefined, {
        fetch: fetchResponding(jwt, { headers: { 'Content-Type': 'application/vc+jwt' } }),
        verifyStatusListCredential,
      })
    )

    expect(verifyStatusListCredential).toHaveBeenCalledWith({
      url: STATUS_LIST_URL,
      body: new TextEncoder().encode(jwt),
      contentType: 'application/vc+jwt',
    })
  })

  // Section 2.1: the message of a status of more than 1 bit, from the statusMessage of the entry
  it('returns the message of a status for the purpose message', async () => {
    const statusList = BitstringStatusList.create({ statusSize: 2 })
    statusList.setStatus(94567, 0b10)
    const credentialStatus = {
      ...ENTRY,
      statusPurpose: 'message',
      statusSize: 2,
      statusMessage: [
        { status: '0x0', message: 'pending_review' },
        { status: '0x1', message: 'accepted' },
        { status: '0x2', message: 'rejected' },
        { status: '0x3', message: 'undefined' },
      ],
    }
    const statusListCredential = {
      ...STATUS_LIST_CREDENTIAL,
      credentialSubject: {
        ...STATUS_LIST_CREDENTIAL.credentialSubject,
        statusPurpose: 'message',
        encodedList: statusList.toEncodedList(),
      },
    }

    expect(await verifyBitstringStatusListEntry(optionsFor(statusListCredential, { credentialStatus }))).toEqual({
      status: 2,
      purpose: 'message',
      valid: false,
      message: 'rejected',
      issuer: 'did:example:12345',
    })
  })

  it('accepts a callback that returns the credential without a promise', async () => {
    await expect(
      verifyBitstringStatusListEntry(
        optionsFor(undefined, { verifyStatusListCredential: () => STATUS_LIST_CREDENTIAL })
      )
    ).resolves.toMatchObject({ status: 0, valid: true })
  })

  describe('with the global fetch', () => {
    const server = setupServer()
    beforeAll(() => server.listen())
    afterEach(() => server.resetHandlers())
    afterAll(() => server.close())

    it('fetches the statusListCredential URL', async () => {
      server.use(
        http.get(STATUS_LIST_URL, () =>
          HttpResponse.json(STATUS_LIST_CREDENTIAL, { headers: { 'Content-Type': 'application/vc' } })
        )
      )

      expect(
        await verifyBitstringStatusListEntry({
          credentialStatus: ENTRY,
          verifyStatusListCredential: parseJson,
          now: NOW,
        })
      ).toEqual({ status: 0, purpose: 'revocation', valid: true, issuer: 'did:example:12345' })
    })
  })

  // Section 3.2 step 4: if the dereference fails, raise a STATUS_RETRIEVAL_ERROR
  describe('raises a STATUS_RETRIEVAL_ERROR', () => {
    it('for a request that fails', async () => {
      const cause = new TypeError('fetch failed')
      const verifyStatusListCredential = vi.fn(parseJson)
      const error = await verificationError(
        optionsFor(undefined, { fetch: vi.fn().mockRejectedValue(cause), verifyStatusListCredential })
      )

      expect(error.issues).toEqual([
        {
          severity: 'error',
          code: 'fetch_failed',
          path: URL_PATH,
          message: 'fetch failed',
          context: { type: 'statusListCredential', url: STATUS_LIST_URL, failure: 'request' },
        },
      ])
      expect(error.cause).toBeDefined()
      expect(verifyStatusListCredential).not.toHaveBeenCalled()
    })

    it('for an error status', async () => {
      expect(
        await verificationIssues(optionsFor(undefined, { fetch: fetchResponding('Not Found', { status: 404 }) }))
      ).toEqual([
        {
          severity: 'error',
          code: 'fetch_failed',
          path: URL_PATH,
          message: "Could not fetch the status list credential, response status '404'",
          context: { type: 'statusListCredential', url: STATUS_LIST_URL, failure: 'status', status: 404 },
        },
      ])
    })

    it('for a response larger than the limit', async () => {
      expect(
        await verificationIssues(optionsFor(STATUS_LIST_CREDENTIAL, { fetchLimits: { maxResponseBytes: 100 } }))
      ).toMatchObject([
        {
          code: 'fetch_failed',
          path: URL_PATH,
          context: { type: 'statusListCredential', url: STATUS_LIST_URL, failure: 'too_large' },
        },
      ])
      // The limit can be set for the type
      await expect(
        verifyBitstringStatusListEntry(
          optionsFor(STATUS_LIST_CREDENTIAL, {
            fetchLimits: { maxResponseBytes: 100, maxResponseBytesByType: { statusListCredential: 1000 } },
          })
        )
      ).resolves.toMatchObject({ valid: true })
    })
  })

  it('passes on the error of fetchLimits with a size out of range, before it fetches', async () => {
    const fetch = fetchResponding(JSON.stringify(STATUS_LIST_CREDENTIAL))

    await expect(
      verifyBitstringStatusListEntry(optionsFor(undefined, { fetch, fetchLimits: { maxResponseBytes: -1 } }))
    ).rejects.toThrow(
      new IdentityCommonError(
        'The maximum size of a statusListCredential response must be a number of 0 or more, but is -1',
        { code: 'invalid_argument', context: { argument: 'fetchLimits' } }
      )
    )
    expect(fetch).not.toHaveBeenCalled()
  })

  // Section 3.2 step 4: if any of the proof verifications fail, raise a STATUS_VERIFICATION_ERROR
  it('raises a STATUS_VERIFICATION_ERROR when the callback does not verify the status list credential', async () => {
    const cause = new Error('The signature is invalid')
    const error = await verificationError(
      optionsFor(STATUS_LIST_CREDENTIAL, { verifyStatusListCredential: vi.fn().mockRejectedValue(cause) })
    )

    expect(error.issues).toEqual([
      {
        severity: 'error',
        code: 'status_list_credential_not_verified',
        path: ['statusListCredential'],
        message: 'The status list credential does not verify: The signature is invalid',
      },
    ])
    expect(error.cause).toBe(cause)

    const thrown = await verificationError(
      optionsFor(STATUS_LIST_CREDENTIAL, {
        verifyStatusListCredential: () => {
          throw new Error('The issuer is not trusted')
        },
      })
    )
    expect(thrown.issues).toMatchObject([{ code: 'status_list_credential_not_verified' }])
  })

  it('does not fetch for a malformed entry', async () => {
    const fetch = fetchResponding(JSON.stringify(STATUS_LIST_CREDENTIAL))
    const { statusListCredential: _, ...credentialStatus } = ENTRY

    expect(await verificationIssues(optionsFor(undefined, { credentialStatus, fetch }))).toMatchObject([
      { code: 'missing_value', path: URL_PATH },
    ])
    expect(fetch).not.toHaveBeenCalled()
  })

  describe('rejects a verified credential that is malformed', () => {
    it.each([
      ['without an issuer', { issuer: undefined }, 'missing_value', ['statusListCredential', 'issuer']],
      [
        'with an issuer that is not a URL',
        { issuer: 'Example University' },
        'invalid_format',
        ['statusListCredential', 'issuer'],
      ],
      [
        'with an issuer without an id',
        { issuer: { name: 'Example University' } },
        'invalid_value',
        ['statusListCredential', 'issuer'],
      ],
      [
        'with an issuer with an id that is not a URL',
        { issuer: { id: 'Example University' } },
        'invalid_format',
        ['statusListCredential', 'issuer', 'id'],
      ],
      [
        'with a malformed validFrom',
        { validFrom: '2021-04-05' },
        'invalid_format',
        ['statusListCredential', 'validFrom'],
      ],
      [
        'that is not a status list credential',
        { type: ['VerifiableCredential'] },
        'invalid_value',
        ['statusListCredential', 'type'],
      ],
    ])('%s', async (_, members, code, path) => {
      expect(await verificationIssues(optionsFor({ ...STATUS_LIST_CREDENTIAL, ...members }))).toMatchObject([
        { code, path },
      ])
    })

    // The type of the callback rules this out, but not for a caller in JavaScript
    it('that the callback returned as nothing', async () => {
      const verifyStatusListCredential = (() => undefined) as unknown as VerifyBitstringStatusListCredentialCallback
      expect(await verificationIssues(optionsFor(undefined, { verifyStatusListCredential }))).toMatchObject([
        { code: 'missing_value', path: ['statusListCredential'] },
      ])
    })
  })

  // Section 2.2: validFrom and validUntil are the earliest and the latest point in time at which the status list is valid
  describe('checks the validity period of the status list', () => {
    const at = (offsetSeconds: number) => new Date(NOW.getTime() + offsetSeconds * 1000).toISOString()

    afterEach(() => {
      vi.useRealTimers()
    })

    it('rejects a list that is not valid yet', async () => {
      expect(await verificationIssues(optionsFor({ ...STATUS_LIST_CREDENTIAL, validFrom: at(31) }))).toEqual([
        {
          severity: 'error',
          code: 'not_yet_valid',
          path: ['statusListCredential', 'validFrom'],
          message: `The status list credential is not valid before ${at(31)}`,
          context: { validFrom: new Date(at(31)) },
        },
      ])
    })

    it('rejects a list that is no longer valid, with skewSeconds of clock skew', async () => {
      const statusListCredential = { ...STATUS_LIST_CREDENTIAL, validUntil: at(-300) }
      expect(await verificationIssues(optionsFor(statusListCredential))).toMatchObject([
        { code: 'expired', path: ['statusListCredential', 'validUntil'], context: { expiredAt: new Date(at(-300)) } },
      ])
      await expect(
        verifyBitstringStatusListEntry(optionsFor(statusListCredential, { skewSeconds: 300 }))
      ).resolves.toMatchObject({ valid: true })
    })

    it('accepts a list valid at the given time', async () => {
      const statusListCredential = { ...STATUS_LIST_CREDENTIAL, validUntil: '2022-04-05T14:27:40Z' }
      expect(await verificationIssues(optionsFor(statusListCredential))).toMatchObject([{ code: 'expired' }])
      await expect(
        verifyBitstringStatusListEntry(optionsFor(statusListCredential, { now: new Date('2022-01-01T00:00:00Z') }))
      ).resolves.toMatchObject({ valid: true })
    })

    it('checks it after the fetch and the callback without a now, as they can take a while', async () => {
      vi.useFakeTimers({ now: NOW, toFake: ['Date'] })
      const verifyStatusListCredential = (options: { body: Uint8Array }) => {
        vi.setSystemTime(new Date(at(120)))
        return parseJson(options)
      }

      expect(
        await verificationIssues(
          optionsFor({ ...STATUS_LIST_CREDENTIAL, validUntil: at(60) }, { now: undefined, verifyStatusListCredential })
        )
      ).toMatchObject([{ code: 'expired' }])
    })
  })

  it('runs the checks of validateBitstringStatusListEntry on the verified credential', async () => {
    expect(
      await verificationIssues(
        optionsFor(STATUS_LIST_CREDENTIAL, { credentialStatus: { ...ENTRY, statusPurpose: 'suspension' } })
      )
    ).toMatchObject([{ code: 'status_purpose_mismatch', path: ['credentialStatus', 'statusPurpose'] }])
    expect(
      await verificationIssues(optionsFor(STATUS_LIST_CREDENTIAL, { minimumNumberOfEntries: 262_144 }))
    ).toMatchObject([{ code: 'status_list_too_short' }])
    // The list of Appendix A.2 expands to 16 KB
    expect(
      await verificationIssues(optionsFor(STATUS_LIST_CREDENTIAL, { maxDecompressedBytes: 16 * 1024 - 1 }))
    ).toMatchObject([
      {
        code: 'invalid_encoded_list',
        path: ['statusListCredential', 'credentialSubject', 'encodedList'],
        message: 'The bitstring is larger than the maximum of 16383 bytes',
      },
    ])
  })

  it.each([
    [{ now: new Date('not a date') }, 'now must be a valid date'],
    [{ skewSeconds: -1 }, 'skewSeconds must be a finite number of 0 or more, but is -1'],
    [{ skewSeconds: Number.NaN }, 'skewSeconds must be a finite number of 0 or more, but is NaN'],
    [{ skewSeconds: Number.POSITIVE_INFINITY }, 'skewSeconds must be a finite number of 0 or more, but is Infinity'],
    [{ minimumNumberOfEntries: 'abc' }, 'minimumNumberOfEntries must be a number of 0 or more, but is abc'],
    [{ maxDecompressedBytes: -1 }, 'maxDecompressedBytes must be a number of 0 or more, but is -1'],
  ])('rejects the option %j before it fetches', async (options, message) => {
    const fetch = fetchResponding(JSON.stringify(STATUS_LIST_CREDENTIAL))

    await expect(
      verifyBitstringStatusListEntry(
        optionsFor(undefined, { fetch, ...(options as Partial<VerifyBitstringStatusListEntryOptions>) })
      )
    ).rejects.toThrow(new BitstringStatusListError(message))
    expect(fetch).not.toHaveBeenCalled()
  })
})
