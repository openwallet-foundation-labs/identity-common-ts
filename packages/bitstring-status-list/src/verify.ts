import {
  errorMessageWithCause,
  type FetchCallback,
  type FetchLimits,
  fetchFailedIssue,
  fetchWithLimits,
  IdentityCommonError,
  type OrPromise,
  VALIDATION_CODES,
  zUrl,
} from '@owf/identity-common'
import { z } from 'zod'
import { BITSTRING_STATUS_LIST_VALIDATION_CODES } from './bitstring-status-list-error'
import { zBitstringStatusListCredential, zBitstringStatusListEntry } from './schemas'
import {
  checkOptions,
  fail,
  parse,
  type ValidateBitstringStatusListEntryOptions,
  type ValidateBitstringStatusListEntryResult,
  validateBitstringStatusListEntry,
} from './validate'

/** What this package fetches, which a {@link FetchCallback} gets as the `type` of its third argument */
export type BitstringStatusListFetchType = 'statusListCredential'

/**
 * Section 4: the media types of a verifiable credential with a proof, such as `application/vc` and
 * `application/sd-jwt`, and those of VC-JOSE-COSE section 6.1, then any other. No more, as a browser sends a CORS
 * preflight request for an `Accept` header of more than 128 bytes (Fetch Standard, CORS-safelisted request-header).
 */
const STATUS_LIST_CREDENTIAL_ACCEPT =
  'application/vc, application/vc+jwt, application/vc+sd-jwt, application/sd-jwt, application/vc+cose, */*;q=0.1'

const C = BITSTRING_STATUS_LIST_VALIDATION_CODES

/** What a {@link VerifyBitstringStatusListCredentialCallback} gets */
export interface VerifyBitstringStatusListCredentialOptions {
  /**
   * The `statusListCredential` URL of the entry, which was fetched. The response comes from another URL when `fetch`
   * follows a redirect.
   */
  url: string
  /**
   * The body of the response, e.g. the JSON of a credential with an embedded proof, or the compact JWS of an enveloped
   * credential
   */
  body: Uint8Array
  /** The `Content-Type` of the response, when it has one */
  contentType?: string
}

/**
 * Verifies the status list credential in the response: its proofs (section 3.2 step 4), and whatever else the caller
 * requires, such as that it trusts the issuer. Throws if it does not verify, else returns the verified credential as
 * JSON, e.g. the payload of an enveloped credential.
 */
export type VerifyBitstringStatusListCredentialCallback = (
  options: VerifyBitstringStatusListCredentialOptions
) => OrPromise<object>

/** Options of {@link verifyBitstringStatusListEntry} */
export interface VerifyBitstringStatusListEntryOptions
  extends Omit<ValidateBitstringStatusListEntryOptions, 'statusListCredential'> {
  verifyStatusListCredential: VerifyBitstringStatusListCredentialCallback
  /**
   * Fetches the `statusListCredential` URL. Defaults to the global `fetch`, which fetches any URL and follows
   * redirects: for the credential of a holder you don't trust, pass one that fetches only `https` URLs and refuses
   * redirects (`redirect: 'error'`). A fetch that caches must return a new `Response` each time, e.g. a `clone()` of
   * the cached one. It gets `{ type: 'statusListCredential' }` as its third argument.
   */
  fetch?: FetchCallback<BitstringStatusListFetchType>
  /** The maximum size of the response, 10 MiB by default */
  fetchLimits?: FetchLimits<BitstringStatusListFetchType>
}

/** The result of {@link verifyBitstringStatusListEntry} */
export interface VerifyBitstringStatusListEntryResult extends ValidateBitstringStatusListEntryResult {
  /** The issuer of the status list credential, the `id` when it is an object */
  issuer: string
  /**
   * The `ttl` of the status list: the time in milliseconds after which it should be fetched again. A status list from a
   * cache is still checked against its `validUntil`.
   */
  ttl?: number
}

// VCDM 2.0 section 4.7: a URL, or an object with a URL as its id
const zIssuer = z.union([zUrl, z.looseObject({ id: zUrl })])

const zVerifiedStatusListCredential = zBitstringStatusListCredential.safeExtend({ issuer: zIssuer })

const STATUS_LIST_CREDENTIAL_PATH = ['credentialStatus', 'statusListCredential']

async function fetchStatusListCredential(
  url: string,
  { fetch, fetchLimits }: Pick<VerifyBitstringStatusListEntryOptions, 'fetch' | 'fetchLimits'>
): Promise<{ body: Uint8Array; contentType?: string }> {
  const request = { type: 'statusListCredential', url } as const

  let response: Response
  try {
    response = await fetchWithLimits(
      { fetch, fetchLimits },
      { ...request, init: { headers: { Accept: STATUS_LIST_CREDENTIAL_ACCEPT } } }
    )
  } catch (error) {
    const issue = error instanceof IdentityCommonError ? error.findIssue(VALIDATION_CODES.FETCH_FAILED) : undefined
    if (issue) fail({ ...issue, path: STATUS_LIST_CREDENTIAL_PATH }, error)
    throw error
  }

  if (!response.ok) {
    const message = `Could not fetch the status list credential, response status '${response.status}'`
    fail({ ...fetchFailedIssue(request, 'status', message, response.status), path: STATUS_LIST_CREDENTIAL_PATH })
  }

  return {
    body: new Uint8Array(await response.arrayBuffer()),
    contentType: response.headers.get('Content-Type') ?? undefined,
  }
}

/**
 * Verify the status of a credential with the Validate Algorithm of W3C Bitstring Status List v1.0 section 3.2: fetch
 * the status list credential from the `statusListCredential` URL of its `BitstringStatusListEntry`, have
 * `verifyStatusListCredential` verify it, and check it and read the status from it as
 * {@link validateBitstringStatusListEntry} does.
 *
 * Verifying the status list credential, deciding whether to trust its issuer, which may be another issuer than that of
 * the credential, and caching it are up to the caller: the callbacks can do them.
 *
 * @throws BitstringStatusListValidationError with the issues of the check that fails, those of
 *   {@link validateBitstringStatusListEntry} and:
 *   - `fetch_failed`, a STATUS_RETRIEVAL_ERROR, with its path at the `statusListCredential` URL of `credentialStatus`
 *   - `status_list_credential_not_verified`, a STATUS_VERIFICATION_ERROR, with the error of the callback as cause
 *   - a schema issue below `statusListCredential` for a credential without an `issuer` that is a URL or an object with
 *     a URL as `id`
 * @throws BitstringStatusListError before anything is fetched, for an option that is out of range, as
 *   {@link validateBitstringStatusListEntry} does.
 * @throws IdentityCommonError if `fetchLimits` sets a size that is not a number of 0 or more.
 */
export async function verifyBitstringStatusListEntry({
  credentialStatus,
  verifyStatusListCredential,
  fetch,
  fetchLimits,
  now,
  skewSeconds,
  minimumNumberOfEntries,
  maxDecompressedBytes,
}: VerifyBitstringStatusListEntryOptions): Promise<VerifyBitstringStatusListEntryResult> {
  checkOptions({ now, skewSeconds, minimumNumberOfEntries, maxDecompressedBytes })

  const { statusListCredential: url } = parse(zBitstringStatusListEntry, credentialStatus, 'credentialStatus')
  const { body, contentType } = await fetchStatusListCredential(url, { fetch, fetchLimits })

  let statusListCredential: unknown
  try {
    statusListCredential = await verifyStatusListCredential({ url, body, contentType })
  } catch (error) {
    fail(
      {
        code: C.STATUS_LIST_CREDENTIAL_NOT_VERIFIED,
        path: ['statusListCredential'],
        message: `The status list credential does not verify: ${errorMessageWithCause(error)}`,
      },
      error
    )
  }

  const { issuer, credentialSubject } = parse(
    zVerifiedStatusListCredential,
    statusListCredential,
    'statusListCredential'
  )

  // Without a `now`, validFrom and validUntil are checked at this time, after the fetch and the callback, which can take
  // a while
  const result = validateBitstringStatusListEntry({
    credentialStatus,
    statusListCredential,
    now,
    skewSeconds,
    minimumNumberOfEntries,
    maxDecompressedBytes,
  })

  return {
    ...result,
    issuer: typeof issuer === 'string' ? issuer : issuer.id,
    ...(credentialSubject.ttl !== undefined ? { ttl: credentialSubject.ttl } : {}),
  }
}
