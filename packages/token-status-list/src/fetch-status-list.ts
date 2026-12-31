import {
  bytesToString,
  type FetchCallback,
  type FetchFailedIssue,
  type FetchLimits,
  fetchFailedIssue,
  fetchWithLimits,
  IdentityCommonError,
  isMediaType,
  VALIDATION_CODES,
} from '@owf/identity-common'
import { StatusListError } from './status-list-error'
import { StatusListMediaTypes } from './types'

/**
 * The default maximum size of a status list response. The largest list of RFC 10100 Appendix B,
 * 100 million statuses of which half are revoked, compresses to 11.9 MB, about 15.1 MiB as a JWT.
 */
const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024

/**
 * Fetches a Status List Token from `uri`, as a JWT or CWT by the content type of the response.
 *
 * @throws StatusListError with a `fetch_failed` issue if the request fails, the response has no 2xx status or is larger than
 *   its limit, or its content type is not one of a Status List Token.
 */
export const fetchStatusList = async ({
  uri,
  customFetcher,
  fetchLimits,
  acceptedFormats = ['jwt', 'cwt'],
}: {
  uri: string
  /**
   * The formats to ask for, in order of preference. If none is supplied either can be returned.
   */
  acceptedFormats?: Array<'cwt' | 'jwt'>
  /** Defaults to the global `fetch`. It gets `{ type: 'statusList' }` as its third argument. */
  customFetcher?: FetchCallback<'statusList'>
  /**
   * The maximum size of the response, 16 MiB for a status list by default. A larger response is rejected, without
   * reading more of it than the maximum where the platform streams the body.
   */
  fetchLimits?: FetchLimits<'statusList'>
}): Promise<string | Uint8Array> => {
  if (acceptedFormats.length === 0) {
    throw new StatusListError('At least one accepted format (cwt, jwt) needs to be provided', {
      code: 'invalid_argument',
      context: { argument: 'acceptedFormats' },
    })
  }

  const request = { type: 'statusList', url: uri } as const
  const fetchFailed = (issues: FetchFailedIssue[], cause?: unknown) =>
    new StatusListError('Could not fetch either a JWT or CWT as status list', { issues, cause })

  let response: Response
  try {
    response = await fetchWithLimits(
      { fetch: customFetcher, fetchLimits },
      {
        ...request,
        defaultMaxResponseBytes: DEFAULT_MAX_RESPONSE_BYTES,
        accept: acceptedFormats.map((format) =>
          format === 'jwt' ? StatusListMediaTypes.StatusListJwt : StatusListMediaTypes.StatusListCwt
        ),
      }
    )
  } catch (error) {
    const issue = error instanceof IdentityCommonError ? error.findIssue(VALIDATION_CODES.FETCH_FAILED) : undefined
    if (issue) throw fetchFailed([issue], error)
    throw error
  }

  // RFC 10100 § 8.2: a response with a Status List Token has a 2xx status. `fetch` already followed any redirect.
  if (!response.ok) {
    const message = `Could not fetch status list, response status '${response.status}'`
    throw fetchFailed([fetchFailedIssue(request, 'status', message, response.status)])
  }

  const contentType = response.headers.get('Content-Type')
  if (isMediaType(contentType, StatusListMediaTypes.StatusListJwt)) {
    return bytesToString(new Uint8Array(await response.arrayBuffer()))
  } else if (isMediaType(contentType, StatusListMediaTypes.StatusListCwt)) {
    return new Uint8Array(await response.arrayBuffer())
  }

  const message = 'Content type was either not provided in the response or invalid.'
  throw fetchFailed([fetchFailedIssue(request, 'content_type', message)])
}
