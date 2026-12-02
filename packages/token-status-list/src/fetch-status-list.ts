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
import { StatusListError, StatusListValidationError } from './status-list-error'
import { StatusListMediaTypes } from './types'

/**
 * The default maximum size of a status list response. The largest list of Token Status List draft 16 Appendix B,
 * 100 million statuses of which half are revoked, compresses to 11.9 MB, about 15.1 MiB as a JWT.
 */
const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024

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
    throw new StatusListError(`At least one accepted format (cwt, jwt) needs to be provided`)
  }

  const request = { type: 'statusList', url: uri } as const
  const fetchFailed = (issues: FetchFailedIssue[], cause?: unknown) =>
    new StatusListValidationError(`Could not fetch either a JWT or CWT as status list from '${uri}'`, {
      issues,
      cause,
    })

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

  if (response.status > 399 || response.status <= 199) {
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
