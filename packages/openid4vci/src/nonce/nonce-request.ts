import { InvalidFetchResponseError } from '@openid4vc/oauth2'
import { createZodFetcher, type Fetch, type Openid4vcFetchType } from '@openid4vc/utils'
import { CommonMediaTypes, type FetchLimits, parseWithErrorHandling, ValidationError } from '@owf/identity-common'
import { Openid4vciError } from '../error/Openid4vciError'
import type { IssuerMetadataResult } from '../metadata/fetch-issuer-metadata'
import { type NonceResponse, zNonceResponse } from './z-nonce'

export interface RequestNonceOptions {
  issuerMetadata: IssuerMetadataResult

  /**
   * Custom fetch implementation to use
   */
  fetch?: Fetch

  /**
   * The maximum size of the nonce response, 10 MiB by default (see `FetchLimits` of `@owf/identity-common`)
   */
  fetchLimits?: FetchLimits<Openid4vcFetchType>
}

/**
 * Request a nonce from the `nonce_endpoint`
 *
 * @throws Openid4vciError - if no `nonce_endpoint` is configured in the issuer metadata
 * @throws InvalidFetchResponseError - if the nonce endpoint did not return a successful response
 * @throws ValidationError - if validating the nonce response failed
 */
export async function requestNonce(options: RequestNonceOptions): Promise<NonceResponse> {
  const fetchWithZod = createZodFetcher(options, 'nonceRequest')
  const nonceEndpoint = options.issuerMetadata.credentialIssuer.nonce_endpoint

  if (!nonceEndpoint) {
    throw new Openid4vciError(
      `Credential issuer '${options.issuerMetadata.credentialIssuer.credential_issuer}' does not have a nonce endpoint.`
    )
  }

  const { response, result } = await fetchWithZod(zNonceResponse, CommonMediaTypes.Json, nonceEndpoint, {
    method: 'POST',
  })

  if (!response.ok || !result) {
    throw new InvalidFetchResponseError(
      `Requesting nonce from '${nonceEndpoint}' resulted in an unsuccessful response with status '${response.status}'`,
      await response.clone().text(),
      response
    )
  }

  if (!result.success) {
    throw new ValidationError('Error parsing nonce response', { issues: result.issues })
  }

  return result.data
}

export interface CreateNonceResponseOptions {
  cNonce: string
  cNonceExpiresIn?: number

  /**
   * Additional payload to include in the nonce response.
   *
   * Will be applied after default params to allow extension so be cautious
   */
  additionalPayload?: Record<string, unknown>
}

export function createNonceResponse(options: CreateNonceResponseOptions) {
  return parseWithErrorHandling(zNonceResponse, {
    c_nonce: options.cNonce,
    c_nonce_expires_in: options.cNonceExpiresIn,
    ...options.additionalPayload,
  } satisfies NonceResponse)
}
