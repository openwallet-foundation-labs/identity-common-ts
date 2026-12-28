import { extractClientAttestationChallengeFromHeaders } from '../client-attestation/client-attestation-challenge'
import { extractDpopNonceFromHeaders, type RequestDpopOptions } from '../dpop/dpop'
import { shouldRetryAuthorizationServerRequestWithDpopNonce } from '../dpop/dpop-retry'
import { Oauth2ClientErrorResponseError } from '../error/Oauth2ClientErrorResponseError'
import { Oauth2ErrorCodes } from './z-oauth2-error'

/**
 * Retries an authorization server request after a `use_dpop_nonce` and after a `use_attestation_challenge`
 * error, each at most once, so at most three requests are sent.
 *
 * Servers can provide a DPoP nonce (RFC 9449 Section 8.2) and a Client Attestation challenge
 * (Attestation-Based Client Authentication draft 12 Section 6.2) in any response, so a retry uses the most
 * recent value of both, whichever error it is for.
 */
export async function authorizationServerRequestWithRetry<T>(options: {
  dpop?: RequestDpopOptions
  attestationChallenge?: string
  request: (options: { dpop?: RequestDpopOptions; attestationChallenge?: string }) => Promise<T>
}): Promise<T> {
  let { dpop, attestationChallenge } = options
  let canRetryDpopNonce = dpop !== undefined
  let canRetryAttestationChallenge = true

  while (true) {
    try {
      return await options.request({ dpop, attestationChallenge })
    } catch (error) {
      if (!(error instanceof Oauth2ClientErrorResponseError)) throw error

      const { errorResponse } = error
      const responseHeaders = error.response.headers
      const newAttestationChallenge = extractClientAttestationChallengeFromHeaders(responseHeaders)

      if (
        canRetryDpopNonce &&
        shouldRetryAuthorizationServerRequestWithDpopNonce({ errorResponse, responseHeaders }).retry
      ) {
        canRetryDpopNonce = false
      } else if (
        canRetryAttestationChallenge &&
        errorResponse.error === Oauth2ErrorCodes.UseAttestationChallenge &&
        newAttestationChallenge
      ) {
        canRetryAttestationChallenge = false
      } else {
        throw error
      }

      const newDpopNonce = extractDpopNonceFromHeaders(responseHeaders)
      if (dpop && newDpopNonce) dpop = { ...dpop, nonce: newDpopNonce }
      attestationChallenge = newAttestationChallenge ?? attestationChallenge
    }
  }
}
