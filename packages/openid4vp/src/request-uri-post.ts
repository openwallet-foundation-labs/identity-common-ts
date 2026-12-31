import { Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { zStringToJson } from '@openid4vc/utils'
import { parseWithSchema, zNonEmptyString } from '@owf/identity-common'
import { z } from 'zod'
import type { WalletVerificationOptions } from './authorization-request/validate-authorization-request'
import { isJarmResponseMode } from './jarm/jarm-response-mode'
import type { ClientMetadata } from './models/z-client-metadata'
import { type WalletMetadata, zWalletMetadata } from './models/z-wallet-metadata'

// OpenID4VP 1.0 Section 5.10: unrecognized parameters MUST be ignored
const zRequestUriPostRequest = z.object({
  wallet_metadata: zStringToJson.pipe(zWalletMetadata).optional(),
  wallet_nonce: zNonEmptyString.optional(),
})

export interface ParseRequestUriPostRequestOptions {
  /**
   * The POST request to the `request_uri` as a JSON object. Your server should decode the
   * `application/x-www-form-urlencoded` body into an object (e.g. using `express.urlencoded()` in express)
   */
  requestUriPostRequest: Record<string, unknown>
}

/**
 * Parse the POST request a wallet sends to the `request_uri` if `request_uri_method` is `post` (OpenID4VP 1.0
 * Section 5.10). Pass the result as `wallet` to `createOpenid4vpAuthorizationRequest`.
 *
 * @throws {Oauth2ServerErrorResponseError} if the request is invalid
 */
export function parseRequestUriPostRequest(options: ParseRequestUriPostRequestOptions): WalletVerificationOptions {
  const parsed = parseWithSchema(zRequestUriPostRequest, options.requestUriPostRequest)
  if (!parsed.success) {
    throw Oauth2ServerErrorResponseError.fromValidationIssues(
      {
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: 'Invalid POST request to the request_uri.',
      },
      parsed.issues
    )
  }

  return { metadata: parsed.data.wallet_metadata, nonce: parsed.data.wallet_nonce }
}

export interface MatchWalletMetadataOptions {
  walletMetadata: WalletMetadata

  /**
   * The client metadata of the verifier, with everything it supports. Without it, the credential formats and the
   * response encryption are not matched.
   */
  clientMetadata?: ClientMetadata

  /**
   * The response mode of the request. The response encryption is only matched for a response mode that encrypts.
   */
  responseMode?: string

  /**
   * The algorithms the verifier can sign the request object with
   */
  requestObjectSigningAlgs?: string[]
}

/**
 * What the verifier supports and the wallet does not rule out, in the order of the verifier. A value is `undefined` if
 * the verifier did not provide what it supports.
 */
export interface MatchWalletMetadataResult {
  /** The credential format identifiers */
  vpFormats?: string[]
  /** The JWE `alg` values for the response */
  responseEncryptionAlgs?: string[]
  /** The JWE `enc` values for the response */
  responseEncryptionEncs?: string[]
  requestObjectSigningAlgs?: string[]
}

/**
 * Match the metadata of a wallet with what the verifier supports. A capability the wallet does not list is not
 * restricted.
 *
 * The algorithms within a credential format are not matched, as different identifiers can stand for the same algorithm
 * (OpenID4VP 1.0 Appendix B.2.2). `client_id_prefixes_supported` is not matched either: the `client_id` was already in
 * the authorization request and can't change anymore (Section 5.10.1).
 *
 * @throws {Oauth2ServerErrorResponseError} if the wallet and the verifier have nothing in common for a capability, with
 * the error `vp_formats_not_supported` for the credential formats and `invalid_request` for the others
 */
export function matchWalletMetadata(options: MatchWalletMetadataOptions): MatchWalletMetadataResult {
  const { walletMetadata, clientMetadata, responseMode, requestObjectSigningAlgs } = options

  const vpFormats = clientMetadata?.vp_formats_supported ?? clientMetadata?.vp_formats
  const responseEncryption =
    clientMetadata && responseMode && isJarmResponseMode(responseMode)
      ? getResponseEncryption(clientMetadata)
      : undefined

  return {
    vpFormats: matchValues(
      'credential format',
      vpFormats && Object.keys(vpFormats),
      walletMetadata.vp_formats_supported && Object.keys(walletMetadata.vp_formats_supported),
      Oauth2ErrorCodes.VpFormatsNotSupported
    ),
    responseEncryptionAlgs: matchValues(
      `response encryption 'alg'`,
      responseEncryption?.algs,
      walletMetadata.authorization_encryption_alg_values_supported
    ),
    responseEncryptionEncs: matchValues(
      `response encryption 'enc'`,
      responseEncryption?.encs,
      walletMetadata.authorization_encryption_enc_values_supported
    ),
    requestObjectSigningAlgs: matchValues(
      `request object signing 'alg'`,
      requestObjectSigningAlgs,
      walletMetadata.request_object_signing_alg_values_supported
    ),
  }
}

function getResponseEncryption(clientMetadata: ClientMetadata): { algs?: string[]; encs: string[] } | undefined {
  const {
    jwks,
    encrypted_response_enc_values_supported: encs,
    // Up until draft 27
    authorization_encrypted_response_alg: legacyAlg,
    authorization_encrypted_response_enc: legacyEnc,
    authorization_signed_response_alg: legacySigningAlg,
  } = clientMetadata

  // Before draft 28 a JARM response could be signed only
  if (legacySigningAlg && !legacyAlg && !encs) return undefined

  const keyAlgs = jwks?.keys.filter((key) => key.use !== 'sig').flatMap((key) => key.alg ?? legacyAlg ?? [])
  return {
    algs: keyAlgs?.length ? [...new Set(keyAlgs)] : legacyAlg ? [legacyAlg] : undefined,
    // OpenID4VP 1.0 Section 5.1: the default is A128GCM
    encs: encs ?? [legacyEnc ?? 'A128GCM'],
  }
}

function matchValues(
  name: string,
  verifierValues: string[] | undefined,
  walletValues: string[] | undefined,
  error = Oauth2ErrorCodes.InvalidRequest
) {
  if (!verifierValues || !walletValues) return verifierValues

  const matches = verifierValues.filter((value) => walletValues.includes(value))
  if (matches.length === 0) {
    throw new Oauth2ServerErrorResponseError({
      error,
      error_description: `The wallet does not support any ${name} of the verifier. Supported by the verifier: ${verifierValues.join(', ')}`,
    })
  }

  return matches
}
