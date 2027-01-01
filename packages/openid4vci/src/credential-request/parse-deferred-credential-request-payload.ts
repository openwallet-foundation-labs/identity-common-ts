import { Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { parseWithSchema } from '@owf/identity-common'
import type { IssuerMetadataResult } from '../metadata/fetch-issuer-metadata'
import { verifyCredentialResponseEncryption } from './verify-credential-response-encryption'
import { type DeferredCredentialRequest, zDeferredCredentialRequest } from './z-credential-request'

export interface ParseDeferredCredentialRequestPayloadOptions {
  deferredCredentialRequest: unknown

  /**
   * The `credential_response_encryption` of the request is checked against the
   * `credential_response_encryption` of the issuer metadata.
   */
  issuerMetadata: IssuerMetadataResult
}

export interface ParseDeferredCredentialRequestReturn {
  /**
   * The validated credential request. If both `format` and `credentialIdentifier` are
   * undefined you can still handle the request by using this object directly.
   */
  deferredCredentialRequest: DeferredCredentialRequest
}

export function parseDeferredCredentialRequestPayload(
  options: ParseDeferredCredentialRequestPayloadOptions
): ParseDeferredCredentialRequestReturn {
  const parsed = parseWithSchema(zDeferredCredentialRequest, options.deferredCredentialRequest)
  if (!parsed.success) {
    throw Oauth2ServerErrorResponseError.fromValidationIssues(
      {
        error: Oauth2ErrorCodes.InvalidCredentialRequest,
        error_description: 'Error validating credential request',
      },
      parsed.issues,
      { schema: zDeferredCredentialRequest }
    )
  }
  const deferredCredentialRequest = parsed.data

  verifyCredentialResponseEncryption(
    deferredCredentialRequest.credential_response_encryption,
    options.issuerMetadata.credentialIssuer
  )

  return {
    deferredCredentialRequest,
  }
}
