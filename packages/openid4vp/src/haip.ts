import { prefixIssuePaths, toValidationResult, ValidationIssues, type ValidationResult } from '@owf/identity-common'
import type { ResolvedOpenid4vpAuthorizationRequest } from './authorization-request/resolve-authorization-request'
import { isOpenid4vpAuthorizationRequestDcApi } from './authorization-request/z-authorization-request-dc-api'
import { isOpenid4vpAuthorizationRequestIae } from './authorization-request/z-authorization-request-iae'
import type { ClientMetadata } from './models/z-client-metadata'

/**
 * Validate a resolved authorization request, including its client metadata, against the requirements of the OpenID4VC
 * High Assurance Interoperability Profile (HAIP) 1.0 that are visible in the request.
 *
 * The certificates in `x5c` are not checked: that the signing certificate is not self-signed and that the trust anchor
 * is not included is up to the `verifyJws` callback. Whether the encryption key is ephemeral is not visible either.
 *
 * The paths of the issues start with `authorizationRequestPayload` or `jar`.
 */
export function validateHaipAuthorizationRequest(
  request: Pick<ResolvedOpenid4vpAuthorizationRequest, 'authorizationRequestPayload' | 'jar'>
): ValidationResult {
  const { authorizationRequestPayload: payload, jar } = request
  const issues = new ValidationIssues<'missing_value' | 'invalid_value'>()

  const isDcApi = isOpenid4vpAuthorizationRequestDcApi(payload)
  const responseMode = isDcApi ? 'dc_api.jwt' : 'direct_post.jwt'
  if (payload.response_mode !== responseMode) {
    issues.add({
      ...missingOrInvalid(payload.response_mode, 'string', [responseMode]),
      path: ['authorizationRequestPayload', 'response_mode'],
      message: `The response mode must be '${responseMode}'`,
      requirement: isDcApi ? 'HAIP 1.0 Section 5.2' : 'HAIP 1.0 Section 5.1',
    })
  }

  // Only requests over the DC API can be unsigned. HAIP does not cover the Interactive Authorization Endpoint
  if (!isDcApi && !isOpenid4vpAuthorizationRequestIae(payload) && jar?.sendBy !== 'reference') {
    issues.add({
      ...missingOrInvalid(jar, 'object', ['reference']),
      path: jar ? ['jar', 'sendBy'] : ['jar'],
      message: `The request must be signed and sent with 'request_uri'`,
      requirement: 'HAIP 1.0 Section 5.1',
    })
  }

  if (jar && !payload.client_id?.startsWith('x509_hash:')) {
    issues.add({
      ...missingOrInvalid(payload.client_id, 'string'),
      path: ['authorizationRequestPayload', 'client_id'],
      message: `The 'client_id' of a signed request must have the prefix 'x509_hash'`,
      requirement: 'HAIP 1.0 Section 5',
    })
  }

  // OpenID4VP 1.0 Section 5.5: a `scope` can stand for a DCQL query
  if (!payload.dcql_query && !payload.scope) {
    issues.add({
      code: 'missing_value',
      path: ['authorizationRequestPayload', 'dcql_query'],
      message: 'The credentials must be requested with a DCQL query',
      requirement: 'HAIP 1.0 Section 5',
      context: { expected: 'object' },
    })
  }

  if (!payload.client_metadata) {
    issues.add({
      code: 'missing_value',
      path: ['authorizationRequestPayload', 'client_metadata'],
      message: `The 'client_metadata' with the key to encrypt the response is required`,
      requirement: 'HAIP 1.0 Section 5',
      context: { expected: 'object' },
    })
    return issues.result()
  }

  const clientMetadataIssues = validateHaipClientMetadata(payload.client_metadata).issues
  return toValidationResult([
    ...issues.issues,
    ...prefixIssuePaths('authorizationRequestPayload', prefixIssuePaths('client_metadata', clientMetadataIssues)),
  ])
}

/**
 * Validate the client metadata of a verifier against the requirements of the OpenID4VC High Assurance
 * Interoperability Profile (HAIP) 1.0 that are visible in the metadata. A valid result does not mean that the
 * authorization request follows HAIP, see {@link validateHaipAuthorizationRequest}.
 */
export function validateHaipClientMetadata(clientMetadata: ClientMetadata): ValidationResult {
  const issues = new ValidationIssues<'missing_value' | 'invalid_value'>()

  const formats = clientMetadata.vp_formats_supported
  if (!formats?.['dc+sd-jwt'] && !formats?.mso_mdoc) {
    issues.add({
      ...missingOrInvalid(formats, 'object'),
      path: ['vp_formats_supported'],
      message: `At least one of the formats 'dc+sd-jwt' and 'mso_mdoc' must be supported`,
      requirement: 'HAIP 1.0 Section 5',
    })
  }

  const encValues = clientMetadata.encrypted_response_enc_values_supported
  if (!encValues?.includes('A128GCM') || !encValues.includes('A256GCM')) {
    issues.add({
      ...missingOrInvalid(encValues, 'array'),
      path: ['encrypted_response_enc_values_supported'],
      message: `Both 'A128GCM' and 'A256GCM' must be listed`,
      requirement: 'HAIP 1.0 Section 5',
    })
  }

  // OpenID4VP 1.0 Section 8.3: the key must have an `alg`
  if (!clientMetadata.jwks?.keys.some(({ kty, crv, alg }) => kty === 'EC' && crv === 'P-256' && alg === 'ECDH-ES')) {
    issues.add({
      ...missingOrInvalid(clientMetadata.jwks, 'object'),
      path: ['jwks'],
      message: `A P-256 key with the alg 'ECDH-ES' is required to encrypt the response`,
      requirement: 'HAIP 1.0 Section 5',
    })
  }

  return issues.result()
}

/** The code and context for a value that is either absent or not what HAIP requires */
function missingOrInvalid(value: unknown, expected: string, allowed?: unknown[]) {
  return value === undefined
    ? ({ code: 'missing_value', context: { expected } } as const)
    : ({ code: 'invalid_value', context: { allowed } } as const)
}
