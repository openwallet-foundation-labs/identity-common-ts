import { ValidationIssues, type ValidationResult } from '@owf/identity-common'
import type { ClientMetadata } from './models/z-client-metadata'

/**
 * Validate the client metadata of a verifier against the requirements of the OpenID4VC High Assurance
 * Interoperability Profile (HAIP) 1.0 that are visible in the metadata. A valid result does not mean that the
 * authorization request follows HAIP.
 */
export function validateHaipClientMetadata(clientMetadata: ClientMetadata): ValidationResult {
  const issues = new ValidationIssues<'missing_value' | 'invalid_value'>()

  const formats = clientMetadata.vp_formats_supported
  if (!formats?.['dc+sd-jwt'] && !formats?.mso_mdoc) {
    issues.add({
      code: 'invalid_value',
      path: ['vp_formats_supported'],
      message: `At least one of the formats 'dc+sd-jwt' and 'mso_mdoc' must be supported`,
      requirement: 'HAIP 1.0 Section 5',
    })
  }

  for (const enc of ['A128GCM', 'A256GCM']) {
    if (clientMetadata.encrypted_response_enc_values_supported?.includes(enc)) continue
    issues.add({
      code: 'invalid_value',
      path: ['encrypted_response_enc_values_supported'],
      message: `'${enc}' must be listed`,
      requirement: 'HAIP 1.0 Section 5',
    })
  }

  // OpenID4VP 1.0 Section 8.3: the key must have an `alg`
  if (!clientMetadata.jwks?.keys.some(({ kty, crv, alg }) => kty === 'EC' && crv === 'P-256' && alg === 'ECDH-ES')) {
    issues.add({
      code: 'missing_value',
      path: ['jwks'],
      message: `A P-256 key with the alg 'ECDH-ES' is required to encrypt the response`,
      requirement: 'HAIP 1.0 Section 5',
      context: { expected: 'object' },
    })
  }

  return issues.result()
}
