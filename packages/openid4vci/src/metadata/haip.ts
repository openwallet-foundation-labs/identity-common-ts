import { authorizationCodeGrantIdentifier } from '@openid4vc/oauth2'
import { ValidationIssues, type ValidationResult } from '@owf/identity-common'
import type { IssuerMetadataResult } from './fetch-issuer-metadata'

/**
 * Validate the metadata of a credential issuer and its authorization servers against the requirements of the
 * OpenID4VC High Assurance Interoperability Profile (HAIP) 1.0 that are visible in the metadata. A valid result does
 * not mean that the issuer follows HAIP in its requests and responses.
 *
 * The paths of the issues start with `credentialIssuer` or `authorizationServers`.
 */
export function validateHaipIssuerMetadata(
  issuerMetadata: Pick<IssuerMetadataResult, 'credentialIssuer' | 'authorizationServers'>
): ValidationResult {
  const issues = new ValidationIssues<'missing_value' | 'invalid_value'>()
  validateCredentialIssuer(issuerMetadata.credentialIssuer, issues)

  // RFC 8414 Section 2: `authorization_code` is supported if `grant_types_supported` is omitted
  const supportsAuthorizationCode = issuerMetadata.authorizationServers.map(
    ({ grant_types_supported }) => grant_types_supported?.includes(authorizationCodeGrantIdentifier) ?? true
  )
  if (!supportsAuthorizationCode.includes(true)) {
    issues.add({
      code: 'invalid_value',
      path: ['authorizationServers'],
      message: `At least one authorization server must support the '${authorizationCodeGrantIdentifier}' grant type`,
      requirement: 'HAIP 1.0 Section 4',
    })
  }

  for (const [index, authorizationServer] of issuerMetadata.authorizationServers.entries()) {
    validateAuthorizationServer(authorizationServer, index, supportsAuthorizationCode[index], issues)
  }

  return issues.result()
}

type HaipIssues = ValidationIssues<'missing_value' | 'invalid_value'>

function validateCredentialIssuer(credentialIssuer: IssuerMetadataResult['credentialIssuer'], issues: HaipIssues) {
  const configurationsPath = ['credentialIssuer', 'credential_configurations_supported']
  const configurations = Object.entries(credentialIssuer.credential_configurations_supported)

  if (!configurations.some(([, { format }]) => format === 'dc+sd-jwt' || format === 'mso_mdoc')) {
    issues.add({
      code: 'invalid_value',
      path: configurationsPath,
      message: `At least one credential configuration must have the format 'dc+sd-jwt' or 'mso_mdoc'`,
      requirement: 'HAIP 1.0 Section 4',
    })
  }

  for (const [id, configuration] of configurations) {
    if (!configuration.scope) {
      issues.add({
        code: 'missing_value',
        path: [...configurationsPath, id, 'scope'],
        message: `The credential configuration must have a 'scope'`,
        requirement: 'HAIP 1.0 Section 4.1',
        context: { expected: 'string' },
      })
    }

    for (const proofType of ['jwt', 'attestation']) {
      const proof = configuration.proof_types_supported?.[proofType]
      if (!proof) continue
      validateIncludesEs256(
        proof.proof_signing_alg_values_supported,
        [...configurationsPath, id, 'proof_types_supported', proofType, 'proof_signing_alg_values_supported'],
        issues
      )
    }
  }

  const requiresKeyBinding = configurations.some(
    ([, { cryptographic_binding_methods_supported }]) => cryptographic_binding_methods_supported !== undefined
  )
  if (requiresKeyBinding && !credentialIssuer.nonce_endpoint) {
    issues.add({
      code: 'missing_value',
      path: ['credentialIssuer', 'nonce_endpoint'],
      message: `'nonce_endpoint' must be present if a credential configuration has 'cryptographic_binding_methods_supported'`,
      requirement: 'HAIP 1.0 Section 4.1',
      context: { expected: 'string' },
    })
  }
}

function validateAuthorizationServer(
  metadata: IssuerMetadataResult['authorizationServers'][number],
  index: number,
  supportsAuthorizationCode: boolean,
  issues: HaipIssues
) {
  const path = ['authorizationServers', index]

  if (!metadata.dpop_signing_alg_values_supported?.length) {
    issues.add({
      ...missingOrInvalid(metadata.dpop_signing_alg_values_supported, 'array'),
      path: [...path, 'dpop_signing_alg_values_supported'],
      message: `The authorization server must support DPoP and list its 'dpop_signing_alg_values_supported'`,
      requirement: 'HAIP 1.0 Section 4',
    })
  }

  if (metadata.token_endpoint_auth_methods_supported?.includes('none')) {
    issues.add({
      code: 'invalid_value',
      path: [...path, 'token_endpoint_auth_methods_supported'],
      message: `The authorization server must require client authentication, so 'none' is not allowed`,
      requirement: 'HAIP 1.0 Section 4.4.1',
    })
  }

  for (const member of [
    'client_attestation_signing_alg_values_supported',
    'client_attestation_pop_signing_alg_values_supported',
  ] as const) {
    if (metadata[member]) validateIncludesEs256(metadata[member], [...path, member], issues)
  }

  if (!supportsAuthorizationCode) return

  if (!metadata.code_challenge_methods_supported?.includes('S256')) {
    issues.add({
      ...missingOrInvalid(metadata.code_challenge_methods_supported, 'array', ['S256']),
      path: [...path, 'code_challenge_methods_supported'],
      message: `The authorization server must support PKCE with 'S256'`,
      requirement: 'HAIP 1.0 Section 4',
    })
  }

  // PAR and the `iss` of the authorization response only apply when the authorization endpoint is used
  if (!metadata.authorization_endpoint) return

  if (!metadata.pushed_authorization_request_endpoint) {
    issues.add({
      code: 'missing_value',
      path: [...path, 'pushed_authorization_request_endpoint'],
      message: 'The authorization server must support pushed authorization requests',
      requirement: 'HAIP 1.0 Section 4',
      context: { expected: 'string' },
    })
  }

  // RFC 9207 Section 3: `false` if omitted
  if (!metadata.authorization_response_iss_parameter_supported) {
    issues.add({
      ...missingOrInvalid(metadata.authorization_response_iss_parameter_supported, 'boolean', [true]),
      path: [...path, 'authorization_response_iss_parameter_supported'],
      message: `The authorization server must return 'iss' in the authorization response`,
      requirement: 'HAIP 1.0 Section 4',
    })
  }
}

/** The code and context for a value that is either absent or not what HAIP requires */
function missingOrInvalid(value: unknown, expected: string, allowed?: unknown[]) {
  return value === undefined
    ? ({ code: 'missing_value', context: { expected } } as const)
    : ({ code: 'invalid_value', context: { allowed } } as const)
}

function validateIncludesEs256(algs: string[], path: (string | number)[], issues: HaipIssues) {
  if (algs.includes('ES256')) return
  issues.add({
    code: 'invalid_value',
    path,
    message: `'ES256' must be supported`,
    requirement: 'HAIP 1.0 Section 7',
  })
}
