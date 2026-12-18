import { zHttpsUrl } from '@openid4vc/utils'
import { addValidationIssue, zNonEmptyString } from '@owf/identity-common'
import { zJwsAlg } from '@owf/jose'
import z from 'zod'

const zKnownClientAuthenticationMethod = z.enum([
  'client_secret_basic',
  'client_secret_post',
  'attest_jwt_client_auth',
  'attest_jwt_client_auth_dpop',
  'client_secret_jwt',
  'private_key_jwt',
])

export const zAuthorizationServerMetadata = z
  .object({
    issuer: zHttpsUrl,
    token_endpoint: zHttpsUrl,
    token_endpoint_auth_methods_supported: z.optional(z.array(z.union([zKnownClientAuthenticationMethod, z.string()]))),
    authorization_endpoint: z.optional(zHttpsUrl),
    jwks_uri: z.optional(zHttpsUrl),
    grant_types_supported: z.optional(z.array(z.string())),

    // RFC 9396
    authorization_details_types_supported: z.optional(z.array(zNonEmptyString)),

    // RFC7636
    code_challenge_methods_supported: z.optional(z.array(z.string())),

    // RFC9449
    // `none` is not allowed for DPoP (RFC 9449 Section 4.2)
    dpop_signing_alg_values_supported: z.optional(z.array(zJwsAlg)),

    // RFC9126
    require_pushed_authorization_requests: z.optional(z.boolean()),
    pushed_authorization_request_endpoint: z.optional(zHttpsUrl),

    // RFC9068
    introspection_endpoint: z.optional(zHttpsUrl),
    introspection_endpoint_auth_methods_supported: z.optional(
      z.array(z.union([zKnownClientAuthenticationMethod, z.string()]))
    ),
    introspection_endpoint_auth_signing_alg_values_supported: z.optional(z.array(zJwsAlg)),

    // FiPA (no RFC yet)
    authorization_challenge_endpoint: z.optional(zHttpsUrl),

    // OpenID4VCI 1.1 - Interactive Authorization Endpoint
    interactive_authorization_endpoint: z.optional(zHttpsUrl),
    require_interactive_authorization_request: z.optional(z.boolean()),

    // From OpenID4VCI specification
    'pre-authorized_grant_anonymous_access_supported': z.optional(z.boolean()),

    // OAuth 2.0 Attestation-Based Client Authentication (draft 09)
    client_attestation_signing_alg_values_supported: z.optional(z.array(zJwsAlg)),
    client_attestation_pop_signing_alg_values_supported: z.optional(z.array(zJwsAlg)),
    // Endpoint from which the client can obtain a fresh challenge for the Client Attestation PoP JWT.
    challenge_endpoint: z.optional(zHttpsUrl),

    // Non-standard (draft 05 era); retained for backwards compatibility. Not part of draft 06+.
    client_attestation_pop_nonce_required: z.boolean().optional(),

    // RFC9207
    authorization_response_iss_parameter_supported: z.boolean().optional(),
  })
  .loose()
  .superRefine((metadata, ctx) => {
    const methodsSupported = metadata.introspection_endpoint_auth_methods_supported
    if (
      (methodsSupported?.includes('private_key_jwt') || methodsSupported?.includes('client_secret_jwt')) &&
      !metadata.introspection_endpoint_auth_signing_alg_values_supported?.length
    ) {
      addValidationIssue(ctx, {
        code: 'missing_value',
        path: ['introspection_endpoint_auth_signing_alg_values_supported'],
        message: `Metadata value 'introspection_endpoint_auth_signing_alg_values_supported' must be defined if metadata 'introspection_endpoint_auth_methods_supported' value contains values 'private_key_jwt' or 'client_secret_jwt'`,
        context: { expected: 'array' },
      })
    }

    // OpenID4VCI 1.1: require_interactive_authorization_request MUST NOT be present if interactive_authorization_endpoint is omitted
    if (
      metadata.require_interactive_authorization_request &&
      metadata.interactive_authorization_endpoint === undefined
    ) {
      addValidationIssue(ctx, {
        code: 'not_allowed',
        path: ['require_interactive_authorization_request'],
        message: `Metadata value 'require_interactive_authorization_request' MUST NOT be present if 'interactive_authorization_endpoint' is omitted`,
      })
    }
  })

export type AuthorizationServerMetadata = z.infer<typeof zAuthorizationServerMetadata>
