import {
  type CallbackContext,
  fetchJwks,
  Oauth2Error,
  Oauth2ErrorCodes,
  Oauth2ServerErrorResponseError,
} from '@openid4vc/oauth2'
import { addSecondsToDate } from '@openid4vc/utils'
import { base64urlEncode, dateToSeconds } from '@owf/identity-common'
import { isHpkeIntegratedEncryptionAlgorithm, type Jwk, type JwkSet, type JwsSigner } from '@owf/jose'
import type { Openid4vpAuthorizationRequest } from '../authorization-request/z-authorization-request'
import type { Openid4vpAuthorizationRequestDcApi } from '../authorization-request/z-authorization-request-dc-api'
import { getOpenid4vpClientId } from '../client-identifier-prefix/parse-client-identifier-prefix'
import { createJarmAuthorizationResponse } from '../jarm/jarm-authorization-response-create'
import { extractEncryptionJwkFromJwks } from '../jarm/jarm-extract-jwks'
import { isJarmResponseMode } from '../jarm/jarm-response-mode'
import { assertValueSupported, jarmAssertMetadataSupported } from '../jarm/metadata/jarm-assert-metadata-supported'
import type { JarmServerMetadata } from '../jarm/metadata/z-jarm-authorization-server-metadata'
import type { ClientMetadata } from '../models/z-client-metadata'
import { createSessionInfo } from './session-info'
import type { Openid4vpAuthorizationErrorResponse, Openid4vpAuthorizationResponse } from './z-authorization-response'

export interface CreateOpenid4vpAuthorizationResponseOptions<
  ResponsePayload extends
    | Openid4vpAuthorizationResponse
    | Openid4vpAuthorizationErrorResponse = Openid4vpAuthorizationResponse,
> {
  authorizationRequestPayload: Openid4vpAuthorizationRequest | Openid4vpAuthorizationRequestDcApi

  /**
   * Optional client metadata to use for sending the authorization response. In case of e.g. OpenID Federation
   * the client metadata needs to be resolved and verified externally.
   */
  clientMetadata?: ClientMetadata

  /**
   * The origin of the reuqest, required when creating a response for the Digital Credentials API.
   */
  origin?: string

  /**
   * The authorization response, or an authorization error response (OpenID4VP 1.0 Section 8.5). The `state`
   * is taken from the authorization request.
   *
   * An error response can be created without `jarm` for a JARM response mode, for when the wallet
   * is unable to encrypt the response (OpenID4VP 1.0 Section 8.3.1).
   */
  authorizationResponsePayload: ResponsePayload & { state?: never }
  jarm?: {
    jwtSigner?: JwsSigner
    encryption?: {
      /** The `apu` of the encrypted response. Not used with HPKE. */
      nonce?: string

      /**
       * The JWK that should be used for encryption of the JARM response.
       *
       * If not defined, the Jwk will be determined based on the client_metadata.
       */
      jwk?: Jwk
    }
    serverMetadata: JarmServerMetadata
    authorizationServer?: string // The issuer URL of the authorization server that created the response
    audience?: string // The client_id of the client the response is intended for
    expiresInSeconds?: number // The JWT lifetime in seconds. Defaults to, and RECOMMENDED to be at most, 10 minutes.
  }
  callbacks: Pick<CallbackContext, 'signJws' | 'encryptJwe' | 'fetch' | 'fetchLimits' | 'getJwks'>
}

export interface CreateOpenid4vpAuthorizationResponseResult<
  ResponsePayload extends
    | Openid4vpAuthorizationResponse
    | Openid4vpAuthorizationErrorResponse = Openid4vpAuthorizationResponse,
> {
  authorizationResponsePayload: ResponsePayload
  jarm?: {
    responseJwt: string
    /**
     * The JWK used to encrypt the JARM response. Only defined if the response is encrypted.
     */
    encryptionJwk?: Jwk
  }
}

export async function createOpenid4vpAuthorizationResponse<
  ResponsePayload extends
    | Openid4vpAuthorizationResponse
    | Openid4vpAuthorizationErrorResponse = Openid4vpAuthorizationResponse,
>(
  options: CreateOpenid4vpAuthorizationResponseOptions<ResponsePayload>
): Promise<CreateOpenid4vpAuthorizationResponseResult<ResponsePayload>> {
  const { authorizationRequestPayload, jarm, callbacks, origin } = options

  const authorizationResponsePayload = {
    ...options.authorizationResponsePayload,
    state: authorizationRequestPayload.state,
  } as ResponsePayload
  const isErrorResponse = typeof authorizationResponsePayload.error === 'string'

  if (
    authorizationRequestPayload.response_mode &&
    isJarmResponseMode(authorizationRequestPayload.response_mode) &&
    !jarm &&
    !isErrorResponse
  ) {
    throw new Oauth2Error(
      `Missing jarm options for creating Jarm response with response mode '${authorizationRequestPayload.response_mode}'`
    )
  }

  if (!jarm) {
    return {
      authorizationResponsePayload,
    }
  }

  // Parsed after the early return, so an error response can still be created when the client identifier is invalid
  const { clientIdPrefix } = getOpenid4vpClientId({
    responseMode: authorizationRequestPayload.response_mode,
    clientId: authorizationRequestPayload.client_id,
    legacyClientIdScheme: authorizationRequestPayload.client_id_scheme,
    origin,
  })

  // When using OpenID Federation, we must not rely on the client metadata from the request
  if (clientIdPrefix === 'openid_federation' && !options.clientMetadata) {
    throw new Oauth2Error(
      "When OpenID Federation is used as the client id prefix (https/openid_federation), passing externally fetched and verified 'clientMetadata' to the 'createOpenid4vpAuthorizationResponse' is required."
    )
  }

  const clientMetadata = options.clientMetadata ?? authorizationRequestPayload.client_metadata
  if (!clientMetadata) {
    throw new Oauth2Error('Missing client metadata in the request params to assert Jarm metadata support.')
  }

  let jwks: JwkSet

  if (clientMetadata.jwks) {
    jwks = clientMetadata.jwks
  } else if (clientMetadata.jwks_uri) {
    jwks = await fetchJwks(clientMetadata.jwks_uri, options.callbacks)
  } else {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: `Missing 'jwks' or 'jwks_uri' in client metadata. Cannot extract encryption JWK.`,
    })
  }

  const encJwk =
    // User-provided JWK takes precedence
    jarm.encryption?.jwk ??
    extractEncryptionJwkFromJwks(jwks, {
      supportedAlgValues: jarm.serverMetadata.authorization_encryption_alg_values_supported,
    })

  if (!encJwk) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description:
        'No encryption JWK provided and could not extract encryption JWK from client metadata. Failed to create JARM response.',
    })
  }

  // There is no `enc` with integrated encryption, so the parameters for it are ignored (OpenID4VP 1.1 Section 5.1)
  const isIntegratedEncryption = encJwk.alg !== undefined && isHpkeIntegratedEncryptionAlgorithm(encJwk.alg)

  // From draft 28 the JARM response encryption parameters were replaced by
  // `encrypted_response_enc_values_supported`, with the `alg` derived from the encryption JWK.
  // Verifiers migrating between versions have been seen to send both generations at once, so when
  // the 1.0 parameter is present it takes precedence and the legacy encryption parameters are ignored.
  const useLegacyEncryptionMetadata =
    !isIntegratedEncryption && clientMetadata.encrypted_response_enc_values_supported === undefined
  const legacyEncryptedResponseAlg = useLegacyEncryptionMetadata
    ? clientMetadata.authorization_encrypted_response_alg
    : undefined
  const legacyEncryptedResponseEnc = useLegacyEncryptionMetadata
    ? clientMetadata.authorization_encrypted_response_enc
    : undefined

  const alg = encJwk.alg ?? legacyEncryptedResponseAlg ?? 'ECDH-ES'

  if (
    !jarm.serverMetadata.authorization_encryption_alg_values_supported.includes(alg) ||
    // The key itself must have the `alg` for HPKE (OpenID4VP 1.1 Section 8.3), it can't come from the legacy metadata
    (isHpkeIntegratedEncryptionAlgorithm(alg) && !isIntegratedEncryption)
  ) {
    throw new Oauth2ServerErrorResponseError(
      {
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: 'The response encryption key does not have a supported algorithm.',
      },
      { sensitive: { alg } }
    )
  }

  if (legacyEncryptedResponseAlg || legacyEncryptedResponseEnc || clientMetadata.authorization_signed_response_alg) {
    jarmAssertMetadataSupported({
      clientMetadata: {
        ...clientMetadata,
        authorization_encrypted_response_alg: legacyEncryptedResponseAlg,
        authorization_encrypted_response_enc: legacyEncryptedResponseEnc,
      },
      serverMetadata: jarm.serverMetadata,
    })
  }

  let enc: string | undefined
  if (!isIntegratedEncryption) {
    if (clientMetadata.encrypted_response_enc_values_supported) {
      // Take first supported, or otherwise the first value
      enc =
        jarm.serverMetadata.authorization_encryption_enc_values_supported.find((enc) =>
          clientMetadata.encrypted_response_enc_values_supported?.includes(enc)
        ) ?? clientMetadata.encrypted_response_enc_values_supported[0]
    } else {
      // Use old value, or otherwise fallback to default
      enc = legacyEncryptedResponseEnc ?? 'A128GCM'
    }

    assertValueSupported({
      actual: enc,
      supported: jarm.serverMetadata.authorization_encryption_enc_values_supported,
      errorMessage: `Invalid 'enc' value ${enc}. Supported values are ${jarm.serverMetadata.authorization_encryption_enc_values_supported.join(', ')}`,
    })
  }

  // TODO: we can remove this once support for pre-1.0 versions have been removed
  // TODO: we should keep the JARM implementation and move it to oauth2 package
  // When the response is NOT only encrypted, the JWT payload needs to include the iss, aud and exp.
  let additionalJwtPayload: Record<string, string | number> | undefined
  if (jarm?.jwtSigner) {
    if (!jarm.authorizationServer) {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: 'Missing required iss in JARM configuration for creating OpenID4VP authorization response.',
      })
    }

    if (!jarm.audience) {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: 'Missing required aud in JARM configuration for creating OpenID4VP authorization response.',
      })
    }

    additionalJwtPayload = {
      iss: jarm.authorizationServer,
      aud: jarm.audience,
      exp: dateToSeconds(addSecondsToDate(new Date(), jarm.expiresInSeconds ?? 60 * 10)), // default: 10 minutes
    }
  }

  const jarmResponsePayload = {
    ...authorizationResponsePayload,
    ...additionalJwtPayload,
  }

  const result = await createJarmAuthorizationResponse({
    jarmAuthorizationResponse: jarmResponsePayload,
    jwtSigner: jarm?.jwtSigner,
    jweEncryptor: jarm?.encryption
      ? {
          method: 'jwk',
          publicJwk: encJwk,
          alg,
          ...(enc === undefined
            ? { info: createSessionInfo({ authorizationRequestPayload, origin }) }
            : {
                enc,
                apu: jarm.encryption.nonce ? base64urlEncode(jarm.encryption.nonce) : undefined,
                apv: base64urlEncode(authorizationRequestPayload.nonce),
              }),
        }
      : undefined,
    callbacks: {
      signJws: callbacks.signJws,
      encryptJwe: callbacks.encryptJwe,
    },
  })

  return {
    authorizationResponsePayload: jarmResponsePayload,
    jarm: { responseJwt: result.jarmAuthorizationResponseJwt, encryptionJwk: encJwk },
  }
}
