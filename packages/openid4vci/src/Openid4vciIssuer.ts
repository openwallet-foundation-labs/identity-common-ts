import {
  type CallbackContext,
  JoseError,
  Oauth2AuthorizationServer,
  Oauth2ErrorCodes,
  Oauth2ServerErrorResponseError,
  type VerifyClientAttestationOptions,
} from '@openid4vc/oauth2'
import { parseWithErrorHandling } from '@owf/identity-common'
import { type CreateCredentialOfferOptions, createCredentialOffer } from './credential-offer/credential-offer'
import {
  type CreateCredentialResponseOptions,
  type CreateDeferredCredentialResponseOptions,
  createCredentialResponse,
  createDeferredCredentialResponse,
} from './credential-request/credential-response'
import type { CredentialRequestBodyOptions } from './credential-request/decrypt-credential-request'
import { parseCredentialRequest, parseDeferredCredentialRequest } from './credential-request/parse-credential-request'
import type { ParseCredentialRequestReturn } from './credential-request/parse-credential-request-payload'
import type { ParseDeferredCredentialRequestReturn } from './credential-request/parse-deferred-credential-request-payload'
import { Openid4vciError } from './error/Openid4vciError'
import {
  type VerifyCredentialRequestAttestationProofOptions,
  verifyCredentialRequestAttestationProof,
} from './formats/proof-type/attestation/attestation-proof-type'
import {
  type VerifyCredentialRequestDiVpProofOptions,
  verifyCredentialRequestDiVpProof,
} from './formats/proof-type/di-vp/di-vp-proof-type'
import {
  type VerifyCredentialRequestJwtProofOptions,
  verifyCredentialRequestJwtProof,
} from './formats/proof-type/jwt/jwt-proof-type'
import {
  type CreateInteractiveAuthorizationCodeResponseOptions,
  type CreateInteractiveAuthorizationErrorResponseOptions,
  type CreateInteractiveAuthorizationOpenid4vpInteractionOptions,
  type CreateInteractiveAuthorizationRedirectToWebInteractionOptions,
  createInteractiveAuthorizationCodeResponse,
  createInteractiveAuthorizationErrorResponse,
  createInteractiveAuthorizationOpenid4vpInteraction,
  createInteractiveAuthorizationRedirectToWebInteraction,
} from './interactive-authorization/create-interactive-authorization-response'
import {
  type ParseInteractiveAuthorizationRequestOptions,
  parseInteractiveAuthorizationRequest,
} from './interactive-authorization/parse-interactive-authorization-request'
import {
  type VerifyInteractiveAuthorizationFollowUpRequestOptions,
  type VerifyInteractiveAuthorizationInitialRequestOptions,
  verifyInteractiveAuthorizationFollowUpRequest,
  verifyInteractiveAuthorizationInitialRequest,
} from './interactive-authorization/verify-interactive-authorization-request'
import { extractKnownCredentialConfigurationSupportedFormats } from './metadata/credential-issuer/credential-issuer-metadata'
import {
  type CreateSignedCredentialIssuerMetadataJwtOptions,
  createSignedCredentialIssuerMetadataJwt,
} from './metadata/credential-issuer/signed-credential-issuer-metadata'
import {
  type CredentialIssuerMetadata,
  zCredentialIssuerMetadata,
  zCredentialIssuerMetadataWithDraft11,
} from './metadata/credential-issuer/z-credential-issuer-metadata'
import type { IssuerMetadataResult } from './metadata/fetch-issuer-metadata'
import { type CreateNonceResponseOptions, createNonceResponse } from './nonce/nonce-request'
import {
  type ParseNotificationRequestOptions,
  type ParseNotificationRequestReturn,
  parseNotificationRequest,
} from './notification/parse-notification-request'

export interface Openid4vciIssuerOptions {
  /**
   * Callbacks required for the openid4vc issuer.
   */
  callbacks: Omit<CallbackContext, 'decryptJwe'> & Partial<Pick<CallbackContext, 'decryptJwe'>>

  /**
   * Default allowed clock skew in seconds for the `exp`, `nbf` and `iat` checks of proofs, key attestations,
   * wallet attestations, DPoP proofs and request objects. A per-call `allowedSkewInSeconds` takes precedence,
   * including `0`.
   *
   * @default 30
   */
  allowedSkewInSeconds?: number
}

export class Openid4vciIssuer {
  public constructor(private options: Openid4vciIssuerOptions) {}

  private withDefaultSkew<T extends { allowedSkewInSeconds?: number }>(options: T): T
  private withDefaultSkew<T extends { allowedSkewInSeconds?: number }>(options: T | undefined): T | undefined
  private withDefaultSkew<T extends { allowedSkewInSeconds?: number }>(options: T | undefined) {
    if (!options) return undefined

    return { ...options, allowedSkewInSeconds: options.allowedSkewInSeconds ?? this.options.allowedSkewInSeconds }
  }

  public getCredentialIssuerMetadataDraft11(credentialIssuerMetadata: CredentialIssuerMetadata) {
    return parseWithErrorHandling(zCredentialIssuerMetadataWithDraft11, credentialIssuerMetadata)
  }

  public getKnownCredentialConfigurationsSupported(credentialIssuerMetadata: CredentialIssuerMetadata) {
    return extractKnownCredentialConfigurationSupportedFormats(
      credentialIssuerMetadata.credential_configurations_supported
    )
  }

  /**
   * Create issuer metadata and validates the structure is correct
   */
  public createCredentialIssuerMetadata(credentialIssuerMetadata: CredentialIssuerMetadata): CredentialIssuerMetadata {
    return parseWithErrorHandling(
      zCredentialIssuerMetadata,
      credentialIssuerMetadata,
      'Error validating credential issuer metadata'
    )
  }

  /**
   * Validates credential issuer metadata structure is correct and creates signed credential issuer metadata JWT
   */
  public createSignedCredentialIssuerMetadataJwt(
    options: Omit<CreateSignedCredentialIssuerMetadataJwtOptions, 'callbacks'>
  ): Promise<string> {
    return createSignedCredentialIssuerMetadataJwt({
      callbacks: this.options.callbacks,
      ...options,
    })
  }

  public async createCredentialOffer(
    options: Pick<
      CreateCredentialOfferOptions,
      | 'issuerMetadata'
      | 'additionalPayload'
      | 'grants'
      | 'credentialOfferUri'
      | 'credentialOfferScheme'
      | 'credentialConfigurationIds'
    >
  ) {
    return createCredentialOffer({
      callbacks: this.options.callbacks,
      credentialConfigurationIds: options.credentialConfigurationIds,
      grants: options.grants,
      issuerMetadata: options.issuerMetadata,
      additionalPayload: options.additionalPayload,
      credentialOfferScheme: options.credentialOfferScheme,
      credentialOfferUri: options.credentialOfferUri,
    })
  }

  /**
   * @throws Oauth2ServerErrorResponseError - if verification of the jwt failed. You can extract
   *  the credential error response from this.
   */
  public async verifyCredentialRequestJwtProof(
    options: Pick<
      VerifyCredentialRequestJwtProofOptions,
      | 'clientId'
      | 'jwt'
      | 'now'
      | 'allowedSkewInSeconds'
      | 'expectedNonce'
      | 'nonceExpiresAt'
      | 'keyAttestationsRequired'
      | 'credentialConfiguration'
    > & {
      issuerMetadata: IssuerMetadataResult
    }
  ) {
    try {
      return await verifyCredentialRequestJwtProof({
        callbacks: this.options.callbacks,
        credentialIssuer: options.issuerMetadata.credentialIssuer.credential_issuer,
        expectedNonce: options.expectedNonce,
        nonceExpiresAt: options.nonceExpiresAt,
        jwt: options.jwt,
        clientId: options.clientId,
        now: options.now,
        allowedSkewInSeconds: options.allowedSkewInSeconds ?? this.options.allowedSkewInSeconds,
        keyAttestationsRequired: options.keyAttestationsRequired,
        credentialConfiguration: options.credentialConfiguration,
      })
    } catch (error) {
      // A wrong option, such as a negative skew, is a mistake of the issuer, not of the proof
      if (
        (error instanceof JoseError && error.findIssue('invalid_argument')) ||
        error instanceof Oauth2ServerErrorResponseError
      )
        throw error
      throw new Oauth2ServerErrorResponseError(
        {
          error: Oauth2ErrorCodes.InvalidProof,
          error_description:
            // TODO: error should have a internalErrorMessage and a publicErrorMessage
            (error instanceof JoseError && !error.findIssue('unsupported')) || error instanceof Openid4vciError
              ? error.message
              : 'Invalid proof',
        },

        {
          internalMessage: 'Error verifying credential request proof jwt',
          cause: error,
        }
      )
    }
  }

  /**
   * @throws Oauth2ServerErrorResponseError - if verification of the key attestation failed. You can extract
   *  the credential error response from this.
   */
  public async verifyCredentialRequestAttestationProof(
    options: Pick<
      VerifyCredentialRequestAttestationProofOptions,
      | 'keyAttestationJwt'
      | 'expectedNonce'
      | 'nonceExpiresAt'
      | 'now'
      | 'allowedSkewInSeconds'
      | 'keyAttestationsRequired'
      | 'credentialConfiguration'
    > & {
      issuerMetadata: IssuerMetadataResult
    }
  ) {
    try {
      return await verifyCredentialRequestAttestationProof({
        callbacks: this.options.callbacks,
        expectedNonce: options.expectedNonce,
        keyAttestationJwt: options.keyAttestationJwt,
        nonceExpiresAt: options.nonceExpiresAt,
        now: options.now,
        allowedSkewInSeconds: options.allowedSkewInSeconds ?? this.options.allowedSkewInSeconds,
        keyAttestationsRequired: options.keyAttestationsRequired,
        credentialConfiguration: options.credentialConfiguration,
      })
    } catch (error) {
      // A wrong option, such as a negative skew, is a mistake of the issuer, not of the proof
      if (
        (error instanceof JoseError && error.findIssue('invalid_argument')) ||
        error instanceof Oauth2ServerErrorResponseError
      )
        throw error
      throw new Oauth2ServerErrorResponseError(
        {
          error: Oauth2ErrorCodes.InvalidProof,
          error_description:
            // TODO: error should have a internalErrorMessage and a publicErrorMessage
            (error instanceof JoseError && !error.findIssue('unsupported')) || error instanceof Openid4vciError
              ? error.message
              : 'Invalid proof',
        },

        {
          internalMessage: 'Error verifying credential request proof attestation',
          cause: error,
        }
      )
    }
  }

  /**
   * @throws Oauth2ServerErrorResponseError - if verification of the di_vp proof failed. You can
   *  extract the credential error response from this.
   */
  public async verifyCredentialRequestDiVpProof(
    options: Pick<VerifyCredentialRequestDiVpProofOptions, 'vp' | 'now' | 'expectedNonce' | 'nonceExpiresAt'> & {
      issuerMetadata: IssuerMetadataResult
    }
  ) {
    try {
      return await verifyCredentialRequestDiVpProof({
        callbacks: this.options.callbacks,
        credentialIssuer: options.issuerMetadata.credentialIssuer.credential_issuer,
        expectedNonce: options.expectedNonce,
        nonceExpiresAt: options.nonceExpiresAt,
        vp: options.vp,
        now: options.now,
      })
    } catch (error) {
      throw new Oauth2ServerErrorResponseError(
        {
          error: Oauth2ErrorCodes.InvalidProof,
          error_description: error instanceof Openid4vciError ? error.message : 'Invalid proof',
        },
        {
          internalMessage: 'Error verifying credential request di_vp proof',
          cause: error,
        }
      )
    }
  }

  /**
   * Parses and validates a Credential Request from its plaintext JSON object or encrypted JWE transport body.
   * @throws Oauth2ServerErrorResponseError - protocol errors are preserved; callback failures are server_error.
   */
  public async parseCredentialRequest(
    options: Omit<CredentialRequestBodyOptions, 'body'> & { credentialRequest: unknown }
  ): Promise<ParseCredentialRequestReturn> {
    return parseCredentialRequest({
      body: options.credentialRequest,
      contentType: options.contentType,
      issuerMetadata: options.issuerMetadata,
      callbacks: this.options.callbacks,
    })
  }

  /**
   * Parses and validates a Deferred Credential Request from its plaintext JSON object or encrypted JWE transport body.
   * @throws Oauth2ServerErrorResponseError - protocol errors are preserved; callback failures are server_error.
   */
  public async parseDeferredCredentialRequest(
    options: Omit<CredentialRequestBodyOptions, 'body'> & { deferredCredentialRequest: unknown }
  ): Promise<ParseDeferredCredentialRequestReturn> {
    return parseDeferredCredentialRequest({
      body: options.deferredCredentialRequest,
      contentType: options.contentType,
      issuerMetadata: options.issuerMetadata,
      callbacks: this.options.callbacks,
    })
  }

  /**
   * Parses and validates a Notification Request. Verifying the access token and checking
   * the `notification_id` is up to the caller.
   * @throws Oauth2ServerErrorResponseError - with `invalid_notification_request` if the request is invalid
   */
  public parseNotificationRequest(options: ParseNotificationRequestOptions): ParseNotificationRequestReturn {
    return parseNotificationRequest(options)
  }

  /**
   * @throws ValidationError - when validation of the credential response fails
   * @throws Openid4vciError - when encryption is requested but no encryptJwe callback is available
   */
  public createCredentialResponse(options: Omit<CreateCredentialResponseOptions, 'callbacks'>) {
    return createCredentialResponse({
      ...options,
      callbacks: options.credentialResponseEncryption ? { encryptJwe: this.options.callbacks.encryptJwe } : undefined,
    })
  }

  /**
   * @throws ValidationError - when validation of the credential response fails
   * @throws Openid4vciError - when encryption is requested but no encryptJwe callback is available
   */
  public createDeferredCredentialResponse(options: Omit<CreateDeferredCredentialResponseOptions, 'callbacks'>) {
    return createDeferredCredentialResponse({
      ...options,
      callbacks: options.credentialResponseEncryption ? { encryptJwe: this.options.callbacks.encryptJwe } : undefined,
    } as CreateDeferredCredentialResponseOptions)
  }

  /**
   * @throws ValidationError - when validation of the nonce response fails
   */
  public createNonceResponse(options: CreateNonceResponseOptions) {
    return createNonceResponse(options)
  }

  public async verifyWalletAttestation(options: Omit<VerifyClientAttestationOptions, 'callbacks'>) {
    return new Oauth2AuthorizationServer({
      callbacks: this.options.callbacks,
      allowedSkewInSeconds: this.options.allowedSkewInSeconds,
    }).verifyClientAttestation(options)
  }

  /**
   * Parse an Interactive Authorization Request
   *
   * This method parses and validates an Interactive Authorization Endpoint request.
   * It automatically detects whether this is an initial request, a follow-up request,
   * or a JAR (JWT-secured) request based on the parameters present.
   */
  public async parseInteractiveAuthorizationRequest(
    options: Omit<ParseInteractiveAuthorizationRequestOptions, 'callbacks'>
  ) {
    return parseInteractiveAuthorizationRequest({
      callbacks: this.options.callbacks,
      ...options,
    })
  }

  /**
   * Verify an initial (possibly signed) Interactive Authorization Request
   *
   * This method verifies the interactive authorization request including:
   * - JAR (JWT-secured Authorization Request) signature verification (if present)
   * - Client authentication (if `clientAuthentication` is provided)
   * - DPoP binding (if present)
   * - Authorization request parameters
   */
  public async verifyInteractiveAuthorizationInitialRequest(
    options: Omit<VerifyInteractiveAuthorizationInitialRequestOptions, 'callbacks'>
  ) {
    return verifyInteractiveAuthorizationInitialRequest({
      callbacks: this.options.callbacks,
      ...this.withDefaultSkew(options),
      clientAuthentication: this.withDefaultSkew(options.clientAuthentication),
      dpop: this.withDefaultSkew(options.dpop),
    })
  }

  /**
   * Verify a follow-up Interactive Authorization Request
   *
   * This method verifies the client authentication and the DPoP proof of the request against the client and the keys
   * of the initial request of the `auth_session`.
   */
  public async verifyInteractiveAuthorizationFollowUpRequest(
    options: Omit<VerifyInteractiveAuthorizationFollowUpRequestOptions, 'callbacks'>
  ) {
    return verifyInteractiveAuthorizationFollowUpRequest({
      callbacks: this.options.callbacks,
      ...options,
      clientAuthentication: this.withDefaultSkew(options.clientAuthentication),
      dpop: this.withDefaultSkew(options.dpop),
    })
  }

  /**
   * Create a successful Interactive Authorization Code Response
   *
   * This response indicates that the authorization process is complete
   * and returns an authorization code that can be exchanged for an access token.
   */
  public createInteractiveAuthorizationCodeResponse(options: CreateInteractiveAuthorizationCodeResponseOptions) {
    return createInteractiveAuthorizationCodeResponse(options)
  }

  /**
   * Create an Interactive Authorization Interaction Required Response
   * requesting an OpenID4VP presentation
   *
   * This response indicates that the wallet must present credentials
   * via OpenID4VP before authorization can be granted.
   */
  public createInteractiveAuthorizationOpenid4vpInteraction(
    options: CreateInteractiveAuthorizationOpenid4vpInteractionOptions
  ) {
    return createInteractiveAuthorizationOpenid4vpInteraction(options)
  }

  /**
   * Create an Interactive Authorization Interaction Required Response
   * requesting a redirect to web
   *
   * This response indicates that the authorization process must continue
   * via interactions with the user in a web browser.
   */
  public createInteractiveAuthorizationRedirectToWebInteraction(
    options: CreateInteractiveAuthorizationRedirectToWebInteractionOptions
  ) {
    return createInteractiveAuthorizationRedirectToWebInteraction(options)
  }

  /**
   * Create an Interactive Authorization Error Response
   *
   * This response indicates that an error occurred during the authorization process.
   */
  public createInteractiveAuthorizationErrorResponse(options: CreateInteractiveAuthorizationErrorResponseOptions) {
    return createInteractiveAuthorizationErrorResponse(options)
  }
}
