import type {
  AuthorizationServerMetadata,
  CreateAuthorizationRequestUrlOptions,
  CreatePkceReturn,
  RequestDpopOptions,
} from '@openid4vc/oauth2'
import { objectToQueryParams } from '@openid4vc/utils'
import type { CredentialOfferObject } from './credential-offer/z-credential-offer'
import type { InteractiveAuthorizationInteractionRequiredResponse } from './interactive-authorization/z-interactive-authorization'
import type { IssuerMetadataResult } from './metadata/fetch-issuer-metadata'

export interface InitiateAuthorizationOptions
  extends Omit<
    CreateAuthorizationRequestUrlOptions,
    'callbacks' | 'authorizationServerMetadata' | 'attestationChallenge'
  > {
  credentialOffer: CredentialOfferObject
  issuerMetadata: IssuerMetadataResult
}

export enum AuthorizationFlow {
  Oauth2Redirect = 'Oauth2Redirect',
  PresentationDuringIssuance = 'PresentationDuringIssuance',
  InteractiveAuthorizationOpenid4vp = 'InteractiveAuthorizationOpenid4vp',
}

/**
 * Legacy presentation during issuance flow based on design from
 * SPRIN-D. Not recommended for new implementations.
 */
export interface AuthorizationFlowPresentationDuringIssuance {
  authorizationFlow: AuthorizationFlow.PresentationDuringIssuance
  authorizationServer: string
  dpop?: RequestDpopOptions

  openid4vpRequestUrl: string
  authSession: string
}

/**
 * Interactive authorization using OpenID4VP as defined in OpenID4VCI
 */
export interface AuthorizationFlowInteractiveAuthorizationOpenid4vp {
  authorizationFlow: AuthorizationFlow.InteractiveAuthorizationOpenid4vp
  authorizationServer: string
  dpop?: RequestDpopOptions
  pkce?: CreatePkceReturn

  walletAttestation?: {
    /**
     * Challenge from the response of the authorization server, to use for the wallet attestation in the next request
     */
    attestationChallenge: string
  }

  openid4vpRequest: Record<string, unknown>
  authSession: string
}

/**
 * Regular authorization based on web redirect
 */
export interface AuthorizationFlowOauth2Redirect {
  authorizationFlow: AuthorizationFlow.Oauth2Redirect
  authorizationServer: string
  dpop?: RequestDpopOptions
  pkce?: CreatePkceReturn

  walletAttestation?: {
    /**
     * Challenge from the response of the authorization server, to use for the wallet attestation in the next request
     */
    attestationChallenge: string
  }

  authorizationRequestUrl: string
}

export type AuthorizationFlowReturn =
  | AuthorizationFlowPresentationDuringIssuance
  | AuthorizationFlowInteractiveAuthorizationOpenid4vp
  | AuthorizationFlowOauth2Redirect

/**
 * Create the authorization flow for the interaction that the interactive authorization endpoint requires
 */
export function createInteractiveAuthorizationFlow(options: {
  authorizationServerMetadata: AuthorizationServerMetadata
  clientId: string
  interactionRequiredResponse: InteractiveAuthorizationInteractionRequiredResponse
  dpop?: RequestDpopOptions
  pkce?: CreatePkceReturn
  attestationChallenge?: string
}): AuthorizationFlowInteractiveAuthorizationOpenid4vp | AuthorizationFlowOauth2Redirect {
  const { authorizationServerMetadata, interactionRequiredResponse, dpop, pkce, attestationChallenge } = options
  const base = {
    authorizationServer: authorizationServerMetadata.issuer,
    dpop,
    pkce,
    walletAttestation: attestationChallenge ? { attestationChallenge } : undefined,
  }

  if (interactionRequiredResponse.type === 'redirect_to_web') {
    return {
      ...base,
      authorizationFlow: AuthorizationFlow.Oauth2Redirect,
      authorizationRequestUrl: `${authorizationServerMetadata.authorization_endpoint}?${objectToQueryParams({
        request_uri: interactionRequiredResponse.request_uri,
        client_id: options.clientId,
      }).toString()}`,
    }
  }

  return {
    ...base,
    authorizationFlow: AuthorizationFlow.InteractiveAuthorizationOpenid4vp,
    openid4vpRequest: interactionRequiredResponse.openid4vp_request,
    authSession: interactionRequiredResponse.auth_session,
  }
}
