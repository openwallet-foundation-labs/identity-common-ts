// Re-export some types from utils (we don't want people depending on that lib)
export {
  getGlobalConfig,
  type HttpMethod,
  InvalidFetchResponseError,
  type Oid4vcTsConfig,
  setGlobalConfig,
} from '@openid4vc/utils'
// The jwt parsing and verification errors are raised by `@owf/jose`, so they are exported here as well.
export { JoseError } from '@owf/jose'
export type {
  RetrieveAccessTokenReturn,
  RetrieveAuthorizationCodeAccessTokenOptions,
  RetrieveClientCredentialsAccessTokenOptions,
  RetrievePreAuthorizedCodeAccessTokenOptions,
} from './access-token/retrieve-access-token'
export { SupportedAuthenticationScheme } from './access-token/verify-access-token'
export type { VerifyAccessTokenRequestReturn } from './access-token/verify-access-token-request'
export type {
  AccessTokenErrorResponse,
  AccessTokenResponse,
} from './access-token/z-access-token'
export type { AccessTokenProfileJwtPayload } from './access-token/z-access-token-jwt'
export type { TokenIntrospectionResponse } from './access-token/z-token-introspection'
export type {
  ParseAuthorizationChallengeRequestOptions,
  ParseAuthorizationChallengeRequestResult,
} from './authorization-challenge/parse-authorization-challenge-request'
export type {
  VerifyAuthorizationChallengeRequestOptions,
  VerifyAuthorizationChallengeRequestReturn,
} from './authorization-challenge/verify-authorization-challenge-request'
export type {
  AuthorizationChallengeErrorResponse,
  AuthorizationChallengeRequest,
  AuthorizationChallengeResponse,
} from './authorization-challenge/z-authorization-challenge'
export type { CreateAuthorizationRequestUrlOptions } from './authorization-request/create-authorization-request'
export type {
  CreatePushedAuthorizationErrorResponseOptions,
  CreatePushedAuthorizationResponseOptions,
} from './authorization-request/create-pushed-authorization-response'
export type {
  ParseAuthorizationRequestOptions,
  ParseAuthorizationRequestResult,
} from './authorization-request/parse-authorization-request'
export { parseAuthorizationRequest } from './authorization-request/parse-authorization-request'
export {
  type ParsePushedAuthorizationRequestOptions,
  type ParsePushedAuthorizationRequestResult,
  parsePushedAuthorizationRequestUriReferenceValue,
} from './authorization-request/parse-pushed-authorization-request'
export type {
  VerifyAuthorizationRequestClientAuthentication,
  VerifyAuthorizationRequestDpop,
  VerifyAuthorizationRequestOptions,
  VerifyAuthorizationRequestReturn,
} from './authorization-request/verify-authorization-request'
export { verifyAuthorizationRequest } from './authorization-request/verify-authorization-request'
export type {
  VerifyPushedAuthorizationRequestOptions,
  VerifyPushedAuthorizationRequestReturn,
} from './authorization-request/verify-pushed-authorization-request'
export {
  type AuthorizationRequest,
  type PushedAuthorizationRequestUriPrefix,
  pushedAuthorizationRequestUriPrefix,
  zAuthorizationRequest,
  zPushedAuthorizationRequestUriPrefix,
} from './authorization-request/z-authorization-request'
export * from './authorization-response'
export type {
  CallbackContext,
  DecryptJweCallback,
  DecryptJweCallbackOptions,
  EncryptJweCallback,
  GenerateRandomCallback,
  GetAuthorizationServerMetadataCallback,
  GetJwksCallback,
  SignJwsCallback,
  VerifyDataIntegrityProofCallback,
  VerifyJwsCallback,
} from './callbacks'
export {
  type CreateClientAttestationJwtOptions,
  createClientAttestationJwt,
  type VerifiedClientAttestationJwt,
  type VerifyClientAttestationOptions,
  verifyClientAttestationJwt,
} from './client-attestation/client-attestation'
export {
  authorizationServerRequestWithClientAttestationChallengeRetry,
  extractClientAttestationChallengeFromHeaders,
  type RequestClientAttestationChallengeOptions,
  requestClientAttestationChallenge,
  type ShouldRetryAuthorizationServerRequestWithClientAttestationChallengeOptions,
  shouldRetryAuthorizationServerRequestWithClientAttestationChallenge,
} from './client-attestation/client-attestation-challenge'
export type { RequestClientAttestationOptions } from './client-attestation/client-attestation-pop'
export type {
  ClientAttestationChallengeResponse,
  ClientAttestationJwtHeader,
  ClientAttestationJwtPayload,
  ClientAttestationPopJwtHeader,
  ClientAttestationPopJwtPayload,
} from './client-attestation/z-client-attestation'
export { zClientAttestationChallengeResponse } from './client-attestation/z-client-attestation'
export {
  type ClientAuthenticationCallback,
  type ClientAuthenticationCallbackOptions,
  type ClientAuthenticationClientAttestationJwtDpopOptions,
  type ClientAuthenticationClientAttestationJwtOptions,
  type ClientAuthenticationClientSecretBasicOptions,
  type ClientAuthenticationClientSecretPostOptions,
  type ClientAuthenticationDynamicOptions,
  type ClientAuthenticationNoneOptions,
  clientAuthenticationAnonymous,
  clientAuthenticationClientAttestationJwt,
  clientAuthenticationClientAttestationJwtDpop,
  clientAuthenticationClientSecretBasic,
  clientAuthenticationClientSecretPost,
  clientAuthenticationDynamic,
  clientAuthenticationNone,
  SupportedClientAuthenticationMethod,
} from './client-authentication'
// TODO: should we move this to oauth2-utils?
export { authorizationServerRequestWithRetry } from './common/authorization-server-request-retry'
export { isJwkInSet } from './common/jwk/jwks'
export type { RequestLike } from './common/z-common'
export {
  Oauth2ErrorCodes,
  type Oauth2ErrorResponse,
  zOauth2ErrorResponse,
} from './common/z-oauth2-error'
export type { RequestDpopOptions } from './dpop/dpop'
export { createDpopHeadersForRequest, extractDpopNonceFromHeaders } from './dpop/dpop'
export { authorizationServerRequestWithDpopRetry } from './dpop/dpop-retry'
export { Oauth2ClientAuthorizationChallengeError } from './error/Oauth2ClientAuthorizationChallengeError'
export { Oauth2ClientErrorResponseError } from './error/Oauth2ClientErrorResponseError'
export { Oauth2Error, type Oauth2ErrorOptions } from './error/Oauth2Error'
export {
  Oauth2ResourceUnauthorizedError,
  type WwwAuthenticateHeaderChallenge,
} from './error/Oauth2ResourceUnauthorizedError'
export { Oauth2ServerErrorResponseError } from './error/Oauth2ServerErrorResponseError'
export * from './id-token'
export type { CreateJarAuthorizationRequestOptions } from './jar/create-jar-authorization-request'
export { createJarAuthorizationRequest } from './jar/create-jar-authorization-request'
export type {
  ParsedJarRequest,
  ParsedJarRequestOptions,
  VerifiedJarRequest,
  VerifyJarRequestOptions,
} from './jar/handle-jar-request/verify-jar-request'
export { parseJarRequest, verifyJarRequest } from './jar/handle-jar-request/verify-jar-request'
export type { JarAuthorizationRequest } from './jar/z-jar-authorization-request'
export {
  hasRequestUri,
  isJarAuthorizationRequest,
  validateJarRequestParams,
  zJarAuthorizationRequest,
} from './jar/z-jar-authorization-request'
export type { JarRequestObjectPayload } from './jar/z-jar-request-object'
export {
  jwtAuthorizationRequestJwtHeaderTyp,
  signedAuthorizationRequestJwtHeaderTyp,
  zJarRequestObjectPayload,
} from './jar/z-jar-request-object'
export { Oauth2MediaTypes } from './media-types'
export {
  fetchAuthorizationServerMetadata,
  getAuthorizationServerMetadataFromList,
} from './metadata/authorization-server/authorization-server-metadata'
export {
  type AuthorizationServerMetadata,
  zAuthorizationServerMetadata,
  // Ideally we don't export this, but it's needed in openid4vci
} from './metadata/authorization-server/z-authorization-server-metadata'
export { fetchJwks } from './metadata/fetch-jwks-uri'
export { fetchWellKnownMetadata } from './metadata/fetch-well-known-metadata'
export { Oauth2AuthorizationServer, type Oauth2AuthorizationServerOptions } from './Oauth2AuthorizationServer'
export { Oauth2Client, type Oauth2ClientOptions } from './Oauth2Client'
export { Oauth2ResourceServer, type Oauth2ResourceServerOptions } from './Oauth2ResourceServer'
export { type CreatePkceReturn, createPkce, PkceCodeChallengeMethod } from './pkce'
export {
  type ResourceRequestOptions,
  type ResourceRequestResponseNotOk,
  type ResourceRequestResponseOk,
  resourceRequest,
} from './resource-request/make-resource-request'
export {
  type VerifyResourceRequestOptions,
  verifyResourceRequest,
} from './resource-request/verify-resource-request'
export {
  type ClientAuthenticationVerificationOptions,
  type ParseClientAuthenticationOptions,
  type ParsedClientAuthentication,
  type ParsedClientAuthenticationAnonymous,
  type ParsedClientAuthenticationClientAttestationJwt,
  type ParsedClientAuthenticationClientAttestationJwtDpop,
  type ParsedClientAuthenticationClientSecret,
  type ParsedClientAuthenticationNone,
  parseClientAuthentication,
  type VerifiedClientAuthentication,
  type VerifyClientAuthenticationOptions,
  type VerifyRequestClientAuthentication,
  verifyClientAuthentication,
} from './verify-client-authentication'
export {
  type AuthorizationCodeGrantIdentifier,
  authorizationCodeGrantIdentifier,
  type ClientCredentialsGrantIdentifier,
  clientCredentialsGrantIdentifier,
  defaultGrantTypesSupported,
  getGrantTypesSupported,
  type PreAuthorizedCodeGrantIdentifier,
  preAuthorizedCodeGrantIdentifier,
  type RefreshTokenGrantIdentifier,
  refreshTokenGrantIdentifier,
  zAuthorizationCodeGrantIdentifier,
  zClientCredentialsGrantIdentifier,
  zPreAuthorizedCodeGrantIdentifier,
  zRefreshTokenGrantIdentifier,
} from './z-grant-type'
