export {
  CoseKey,
  Curve,
  cborDecode,
  cborEncode,
  DateOnly,
  KeyOps,
  KeyType,
  Mac0,
  ProtectedHeaders,
  RegisteredCwtClaimKey,
  RegisteredCwtHeaderClaimKey,
  Sign1,
  SignatureAlgorithm,
  UnprotectedHeaders,
} from '@owf/cose'
export { StatusListInfo } from '@owf/token-status-list'
export { IACA_ROOT_CERTIFICATE_PROFILE, MDL_DOCUMENT_SIGNER_CERTIFICATE_PROFILE } from './certificate-profiles'
export * from './context'
export * from './holder'
export * from './iso-mdoc-dc-api'
export * from './issuer'
export * from './mdoc'
export { findAgeOverCandidate, parseAgeOverIdentifier } from './utils/ageOver'
export {
  collectDeviceSignedElements,
  type DeviceSignedElement,
  describeUnauthorizedDeviceSignedElements,
  findUnauthorizedDeviceSignedElements,
} from './utils/keyAuthorizations'
export {
  type ClaimMatch,
  type ClaimMatchFailure,
  type ClaimMatchOption,
  type ClaimMatchSuccess,
  type ClaimsMatchFailure,
  type ClaimsMatchResult,
  type ClaimsMatchSuccess,
  type CredentialMatch,
  type CredentialMatchFailure,
  type CredentialMatchSuccess,
  type DeviceRequestAttribution,
  type DeviceRequestMatchFailure,
  type DeviceRequestMatchOptions,
  type DeviceRequestMatchResult,
  type DeviceRequestMatchSuccess,
  type DisclosedElement,
  type DisclosedElementSource,
  type DocRequestMatch,
  type DocRequestMatchFailure,
  type DocRequestMatchOptions,
  type DocRequestMatchSuccess,
  type DocTypeMatchFailure,
  type DocTypeMatchResult,
  type DocTypeMatchSuccess,
  type DocumentClaimsMatchFailure,
  type DocumentClaimsMatchResult,
  type DocumentClaimsMatchSuccess,
  type DocumentMatch,
  type DocumentMatchFailure,
  type DocumentMatchSuccess,
  type ElementMatchOptions,
  type HolderCredential,
  type HolderDeviceRequestMatchFailure,
  type HolderDeviceRequestMatchResult,
  type HolderDeviceRequestMatchSuccess,
  type HolderDocRequestMatch,
  type HolderDocRequestMatchFailure,
  type HolderDocRequestMatchSuccess,
  type InvalidDocRequest,
  type IssuerMatchFailure,
  type IssuerMatchResult,
  type IssuerMatchSuccess,
  matchCredentialsToDeviceRequest,
  matchDeviceRequest,
  reportDeviceRequestMatch,
  type UseCaseMatch,
  type UseCasesMatch,
  type UseCasesSource,
} from './utils/matchDeviceRequest'
export type { DocRequestReaderAuthVerificationResult } from './utils/readerAuth'
export * from './verifier'
