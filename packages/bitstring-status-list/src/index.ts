/**
 * W3C Bitstring Status List v1.0: create and read status lists, and verify the status of a credential in one. Verifying
 * the proofs of a status list credential is up to the caller, through a callback.
 *
 * @see https://www.w3.org/TR/vc-bitstring-status-list/
 *
 * @packageDocumentation
 */

export type { CreateBitstringStatusListOptions, DecodeBitstringStatusListOptions } from './bitstring-status-list'
export { BitstringStatusList } from './bitstring-status-list'
export type {
  BitstringStatusListValidationCode,
  BitstringStatusListValidationContexts,
  BitstringStatusListValidationIssue,
} from './bitstring-status-list-error'
export {
  BITSTRING_STATUS_LIST_VALIDATION_CODES,
  BitstringStatusListError,
  BitstringStatusListValidationError,
} from './bitstring-status-list-error'
export type {
  BitstringStatusListCredential,
  BitstringStatusListCredentialSubject,
  BitstringStatusListEntry,
  BitstringStatusMessage,
} from './schemas'
export {
  zBitstringStatusListCredential,
  zBitstringStatusListCredentialSubject,
  zBitstringStatusListEntry,
  zBitstringStatusMessage,
} from './schemas'
export type { ValidateBitstringStatusListEntryOptions, ValidateBitstringStatusListEntryResult } from './validate'
export { validateBitstringStatusListEntry } from './validate'
export type {
  BitstringStatusListFetchType,
  VerifyBitstringStatusListCredentialCallback,
  VerifyBitstringStatusListCredentialOptions,
  VerifyBitstringStatusListEntryOptions,
  VerifyBitstringStatusListEntryResult,
} from './verify'
export { verifyBitstringStatusListEntry } from './verify'
