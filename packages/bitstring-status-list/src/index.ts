/**
 * W3C Bitstring Status List v1.0: create and read status lists, and validate the status of a credential in one.
 * Dereferencing a status list credential and verifying its proofs are up to the caller.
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
