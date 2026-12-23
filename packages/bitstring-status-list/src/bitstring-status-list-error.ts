import {
  IdentityError,
  type SchemaValidationCode,
  VALIDATION_CODES,
  ValidationError,
  type ValidationIssueOf,
} from '@owf/identity-common'

/**
 * Thrown when a status list can't be created, read or changed as asked, e.g. for an index that is not one of the list
 * or a status that doesn't fit in its `statusSize`.
 */
export class BitstringStatusListError extends IdentityError {}

/**
 * Codes for the checks of the status of a credential in a status list (W3C Bitstring Status List v1.0 section 3.2).
 * Each one names the error of the specification it stands for. A value that is malformed, a MALFORMED_VALUE_ERROR
 * (section 3), gets a schema code such as `missing_value` or `invalid_value` instead, or `invalid_encoded_list`.
 */
export const BITSTRING_STATUS_LIST_VALIDATION_CODES = {
  /**
   * The status list credential could not be fetched from the `statusListCredential` URL, with what failed as context.
   * A STATUS_RETRIEVAL_ERROR
   */
  FETCH_FAILED: VALIDATION_CODES.FETCH_FAILED,
  /** The callback did not verify the status list credential, e.g. its proof or its issuer. A STATUS_VERIFICATION_ERROR */
  STATUS_LIST_CREDENTIAL_NOT_VERIFIED: 'status_list_credential_not_verified',
  /** The status list credential is not valid before its `validFrom`, as `validFrom` context. A STATUS_VERIFICATION_ERROR */
  NOT_YET_VALID: VALIDATION_CODES.NOT_YET_VALID,
  /** The status list credential is not valid after its `validUntil`, as `expiredAt` context. A STATUS_VERIFICATION_ERROR */
  EXPIRED: VALIDATION_CODES.EXPIRED,
  /**
   * `encodedList` is not a GZIP-compressed bitstring encoded as multibase base64url without padding, or expands to more
   * bytes than the maximum. A MALFORMED_VALUE_ERROR (sections 2.2 and 3.4)
   */
  INVALID_ENCODED_LIST: 'invalid_encoded_list',
  /** The `statusPurpose` of the entry is not one of the status list credential. A STATUS_VERIFICATION_ERROR */
  STATUS_PURPOSE_MISMATCH: 'status_purpose_mismatch',
  /** The status list has fewer entries of `statusSize` bits than the minimum. A STATUS_LIST_LENGTH_ERROR */
  STATUS_LIST_TOO_SHORT: 'status_list_too_short',
  /** The `statusListIndex` of the entry is not an index of the status list. A RANGE_ERROR */
  INDEX_OUT_OF_RANGE: 'index_out_of_range',
} as const

/** A code of {@link BITSTRING_STATUS_LIST_VALIDATION_CODES} */
export type BitstringStatusListValidationCode =
  (typeof BITSTRING_STATUS_LIST_VALIDATION_CODES)[keyof typeof BITSTRING_STATUS_LIST_VALIDATION_CODES]

/** The context of the issues with a code of {@link BITSTRING_STATUS_LIST_VALIDATION_CODES} */
export interface BitstringStatusListValidationContexts {
  status_purpose_mismatch: { statusPurpose: string; statusPurposes: string[] }
  status_list_too_short: { numberOfEntries: number; minimumNumberOfEntries: number }
  index_out_of_range: { statusListIndex: string; numberOfEntries: number }
}

/** An issue of the status of a credential in a status list, or of the entry or status list credential it checks */
export type BitstringStatusListValidationIssue = ValidationIssueOf<
  BitstringStatusListValidationCode | SchemaValidationCode,
  BitstringStatusListValidationContexts
>

/**
 * Thrown when the status of a credential can't be read from a status list, with the `issues` of the validation. The
 * message lists the errors among them.
 */
export class BitstringStatusListValidationError extends ValidationError<BitstringStatusListValidationIssue> {}
