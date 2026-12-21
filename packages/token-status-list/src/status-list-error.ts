import {
  type CommonValidationCode,
  IdentityError,
  type SchemaValidationCode,
  VALIDATION_CODES,
  type ValidationIssueOf,
} from '@owf/identity-common'

/** Codes for the checks of a status list and of the status of a Referenced Token in it */
export const STATUS_LIST_VALIDATION_CODES = {
  /**
   * The status list could not be fetched, with what failed as context. No statement about the status of the
   * Referenced Token can be made (Token Status List § 8.3)
   */
  FETCH_FAILED: VALIDATION_CODES.FETCH_FAILED,
  /** `lst` is not a status list compressed with zlib, or inflates to more bytes than the maximum */
  INVALID_STATUS_LIST: 'invalid_status_list',
  /** The `idx` of a Referenced Token is not an index of the status list (Token Status List § 8.3) */
  INDEX_OUT_OF_RANGE: 'index_out_of_range',
  /** The status at the `idx` of a Referenced Token is not Valid, e.g. `1` for Invalid (revoked) */
  STATUS_NOT_VALID: 'status_not_valid',
  /** Every index of the status list is allocated, so a new status list is needed */
  STATUS_LIST_FULL: 'status_list_full',
} as const

/** A code of {@link STATUS_LIST_VALIDATION_CODES} */
export type StatusListValidationCode = (typeof STATUS_LIST_VALIDATION_CODES)[keyof typeof STATUS_LIST_VALIDATION_CODES]

/** The context of the issues with a code of {@link STATUS_LIST_VALIDATION_CODES} */
export interface StatusListValidationContexts {
  index_out_of_range: { idx: number; totalStatuses: number }
  status_not_valid: { idx: number; status: number }
  status_list_full: { totalStatuses: number }
}

/**
 * An issue of a Status List Token, of its status list, or of the status of a Referenced Token in it. The
 * token and its claims have the schema and common codes, e.g. `claim_value_mismatch` for a `sub` that is
 * not the `uri`.
 */
export type StatusListValidationIssue = ValidationIssueOf<
  StatusListValidationCode | CommonValidationCode | SchemaValidationCode,
  StatusListValidationContexts
>

/**
 * The error of every Status List failure, with an issue for each. A Status List Token that does not
 * validate, a status list that cannot be fetched or decompressed, or a status that is not Valid each have their code.
 */
export class StatusListError extends IdentityError<StatusListValidationIssue> {}
