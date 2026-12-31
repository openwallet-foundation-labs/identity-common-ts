import { type Sign1, verifyX5t } from '@owf/cose'
import {
  type CommonValidationCode,
  errorMessageValue,
  IdentityError,
  type SchemaValidationCode,
  type ValidationIssue,
  type ValidationIssueOf,
  ValidationIssues,
  type ValidationResult,
} from '@owf/identity-common'
import type { MdocContext } from '../context'
import type { DeviceSignedElement } from '../utils/keyAuthorizations'
import type { DeviceRequestMatchResult, DisclosedElement } from '../utils/matchDeviceRequest'
import { VerificationError } from './errors'

/** Codes for the checks that are specific to an mdoc, next to the common and schema codes */
export const MDOC_VERIFICATION_CODES = {
  /** The docType of a document is not the docType of its mobile security object (ISO/IEC 18013-5 9.3.1) */
  DOC_TYPE_MISMATCH: 'doc_type_mismatch',
  /** The digest of an element is not the digest in the mobile security object */
  DIGEST_MISMATCH: 'digest_mismatch',
  /** A namespace has more than one element with the same identifier (ISO/IEC 18013-5 8.3.2.1.2.2) */
  DUPLICATE_ELEMENT: 'duplicate_element',
  /** `issuing_country` or `issuing_jurisdiction` is not the one of the issuer certificate (ISO/IEC 18013-5 7.2.1) */
  ISSUER_CERTIFICATE_MISMATCH: 'issuer_certificate_mismatch',
  /** The mobile security object was signed outside of the validity period of the issuer certificate */
  SIGNED_OUTSIDE_CERTIFICATE_VALIDITY: 'signed_outside_certificate_validity',
  /** The device key signed elements it is not authorized for (ISO/IEC 18013-5 9.1.3.4) */
  DEVICE_KEY_NOT_AUTHORIZED: 'device_key_not_authorized',
  /** The status of the mdoc in its status list is not Valid, e.g. `1` for Invalid (revoked) or `2` for Suspended */
  STATUS_NOT_VALID: 'status_not_valid',
  /** The identifier of the mdoc is in its list of revoked identifiers */
  IDENTIFIER_REVOKED: 'identifier_revoked',
  /**
   * The status list or identifier list was fetched but does not verify, or can't be verified, e.g. without trusted
   * status certificates. Not a statement about the mdoc. A list that can't be fetched is `fetch_failed`
   */
  STATUS_UNVERIFIED: 'status_unverified',
  /** A warning: the status was not checked, as certificate chain validation is disabled */
  STATUS_NOT_CHECKED: 'status_not_checked',
  /** A doc request asks for more than two `age_over_NN` elements in a namespace (ISO/IEC 18013-5 7.2.5) */
  AGE_OVER_LIMIT_EXCEEDED: 'age_over_limit_exceeded',
  /** The device response does not answer a doc request, or the use cases, of the device request */
  UNSATISFIED_DEVICE_REQUEST: 'unsatisfied_device_request',
  /** A warning: a document discloses elements that were not requested */
  UNREQUESTED_ELEMENTS: 'unrequested_elements',
  /** A warning: documents of a docType that was not requested */
  UNREQUESTED_DOCUMENTS: 'unrequested_documents',
  /** A warning: documents that belong to none of the document sets the use cases are answered with */
  UNATTRIBUTED_DOCUMENTS: 'unattributed_documents',
} as const

/** A code of {@link MDOC_VERIFICATION_CODES} */
export type MdocVerificationCode = (typeof MDOC_VERIFICATION_CODES)[keyof typeof MDOC_VERIFICATION_CODES]

/** The context of the issues with a code of {@link MDOC_VERIFICATION_CODES} */
export interface MdocVerificationContexts {
  doc_type_mismatch: { expected: string; actual: string }
  /** The value in the subject of the issuer certificate, and the one of the element */
  issuer_certificate_mismatch: { expected?: string; actual: unknown }
  signed_outside_certificate_validity: { signed: Date; notBefore: Date; notAfter: Date }
  device_key_not_authorized: { elements: Array<DeviceSignedElement> }
  status_not_valid: { uri: string; idx: number; status: number }
  identifier_revoked: { uri: string; id: Uint8Array }
  /** The issues of the error the verification of the list failed with, if it has any */
  status_unverified: { issues: Array<ValidationIssue> }
  age_over_limit_exceeded: { ageOverIdentifiers: Array<string> }
  /** The whole match, and the doc request or the mandatory use case the issue is about, when it is about one */
  unsatisfied_device_request: { match: DeviceRequestMatchResult; docRequestIndex?: number; useCaseIndex?: number }
  unrequested_elements: { elements: Array<DisclosedElement> }
  /** Indexes into the documents of the device response */
  unrequested_documents: { documentIndexes: Array<number> }
  unattributed_documents: { documentIndexes: Array<number> }
}

type AnyMdocVerificationCode = MdocVerificationCode | CommonValidationCode | SchemaValidationCode

/**
 * A failed check of the verification of an mdoc, or a warning. The `path` has the property names of the verified
 * structure, e.g. `['documents', 0, 'issuerSigned', 'issuerAuth', 'signature']` for a device response.
 */
export type MdocVerificationIssue = ValidationIssueOf<AnyMdocVerificationCode, MdocVerificationContexts>

/** The result of a verification: `valid` when no check failed, and the failed checks and warnings as `issues` */
export type MdocVerificationResult = ValidationResult<MdocVerificationIssue>

/** Collects the issues of a verification */
export class MdocVerificationIssues extends ValidationIssues<AnyMdocVerificationCode, MdocVerificationContexts> {}

/** Return the result of a verification, or throw a {@link VerificationError} with its issues when it is not valid */
export function assertVerified<Result extends MdocVerificationResult>(result: Result): Result {
  if (!result.valid) throw new VerificationError('The verification failed', { issues: result.issues })
  return result
}

/** The message of an error a check failed with. The error can come from a callback, so its message is escaped. */
export const errorReason = (error: unknown) =>
  error instanceof Error ? errorMessageValue(error.message, 1000) : 'Unknown error'

/** The issues of the x5t in the protected header, which is optional but has to match the leaf of the x5chain */
export async function validateX5t(sign1: Sign1, ctx: Pick<MdocContext, 'crypto'>): Promise<MdocVerificationIssue[]> {
  try {
    await verifyX5t(sign1, sign1.certificate, ctx.crypto)
    return []
  } catch (error) {
    // The errors of `@owf/cose` have issues with a common or schema code
    if (error instanceof IdentityError && error.issues.length) return error.issues as MdocVerificationIssue[]
    const issues = new MdocVerificationIssues()
    issues.add({
      code: 'unavailable',
      path: ['protectedHeaders'],
      message: `Unable to verify the x5t: ${errorReason(error)}`,
    })
    return issues.issues
  }
}
