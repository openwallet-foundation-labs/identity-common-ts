import { IdentityError } from '@owf/identity-common'
import type { VerificationAssessment, VerificationCallback } from './check-callback.js'

// biome-ignore format: no explanation
export class MdlError extends IdentityError {}

export class MdlParseError extends MdlError {}
export class EitherSignatureOrMacMustBeProvidedError extends MdlError {}

/**
 * ISO/IEC 18013-5 9.1.3.4 forbids an mdoc from authenticating device-signed elements its device key
 * is not authorized for in the MSO's `KeyAuthorizations`. Creating such a response would produce
 * one every conformant mdoc reader has to reject, so it is refused up front.
 */
export class DeviceKeyNotAuthorizedError extends MdlError {}

/**
 * An element to disclose in a device response is requested, but the document cannot disclose it:
 * the issuer did not sign it, and no device-signed value the device key is authorized for was
 * provided.
 */
export class MissingRequestedElementError extends MdlError {}

/**
 * The elements selected for disclosure in a device response do not fit the doc request: an element
 * is selected that the doc request does not ask for, or a selected element is answered with the same
 * age attestation as a requested element that is left out.
 */
export class InvalidElementSelectionError extends MdlError {}

/**
 * The documents of a device response do not answer the device request the way its request
 * information asks (ISO/IEC TS 23220-4 7.2.1.3): a document comes from an issuer the doc request
 * does not accept, more than one document answers a doc request that requires a unique document
 * set, the documents leave a mandatory use case of the device request unsatisfied, or every use
 * case, or the response is larger than the reader accepts.
 */
export class UnsatisfiedDeviceRequestError extends MdlError {}

/**
 * A credential is used to answer a doc request for another docType: the docType of its mobile
 * security object is not the docType the doc request asks for.
 */
export class DocTypeMismatchError extends MdlError {}

/**
 * ISO/IEC 18013-5 7.2.5: "an mDL reader shall not request more than two age_over_NN data elements".
 * Thrown when creating an items request that asks for more than two in a namespace, and when a
 * device response would disclose more than two in a namespace, as together they narrow down the age
 * of the holder.
 */
export class AgeOverLimitExceededError extends MdlError {}

/**
 * The options to match a device request with do not fit the device request: they refer to a doc
 * request the device request does not have, or to the same doc request more than once.
 */
export class InvalidDeviceRequestMatchOptionsError extends MdlError {}
export class AtLeastOneCertificateRequiredError extends MdlError {}

/**
 * ISO/IEC 18013-5 8.3.2.1.2.2: a namespace must not have two or more elements with the same element
 * identifier.
 */
export class DuplicateElementIdentifierError extends MdlError {}

/**
 * The data elements to issue in a namespace of the mDL (ISO/IEC 18013-5 7.2) or the EU PID (PID Rulebook 3.1) are not
 * what it specifies: a required element is missing, one has an invalid value, or one is not defined. The `issues` say
 * which, with the element identifier as the first segment of their `path`.
 */
export class InvalidDataElementsError extends MdlError {}

/**
 * ISO/IEC 18013-5 9.1.2.4: "The validFrom element shall be equal or later than the signed element",
 * and "the validUntil element shall be later than the validFrom element".
 */
export class InvalidValidityInfoError extends MdlError {}

/**
 * ISO/IEC 18013-5 9.1.3.5: the device MAC shall use HMAC 256/256.
 */
export class UnsupportedDeviceMacAlgorithmError extends MdlError {}

/**
 * The mdoc context has no `crypto.deviceMac`, which device MAC authentication needs.
 */
export class DeviceMacNotSupportedError extends MdlError {}
export class SignatureAlgorithmDoesNotMatchSigningKeyAlgorithmError extends MdlError {}
export class UnableToExtractX5ChainFromCwtError extends MdlError {}
export class NoPublicKeySetOnStatusListError extends MdlError {}
export class InvalidSignatureError extends MdlError {}

/**
 * RFC 9360: the end-entity certificate "MUST be integrity protected by COSE". An `x5chain` in the
 * unprotected header is therefore only accepted when a protected `x5t` matches its leaf.
 */
export class UnprotectedX5ChainNotBoundError extends MdlError {}

/**
 * @deprecated A status list served as a JWT is now verified as a fallback rather than rejected, so
 * this error is no longer thrown.
 */
export class JwtNotSupportForStatusListError extends MdlError {}
export class TrustedRevocationCertificatesMustContainAtleastOneCertificateError extends MdlError {}
export class UnableToExtractX5ChainFromIdentifierListError extends MdlError {}
export class InvalidIdentifierListSignatureError extends MdlError {}
export class IdentifierFoundInRevokedListError extends MdlError {}

/**
 * An MSO revocation list — status list or identifier list — could not be used. Either one of the
 * claim requirements from ISO/IEC 18013-5 second edition 12.3.6 / the Token Status List
 * specification was not met (missing or mismatched subject, missing or passed expiration, or an
 * issuance time in the future), or a status list served as a JWT is malformed: not a well-formed
 * JWS, an unsupported `alg` or a `crit` header, or no readable `status_list`. Most of those JWT
 * checks run before the signature is verified, so this error does not by itself mean the list was
 * signed by its issuer.
 */
export class InvalidRevocationListError extends MdlError {}

/**
 * The status list was verified, but the status of the MSO in it is not Valid, which ISO/IEC
 * 18013-5 second edition 12.3.6.1 requires. Unlike a list that fails verification, this is a
 * statement about the mdoc (Token Status List § 7 and § 8.3), so `uri`, `idx` and `status` are
 * carried as data rather than only in the message. It extends `InvalidRevocationListError`,
 * which a status that is not Valid was reported as before.
 */
export class StatusListEntryNotValidError extends InvalidRevocationListError {
  public readonly uri: string
  public readonly idx: number
  /** The status at `idx`, e.g. `1` for Invalid (revoked) or `2` for Suspended. */
  public readonly status: number

  public constructor(message: string, { uri, idx, status }: { uri: string; idx: number; status: number }) {
    super(message)
    this.uri = uri
    this.idx = idx
    this.status = status
  }
}

/**
 * ISO/IEC TS 18013-7:2025 C.5 requires the mdoc to abort when the DC API did not provide an origin,
 * as the session transcript — and thus the anti-relay binding — cannot be computed without it.
 */
export class MissingOriginError extends MdlError {}

/**
 * The origin is not an origin as the DC API provides it: the ASCII serialization of an origin
 * (`scheme://host[:port]`), without a path, a trailing slash or a default port. The session transcript
 * binds the exact origin, so any other form would not match the origin the other party uses.
 */
export class InvalidOriginError extends MdlError {}
export class HpkeNotSupportedError extends MdlError {}

/**
 * The request or response payload handed over the DC API did not have the shape Annex C defines.
 */
export class InvalidDcApiRequestError extends MdlError {}
export class InvalidDcApiResponseError extends MdlError {}
export class InvalidEncryptionInfoError extends MdlError {}
export class InvalidEncryptedResponseError extends MdlError {}

/**
 * A verification check failed.
 *
 * Verification reports every check it runs through a {@link VerificationCallback}; the default
 * callback turns the first `FAILED` check into this error. `assessment` is that check, including
 * the structured `result` of the checks that produce one, so that a caller which does not collect
 * the checks itself does not have to parse the message to learn what failed.
 */
export class VerificationError extends MdlError {
  public readonly assessment: VerificationAssessment

  public constructor(message: string, assessment: VerificationAssessment) {
    super(message)
    this.assessment = assessment
  }
}
