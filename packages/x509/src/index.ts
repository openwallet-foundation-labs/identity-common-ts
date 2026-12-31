/**
 * @owf/x509
 *
 * Environment agnostic X.509 certificate and CRL parsing, creation and verification
 * (RFC 5280). Signing and signature verification are callbacks, so the package runs on
 * servers, in browsers and in React Native without global crypto.
 *
 * @packageDocumentation
 */

export { parseCertificate } from './certificate'
export {
  CERTIFICATE_PROFILE_VALIDATION_CODES,
  type CertificateProfile,
  type CertificateProfileExtension,
  type CertificateProfileSubjectAttribute,
  type CertificateProfileValidationCode,
  type CertificateProfileValidationIssue,
  type CertificateProfileValidationResult,
  validateCertificateProfile,
} from './certificate-profile'
export type { AttributeName, CrlReason, ExtensionType, QcType, SignatureAlgorithm } from './constants'
export {
  ACCESS_METHODS,
  ATTRIBUTE_TYPES,
  CRL_REASONS,
  EXTENSION_TYPES,
  KEY_ALGORITHMS,
  POLICY_QUALIFIERS,
  QC_STATEMENTS,
  QC_TYPES,
  SIGNATURE_ALGORITHMS,
} from './constants'
export { assembleCertificate, createCertificate, prepareCertificate, stringOtherName } from './create'
export type { ParseCrlOptions } from './crl'
export {
  assembleCrl,
  checkRevocation,
  createCrl,
  getRevocationStatus,
  parseCrl,
  prepareCrl,
} from './crl'
export { ecdsaDerToP1363, ecdsaP1363ToDer, publicJwkToSpki } from './der'
export type { CertificateInput, CrlInput, DerInput } from './encoding'
export { PEM_LABELS, toDer, toPem } from './encoding'
export { telephoneNumbers } from './extensions'
export type { NameAttributeInput } from './name'
export { namesEqual } from './name'
export { assembleSignedStructure, verifyCertificateSignature, verifyCrlSignature } from './signature'
export type * from './types'
export { X509Error, type X509ValidationIssue } from './x509-error'
