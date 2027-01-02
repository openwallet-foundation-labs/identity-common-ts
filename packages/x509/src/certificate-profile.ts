import { type ValidationIssueOf, ValidationIssues, type ValidationResult } from '@owf/identity-common'
import { AsnConvert } from '@peculiar/asn1-schema'
import { SubjectPublicKeyInfo } from '@peculiar/asn1-x509'
import { type AttributeName, EXTENSION_TYPES, type SignatureAlgorithm } from './constants'
import { toArrayBuffer } from './encoding'
import type { Certificate, DistinguishedName, KeyUsageType, ParsedPublicKey } from './types'

/** An extension of a certificate profile, and whether it must be critical or must not be */
export interface CertificateProfileExtension {
  critical: boolean
  /**
   * The certificate must have the extension. Defaults to `true`. With `false` the extension is optional: it may be
   * absent, and when it is present its criticality and value are still checked. An extension that a profile does
   * not list at all is allowed as long as it is not critical.
   */
  required?: boolean
}

/** An attribute of the subject. An attribute that is neither `required` nor `sameAsIssuer` does not have to be listed */
export interface CertificateProfileSubjectAttribute {
  required?: boolean
  /** The attribute must have the value it has in the issuer. If it is not `required`, only when the issuer has it */
  sameAsIssuer?: boolean
}

/**
 * The requirements of a certificate profile, for {@link validateCertificateProfile}. A property that is left out is not
 * checked, except that an extension that is not listed must not be critical.
 */
export interface CertificateProfile {
  /** The signature algorithm of the certificate. For ECDSA this names the hash, not the curve, see
   * `SIGNATURE_ALGORITHMS`: check the curve through `publicKey` */
  signatureAlgorithms?: SignatureAlgorithm[]
  publicKey?: {
    /** OIDs of the allowed named curves for EC keys, and of the allowed algorithms for other keys */
    algorithms: string[]
    /** The point of an EC key must not be compressed */
    uncompressed?: boolean
  }
  /** The longest time between `notBefore` and `notAfter` */
  maxValidity?: { years?: number; days?: number }
  /** The issuer must be the subject, as in a root certificate */
  selfIssued?: boolean
  /** The attributes to check. A `countryName` must also be two upper case letters (ISO 3166-1 alpha-2) */
  subject?: Partial<Record<AttributeName, CertificateProfileSubjectAttribute>>

  subjectKeyIdentifier?: CertificateProfileExtension
  authorityKeyIdentifier?: CertificateProfileExtension
  /** The key usage must have exactly these `values` */
  keyUsage?: CertificateProfileExtension & { values: KeyUsageType[] }
  /** The extended key usage must have at least these `values` */
  extendedKeyUsage?: CertificateProfileExtension & { values: string[] }
  basicConstraints?: CertificateProfileExtension & { cA: boolean; pathLenConstraint?: number }
  /** The issuer alternative name must have a name of at least one of these forms */
  issuerAlternativeNames?: CertificateProfileExtension & { oneOf: ('emails' | 'uris')[] }
  /** The CRL distribution points must have a URI */
  crlDistributionPoints?: CertificateProfileExtension
  /** OIDs of extensions that the certificate must not have, critical or not */
  prohibitedExtensions?: string[]
}

export const CERTIFICATE_PROFILE_VALIDATION_CODES = {
  UNSUPPORTED_VERSION: 'unsupported_version',
  INVALID_SERIAL_NUMBER: 'invalid_serial_number',
  UNSUPPORTED_SIGNATURE_ALGORITHM: 'unsupported_signature_algorithm',
  /** The public key has an algorithm or curve that is not allowed, or is a compressed point */
  UNSUPPORTED_PUBLIC_KEY: 'unsupported_public_key',
  VALIDITY_PERIOD_TOO_LONG: 'validity_period_too_long',
  NOT_SELF_ISSUED: 'not_self_issued',
  /** With the `attribute` as context */
  MISSING_SUBJECT_ATTRIBUTE: 'missing_subject_attribute',
  /** The subject does not have the value of the issuer, with the `attribute` as context */
  SUBJECT_ATTRIBUTE_MISMATCH: 'subject_attribute_mismatch',
  /** The `countryName` of the subject is not two upper case letters */
  INVALID_COUNTRY_NAME: 'invalid_country_name',
  /** With the `oid` of the extension as context */
  MISSING_EXTENSION: 'missing_extension',
  /** An extension is critical and must not be, or the other way around, with its `oid` as context */
  INVALID_EXTENSION_CRITICALITY: 'invalid_extension_criticality',
  /** An extension does not have the value that the profile requires, with its `oid` as context */
  INVALID_EXTENSION_VALUE: 'invalid_extension_value',
  /** With the `oid` of the extension as context */
  PROHIBITED_EXTENSION: 'prohibited_extension',
} as const

export type CertificateProfileValidationCode =
  (typeof CERTIFICATE_PROFILE_VALIDATION_CODES)[keyof typeof CERTIFICATE_PROFILE_VALIDATION_CODES]

interface CertificateProfileValidationContexts {
  missing_subject_attribute: { attribute: AttributeName }
  subject_attribute_mismatch: { attribute: AttributeName }
  missing_extension: { oid: string }
  invalid_extension_criticality: { oid: string }
  invalid_extension_value: { oid: string }
  prohibited_extension: { oid: string }
}

/** An issue of {@link validateCertificateProfile}. `path` points into the {@link Certificate} */
export type CertificateProfileValidationIssue = ValidationIssueOf<
  CertificateProfileValidationCode,
  CertificateProfileValidationContexts
>

/** `valid` when the certificate conforms to the profile */
export type CertificateProfileValidationResult = ValidationResult<CertificateProfileValidationIssue>

const C = CERTIFICATE_PROFILE_VALIDATION_CODES

type Issues = ValidationIssues<CertificateProfileValidationCode, CertificateProfileValidationContexts>

/** The extensions a profile can list, by their property in the {@link Certificate} */
const PROFILE_EXTENSIONS = {
  subjectKeyIdentifier: { oid: EXTENSION_TYPES.subjectKeyIdentifier, name: 'subject key identifier' },
  authorityKeyIdentifier: { oid: EXTENSION_TYPES.authorityKeyIdentifier, name: 'authority key identifier' },
  keyUsage: { oid: EXTENSION_TYPES.keyUsage, name: 'key usage' },
  extendedKeyUsage: { oid: EXTENSION_TYPES.extendedKeyUsage, name: 'extended key usage' },
  basicConstraints: { oid: EXTENSION_TYPES.basicConstraints, name: 'basic constraints' },
  issuerAlternativeNames: { oid: EXTENSION_TYPES.issuerAlternativeName, name: 'issuer alternative name' },
  crlDistributionPoints: { oid: EXTENSION_TYPES.cRLDistributionPoints, name: 'CRL distribution points' },
} as const

type ProfileExtensionName = keyof typeof PROFILE_EXTENSIONS

/**
 * Check the content of a certificate against a certificate profile, such as the ones of `@owf/mdoc` for ISO/IEC 18013-5.
 * Besides the profile, the certificate must be an X.509 v3 certificate with a positive serial number of at most 20 octets
 * (RFC 5280 clauses 4.1.2.1 and 4.1.2.2).
 *
 * This does not verify the signature or the chain, nor whether the certificate is valid now, revoked or trusted.
 */
export function validateCertificateProfile(
  certificate: Certificate,
  profile: CertificateProfile
): CertificateProfileValidationResult {
  const issues: Issues = new ValidationIssues()

  if (certificate.version !== 3) {
    issues.add({
      code: C.UNSUPPORTED_VERSION,
      path: ['version'],
      message: 'Certificate must be an X.509 v3 certificate',
    })
  }

  if (!isPositiveSerialNumber(certificate.serialNumber)) {
    issues.add({
      code: C.INVALID_SERIAL_NUMBER,
      path: ['serialNumber'],
      message: 'Serial number must be positive and at most 20 octets long',
    })
  }

  const { signatureAlgorithms, publicKey, maxValidity } = profile
  if (
    signatureAlgorithms &&
    !(certificate.signatureAlgorithmName && signatureAlgorithms.includes(certificate.signatureAlgorithmName))
  ) {
    issues.add({
      code: C.UNSUPPORTED_SIGNATURE_ALGORITHM,
      path: ['signatureAlgorithm'],
      message: `Certificate must be signed with ${signatureAlgorithms.join(', ')}`,
    })
  }

  if (publicKey && !isAllowedPublicKey(certificate.publicKey, publicKey)) {
    issues.add({
      code: C.UNSUPPORTED_PUBLIC_KEY,
      path: ['publicKey'],
      message: `Public key must have an algorithm or curve of the profile${publicKey.uncompressed ? ', and must not be a compressed point' : ''}`,
    })
  }

  if (maxValidity && certificate.notAfter > addValidity(certificate.notBefore, maxValidity)) {
    issues.add({
      code: C.VALIDITY_PERIOD_TOO_LONG,
      path: ['notAfter'],
      message: 'Certificate is valid for longer than the profile allows',
    })
  }

  // Not `namesEqual`, which ignores case and whitespace: the names of a self-issued certificate are identical
  if (profile.selfIssued && certificate.issuer.rfc4514 !== certificate.subject.rfc4514) {
    issues.add({
      code: C.NOT_SELF_ISSUED,
      path: ['issuer'],
      message: 'The issuer must be the subject of the certificate',
    })
  }

  validateSubject(issues, certificate, profile.subject ?? {})
  validateExtensions(issues, certificate, profile)
  return issues.result()
}

/** A positive serial number of at most 20 octets (RFC 5280 clause 4.1.2.2), as the hex of its DER value, which
 * is negative when its first bit is set. One linear scan, so untrusted input cannot make it backtrack. */
function isPositiveSerialNumber(serialNumber: string): boolean {
  if (serialNumber.length === 0 || serialNumber.length > 40 || serialNumber.length % 2 !== 0) return false
  let nonZero = false
  for (let index = 0; index < serialNumber.length; index++) {
    const char = serialNumber[index]
    const isDigit = char >= '0' && char <= '9'
    const isHexLetter = (char >= 'a' && char <= 'f') || (char >= 'A' && char <= 'F')
    if (!isDigit && !isHexLetter) return false
    if (index === 0 && char > '7') return false
    if (char !== '0') nonZero = true
  }
  return nonZero
}

/** Two upper case letters (ISO 3166-1 alpha-2), without a regular expression on untrusted input */
function isCountryName(value: string): boolean {
  return value.length === 2 && [...value].every((char) => char >= 'A' && char <= 'Z')
}

function isAllowedPublicKey(
  { algorithm, namedCurve, spki }: ParsedPublicKey,
  { algorithms, uncompressed }: NonNullable<CertificateProfile['publicKey']>
): boolean {
  if (!algorithms.includes(namedCurve ?? algorithm)) return false
  if (!uncompressed || namedCurve === undefined) return true
  // An uncompressed point starts with 04, and a compressed one with 02 or 03 (SEC 1 section 2.3.3)
  const { subjectPublicKey } = AsnConvert.parse(toArrayBuffer(spki), SubjectPublicKeyInfo)
  return new Uint8Array(subjectPublicKey)[0] === 0x04
}

function addValidity(date: Date, { years = 0, days = 0 }: NonNullable<CertificateProfile['maxValidity']>): Date {
  const result = new Date(date)
  result.setUTCFullYear(date.getUTCFullYear() + years, date.getUTCMonth(), date.getUTCDate() + days)
  return result
}

/** All values of an attribute, as a name can repeat it */
function attributeValues(name: DistinguishedName, attribute: AttributeName): string[] {
  return name.attributes.filter((a) => a.name === attribute).map((a) => a.value)
}

function validateSubject(
  issues: Issues,
  { subject, issuer }: Certificate,
  attributes: NonNullable<CertificateProfile['subject']>
) {
  for (const attribute of Object.keys(attributes) as AttributeName[]) {
    const { required, sameAsIssuer } = attributes[attribute] ?? {}
    const values = attributeValues(subject, attribute)
    const issuerValues = attributeValues(issuer, attribute)
    const same = values.length === issuerValues.length && values.every((value, index) => value === issuerValues[index])
    if (required && !values.some((value) => value)) {
      issues.add({
        code: C.MISSING_SUBJECT_ATTRIBUTE,
        path: ['subject', attribute],
        message: `Subject has no ${attribute}`,
        context: { attribute },
      })
    } else if (sameAsIssuer && !same && (required || issuerValues.some((value) => value))) {
      issues.add({
        code: C.SUBJECT_ATTRIBUTE_MISMATCH,
        path: ['subject', attribute],
        message: `Subject ${attribute} must be the ${attribute} of the issuer`,
        context: { attribute },
      })
    }
    // X.520 clause 6.3.1, with the ISO 3166-1 alpha-2 codes
    if (attribute === 'countryName' && values.some((value) => value && !isCountryName(value))) {
      issues.add({
        code: C.INVALID_COUNTRY_NAME,
        path: ['subject', attribute],
        message: 'Subject countryName must be two upper case letters (ISO 3166-1 alpha-2)',
      })
    }
  }
}

function validateExtensions(issues: Issues, certificate: Certificate, profile: CertificateProfile) {
  const listed = (Object.keys(PROFILE_EXTENSIONS) as ProfileExtensionName[]).filter((property) => profile[property])

  for (const property of listed) {
    const { oid, name } = PROFILE_EXTENSIONS[property]
    const critical = profile[property]?.critical
    const extension = certificate.extensions.find((e) => e.oid === oid)
    if (!extension) {
      if (profile[property]?.required === false) continue
      issues.add({
        code: C.MISSING_EXTENSION,
        path: [property],
        message: `Certificate has no ${name} extension`,
        context: { oid },
      })
      continue
    }
    if (extension.critical !== critical) {
      issues.add({
        code: C.INVALID_EXTENSION_CRITICALITY,
        path: [property],
        message: `The ${name} extension must ${critical ? '' : 'not '}be critical`,
        context: { oid },
      })
    }
    const requirement = unmetRequirement(certificate, profile, property)
    if (requirement) {
      issues.add({
        code: C.INVALID_EXTENSION_VALUE,
        path: [property],
        message: `The ${name} extension must have ${requirement}`,
        context: { oid },
      })
    }
  }

  certificate.extensions.forEach(({ oid, critical }, index) => {
    if (profile.prohibitedExtensions?.includes(oid)) {
      issues.add({
        code: C.PROHIBITED_EXTENSION,
        path: ['extensions', index],
        message: 'Certificate has an extension that the profile does not allow',
        context: { oid },
      })
    } else if (critical && !listed.some((property) => PROFILE_EXTENSIONS[property].oid === oid)) {
      issues.add({
        code: C.INVALID_EXTENSION_CRITICALITY,
        path: ['extensions', index],
        message: 'An extension that is not in the profile must not be critical',
        context: { oid },
      })
    }
  })
}

/** What the value of an extension must have and does not have, or `undefined` when it conforms to the profile */
function unmetRequirement(
  certificate: Certificate,
  profile: CertificateProfile,
  property: ProfileExtensionName
): string | undefined {
  switch (property) {
    case 'subjectKeyIdentifier':
      return certificate.subjectKeyIdentifier ? undefined : 'a key identifier'
    case 'authorityKeyIdentifier':
      return certificate.authorityKeyIdentifier ? undefined : 'a key identifier'
    case 'keyUsage': {
      const values = profile.keyUsage?.values ?? []
      const actual = certificate.keyUsage ?? []
      const same = actual.length === values.length && values.every((value) => actual.includes(value))
      return same ? undefined : `${values.join(' and ')} only`
    }
    case 'extendedKeyUsage': {
      const values = profile.extendedKeyUsage?.values ?? []
      const missing = values.filter((value) => !certificate.extendedKeyUsage?.includes(value))
      return missing.length ? `the key purpose ${missing.join(' and ')}` : undefined
    }
    case 'basicConstraints': {
      const { cA, pathLenConstraint } = profile.basicConstraints ?? {}
      const actual = certificate.basicConstraints
      if (actual?.cA !== cA) return `cA ${cA}`
      const samePathLen = pathLenConstraint === undefined || actual?.pathLenConstraint === pathLenConstraint
      return samePathLen ? undefined : `a pathLenConstraint of ${pathLenConstraint}`
    }
    case 'issuerAlternativeNames': {
      const oneOf = profile.issuerAlternativeNames?.oneOf ?? []
      const some = oneOf.some((form) => certificate.issuerAlternativeNames[form].length > 0)
      return some ? undefined : `one of ${oneOf.join(', ')}`
    }
    case 'crlDistributionPoints':
      return certificate.crlDistributionPoints.length ? undefined : 'a URI'
  }
}
