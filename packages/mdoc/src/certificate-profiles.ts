import { type CertificateProfile, EXTENSION_TYPES, KEY_ALGORITHMS } from '@owf/x509'

/** The extensions that ISO/IEC 18013-5:2021 B.1.1 does not allow in any certificate */
const PROHIBITED_EXTENSIONS = [
  EXTENSION_TYPES.nameConstraints,
  EXTENSION_TYPES.policyMappings,
  EXTENSION_TYPES.policyConstraints,
  EXTENSION_TYPES.freshestCRL,
  EXTENSION_TYPES.inhibitAnyPolicy,
]

const EC_CURVES = [
  KEY_ALGORITHMS['P-256'],
  KEY_ALGORITHMS['P-384'],
  KEY_ALGORITHMS['P-521'],
  KEY_ALGORITHMS.brainpoolP256r1,
  KEY_ALGORITHMS.brainpoolP320r1,
  KEY_ALGORITHMS.brainpoolP384r1,
  KEY_ALGORITHMS.brainpoolP512r1,
]

const EDDSA_KEY_ALGORITHMS = [KEY_ALGORITHMS.Ed25519, KEY_ALGORITHMS.Ed448]

/** id-mdl-kp-mdlDS, the extended key usage of an mDL document signer (ISO/IEC 18013-5:2021 B.1.4) */
const MDL_DOCUMENT_SIGNER_KEY_PURPOSE = '1.0.18013.5.1.2'

/**
 * The certificate profile of an IACA root certificate (ISO/IEC 18013-5:2021 B.1.2), the root certificate of an issuing
 * authority that document signer certificates are issued under. Check it with `validateCertificateProfile` of `@owf/x509`. The signature algorithms name the ECDSA hash, not the
 * curve, so a brainpool curve signed with SHA-256 fits `ES256`; the curve itself is checked through `publicKey`.
 *
 * Verifying an mdoc does not check it, as not every issuer follows the profile. Not covered are how the serial number and
 * the key identifier were generated, the ASN.1 string types of the subject, and the `reasons` and `cRLIssuer` fields of
 * the CRL distribution points.
 */
export const IACA_ROOT_CERTIFICATE_PROFILE: CertificateProfile = {
  signatureAlgorithms: ['ES256', 'ES384', 'ES512'],
  publicKey: { algorithms: EC_CURVES, uncompressed: true },
  maxValidity: { years: 20 },
  selfIssued: true,
  subject: {
    countryName: { required: true },
    commonName: { required: true },
  },
  subjectKeyIdentifier: { critical: false },
  keyUsage: { critical: true, values: ['keyCertSign', 'crlSign'] },
  issuerAlternativeNames: { critical: false, oneOf: ['emails', 'uris'] },
  basicConstraints: { critical: true, cA: true, pathLenConstraint: 0 },
  crlDistributionPoints: { critical: false },
  prohibitedExtensions: PROHIBITED_EXTENSIONS,
}

/**
 * The certificate profile of an mDL document signer certificate (ISO/IEC 18013-5:2021 B.1.4), the certificate that signs
 * the mobile security object. It requires the key purpose of an mDL document signer, so it does not fit document signers
 * of other document types, such as an EU PID. Check it with `validateCertificateProfile` of `@owf/x509`. The signature algorithms name the ECDSA hash, not the
 * curve, so a brainpool curve signed with SHA-256 fits `ES256`; the curve itself is checked through `publicKey`.
 *
 * Verifying an mdoc does not check it, as not every issuer follows the profile. Not covered are how the serial number and
 * the key identifiers were generated, the ASN.1 string types of the subject, and the `reasons` and `cRLIssuer` fields of
 * the CRL distribution points.
 */
export const MDL_DOCUMENT_SIGNER_CERTIFICATE_PROFILE: CertificateProfile = {
  signatureAlgorithms: ['ES256', 'ES384', 'ES512'],
  publicKey: { algorithms: [...EC_CURVES, ...EDDSA_KEY_ALGORITHMS], uncompressed: true },
  maxValidity: { days: 457 },
  subject: {
    countryName: { required: true, sameAsIssuer: true },
    stateOrProvinceName: { sameAsIssuer: true },
    commonName: { required: true },
  },
  authorityKeyIdentifier: { critical: false },
  subjectKeyIdentifier: { critical: false },
  keyUsage: { critical: true, values: ['digitalSignature'] },
  issuerAlternativeNames: { critical: false, oneOf: ['emails', 'uris'] },
  extendedKeyUsage: { critical: true, values: [MDL_DOCUMENT_SIGNER_KEY_PURPOSE] },
  crlDistributionPoints: { critical: false },
  prohibitedExtensions: PROHIBITED_EXTENSIONS,
}
