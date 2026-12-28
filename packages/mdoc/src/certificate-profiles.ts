import { type CertificateProfile, KEY_ALGORITHMS } from '@owf/x509'

/** The extensions that ISO/IEC 18013-5:2021 B.1.1 does not allow in any certificate */
const PROHIBITED_EXTENSIONS = [
  '2.5.29.30', // name constraints
  '2.5.29.33', // policy mappings
  '2.5.29.36', // policy constraints
  '2.5.29.46', // freshest CRL
  '2.5.29.54', // inhibit any policy
]

const EC_CURVES = [
  KEY_ALGORITHMS['P-256'],
  KEY_ALGORITHMS['P-384'],
  KEY_ALGORITHMS['P-521'],
  '1.3.36.3.3.2.8.1.1.7', // brainpoolP256r1 (RFC 5639)
  '1.3.36.3.3.2.8.1.1.9', // brainpoolP320r1
  '1.3.36.3.3.2.8.1.1.11', // brainpoolP384r1
  '1.3.36.3.3.2.8.1.1.13', // brainpoolP512r1
]

const EDDSA_KEY_ALGORITHMS = [
  '1.3.101.112', // Ed25519 (RFC 8410)
  '1.3.101.113', // Ed448
]

/**
 * The certificate profile of an IACA root certificate (ISO/IEC 18013-5:2021 B.1.2), the root certificate of an issuing
 * authority that document signer certificates are issued under. Check it with `validateCertificateProfile` of `@owf/x509`.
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
 * of other document types, such as an EU PID. Check it with `validateCertificateProfile` of `@owf/x509`.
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
  // id-mdl-kp-mdlDS
  extendedKeyUsage: { critical: true, values: ['1.0.18013.5.1.2'] },
  crlDistributionPoints: { critical: false },
  prohibitedExtensions: PROHIBITED_EXTENSIONS,
}
