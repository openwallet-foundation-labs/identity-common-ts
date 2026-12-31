import { describe, expect, it } from 'vitest'
import {
  type AttributeName,
  type Certificate,
  type CertificateProfile,
  type DistinguishedName,
  KEY_ALGORITHMS,
  parseCertificate,
  validateCertificateProfile,
} from '../index'
import { CA_CERTIFICATE_PEM, ISSUER_ALT_NAME_CERTIFICATE_PEM, OPENSSL_LEAF_CERTIFICATE_PEM } from './fixtures.mjs'

const leaf = parseCertificate(OPENSSL_LEAF_CERTIFICATE_PEM)
const ca = parseCertificate(CA_CERTIFICATE_PEM)

/** A profile that the leaf certificate conforms to */
const profile: CertificateProfile = {
  signatureAlgorithms: ['ES256'],
  publicKey: { algorithms: [KEY_ALGORITHMS['P-256']], uncompressed: true },
  maxValidity: { years: 10 },
  subject: {
    countryName: { required: true, sameAsIssuer: true },
    stateOrProvinceName: { sameAsIssuer: true },
    commonName: { required: true },
  },
  subjectKeyIdentifier: { critical: false },
  authorityKeyIdentifier: { critical: false },
  keyUsage: { critical: true, values: ['digitalSignature'] },
  basicConstraints: { critical: true, cA: false },
  crlDistributionPoints: { critical: false },
}

/** A profile that the CA certificate conforms to */
const profileOfCa: CertificateProfile = {
  keyUsage: { critical: true, values: ['keyCertSign', 'crlSign'] },
  basicConstraints: { critical: true, cA: true, pathLenConstraint: 0 },
}

const conforms = { valid: true, issues: [] }

const codes = (certificate: Certificate, changes: CertificateProfile = {}) =>
  validateCertificateProfile(certificate, { ...profile, ...changes }).issues.map(({ code, path }) => [
    code,
    path.join('.'),
  ])

const withAttribute = (name: DistinguishedName, attribute: AttributeName, value?: string): DistinguishedName => ({
  ...name,
  attributes: [
    ...name.attributes.filter((a) => a.name !== attribute),
    ...(value === undefined ? [] : [{ type: '', name: attribute, value }]),
  ],
})
const withSubject = (attribute: AttributeName, value?: string): Certificate => ({
  ...leaf,
  subject: withAttribute(leaf.subject, attribute, value),
})
const withIssuer = (attribute: AttributeName, value?: string): Certificate => ({
  ...leaf,
  issuer: withAttribute(leaf.issuer, attribute, value),
})
const withExtension = (oid: string, critical: boolean): Certificate => ({
  ...leaf,
  extensions: [...leaf.extensions.filter((e) => e.oid !== oid), { oid, critical, value: new Uint8Array() }],
})

describe('validateCertificateProfile', () => {
  it('accepts a certificate that conforms to the profile', () => {
    expect(validateCertificateProfile(leaf, profile)).toEqual(conforms)
  })

  it('only checks what is in the profile', () => {
    expect(validateCertificateProfile(parseCertificate(ISSUER_ALT_NAME_CERTIFICATE_PEM), {})).toEqual(conforms)
  })

  it('reports every issue, with the extension or attribute as context', () => {
    expect(validateCertificateProfile(ca, { ...profile, subject: { givenName: { required: true } } })).toEqual({
      valid: false,
      issues: [
        {
          severity: 'error',
          code: 'missing_subject_attribute',
          path: ['subject', 'givenName'],
          message: 'Subject has no givenName',
          context: { attribute: 'givenName' },
        },
        {
          severity: 'error',
          code: 'missing_extension',
          path: ['authorityKeyIdentifier'],
          message: 'Certificate has no authority key identifier extension',
          context: { oid: '2.5.29.35' },
        },
        {
          severity: 'error',
          code: 'invalid_extension_value',
          path: ['keyUsage'],
          message: 'The key usage extension must have digitalSignature only',
          context: { oid: '2.5.29.15' },
        },
        {
          severity: 'error',
          code: 'invalid_extension_value',
          path: ['basicConstraints'],
          message: 'The basic constraints extension must have cA false',
          context: { oid: '2.5.29.19' },
        },
        {
          severity: 'error',
          code: 'missing_extension',
          path: ['crlDistributionPoints'],
          message: 'Certificate has no CRL distribution points extension',
          context: { oid: '2.5.29.31' },
        },
      ],
    })
  })

  it('always checks the version and the serial number (RFC 5280 clauses 4.1.2.1 and 4.1.2.2)', () => {
    expect(codes({ ...leaf, version: 1 })).toEqual([['unsupported_version', 'version']])
    for (const serialNumber of ['00', '0000', '80', '', '0', 'zz', `01${'00'.repeat(20)}`]) {
      expect(codes({ ...leaf, serialNumber })).toEqual([['invalid_serial_number', 'serialNumber']])
    }
    for (const serialNumber of ['01', '0080', `7f${'ff'.repeat(19)}`]) {
      expect(codes({ ...leaf, serialNumber })).toEqual([])
    }
  })

  it('checks the signature algorithm', () => {
    const issue = [['unsupported_signature_algorithm', 'signatureAlgorithm']]
    expect(codes(leaf, { signatureAlgorithms: ['ES384', 'ES512'] })).toEqual(issue)
    // An algorithm that this package does not know, such as Ed25519
    expect(codes({ ...leaf, signatureAlgorithmName: undefined })).toEqual(issue)
  })

  it('checks the curve or algorithm of the public key', () => {
    const issue = [['unsupported_public_key', 'publicKey']]
    const { spki } = leaf.publicKey
    expect(codes(leaf, { publicKey: { algorithms: [KEY_ALGORITHMS['P-384']] } })).toEqual(issue)
    // An EC key without a named curve is not allowed by the OID of a curve
    expect(codes({ ...leaf, publicKey: { algorithm: KEY_ALGORITHMS.ecPublicKey, spki } })).toEqual(issue)

    const rsa = { ...leaf, publicKey: { algorithm: KEY_ALGORITHMS.rsaEncryption, spki } }
    expect(codes(rsa)).toEqual(issue)
    expect(codes(rsa, { publicKey: { algorithms: [KEY_ALGORITHMS.rsaEncryption], uncompressed: true } })).toEqual([])
  })

  it('checks that the public key is not a compressed point', () => {
    const { algorithms } = profile.publicKey ?? { algorithms: [] }
    // 02 and 03 are the first byte of a compressed point (SEC 1 section 2.3.3), 65 bytes from the end of this key
    for (const firstByte of [0x02, 0x03]) {
      const spki = leaf.publicKey.spki.slice()
      spki[spki.length - 65] = firstByte
      const compressed = { ...leaf, publicKey: { ...leaf.publicKey, spki } }
      expect(codes(compressed)).toEqual([['unsupported_public_key', 'publicKey']])
      expect(codes(compressed, { publicKey: { algorithms } })).toEqual([])
    }
  })

  it('checks the validity period', () => {
    const notBefore = new Date('2024-02-29T00:00:00Z')
    const issue = [['validity_period_too_long', 'notAfter']]
    const years = { maxValidity: { years: 20 } }
    expect(codes({ ...leaf, notBefore, notAfter: new Date('2044-02-29T00:00:00Z') }, years)).toEqual([])
    expect(codes({ ...leaf, notBefore, notAfter: new Date('2044-02-29T00:00:01Z') }, years)).toEqual(issue)
    const days = { maxValidity: { days: 457 } }
    expect(codes({ ...leaf, notBefore, notAfter: new Date('2025-05-31T00:00:00Z') }, days)).toEqual([])
    expect(codes({ ...leaf, notBefore, notAfter: new Date('2025-05-31T00:00:01Z') }, days)).toEqual(issue)
  })

  it('checks that the certificate is self-issued', () => {
    expect(codes(leaf, { selfIssued: true })).toEqual([['not_self_issued', 'issuer']])
    const issuer = { ...ca.issuer, rfc4514: ca.issuer.rfc4514.toUpperCase() }
    expect(validateCertificateProfile({ ...ca, issuer }, { ...profileOfCa, selfIssued: true }).valid).toBe(false)
    expect(validateCertificateProfile(ca, { ...profileOfCa, selfIssued: true })).toEqual(conforms)
  })

  it('checks the attributes of the subject', () => {
    const missing = (attribute: string) => [['missing_subject_attribute', `subject.${attribute}`]]
    const mismatch = (attribute: string) => [['subject_attribute_mismatch', `subject.${attribute}`]]
    expect(codes(withSubject('commonName'))).toEqual(missing('commonName'))
    expect(codes(withSubject('countryName'))).toEqual(missing('countryName'))
    expect(codes(withSubject('countryName', 'FR'))).toEqual(mismatch('countryName'))
    expect(codes(withIssuer('countryName'))).toEqual(mismatch('countryName'))
    // Not required, so it only has to be the same when the issuer has it
    expect(codes(withSubject('stateOrProvinceName', 'DE-BE'))).toEqual([])
    expect(codes(withIssuer('stateOrProvinceName', 'DE-BE'))).toEqual(mismatch('stateOrProvinceName'))
  })

  it('checks every value of a repeated attribute', () => {
    const repeated = (name: DistinguishedName, value: string): DistinguishedName => ({
      ...name,
      attributes: [...name.attributes, { type: '2.5.4.6', name: 'countryName', value }],
    })
    const mismatch = ['subject_attribute_mismatch', 'subject.countryName']
    expect(codes({ ...leaf, subject: repeated(leaf.subject, 'FR') })).toEqual([mismatch])
    expect(codes({ ...leaf, issuer: repeated(leaf.issuer, 'FR') })).toEqual([mismatch])
    expect(codes({ ...leaf, subject: repeated(leaf.subject, 'fr') })).toEqual([
      mismatch,
      ['invalid_country_name', 'subject.countryName'],
    ])
  })

  it('checks that the country name is two upper case letters', () => {
    const subject = { countryName: { required: true } }
    for (const countryName of ['de', 'DEU', 'D1']) {
      expect(codes(withSubject('countryName', countryName), { subject })).toEqual([
        ['invalid_country_name', 'subject.countryName'],
      ])
      expect(codes(withSubject('countryName', countryName), { subject: {} })).toEqual([])
    }
  })

  it('checks that an extension is there and is critical or not', () => {
    const extensions = leaf.extensions.filter((e) => e.oid !== '2.5.29.14')
    expect(codes({ ...leaf, extensions })).toEqual([['missing_extension', 'subjectKeyIdentifier']])
    expect(codes(withExtension('2.5.29.14', true))).toEqual([['invalid_extension_criticality', 'subjectKeyIdentifier']])
    expect(codes(withExtension('2.5.29.15', false))).toEqual([['invalid_extension_criticality', 'keyUsage']])
  })

  it('allows an optional extension to be absent, and checks it when it is present', () => {
    const extensions = leaf.extensions.filter((e) => e.oid !== '2.5.29.14')
    const optional = { subjectKeyIdentifier: { critical: false, required: false } }
    expect(codes({ ...leaf, extensions }, optional)).toEqual([])
    expect(codes(withExtension('2.5.29.14', true), optional)).toEqual([
      ['invalid_extension_criticality', 'subjectKeyIdentifier'],
    ])
    expect(codes(leaf, optional)).toEqual([])
  })

  it('does not allow an extension that is not in the profile to be critical', () => {
    const path = `extensions.${leaf.extensions.length}`
    expect(codes(withExtension('1.2.3.4', false))).toEqual([])
    expect(codes(withExtension('1.2.3.4', true))).toEqual([['invalid_extension_criticality', path]])
    for (const critical of [true, false]) {
      expect(codes(withExtension('1.2.3.4', critical), { prohibitedExtensions: ['1.2.3.4'] })).toEqual([
        ['prohibited_extension', path],
      ])
    }
  })

  it('checks the values of the extensions', () => {
    const invalid = (property: string) => [['invalid_extension_value', property]]
    expect(codes({ ...leaf, subjectKeyIdentifier: '' })).toEqual(invalid('subjectKeyIdentifier'))
    expect(codes({ ...leaf, authorityKeyIdentifier: undefined })).toEqual(invalid('authorityKeyIdentifier'))
    expect(codes({ ...leaf, crlDistributionPoints: [] })).toEqual(invalid('crlDistributionPoints'))

    expect(codes({ ...leaf, keyUsage: ['keyAgreement'] })).toEqual(invalid('keyUsage'))
    expect(codes({ ...leaf, keyUsage: ['digitalSignature', 'nonRepudiation'] })).toEqual(invalid('keyUsage'))

    const extendedKeyUsage = { critical: true, values: ['1.2.3.4'] }
    const signer = withExtension('2.5.29.37', true)
    expect(codes({ ...signer, extendedKeyUsage: ['1.2.3.4', '1.2.3.5'] }, { extendedKeyUsage })).toEqual([])
    expect(codes({ ...signer, extendedKeyUsage: ['1.2.3.5'] }, { extendedKeyUsage })).toEqual(
      invalid('extendedKeyUsage')
    )

    const contact = parseCertificate(ISSUER_ALT_NAME_CERTIFICATE_PEM)
    const contactProfile: CertificateProfile = { issuerAlternativeNames: { critical: false, oneOf: ['emails'] } }
    const withoutEmail = { ...contact.issuerAlternativeNames, emails: [] }
    expect(validateCertificateProfile(contact, contactProfile)).toEqual(conforms)
    expect(
      validateCertificateProfile({ ...contact, issuerAlternativeNames: withoutEmail }, contactProfile).issues
    ).toMatchObject([{ code: 'invalid_extension_value', path: ['issuerAlternativeNames'] }])
  })

  it('checks the basic constraints', () => {
    const invalid = [['invalid_extension_value', 'basicConstraints']]
    const basicConstraints = { critical: true, cA: true, pathLenConstraint: 0 }
    expect(codes({ ...leaf, basicConstraints: { cA: true, pathLenConstraint: 0 } }, { basicConstraints })).toEqual([])
    expect(codes({ ...leaf, basicConstraints: { cA: false, pathLenConstraint: 0 } }, { basicConstraints })).toEqual(
      invalid
    )
    expect(codes({ ...leaf, basicConstraints: { cA: true } }, { basicConstraints })).toEqual(invalid)
    expect(codes({ ...leaf, basicConstraints: { cA: true, pathLenConstraint: 1 } }, { basicConstraints })).toEqual(
      invalid
    )
  })
})
