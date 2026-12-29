import {
  type AttributeName,
  type Certificate,
  type CertificateProfile,
  parseCertificate,
  validateCertificateProfile,
  type X509Extension,
} from '@owf/x509'
import { describe, expect, test } from 'vitest'
import { IACA_ROOT_CERTIFICATE_PROFILE, MDL_DOCUMENT_SIGNER_CERTIFICATE_PROFILE } from '../..'
import {
  issuerCertificate as animoDocumentSigner,
  rootCertificate as animoIaca,
} from '../examples/animo-mdoc-05/issuerCertificate'
import { issuerCertificate as bdrDocumentSigner } from '../examples/bdr/issuerCertificate'
import { issuerCertificate as isoDocumentSigner } from '../examples/france/issuerCertificate'
import { signingCertificate as googleDocumentSigner } from '../examples/google/signingCertificate'
import {
  BRAINPOOL_IACA_CERTIFICATE,
  COMPRESSED_KEY_IACA_CERTIFICATE,
  DOCUMENT_SIGNER_CERTIFICATE,
  ED25519_DOCUMENT_SIGNER_CERTIFICATE,
  IACA_CERTIFICATE,
} from './fixtures'

const iaca = parseCertificate(IACA_CERTIFICATE)
const documentSigner = parseCertificate(DOCUMENT_SIGNER_CERTIFICATE)

const conforms = { valid: true, issues: [] }
const codes = (certificate: Certificate, profile: CertificateProfile) =>
  validateCertificateProfile(certificate, profile).issues.map(({ code, path }) => [code, path.join('.')])

const withSubject = (certificate: Certificate, attribute: AttributeName, value?: string): Partial<Certificate> => ({
  subject: {
    ...certificate.subject,
    attributes: [
      ...certificate.subject.attributes.filter((a) => a.name !== attribute),
      ...(value === undefined ? [] : [{ type: '', name: attribute, value }]),
    ],
  },
})
const without = (certificate: Certificate, oid: string): Partial<Certificate> => ({
  extensions: certificate.extensions.filter((e) => e.oid !== oid),
})
const withCriticality = (certificate: Certificate, oid: string, critical: boolean): Partial<Certificate> => ({
  extensions: certificate.extensions.map((e) => (e.oid === oid ? { ...e, critical } : e)),
})
const withExtension = (certificate: Certificate, extension: Omit<X509Extension, 'value'>): Partial<Certificate> => ({
  extensions: [...certificate.extensions, { ...extension, value: new Uint8Array() }],
})

type Case = [string, Partial<Certificate>, [string, string]]

/** Changes to a certificate that break a requirement both profiles have */
const commonCases = (certificate: Certificate): Case[] => [
  ['an RSA signature', { signatureAlgorithmName: 'RS256' }, ['unsupported_signature_algorithm', 'signatureAlgorithm']],
  [
    'a secp256k1 key',
    { publicKey: { ...certificate.publicKey, namedCurve: '1.3.132.0.10' } },
    ['unsupported_public_key', 'publicKey'],
  ],
  ['no country name', withSubject(certificate, 'countryName'), ['missing_subject_attribute', 'subject.countryName']],
  ['no common name', withSubject(certificate, 'commonName'), ['missing_subject_attribute', 'subject.commonName']],
  ['no subject key identifier', without(certificate, '2.5.29.14'), ['missing_extension', 'subjectKeyIdentifier']],
  [
    'a key usage that is not critical',
    withCriticality(certificate, '2.5.29.15', false),
    ['invalid_extension_criticality', 'keyUsage'],
  ],
  [
    'an issuer alternative name that is critical',
    withCriticality(certificate, '2.5.29.18', true),
    ['invalid_extension_criticality', 'issuerAlternativeNames'],
  ],
  [
    'an issuer alternative name with neither an email address nor a URI',
    { issuerAlternativeNames: { ...certificate.issuerAlternativeNames, emails: [], uris: [] } },
    ['invalid_extension_value', 'issuerAlternativeNames'],
  ],
  ['no CRL URI', { crlDistributionPoints: [] }, ['invalid_extension_value', 'crlDistributionPoints']],
  ...['2.5.29.30', '2.5.29.33', '2.5.29.36', '2.5.29.46', '2.5.29.54'].map(
    (oid): Case => [
      `the prohibited extension ${oid}`,
      withExtension(certificate, { oid, critical: false }),
      ['prohibited_extension', `extensions.${certificate.extensions.length}`],
    ]
  ),
]

describe('IACA_ROOT_CERTIFICATE_PROFILE (ISO/IEC 18013-5:2021 B.1.2)', () => {
  const profile = IACA_ROOT_CERTIFICATE_PROFILE

  test.each([
    ['a P-256 key', IACA_CERTIFICATE],
    ['a brainpoolP256r1 key', BRAINPOOL_IACA_CERTIFICATE],
    ['the root certificate of Animo', animoIaca.rawData],
  ])('accepts %s', (_, certificate) => {
    expect(validateCertificateProfile(parseCertificate(certificate), profile)).toEqual(conforms)
  })

  test('rejects a compressed public key', () => {
    expect(codes(parseCertificate(COMPRESSED_KEY_IACA_CERTIFICATE), profile)).toEqual([
      ['unsupported_public_key', 'publicKey'],
    ])
  })

  test.each<Case>([
    ...commonCases(iaca),
    ['another issuer', { issuer: documentSigner.subject }, ['not_self_issued', 'issuer']],
    [
      'a validity period of more than 20 years',
      { notAfter: new Date(iaca.notBefore.getTime() + 7306 * 24 * 60 * 60 * 1000) },
      ['validity_period_too_long', 'notAfter'],
    ],
    [
      'the digitalSignature key usage',
      { keyUsage: ['keyCertSign', 'crlSign', 'digitalSignature'] },
      ['invalid_extension_value', 'keyUsage'],
    ],
    ['no cRLSign key usage', { keyUsage: ['keyCertSign'] }, ['invalid_extension_value', 'keyUsage']],
    ['no basic constraints', without(iaca, '2.5.29.19'), ['missing_extension', 'basicConstraints']],
    [
      'a pathLenConstraint of 1',
      { basicConstraints: { cA: true, pathLenConstraint: 1 } },
      ['invalid_extension_value', 'basicConstraints'],
    ],
  ])('rejects %s', (_, changes, expected) => {
    expect(codes({ ...iaca, ...changes }, profile)).toEqual([expected])
  })
})

describe('MDL_DOCUMENT_SIGNER_CERTIFICATE_PROFILE (ISO/IEC 18013-5:2021 B.1.4)', () => {
  const profile = MDL_DOCUMENT_SIGNER_CERTIFICATE_PROFILE

  test.each([
    ['a P-256 key', DOCUMENT_SIGNER_CERTIFICATE],
    ['an Ed25519 key', ED25519_DOCUMENT_SIGNER_CERTIFICATE],
    ['the document signer certificate of Google', googleDocumentSigner.rawData],
  ])('accepts %s', (_, certificate) => {
    expect(validateCertificateProfile(parseCertificate(certificate), profile)).toEqual(conforms)
  })

  // The CRL distribution point of the example certificate in ISO/IEC 18013-5:2021 Annex D is a DNS name, where Table B.3
  // requires a URI
  test.each([
    ['ISO/IEC 18013-5:2021 Annex D', isoDocumentSigner],
    ['the Bundesdruckerei', bdrDocumentSigner],
  ])('rejects the CRL distribution point without a URI of the certificate of %s', (_, { rawData }) => {
    expect(codes(parseCertificate(rawData), profile)).toEqual([['invalid_extension_value', 'crlDistributionPoints']])
  })

  test('rejects a certificate without CRL distribution points', () => {
    expect(codes(parseCertificate(animoDocumentSigner.rawData), profile)).toEqual([
      ['missing_extension', 'crlDistributionPoints'],
    ])
  })

  test('rejects an IACA root certificate', () => {
    expect(codes(iaca, profile)).toEqual([
      ['validity_period_too_long', 'notAfter'],
      ['missing_extension', 'authorityKeyIdentifier'],
      ['invalid_extension_value', 'keyUsage'],
      ['missing_extension', 'extendedKeyUsage'],
      ['invalid_extension_criticality', `extensions.${iaca.extensions.findIndex((e) => e.oid === '2.5.29.19')}`],
    ])
  })

  test.each<Case>([
    ...commonCases(documentSigner),
    [
      'a validity period of more than 457 days',
      { notAfter: new Date(documentSigner.notBefore.getTime() + 458 * 24 * 60 * 60 * 1000) },
      ['validity_period_too_long', 'notAfter'],
    ],
    [
      'the country name of another country',
      withSubject(documentSigner, 'countryName', 'FR'),
      ['subject_attribute_mismatch', 'subject.countryName'],
    ],
    [
      'no stateOrProvinceName when the issuer has one',
      withSubject(documentSigner, 'stateOrProvinceName'),
      ['subject_attribute_mismatch', 'subject.stateOrProvinceName'],
    ],
    [
      'the nonRepudiation key usage',
      { keyUsage: ['digitalSignature', 'nonRepudiation'] },
      ['invalid_extension_value', 'keyUsage'],
    ],
    [
      'the key purpose of an mdoc reader',
      { extendedKeyUsage: ['1.0.18013.5.1.6'] },
      ['invalid_extension_value', 'extendedKeyUsage'],
    ],
    [
      'an extended key usage that is not critical',
      withCriticality(documentSigner, '2.5.29.37', false),
      ['invalid_extension_criticality', 'extendedKeyUsage'],
    ],
  ])('rejects %s', (_, changes, expected) => {
    expect(codes({ ...documentSigner, ...changes }, profile)).toEqual([expected])
  })
})
