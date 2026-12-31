import { compareBytes } from '@owf/identity-common'
import { AsnConvert } from '@peculiar/asn1-schema'
import {
  id_ce_authorityKeyIdentifier,
  id_ce_basicConstraints,
  id_ce_cRLDistributionPoints,
  id_ce_extKeyUsage,
  id_ce_issuerAltName,
  id_ce_keyUsage,
  id_ce_subjectAltName,
  id_ce_subjectKeyIdentifier,
  Certificate as X509Certificate,
} from '@peculiar/asn1-x509'
import { type CertificateInput, toArrayBuffer } from './encoding'
import { namesEqual } from './name'
import { toCertificate, verifyCertificateSignature } from './signature'
import type { Certificate, SignatureVerifier } from './types'
import { X509Error } from './x509-error'

/**
 * Critical extensions that are accepted. The others are rejected, including those that would restrict the
 * path and are not processed: name constraints, certificate policies and policy constraints.
 */
const KNOWN_CRITICAL_EXTENSIONS = new Set([
  id_ce_authorityKeyIdentifier,
  id_ce_basicConstraints,
  id_ce_cRLDistributionPoints,
  id_ce_issuerAltName,
  id_ce_keyUsage,
  id_ce_subjectAltName,
  id_ce_subjectKeyIdentifier,
])

export interface VerifyCertificateChainOptions {
  /** The presented certificates, leaf first, each one issued by the next. The trusted certificate can be left out */
  chain: (Certificate | CertificateInput)[]
  /** The trust anchors: root certificates, or intermediate or leaf certificates that are trusted directly */
  trustedCertificates: (Certificate | CertificateInput)[]
  /** Must return `false` for a signature algorithm it does not accept, such as one with SHA-1 */
  verifier: SignatureVerifier
  /** The time at which the certificates must be valid; defaults to now */
  now?: Date
}

/**
 * Verify that a certificate chain leads to a trusted certificate (RFC 5280 clause 6.1).
 *
 * Returns the validated path, from the leaf to the trusted certificate. Presented certificates above the
 * trusted one are not part of it. If several trusted certificates fit, the shortest valid path is returned.
 *
 * This does not check whether a certificate is revoked (see `checkRevocation`), nor what the leaf may be used
 * for: check its `keyUsage`, `extendedKeyUsage` and names yourself, even if these extensions are critical.
 *
 * @throws X509Error when the chain is not valid. The `path` of its issue is `['chain', index, …]`, where the
 *   index is the position in the path, so a trusted certificate that was not presented comes after the others.
 */
export async function verifyCertificateChain(
  options: VerifyCertificateChainOptions
): Promise<{ chain: Certificate[] }> {
  const { verifier, now = new Date() } = options
  if (Number.isNaN(now.getTime())) {
    throw new X509Error('The verification time is not a valid date', {
      code: 'invalid_argument',
      context: { argument: 'now' },
    })
  }
  if (options.chain.length === 0) {
    throw new X509Error('The certificate chain is empty', {
      code: 'too_small',
      path: ['chain'],
      context: { minimum: 1, inclusive: true, origin: 'array' },
    })
  }
  const presented = options.chain.map((certificate) => toCertificate(certificate))
  const trusted = options.trustedCertificates.map((certificate) => toCertificate(certificate))

  for (let i = 1; i < presented.length; i++) {
    // RFC 5280 clause 6.1: a certificate must not appear more than once in a path
    if (includesCertificate(presented.slice(0, i), presented[i])) {
      throw new X509Error('The certificate chain contains a certificate more than once', {
        code: 'not_allowed',
        path: ['chain', i],
      })
    }
    if (!(await isIssuedBy(presented[i - 1], presented[i], verifier))) {
      throw new X509Error('A certificate is not issued by the next certificate in the chain', {
        code: 'invalid_signature',
        path: ['chain', i - 1],
      })
    }
  }

  let error: X509Error | undefined
  if (includesCertificate(trusted, presented[0])) {
    error = findPathError([presented[0]], now)
    if (!error) return { chain: [presented[0]] }
  }
  // Every trusted issuer is tried, so an expired certificate does not hide its renewal with the same name and key
  for (let i = 0; i < presented.length; i++) {
    const path = presented.slice(0, i + 1)
    for (const anchor of trusted) {
      if (includesCertificate(path, anchor) || !(await isIssuedBy(presented[i], anchor, verifier))) continue
      const pathError = findPathError([...path, anchor], now)
      if (!pathError) return { chain: [...path, anchor] }
      error ??= pathError
    }
  }

  throw (
    error ??
    new X509Error('The certificate chain does not lead to a trusted certificate', {
      code: 'untrusted_signer',
      path: ['chain'],
      context: { subject: presented[0].subject.rfc4514 },
    })
  )
}

function includesCertificate(certificates: Certificate[], certificate: Certificate): boolean {
  return certificates.some(({ der }) => compareBytes(der, certificate.der))
}

async function isIssuedBy(certificate: Certificate, issuer: Certificate, verifier: SignatureVerifier) {
  // RFC 5280 clause 4.1.1.2: the algorithm outside the signed part must be the one inside it
  const { signatureAlgorithm, tbsCertificate } = AsnConvert.parse(toArrayBuffer(certificate.der), X509Certificate)
  if (!signatureAlgorithm.isEqual(tbsCertificate.signature)) return false
  return verifyCertificateSignature(certificate, issuer, verifier)
}

/** Check the certificates of a path with verified signatures, leaf first (RFC 5280 clauses 6.1.3 to 6.1.5). */
function findPathError(path: Certificate[], now: Date): X509Error | undefined {
  // Intermediate certificates below the current one, without the self-issued ones (RFC 5280 clause 4.2.1.9)
  let intermediates = 0

  for (const [i, certificate] of path.entries()) {
    const { basicConstraints, extensions, keyUsage, notAfter, notBefore } = certificate

    // Clause 4.1.2.5: from notBefore through notAfter, inclusive. Negated, so that an invalid date is rejected
    if (!(now >= notBefore)) {
      return new X509Error('A certificate in the chain is not valid yet', {
        code: 'not_yet_valid',
        path: ['chain', i, 'notBefore'],
        context: { validFrom: notBefore },
      })
    }
    if (!(now <= notAfter)) {
      return new X509Error('A certificate in the chain has expired', {
        code: 'expired',
        path: ['chain', i, 'notAfter'],
        context: { expiredAt: notAfter },
      })
    }

    // Clause 4.2. The extended key usage of the leaf is up to the caller, but nobody checks the one of an issuer
    const unsupported = extensions.find(
      ({ critical, oid }) => critical && !KNOWN_CRITICAL_EXTENSIONS.has(oid) && !(oid === id_ce_extKeyUsage && i === 0)
    )
    if (unsupported) {
      return new X509Error('A certificate in the chain has a critical extension that is not supported', {
        code: 'unsupported',
        path: ['chain', i, 'extensions', unsupported.oid],
      })
    }

    if (i === 0) continue

    // Clause 6.1.4 (k). Version 1 and 2 certificates can't have the extension
    if (certificate.version !== 3 || !basicConstraints?.cA) {
      return new X509Error('A certificate in the chain is issued by a certificate that is not a CA certificate', {
        code: 'invalid_value',
        path: ['chain', i, 'basicConstraints', 'cA'],
        context: { allowed: [true] },
      })
    }
    // Clause 6.1.4 (n)
    if (keyUsage && !keyUsage.includes('keyCertSign')) {
      return new X509Error('The key usage of an issuer in the chain does not allow it to sign certificates', {
        code: 'invalid_value',
        path: ['chain', i, 'keyUsage'],
        context: { allowed: ['keyCertSign'] },
      })
    }
    // Clause 6.1.4 (l) and (m)
    const { pathLenConstraint } = basicConstraints
    if (pathLenConstraint !== undefined && !(intermediates <= pathLenConstraint)) {
      return new X509Error('The certificate chain is longer than the path length constraint of an issuer allows', {
        code: 'too_small',
        path: ['chain', i, 'basicConstraints', 'pathLenConstraint'],
        context: { minimum: intermediates, inclusive: true, origin: 'number' },
      })
    }
    if (!namesEqual(certificate.issuer, certificate.subject)) intermediates++
  }
  return undefined
}
