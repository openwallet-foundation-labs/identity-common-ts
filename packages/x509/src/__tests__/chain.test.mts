import { hexDecode } from '@owf/identity-common'
import { AsnConvert } from '@peculiar/asn1-schema'
import { NameConstraints, TBSCertificate, Version } from '@peculiar/asn1-x509'
import { describe, expect, it, vi } from 'vitest'
import {
  assembleCertificate,
  type Certificate,
  type CertificateTemplate,
  parseCertificate,
  prepareCertificate,
  type VerifyCertificateChainOptions,
  verifyCertificateChain,
} from '../index'
import { x509Issue } from './context.mjs'
import { webCryptoSigner, webCryptoVerifier } from './crypto.mjs'
import { CA_CERTIFICATE_PEM, OPENSSL_LEAF_CERTIFICATE_PEM } from './fixtures.mjs'

const NOW = new Date('2026-10-10T00:00:00Z')
const PAST = new Date('2026-10-09T00:00:00Z')
const FUTURE = new Date('2026-10-11T00:00:00Z')

interface Issued {
  certificate: Certificate
  privateJwk: JsonWebKey
}

interface IssueOptions extends Partial<CertificateTemplate> {
  /** Key of the certificate; a new one unless given */
  privateJwk?: JsonWebKey
  /** Sign with this key instead of the one of the issuer */
  signingJwk?: JsonWebKey
}

async function generatePrivateJwk(): Promise<JsonWebKey> {
  const { privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'])
  return crypto.subtle.exportKey('jwk', privateKey)
}

const hasher = async (data: ArrayBuffer) => new Uint8Array(await crypto.subtle.digest('SHA-256', data))

let serialNumber = 0

async function prepare(name: string, issuer: Issued | undefined, options: IssueOptions) {
  const { privateJwk = await generatePrivateJwk(), signingJwk, ...template } = options
  const { kty, crv, x, y } = privateJwk
  serialNumber++
  const prepared = await prepareCertificate({
    subject: [['commonName', name]],
    subjectPublicKey: { kty, crv, x, y } as CertificateTemplate['subjectPublicKey'],
    issuerCertificate: issuer?.certificate.der,
    serialNumber: new Uint8Array([serialNumber >> 8, serialNumber]),
    notBefore: PAST,
    notAfter: FUTURE,
    signatureAlgorithm: 'ES256',
    hasher,
    ...template,
  })
  return { prepared, privateJwk, signingJwk: signingJwk ?? issuer?.privateJwk ?? privateJwk }
}

async function issue(name: string, issuer?: Issued, options: IssueOptions = {}): Promise<Issued> {
  const { prepared, privateJwk, signingJwk } = await prepare(name, issuer, options)
  const signature = await (await webCryptoSigner(signingJwk))(prepared.tbs)
  return { certificate: assembleCertificate(prepared, signature), privateJwk }
}

const issueCa = (name: string, issuer?: Issued, options: IssueOptions = {}) =>
  issue(name, issuer, { basicConstraints: { cA: true }, ...options })

const verify = (chain: Issued[], trusted: Issued[], options: Partial<VerifyCertificateChainOptions> = {}) =>
  verifyCertificateChain({
    chain: chain.map(({ certificate }) => certificate.der),
    trustedCertificates: trusted.map(({ certificate }) => certificate.der),
    verifier: webCryptoVerifier,
    now: NOW,
    ...options,
  })

const pathOf = (...path: Issued[]) => ({ chain: path.map(({ certificate }) => certificate) })

const root = await issueCa('Root')
const intermediate = await issueCa('Intermediate', root)
const leaf = await issue('Leaf', intermediate)

describe('verifyCertificateChain', () => {
  describe('path', () => {
    it('verifies a chain generated with OpenSSL', async () => {
      const { chain } = await verifyCertificateChain({
        chain: [OPENSSL_LEAF_CERTIFICATE_PEM],
        trustedCertificates: [CA_CERTIFICATE_PEM],
        verifier: webCryptoVerifier,
        now: NOW,
      })
      expect(chain).toEqual([parseCertificate(OPENSSL_LEAF_CERTIFICATE_PEM), parseCertificate(CA_CERTIFICATE_PEM)])
    })

    it('returns the path to the root, whether or not the root is presented', async () => {
      expect(await verify([leaf, intermediate], [root])).toEqual(pathOf(leaf, intermediate, root))
      expect(await verify([leaf, intermediate, root], [root])).toEqual(pathOf(leaf, intermediate, root))
    })

    it('accepts parsed certificates', async () => {
      const chain = [leaf.certificate, intermediate.certificate]
      expect(await verify([], [], { chain, trustedCertificates: [root.certificate] })).toEqual(
        pathOf(leaf, intermediate, root)
      )
    })

    it('ends at an intermediate or leaf that is trusted directly', async () => {
      expect(await verify([leaf], [intermediate])).toEqual(pathOf(leaf, intermediate))
      expect(await verify([leaf, intermediate, root], [intermediate])).toEqual(pathOf(leaf, intermediate))
      expect(await verify([leaf], [leaf])).toEqual(pathOf(leaf))
      expect(await verify([leaf, intermediate], [leaf])).toEqual(pathOf(leaf))
    })

    it('verifies a self-signed leaf only when it is trusted', async () => {
      const selfSigned = await issue('Self-signed')
      expect(await verify([selfSigned], [selfSigned])).toEqual(pathOf(selfSigned))
      await expect(verify([selfSigned], [root])).rejects.toThrow(x509Issue('untrusted_signer', {}, ['chain']))
    })

    it('uses the renewal of an expired trusted certificate', async () => {
      const expired = await issueCa('Root', undefined, {
        privateJwk: root.privateJwk,
        notBefore: new Date(0),
        notAfter: PAST,
      })
      expect(await verify([leaf, intermediate], [expired, root])).toEqual(pathOf(leaf, intermediate, root))
      expect(await verify([leaf, intermediate, expired], [expired, root])).toEqual(pathOf(leaf, intermediate, root))
    })
  })

  describe('trust', () => {
    it('rejects an empty chain', async () => {
      await expect(verify([], [root])).rejects.toThrow(x509Issue('too_small', {}, ['chain']))
    })

    it('rejects a chain that does not lead to a trusted certificate', async () => {
      const untrusted = x509Issue('untrusted_signer', { subject: 'CN=Leaf' }, ['chain'])
      await expect(verify([leaf, intermediate, root], [])).rejects.toThrow(untrusted)
      await expect(verify([leaf, intermediate, root], [await issueCa('Other')])).rejects.toThrow(untrusted)
      // The intermediate is missing
      await expect(verify([leaf], [root])).rejects.toThrow(untrusted)
    })

    it('rejects a root with the name and key identifier of the trusted root, but another key', async () => {
      const impostor = await issueCa('Root', undefined, {
        hasher: () => hexDecode(root.certificate.subjectKeyIdentifier as string),
      })
      const forged = await issue('Leaf', impostor)
      expect(forged.certificate.authorityKeyIdentifier).toBe(root.certificate.subjectKeyIdentifier)
      const untrusted = x509Issue('untrusted_signer', {}, ['chain'])
      await expect(verify([forged], [root])).rejects.toThrow(untrusted)
      await expect(verify([forged, impostor], [root])).rejects.toThrow(untrusted)
    })
  })

  describe('issuer', () => {
    it('rejects a presented certificate that did not issue the one before it', async () => {
      const notIssued = (index: number) => x509Issue('invalid_signature', undefined, ['chain', index])
      await expect(verify([leaf, root], [root])).rejects.toThrow(notIssued(0))
      await expect(verify([intermediate, leaf], [root])).rejects.toThrow(notIssued(0))
      // Also above the trusted certificate, so that no unrelated certificate can be added to the chain
      await expect(verify([leaf, intermediate, await issueCa('Other')], [intermediate])).rejects.toThrow(notIssued(1))
      await expect(verify([leaf, await issueCa('Other')], [leaf])).rejects.toThrow(notIssued(0))
    })

    it('rejects an issuer with the same key but another name', async () => {
      const renamed = await issueCa('Renamed', root, { privateJwk: intermediate.privateJwk })
      await expect(verify([leaf, renamed], [root])).rejects.toThrow(
        x509Issue('invalid_signature', undefined, ['chain', 0])
      )
    })

    it('rejects an issuer with another key identifier', async () => {
      const other = await issueCa('Intermediate', root, {
        privateJwk: intermediate.privateJwk,
        hasher: () => new Uint8Array(20),
      })
      await expect(verify([leaf, other], [root])).rejects.toThrow(
        x509Issue('invalid_signature', undefined, ['chain', 0])
      )
    })

    it('rejects a certificate that is in the chain twice', async () => {
      await expect(verify([leaf, intermediate, root, root], [root])).rejects.toThrow(
        x509Issue('not_allowed', undefined, ['chain', 3])
      )
    })
  })

  describe('signature', () => {
    it('rejects a certificate signed with another key', async () => {
      const forged = await issue('Leaf', intermediate, { signingJwk: await generatePrivateJwk() })
      await expect(verify([forged, intermediate], [root])).rejects.toThrow(
        x509Issue('invalid_signature', undefined, ['chain', 0])
      )
      const forgedIntermediate = await issueCa('Intermediate', root, { signingJwk: await generatePrivateJwk() })
      const child = await issue('Leaf', forgedIntermediate)
      await expect(verify([child, forgedIntermediate, root], [root])).rejects.toThrow(
        x509Issue('invalid_signature', undefined, ['chain', 1])
      )
      await expect(verify([child, forgedIntermediate], [root])).rejects.toThrow(
        x509Issue('untrusted_signer', {}, ['chain'])
      )
    })

    it('rejects a certificate that was changed after it was signed', async () => {
      const der = leaf.certificate.der.slice()
      der[der.length - 1] ^= 1
      await expect(verify([], [root], { chain: [der, intermediate.certificate.der] })).rejects.toThrow(
        x509Issue('invalid_signature', undefined, ['chain', 0])
      )
    })

    it('rejects a signature algorithm that differs from the signed one (RFC 5280 clause 4.1.1.2)', async () => {
      const { prepared, signingJwk } = await prepare('Leaf', root, {})
      const signature = await (await webCryptoSigner(signingJwk, 'SHA-384'))(prepared.tbs)
      const certificate = assembleCertificate({ ...prepared, signatureAlgorithm: 'ES384' }, signature)
      await expect(verify([], [root], { chain: [certificate] })).rejects.toThrow(
        x509Issue('untrusted_signer', {}, ['chain'])
      )
      await expect(verify([], [root], { chain: [certificate, root.certificate] })).rejects.toThrow(
        x509Issue('invalid_signature', undefined, ['chain', 0])
      )
    })

    it('verifies every signature with the verifier, and rejects when it fails', async () => {
      const verifier = vi.fn(webCryptoVerifier)
      await verify([leaf, intermediate], [root], { verifier })
      expect(verifier.mock.calls.map(([{ data }]) => data)).toEqual([
        leaf.certificate.tbsCertificate,
        intermediate.certificate.tbsCertificate,
      ])

      await expect(verify([leaf, intermediate], [root], { verifier: () => false })).rejects.toThrow(
        x509Issue('invalid_signature', undefined, ['chain', 0])
      )
      const failure = new Error('unsupported')
      await expect(verify([leaf, intermediate], [root], { verifier: () => Promise.reject(failure) })).rejects.toBe(
        failure
      )
    })
  })

  describe('validity period', () => {
    const expired = { notBefore: new Date(0), notAfter: PAST }
    const notYetValid = { notBefore: FUTURE, notAfter: new Date('2030-01-01T00:00:00Z') }

    it.each([
      { name: 'expired', period: expired, code: 'expired', member: 'notAfter', context: { expiredAt: PAST } },
      {
        name: 'not yet valid',
        period: notYetValid,
        code: 'not_yet_valid',
        member: 'notBefore',
        context: { validFrom: FUTURE },
      },
    ] as const)('rejects a leaf, intermediate or root that is $name', async ({ period, code, member, context }) => {
      const at = (index: number) => x509Issue(code, context, ['chain', index, member])

      const badLeaf = await issue('Leaf', intermediate, period)
      await expect(verify([badLeaf, intermediate], [root])).rejects.toThrow(at(0))
      await expect(verify([badLeaf], [badLeaf])).rejects.toThrow(at(0))

      const badIntermediate = await issueCa('Intermediate', root, period)
      await expect(verify([await issue('Leaf', badIntermediate), badIntermediate], [root])).rejects.toThrow(at(1))

      const badRoot = await issueCa('Bad root', undefined, period)
      await expect(verify([await issue('Leaf', badRoot)], [badRoot])).rejects.toThrow(at(1))
    })

    it('accepts notBefore and notAfter themselves, and nothing outside them', async () => {
      const at = (time: number) => verify([leaf, intermediate], [root], { now: new Date(time) })
      await expect(at(PAST.getTime())).resolves.toBeDefined()
      await expect(at(FUTURE.getTime())).resolves.toBeDefined()
      await expect(at(PAST.getTime() - 1)).rejects.toThrow(x509Issue('not_yet_valid', {}, ['chain', 0, 'notBefore']))
      await expect(at(FUTURE.getTime() + 1)).rejects.toThrow(x509Issue('expired', {}, ['chain', 0, 'notAfter']))
    })

    it('uses the current time by default', async () => {
      vi.useFakeTimers({ now: NOW, toFake: ['Date'] })
      try {
        await expect(verify([leaf, intermediate], [root], { now: undefined })).resolves.toBeDefined()
        vi.setSystemTime(FUTURE.getTime() + 1)
        await expect(verify([leaf, intermediate], [root], { now: undefined })).rejects.toThrow(
          x509Issue('expired', {}, ['chain', 0, 'notAfter'])
        )
      } finally {
        vi.useRealTimers()
      }
    })

    it('rejects an invalid date', async () => {
      await expect(verify([leaf, intermediate], [root], { now: new Date(Number.NaN) })).rejects.toThrow(
        x509Issue('invalid_argument', { argument: 'now' })
      )
    })
  })

  describe('CA certificates', () => {
    const notCa = (index: number) => x509Issue('invalid_value', {}, ['chain', index, 'basicConstraints', 'cA'])

    it('rejects an issuer that is not a CA', async () => {
      const issuer = await issue('Not a CA', root, { keyUsage: ['digitalSignature', 'keyCertSign'] })
      const child = await issue('Leaf', issuer)
      await expect(verify([child, issuer], [root])).rejects.toThrow(notCa(1))
      // Trusting it does not make it a CA
      await expect(verify([child], [issuer])).rejects.toThrow(notCa(1))
    })

    it.each([
      { name: 'without basic constraints', change: { extensions: undefined } },
      { name: 'of version 1', change: { version: Version.v1 } },
    ])('rejects an issuer $name', async ({ change }) => {
      const { prepared, privateJwk, signingJwk } = await prepare('CA', root, { basicConstraints: { cA: true } })
      const tbs = new Uint8Array(
        AsnConvert.serialize(Object.assign(AsnConvert.parse(prepared.tbs, TBSCertificate), change))
      )
      const signature = await (await webCryptoSigner(signingJwk))(tbs)
      const issuer = { certificate: assembleCertificate({ ...prepared, tbs }, signature), privateJwk }
      await expect(verify([await issue('Leaf', issuer), issuer], [root])).rejects.toThrow(notCa(1))
    })

    it('rejects an issuer whose key usage does not include keyCertSign', async () => {
      const issuer = await issueCa('CA', root, { keyUsage: ['digitalSignature', 'crlSign'] })
      const child = await issue('Leaf', issuer)
      const error = x509Issue('invalid_value', { allowed: ['keyCertSign'] }, ['chain', 1, 'keyUsage'])
      await expect(verify([child, issuer], [root])).rejects.toThrow(error)
      await expect(verify([child], [issuer])).rejects.toThrow(error)
    })

    it('accepts an issuer without key usage', async () => {
      const issuer = await issueCa('CA', root, { keyUsage: [] })
      expect(issuer.certificate.keyUsage).toBeUndefined()
      await expect(verify([await issue('Leaf', issuer), issuer], [root])).resolves.toBeDefined()
    })
  })

  describe('path length', () => {
    const tooLong = (index: number) =>
      x509Issue('too_small', {}, ['chain', index, 'basicConstraints', 'pathLenConstraint'])
    const ca = (pathLenConstraint?: number) => ({ basicConstraints: { cA: true, pathLenConstraint } })

    it('enforces the constraint of the root and of an intermediate', async () => {
      const root0 = await issueCa('Root 0', undefined, ca(0))
      const child = await issueCa('Child', root0)
      await expect(verify([await issue('Leaf', root0)], [root0])).resolves.toBeDefined()
      await expect(verify([await issue('Leaf', child), child], [root0])).rejects.toThrow(tooLong(2))

      const int1 = await issueCa('Intermediate 1', root, ca(1))
      const int2 = await issueCa('Intermediate 2', int1)
      const int3 = await issueCa('Intermediate 3', int2)
      await expect(verify([await issue('Leaf', int2), int2, int1], [root])).resolves.toBeDefined()
      await expect(verify([await issue('Leaf', int3), int3, int2, int1], [root])).rejects.toThrow(tooLong(3))
    })

    it('does not count the last certificate, even if it is a CA', async () => {
      const root0 = await issueCa('Root 0', undefined, ca(0))
      await expect(verify([await issueCa('CA', root0)], [root0])).resolves.toBeDefined()
    })

    it('does not count self-issued certificates (RFC 5280 clause 4.2.1.9)', async () => {
      const root0 = await issueCa('Root 0', undefined, ca(0))
      const rollover = await issueCa('Root 0', root0)
      await expect(verify([await issue('Leaf', rollover), rollover], [root0])).resolves.toBeDefined()
    })

    it('rejects a negative constraint', async () => {
      const issuer = await issueCa('CA', root, ca(-1))
      expect(issuer.certificate.basicConstraints?.pathLenConstraint).toBe(-1)
      await expect(verify([await issue('Leaf', issuer), issuer], [root])).rejects.toThrow(tooLong(1))
    })
  })

  describe('critical extensions', () => {
    const NAME_CONSTRAINTS = '2.5.29.30'
    const EXTENDED_KEY_USAGE = '2.5.29.37'
    const DER_NULL = new Uint8Array([5, 0])
    const unsupported = (index: number, oid: string) =>
      x509Issue('unsupported', undefined, ['chain', index, 'extensions', oid])

    it.each([
      ['an unknown extension', '1.2.3.4', DER_NULL],
      ['name constraints', NAME_CONSTRAINTS, new Uint8Array(AsnConvert.serialize(new NameConstraints()))],
      ['certificate policies', '2.5.29.32', new Uint8Array([0x30, 7, 0x30, 5, 6, 3, 0x2a, 3, 4])],
      ['policy constraints', '2.5.29.36', new Uint8Array([0x30, 3, 0x80, 1, 0])],
    ])('rejects %s in any certificate of the path when it is critical', async (_, oid, value) => {
      const extensions = [{ oid, critical: true, value }]

      const badLeaf = await issue('Leaf', intermediate, { extensions })
      await expect(verify([badLeaf, intermediate], [root])).rejects.toThrow(unsupported(0, oid))
      await expect(verify([badLeaf], [badLeaf])).rejects.toThrow(unsupported(0, oid))

      const badIntermediate = await issueCa('CA', root, { extensions })
      await expect(verify([await issue('Leaf', badIntermediate), badIntermediate], [root])).rejects.toThrow(
        unsupported(1, oid)
      )

      const badRoot = await issueCa('Bad root', undefined, { extensions })
      await expect(verify([await issue('Leaf', badRoot)], [badRoot])).rejects.toThrow(unsupported(1, oid))
    })

    it('ignores an unknown extension that is not critical', async () => {
      const extensions = [{ oid: '1.2.3.4', critical: false, value: DER_NULL }]
      const other = await issue('Leaf', intermediate, { extensions })
      await expect(verify([other, intermediate], [root])).resolves.toBeDefined()
    })

    it('accepts a critical extended key usage in the leaf only', async () => {
      // SEQUENCE { OID 1.0.18013.5.1.2 }, the mDL document signer of ISO/IEC 18013-5 Annex B
      const value = new Uint8Array([0x30, 9, 6, 7, 0x28, 0x81, 0x8c, 0x5d, 5, 1, 2])
      const extensions = [{ oid: EXTENDED_KEY_USAGE, critical: true, value }]
      const signer = await issue('Leaf', intermediate, { extensions })
      const { chain } = await verify([signer, intermediate], [root])
      expect(chain[0].extendedKeyUsage).toEqual(['1.0.18013.5.1.2'])

      const issuer = await issueCa('CA', root, { extensions })
      await expect(verify([await issue('Leaf', issuer), issuer], [root])).rejects.toThrow(
        unsupported(1, EXTENDED_KEY_USAGE)
      )
    })
  })
})
