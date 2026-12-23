import 'reflect-metadata'
import nodeCrypto from 'node:crypto'
import * as x509 from '@peculiar/x509'
import { CoseKey } from '../..'

x509.cryptoProvider.set(nodeCrypto.webcrypto as unknown as Crypto)

const signingAlgorithm = { name: 'ECDSA', hash: 'SHA-256' }

const generateKeys = async () =>
  (await nodeCrypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])) as unknown as CryptoKeyPair

const toReaderKey = async (keys: CryptoKeyPair) => {
  const jwk = (await nodeCrypto.webcrypto.subtle.exportKey('jwk', keys.privateKey)) as Record<string, unknown>
  return CoseKey.fromJwk({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d, alg: 'ES256' })
}

/**
 * Self-signed reader certificate + its signing key, for the reader-auth tests.
 */
export async function createReaderCertificate() {
  const keys = await generateKeys()

  const certificate = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: '01',
    name: 'CN=Reader',
    notBefore: new Date(Date.now() - 60_000),
    notAfter: new Date(Date.now() + 60 * 60 * 1000),
    signingAlgorithm,
    keys,
  })

  return {
    readerKey: await toReaderKey(keys),
    readerCertificate: new Uint8Array(certificate.rawData),
  }
}

/**
 * A reader certificate issued by a reader CA, its signing key and the CA certificate, for the reader-auth tests
 * that trust the CA.
 */
export async function createReaderCertificateChain() {
  const caKeys = await generateKeys()
  const keys = await generateKeys()
  const notBefore = new Date(Date.now() - 60_000)
  const notAfter = new Date(Date.now() + 60 * 60 * 1000)

  const caCertificate = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: '01',
    name: 'CN=Reader CA',
    notBefore,
    notAfter,
    signingAlgorithm,
    keys: caKeys,
    extensions: [new x509.BasicConstraintsExtension(true, 0, true)],
  })

  const certificate = await x509.X509CertificateGenerator.create({
    serialNumber: '02',
    issuer: caCertificate.subject,
    subject: 'CN=Reader',
    notBefore,
    notAfter,
    signingAlgorithm,
    publicKey: keys.publicKey,
    signingKey: caKeys.privateKey,
  })

  return {
    readerKey: await toReaderKey(keys),
    readerCertificate: new Uint8Array(certificate.rawData),
    readerCaCertificate: new Uint8Array(caCertificate.rawData),
  }
}
