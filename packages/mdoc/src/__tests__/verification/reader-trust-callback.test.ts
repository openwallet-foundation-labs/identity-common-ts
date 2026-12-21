import { HashAlgorithm } from '@owf/cose'
import { base64url } from '@owf/identity-common'
import { describe, expect, test } from 'vitest'
import {
  CoseKey,
  DeviceRequest,
  DocRequest,
  type GetTrustedReaderCertificatesCallback,
  Holder,
  IsoMdocDcApi,
  type ItemsRequest,
  ProtectedHeaders,
  ReaderAuth,
  ReaderAuthentication,
  RegisteredCwtHeaderClaimKey,
  SessionTranscript,
  SignatureAlgorithm,
  UnprotectedHeaders,
  type VerificationAssessment,
  type VerificationCallback,
} from '../..'
import { mdocContext } from '../context'
import { mdlDocType, mdlNamespace, RECIPIENT_JWK_PUBLIC } from '../iso-mdoc-dc-api/fixtures'
import { createReaderCertificate, createReaderCertificateChain } from '../iso-mdoc-dc-api/reader-certificate'

const origin = 'https://verifier.example.com'
const loyaltyDocType = 'org.example.loyalty.1'
const signatureCheck = 'Reader auth signature must be valid'
const x5tCheck = 'The x5t in the protected header, if present, must be SHA-256 and match the reader certificate'
const chainCheck = 'Reader certificate chain must be trusted'
const notCheckedReason = 'Not checked, as the reader auth signature or x5t is invalid'

/**
 * A request for an mDL and a loyalty card, in which the reader signs both doc requests with a certificate issued by
 * its CA. The reader sends only its own certificate, unless `includeCaCertificate` is set.
 */
async function createSignedRequest(options: { includeCaCertificate?: boolean } = {}) {
  const { readerKey, readerCertificate, readerCaCertificate } = await createReaderCertificateChain()
  const createdRequest = await IsoMdocDcApi.createRequest(
    {
      docRequests: [
        { docType: mdlDocType, namespaces: { [mdlNamespace]: { family_name: true } } },
        { docType: loyaltyDocType, namespaces: { [loyaltyDocType]: { member_id: true } } },
      ],
      recipientPublicKey: CoseKey.fromJwk(RECIPIENT_JWK_PUBLIC),
      readerAuth: {
        signingKey: readerKey,
        algorithm: SignatureAlgorithm.ES256,
        certificateChain: options.includeCaCertificate ? [readerCertificate, readerCaCertificate] : [readerCertificate],
        origin,
      },
    },
    mdocContext
  )

  return {
    request: createdRequest.request,
    deviceRequest: createdRequest.deviceRequest,
    readerKey,
    readerCertificate,
    readerCaCertificate,
  }
}

type SignedRequest = Awaited<ReturnType<typeof createSignedRequest>>

/** The signed request with other doc requests, as both entry points receive it */
function withDocRequests(signed: SignedRequest, docRequests: Array<DocRequest>): SignedRequest {
  const deviceRequest = DeviceRequest.create({ docRequests })
  return {
    ...signed,
    deviceRequest,
    request: { ...signed.request, deviceRequest: base64url.encode(deviceRequest.encode()) },
  }
}

/**
 * A reader auth over `itemsRequest` that the reader signs, with a protected x5t (RFC 9360) of `x5tCertificate` instead
 * of the reader certificate in its x5chain.
 */
async function signReaderAuthWithX5t(signed: SignedRequest, itemsRequest: ItemsRequest, x5tCertificate: Uint8Array) {
  const sessionTranscript = await SessionTranscript.forIsoMdocDcApi(
    { encryptionInfoBase64Url: signed.request.encryptionInfo, origin },
    mdocContext
  )
  const x5t = [
    HashAlgorithm.SHA256,
    await mdocContext.crypto.digest({ digestAlgorithm: 'SHA-256', bytes: x5tCertificate }),
  ]
  const unprotectedHeaders = UnprotectedHeaders.create({})
  unprotectedHeaders.headers?.set(RegisteredCwtHeaderClaimKey.X5Chain, signed.readerCertificate)

  return (await ReaderAuth.create({
    protectedHeaders: ProtectedHeaders.create({
      protectedHeaders: new Map<number, unknown>([
        [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
        [RegisteredCwtHeaderClaimKey.X5T, x5t],
      ]),
    }),
    unprotectedHeaders,
    payload: null,
  }).sign(
    {
      signingKey: signed.readerKey,
      algorithm: SignatureAlgorithm.ES256,
      detachedPayload: ReaderAuthentication.create({ sessionTranscript, itemsRequest }).encode({ asDataItem: true }),
    },
    { sign: mdocContext.cose.sign1.sign }
  )) as ReaderAuth
}

function collect(checks: Array<VerificationAssessment>): VerificationCallback {
  return (check) => {
    checks.push(check)
  }
}

interface VerifyOptions {
  trustedCertificates: GetTrustedReaderCertificatesCallback
  verificationCallback?: VerificationCallback
  disableCertificateChainValidation?: boolean
  /** The origin to verify at, `origin` by default */
  origin?: string
  context?: typeof mdocContext
}

// Each verifies the reader auth of every doc request, and returns the device request it verified.
const entryPoints: Array<[string, (signed: SignedRequest, options: VerifyOptions) => Promise<DeviceRequest>]> = [
  [
    'Holder.verifyDeviceRequest',
    async (signed, options) => {
      await Holder.verifyDeviceRequest(
        {
          deviceRequest: signed.deviceRequest,
          sessionTranscript: await SessionTranscript.forIsoMdocDcApi(
            { encryptionInfoBase64Url: signed.request.encryptionInfo, origin: options.origin ?? origin },
            mdocContext
          ),
          trustedCertificates: options.trustedCertificates,
          verificationCallback: options.verificationCallback,
          disableCertificateChainValidation: options.disableCertificateChainValidation,
        },
        options.context ?? mdocContext
      )
      return signed.deviceRequest
    },
  ],
  [
    'IsoMdocDcApi.parseRequest',
    async (signed, options) => {
      const parsedRequest = await IsoMdocDcApi.parseRequest(
        {
          request: signed.request,
          origin: options.origin ?? origin,
          trustedReaderCertificates: options.trustedCertificates,
          verificationCallback: options.verificationCallback,
          disableReaderCertificateChainValidation: options.disableCertificateChainValidation,
        },
        options.context ?? mdocContext
      )
      return parsedRequest.deviceRequest
    },
  ],
]

describe.each(entryPoints)('%s with a GetTrustedReaderCertificatesCallback', (_, verify) => {
  test('checks the chain of each doc request against the certificates returned for it', async () => {
    const signed = await createSignedRequest()
    const { readerCertificate: unrelatedCertificate } = await createReaderCertificate()
    const calls: Array<Parameters<GetTrustedReaderCertificatesCallback>[0]> = []
    const log: Array<string> = []

    const deviceRequest = await verify(signed, {
      trustedCertificates: async (options) => {
        calls.push(options)
        log.push(`trust lookup for ${options.itemsRequest.docType}`)
        return options.itemsRequest.docType === mdlDocType ? [signed.readerCaCertificate] : [unrelatedCertificate]
      },
      verificationCallback: ({ category, status, check }) => {
        if (category === 'READER_AUTH') log.push(`${status}: ${check}`)
      },
    })

    expect(log).toEqual([
      `PASSED: ${signatureCheck}`,
      `PASSED: ${x5tCheck}`,
      `trust lookup for ${mdlDocType}`,
      `PASSED: ${chainCheck}`,
      `PASSED: ${signatureCheck}`,
      `PASSED: ${x5tCheck}`,
      `trust lookup for ${loyaltyDocType}`,
      `FAILED: ${chainCheck}`,
    ])
    expect(calls).toHaveLength(2)
    for (const [index, { itemsRequest, certificateChain }] of calls.entries()) {
      expect(itemsRequest).toBe(deviceRequest.docRequests[index].itemsRequest)
      expect(certificateChain).toEqual([signed.readerCertificate])
    }
  })

  test('gets a copy of the chain the reader sent, so reordering it does not change the chain that is validated', async () => {
    const signed = await createSignedRequest({ includeCaCertificate: true })
    const sentChain = [signed.readerCertificate, signed.readerCaCertificate]
    const receivedChains: Array<Array<Uint8Array>> = []
    const validatedChains: Array<Array<Uint8Array>> = []
    const context: typeof mdocContext = {
      ...mdocContext,
      x509: {
        ...mdocContext.x509,
        verifyCertificateChain: (input) => {
          validatedChains.push([...input.x5chain])
          return mdocContext.x509.verifyCertificateChain(input)
        },
      },
    }
    const checks: Array<VerificationAssessment> = []

    const deviceRequest = await verify(signed, {
      trustedCertificates: ({ certificateChain }) => {
        receivedChains.push([...certificateChain])
        certificateChain.reverse()
        return [signed.readerCaCertificate]
      },
      verificationCallback: collect(checks),
      context,
    })

    expect(receivedChains).toEqual([sentChain, sentChain])
    expect(validatedChains).toEqual([sentChain, sentChain])
    expect(checks.filter(({ check }) => check === chainCheck).map(({ status }) => status)).toEqual(['PASSED', 'PASSED'])
    expect(deviceRequest.docRequests.map(({ readerAuth }) => readerAuth?.certificateChain)).toEqual([
      sentChain,
      sentChain,
    ])
  })

  test('is not called for a reader auth whose signature is invalid', async () => {
    const signed = await createSignedRequest()
    const checks: Array<VerificationAssessment> = []
    let calls = 0

    // The reader signs the session transcript, which binds the origin.
    await verify(signed, {
      origin: 'https://other.example.com',
      trustedCertificates: () => {
        calls++
        return [signed.readerCaCertificate]
      },
      verificationCallback: collect(checks),
    })

    expect(calls).toBe(0)
    expect(checks.filter(({ check }) => check === signatureCheck).map(({ status }) => status)).toEqual([
      'FAILED',
      'FAILED',
    ])
    const notChecked = { status: 'FAILED', reason: notCheckedReason }
    expect(checks.filter(({ check }) => check === chainCheck)).toEqual([
      expect.objectContaining(notChecked),
      expect.objectContaining(notChecked),
    ])
  })

  test('is not called for a reader auth whose x5t does not match its certificate', async () => {
    const signed = await createSignedRequest()
    const { readerCertificate: otherCertificate } = await createReaderCertificate()
    const [{ itemsRequest }, loyaltyDocRequest] = signed.deviceRequest.docRequests
    const readerAuth = await signReaderAuthWithX5t(signed, itemsRequest, otherCertificate)
    const docTypes: Array<string> = []
    const checks: Array<VerificationAssessment> = []

    await verify(withDocRequests(signed, [DocRequest.create({ itemsRequest, readerAuth }), loyaltyDocRequest]), {
      trustedCertificates: (options) => {
        docTypes.push(options.itemsRequest.docType)
        return [signed.readerCaCertificate]
      },
      verificationCallback: collect(checks),
    })

    expect(docTypes).toEqual([loyaltyDocType])
    expect(
      checks.filter(({ category }) => category === 'READER_AUTH').map(({ status, check }) => `${status}: ${check}`)
    ).toEqual([
      `PASSED: ${signatureCheck}`,
      `FAILED: ${x5tCheck}`,
      `FAILED: ${chainCheck}`,
      `PASSED: ${signatureCheck}`,
      `PASSED: ${x5tCheck}`,
      `PASSED: ${chainCheck}`,
    ])
    expect(checks.find(({ check, status }) => check === chainCheck && status === 'FAILED')?.reason).toBe(
      notCheckedReason
    )
  })

  test('is not called for a doc request without reader auth', async () => {
    const signed = await createSignedRequest()
    const [signedDocRequest, { itemsRequest }] = signed.deviceRequest.docRequests
    const docTypes: Array<string> = []

    await verify(withDocRequests(signed, [signedDocRequest, DocRequest.create({ itemsRequest })]), {
      trustedCertificates: (options) => {
        docTypes.push(options.itemsRequest.docType)
        return [signed.readerCaCertificate]
      },
    })

    expect(docTypes).toEqual([mdlDocType])
  })

  test('rejects with the error the callback throws, instead of failing a check', async () => {
    const signed = await createSignedRequest()
    const error = new Error('The trust list is unavailable')
    const checks: Array<VerificationAssessment> = []

    await expect(
      verify(signed, {
        trustedCertificates: () => {
          throw error
        },
        verificationCallback: collect(checks),
      })
    ).rejects.toBe(error)
    expect(checks.filter(({ check }) => check === chainCheck)).toEqual([])
  })

  test('fails the chain check when the callback returns no certificates', async () => {
    const signed = await createSignedRequest()
    const checks: Array<VerificationAssessment> = []

    await verify(signed, { trustedCertificates: () => [], verificationCallback: collect(checks) })

    const noCertificates = { status: 'FAILED', reason: 'No trusted reader certificates provided.' }
    expect(checks.filter(({ check }) => check === chainCheck)).toEqual([
      expect.objectContaining(noCertificates),
      expect.objectContaining(noCertificates),
    ])
  })

  test('is not called without certificate chain validation', async () => {
    const signed = await createSignedRequest()
    const checks: Array<VerificationAssessment> = []
    let calls = 0

    await verify(signed, {
      trustedCertificates: () => {
        calls++
        return []
      },
      disableCertificateChainValidation: true,
      verificationCallback: collect(checks),
    })

    expect(calls).toBe(0)
    expect(checks.filter(({ check }) => check === chainCheck)).toEqual([])
  })
})
