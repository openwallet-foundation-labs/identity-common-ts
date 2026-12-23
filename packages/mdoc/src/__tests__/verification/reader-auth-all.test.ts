import { cborDecode, cborEncode, DataItem } from '@owf/cose'
import { base64url, concatBytes } from '@owf/identity-common'
import { describe, expect, test } from 'vitest'
import {
  CoseKey,
  DeviceRequest,
  type DocRequestReaderAuthVerificationResult,
  type GetTrustedReaderCertificatesCallback,
  Holder,
  InvalidDcApiRequestError,
  InvalidOriginError,
  IsoMdocDcApi,
  type IsoMdocDcApiReaderAuthOptions,
  ProtectedHeaders,
  ReaderAuth,
  ReaderAuthAll,
  ReaderAuthentication,
  RegisteredCwtHeaderClaimKey,
  SessionTranscript,
  SignatureAlgorithm,
  UnprotectedHeaders,
  type VerificationAssessment,
  VerificationError,
} from '../..'
import { mdocContext } from '../context'
import { mdlDocType, mdlNamespace, RECIPIENT_JWK_PUBLIC } from '../iso-mdoc-dc-api/fixtures'
import { createReaderCertificateChain } from '../iso-mdoc-dc-api/reader-certificate'

const origin = 'https://verifier.example.com'
const loyaltyDocType = 'org.example.loyalty.1'
const allSignatureCheck = 'Reader auth all signature must be valid'
const signatureCheck = 'Reader auth signature must be valid'
const x5tCheck = 'The x5t in the protected header, if present, must be SHA-256 and match the reader certificate'
const chainCheck = 'Reader certificate chain must be trusted'

type Reader = Awaited<ReturnType<typeof createReader>>

async function createReader() {
  const { readerKey, readerCertificate, readerCaCertificate } = await createReaderCertificateChain()
  const signer: IsoMdocDcApiReaderAuthOptions = {
    signingKey: readerKey,
    algorithm: SignatureAlgorithm.ES256,
    certificateChain: [readerCertificate],
    origin,
  }
  const { chain } = await mdocContext.x509.verifyCertificateChain({
    trustedCertificates: [readerCaCertificate],
    x5chain: [readerCertificate],
  })
  return { signer, readerCertificate, readerCaCertificate, trustedChain: chain }
}

const createRequest = async (options: {
  readerAuth?: IsoMdocDcApiReaderAuthOptions
  readerAuthAll?: Array<IsoMdocDcApiReaderAuthOptions>
  withoutDeviceRequestInfo?: boolean
}) => {
  const { request } = await IsoMdocDcApi.createRequest(
    {
      docRequests: [
        { docType: mdlDocType, namespaces: { [mdlNamespace]: { family_name: true } } },
        { docType: loyaltyDocType, namespaces: { [loyaltyDocType]: { member_id: true } } },
      ],
      deviceRequestInfo: options.withoutDeviceRequestInfo
        ? undefined
        : { useCases: [{ mandatory: true, documentSets: [[0], [1]] }] },
      recipientPublicKey: CoseKey.fromJwk(RECIPIENT_JWK_PUBLIC),
      readerAuth: options.readerAuth,
      readerAuthAll: options.readerAuthAll,
    },
    mdocContext
  )
  return request
}

type Request = Awaited<ReturnType<typeof createRequest>>
type EncodedDeviceRequest = Map<string, unknown> & {
  get(key: 'docRequests'): Array<Map<string, unknown>>
  get(key: 'readerAuthAll'): Array<Array<unknown>>
}

/** The request with its device request changed on the CBOR level, as someone between reader and wallet can */
function tamper(request: Request, change: (deviceRequest: EncodedDeviceRequest) => void): Request {
  const deviceRequest = cborDecode(base64url.decode(request.deviceRequest)) as EncodedDeviceRequest
  change(deviceRequest)
  return { ...request, deviceRequest: base64url.encode(cborEncode(deviceRequest)) }
}

const flipSignature = (sign1: Array<unknown>) => {
  const signature = Uint8Array.from(sign1[3] as Uint8Array)
  signature[10] ^= 1
  sign1[3] = signature
}

interface VerifyOptions {
  trustedCertificates?: Array<Uint8Array> | GetTrustedReaderCertificatesCallback
  verificationCallback?: (item: VerificationAssessment) => void
  disableCertificateChainValidation?: boolean
  origin?: string
}

const entryPoints: Array<
  [string, (request: Request, options: VerifyOptions) => Promise<Array<DocRequestReaderAuthVerificationResult>>]
> = [
  [
    'Holder.verifyDeviceRequest',
    async (request, { origin: verifiedOrigin = origin, ...options }) => {
      const { docRequests } = await Holder.verifyDeviceRequest(
        {
          ...options,
          deviceRequest: base64url.decode(request.deviceRequest),
          sessionTranscript: await SessionTranscript.forIsoMdocDcApi(
            { encryptionInfoBase64Url: request.encryptionInfo, origin: verifiedOrigin },
            mdocContext
          ),
        },
        mdocContext
      )
      return docRequests
    },
  ],
  [
    'IsoMdocDcApi.parseRequest',
    async (request, options) => {
      const { docRequests } = await IsoMdocDcApi.parseRequest(
        {
          request,
          origin: options.origin ?? origin,
          trustedReaderCertificates: options.trustedCertificates,
          verificationCallback: options.verificationCallback,
          disableReaderCertificateChainValidation: options.disableCertificateChainValidation,
        },
        mdocContext
      )
      return docRequests
    },
  ],
]

describe.each(entryPoints)('%s with readerAuthAll', (_, verify) => {
  /** Verify without throwing on a failed check */
  const collect = async (request: Request, options: VerifyOptions) => {
    const checks: Array<VerificationAssessment> = []
    const docRequests = await verify(request, { ...options, verificationCallback: (check) => checks.push(check) })
    return {
      trusted: docRequests.map((docRequest) => docRequest.trustedReaderCertificateChain),
      trustedAll: docRequests.map((docRequest) => docRequest.trustedReaderAuthAllCertificateChain),
      readerChecks: checks
        .filter(({ category }) => category === 'READER_AUTH')
        .map(({ status, check }) => `${status}: ${check}`),
      reasons: checks.flatMap(({ reason }) => reason ?? []),
    }
  }

  /** No doc request is trusted, although the wallet trusts the reader, and no trust list is looked up */
  const expectUntrusted = async (request: Request, reader: Reader, options: VerifyOptions = {}) => {
    let lookups = 0
    const trustedCertificates = () => {
      lookups++
      return [reader.readerCaCertificate]
    }
    const result = await collect(request, { ...options, trustedCertificates })
    expect(result.readerChecks).toContain(`FAILED: ${allSignatureCheck}`)
    expect(result.readerChecks.filter((check) => check.endsWith(chainCheck))).toEqual(
      result.trusted.map(() => `FAILED: ${chainCheck}`)
    )
    expect(result.trusted.filter(Boolean)).toEqual([])
    expect(result.trustedAll.filter(Boolean)).toEqual([])
    expect(lookups).toBe(0)

    const withList = await collect(request, { ...options, trustedCertificates: [reader.readerCaCertificate] })
    expect(withList.trusted.filter(Boolean)).toEqual([])
    expect(withList.trustedAll.filter(Boolean)).toEqual([])

    await expect(verify(request, { ...options, trustedCertificates })).rejects.toThrow(VerificationError)
  }

  test.each([false, true])('trusts every doc request it signs (without device request info: %s)', async (without) => {
    const reader = await createReader()
    const request = await createRequest({
      readerAuthAll: [{ ...reader.signer, includeX5t: true }],
      withoutDeviceRequestInfo: without,
    })
    expect(DeviceRequest.decode(base64url.decode(request.deviceRequest)).version).toBe('1.1')
    const calls: Array<[string, Array<Uint8Array>]> = []

    const docRequests = await verify(request, {
      trustedCertificates: ({ itemsRequest, certificateChain }) => {
        calls.push([itemsRequest.docType, certificateChain])
        return [reader.readerCaCertificate]
      },
    })

    expect(calls).toEqual([
      [mdlDocType, [reader.readerCertificate]],
      [loyaltyDocType, [reader.readerCertificate]],
    ])
    for (const docRequest of docRequests) {
      expect(docRequest.trustedReaderCertificateChain).toEqual(reader.trustedChain)
      expect(docRequest.trustedReaderAuthAllCertificateChain).toEqual(reader.trustedChain)
    }
  })

  test('decides trust for each doc request', async () => {
    const reader = await createReader()
    const other = await createReader()
    const request = await createRequest({ readerAuthAll: [reader.signer] })

    const result = await collect(request, {
      trustedCertificates: ({ itemsRequest }) =>
        itemsRequest.docType === mdlDocType ? [reader.readerCaCertificate] : [other.readerCaCertificate],
    })

    expect(result.readerChecks).toEqual([
      `PASSED: ${allSignatureCheck}`,
      `PASSED: ${x5tCheck}`,
      `PASSED: ${chainCheck}`,
      `FAILED: ${chainCheck}`,
    ])
    expect(result.trusted).toEqual([reader.trustedChain, undefined])
    expect(result.trustedAll).toEqual([reader.trustedChain, undefined])
  })

  describe('fails the signature check', () => {
    test('for another session transcript', async () => {
      const reader = await createReader()
      const request = await createRequest({ readerAuthAll: [reader.signer] })

      await expectUntrusted(request, reader, { origin: 'https://other.example.com' })
    })

    test.each([0, 1])('when items request %i changes', async (index) => {
      const reader = await createReader()
      const request = tamper(await createRequest({ readerAuthAll: [reader.signer] }), (deviceRequest) => {
        const docRequest = deviceRequest.get('docRequests')[index]
        const itemsRequest = (docRequest.get('itemsRequest') as DataItem<Map<string, unknown>>).data
        itemsRequest.set('nameSpaces', new Map([['org.example', new Map([['more', true]])]]))
        docRequest.set('itemsRequest', DataItem.fromData(itemsRequest))
      })

      await expectUntrusted(request, reader)
    })

    test('when the order of the doc requests changes', async () => {
      const reader = await createReader()
      const request = tamper(await createRequest({ readerAuthAll: [reader.signer] }), (deviceRequest) => {
        deviceRequest.get('docRequests').reverse()
      })

      await expectUntrusted(request, reader)
    })

    test('when a doc request is removed', async () => {
      const reader = await createReader()
      const created = await createRequest({ readerAuthAll: [reader.signer], withoutDeviceRequestInfo: true })
      const request = tamper(created, (deviceRequest) => {
        deviceRequest.get('docRequests').pop()
      })

      await expectUntrusted(request, reader)
    })

    test('when the device request info changes', async () => {
      const reader = await createReader()
      const request = tamper(await createRequest({ readerAuthAll: [reader.signer] }), (deviceRequest) => {
        const useCase = new Map<string, unknown>([
          ['mandatory', false],
          ['documentSets', [[0], [1]]],
        ])
        deviceRequest.set('deviceRequestInfo', DataItem.fromData(new Map([['useCases', [useCase]]])))
      })

      await expectUntrusted(request, reader)
    })

    test('when the device request info is removed', async () => {
      const reader = await createReader()
      const request = tamper(await createRequest({ readerAuthAll: [reader.signer] }), (deviceRequest) => {
        deviceRequest.delete('deviceRequestInfo')
      })

      await expectUntrusted(request, reader)
    })

    test('when one of several signatures is invalid, although the reader of the other is trusted', async () => {
      const [reader, other] = [await createReader(), await createReader()]
      const created = await createRequest({ readerAuthAll: [reader.signer, other.signer], readerAuth: reader.signer })

      await expectUntrusted(
        tamper(created, (deviceRequest) => flipSignature(deviceRequest.get('readerAuthAll')[1])),
        reader
      )
    })
  })

  test('an untrusted reader has a valid signature, but fails the chain check', async () => {
    const [reader, other] = [await createReader(), await createReader()]
    const request = await createRequest({ readerAuthAll: [reader.signer] })

    const result = await collect(request, { trustedCertificates: [other.readerCaCertificate] })

    expect(result.readerChecks).toEqual([
      `PASSED: ${allSignatureCheck}`,
      `PASSED: ${x5tCheck}`,
      `FAILED: ${chainCheck}`,
      `FAILED: ${chainCheck}`,
    ])
    expect(result.reasons).toEqual([
      expect.stringContaining('No reader is trusted for doc request 0: '),
      expect.stringContaining('No reader is trusted for doc request 1: '),
    ])
    expect(result.trusted).toEqual([undefined, undefined])
    await expect(verify(request, { trustedCertificates: [other.readerCaCertificate] })).rejects.toThrow(
      VerificationError
    )
    await expect(verify(request, {})).rejects.toThrow('No trusted reader certificates provided.')
  })

  test('one trusted reader is enough when several sign', async () => {
    const [unknown, reader] = [await createReader(), await createReader()]
    const request = await createRequest({ readerAuthAll: [unknown.signer, reader.signer] })

    const docRequests = await verify(request, { trustedCertificates: [reader.readerCaCertificate] })

    for (const docRequest of docRequests) {
      expect(docRequest.trustedReaderAuthAllCertificateChain).toEqual(reader.trustedChain)
    }
  })

  test('rejects with the error of the trusted certificates callback', async () => {
    const reader = await createReader()
    const request = await createRequest({ readerAuthAll: [reader.signer] })
    const error = new Error('The trust list is unavailable')

    await expect(
      verify(request, {
        trustedCertificates: () => {
          throw error
        },
        verificationCallback: () => {},
      })
    ).rejects.toBe(error)
  })

  test('only checks signatures without certificate chain validation', async () => {
    const reader = await createReader()
    const request = await createRequest({ readerAuthAll: [reader.signer], readerAuth: reader.signer })

    const result = await collect(request, { disableCertificateChainValidation: true })

    expect(result.readerChecks).toEqual(
      [allSignatureCheck, x5tCheck, signatureCheck, x5tCheck, signatureCheck, x5tCheck].map((c) => `PASSED: ${c}`)
    )
    expect(result.trusted).toEqual([undefined, undefined])
    expect(result.trustedAll).toEqual([undefined, undefined])
  })

  describe('next to a reader auth per doc request', () => {
    test('verifies both, with one chain check per doc request', async () => {
      const reader = await createReader()
      const request = await createRequest({ readerAuthAll: [reader.signer], readerAuth: reader.signer })

      const result = await collect(request, { trustedCertificates: [reader.readerCaCertificate] })

      expect(result.readerChecks).toEqual(
        [allSignatureCheck, x5tCheck, signatureCheck, x5tCheck, chainCheck, signatureCheck, x5tCheck, chainCheck].map(
          (check) => `PASSED: ${check}`
        )
      )
      expect(result.trustedAll).toEqual([reader.trustedChain, reader.trustedChain])
    })

    test('trusts a doc request when only the reader of the readerAuthAll is trusted', async () => {
      const [all, own] = [await createReader(), await createReader()]
      const request = await createRequest({ readerAuthAll: [all.signer], readerAuth: own.signer })

      const docRequests = await verify(request, { trustedCertificates: [all.readerCaCertificate] })

      for (const docRequest of docRequests) {
        expect(docRequest.trustedReaderCertificateChain).toEqual(all.trustedChain)
        expect(docRequest.trustedReaderAuthAllCertificateChain).toEqual(all.trustedChain)
      }
    })

    test('does not report the readerAuthAll as trusted when only the reader of the reader auth is', async () => {
      const [all, own] = [await createReader(), await createReader()]
      const request = await createRequest({ readerAuthAll: [all.signer], readerAuth: own.signer })

      const docRequests = await verify(request, { trustedCertificates: [own.readerCaCertificate] })

      for (const docRequest of docRequests) {
        expect(docRequest.trustedReaderCertificateChain).toEqual(own.trustedChain)
        expect(docRequest.trustedReaderAuthAllCertificateChain).toBeUndefined()
      }
    })

    test('a doc request with an invalid reader auth is not trusted, although its readerAuthAll is valid', async () => {
      const reader = await createReader()
      const created = await createRequest({ readerAuthAll: [reader.signer], readerAuth: reader.signer })
      const request = tamper(created, (deviceRequest) => {
        flipSignature(deviceRequest.get('docRequests')[0].get('readerAuth') as Array<unknown>)
      })

      const result = await collect(request, { trustedCertificates: [reader.readerCaCertificate] })

      expect(result.readerChecks).toEqual([
        `PASSED: ${allSignatureCheck}`,
        `PASSED: ${x5tCheck}`,
        `FAILED: ${signatureCheck}`,
        `PASSED: ${x5tCheck}`,
        `FAILED: ${chainCheck}`,
        `PASSED: ${signatureCheck}`,
        `PASSED: ${x5tCheck}`,
        `PASSED: ${chainCheck}`,
      ])
      expect(result.trusted).toEqual([undefined, reader.trustedChain])
      expect(result.trustedAll).toEqual([undefined, reader.trustedChain])
      await expect(verify(request, { trustedCertificates: [reader.readerCaCertificate] })).rejects.toThrow(
        VerificationError
      )
    })

    test('a doc request whose reader auth has no certificate is not trusted, although its readerAuthAll is valid', async () => {
      const reader = await createReader()
      const created = await createRequest({ readerAuthAll: [reader.signer], readerAuth: reader.signer })
      const request = tamper(created, (deviceRequest) => {
        const readerAuth = deviceRequest.get('docRequests')[0].get('readerAuth') as Array<unknown>
        readerAuth[1] = new Map()
      })

      const result = await collect(request, { trustedCertificates: [reader.readerCaCertificate] })

      expect(result.readerChecks.slice(2, 5)).toEqual([
        `FAILED: ${signatureCheck}`,
        `FAILED: ${x5tCheck}`,
        `FAILED: ${chainCheck}`,
      ])
      expect(result.trusted).toEqual([undefined, reader.trustedChain])
      expect(result.trustedAll).toEqual([undefined, reader.trustedChain])
    })

    test('a doc request whose reader auth only fails the x5t check is not trusted, although its readerAuthAll is valid', async () => {
      const reader = await createReader()
      const created = await createRequest({ readerAuthAll: [reader.signer], readerAuth: reader.signer })
      const [{ itemsRequest }] = DeviceRequest.decode(base64url.decode(created.deviceRequest)).docRequests
      const sessionTranscript = await SessionTranscript.forIsoMdocDcApi(
        { encryptionInfoBase64Url: created.encryptionInfo, origin },
        mdocContext
      )
      const unprotectedHeaders = UnprotectedHeaders.create({})
      unprotectedHeaders.headers?.set(RegisteredCwtHeaderClaimKey.X5Chain, reader.readerCertificate)
      const readerAuth = await ReaderAuth.create({
        protectedHeaders: ProtectedHeaders.create({
          protectedHeaders: new Map<number, unknown>([
            [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
            // SHA-256 (-16) of another certificate
            [RegisteredCwtHeaderClaimKey.X5T, [-16, new Uint8Array(32)]],
          ]),
        }),
        unprotectedHeaders,
        payload: null,
      }).sign(
        {
          signingKey: reader.signer.signingKey,
          detachedPayload: new ReaderAuthentication({ itemsRequest, sessionTranscript }).encode({ asDataItem: true }),
        },
        mdocContext.cose.sign1
      )
      const request = tamper(created, (deviceRequest) => {
        deviceRequest.get('docRequests')[0].set('readerAuth', readerAuth.encodedStructure)
      })

      const result = await collect(request, { trustedCertificates: [reader.readerCaCertificate] })

      expect(result.readerChecks.slice(2, 5)).toEqual([
        `PASSED: ${signatureCheck}`,
        `FAILED: ${x5tCheck}`,
        `FAILED: ${chainCheck}`,
      ])
      expect(result.trusted).toEqual([undefined, reader.trustedChain])
      expect(result.trustedAll).toEqual([undefined, reader.trustedChain])
    })
  })

  test('verifies over the bytes as received (18013-5 8.1)', async () => {
    const reader = await createReader()
    const request = await createRequest({})
    const indefiniteMap = (...entries: Array<[string, Uint8Array]>) =>
      concatBytes(
        Uint8Array.of(0xbf),
        ...entries.flatMap(([key, value]) => [cborEncode(key), value]),
        Uint8Array.of(0xff)
      )
    // This library never encodes an indefinite-length map, so re-encoding would give other bytes.
    const itemsRequestBytes = DataItem.fromBuffer(
      indefiniteMap(
        ['docType', cborEncode(mdlDocType)],
        ['nameSpaces', indefiniteMap([mdlNamespace, indefiniteMap(['family_name', cborEncode(true)])])]
      )
    )
    const useCase = indefiniteMap(['mandatory', cborEncode(true)], ['documentSets', cborEncode([[0]])])
    const deviceRequestInfoBytes = DataItem.fromBuffer(
      indefiniteMap(['useCases', concatBytes(Uint8Array.of(0x81), useCase)])
    )
    const sessionTranscript = await SessionTranscript.forIsoMdocDcApi(
      { encryptionInfoBase64Url: request.encryptionInfo, origin },
      mdocContext
    )
    const unprotectedHeaders = UnprotectedHeaders.create({})
    unprotectedHeaders.headers?.set(RegisteredCwtHeaderClaimKey.X5Chain, reader.readerCertificate)
    const readerAuthAll = await ReaderAuthAll.create({
      protectedHeaders: ProtectedHeaders.create({
        protectedHeaders: new Map([[RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256]]),
      }),
      unprotectedHeaders,
      payload: null,
    }).sign(
      {
        signingKey: reader.signer.signingKey,
        detachedPayload: cborEncode(
          DataItem.fromData([
            'ReaderAuthenticationAll',
            sessionTranscript.encodedStructure,
            [itemsRequestBytes],
            deviceRequestInfoBytes,
          ])
        ),
      },
      mdocContext.cose.sign1
    )
    const received = tamper(request, (deviceRequest) => {
      deviceRequest.set('version', '1.1')
      deviceRequest.set('docRequests', [new Map([['itemsRequest', itemsRequestBytes]])])
      deviceRequest.set('deviceRequestInfo', deviceRequestInfoBytes)
      deviceRequest.set('readerAuthAll', [readerAuthAll.encodedStructure])
    })

    const docRequests = await verify(received, { trustedCertificates: [reader.readerCaCertificate] })

    expect(docRequests[0].trustedReaderAuthAllCertificateChain).toEqual(reader.trustedChain)
  })
})

describe('IsoMdocDcApi.createRequest with readerAuthAll', () => {
  test('rejects signers for different origins', async () => {
    const { signer } = await createReader()

    await expect(
      createRequest({ readerAuth: signer, readerAuthAll: [{ ...signer, origin: 'https://other.example.com' }] })
    ).rejects.toThrow(InvalidOriginError)
  })

  test('rejects an empty readerAuthAll instead of creating an unsigned request', async () => {
    await expect(createRequest({ readerAuthAll: [] })).rejects.toThrow(InvalidDcApiRequestError)
  })
})
