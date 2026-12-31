import 'reflect-metadata'
import { base64, base64url, type FetchLimits, stringToBytes } from '@owf/identity-common'
import { StatusList, StatusListCwt, StatusListInfo, StatusListMediaTypes, StatusType } from '@owf/token-status-list'
import { X509Certificate } from '@peculiar/x509'
import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, expect, suite, test } from 'vitest'
import z from 'zod'
import {
  CoseKey,
  DeviceKey,
  DeviceRequest,
  DeviceResponse,
  DocRequest,
  Document,
  Holder,
  IdentifierList,
  IdentifierListCwt,
  MdocMediaTypes as IdentifierListMediaTypes,
  Issuer,
  IssuerNamespaces,
  IssuerSigned,
  IssuerSignedItem,
  ItemsRequest,
  type MdocContext,
  type MdocFetchContext,
  ProtectedHeaders,
  RegisteredCwtHeaderClaimKey,
  SessionTranscript,
  SignatureAlgorithm,
  Status,
  type StatusVerificationOptions,
  UnprotectedHeaders,
  //StatusListInfo,
  VerificationError,
  Verifier,
} from '../..'
import { Handover } from '../../mdoc/models/handover'
import {
  DEVICE_JWK_PRIVATE,
  DEVICE_JWK_PUBLIC,
  INVALID_CERTIFICATE,
  ISSUER_CERTIFICATE,
  ISSUER_PRIVATE_KEY_JWK,
} from '../config'
import { mdocContext } from '../context'

const signed = new Date('2023-10-24T14:55:18Z')
const validFrom = new Date(signed)
validFrom.setMinutes(signed.getMinutes() + 5)
const validUntil = new Date(signed)
validUntil.setFullYear(signed.getFullYear() + 30)

const validTrustedCertificates = [
  {
    issuance: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
    status: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
  },
]

const invalidTrustedCertificates = [
  {
    issuance: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
    status: [new Uint8Array(new X509Certificate(INVALID_CERTIFICATE).rawData)],
  },
]

const emptyTrustedCertificates = [
  {
    issuance: [],
    status: [],
  },
]

const emptyStatusTrustedCertificates = [
  {
    issuance: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
    status: [],
  },
]

suite('Verification', () => {
  const server = setupServer()
  beforeAll(() => server.listen({ onUnhandledFrame: 'error' }))
  afterEach(() => server.resetHandlers())
  afterAll(() => server.close())

  // Serves `body` for GET requests to `uri`. When `accept` is provided, requests with a different Accept header fail.
  const mockGet = (uri: string, body: Uint8Array | string, contentType: string, accept?: string | RegExp) =>
    server.use(
      http.get(uri, ({ request }) => {
        const acceptHeader = request.headers.get('Accept') ?? ''
        if (accept && (typeof accept === 'string' ? acceptHeader !== accept : !accept.test(acceptHeader))) {
          return HttpResponse.error()
        }

        return new HttpResponse(typeof body === 'string' ? body : new Uint8Array(body), {
          headers: { 'Content-Type': contentType },
        })
      })
    )

  test('Verify simple mdoc', async () => {
    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)

    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', {
      first_name: 'First',
      last_name: 'Last',
    })

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo: { signed, validFrom, validUntil },
    })

    const encodedIssuerSigned = issuerSigned.encodedForOid4Vci

    // openid4vci protocol

    const credential = IssuerSigned.fromEncodedForOid4Vci(encodedIssuerSigned)

    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: credential,
          trustedCertificates: validTrustedCertificates,
        },
        mdocContext
      )
    ).resolves.toBeDefined()

    const deviceRequest = DeviceRequest.create({
      docRequests: [
        DocRequest.create({
          itemsRequest: ItemsRequest.create({
            docType: 'org.iso.18013.5.1',
            namespaces: {
              'org.iso.18013.5.1.mDL': {
                first_name: true,
                last_name: true,
              },
            },
          }),
        }),
      ],
    })

    const fakeSessionTranscript = await SessionTranscript.forOid4Vp(
      {
        clientId: 'my-client-id',
        responseUri: 'my-response-uri.com',
        nonce: 'my-random-nonce',
      },
      mdocContext
    )

    const deviceResponse = await Holder.createDeviceResponseForDeviceRequest(
      {
        deviceRequest,
        sessionTranscript: fakeSessionTranscript,
        documents: [
          {
            issuerSigned: credential,
            docRequestIndex: 0,
            signature: { signingKey: CoseKey.fromJwk(DEVICE_JWK_PRIVATE), algorithm: SignatureAlgorithm.ES256 },
          },
        ],
      },
      mdocContext
    )

    const encodedDeviceResponse = deviceResponse.encodedForOid4Vp

    // openid4vp protocol

    const decodedDeviceResponse = DeviceResponse.fromEncodedForOid4Vp(encodedDeviceResponse)

    const result = await Verifier.verifyDeviceResponse(
      {
        deviceRequest,
        deviceResponse: decodedDeviceResponse,
        sessionTranscript: fakeSessionTranscript,
        trustedCertificates: validTrustedCertificates,
      },
      mdocContext
    )

    expect(result.documents).toHaveLength(1)
    const [{ document, trustedIssuanceChain, statusList, identifierList }] = result.documents
    expect(document).toBeDefined()
    expect(trustedIssuanceChain).toHaveLength(1)
    expect(trustedIssuanceChain?.[0]).toEqual(new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData))
    expect(statusList).toBeUndefined()
    expect(identifierList).toBeUndefined()
  })

  test('Verify mdoc with selective disclosure', async () => {
    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)

    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', {
      first_name: 'First',
      middle_name: 'Middle',
      last_name: 'Last',
    })

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo: { signed, validFrom, validUntil },
    })

    const encodedIssuerSigned = issuerSigned.encodedForOid4Vci

    // openid4vci protocol

    const credential = IssuerSigned.fromEncodedForOid4Vci(encodedIssuerSigned)

    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: credential,
          trustedCertificates: validTrustedCertificates,
        },
        mdocContext
      )
    ).resolves.toBeDefined()

    const deviceRequest = DeviceRequest.create({
      docRequests: [
        DocRequest.create({
          itemsRequest: ItemsRequest.create({
            docType: 'org.iso.18013.5.1',
            namespaces: {
              'org.iso.18013.5.1.mDL': {
                first_name: true,
                last_name: true,
              },
            },
          }),
        }),
      ],
    })

    const fakeSessionTranscript = await SessionTranscript.forOid4Vp(
      {
        clientId: 'my-client-id',
        responseUri: 'my-response-uri.com',
        nonce: 'my-random-nonce',
      },
      mdocContext
    )

    const deviceResponse = await Holder.createDeviceResponseForDeviceRequest(
      {
        deviceRequest,
        sessionTranscript: fakeSessionTranscript,
        documents: [
          {
            issuerSigned: credential,
            docRequestIndex: 0,
            signature: { signingKey: CoseKey.fromJwk(DEVICE_JWK_PRIVATE), algorithm: SignatureAlgorithm.ES256 },
          },
        ],
      },
      mdocContext
    )

    expect(deviceResponse.documents?.[0].issuerSigned.getPrettyClaims('org.iso.18013.5.1.mDL')).toMatchObject({
      first_name: 'First',
      last_name: 'Last',
    })

    const encodedDeviceResponse = deviceResponse.encodedForOid4Vp

    // openid4vp protocol

    const decodedDeviceResponse = DeviceResponse.fromEncodedForOid4Vp(encodedDeviceResponse)

    await expect(
      Verifier.verifyDeviceResponse(
        {
          deviceRequest,
          deviceResponse: decodedDeviceResponse,
          sessionTranscript: fakeSessionTranscript,
          trustedCertificates: validTrustedCertificates,
        },
        mdocContext
      )
    ).resolves.toBeDefined()
  })

  test('Verify with custom session transcript', async () => {
    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)

    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', {
      first_name: 'First',
      last_name: 'Last',
    })

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo: { signed, validFrom, validUntil },
    })

    const encodedIssuerSigned = issuerSigned.encodedForOid4Vci

    // openid4vci protocol

    const credential = IssuerSigned.fromEncodedForOid4Vci(encodedIssuerSigned)

    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: credential,
          trustedCertificates: validTrustedCertificates,
        },
        mdocContext
      )
    ).resolves.toBeDefined()

    const deviceRequest = DeviceRequest.create({
      docRequests: [
        DocRequest.create({
          itemsRequest: ItemsRequest.create({
            docType: 'org.iso.18013.5.1',
            namespaces: {
              'org.iso.18013.5.1.mDL': {
                first_name: true,
                last_name: true,
              },
            },
          }),
        }),
      ],
    })

    class CustomHandover extends Handover<null> {
      static get encodingSchema() {
        return z.null()
      }
    }
    const fakeSessionTranscript = SessionTranscript.create({
      handover: CustomHandover.fromEncodedStructure(null),
    })

    const deviceResponse = await Holder.createDeviceResponseForDeviceRequest(
      {
        deviceRequest,
        sessionTranscript: fakeSessionTranscript,
        documents: [
          {
            issuerSigned: credential,
            docRequestIndex: 0,
            signature: { signingKey: CoseKey.fromJwk(DEVICE_JWK_PRIVATE), algorithm: SignatureAlgorithm.ES256 },
          },
        ],
      },
      mdocContext
    )

    const encodedDeviceResponse = deviceResponse.encodedForOid4Vp

    // openid4vp protocol

    const decodedDeviceResponse = DeviceResponse.fromEncodedForOid4Vp(encodedDeviceResponse)

    await expect(
      Verifier.verifyDeviceResponse(
        {
          deviceRequest,
          deviceResponse: decodedDeviceResponse,
          sessionTranscript: fakeSessionTranscript,
          trustedCertificates: validTrustedCertificates,
        },
        mdocContext
      )
    ).resolves.toBeDefined()
  })

  const issueMdocWithStatus = async (
    status: {
      statusList?: { idx: number; uri: string }
      identifierList?: { id: Uint8Array; uri: string }
    },
    validityInfo = { signed, validFrom, validUntil }
  ) => {
    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)
    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', { first_name: 'First', last_name: 'Last' })

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo,
      status,
    })

    return IssuerSigned.fromEncodedForOid4Vci(issuerSigned.encodedForOid4Vci)
  }

  const verifyIssuerSigned = (
    credential: IssuerSigned,
    {
      fetchLimits,
      ...options
    }: {
      skewSeconds?: number
      status?: StatusVerificationOptions
      fetchLimits?: FetchLimits
    } = {}
  ) =>
    Holder.verifyIssuerSigned(
      { issuerSigned: credential, trustedCertificates: validTrustedCertificates, ...options },
      { ...mdocContext, fetchLimits }
    )

  const signStatusListCwt = async ({
    uri,
    idx,
    status = StatusType.Valid,
    subject,
    issuedAt,
    expirationTime = new Date(Date.now() + 3_600_000),
    unprotectedX5Chain = false,
  }: {
    uri: string
    idx: number
    status?: StatusType
    subject?: string
    issuedAt?: Date
    /** `null` omits the claim; absent uses the conformant default. */
    expirationTime?: Date | null
    /** Moves the x5chain to the unprotected header, bound by a protected x5t (RFC 9360). */
    unprotectedX5Chain?: boolean
  }) => {
    const certificate = new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)
    const x5chainHeader: [number, unknown] = [RegisteredCwtHeaderClaimKey.X5Chain, [certificate]]
    const statusListCwt = new StatusListCwt({
      payload: {
        statusList: new StatusList(new Array(10).fill(StatusType.Invalid), 2),
        subject: subject ?? uri,
        issuedAt,
        expirationTime: expirationTime ?? undefined,
      },
      protectedHeaders: ProtectedHeaders.create({
        protectedHeaders: new Map<number, unknown>([
          unprotectedX5Chain
            ? [
                RegisteredCwtHeaderClaimKey.X5T,
                [-16, await mdocContext.crypto.digest({ digestAlgorithm: 'SHA-256', bytes: certificate })],
              ]
            : x5chainHeader,
          [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
        ]),
      }),
      unprotectedHeaders: UnprotectedHeaders.create({
        unprotectedHeaders: new Map<number, unknown>(unprotectedX5Chain ? [x5chainHeader] : []),
      }),
    })
    statusListCwt.updateStatusList(idx, status)

    return Buffer.from(
      await statusListCwt.signAndEncode(
        { signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK), algorithm: SignatureAlgorithm.ES256 },
        { sign: mdocContext.cose.sign1.sign }
      )
    )
  }

  const mockStatusList = async (path: string, options: Omit<Parameters<typeof signStatusListCwt>[0], 'uri'>) => {
    const uri = `https://example.org${path}`

    mockGet(
      uri,
      await signStatusListCwt({ uri, ...options }),
      StatusListMediaTypes.StatusListCwt,
      /application\/statuslist\+cwt/
    )

    return uri
  }

  /** Serves a status list in JWT format, signed like the CWT ones, with `status` at `idx`. */
  const mockStatusListJwt = async (path: string, { idx, status }: { idx: number; status: StatusType }) => {
    const uri = `https://example.org${path}`
    const statusList = new StatusList(new Array(10).fill(StatusType.Valid), 2)
    statusList.setStatus(idx, status)

    const encodeJson = (value: unknown) => base64url.encode(stringToBytes(JSON.stringify(value)))
    const nowSeconds = Math.floor(Date.now() / 1000)
    const signingInput = `${encodeJson({
      alg: 'ES256',
      typ: 'statuslist+jwt',
      x5c: [base64.encode(new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData))],
    })}.${encodeJson({
      sub: uri,
      iat: nowSeconds,
      exp: nowSeconds + 3600,
      status_list: { bits: 2, lst: base64url.encode(statusList.compressStatusListToBytes()) },
    })}`
    const signature = await mdocContext.cose.sign1.sign({
      toBeSigned: stringToBytes(signingInput),
      key: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      algorithm: SignatureAlgorithm.ES256,
    })

    mockGet(uri, `${signingInput}.${base64url.encode(signature)}`, StatusListMediaTypes.StatusListJwt)

    return uri
  }

  // Token Status List, made binding by § 12.3.6.1: `sub` shall equal the uri the list was
  // referenced by.
  test('Verify mdoc with a status list whose subject does not match the uri it was fetched from', async () => {
    const idx = 3
    const uri = await mockStatusList('/status-list/wrong-subject', {
      idx,
      subject: 'https://example.org/status-list/somewhere-else',
    })

    const credential = await issueMdocWithStatus({ statusList: { idx, uri } })

    await expect(verifyIssuerSigned(credential)).rejects.toThrow(
      "The 'Subject (2)' claim 'https://example.org/status-list/somewhere-else' does not match the expected value"
    )
  })

  // ISO 18013-5 § 12.3.6.3: "The exp claim shall be present." OPTIONAL in the Token Status List
  // specification, so it is this profile that rejects a list without one.
  test('Verify mdoc with a status list that has no expiration', async () => {
    const idx = 3
    const uri = await mockStatusList('/status-list/no-exp', { idx, expirationTime: null })

    const credential = await issueMdocWithStatus({ statusList: { idx, uri } })

    await expect(verifyIssuerSigned(credential)).rejects.toThrow(
      "The token has no 'ExpirationTime (4)' claim, which is required"
    )
  })

  test('Verify mdoc with a status list that expired within the allowed skew', async () => {
    const idx = 3
    const uri = await mockStatusList('/status-list/skew', { idx, expirationTime: new Date(Date.now() - 10_000) })

    const credential = await issueMdocWithStatus({ statusList: { idx, uri } })

    // Default skew is 30 seconds, so a list that expired 10 seconds ago is still accepted...
    await expect(verifyIssuerSigned(credential)).resolves.toBeDefined()
    // ...but not once the caller narrows the tolerance.
    await expect(verifyIssuerSigned(credential, { skewSeconds: 1 })).rejects.toThrow('is in the past')
  })

  // NOT allowed by § 12.3.6.3, but RFC 9360 allows it with a protected x5t.
  test('Verify mdoc with a status list whose x5chain is in the unprotected header', async () => {
    const idx = 3
    const uri = await mockStatusList('/status-list/unprotected-x5chain', { idx, unprotectedX5Chain: true })

    const credential = await issueMdocWithStatus({ statusList: { idx, uri } })

    const { statusList } = await verifyIssuerSigned(credential)
    expect(statusList?.format).toBe('cwt')
    expect(statusList?.trustedChain?.[0]).toEqual(new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData))
  })

  test('Verify mdoc with a status list that cannot be fetched', async () => {
    const idx = 3
    const uri = 'https://example.org/status-list/unreachable'
    server.use(http.get(uri, () => HttpResponse.error()))

    const credential = await issueMdocWithStatus({ statusList: { idx, uri } })

    const verification = verifyIssuerSigned(credential)
    await expect(verification).rejects.toThrow(`Fetching the status list ${uri} failed: `)
    await expect(verification).rejects.toMatchObject({
      issues: [{ code: 'fetch_failed', context: { type: 'statusList', url: uri, failure: 'request' } }],
    })
  })

  test('Verify mdoc with a revoked entry in a status list', async () => {
    const idx = 3
    const uri = await mockStatusList('/status-list/revoked', { idx, status: StatusType.Invalid })

    const credential = await issueMdocWithStatus({ statusList: { idx, uri } })

    const verification = verifyIssuerSigned(credential)
    await expect(verification).rejects.toThrow(
      `Verifying the status list ${uri} failed: Status for id '${idx}' is not Valid (0), but is instead '1'`
    )
    await expect(verification).rejects.toMatchObject({
      issues: [{ code: 'status_not_valid', context: { uri, idx, status: StatusType.Invalid } }],
    })
  })

  test('Verify mdoc with a suspended entry in a status list', async () => {
    const idx = 3
    const uri = await mockStatusList('/status-list/suspended', { idx, status: StatusType.Suspended })

    const credential = await issueMdocWithStatus({ statusList: { idx, uri } })

    const verification = verifyIssuerSigned(credential)
    await expect(verification).rejects.toThrow(`Status for id '${idx}' is not Valid (0), but is instead '2'`)
    await expect(verification).rejects.toMatchObject({
      issues: [{ code: 'status_not_valid', context: { uri, idx, status: StatusType.Suspended } }],
    })
  })

  // NOT allowed by § 12.3.6.3, but accepted as a fallback when a CWT is not served.
  test('Verify mdoc with a status list served as a JWT', async () => {
    const idx = 3
    const uri = await mockStatusListJwt('/status-list/jwt', { idx, status: StatusType.Valid })

    const credential = await issueMdocWithStatus({ statusList: { idx, uri } })

    const { statusList } = await verifyIssuerSigned(credential)
    if (statusList?.format !== 'jwt') throw new Error('Expected a JWT status list')
    expect(statusList.compact.split('.')).toHaveLength(3)
    expect(statusList.payload.sub).toBe(uri)
    expect(statusList.statusList.getStatus(idx)).toBe(StatusType.Valid)
    expect(statusList.trustedChain?.[0]).toEqual(new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData))
  })

  test('Verify mdoc with a revoked entry in a status list served as a JWT', async () => {
    const idx = 3
    const uri = await mockStatusListJwt('/status-list/jwt-revoked', { idx, status: StatusType.Invalid })

    const credential = await issueMdocWithStatus({ statusList: { idx, uri } })

    const verification = verifyIssuerSigned(credential)
    await expect(verification).rejects.toThrow(`Status for id '${idx}' is not Valid (0), but is instead '1'`)
    await expect(verification).rejects.toMatchObject({
      issues: [{ code: 'status_not_valid', context: { uri, idx, status: StatusType.Invalid } }],
    })
  })

  // Ten statuses of 2 bits inflate to 3 bytes
  test('Verify mdoc with a status list larger than its maximum sizes', async () => {
    const idx = 3
    const uri = await mockStatusList('/status-list/too-large', { idx, status: StatusType.Valid })
    const decompressedError = `Verifying the status list ${uri} failed: The status list cannot be decompressed`
    // The signed CWT, with its certificate, is far larger than 100 bytes
    const responseError = 'The response is larger than the maximum of 100 bytes'

    const credential = await issueMdocWithStatus({ statusList: { idx, uri } })

    await expect(verifyIssuerSigned(credential, { status: { maxDecompressedBytes: 2 } })).rejects.toThrow(
      decompressedError
    )
    await expect(verifyIssuerSigned(credential, { fetchLimits: { maxResponseBytes: 100 } })).rejects.toThrow(
      responseError
    )
    await expect(verifyIssuerSigned(credential, { status: { maxDecompressedBytes: 3 } })).resolves.toBeDefined()

    const sessionTranscript = await SessionTranscript.forOid4Vp(
      { clientId: 'my-client-id', responseUri: 'my-response-uri.com', nonce: 'my-random-nonce' },
      mdocContext
    )
    const deviceRequest = DeviceRequest.create({
      docRequests: [
        DocRequest.create({
          itemsRequest: ItemsRequest.create({
            docType: 'org.iso.18013.5.1',
            namespaces: { 'org.iso.18013.5.1.mDL': { first_name: true } },
          }),
        }),
      ],
    })
    const deviceResponse = await Holder.createDeviceResponseForDeviceRequest(
      {
        deviceRequest,
        sessionTranscript,
        documents: [
          {
            issuerSigned: credential,
            docRequestIndex: 0,
            signature: { signingKey: CoseKey.fromJwk(DEVICE_JWK_PRIVATE), algorithm: SignatureAlgorithm.ES256 },
          },
        ],
      },
      mdocContext
    )

    const verifyDeviceResponse = ({
      status,
      fetchLimits,
    }: {
      status?: StatusVerificationOptions
      fetchLimits?: FetchLimits
    }) =>
      Verifier.verifyDeviceResponse(
        { deviceResponse, sessionTranscript, trustedCertificates: validTrustedCertificates, status },
        { ...mdocContext, fetchLimits }
      )
    await expect(verifyDeviceResponse({ status: { maxDecompressedBytes: 2 } })).rejects.toThrow(decompressedError)
    await expect(verifyDeviceResponse({ fetchLimits: { maxResponseBytes: 100 } })).rejects.toThrow(responseError)
  })

  // An expired list says nothing about the status it carries (Token Status List § 8.3), so the
  // revoked entry on it is not reported.
  test('Verify mdoc with a revoked entry in an expired status list', async () => {
    const idx = 3
    const uri = await mockStatusList('/status-list/expired-revoked', {
      idx,
      status: StatusType.Invalid,
      expirationTime: new Date(Date.now() - 3_600_000),
    })

    const credential = await issueMdocWithStatus({ statusList: { idx, uri } })

    const error = await verifyIssuerSigned(credential).catch((error) => error)
    expect(error).toBeInstanceOf(VerificationError)
    expect(error.message).toContain('is in the past')
    expect(error.issues).toMatchObject([
      { code: 'status_unverified', path: ['issuerAuth', 'mobileSecurityObject', 'status'] },
    ])
  })

  const signIdentifierListCwt = async ({
    uri,
    identifiers,
    subject,
    issuedAt,
    expirationTime = new Date(Date.now() + 3_600_000),
  }: {
    uri: string
    identifiers: Array<Uint8Array>
    subject?: string
    issuedAt?: Date
    expirationTime?: Date
  }) => {
    const identifierListCwt = new IdentifierListCwt({
      payload: {
        identifierList: IdentifierList.create({ identifiers }),
        uri: subject ?? uri,
        issuedAt,
        expirationTime,
      },
      // `typ` is defaulted to the identifier list media type, so only the x5chain
      // § 12.3.6.3 requires and the algorithm have to be supplied.
      protectedHeaders: new Map<number, unknown>([
        [RegisteredCwtHeaderClaimKey.X5Chain, [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)]],
        [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
      ]),
    })

    return Buffer.from(
      await identifierListCwt.signAndEncode(
        { signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK), algorithm: SignatureAlgorithm.ES256 },
        { sign: mdocContext.cose.sign1.sign }
      )
    )
  }

  const mockIdentifierList = async (
    path: string,
    options: Omit<Parameters<typeof signIdentifierListCwt>[0], 'uri'>
  ) => {
    const uri = `https://example.org${path}`

    mockGet(
      uri,
      await signIdentifierListCwt({ uri, ...options }),
      IdentifierListMediaTypes.IdentifierListCwt,
      IdentifierListMediaTypes.IdentifierListCwt
    )

    return uri
  }

  // ISO 18013-5 § 12.3.6.4: the list enumerates revoked identifiers, so an MSO whose own
  // identifier is absent from it is valid.
  test('Verify mdoc with an identifier list that does not carry its identifier', async () => {
    const id = new Uint8Array([0xab, 0xcd])
    const uri = await mockIdentifierList('/identifier-list/valid', { identifiers: [new Uint8Array([0x01])] })

    const credential = await issueMdocWithStatus({ identifierList: { id, uri } })

    await expect(verifyIssuerSigned(credential)).resolves.toBeDefined()
  })

  test('Verify mdoc with an identifier list larger than its limit', async () => {
    const id = new Uint8Array([0xab, 0xcd])
    const uri = await mockIdentifierList('/identifier-list/too-large', { identifiers: [new Uint8Array([0x01])] })

    const credential = await issueMdocWithStatus({ identifierList: { id, uri } })

    // The signed CWT, with its certificate, is far larger than 100 bytes
    await expect(
      verifyIssuerSigned(credential, { fetchLimits: { maxResponseBytesByType: { identifierList: 100 } } })
    ).rejects.toMatchObject({
      issues: [
        {
          code: 'fetch_failed',
          message: `Fetching the identifier list ${uri} failed: The response is larger than the maximum of 100 bytes`,
          context: { type: 'identifierList', url: uri, failure: 'too_large' },
        },
      ],
    })
    await expect(verifyIssuerSigned(credential)).resolves.toBeDefined()
  })

  // A fetch that records the URIs it is asked for, so a test can assert no revocation list was requested.
  const recordingContext = () => {
    const requestedUris: string[] = []
    const ctx = {
      ...mdocContext,
      fetch: (async (input: Parameters<typeof fetch>[0]) => {
        requestedUris.push(String(input))
        throw new Error('The revocation list must not be fetched')
      }) as typeof fetch,
    }
    return { ctx, requestedUris }
  }

  test('Verify mdoc with a status list does not fetch the list without trusted status certificates', async () => {
    const credential = await issueMdocWithStatus({
      statusList: { idx: 3, uri: 'https://example.org/status-list/no-trusted-status-certificates' },
    })
    const { ctx, requestedUris } = recordingContext()

    await expect(
      Holder.verifyIssuerSigned({ issuerSigned: credential, trustedCertificates: emptyStatusTrustedCertificates }, ctx)
    ).rejects.toThrow('Atleast one certificate is required to check the status of the mdoc')
    expect(requestedUris).toEqual([])
  })

  test('Verify mdoc with a status list does not fetch the list when the issuer signature is invalid', async () => {
    const credential = await issueMdocWithStatus({
      statusList: { idx: 3, uri: 'https://example.org/status-list/forged-mso' },
    })
    const { ctx, requestedUris } = recordingContext()

    const { issues } = await Holder.safeVerifyIssuerSigned(
      { issuerSigned: credential, trustedCertificates: validTrustedCertificates },
      { ...ctx, cose: { ...ctx.cose, sign1: { ...ctx.cose.sign1, verify: async () => false } } }
    )

    expect(requestedUris).toEqual([])
    expect(issues).toMatchObject([{ code: 'invalid_signature', path: ['issuerAuth', 'signature'] }])
  })

  // Token Status List § 8.3: the Referenced Token is validated before its status is evaluated, and an
  // invalid one is rejected without it.
  test.each([
    ['expired', 'expired', { signed, validFrom, validUntil: new Date('2024-10-24T14:55:18Z') }],
    ['not yet valid', 'not_yet_valid', { signed, validFrom: new Date(Date.now() + 86_400_000), validUntil }],
  ])('Verify mdoc with a status list that is %s does not fetch the list', async (_, code, validityInfo) => {
    const credential = await issueMdocWithStatus(
      { statusList: { idx: 3, uri: 'https://example.org/status-list/outside-validity-period' } },
      validityInfo
    )
    const { ctx, requestedUris } = recordingContext()

    await expect(
      Holder.verifyIssuerSigned({ issuerSigned: credential, trustedCertificates: validTrustedCertificates }, ctx)
    ).rejects.toThrow('The MSO must be valid at the time of verification')
    const { issues } = await Holder.safeVerifyIssuerSigned(
      { issuerSigned: credential, trustedCertificates: validTrustedCertificates },
      ctx
    )

    expect(requestedUris).toEqual([])
    expect(issues).toMatchObject([{ code }])
  })

  test('Verify mdoc with a status list within its validity period fetches the list', async () => {
    const uri = 'https://example.org/status-list/within-validity-period'
    const credential = await issueMdocWithStatus({ statusList: { idx: 3, uri } })
    const { ctx, requestedUris } = recordingContext()

    await expect(
      Holder.verifyIssuerSigned({ issuerSigned: credential, trustedCertificates: validTrustedCertificates }, ctx)
    ).rejects.toThrow(`the status list ${uri} failed`)
    expect(requestedUris).toEqual([uri])
  })

  test('Verify mdoc with a status list and an element that does not match its digest does not fetch the list', async () => {
    const credential = await issueMdocWithStatus({
      statusList: { idx: 3, uri: 'https://example.org/status-list/tampered-element' },
    })
    const namespace = 'org.iso.18013.5.1.mDL'
    const [item, ...items] = credential.issuerNamespaces?.issuerNamespaces.get(namespace) ?? []
    const tampered = IssuerSigned.create({
      issuerAuth: credential.issuerAuth,
      issuerNamespaces: IssuerNamespaces.create({
        issuerNamespaces: new Map([
          [
            namespace,
            [
              IssuerSignedItem.fromOptions({
                digestId: item.digestId,
                random: item.random,
                elementIdentifier: item.elementIdentifier,
                elementValue: 'Tampered',
              }),
              ...items,
            ],
          ],
        ]),
      }),
    })
    const { ctx, requestedUris } = recordingContext()

    await expect(
      Holder.verifyIssuerSigned({ issuerSigned: tampered, trustedCertificates: validTrustedCertificates }, ctx)
    ).rejects.toThrow(
      `The calculated digest for ${namespace}/${item.elementIdentifier} attribute must match the digest in the issuerAuth element`
    )
    expect(requestedUris).toEqual([])
  })

  // Token Status List § 8.3, for the checks of the document that are not part of its issuer signed data
  test('Verify a device response only fetches the status list of a document that passed its other checks', async () => {
    const uri = 'https://example.org/status-list/other-doc-type'
    const issuerSigned = await issueMdocWithStatus({ statusList: { idx: 3, uri } })
    const sessionTranscript = await SessionTranscript.forOid4Vp(
      { clientId: 'my-client-id', responseUri: 'my-response-uri.com', nonce: 'my-random-nonce' },
      mdocContext
    )
    const { documents: [document] = [] } = await Holder.createDeviceResponseForDeviceRequest(
      {
        deviceRequest: DeviceRequest.create({
          docRequests: [
            DocRequest.create({
              itemsRequest: ItemsRequest.create({
                docType: 'org.iso.18013.5.1',
                namespaces: { 'org.iso.18013.5.1.mDL': { first_name: true } },
              }),
            }),
          ],
        }),
        sessionTranscript,
        documents: [
          {
            issuerSigned,
            docRequestIndex: 0,
            signature: { signingKey: CoseKey.fromJwk(DEVICE_JWK_PRIVATE), algorithm: SignatureAlgorithm.ES256 },
          },
        ],
      },
      mdocContext
    )
    const verify = async (documents: Array<Document>) => {
      const { ctx, requestedUris } = recordingContext()
      const deviceResponse = DeviceResponse.createSimple({ documents })
      const { valid } = await Verifier.safeVerifyDeviceResponse(
        { deviceResponse, sessionTranscript, trustedCertificates: validTrustedCertificates },
        ctx
      )
      expect(valid).toBe(false)
      return requestedUris
    }
    const invalid = Document.create({
      docType: 'org.example.other',
      issuerSigned: document.issuerSigned,
      deviceSigned: document.deviceSigned,
    })

    expect(await verify([invalid])).toEqual([])
    expect(await verify([invalid, document])).toEqual([uri])
  })

  // Disabling certificate chain validation also applies to the signer of a revocation list, but the
  // revocation status itself is still checked.
  const verifyWithoutChainValidation = (credential: IssuerSigned) =>
    Holder.verifyIssuerSigned(
      {
        issuerSigned: credential,
        trustedCertificates: [],
        disableCertificateChainValidation: true,
      },
      mdocContext
    )

  // Without chain validation, the MSO is only known to be signed with the key of its own certificate, so whoever
  // presents a self-signed MSO could make the verifier request the revocation URIs of their choosing
  test('Verify mdoc with a status list without certificate chain validation does not fetch the status list', async () => {
    // Not mocked, so a request to it fails
    const uri = 'https://example.org/status-list/not-fetched'
    const credential = await issueMdocWithStatus({ statusList: { idx: 3, uri } })

    const { statusList, issues } = await verifyWithoutChainValidation(credential)
    expect(statusList).toBeUndefined()
    expect(issues).toMatchObject([{ severity: 'warning', code: 'status_not_checked' }])
  })

  // How a verifier that establishes the trust in the issuer itself checks the status
  test('Verify the status of an mdoc with IssuerAuth.verifyStatus without certificate chain validation', async () => {
    const idx = 3
    const uri = await mockStatusList('/status-list/no-chain-validation', { idx })

    const credential = await issueMdocWithStatus({ statusList: { idx, uri } })

    const { statusList } = await credential.issuerAuth.verifyStatus(
      { disableCertificateChainValidation: true },
      mdocContext
    )
    expect(statusList).toBeDefined()
    expect(statusList?.trustedChain).toBeUndefined()
  })

  test('Verify a revoked entry in a status list with IssuerAuth.verifyStatus without certificate chain validation', async () => {
    const idx = 3
    const uri = await mockStatusList('/status-list/no-chain-validation-revoked', { idx, status: StatusType.Invalid })

    const credential = await issueMdocWithStatus({ statusList: { idx, uri } })

    await expect(
      credential.issuerAuth.verifyStatus({ disableCertificateChainValidation: true }, mdocContext)
    ).rejects.toThrow(`Status for id '${idx}' is not Valid (0), but is instead '1'`)
  })

  test('Verify an identifier list that carries its identifier with IssuerAuth.verifyStatus without certificate chain validation', async () => {
    const id = new Uint8Array([0xab, 0xcd])
    const uri = await mockIdentifierList('/identifier-list/no-chain-validation-revoked', { identifiers: [id] })

    const credential = await issueMdocWithStatus({ identifierList: { id, uri } })

    await expect(
      credential.issuerAuth.verifyStatus({ disableCertificateChainValidation: true }, mdocContext)
    ).rejects.toThrow(`Identifier abcd found in the revoked identifier list at '${uri}'`)
  })

  test('Verify mdoc with an identifier list that cannot be fetched', async () => {
    const id = new Uint8Array([0xab, 0xcd])
    const uri = 'https://example.org/identifier-list/unreachable'
    server.use(http.get(uri, () => HttpResponse.error()))

    const credential = await issueMdocWithStatus({ identifierList: { id, uri } })

    const verification = verifyIssuerSigned(credential)
    await expect(verification).rejects.toThrow(`Fetching the identifier list ${uri} failed: `)
    await expect(verification).rejects.toMatchObject({
      issues: [{ code: 'fetch_failed', context: { type: 'identifierList', url: uri, failure: 'request' } }],
    })
  })

  test('Verify mdoc with an identifier list that carries its identifier', async () => {
    const id = new Uint8Array([0xab, 0xcd])
    const uri = await mockIdentifierList('/identifier-list/revoked', { identifiers: [id] })

    const credential = await issueMdocWithStatus({ identifierList: { id, uri } })

    const verification = verifyIssuerSigned(credential)
    await expect(verification).rejects.toThrow(`Identifier abcd found in the revoked identifier list at '${uri}'`)
    await expect(verification).rejects.toMatchObject({
      issues: [{ code: 'identifier_revoked', context: { uri, id } }],
    })
  })

  // Token Status List, made binding on both mechanisms by § 12.3.6.1: `sub` shall equal the
  // uri the list was referenced by.
  test('Verify mdoc with an identifier list whose subject does not match the uri it was fetched from', async () => {
    const id = new Uint8Array([0xab, 0xcd])
    const uri = await mockIdentifierList('/identifier-list/wrong-subject', {
      identifiers: [],
      subject: 'https://example.org/identifier-list/somewhere-else',
    })

    const credential = await issueMdocWithStatus({ identifierList: { id, uri } })

    await expect(verifyIssuerSigned(credential)).rejects.toThrow(
      "The 'Subject (2)' claim 'https://example.org/identifier-list/somewhere-else' does not match the expected value"
    )
  })

  test('Verify mdoc with an identifier list that expired within the allowed skew', async () => {
    const id = new Uint8Array([0xab, 0xcd])
    const uri = await mockIdentifierList('/identifier-list/skew', {
      identifiers: [],
      expirationTime: new Date(Date.now() - 10_000),
    })

    const credential = await issueMdocWithStatus({ identifierList: { id, uri } })

    // Default skew is 30 seconds, so a list that expired 10 seconds ago is still accepted...
    await expect(verifyIssuerSigned(credential)).resolves.toBeDefined()
    // ...but not once the caller narrows the tolerance.
    await expect(verifyIssuerSigned(credential, { skewSeconds: 1 })).rejects.toThrow('is in the past')
  })

  // Token Status List § 8.2, applied to the identifier list media type by § 12.3.6.4.
  test('Verify mdoc with an identifier list served as another media type', async () => {
    const id = new Uint8Array([0xab, 0xcd])
    const uri = 'https://example.org/identifier-list/wrong-content-type'

    mockGet(uri, await signIdentifierListCwt({ uri, identifiers: [] }), StatusListMediaTypes.StatusListCwt)

    const credential = await issueMdocWithStatus({ identifierList: { id, uri } })

    await expect(verifyIssuerSigned(credential)).rejects.toMatchObject({
      issues: [
        {
          code: 'fetch_failed',
          message: `Fetching the identifier list ${uri} failed: The response was served as 'application/statuslist+cwt', expected 'application/identifierlist+cwt'`,
          context: { type: 'identifierList', url: uri, failure: 'content_type' },
        },
      ],
    })
  })

  test('Verify mdoc with status status_list check', async () => {
    const idx = 3
    const uri = 'https://example.org/status-list/10'
    const statusList = new StatusList(new Array(10).fill(StatusType.Invalid), 2)
    const statusListCwt = new StatusListCwt({
      payload: { statusList, subject: uri, expirationTime: new Date(Date.now() + 60 * 60 * 1000) },
      protectedHeaders: ProtectedHeaders.create({
        protectedHeaders: new Map<number, unknown>([
          [RegisteredCwtHeaderClaimKey.X5Chain, [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)]],
          [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
        ]),
      }),
    })
    statusListCwt.updateStatusList(idx, StatusType.Valid)
    const encodedCwt = await statusListCwt.signAndEncode(
      { signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK), algorithm: SignatureAlgorithm.ES256 },
      { sign: mdocContext.cose.sign1.sign }
    )

    mockGet(
      'https://example.org/status-list/10',
      encodedCwt,
      StatusListMediaTypes.StatusListCwt,
      /application\/statuslist\+cwt/
    )

    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)

    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', {
      first_name: 'First',
      last_name: 'Last',
    })

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo: { signed, validFrom, validUntil },
      status: { statusList: { idx: 3, uri } },
    })

    const encodedIssuerSigned = issuerSigned.encodedForOid4Vci

    // openid4vci protocol

    const credential = IssuerSigned.fromEncodedForOid4Vci(encodedIssuerSigned)

    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: credential,
          trustedCertificates: validTrustedCertificates,
        },
        mdocContext
      )
    ).resolves.toBeDefined()

    const deviceRequest = DeviceRequest.create({
      docRequests: [
        DocRequest.create({
          itemsRequest: ItemsRequest.create({
            docType: 'org.iso.18013.5.1',
            namespaces: {
              'org.iso.18013.5.1.mDL': {
                first_name: true,
                last_name: true,
              },
            },
          }),
        }),
      ],
    })

    const fakeSessionTranscript = await SessionTranscript.forOid4Vp(
      {
        clientId: 'my-client-id',
        responseUri: 'my-response-uri.com',
        nonce: 'my-random-nonce',
      },
      mdocContext
    )

    const deviceResponse = await Holder.createDeviceResponseForDeviceRequest(
      {
        deviceRequest,
        sessionTranscript: fakeSessionTranscript,
        documents: [
          {
            issuerSigned: credential,
            docRequestIndex: 0,
            signature: { signingKey: CoseKey.fromJwk(DEVICE_JWK_PRIVATE), algorithm: SignatureAlgorithm.ES256 },
          },
        ],
      },
      mdocContext
    )

    const encodedDeviceResponse = deviceResponse.encodedForOid4Vp

    // openid4vp protocol

    const decodedDeviceResponse = DeviceResponse.fromEncodedForOid4Vp(encodedDeviceResponse)

    const result = await Verifier.verifyDeviceResponse(
      {
        deviceRequest,
        deviceResponse: decodedDeviceResponse,
        sessionTranscript: fakeSessionTranscript,
        trustedCertificates: validTrustedCertificates,
      },
      mdocContext
    )

    expect(result.documents).toHaveLength(1)
    const [{ document, trustedIssuanceChain, statusList: resultStatusList, identifierList }] = result.documents
    expect(document).toBeDefined()
    expect(trustedIssuanceChain).toHaveLength(1)
    expect(trustedIssuanceChain?.[0]).toEqual(new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData))
    expect(resultStatusList?.trustedChain?.[0]).toEqual(new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData))
    expect(identifierList).toBeUndefined()
  })

  test('Verify mdoc with status status_list check with trusted certificates', async () => {
    const idx = 3
    const uri = 'https://example.org/status-list/10'
    const statusList = new StatusList(new Array(10).fill(StatusType.Invalid), 2)
    const statusListCwt = new StatusListCwt({
      payload: { statusList, subject: uri, expirationTime: new Date(Date.now() + 60 * 60 * 1000) },
      protectedHeaders: ProtectedHeaders.create({
        protectedHeaders: new Map<number, unknown>([
          [RegisteredCwtHeaderClaimKey.X5Chain, [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)]],
          [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
        ]),
      }),
    })
    statusListCwt.updateStatusList(idx, StatusType.Valid)
    const encodedCwt = await statusListCwt.signAndEncode(
      { signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK), algorithm: SignatureAlgorithm.ES256 },
      { sign: mdocContext.cose.sign1.sign }
    )

    mockGet(
      'https://example.org/status-list/10',
      encodedCwt,
      StatusListMediaTypes.StatusListCwt,
      /application\/statuslist\+cwt/
    )

    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)

    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', {
      first_name: 'First',
      last_name: 'Last',
    })

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo: { signed, validFrom, validUntil },
      status: { statusList: { idx: 3, uri } },
    })

    const encodedIssuerSigned = issuerSigned.encodedForOid4Vci

    // openid4vci protocol

    const credential = IssuerSigned.fromEncodedForOid4Vci(encodedIssuerSigned)

    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: credential,
          trustedCertificates: validTrustedCertificates,
        },
        mdocContext
      )
    ).resolves.toBeDefined()

    const deviceRequest = DeviceRequest.create({
      docRequests: [
        DocRequest.create({
          itemsRequest: ItemsRequest.create({
            docType: 'org.iso.18013.5.1',
            namespaces: {
              'org.iso.18013.5.1.mDL': {
                first_name: true,
                last_name: true,
              },
            },
          }),
        }),
      ],
    })

    const fakeSessionTranscript = await SessionTranscript.forOid4Vp(
      {
        clientId: 'my-client-id',
        responseUri: 'my-response-uri.com',
        nonce: 'my-random-nonce',
      },
      mdocContext
    )

    const deviceResponse = await Holder.createDeviceResponseForDeviceRequest(
      {
        deviceRequest,
        sessionTranscript: fakeSessionTranscript,
        documents: [
          {
            issuerSigned: credential,
            docRequestIndex: 0,
            signature: { signingKey: CoseKey.fromJwk(DEVICE_JWK_PRIVATE), algorithm: SignatureAlgorithm.ES256 },
          },
        ],
      },
      mdocContext
    )

    const encodedDeviceResponse = deviceResponse.encodedForOid4Vp

    // openid4vp protocol

    const decodedDeviceResponse = DeviceResponse.fromEncodedForOid4Vp(encodedDeviceResponse)

    await Verifier.verifyDeviceResponse(
      {
        deviceRequest,
        deviceResponse: decodedDeviceResponse,
        sessionTranscript: fakeSessionTranscript,
        trustedCertificates: validTrustedCertificates,
      },
      mdocContext
    )
  })

  test('Verify mdoc with status status_list served as a malformed JWT', async () => {
    const idx = 3
    const uri = 'https://example.org/status-list/30'
    const statusList = new StatusList(new Array(10).fill(StatusType.Invalid), 2)
    const statusListCwt = new StatusListCwt({
      payload: { statusList, subject: uri, expirationTime: new Date(Date.now() + 60 * 60 * 1000) },
      protectedHeaders: ProtectedHeaders.create({
        protectedHeaders: new Map<number, unknown>([
          [RegisteredCwtHeaderClaimKey.X5Chain, [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)]],
          [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
        ]),
      }),
    })
    statusListCwt.updateStatusList(idx, StatusType.Valid)
    mockGet(
      'https://example.org/status-list/30',
      'invalid-jwt',
      StatusListMediaTypes.StatusListJwt,
      /application\/statuslist\+cwt/
    )

    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)

    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', {
      first_name: 'First',
      last_name: 'Last',
    })

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo: { signed, validFrom, validUntil },
      status: { statusList: { idx: 3, uri } },
    })

    const encodedIssuerSigned = issuerSigned.encodedForOid4Vci

    // openid4vci protocol

    const credential = IssuerSigned.fromEncodedForOid4Vci(encodedIssuerSigned)

    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: credential,
          trustedCertificates: validTrustedCertificates,
        },
        mdocContext
      )
    ).rejects.toThrow('Unable to parse the JWS')
  })

  test('Verify mdoc with status invalid no trusted certificates supplied', async () => {
    const idx = 3
    const uri = 'https://example.org/status-list/40'
    const statusList = new StatusList(new Array(10).fill(StatusType.Invalid), 2)
    const statusListCwt = new StatusListCwt({
      payload: { statusList, subject: uri, expirationTime: new Date(Date.now() + 60 * 60 * 1000) },
      protectedHeaders: ProtectedHeaders.create({
        protectedHeaders: new Map<number, unknown>([
          [RegisteredCwtHeaderClaimKey.X5Chain, [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)]],
          [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
        ]),
      }),
    })
    statusListCwt.updateStatusList(idx, StatusType.Valid)
    const encodedCwt = await statusListCwt.signAndEncode(
      { signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK), algorithm: SignatureAlgorithm.ES256 },
      { sign: mdocContext.cose.sign1.sign }
    )
    mockGet(
      'https://example.org/status-list/40',
      encodedCwt,
      StatusListMediaTypes.StatusListCwt,
      /application\/statuslist\+cwt/
    )

    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)

    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', {
      first_name: 'First',
      last_name: 'Last',
    })

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo: { signed, validFrom, validUntil },
      status: { statusList: { idx: 3, uri } },
    })

    const encodedIssuerSigned = issuerSigned.encodedForOid4Vci

    // openid4vci protocol

    const credential = IssuerSigned.fromEncodedForOid4Vci(encodedIssuerSigned)

    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: credential,
          trustedCertificates: emptyTrustedCertificates,
        },
        mdocContext
      )
    ).rejects.toThrow('No trusted certificate was found while validating the X.509 chain')
  })

  test('Verify mdoc with status status_list invalid no trusted status certificates supplied', async () => {
    const idx = 3
    const uri = 'https://example.org/status-list/40'
    const statusList = new StatusList(new Array(10).fill(StatusType.Invalid), 2)
    const statusListCwt = new StatusListCwt({
      payload: { statusList, subject: uri, expirationTime: new Date(Date.now() + 60 * 60 * 1000) },
      protectedHeaders: ProtectedHeaders.create({
        protectedHeaders: new Map<number, unknown>([
          [RegisteredCwtHeaderClaimKey.X5Chain, [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)]],
          [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
        ]),
      }),
    })
    statusListCwt.updateStatusList(idx, StatusType.Valid)
    const encodedCwt = await statusListCwt.signAndEncode(
      { signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK), algorithm: SignatureAlgorithm.ES256 },
      { sign: mdocContext.cose.sign1.sign }
    )
    mockGet(
      'https://example.org/status-list/40',
      encodedCwt,
      StatusListMediaTypes.StatusListCwt,
      /application\/statuslist\+cwt/
    )

    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)

    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', {
      first_name: 'First',
      last_name: 'Last',
    })

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo: { signed, validFrom, validUntil },
      status: { statusList: { idx: 3, uri } },
    })

    const encodedIssuerSigned = issuerSigned.encodedForOid4Vci

    // openid4vci protocol

    const credential = IssuerSigned.fromEncodedForOid4Vci(encodedIssuerSigned)

    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: credential,
          trustedCertificates: emptyStatusTrustedCertificates,
        },
        mdocContext
      )
    ).rejects.toThrow(
      'Atleast one certificate is required to check the status of the mdoc. Make sure to supply them in the `trustedStatusCertificates` option'
    )
  })

  test('Verify mdoc with status status_list check with invalid trusted certificates', async () => {
    const idx = 3
    const uri = 'https://example.org/status-list/10'
    const statusList = new StatusList(new Array(10).fill(StatusType.Invalid), 2)
    const statusListCwt = new StatusListCwt({
      payload: { statusList, subject: uri, expirationTime: new Date(Date.now() + 60 * 60 * 1000) },
      protectedHeaders: ProtectedHeaders.create({
        protectedHeaders: new Map<number, unknown>([
          [RegisteredCwtHeaderClaimKey.X5Chain, [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)]],
          [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
        ]),
      }),
    })
    statusListCwt.updateStatusList(idx, StatusType.Valid)
    const encodedCwt = await statusListCwt.signAndEncode(
      { signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK), algorithm: SignatureAlgorithm.ES256 },
      { sign: mdocContext.cose.sign1.sign }
    )

    mockGet(
      'https://example.org/status-list/10',
      encodedCwt,
      StatusListMediaTypes.StatusListCwt,
      /application\/statuslist\+cwt/
    )

    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)

    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', {
      first_name: 'First',
      last_name: 'Last',
    })

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo: { signed, validFrom, validUntil },
      status: { statusList: { idx: 3, uri } },
    })

    const encodedIssuerSigned = issuerSigned.encodedForOid4Vci

    // openid4vci protocol

    const credential = IssuerSigned.fromEncodedForOid4Vci(encodedIssuerSigned)

    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: credential,
          trustedCertificates: invalidTrustedCertificates,
        },
        mdocContext
      )
    ).rejects.toThrow('No trusted certificate was found while validating the X.509 chain')
  })

  test('Verify mdoc with status status_list check while credential is suspended', async () => {
    const idx = 3
    const uri = 'https://example.org/status-list/20'
    const statusList = new StatusList(new Array(10).fill(StatusType.Invalid), 2)
    const statusListCwt = new StatusListCwt({
      payload: { statusList, subject: uri, expirationTime: new Date(Date.now() + 60 * 60 * 1000) },
      protectedHeaders: ProtectedHeaders.create({
        protectedHeaders: new Map<number, unknown>([
          [RegisteredCwtHeaderClaimKey.X5Chain, [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)]],
          [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
        ]),
      }),
    })
    statusListCwt.updateStatusList(idx, StatusType.Suspended)
    const encodedCwt = await statusListCwt.signAndEncode(
      { signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK), algorithm: SignatureAlgorithm.ES256 },
      { sign: mdocContext.cose.sign1.sign }
    )

    mockGet(
      'https://example.org/status-list/20',
      encodedCwt,
      StatusListMediaTypes.StatusListCwt,
      /application\/statuslist\+cwt/
    )

    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)

    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', {
      first_name: 'First',
      last_name: 'Last',
    })

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo: { signed, validFrom, validUntil },
      status: { statusList: { idx: 3, uri } },
    })

    const encodedIssuerSigned = issuerSigned.encodedForOid4Vci

    // openid4vci protocol

    const credential = IssuerSigned.fromEncodedForOid4Vci(encodedIssuerSigned)

    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: credential,
          trustedCertificates: validTrustedCertificates,
        },
        mdocContext
      )
    ).rejects.toThrow(`Status for id '3' is not Valid (0), but is instead '2'`)
  })

  test('Fail to create mdoc with not enough attributes', async () => {
    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)

    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', {
      first_name: 'First',
      last_name: 'Last',
    })

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo: { signed, validFrom, validUntil },
    })

    const encodedIssuerSigned = issuerSigned.encodedForOid4Vci

    // openid4vci protocol

    const credential = IssuerSigned.fromEncodedForOid4Vci(encodedIssuerSigned)

    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: credential,
          trustedCertificates: validTrustedCertificates,
        },
        mdocContext
      )
    ).resolves.toBeDefined()

    const deviceRequest = DeviceRequest.create({
      docRequests: [
        DocRequest.create({
          itemsRequest: ItemsRequest.create({
            docType: 'org.iso.18013.5.1',
            namespaces: {
              'org.iso.18013.5.1.mDL': {
                first_name: true,
                middle_name: true,
                last_name: true,
              },
            },
          }),
        }),
      ],
    })

    const fakeSessionTranscript = await SessionTranscript.forOid4Vp(
      {
        clientId: 'my-client-id',
        responseUri: 'my-response-uri.com',
        nonce: 'my-random-nonce',
      },
      mdocContext
    )

    await expect(
      Holder.createDeviceResponseForDeviceRequest(
        {
          deviceRequest,
          sessionTranscript: fakeSessionTranscript,
          documents: [
            {
              issuerSigned: credential,
              docRequestIndex: 0,
              signature: { signingKey: CoseKey.fromJwk(DEVICE_JWK_PRIVATE), algorithm: SignatureAlgorithm.ES256 },
            },
          ],
        },
        mdocContext
      )
    ).rejects.toThrow()
  })

  test('Verify with skewSeconds allows time difference', async () => {
    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)

    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', {
      first_name: 'First',
      last_name: 'Last',
    })

    // Create a credential that is valid from 5 minutes in the future
    const now = new Date()
    const validFromFuture = new Date(now.getTime() + 5 * 60 * 1000) // 5 minutes in future
    const validUntilFuture = new Date(validFromFuture.getTime() + 30 * 365 * 24 * 60 * 60 * 1000) // 30 years

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo: { signed, validFrom: validFromFuture, validUntil: validUntilFuture },
    })

    const encodedIssuerSigned = issuerSigned.encodedForOid4Vci
    const credential = IssuerSigned.fromEncodedForOid4Vci(encodedIssuerSigned)

    // Verification should fail with default skew (30 seconds)
    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: credential,
          trustedCertificates: validTrustedCertificates,
          now,
        },
        mdocContext
      )
    ).rejects.toThrow()

    // Verification should succeed with 10 minutes skew (600 seconds)
    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: credential,
          trustedCertificates: validTrustedCertificates,
          now,
          skewSeconds: 600,
        },
        mdocContext
      )
    ).resolves.toBeDefined()
  })

  test('Fail to verify with not matching device request', async () => {
    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)

    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', {
      first_name: 'First',
      last_name: 'Last',
    })

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo: { signed, validFrom, validUntil },
    })

    const encodedIssuerSigned = issuerSigned.encodedForOid4Vci

    // openid4vci protocol

    const credential = IssuerSigned.fromEncodedForOid4Vci(encodedIssuerSigned)

    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: credential,
          trustedCertificates: validTrustedCertificates,
        },
        mdocContext
      )
    ).resolves.toBeDefined()

    const deviceRequest = DeviceRequest.create({
      docRequests: [
        DocRequest.create({
          itemsRequest: ItemsRequest.create({
            docType: 'org.iso.18013.5.1',
            namespaces: {
              'org.iso.18013.5.1.mDL': {
                first_name: true,
                last_name: true,
              },
            },
          }),
        }),
      ],
    })

    const fakeSessionTranscript = await SessionTranscript.forOid4Vp(
      {
        clientId: 'my-client-id',
        responseUri: 'my-response-uri.com',
        nonce: 'my-random-nonce',
      },
      mdocContext
    )

    const deviceResponse = await Holder.createDeviceResponseForDeviceRequest(
      {
        deviceRequest,
        sessionTranscript: fakeSessionTranscript,
        documents: [
          {
            issuerSigned: credential,
            docRequestIndex: 0,
            signature: { signingKey: CoseKey.fromJwk(DEVICE_JWK_PRIVATE), algorithm: SignatureAlgorithm.ES256 },
          },
        ],
      },
      mdocContext
    )

    const encodedDeviceResponse = deviceResponse.encodedForOid4Vp

    // openid4vp protocol

    const decodedDeviceResponse = DeviceResponse.fromEncodedForOid4Vp(encodedDeviceResponse)

    const newDeviceRequest = DeviceRequest.create({
      docRequests: [
        DocRequest.create({
          itemsRequest: ItemsRequest.create({
            docType: 'org.iso.18013.5.1',
            namespaces: {
              'org.iso.18013.5.1.mDL': {
                first_name: true,
                middle_name: true,
                last_name: true,
              },
            },
          }),
        }),
      ],
    })

    await expect(
      Verifier.verifyDeviceResponse(
        {
          deviceRequest: newDeviceRequest,
          deviceResponse: decodedDeviceResponse,
          sessionTranscript: fakeSessionTranscript,
          trustedCertificates: validTrustedCertificates,
        },
        mdocContext
      )
    ).rejects.toThrow()
  })

  test('Issue mdoc with embedded Status (status_list)', async () => {
    const issuer = new Issuer('org.iso.18013.5.1', mdocContext)
    issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', { first_name: 'First', last_name: 'Last' })

    const issuerSigned = await issuer.sign({
      signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
      certificates: [new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)],
      algorithm: SignatureAlgorithm.ES256,
      digestAlgorithm: 'SHA-256',
      deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
      validityInfo: { signed, validFrom, validUntil },
      status: Status.create({
        statusList: StatusListInfo.create({ uri: 'https://issuer.example/status/1', idx: 42 }),
      }),
    })

    // Verify the signed credential still validates end-to-end.
    await expect(
      Holder.verifyIssuerSigned(
        {
          issuerSigned: IssuerSigned.fromEncodedForOid4Vci(issuerSigned.encodedForOid4Vci),
          trustedCertificates: validTrustedCertificates,
          status: { disableValidation: true },
        },
        mdocContext
      )
    ).resolves.toBeDefined()

    // The Status payload survived signing + decode.
    const mso = issuerSigned.issuerAuth.mobileSecurityObject
    expect(mso.status).toBeInstanceOf(Status)
    expect(mso.status?.statusList?.uri).toBe('https://issuer.example/status/1')
    expect(mso.status?.statusList?.idx).toBe(42)
  })

  // Regression tests for status-certificate selection across multiple trusted-certificate
  // entries. After the issuer chain validates, the verifier must pick the `status` certs from
  // the SAME entry whose `issuance` certs actually anchored the chain — not just the first entry.
  // A previous `.map()` (instead of `.some()`) always returned a truthy array, so `find()` matched
  // the first entry unconditionally and the wrong `status` certificates were used. These tests use
  // more than one entry so the wrong-entry behaviour is observable; with a single entry both
  // implementations happen to agree.
  suite('Status certificate selection across multiple trusted certificates', () => {
    const idx = 3
    const issuerCert = new Uint8Array(new X509Certificate(ISSUER_CERTIFICATE).rawData)
    const otherCert = new Uint8Array(new X509Certificate(INVALID_CERTIFICATE).rawData)

    // Signs a valid status-list CWT (signer = the issuer key, chain = the issuer cert) where the
    // credential's index is Valid, and serves it from `uri`.
    const mockValidStatusList = async (uri: string, path: string) => {
      const statusList = new StatusList(new Array(10).fill(StatusType.Invalid), 2)
      const statusListCwt = new StatusListCwt({
        payload: { statusList, subject: uri, expirationTime: new Date(Date.now() + 60 * 60 * 1000) },
        protectedHeaders: ProtectedHeaders.create({
          protectedHeaders: new Map<number, unknown>([
            [RegisteredCwtHeaderClaimKey.X5Chain, [issuerCert]],
            [RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256],
          ]),
        }),
      })
      statusListCwt.updateStatusList(idx, StatusType.Valid)
      const encodedCwt = await statusListCwt.signAndEncode(
        { signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK), algorithm: SignatureAlgorithm.ES256 },
        { sign: mdocContext.cose.sign1.sign }
      )

      mockGet(
        `https://example.org${path}`,
        encodedCwt,
        StatusListMediaTypes.StatusListCwt,
        /application\/statuslist\+cwt/
      )
    }

    const signCredentialWithStatus = async (uri: string) => {
      const issuer = new Issuer('org.iso.18013.5.1', mdocContext)
      issuer.addIssuerNamespace('org.iso.18013.5.1.mDL', { first_name: 'First', last_name: 'Last' })

      const issuerSigned = await issuer.sign({
        signingKey: CoseKey.fromJwk(ISSUER_PRIVATE_KEY_JWK),
        certificates: [issuerCert],
        algorithm: SignatureAlgorithm.ES256,
        digestAlgorithm: 'SHA-256',
        deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
        validityInfo: { signed, validFrom, validUntil },
        status: { statusList: { idx, uri } },
      })

      return IssuerSigned.fromEncodedForOid4Vci(issuerSigned.encodedForOid4Vci)
    }

    test('selects the status certs from the entry whose issuance anchored the chain (matching entry is not first)', async () => {
      const uri = 'https://example.org/status-list/50'
      await mockValidStatusList(uri, '/status-list/50')
      const credential = await signCredentialWithStatus(uri)

      // The first entry does NOT contain the chain's root in `issuance`, and carries a `status` cert
      // that cannot verify the status-list CWT. Only the second entry actually anchors the chain and
      // carries the correct `status` cert. The verifier must skip the first entry and use the second.
      const trustedCertificates = [
        { issuance: [otherCert], status: [otherCert] },
        { issuance: [issuerCert], status: [issuerCert] },
      ]

      await expect(
        Holder.verifyIssuerSigned({ issuerSigned: credential, trustedCertificates }, mdocContext)
      ).resolves.toBeDefined()
    })

    test('does not borrow status certs from an earlier, non-matching entry', async () => {
      const uri = 'https://example.org/status-list/51'
      await mockValidStatusList(uri, '/status-list/51')
      const credential = await signCredentialWithStatus(uri)

      // Inverse of the test above: the first entry has the correct `status` cert but its `issuance`
      // does NOT anchor the chain. The matching (second) entry has a `status` cert that cannot verify
      // the status-list CWT. Selecting by the first entry would wrongly succeed; the matching entry
      // must be used, so status validation fails.
      const trustedCertificates = [
        { issuance: [otherCert], status: [issuerCert] },
        { issuance: [issuerCert], status: [otherCert] },
      ]

      await expect(
        Holder.verifyIssuerSigned({ issuerSigned: credential, trustedCertificates }, mdocContext)
      ).rejects.toThrow('No trusted certificate was found while validating the X.509 chain')
    })
  })

  suite('Fetch context', () => {
    // A context that records what each fetch was asked to retrieve, alongside the URI.
    const recordingContext = () => {
      const requests: Array<{ uri: string; type: MdocFetchContext['type'] }> = []

      const ctx = {
        ...mdocContext,
        fetch: (input, init, context) => {
          requests.push({ uri: String(input), type: context.type })
          return fetch(input, init)
        },
      } satisfies MdocContext

      return { ctx, requests }
    }

    const verifyWith = (credential: IssuerSigned, ctx: MdocContext) =>
      Holder.verifyIssuerSigned({ issuerSigned: credential, trustedCertificates: validTrustedCertificates }, ctx)

    test('a status list is fetched as `statusList`', async () => {
      const idx = 3
      const uri = await mockStatusList('/status-list/fetch-context', { idx })
      const credential = await issueMdocWithStatus({ statusList: { idx, uri } })
      const { ctx, requests } = recordingContext()

      await expect(verifyWith(credential, ctx)).resolves.toBeDefined()

      expect(requests).toEqual([{ uri, type: 'statusList' }])
    })

    test('an identifier list is fetched as `identifierList`', async () => {
      const id = new Uint8Array([0xab, 0xcd])
      const uri = await mockIdentifierList('/identifier-list/fetch-context', { identifiers: [] })
      const credential = await issueMdocWithStatus({ identifierList: { id, uri } })
      const { ctx, requests } = recordingContext()

      await expect(verifyWith(credential, ctx)).resolves.toBeDefined()

      expect(requests).toEqual([{ uri, type: 'identifierList' }])
    })

    test('an MSO carrying both mechanisms distinguishes them', async () => {
      const idx = 3
      const id = new Uint8Array([0xab, 0xcd])
      const statusListUri = await mockStatusList('/status-list/fetch-context-both', { idx })
      const identifierListUri = await mockIdentifierList('/identifier-list/fetch-context-both', { identifiers: [] })
      const credential = await issueMdocWithStatus({
        statusList: { idx, uri: statusListUri },
        identifierList: { id, uri: identifierListUri },
      })
      const { ctx, requests } = recordingContext()

      await expect(verifyWith(credential, ctx)).resolves.toBeDefined()

      expect(requests).toEqual([
        { uri: statusListUri, type: 'statusList' },
        { uri: identifierListUri, type: 'identifierList' },
      ])
    })

    test('the platform fetch satisfies the context callback', async () => {
      const idx = 3
      const uri = await mockStatusList('/status-list/fetch-context-platform', { idx })
      const credential = await issueMdocWithStatus({ statusList: { idx, uri } })

      // Handing the library the platform implementation directly is the common case, and is what
      // makes the resource context an additive argument.
      const ctx = { ...mdocContext, fetch: globalThis.fetch } satisfies MdocContext

      await expect(verifyWith(credential, ctx)).resolves.toBeDefined()
    })
  })
})
