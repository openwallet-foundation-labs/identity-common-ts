import {
  type CoseKey,
  Curve,
  KeyType,
  ProtectedHeaders,
  RegisteredCwtHeaderClaimKey,
  type SignatureAlgorithm,
  UnprotectedHeaders,
} from '@owf/cose'
import { base64url } from '@owf/identity-common'
import { z } from 'zod'
import { HpkeSuiteId, type MdocContext } from './context'
import {
  DeviceRequest,
  DeviceRequestInfo,
  type DeviceRequestInfoOptions,
  DeviceResponse,
  type DeviceResponseDocumentOptions,
  type DeviceResponseVerificationResult,
  type DeviceResponseVerifyOptions,
  DocRequest,
  type DocRequestInfo,
  type DocRequestInfoOptions,
  EncryptedResponse,
  EncryptedResponseData,
  EncryptionInfo,
  EncryptionParameters,
  type GetTrustedReaderCertificatesCallback,
  HpkeNotSupportedError,
  InvalidDcApiRequestError,
  InvalidDcApiResponseError,
  InvalidEncryptionInfoError,
  InvalidOriginError,
  ItemsRequest,
  type MdocVerificationResult,
  MissingOriginError,
  ReaderAuth,
  ReaderAuthAll,
  ReaderAuthentication,
  ReaderAuthenticationAll,
  SessionTranscript,
  SignatureAlgorithmDoesNotMatchSigningKeyAlgorithmError,
} from './mdoc'
import { assertVerified, MdocVerificationIssues } from './mdoc/verification-result'
import { verifyAgeOverRequestLimit } from './utils/ageOver'
import { type DocRequestReaderAuthVerificationResult, verifyDeviceRequestReaderAuth } from './utils/readerAuth'
import { verifyVersion } from './utils/version'
import { x5chainHeaderValue, x5tHeaderValue } from './utils/x5chain'

/**
 * DC API protocol identifier for ISO/IEC TS 18013-7:2025 Annex C.
 */
export const isoMdocDcApiProtocol = 'org-iso-mdoc'

/**
 * The only HPKE suite Annex C allows (C.4).
 */
export const isoMdocDcApiHpkeSuite = HpkeSuiteId.DhkemP256HkdfSha256HkdfSha256Aes128Gcm

/**
 * Minimum nonce entropy required by C.2.
 */
const minimumNonceLength = 16

/**
 * Base64url-no-pad, as Annex C encodes every member of the request and response payloads.
 */
const zBase64Url = z.base64url().min(1)

/**
 * Request payload exchanged over the DC API (C.2). Both members are base64url-no-pad encoded CBOR.
 */
export const zIsoMdocDcApiRequest = z.object({
  deviceRequest: zBase64Url,
  encryptionInfo: zBase64Url,
})
export type IsoMdocDcApiRequest = z.infer<typeof zIsoMdocDcApiRequest>

/**
 * Response payload returned over the DC API (C.3), base64url-no-pad encoded CBOR.
 */
export const zIsoMdocDcApiResponse = z.object({
  response: zBase64Url,
})
export type IsoMdocDcApiResponse = z.infer<typeof zIsoMdocDcApiResponse>

/**
 * The response as it may be handed to {@link IsoMdocDcApi.decryptResponse}, normalized to the
 * base64url `response` string.
 */
const zIsoMdocDcApiResponseInput = z.union([zBase64Url, zIsoMdocDcApiResponse.transform(({ response }) => response)])

export type IsoMdocDcApiParsedDocRequest = {
  docRequest: DocRequest
  docType: string
  namespaces: Map<string, Map<string, boolean>>
  /**
   * Whether the doc request carries its own reader auth, which is optional in Annex C. The
   * `readerAuthAll` of the device request, which covers every doc request, does not count. This does
   * not say whether reader auth is valid: an invalid signature or an untrusted certificate chain
   * is an issue of the parsed request.
   */
  hasReaderAuth: boolean
  /** The certificate chain of the reader auth as the reader sent it, whether or not it is trusted */
  readerCertificateChain?: Array<Uint8Array>
} & DocRequestReaderAuthVerificationResult

export type IsoMdocDcApiParsedRequest = MdocVerificationResult & {
  origin: string
  deviceRequest: DeviceRequest
  encryptionInfo: EncryptionInfo
  encryptionInfoBase64Url: string
  sessionTranscript: SessionTranscript
  docRequests: Array<IsoMdocDcApiParsedDocRequest>
}

export type IsoMdocDcApiParseRequestOptions = {
  request: IsoMdocDcApiRequest
  origin: string | undefined
  /**
   * Trust anchors for reader certificate chains, or a {@link GetTrustedReaderCertificatesCallback}
   * that returns them for each doc request. Without trust anchors the chain check of a doc request
   * with reader auth fails, unless `disableReaderCertificateChainValidation` is set.
   */
  trustedReaderCertificates?: Array<Uint8Array> | GetTrustedReaderCertificatesCallback
  /**
   * Only verify reader signatures, without establishing trust in the reader certificate chains.
   */
  disableReaderCertificateChainValidation?: boolean
  now?: Date
}

export type IsoMdocDcApiVerifyResponseOptions = Omit<
  DeviceResponseVerifyOptions,
  'sessionTranscript' | 'ephemeralReaderKey'
> & {
  response: IsoMdocDcApiResponse | string
  origin: string
  encryptionInfo: string
  recipientKey: CoseKey
}

export type IsoMdocDcApiVerifiedResponse = {
  deviceResponse: DeviceResponse
  verificationResult: DeviceResponseVerificationResult
}

/**
 * How to sign a request for {@link IsoMdocDcApi.createRequest}.
 */
export type IsoMdocDcApiReaderAuthOptions = {
  signingKey: CoseKey
  algorithm: SignatureAlgorithm
  certificateChain: Array<Uint8Array>
  /** The same for every signature of a request, as they all sign its session transcript */
  origin: string
  /**
   * Add a SHA-256 `x5t` of the leaf certificate to the protected header, as the second edition of
   * ISO/IEC 18013-5 recommends. Off by default, as the first edition has nothing but `alg` there.
   */
  includeX5t?: boolean
}

export type IsoMdocDcApiCreatedRequest = {
  request: IsoMdocDcApiRequest
  deviceRequest: DeviceRequest
  encryptionInfo: EncryptionInfo
  sessionTranscript?: SessionTranscript
}

/**
 * ISO/IEC TS 18013-7:2025 Annex C (`org-iso-mdoc`) request and response handling.
 *
 * The HPKE operations are provided by the caller through `ctx.crypto.hpke`, so this package stays
 * free of a cryptographic backend.
 */
// biome-ignore lint/complexity/noStaticOnlyClass: part of the public API
export class IsoMdocDcApi {
  /**
   * Build an Annex C request (verifier side).
   *
   * When `readerAuth` is provided each doc request is signed over a `ReaderAuthentication` structure,
   * and with `readerAuthAll` the whole request is signed over a `ReaderAuthenticationAll` structure
   * (ISO/IEC 18013-5 second edition 12.5). Both bind the session transcript, and therefore a single
   * `origin` — a signed request can only be used against the origin it was created for.
   */
  public static async createRequest(
    options: {
      docRequests: Array<{
        docType: string
        namespaces: Record<string, Record<string, boolean>> | Map<string, Map<string, boolean>>
        /**
         * Alternative data elements, issuer identifiers and the other request information of the doc
         * request (ISO/IEC TS 23220-4 7.2.1.3.2). Covered by its reader auth.
         */
        requestInfo?: DocRequestInfo | DocRequestInfoOptions
      }>
      /**
       * The use cases of the device request (ISO/IEC TS 23220-4 7.2.1.3.4): which doc requests answer
       * what. `version` then defaults to `'1.1'`. Signed by `readerAuthAll`, but not by `readerAuth`.
       */
      deviceRequestInfo?: DeviceRequestInfo | DeviceRequestInfoOptions
      /**
       * Public key the response is encrypted to. Must be an EC P-256 key.
       */
      recipientPublicKey: CoseKey
      /**
       * At least 16 bytes of entropy, fresh per transaction (C.2). Generated when omitted.
       */
      nonce?: Uint8Array
      version?: string
      /** Signs each doc request on its own */
      readerAuth?: IsoMdocDcApiReaderAuthOptions
      /**
       * Signs the doc requests and the `deviceRequestInfo` together (ISO/IEC 18013-5 second edition 12.5), once per
       * entry, e.g. with a certificate per trust framework. `version` then defaults to `'1.1'`.
       *
       * The DC API doesn't tell whether the wallet supports it, and a wallet that doesn't ignores it. Pass `readerAuth`
       * as well to authenticate to such a wallet.
       */
      readerAuthAll?: Array<IsoMdocDcApiReaderAuthOptions>
    },
    ctx: Pick<MdocContext, 'crypto' | 'cose'>
  ): Promise<IsoMdocDcApiCreatedRequest> {
    const nonce = options.nonce ?? ctx.crypto.random(minimumNonceLength)
    if (nonce.length < minimumNonceLength) {
      throw new InvalidEncryptionInfoError(`Nonce must be at least ${minimumNonceLength} bytes`)
    }
    assertP256PublicKey(options.recipientPublicKey)
    if (options.readerAuthAll?.length === 0) {
      throw new InvalidDcApiRequestError('readerAuthAll must have at least one signer')
    }

    const signers = [...(options.readerAuth ? [options.readerAuth] : []), ...(options.readerAuthAll ?? [])]
    const origin = signers[0]?.origin
    for (const signer of signers) {
      assertSerializedOrigin(signer.origin)
      if (signer.origin !== origin) {
        throw new InvalidOriginError('readerAuth and readerAuthAll must sign for the same origin')
      }
      if (signer.signingKey.algorithm && signer.signingKey.algorithm !== signer.algorithm) {
        throw new SignatureAlgorithmDoesNotMatchSigningKeyAlgorithmError(
          `Signing key algorithm '${signer.signingKey.algorithm}' does not match the supplied algorithm '${signer.algorithm}'`
        )
      }
    }

    const encryptionInfo = EncryptionInfo.create({
      encryptionParameters: EncryptionParameters.create({ nonce, recipientPublicKey: options.recipientPublicKey }),
    })
    const encryptionInfoBase64Url = encryptionInfo.toBase64Url()

    // The transcript only depends on the encryption info and the origin, so it can be computed
    // before the doc requests are signed.
    const sessionTranscript =
      origin !== undefined
        ? await SessionTranscript.forIsoMdocDcApi({ encryptionInfoBase64Url, origin }, ctx)
        : undefined

    const itemsRequests = options.docRequests.map((docRequest) => ItemsRequest.create(docRequest))
    const deviceRequestInfo =
      options.deviceRequestInfo && !(options.deviceRequestInfo instanceof DeviceRequestInfo)
        ? DeviceRequestInfo.create(options.deviceRequestInfo)
        : options.deviceRequestInfo

    const docRequests = await Promise.all(
      itemsRequests.map(async (itemsRequest) => {
        if (!options.readerAuth || !sessionTranscript) return DocRequest.create({ itemsRequest })

        const readerAuthentication = ReaderAuthentication.create({ sessionTranscript, itemsRequest })
        const readerAuth = await signReaderAuth(ReaderAuth, options.readerAuth, readerAuthentication, ctx)
        return DocRequest.create({ itemsRequest, readerAuth })
      })
    )

    let readerAuthAll: Array<ReaderAuthAll> | undefined
    if (options.readerAuthAll && sessionTranscript) {
      const readerAuthentication = ReaderAuthenticationAll.create({
        sessionTranscript,
        itemsRequests,
        deviceRequestInfo,
      })
      readerAuthAll = await Promise.all(
        options.readerAuthAll.map((signer) => signReaderAuth(ReaderAuthAll, signer, readerAuthentication, ctx))
      )
    }

    const deviceRequest = DeviceRequest.create({
      version: options.version,
      docRequests,
      deviceRequestInfo,
      readerAuthAll,
    })

    return {
      request: {
        deviceRequest: base64url.encode(deviceRequest.encode()),
        encryptionInfo: encryptionInfoBase64Url,
      },
      deviceRequest,
      encryptionInfo,
      sessionTranscript,
    }
  }

  /**
   * Parse and validate an Annex C request (wallet side), and verify reader auth where present.
   *
   * `origin` must be the origin the platform provided; C.5 requires the mdoc to abort when no
   * origin was received.
   *
   * @throws VerificationError with the issues when a check fails
   */
  public static async parseRequest(
    options: IsoMdocDcApiParseRequestOptions,
    ctx: Pick<MdocContext, 'crypto' | 'cose' | 'x509'>
  ): Promise<IsoMdocDcApiParsedRequest> {
    return assertVerified(await IsoMdocDcApi.safeParseRequest(options, ctx))
  }

  /**
   * {@link IsoMdocDcApi.parseRequest}, but returns a failed check as an issue of a result that is not `valid`, e.g. to
   * answer only the doc requests with a `trustedReaderCertificateChain`. The paths of the issues are relative to the
   * `deviceRequest`. A request that can't be decoded still throws.
   */
  public static async safeParseRequest(
    options: IsoMdocDcApiParseRequestOptions,
    ctx: Pick<MdocContext, 'crypto' | 'cose' | 'x509'>
  ): Promise<IsoMdocDcApiParsedRequest> {
    const { origin } = options
    if (!origin) throw new MissingOriginError('No origin was provided by the DC API')
    assertSerializedOrigin(origin)

    // The request is handed to us by the platform, so validate its shape before decoding anything.
    const request = parseOrThrow(zIsoMdocDcApiRequest, options.request, InvalidDcApiRequestError, 'DC API request')

    const encryptionInfoBase64Url = request.encryptionInfo
    const encryptionInfo = decodeOrThrow(
      () => EncryptionInfo.fromBase64Url(encryptionInfoBase64Url),
      InvalidDcApiRequestError,
      'encryption info'
    )

    if (encryptionInfo.nonce.length < minimumNonceLength) {
      throw new InvalidEncryptionInfoError(`Nonce must be at least ${minimumNonceLength} bytes`)
    }
    assertP256PublicKey(encryptionInfo.recipientPublicKey)

    const deviceRequest = decodeOrThrow(
      () => DeviceRequest.decode(base64url.decode(request.deviceRequest)),
      InvalidDcApiRequestError,
      'device request'
    )
    const issues = new MdocVerificationIssues()
    verifyVersion({ structure: 'Device Request', version: deviceRequest.version }, issues)
    verifyAgeOverRequestLimit(deviceRequest, issues)

    const sessionTranscript = await SessionTranscript.forIsoMdocDcApi({ encryptionInfoBase64Url, origin }, ctx)

    const readerAuthResult = await verifyDeviceRequestReaderAuth(
      {
        deviceRequest,
        sessionTranscript,
        trustedCertificates: options.trustedReaderCertificates,
        disableCertificateChainValidation: options.disableReaderCertificateChainValidation,
        now: options.now,
      },
      ctx
    )

    issues.issues.push(...readerAuthResult.issues)

    const docRequests = deviceRequest.docRequests.map(
      (docRequest, index): IsoMdocDcApiParsedDocRequest => ({
        docRequest,
        docType: docRequest.itemsRequest.docType,
        namespaces: docRequest.itemsRequest.namespaces,
        hasReaderAuth: !!docRequest.readerAuth,
        readerCertificateChain: docRequest.readerAuth?.certificateChain,
        ...readerAuthResult.docRequests[index],
      })
    )

    return {
      ...issues.result(),
      origin,
      deviceRequest,
      encryptionInfo,
      encryptionInfoBase64Url,
      sessionTranscript,
      docRequests,
    }
  }

  /**
   * Create the encrypted Annex C response (wallet side).
   *
   * Device auth uses `deviceSignature`; the MAC variant has no key-agreement channel in the DC API
   * flow.
   */
  public static async createResponse(
    options: {
      parsedRequest: IsoMdocDcApiParsedRequest
      /**
       * The documents to disclose, each naming the doc requests of `parsedRequest.docRequests` it
       * answers through `docRequestIndex`. See `DeviceResponse.createWithDeviceRequest` for how the
       * elements to disclose are selected.
       */
      documents: Array<
        Pick<
          DeviceResponseDocumentOptions,
          'issuerSigned' | 'docRequestIndex' | 'elements' | 'alternatives' | 'deviceNamespaces'
        > & {
          deviceKey: CoseKey
          /** The algorithm of the device signature. */
          algorithm: SignatureAlgorithm
        }
      >
    },
    ctx: Pick<MdocContext, 'crypto' | 'cose'>
  ): Promise<IsoMdocDcApiResponse> {
    const hpke = assertHpke(ctx)
    const { parsedRequest } = options

    const deviceResponse = await DeviceResponse.createWithDeviceRequest(
      {
        deviceRequest: parsedRequest.deviceRequest,
        sessionTranscript: parsedRequest.sessionTranscript,
        documents: options.documents.map((document) => ({
          docRequestIndex: document.docRequestIndex,
          issuerSigned: document.issuerSigned,
          elements: document.elements,
          alternatives: document.alternatives,
          deviceNamespaces: document.deviceNamespaces,
          signature: { signingKey: document.deviceKey, algorithm: document.algorithm },
        })),
      },
      ctx
    )

    const { enc, ciphertext } = await hpke.seal({
      suite: isoMdocDcApiHpkeSuite,
      recipientPublicKey: parsedRequest.encryptionInfo.recipientPublicKey,
      // C.4: `info` is the session transcript encoded as a bare CBOR array, not as
      // SessionTranscriptBytes (tag 24). `aad` is empty.
      info: parsedRequest.sessionTranscript.encode(),
      plaintext: deviceResponse.encode(),
    })

    const encryptedResponse = EncryptedResponse.create({
      encryptedResponseData: EncryptedResponseData.create({ enc, ciphertext }),
    })

    return { response: encryptedResponse.toBase64Url() }
  }

  /**
   * Decrypt an Annex C response (verifier side) without verifying the documents.
   *
   * Decryption is bound to the origin through the session transcript, so a response relayed from a
   * different origin fails here.
   */
  public static async decryptResponse(
    options: {
      response: IsoMdocDcApiResponse | string
      origin: string
      /**
       * The base64url `encryptionInfo` exactly as it was sent to the wallet.
       */
      encryptionInfo: string
      /**
       * The recipient key whose public part was sent to the wallet in `encryptionInfo`. When the
       * private key is held by a key management system, pass the public key carrying the `keyId`
       * the `ctx.crypto.hpke.open` implementation resolves the private key with.
       */
      recipientKey: CoseKey
    },
    ctx: Pick<MdocContext, 'crypto'>
  ): Promise<{ deviceResponse: DeviceResponse; sessionTranscript: SessionTranscript }> {
    const hpke = assertHpke(ctx)
    if (!options.origin) throw new MissingOriginError('No origin was provided by the DC API')
    assertSerializedOrigin(options.origin)

    // The response comes from the wallet, so validate its shape before decoding anything.
    const response = parseOrThrow(
      zIsoMdocDcApiResponseInput,
      options.response,
      InvalidDcApiResponseError,
      'DC API response'
    )

    const encryptedResponse = decodeOrThrow(
      () => EncryptedResponse.fromBase64Url(response),
      InvalidDcApiResponseError,
      'encrypted response'
    )

    const sessionTranscript = await SessionTranscript.forIsoMdocDcApi(
      { encryptionInfoBase64Url: options.encryptionInfo, origin: options.origin },
      ctx
    )

    const plaintext = await hpke.open({
      suite: isoMdocDcApiHpkeSuite,
      recipientKey: options.recipientKey,
      enc: encryptedResponse.enc,
      info: sessionTranscript.encode(),
      ciphertext: encryptedResponse.ciphertext,
    })

    const deviceResponse = decodeOrThrow(
      () => DeviceResponse.decode(plaintext),
      InvalidDcApiResponseError,
      'device response'
    )

    return { deviceResponse, sessionTranscript }
  }

  /**
   * Decrypt and verify an Annex C response (verifier side).
   *
   * @throws VerificationError with the issues when a check fails
   */
  public static async verifyResponse(
    options: IsoMdocDcApiVerifyResponseOptions,
    ctx: Pick<MdocContext, 'crypto' | 'cose' | 'x509' | 'fetch' | 'fetchLimits'>
  ): Promise<IsoMdocDcApiVerifiedResponse> {
    const result = await IsoMdocDcApi.safeVerifyResponse(options, ctx)
    assertVerified(result.verificationResult)
    return result
  }

  /**
   * {@link IsoMdocDcApi.verifyResponse}, but returns a failed check as an issue of a `verificationResult` that is not
   * `valid`. A response that can't be decrypted or decoded still throws.
   */
  public static async safeVerifyResponse(
    options: IsoMdocDcApiVerifyResponseOptions,
    ctx: Pick<MdocContext, 'crypto' | 'cose' | 'x509' | 'fetch' | 'fetchLimits'>
  ): Promise<IsoMdocDcApiVerifiedResponse> {
    const { deviceResponse, sessionTranscript } = await IsoMdocDcApi.decryptResponse(options, ctx)

    const verificationResult = await deviceResponse.safeVerify(
      {
        deviceRequest: options.deviceRequest,
        deviceRequestMatchOptions: options.deviceRequestMatchOptions,
        sessionTranscript,
        trustedCertificates: options.trustedCertificates,
        disableCertificateChainValidation: options.disableCertificateChainValidation,
        now: options.now,
        skewSeconds: options.skewSeconds,
        status: options.status,
      },
      ctx
    )

    return { deviceResponse, verificationResult }
  }
}

async function signReaderAuth<ReaderAuthClass extends typeof ReaderAuth | typeof ReaderAuthAll>(
  ReaderAuthStructure: ReaderAuthClass,
  { signingKey, algorithm, certificateChain, includeX5t }: IsoMdocDcApiReaderAuthOptions,
  readerAuthentication: ReaderAuthentication | ReaderAuthenticationAll,
  ctx: Pick<MdocContext, 'crypto' | 'cose'>
) {
  const unprotectedHeaders = UnprotectedHeaders.create({})
  unprotectedHeaders.headers?.set(RegisteredCwtHeaderClaimKey.X5Chain, x5chainHeaderValue(certificateChain))

  const readerAuth = ReaderAuthStructure.create({
    protectedHeaders: ProtectedHeaders.create({
      protectedHeaders: new Map<number, unknown>([
        [RegisteredCwtHeaderClaimKey.Algorithm, algorithm],
        ...(includeX5t
          ? [[RegisteredCwtHeaderClaimKey.X5T, await x5tHeaderValue(certificateChain, ctx)] as [number, unknown]]
          : []),
      ]),
    }),
    unprotectedHeaders,
    payload: null,
  })
  await readerAuth.sign(
    { signingKey, algorithm, detachedPayload: readerAuthentication.encode({ asDataItem: true }) },
    { sign: ctx.cose.sign1.sign }
  )

  return readerAuth as InstanceType<ReaderAuthClass>
}

function assertHpke(ctx: Pick<MdocContext, 'crypto'>) {
  const { hpke } = ctx.crypto
  if (!hpke) {
    throw new HpkeNotSupportedError('The mdoc context does not provide HPKE support')
  }

  if (!hpke.suites.includes(isoMdocDcApiHpkeSuite)) {
    throw new HpkeNotSupportedError(`The mdoc context does not support HPKE suite '${isoMdocDcApiHpkeSuite}'`)
  }

  return hpke
}

function assertP256PublicKey(coseKey: CoseKey) {
  if (coseKey.keyType !== KeyType.Ec || coseKey.curve !== Curve['P-256']) {
    throw new InvalidEncryptionInfoError('Recipient public key must be an EC P-256 key')
  }
}

/**
 * The origin must be an ASCII serialized origin, as the DC API provides it (C.5), for instance
 * `https://verifier.example.com`. The session transcript binds the exact string, so for instance a
 * trailing slash would silently produce a transcript the other party does not compute.
 */
function assertSerializedOrigin(origin: string) {
  let serializedOrigin: string | undefined
  try {
    serializedOrigin = new URL(origin).origin
  } catch {
    serializedOrigin = undefined
  }

  if (serializedOrigin === undefined || serializedOrigin === 'null' || serializedOrigin !== origin) {
    throw new InvalidOriginError(
      serializedOrigin && serializedOrigin !== 'null'
        ? `Origin '${origin}' is not a serialized origin, did you mean '${serializedOrigin}'?`
        : `Origin '${origin}' is not a serialized origin`
    )
  }
}

/**
 * Decode untrusted CBOR, surfacing a decoding failure as the DC API error for that payload.
 */
function decodeOrThrow<Decoded>(
  decode: () => Decoded,
  ErrorClass: new (message: string) => Error,
  description: string
): Decoded {
  try {
    return decode()
  } catch (error) {
    throw new ErrorClass(`Invalid ${description}: ${error instanceof Error ? error.message : String(error)}`)
  }
}

/**
 * Parse untrusted input, surfacing a validation failure as the DC API error for that payload.
 */
function parseOrThrow<Schema extends z.ZodType>(
  schema: Schema,
  data: unknown,
  ErrorClass: new (message: string) => Error,
  description: string
): z.output<Schema> {
  const result = schema.safeParse(data)
  if (!result.success) {
    throw new ErrorClass(`Invalid ${description}: ${z.prettifyError(result.error)}`)
  }

  return result.data
}
