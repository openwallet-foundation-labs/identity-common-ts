import { base64url } from '@owf/identity-common'
import type { MdocContext } from './context'
import {
  DeviceRequest,
  DeviceResponse,
  type DeviceResponseDocumentOptions,
  type DocRequest,
  type GetTrustedReaderCertificatesCallback,
  type IssuerAuthVerifyOptions,
  IssuerSigned,
  type IssuerSignedVerificationResult,
  type MdocVerificationResult,
  SessionTranscript,
} from './mdoc'
import { assertVerified, MdocVerificationIssues } from './mdoc/verification-result'
import { verifyAgeOverRequestLimit } from './utils/ageOver'
import {
  type HolderCredential,
  type HolderDeviceRequestMatchResult,
  matchCredentialsToDeviceRequest,
} from './utils/matchDeviceRequest'
import { type DocRequestReaderAuthVerificationResult, verifyDeviceRequestReaderAuth } from './utils/readerAuth'
import { verifyVersion } from './utils/version'

/**
 * `trustedReaderCertificateChain` is undefined for a doc request without reader auth, when the device request has no
 * `readerAuthAll` either.
 */
export type DocRequestVerificationResult = DocRequestReaderAuthVerificationResult & { docRequest: DocRequest }

export type DeviceRequestVerificationResult = MdocVerificationResult & {
  /**
   * One entry per doc request in the device request, in request order.
   */
  docRequests: Array<DocRequestVerificationResult>
}

export type VerifyIssuerSignedOptions = IssuerAuthVerifyOptions & {
  /** A string is base64url encoded, as OpenID4VCI defines it. */
  issuerSigned: Uint8Array | string | IssuerSigned
}

export type VerifyDeviceRequestOptions = {
  deviceRequest: Uint8Array | DeviceRequest
  sessionTranscript: Uint8Array | SessionTranscript
  /**
   * Trust anchors for the reader's certificate chain. The chains of
   * `DocRequest.readerAuth` and `DeviceRequest.readerAuthAll` are
   * validated against these anchors (e.g. CAs listed in a RICAL — Reader
   * Identification CA List, defined in ISO/IEC 18013-5 second edition
   * Annex F), or against the anchors a
   * {@link GetTrustedReaderCertificatesCallback} returns for its doc request.
   *
   * Without trust anchors the chain check of a request with reader auth
   * fails, unless `disableCertificateChainValidation` is set.
   */
  trustedCertificates?: Array<Uint8Array> | GetTrustedReaderCertificatesCallback
  /**
   * Only verify reader-auth signatures, without establishing trust in the
   * reader's certificate chain.
   */
  disableCertificateChainValidation?: boolean
  /**
   * Reference time for certificate `notBefore`/`notAfter` checks during
   * chain validation. Defaults to the current time.
   */
  now?: Date
}

// biome-ignore lint/complexity/noStaticOnlyClass: part of the public API
export class Holder {
  /**
   * Verify an issuer signed, e.g. when it is received from its issuer.
   *
   * @throws VerificationError with the issues when a check fails
   */
  public static async verifyIssuerSigned(
    options: VerifyIssuerSignedOptions,
    ctx: Pick<MdocContext, 'cose' | 'x509' | 'crypto' | 'fetch' | 'fetchLimits'>
  ): Promise<IssuerSignedVerificationResult> {
    return assertVerified(await Holder.safeVerifyIssuerSigned(options, ctx))
  }

  /** {@link Holder.verifyIssuerSigned}, but returns a failed check as an issue of a result that is not `valid` */
  public static async safeVerifyIssuerSigned(
    options: VerifyIssuerSignedOptions,
    ctx: Pick<MdocContext, 'cose' | 'x509' | 'crypto' | 'fetch' | 'fetchLimits'>
  ): Promise<IssuerSignedVerificationResult> {
    const issuerSigned =
      typeof options.issuerSigned === 'string'
        ? IssuerSigned.decode(base64url.decode(options.issuerSigned))
        : options.issuerSigned instanceof Uint8Array
          ? IssuerSigned.decode(options.issuerSigned)
          : options.issuerSigned

    return await issuerSigned.safeVerify(options, ctx)
  }

  /**
   * Verify a device request and its reader authentication: the `readerAuth` of each doc request, and the
   * `readerAuthAll` of the device request (ISO/IEC 18013-5 second edition 12.5).
   *
   * Every signature has to be valid. A doc request that more than one signature covers is trusted when one of their
   * readers is, see `trustedReaderAuthAllCertificateChain` in the result for whether that reader also signed the
   * `deviceRequestInfo`.
   *
   * @throws VerificationError with the issues when a check fails
   */
  public static async verifyDeviceRequest(
    options: VerifyDeviceRequestOptions,
    ctx: Pick<MdocContext, 'cose' | 'x509' | 'crypto'>
  ): Promise<DeviceRequestVerificationResult> {
    return assertVerified(await Holder.safeVerifyDeviceRequest(options, ctx))
  }

  /**
   * {@link Holder.verifyDeviceRequest}, but returns a failed check as an issue of a result that is not `valid`, e.g. to
   * answer only the doc requests with a `trustedReaderCertificateChain`.
   */
  public static async safeVerifyDeviceRequest(
    options: VerifyDeviceRequestOptions,
    ctx: Pick<MdocContext, 'cose' | 'x509' | 'crypto'>
  ): Promise<DeviceRequestVerificationResult> {
    const deviceRequest =
      options.deviceRequest instanceof DeviceRequest
        ? options.deviceRequest
        : DeviceRequest.decode(options.deviceRequest)

    const sessionTranscript = SessionTranscript.from(options.sessionTranscript)

    const issues = new MdocVerificationIssues()
    verifyVersion({ structure: 'Device Request', version: deviceRequest.version }, issues)
    verifyAgeOverRequestLimit(deviceRequest, issues)

    const readerAuthResult = await verifyDeviceRequestReaderAuth({ ...options, deviceRequest, sessionTranscript }, ctx)
    issues.issues.push(...readerAuthResult.issues)

    return {
      ...issues.result(),
      docRequests: deviceRequest.docRequests.map((docRequest, index) => ({
        docRequest,
        ...readerAuthResult.docRequests[index],
      })),
    }
  }

  /**
   * Match the credentials of the holder against a device request, to select which credentials can
   * answer which doc request. See {@link matchCredentialsToDeviceRequest} for what is matched.
   *
   * `createDeviceResponseForDeviceRequest` selects the elements to disclose the same way, so a
   * credential that matches can answer the doc request with the same `deviceNamespaces`. A requested
   * element the credential only answers with an alternative set is the exception: the holder has to
   * choose the set with `alternatives`.
   */
  public static matchDeviceRequest(options: {
    deviceRequest: Uint8Array | DeviceRequest
    credentials: Array<IssuerSigned | HolderCredential>
    /**
     * See `DeviceRequestMatchOptions.treatAmbiguousMultipleDocRequestsAsAlternatives`. Defaults to
     * `false`.
     */
    treatAmbiguousMultipleDocRequestsAsAlternatives?: boolean
  }): HolderDeviceRequestMatchResult {
    return matchCredentialsToDeviceRequest({
      deviceRequest:
        options.deviceRequest instanceof DeviceRequest
          ? options.deviceRequest
          : DeviceRequest.decode(options.deviceRequest),
      credentials: options.credentials,
      treatAmbiguousMultipleDocRequestsAsAlternatives: options.treatAmbiguousMultipleDocRequestsAsAlternatives,
    })
  }

  /**
   * Create a device response for a device request, with one document per entry of `documents`.
   *
   * Throws an `UnsatisfiedDeviceRequestError` when the documents do not answer the device request
   * the way its request information asks (ISO/IEC TS 23220-4 7.2.1.3):
   *
   * - a document of an issuer its doc request does not name
   * - more than one document for a doc request with `uniqueDocSetRequired`
   * - when the device request carries use cases, a mandatory use case, or every use case, left
   *   without a document for each doc request of one of its document sets. A document counts for
   *   the doc requests its `docRequestIndex` names, so one document can answer several doc
   *   requests of its docType. Without use cases this is not checked, as the iOS DC API presents
   *   several doc requests as alternatives, see `treatAmbiguousMultipleDocRequestsAsAlternatives`
   * - a response larger than the smallest `maximumResponseSize` of the doc requests
   *
   * Elements can still be left out, and an empty `documents` declines the request.
   */
  public static async createDeviceResponseForDeviceRequest(
    options: {
      deviceRequest: DeviceRequest
      sessionTranscript: SessionTranscript | Uint8Array
      documents: Array<DeviceResponseDocumentOptions>
    },
    context: Pick<MdocContext, 'cose' | 'crypto'>
  ) {
    return await DeviceResponse.createWithDeviceRequest(options, context)
  }
}
