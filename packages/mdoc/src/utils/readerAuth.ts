import type { Sign1 } from '@owf/cose'
import { hasValidationErrors, prefixIssuePaths } from '@owf/identity-common'
import type { MdocContext } from '../context'
import type { DeviceRequest } from '../mdoc/models/device-request'
import type { ItemsRequest } from '../mdoc/models/items-request'
import type {
  GetTrustedReaderCertificatesCallback,
  ReaderAuth,
  ReaderAuthVerificationResult,
} from '../mdoc/models/reader-auth'
import type { ReaderAuthAll } from '../mdoc/models/reader-auth-all'
import { ReaderAuthentication } from '../mdoc/models/reader-authentication'
import { ReaderAuthenticationAll } from '../mdoc/models/reader-authentication-all'
import type { SessionTranscript } from '../mdoc/models/session-transcript'
import {
  errorReason,
  type MdocVerificationIssue,
  MdocVerificationIssues,
  type MdocVerificationResult,
  validateX5t,
} from '../mdoc/verification-result'

/** The issues of the signature and the x5t of a reader auth, none when both are valid */
export const verifyReaderAuthSignature = async (
  options: {
    readerAuth: Sign1
    /** The structure the reader auth signs */
    readerAuthentication: ReaderAuthentication | ReaderAuthenticationAll
    /** What the issues call the reader auth */
    name: string
  },
  ctx: Pick<MdocContext, 'cose' | 'x509' | 'crypto'>
): Promise<Array<MdocVerificationIssue>> => {
  const { readerAuth, readerAuthentication, name } = options

  const issues = new MdocVerificationIssues()

  let isSignatureValid = false
  let message = `Signature is invalid on the ${name}`
  try {
    // `certificate` throws when the reader auth has no x5chain, which is required (18013-5 9.1.4).
    isSignatureValid = await readerAuth.verifySignature(
      {
        key: await ctx.x509.getPublicKey({ certificate: readerAuth.certificate, algorithm: readerAuth.algorithm }),
        detachedPayload: readerAuthentication.encode({ asDataItem: true }),
      },
      { verify: ctx.cose.sign1.verify }
    )
  } catch (error) {
    message = `Unable to verify the ${name} signature: ${errorReason(error)}`
  }
  if (!isSignatureValid) issues.add({ code: 'invalid_signature', path: ['signature'], message })

  // ISO/IEC 18013-5 (second edition) § 12.5.4: an x5t, if present, shall use SHA-256.
  issues.issues.push(...(await validateX5t(readerAuth, ctx)))

  return issues.issues
}

/**
 * The certificate chain of a reader auth up to a trusted certificate, or the reason it is not trusted. Rejects when
 * the trusted certificates callback throws.
 */
export const validateReaderCertificateChain = async (
  options: {
    readerAuth: Sign1
    itemsRequest: ItemsRequest
    trustedCertificates?: Array<Uint8Array> | GetTrustedReaderCertificatesCallback
    now?: Date
  },
  ctx: Pick<MdocContext, 'x509'>
): Promise<{ chain: Array<Uint8Array> } | { chain?: undefined; reason: string }> => {
  const { readerAuth, itemsRequest, trustedCertificates: trusted } = options

  // The callback gets a copy of the array, so reordering or replacing its entries doesn't change the chain that is
  // validated.
  const trustedCertificates =
    typeof trusted === 'function'
      ? await trusted({ itemsRequest, certificateChain: [...readerAuth.certificateChain] })
      : trusted

  if (!trustedCertificates || trustedCertificates.length === 0) {
    return { reason: 'No trusted reader certificates provided.' }
  }

  try {
    const { chain } = await ctx.x509.verifyCertificateChain({
      trustedCertificates,
      x5chain: readerAuth.certificateChain,
      now: options.now ?? new Date(),
    })
    return { chain }
  } catch (err) {
    return { reason: errorReason(err) }
  }
}

export type DocRequestReaderAuthVerificationResult = Pick<
  ReaderAuthVerificationResult,
  'trustedReaderCertificateChain'
> & {
  /**
   * The certificate chain, up to a trusted certificate, of the first `ReaderAuthAll` whose reader is trusted for this
   * doc request. Only a `ReaderAuthAll` signs the `deviceRequestInfo`, so when this is undefined, the use cases of the
   * request don't come from a reader that is trusted for this doc request, even if `trustedReaderCertificateChain` is
   * set.
   */
  trustedReaderAuthAllCertificateChain?: Array<Uint8Array>
}

/**
 * Verify the `ReaderAuth` of each doc request and the `readerAuthAll` of the device request, and return the result for
 * each doc request, in request order.
 * The paths of the issues are relative to the device request.
 *
 * ISO/IEC 18013-5 (second edition) doesn't say how the signatures relate when more than one covers a doc request. Every
 * one of them has to be valid, but it is enough to trust one of their readers: a reader can hold a certificate per
 * trust framework, and a wallet doesn't know all of them.
 */
export const verifyDeviceRequestReaderAuth = async (
  options: {
    deviceRequest: DeviceRequest
    sessionTranscript: SessionTranscript
    trustedCertificates?: Array<Uint8Array> | GetTrustedReaderCertificatesCallback
    disableCertificateChainValidation?: boolean
    now?: Date
  },
  ctx: Pick<MdocContext, 'cose' | 'x509' | 'crypto'>
): Promise<MdocVerificationResult & { docRequests: Array<DocRequestReaderAuthVerificationResult> }> => {
  const { deviceRequest, sessionTranscript, trustedCertificates, disableCertificateChainValidation, now } = options
  const { docRequests, readerAuthAll } = deviceRequest
  const issues = new MdocVerificationIssues()

  const readerAuthAllResults: Array<boolean> = []
  if (readerAuthAll) {
    const readerAuthentication = ReaderAuthenticationAll.create({
      sessionTranscript,
      itemsRequests: docRequests.map(({ itemsRequest }) => itemsRequest),
      deviceRequestInfo: deviceRequest.deviceRequestInfo,
    })
    for (const [index, readerAuth] of readerAuthAll.entries()) {
      const signatureIssues = await verifyReaderAuthSignature(
        { readerAuth, readerAuthentication, name: 'reader auth all' },
        ctx
      )
      readerAuthAllResults.push(!hasValidationErrors(signatureIssues))
      issues.issues.push(...prefixIssuePaths('readerAuthAll', prefixIssuePaths(index, signatureIssues)))
    }
  }

  const results: Array<DocRequestReaderAuthVerificationResult> = []
  for (const [docRequestIndex, { itemsRequest, readerAuth }] of docRequests.entries()) {
    const addReaderAuthIssues = (readerAuthIssues: Array<MdocVerificationIssue>) =>
      issues.issues.push(
        ...readerAuthIssues.map((issue) => ({
          ...issue,
          path: ['docRequests', docRequestIndex, 'readerAuth', ...issue.path],
        }))
      )

    if (!readerAuthAll) {
      const result = await readerAuth?.safeVerify(
        {
          readerAuthentication: { itemsRequest, sessionTranscript },
          trustedCertificates,
          disableCertificateChainValidation,
          now,
        },
        ctx
      )
      addReaderAuthIssues(result?.issues ?? [])
      results.push({ trustedReaderCertificateChain: result?.trustedReaderCertificateChain })
      continue
    }

    const signatureResults = [...readerAuthAllResults]
    if (readerAuth) {
      const readerAuthentication = new ReaderAuthentication({ itemsRequest, sessionTranscript })
      const signatureIssues = await verifyReaderAuthSignature(
        { readerAuth, readerAuthentication, name: 'reader auth' },
        ctx
      )
      signatureResults.push(!hasValidationErrors(signatureIssues))
      addReaderAuthIssues(signatureIssues)
    }

    if (disableCertificateChainValidation) {
      results.push({})
      continue
    }

    // A trust lookup can fetch a trust list, so it only runs when every signature on the doc request verified.
    if (!signatureResults.every(Boolean)) {
      issues.add({
        code: 'untrusted_signer',
        path: ['docRequests', docRequestIndex],
        message: `The reader certificate chain is not checked for doc request ${docRequestIndex}, as a reader auth signature or x5t is invalid`,
      })
      results.push({})
      continue
    }

    const reasons: Array<string> = []
    const findTrustedChain = async (readerAuths: Array<ReaderAuth | ReaderAuthAll>) => {
      for (const readerAuth of readerAuths) {
        const result = await validateReaderCertificateChain({ readerAuth, itemsRequest, trustedCertificates, now }, ctx)
        if (result.chain) return result.chain
        reasons.push(result.reason)
      }
    }

    const trustedReaderAuthAllCertificateChain = await findTrustedChain(readerAuthAll)
    const trustedReaderCertificateChain =
      trustedReaderAuthAllCertificateChain ?? (await findTrustedChain(readerAuth ? [readerAuth] : []))

    if (!trustedReaderCertificateChain) {
      issues.add({
        code: 'untrusted_signer',
        path: ['docRequests', docRequestIndex],
        message: `No reader is trusted for doc request ${docRequestIndex}: ${Array.from(new Set(reasons)).join('; ')}`,
      })
    }
    results.push({ trustedReaderCertificateChain, trustedReaderAuthAllCertificateChain })
  }

  return { ...issues.result(), docRequests: results }
}
