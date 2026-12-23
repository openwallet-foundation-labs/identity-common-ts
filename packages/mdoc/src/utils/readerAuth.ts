import { type Sign1, verifyX5t } from '@owf/cose'
import type { MdocContext } from '../context'
import {
  defaultVerificationCallback,
  onCategoryCheck,
  type VerificationAssessment,
  type VerificationCallback,
} from '../mdoc/check-callback'
import type { DeviceRequest } from '../mdoc/models/device-request'
import type { ItemsRequest } from '../mdoc/models/items-request'
import type {
  GetTrustedReaderCertificatesCallback,
  ReaderAuth,
  ReaderAuthVerificationResult,
} from '../mdoc/models/reader-auth'
import type { ReaderAuthAll } from '../mdoc/models/reader-auth-all'
import type { ReaderAuthentication } from '../mdoc/models/reader-authentication'
import { ReaderAuthenticationAll } from '../mdoc/models/reader-authentication-all'
import type { SessionTranscript } from '../mdoc/models/session-transcript'

type OnReaderAuthCheck = (item: Omit<VerificationAssessment, 'category'>) => void

export const readerCertificateChainCheck = 'Reader certificate chain must be trusted'

/**
 * Report through `onCheck` whether the signature and the x5t of a reader auth are valid, and return whether both are.
 */
export const verifyReaderAuthSignature = async (
  options: {
    readerAuth: Sign1
    /** The structure the reader auth signs */
    readerAuthentication: ReaderAuthentication | ReaderAuthenticationAll
    /** What the checks call the reader auth */
    name: string
  },
  onCheck: OnReaderAuthCheck,
  ctx: Pick<MdocContext, 'cose' | 'x509' | 'crypto'>
): Promise<boolean> => {
  const { readerAuth, readerAuthentication, name } = options

  let isSignatureValid: boolean
  let reason: string | undefined
  try {
    // `certificate` throws when the reader auth has no x5chain, which is required (18013-5 9.1.4).
    isSignatureValid = await readerAuth.verifySignature(
      {
        key: await ctx.x509.getPublicKey({ certificate: readerAuth.certificate, algorithm: readerAuth.algorithm }),
        detachedPayload: readerAuthentication.encode({ asDataItem: true }),
      },
      { verify: ctx.cose.sign1.verify }
    )
    reason = isSignatureValid ? undefined : `Signature is invalid on the ${name}`
  } catch (error) {
    isSignatureValid = false
    reason = `Unable to verify the ${name} signature: ${error instanceof Error ? error.message : 'Unknown error'}`
  }

  onCheck({
    status: isSignatureValid ? 'PASSED' : 'FAILED',
    check: `${name.charAt(0).toUpperCase()}${name.slice(1)} signature must be valid`,
    reason,
  })

  // ISO/IEC 18013-5 (second edition) § 12.5.4: an x5t, if present, shall use SHA-256.
  const x5tCheck = 'The x5t in the protected header, if present, must be SHA-256 and match the reader certificate'
  try {
    await verifyX5t(readerAuth, readerAuth.certificate, ctx.crypto)
    onCheck({ status: 'PASSED', check: x5tCheck })
  } catch (err) {
    onCheck({ status: 'FAILED', check: x5tCheck, reason: err instanceof Error ? err.message : 'Unknown error' })
    return false
  }

  return isSignatureValid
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
    return { reason: err instanceof Error ? err.message : 'Unknown error' }
  }
}

export type DocRequestReaderAuthVerificationResult = ReaderAuthVerificationResult & {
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
 *
 * ISO/IEC 18013-5 (second edition) doesn't say how the signatures relate when more than one covers a doc request. Every
 * one of them has to be valid, but it is enough to trust one of their readers: a reader can hold a certificate per
 * trust framework, and a wallet doesn't know all of them.
 */
export const verifyDeviceRequestReaderAuth = async (
  options: {
    deviceRequest: DeviceRequest
    sessionTranscript: SessionTranscript
    verificationCallback?: VerificationCallback
    trustedCertificates?: Array<Uint8Array> | GetTrustedReaderCertificatesCallback
    disableCertificateChainValidation?: boolean
    now?: Date
  },
  ctx: Pick<MdocContext, 'cose' | 'x509' | 'crypto'>
): Promise<Array<DocRequestReaderAuthVerificationResult>> => {
  const { deviceRequest, sessionTranscript, trustedCertificates, disableCertificateChainValidation, now } = options
  const { docRequests, readerAuthAll } = deviceRequest
  const verificationCallback = options.verificationCallback ?? defaultVerificationCallback
  const onCheck = onCategoryCheck(verificationCallback, 'READER_AUTH')

  let isReaderAuthAllValid = true
  if (readerAuthAll) {
    const readerAuthentication = ReaderAuthenticationAll.create({
      sessionTranscript,
      itemsRequests: docRequests.map(({ itemsRequest }) => itemsRequest),
      deviceRequestInfo: deviceRequest.deviceRequestInfo,
    })
    for (const readerAuth of readerAuthAll) {
      const isValid = await verifyReaderAuthSignature(
        { readerAuth, readerAuthentication, name: 'reader auth all' },
        onCheck,
        ctx
      )
      if (!isValid) isReaderAuthAllValid = false
    }
  }

  const results: Array<DocRequestReaderAuthVerificationResult> = []
  for (const [docRequestIndex, { itemsRequest, readerAuth }] of docRequests.entries()) {
    // Its chain check depends on the reader auth all, so it is left to the check below when there is one.
    let isReaderAuthValid = true
    const readerAuthResult = await readerAuth?.verify(
      {
        readerAuthentication: { itemsRequest, sessionTranscript },
        verificationCallback: (item) => {
          if (item.status === 'FAILED') isReaderAuthValid = false
          verificationCallback(item)
        },
        trustedCertificates,
        disableCertificateChainValidation: disableCertificateChainValidation || readerAuthAll !== undefined,
        now,
      },
      ctx
    )

    if (!readerAuthAll || disableCertificateChainValidation) {
      results.push({ trustedReaderCertificateChain: readerAuthResult?.trustedReaderCertificateChain })
      continue
    }

    // A trust lookup can fetch a trust list, so it only runs when every signature on the doc request verified.
    if (!isReaderAuthAllValid || !isReaderAuthValid) {
      onCheck({
        status: 'FAILED',
        check: readerCertificateChainCheck,
        reason: `Not checked for doc request ${docRequestIndex}, as a reader auth signature or x5t is invalid`,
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

    onCheck(
      trustedReaderCertificateChain
        ? { status: 'PASSED', check: readerCertificateChainCheck }
        : {
            status: 'FAILED',
            check: readerCertificateChainCheck,
            reason: `No reader is trusted for doc request ${docRequestIndex}: ${Array.from(new Set(reasons)).join('; ')}`,
          }
    )
    results.push({ trustedReaderCertificateChain, trustedReaderAuthAllCertificateChain })
  }

  return results
}
