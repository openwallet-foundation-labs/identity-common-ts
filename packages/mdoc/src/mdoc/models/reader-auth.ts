import { Sign1, type Sign1DecodedStructure, type Sign1EncodedStructure, type Sign1Options, verifyX5t } from '@owf/cose'
import type { OrPromise } from '@owf/identity-common'
import type { MdocContext } from '../../context'
import { defaultVerificationCallback, onCategoryCheck, type VerificationCallback } from '../check-callback'
import type { ItemsRequest } from './items-request'
import { ReaderAuthentication, type ReaderAuthenticationOptions } from './reader-authentication'

export type ReaderAuthEncodedStructure = Sign1EncodedStructure
export type ReaderAuthDecodedStructure = Sign1DecodedStructure
export type ReaderAuthOptions = Sign1Options

/**
 * Returns the trust anchors for the reader certificate chain of one doc request (ISO/IEC 18013-5 9.1.4), so trust
 * can depend on what the reader requests, e.g. the CAs of the RICAL (second edition Annex F) for its docType.
 *
 * Called for each doc request whose reader auth signature and x5t checks passed, and not when certificate chain
 * validation is disabled. The certificate chain comes from the reader and is not validated yet. Every certificate
 * returned is a trust anchor, so returning a certificate of the chain trusts the reader on its own word.
 *
 * Returning no certificates fails the chain check. A thrown error rejects the verification instead of failing a check.
 */
export type GetTrustedReaderCertificatesCallback = (options: {
  /** The items request the reader auth signs */
  itemsRequest: ItemsRequest
  /** The certificate chain of the reader auth, leaf first */
  certificateChain: Array<Uint8Array>
}) => OrPromise<Array<Uint8Array>>

export type ReaderAuthVerificationResult = {
  /**
   * The certificate chain of the reader up to a trusted certificate. Undefined when certificate chain validation is
   * disabled, or when a check of the reader auth failed and the verification callback did not throw. The default
   * verification callback throws on the first failed check, so to answer only the doc requests of a trusted reader,
   * pass one that doesn't throw.
   */
  trustedReaderCertificateChain?: Array<Uint8Array>
}

export class ReaderAuth extends Sign1 {
  public async verify(
    options: {
      readerAuthentication: ReaderAuthentication | ReaderAuthenticationOptions
      verificationCallback?: VerificationCallback
      /**
       * Trust anchors for the reader's certificate chain (e.g. CAs listed in a
       * RICAL), or a {@link GetTrustedReaderCertificatesCallback} that returns
       * them. The chain in this Sign1's x5chain header is validated against
       * these anchors per RFC 5280. Without trust anchors the chain check FAILS,
       * unless `disableCertificateChainValidation` is set.
       *
       * With a list, the chain check also runs after a failed signature or x5t
       * check, so it can pass for a chain the sender copied from a trusted
       * reader. With a callback it then fails as not checked. Use
       * `trustedReaderCertificateChain` in the result, not this check alone, to
       * tell whether the reader is trusted.
       */
      trustedCertificates?: Array<Uint8Array> | GetTrustedReaderCertificatesCallback
      /**
       * Only verify the detached signature, without establishing trust in the
       * reader's certificate chain. The reader is then not authenticated.
       */
      disableCertificateChainValidation?: boolean
      now?: Date
    },
    ctx: Pick<MdocContext, 'cose' | 'x509' | 'crypto'>
  ): Promise<ReaderAuthVerificationResult> {
    const readerAuthentication =
      options.readerAuthentication instanceof ReaderAuthentication
        ? options.readerAuthentication
        : new ReaderAuthentication(options.readerAuthentication)

    const verificationCallback = options.verificationCallback ?? defaultVerificationCallback

    const onReaderAuthCheck = onCategoryCheck(verificationCallback, 'READER_AUTH')
    let hasFailedCheck = false
    const onCheck: typeof onReaderAuthCheck = (item) => {
      if (item.status === 'FAILED') hasFailedCheck = true
      onReaderAuthCheck(item)
    }

    let isValid: boolean
    let reason: string | undefined
    try {
      // `certificate` throws when the reader auth has no x5chain, which is required (18013-5 9.1.4).
      isValid = await this.verifySignature(
        {
          key: await ctx.x509.getPublicKey({ certificate: this.certificate, algorithm: this.algorithm }),
          detachedPayload: readerAuthentication.encode({ asDataItem: true }),
        },
        { verify: ctx.cose.sign1.verify }
      )
      reason = isValid ? undefined : 'Signature is invalid on the reader auth'
    } catch (error) {
      isValid = false
      reason = `Unable to verify the reader auth signature: ${error instanceof Error ? error.message : 'Unknown error'}`
    }

    onCheck({
      status: isValid ? 'PASSED' : 'FAILED',
      check: 'Reader auth signature must be valid',
      reason,
    })

    // ISO/IEC 18013-5 (second edition) § 12.5.4: an x5t, if present, shall use SHA-256.
    const x5tCheck = 'The x5t in the protected header, if present, must be SHA-256 and match the reader certificate'
    try {
      await verifyX5t(this, this.certificate, ctx.crypto)
      onCheck({ status: 'PASSED', check: x5tCheck })
    } catch (err) {
      onCheck({ status: 'FAILED', check: x5tCheck, reason: err instanceof Error ? err.message : 'Unknown error' })
    }

    let trustedReaderCertificateChain: Array<Uint8Array> | undefined
    if (!options.disableCertificateChainValidation) {
      const trusted = options.trustedCertificates

      // A trust lookup can fetch a trust list, so it only runs for a reader auth that verified. A verification callback
      // that doesn't throw gets here after a failed check too.
      if (typeof trusted === 'function' && hasFailedCheck) {
        onCheck({
          status: 'FAILED',
          check: 'Reader certificate chain must be trusted',
          reason: 'Not checked, as the reader auth signature or x5t is invalid',
        })
        return {}
      }

      // The callback gets a copy of the array, so reordering or replacing its entries doesn't change the chain that is
      // validated.
      const trustedCertificates =
        typeof trusted === 'function'
          ? await trusted({
              itemsRequest: readerAuthentication.itemsRequest,
              certificateChain: [...this.certificateChain],
            })
          : trusted

      try {
        if (!trustedCertificates || trustedCertificates.length === 0) {
          throw new Error('No trusted reader certificates provided.')
        }

        const { chain } = await ctx.x509.verifyCertificateChain({
          trustedCertificates,
          x5chain: this.certificateChain,
          now: options.now ?? new Date(),
        })

        // The x5chain is in the unprotected header, so anyone can send the chain of a trusted reader. It only
        // identifies the reader when the signature and x5t checks passed.
        if (!hasFailedCheck) trustedReaderCertificateChain = chain

        onCheck({
          status: 'PASSED',
          check: 'Reader certificate chain must be trusted',
        })
      } catch (err) {
        onCheck({
          status: 'FAILED',
          check: 'Reader certificate chain must be trusted',
          reason: err instanceof Error ? err.message : 'Unknown error',
        })
      }
    }

    return { trustedReaderCertificateChain }
  }

  public static create(options: ReaderAuthOptions) {
    // biome-ignore lint/complexity/noThisInStatic: `super.create` keeps `this` bound to the subclass
    return super.create(options) as ReaderAuth
  }
}
