import { Sign1, type Sign1DecodedStructure, type Sign1EncodedStructure, type Sign1Options } from '@owf/cose'
import type { OrPromise } from '@owf/identity-common'
import type { MdocContext } from '../../context'
import {
  readerCertificateChainCheck,
  validateReaderCertificateChain,
  verifyReaderAuthSignature,
} from '../../utils/readerAuth'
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
 * validation is disabled. With a `readerAuthAll` (second edition 12.5) it is called with the chain of each of its
 * signatures, and then of the reader auth of the doc request, until one is trusted. The certificate chain comes from
 * the reader and is not validated yet. Every certificate returned is a trust anchor, so returning a certificate of the
 * chain trusts the reader on its own word.
 *
 * Returning no certificates fails the chain check. A thrown error rejects the verification instead of failing a check.
 */
export type GetTrustedReaderCertificatesCallback = (options: {
  /** The items request of the doc request, which the reader auth signs */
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

    const onCheck = onCategoryCheck(verificationCallback, 'READER_AUTH')

    const isValid = await verifyReaderAuthSignature(
      { readerAuth: this, readerAuthentication, name: 'reader auth' },
      onCheck,
      ctx
    )

    if (options.disableCertificateChainValidation) return {}

    const { trustedCertificates, now } = options

    // A trust lookup can fetch a trust list, so it only runs for a reader auth that verified. A verification callback
    // that doesn't throw gets here after a failed check too.
    if (typeof trustedCertificates === 'function' && !isValid) {
      onCheck({
        status: 'FAILED',
        check: readerCertificateChainCheck,
        reason: 'Not checked, as the reader auth signature or x5t is invalid',
      })
      return {}
    }

    const result = await validateReaderCertificateChain(
      { readerAuth: this, itemsRequest: readerAuthentication.itemsRequest, trustedCertificates, now },
      ctx
    )
    if (!result.chain) {
      onCheck({ status: 'FAILED', check: readerCertificateChainCheck, reason: result.reason })
      return {}
    }
    onCheck({ status: 'PASSED', check: readerCertificateChainCheck })

    // The x5chain is in the unprotected header, so anyone can send the chain of a trusted reader. It only
    // identifies the reader when the signature and x5t checks passed.
    return isValid ? { trustedReaderCertificateChain: result.chain } : {}
  }

  public static create(options: ReaderAuthOptions) {
    // biome-ignore lint/complexity/noThisInStatic: `super.create` keeps `this` bound to the subclass
    return super.create(options) as ReaderAuth
  }
}
