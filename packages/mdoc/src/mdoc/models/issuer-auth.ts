import { cborDecode, DataItem, Sign1, type Sign1EncodedStructure, type Sign1Options, zUint8Array } from '@owf/cose'
import {
  compareBytes,
  errorMessageValue,
  IdentityError,
  type ValidationIssue,
  type ValidationIssueContexts,
} from '@owf/identity-common'
import z from 'zod'
import type { MdocContext } from '../../context.js'
import { IdentifierFoundInRevokedListError, MdlParseError, StatusListEntryNotValidError } from '../errors.js'
import {
  assertVerified,
  errorReason,
  MdocVerificationIssues,
  type MdocVerificationResult,
  validateX5t,
} from '../verification-result.js'
import { MobileSecurityObject, type MobileSecurityObjectEncodedStructure } from './mobile-security-object.js'
import {
  type StatusVerificationOptions,
  type VerifiedIdentifierList,
  type VerifiedStatusList,
  verifyIdentifierListToken,
  verifyStatusListToken,
} from './mso-revocation-list'

export type IssuerAuthEncodedStructure = Sign1EncodedStructure
export type IssuerAuthOptions = Omit<Sign1Options, 'payload'> & {
  payload?: Sign1Options['payload'] | MobileSecurityObject
}

export type IssuerAuthVerifyOptions = {
  now?: Date
  trustedCertificates?: Array<{ issuance: Uint8Array[]; status?: Uint8Array[] }>
  disableCertificateChainValidation?: boolean
  skewSeconds?: number
  status?: StatusVerificationOptions
}

export type IssuerAuthVerificationResult = MdocVerificationResult & {
  /**
   * The certificate chain of the document signer up to a trusted certificate. Undefined when
   * certificate chain validation is disabled, or when it failed.
   */
  trustedIssuanceChain?: Uint8Array[]
  statusList?: VerifiedStatusList
  identifierList?: VerifiedIdentifierList
}

export class IssuerAuth extends Sign1 {
  public static create(options: IssuerAuthOptions): IssuerAuth {
    // biome-ignore lint/complexity/noThisInStatic: `super.create` keeps `this` bound to the subclass
    return super.create({
      ...options,
      payload:
        options.payload instanceof MobileSecurityObject
          ? options.payload.encode({ asDataItem: true })
          : (options.payload ?? null),
    }) as IssuerAuth
  }

  // NOTE: currently lazy loaded and validated, but i think that's fine?
  public get mobileSecurityObject(): MobileSecurityObject {
    if (!this.payload) {
      throw new MdlParseError('The issuerAuth has a detached payload, so it does not carry the mobile security object')
    }

    const mso = zUint8Array
      .transform((payload) =>
        cborDecode(payload, {
          unwrapTopLevelDataItem: false,
        })
      )
      .pipe(
        z
          .instanceof<typeof DataItem<MobileSecurityObjectEncodedStructure>>(DataItem)
          .transform((di) => MobileSecurityObject.fromEncodedStructure(di.data))
      )
      .parse(this.payload)

    return mso
  }

  /**
   * The `countryName` in the subject of the document signer certificate, which `issuing_country` must
   * match (18013-5 7.2.1).
   */
  public getIssuingCountry(ctx: Pick<MdocContext, 'x509'>) {
    return ctx.x509.getSubjectNameField({ certificate: this.certificate, field: 'C' })[0]
  }

  /**
   * The `stateOrProvinceName` in the subject of the document signer certificate, if present, which
   * `issuing_jurisdiction` must match (18013-5 7.2.1).
   */
  public getIssuingStateOrProvince(ctx: Pick<MdocContext, 'x509'>) {
    return ctx.x509.getSubjectNameField({ certificate: this.certificate, field: 'ST' })[0]
  }

  /**
   * Verifies the MSO's revocation status. Throws on revocation or
   * a revocation list that fails verification; succeeds silently otherwise.
   *
   * It fetches the revocation list URIs of the MSO, so call it only once the issuer is trusted: the
   * URIs of a self-signed MSO are chosen by whoever presents it. `verify` does not check the status
   * without certificate chain validation, and leaves it to this method.
   *
   * @todo return the full verified chain for audit / compliance.
   */
  public async verifyStatus(
    {
      now = new Date(),
      skewSeconds,
      checkFreshness,
      trustedStatusCertificates,
      disableCertificateChainValidation,
      maxDecompressedBytes,
    }: Omit<StatusVerificationOptions, 'disableValidation'> & {
      now?: Date
      /** Tolerance applied to the `exp` and `iat` of a revocation list. Defaults to 30 seconds. */
      skewSeconds?: number
      checkFreshness?: boolean
      trustedStatusCertificates?: Uint8Array[]
      /**
       * Verify a revocation list with the key of the leaf of its x5chain, without validating its
       * certificate chain against `trustedStatusCertificates`. The revocation status is still checked.
       */
      disableCertificateChainValidation?: boolean
    },
    ctx: Pick<MdocContext, 'fetch' | 'fetchLimits' | 'x509' | 'cose' | 'crypto'>
  ): Promise<Pick<IssuerAuthVerificationResult, 'statusList' | 'identifierList'>> {
    const status = this.mobileSecurityObject.status
    if (!status || (!status.statusList && !status.identifierList)) return {}

    const statusList = status.statusList
      ? await verifyStatusListToken(
          {
            statusListInfo: status.statusList,
            trustedCertificates: trustedStatusCertificates,
            disableCertificateChainValidation,
            now,
            skewSeconds,
            checkFreshness,
            maxDecompressedBytes,
          },
          ctx
        )
      : undefined

    const identifierList = status.identifierList
      ? await verifyIdentifierListToken(
          {
            identifierListInfo: status.identifierList,
            trustedCertificates: trustedStatusCertificates,
            disableCertificateChainValidation,
            now,
            skewSeconds,
            checkFreshness,
          },
          ctx
        )
      : undefined

    return {
      statusList,
      identifierList,
    }
  }

  /**
   * Add the issue for an error of `verifyStatus`: that the mdoc is revoked, or that its status list or identifier list
   * could not be fetched or verified, which says nothing about the mdoc (Token Status List § 8.3).
   */
  private addStatusIssue(error: unknown, issues: MdocVerificationIssues) {
    const { statusList, identifierList } = this.mobileSecurityObject.status ?? {}
    const path = ['mobileSecurityObject', 'status']
    const lists = [
      statusList && `status list ${errorMessageValue(statusList.uri)}`,
      identifierList && `identifier list ${errorMessageValue(identifierList.uri)}`,
    ]
      .filter(Boolean)
      .join(' and ')
    const message = `Verifying the ${lists} failed: ${errorReason(error)}`

    if (error instanceof StatusListEntryNotValidError) {
      const { uri, idx, status } = error
      issues.add({ code: 'status_not_valid', path: [...path, 'statusList'], message, context: { uri, idx, status } })
      return
    }

    if (error instanceof IdentifierFoundInRevokedListError && identifierList) {
      const { uri, id } = identifierList
      issues.add({ code: 'identifier_revoked', path: [...path, 'identifierList'], message, context: { uri, id } })
      return
    }

    const errorIssues: Array<ValidationIssue> = error instanceof IdentityError ? error.issues : []
    const fetchFailed = errorIssues.find((issue) => issue.code === 'fetch_failed')
    if (fetchFailed) {
      const context = fetchFailed.context as ValidationIssueContexts['fetch_failed']
      issues.add({
        code: 'fetch_failed',
        path: [...path, context.type],
        message: `Fetching the ${lists} failed: ${errorMessageValue(fetchFailed.message, 1000)}`,
        context,
      })
      return
    }

    issues.add({ code: 'status_unverified', path, message, context: { issues: errorIssues } })
  }

  /**
   * Verify the signature, the certificate chain, the validity and the status of the mobile security object.
   *
   * @throws VerificationError with the issues when a check fails
   */
  public async verify(
    options: IssuerAuthVerifyOptions,
    ctx: Pick<MdocContext, 'x509' | 'cose' | 'fetch' | 'fetchLimits' | 'crypto'>
  ): Promise<IssuerAuthVerificationResult> {
    return assertVerified(await this.safeVerify(options, ctx))
  }

  /** {@link IssuerAuth.verify}, but returns a failed check as an issue of a result that is not `valid` */
  public async safeVerify(
    options: IssuerAuthVerifyOptions,
    ctx: Pick<MdocContext, 'x509' | 'cose' | 'fetch' | 'fetchLimits' | 'crypto'>
  ): Promise<IssuerAuthVerificationResult> {
    const now = options.now ?? new Date()
    const disableCertificateChainValidation = options.disableCertificateChainValidation ?? false
    const disableStatusValidation = options.status?.disableValidation ?? false
    const trustedCertificates = options.trustedCertificates ?? []
    const skewSeconds = options.skewSeconds ?? 30

    const issues = new MdocVerificationIssues()

    if (!this.getIssuingCountry(ctx)) {
      issues.add({
        code: 'missing_value',
        path: ['certificateChain'],
        message: "Country name (C) must be present in the issuer certificate's subject distinguished name",
        context: { expected: 'countryName' },
      })
    }

    // ISO/IEC 18013-5 (second edition) § 12.3.4: an x5t, if present, shall use SHA-256. The x5chain
    // stays in the unprotected header without one, as the first edition requires.
    issues.issues.push(...(await validateX5t(this, ctx)))

    let trustedStatusCertificates: Uint8Array[] | undefined
    let trustedIssuanceChain: Uint8Array[] | undefined
    if (!disableCertificateChainValidation) {
      try {
        if (!trustedCertificates || trustedCertificates?.length <= 0) {
          throw new Error('No trusted certificates found. Cannot verify issuer signature.')
        }

        const { chain } = await ctx.x509.verifyCertificateChain({
          trustedCertificates: trustedCertificates.flatMap(({ issuance }) => issuance),
          x5chain: this.certificateChain,
          now,
        })

        trustedIssuanceChain = chain
        // Status information is trusted when it is signed by a status certificate of the trust anchor
        // the issuance chain ends in.
        trustedStatusCertificates = chain[chain.length - 1]
          ? trustedCertificates.find((tc) => tc.issuance.some((cert) => compareBytes(cert, chain[chain.length - 1])))
              ?.status
          : undefined
      } catch (error) {
        issues.add({
          code: 'untrusted_signer',
          path: ['certificateChain'],
          message: `The issuer certificate is not trusted: ${errorReason(error)}`,
        })
      }
    }

    let signatureMessage = 'The issuer auth signature is invalid'
    let isSignatureValid = false
    try {
      const publicKey = await ctx.x509.getPublicKey({ certificate: this.certificate, algorithm: this.algorithm })
      isSignatureValid = await this.verifySignature({ key: publicKey }, ctx.cose.sign1)
    } catch (error) {
      signatureMessage = `Unable to verify the issuer auth signature: ${errorReason(error)}`
    }
    if (!isSignatureValid) issues.add({ code: 'invalid_signature', path: ['signature'], message: signatureMessage })

    const { validityInfo } = this.mobileSecurityObject

    const { notAfter, notBefore } = await ctx.x509.getCertificateData({
      certificate: this.certificate,
    })

    const validityPath = ['mobileSecurityObject', 'validityInfo']
    const { signed, validFrom, validUntil } = validityInfo

    if (!validityInfo.isSignedBetweenDates(notBefore, notAfter, skewSeconds)) {
      issues.add({
        code: 'signed_outside_certificate_validity',
        path: [...validityPath, 'signed'],
        message: `The MSO signed date (${signed.toUTCString()}) must be within the validity period of the certificate (${notBefore.toUTCString()} to ${notAfter.toUTCString()})`,
        context: { signed, notBefore, notAfter },
      })
    }

    const validityMessage = `The MSO must be valid at the time of verification (${now.toUTCString()}); its validity period is ${validFrom.toUTCString()} to ${validUntil.toUTCString()} (allowed clock skew ${skewSeconds}s)`
    if (!validityInfo.isValidFromBeforeNow(now, skewSeconds)) {
      issues.add({
        code: 'not_yet_valid',
        path: [...validityPath, 'validFrom'],
        message: validityMessage,
        context: { validFrom },
      })
    }
    if (!validityInfo.isValidUntilAfterNow(now, skewSeconds)) {
      issues.add({
        code: 'expired',
        path: [...validityPath, 'validUntil'],
        message: validityMessage,
        context: { expiredAt: validUntil },
      })
    }

    let statusResult: Pick<IssuerAuthVerificationResult, 'statusList' | 'identifierList'> = {}
    // Token Status List § 8.3: the status of a Referenced Token is only evaluated once the token itself
    // is valid, so the revocation lists are not fetched for an MSO that failed a check above, such as
    // an expired one. As their URIs come from the MSO, this also keeps a forged MSO from making the
    // verifier request a URI of its choosing.
    // Without chain validation, the signature only shows that the MSO is signed with the key of its own
    // certificate, so the status is left to `verifyStatus` once the caller trusts the issuer.
    if (!disableStatusValidation && issues.result().valid && disableCertificateChainValidation) {
      issues.add({
        severity: 'warning',
        code: 'status_not_checked',
        path: ['mobileSecurityObject', 'status'],
        message:
          'The status is not checked without certificate chain validation. Call IssuerAuth.verifyStatus once the issuer is trusted.',
      })
    } else if (!disableStatusValidation && issues.result().valid) {
      try {
        statusResult = await this.verifyStatus(
          {
            now,
            skewSeconds,
            checkFreshness: true,
            trustedStatusCertificates,
            maxDecompressedBytes: options.status?.maxDecompressedBytes,
          },
          ctx
        )
      } catch (error) {
        this.addStatusIssue(error, issues)
      }
    }

    return { ...issues.result(), trustedIssuanceChain, ...statusResult }
  }
}
