import {
  type BaseSchema,
  base64,
  bytesToString,
  compareBytes,
  errorMessageWithCause,
  type FetchFailedIssue,
  type FetchOptions,
  fetchFailedIssue,
  fetchWithLimits,
  IdentityCommonError,
  IdentityError,
  omitUndefined,
  parseWithErrorHandling,
  parseWithSchema,
  prefixIssuePaths,
  VALIDATION_CODES,
} from '@owf/identity-common'
import { JoseError } from '@owf/jose'
import { fetchStatusList, StatusListError, verifyStatusListJwt } from '@owf/token-status-list'
import {
  createHashMapping,
  type Disclosure,
  type DisclosureFrame,
  type Extensible,
  ensureError,
  getJwtTimeValidationOptions,
  getSdAlgAndPayload,
  type HashAlgorithm,
  type SafeVerifyResult,
  SD_DIGEST,
  SD_LIST_KEY,
  SdJwt,
  type SdJwtCompact,
  SdJwtError,
  SdJwtInstance,
  type SdJwtIssueOptions,
  type SdJwtIssuePayload,
  type SdJwtValidationIssue,
  unpackObj,
  type VerificationError,
  type VerificationErrorCode,
  type VerifierOptions,
} from '@sd-jwt/core'
import type z from 'zod'
import type {
  SdJwtVcConfig,
  SdJwtVcFetchType,
  SdJwtVcInstanceOptions,
  SdJwtVcVerifierOptions,
  StatusListFetchFailedErrorDetails,
} from './sd-jwt-vc-config'
import {
  type Claim,
  type ResolvedTypeMetadata,
  type TypeMetadataFormat,
  zTypeMetadataFormat,
} from './sd-jwt-vc-type-metadata-format'
import {
  claimPathsEqual,
  type TypeMetadataVerificationResult,
  verifyClaimsAgainstTypeMetadata,
} from './type-metadata-verification'
import type { VerificationResult } from './verification-result'
import {
  SD_JWT_VC_NON_SELECTIVELY_DISCLOSABLE_CLAIMS,
  SD_JWT_VC_TYP,
  type SdJwtVcDecodedPayload,
  type SdJwtVcHeader,
  zSdJwtVcDecodedPayload,
  zSdJwtVcHeader,
  zSdJwtVcPayload,
} from './z-sd-jwt-vc'

// SRI hash algorithms, ordered from weakest to strongest, with the IANA names the hasher is called with, as for the disclosures
const SRI_HASH_ALGORITHMS: Record<string, HashAlgorithm> = { sha256: 'sha-256', sha384: 'sha-384', sha512: 'sha-512' }
const SRI_ALGORITHMS = Object.keys(SRI_HASH_ALGORITHMS)

const PROTECTED_CLAIMS: ReadonlyArray<string> = SD_JWT_VC_NON_SELECTIVELY_DISCLOSABLE_CLAIMS

/**
 * The default maximum size of a type metadata response. Type metadata refers to its logos and templates by URI, so
 * a document of 1 MiB leaves room for a few embedded in `data:` URIs.
 */
const DEFAULT_MAX_TYPE_METADATA_RESPONSE_BYTES = 1024 * 1024

/** The default time after which a fetch of the status list or the type metadata is aborted. */
const DEFAULT_FETCH_TIMEOUT_MS = 10000

// Whether a value has selectively disclosable parts: an `_sd` digest list or an array element digest
const hasSelectivelyDisclosableParts = (value: unknown): boolean => {
  if (Array.isArray(value)) return value.some(hasSelectivelyDisclosableParts)
  if (typeof value !== 'object' || value === null) return false
  return SD_DIGEST in value || SD_LIST_KEY in value || Object.values(value).some(hasSelectivelyDisclosableParts)
}

/** A protected claim that is selectively disclosed, or has selectively disclosable parts */
const notSelectivelyDisclosable = (claim: string, what: string): SdJwtValidationIssue => ({
  severity: 'error',
  code: 'not_allowed',
  path: [claim],
  message: `The protected claim '${claim}' ${what}`,
})

/** Type metadata that could not be resolved, e.g. as the resolver returned none */
const typeMetadataUnavailable = (uri: string, message: string) =>
  new SdJwtError(message, { code: 'unavailable', path: ['typeMetadata'], context: { uri } })

/** Type metadata that could not be fetched, with how the fetch failed below `typeMetadata` */
const typeMetadataFetchFailed = (issue: FetchFailedIssue, cause?: unknown) =>
  new SdJwtError('The type metadata could not be fetched', {
    issues: prefixIssuePaths('typeMetadata', [issue]),
    cause,
  })

/**
 * Issues, presents and verifies SD-JWT VCs.
 *
 * The payload as it is signed is validated with `zSdJwtVcPayload`, and the header with
 * `zSdJwtVcHeader`. The claims are validated with `zSdJwtVcDecodedPayload`, or with a narrower schema
 * for a specific credential type — before they are issued, and once they are disclosed. The claims and
 * headers the instance takes and returns are typed from these schemas. The status and the type
 * metadata are looked up with the claims as `zSdJwtVcDecodedPayload` validates them, so a narrower
 * schema cannot leave them unchecked.
 *
 * @example
 * ```ts
 * const zPidClaims = z.object({ ...zSdJwtVcDecodedPayload.shape, vct: z.literal('urn:eudi:pid:1'), given_name: z.string() }).loose()
 * const pid = new SdJwtVcInstance({ ...config, decodedPayloadSchema: zPidClaims })
 * const { payload } = await pid.verify(presentation) // payload.given_name: string
 * ```
 */
export class SdJwtVcInstance<
  HeaderSchema extends z.ZodType<SdJwtVcHeader> = typeof zSdJwtVcHeader,
  DecodedPayloadSchema extends z.ZodType<SdJwtVcDecodedPayload> = typeof zSdJwtVcDecodedPayload,
> extends SdJwtInstance<HeaderSchema, DecodedPayloadSchema> {
  /**
   * The type of the SD-JWT-VC set in the header.typ field.
   */
  protected type = SD_JWT_VC_TYP

  protected userConfig: SdJwtVcConfig = {}

  /** The payload of an SD-JWT VC as it is signed, which carries `vct` and the other protected claims in the clear. */
  protected readonly signedPayloadSchema: BaseSchema = zSdJwtVcPayload

  constructor(options?: SdJwtVcInstanceOptions<HeaderSchema, DecodedPayloadSchema>) {
    super({
      ...options,
      headerSchema: options?.headerSchema ?? (zSdJwtVcHeader as z.ZodType<SdJwtVcHeader> as HeaderSchema),
      decodedPayloadSchema:
        options?.decodedPayloadSchema ??
        (zSdJwtVcDecodedPayload as z.ZodType<SdJwtVcDecodedPayload> as DecodedPayloadSchema),
    })

    const { headerSchema: _headerSchema, decodedPayloadSchema: _decodedPayloadSchema, ...userConfig } = options ?? {}
    this.userConfig = userConfig
  }

  /**
   * Applies `zSdJwtVcHeader` when the instance was created with a narrower header schema, so that a
   * schema for a credential type cannot leave the rules of an SD-JWT VC unchecked.
   */
  protected validateIssuerSignedJwtHeader(header: unknown): void {
    // A JoseError, as the header is of the JWT that `@owf/jose` decodes
    if ((this.headerSchema as z.ZodType) !== zSdJwtVcHeader) {
      parseWithErrorHandling(zSdJwtVcHeader, header, 'Invalid SD-JWT VC header', JoseError)
    }
  }

  /**
   * Issues the SD-JWT-VC like `SdJwtInstance.issue`, but refuses the `omitTyp` option: the issuer MUST include the
   * `typ` header (SD-JWT VC draft 23, Section 2.2.1), and an SD-JWT-VC without it does not verify.
   */
  async issue<Payload extends SdJwtIssuePayload<DecodedPayloadSchema>>(
    payload: Payload,
    disclosureFrame?: DisclosureFrame<Payload>,
    options?: SdJwtIssueOptions<HeaderSchema>
  ): Promise<SdJwtCompact> {
    if (this.userConfig.omitTyp) {
      throw new SdJwtError(`An SD-JWT-VC must have the typ header '${this.type}', so omitTyp is not allowed`)
    }
    return super.issue(payload, disclosureFrame, options)
  }

  /**
   * Validates if the disclosure frame attempts to selectively disclose protected SD-JWT-VC claims.
   * @param disclosureFrame
   */
  protected validateDisclosureFrame(disclosureFrame?: DisclosureFrame<Extensible>): void {
    const protectedClaim =
      // A protected claim can't be selectively disclosable, nor can its sub-claims, such as the status_list
      // of status (SD-JWT VC draft 19, Section 2.2.2.3)
      (Array.isArray(disclosureFrame?._sd) ? disclosureFrame._sd : [])
        .map(String)
        .find((key) => PROTECTED_CLAIMS.includes(key)) ??
      PROTECTED_CLAIMS.find((name) => (disclosureFrame as Record<string, unknown> | undefined)?.[name] !== undefined)
    if (protectedClaim !== undefined) {
      throw new SdJwtError('Cannot disclose protected field', { code: 'not_allowed', path: [protectedClaim] })
    }
  }

  /**
   * Rejects a presentation that discloses a claim that must not be selectively disclosable, so that a
   * verifier holds an SD-JWT VC to the same rule an issuer is held to.
   *
   * NOTE: a holder that leaves such a disclosure out cannot be detected, as an undisclosed digest is
   * indistinguishable from a decoy. That `vct` is present in the clear is required by the payload
   * schema instead.
   */
  protected validateDisclosedClaimPaths(disclosedClaimPaths: string[]): void {
    const disclosed = disclosedClaimPaths.filter((path) => PROTECTED_CLAIMS.includes(path))
    if (disclosed.length > 0) {
      throw new SdJwtError(`Protected claims must not be selectively disclosed: ${disclosed.join(', ')}`, {
        issues: disclosed.map((claim) => notSelectivelyDisclosable(claim, 'must not be selectively disclosed')),
      })
    }
  }

  /**
   * Validates the SD-JWT-VC like `SdJwtInstance.validate`, and rejects it when a protected claim has
   * selectively disclosable parts.
   */
  async validate(encodedSdJwt: string, options?: VerifierOptions) {
    const result = await super.validate(encodedSdJwt, options)
    this.validateProtectedClaimParts(await this.issuerSignedPayload(encodedSdJwt))
    return result
  }

  /**
   * The issuer-signed payload of the SD-JWT-VC, before any Disclosure is applied.
   */
  private async issuerSignedPayload(encodedSdJwt: string): Promise<Record<string, unknown>> {
    // A decoded JWT has a payload
    return (await SdJwt.extractJwt(encodedSdJwt)).payload as Record<string, unknown>
  }

  /**
   * Throws when a protected claim has selectively disclosable parts in the issuer-signed payload. Unlike
   * a disclosed protected claim, the digest shows this whether the holder reveals the part or not.
   */
  private validateProtectedClaimParts(signedPayload: Record<string, unknown>) {
    const partlyDisclosable = PROTECTED_CLAIMS.filter((name) => hasSelectivelyDisclosableParts(signedPayload[name]))
    if (partlyDisclosable.length > 0) {
      throw new SdJwtError(
        `Protected claims must not have selectively disclosable parts: ${partlyDisclosable.join(', ')}`,
        {
          issues: partlyDisclosable.map((claim) =>
            notSelectivelyDisclosable(claim, 'must not have selectively disclosable parts')
          ),
        }
      )
    }
  }

  /**
   * The `fetch` of the configuration, or the global fetch, aborted after `timeoutMs`, with the `fetchLimits` of the
   * configuration.
   */
  private fetchOptions(
    timeoutMs: number
  ): Required<Pick<FetchOptions<SdJwtVcFetchType>, 'fetch'>> & FetchOptions<SdJwtVcFetchType> {
    const fetch = this.userConfig.fetch ?? ((input, init) => globalThis.fetch(input, init))
    return {
      fetch: (input, init, context) => fetch(input, { ...init, signal: AbortSignal.timeout(timeoutMs) }, context),
      fetchLimits: this.userConfig.fetchLimits,
    }
  }

  /**
   * Fetches the status list from the uri with a timeout of 10 seconds, and a response within the `fetchLimits` of the
   * configuration. The errors of `fetchStatusList` leave out the body of the response, which can reach whoever
   * presented the credential, while the uri may be an internal endpoint when the verifier accepts credentials of
   * issuers it does not know.
   * @param uri The URI to fetch from.
   * @returns A promise that resolves to a compact JWT.
   */
  private async statusListFetcher(uri: string): Promise<string> {
    const { fetch, fetchLimits } = this.fetchOptions(DEFAULT_FETCH_TIMEOUT_MS)
    const statusList = await fetchStatusList({ uri, acceptedFormats: ['jwt'], customFetcher: fetch, fetchLimits })

    // according to the spec the content type should be application/statuslist+jwt
    if (typeof statusList !== 'string') {
      const message = 'The status list was not served as application/statuslist+jwt'
      throw new StatusListError(message, {
        issues: [fetchFailedIssue({ type: 'statusList', url: uri }, 'content_type', message)],
      })
    }

    return statusList
  }

  /**
   * The claims of a verified SD-JWT VC that its status and its type metadata are looked up with: the
   * claims as they were disclosed, validated with `zSdJwtVcDecodedPayload`.
   *
   * Not the payload the decoded payload schema returns: a schema for a credential type returns only
   * the claims it describes, which would leave a credential whose `status` or `vct#integrity` it
   * leaves out unchecked.
   */
  private async sdJwtVcClaims(encodedSdJwt: string, payload: unknown): Promise<SdJwtVcDecodedPayload> {
    // The default schema returns the claims as they were disclosed
    if ((this.decodedPayloadSchema as z.ZodType) === zSdJwtVcDecodedPayload) {
      return payload as SdJwtVcDecodedPayload
    }

    return parseWithErrorHandling(
      zSdJwtVcDecodedPayload,
      await this.getClaims(encodedSdJwt),
      'Verify Error: Invalid SD-JWT VC claims',
      SdJwtError
    )
  }

  /**
   * Verifies the SD-JWT-VC. It will validate the signature, the keybindings when required, the status, and the VCT.
   * @param currentDate current time in seconds
   */
  async verify(
    encodedSdJwt: string,
    options?: SdJwtVcVerifierOptions
  ): Promise<VerificationResult<HeaderSchema, DecodedPayloadSchema>> {
    // Call the parent class's verify method
    const result: VerificationResult<HeaderSchema, DecodedPayloadSchema> = await super.verify(encodedSdJwt, options)
    this.validateProtectedClaimParts(await this.issuerSignedPayload(encodedSdJwt))

    const claims = await this.sdJwtVcClaims(encodedSdJwt, result.payload)
    await this.verifyStatus(claims, options)
    if (this.userConfig.loadTypeMetadataFormat) {
      const resolvedTypeMetadata = await this.resolveTypeMetadata(claims)
      result.typeMetadata = resolvedTypeMetadata
      if (resolvedTypeMetadata) {
        result.typeMetadataVerification = await this.checkTypeMetadata(
          await this.decodeForTypeMetadata(encodedSdJwt),
          resolvedTypeMetadata,
          { validateDisclosures: false }
        )
      }
    }
    return result
  }

  /**
   * Safe verification that collects all errors instead of failing fast.
   * Returns a result object with either the verified data or an array of all errors.
   * This includes SD-JWT-VC specific validations like status and VCT metadata.
   *
   * @param encodedSdJwt - The encoded SD-JWT-VC to verify
   * @param options - Verification options
   * @returns A SafeVerifyResult containing either success data or collected errors
   */
  async safeVerify(
    encodedSdJwt: string,
    options?: SdJwtVcVerifierOptions
  ): Promise<SafeVerifyResult<VerificationResult<HeaderSchema, DecodedPayloadSchema>>> {
    const errors: VerificationError[] = []

    // Helper to add errors
    const addError = (code: VerificationErrorCode, message: string, details?: unknown) => {
      errors.push({ code, message, details })
    }

    // First, call the parent's safeVerify to get base verification results
    const baseResult = await super.safeVerify(encodedSdJwt, options)

    // Collect errors from base verification
    if (!baseResult.success) {
      errors.push(...baseResult.errors)
    }

    // Also when the base verification failed, as the issuer-signed claims alone show it. An SD-JWT that
    // cannot be decoded is reported by the base verification.
    let protectedClaimsValid = false
    const signedPayload = await this.issuerSignedPayload(encodedSdJwt).catch(() => undefined)
    if (signedPayload) {
      try {
        this.validateProtectedClaimParts(signedPayload)
        protectedClaimsValid = true
      } catch (e) {
        const error = e as SdJwtError
        addError(error.code, error.message, error)
      }
    }

    // The status and the type metadata are only looked up for a credential that verified: the uris in
    // an unverified payload are chosen by whoever wrote it, and fetching them serves no purpose when
    // the credential is rejected anyway.
    let result: VerificationResult<HeaderSchema, DecodedPayloadSchema> | undefined
    let claims: SdJwtVcDecodedPayload | undefined
    if (baseResult.success && protectedClaimsValid) {
      result = baseResult.data

      try {
        claims = await this.sdJwtVcClaims(encodedSdJwt, result.payload)
      } catch (e) {
        const error = ensureError(e)
        addError(error instanceof SdJwtError ? error.code : 'INVALID_SD_JWT', error.message, error)
      }
    }

    if (result && claims) {
      try {
        await this.verifyStatus(claims, options)
      } catch (e) {
        const error = ensureError(e)
        // A status that is not valid is STATUS_INVALID, and a status value check can set the code of its error.
        // Any other failure is about the status list.
        const code =
          error instanceof StatusListError && error.findIssue('status_not_valid')
            ? 'STATUS_INVALID'
            : error instanceof SdJwtError
              ? error.verificationErrorCode
              : undefined
        if (code) {
          addError(code, error.message, error)
        } else {
          addError('STATUS_VERIFICATION_FAILED', `Status verification failed: ${error.message}`, error)
        }
      }

      // Verify VCT metadata (if configured)
      if (this.userConfig.loadTypeMetadataFormat) {
        try {
          const resolvedTypeMetadata = await this.resolveTypeMetadata(claims)
          result.typeMetadata = resolvedTypeMetadata
          if (resolvedTypeMetadata) {
            result.typeMetadataVerification = await this.checkTypeMetadata(
              await this.decodeForTypeMetadata(encodedSdJwt),
              resolvedTypeMetadata,
              { validateDisclosures: false }
            )
          }
        } catch (e) {
          const error = ensureError(e)
          // A type metadata fetcher can set the code of its error
          if (error instanceof SdJwtError && error.verificationErrorCode) {
            addError(error.verificationErrorCode, error.message, error)
          } else {
            addError('VCT_VERIFICATION_FAILED', `VCT verification failed: ${error.message}`, error)
          }
        }
      }
    }

    // Return result
    if (errors.length > 0) {
      return { success: false, errors }
    }

    if (!result) {
      return {
        success: false,
        errors: [
          {
            code: 'INVALID_SD_JWT',
            message: 'Failed to construct verification result',
          },
        ],
      }
    }

    return {
      success: true,
      data: result,
    }
  }

  /**
   * Verifies the claims of an SD-JWT VC against its type metadata.
   *
   * @param encodedSdJwt The encoded SD-JWT VC or presentation.
   * @param typeMetadata The type metadata to verify against. Type metadata that extends other type metadata is
   * resolved first. When not provided, the type metadata of the SD-JWT VC is fetched with `getVct`, which verifies
   * its signature first.
   * @param options Verification options for the signature check of `getVct`.
   * @returns The claims that do not conform to the type metadata.
   * @throws SdJwtError when the type metadata cannot be resolved, describes a different vct, or the disclosures
   * are invalid, or when the type metadata is fetched and the signature of the SD-JWT VC is invalid.
   */
  async verifyTypeMetadata(
    encodedSdJwt: string,
    typeMetadata?: ResolvedTypeMetadata | TypeMetadataFormat,
    options?: VerifierOptions
  ): Promise<TypeMetadataVerificationResult> {
    const sdjwt = await this.decodeForTypeMetadata(encodedSdJwt)

    // Fetched type metadata is checked against the vct in fetchSingleVct
    if (typeMetadata) {
      const vct = (sdjwt.jwt?.payload as Record<string, unknown> | undefined)?.vct
      const metadataVct = isResolvedTypeMetadata(typeMetadata) ? typeMetadata.vctValues[0] : typeMetadata.vct
      if (vct !== metadataVct) {
        throw new SdJwtError(`Type metadata vct '${metadataVct}' does not match the vct '${vct}' of the SD-JWT VC`, {
          code: 'claim_value_mismatch',
          path: ['typeMetadata', 'vct'],
          context: { expected: [vct], actual: metadataVct },
        })
      }
    }

    const resolvedMetadata = typeMetadata
      ? await this.toResolvedTypeMetadata(typeMetadata)
      : await this.getVct(encodedSdJwt, options)
    if (!resolvedMetadata) {
      const vct = (sdjwt.jwt?.payload as Record<string, unknown> | undefined)?.vct
      throw typeMetadataUnavailable(String(vct), 'Type metadata not found or could not be resolved')
    }

    return this.checkTypeMetadata(sdjwt, resolvedMetadata, { validateDisclosures: true })
  }

  private async decodeForTypeMetadata(encodedSdJwt: string) {
    const sdjwt = await this.decode(encodedSdJwt)
    if (!sdjwt.jwt?.payload) {
      throw new SdJwtError('Invalid SD JWT: missing payload', {
        code: 'missing_value',
        context: { expected: 'an issuer-signed JWT' },
      })
    }
    return sdjwt
  }

  private async checkTypeMetadata(
    sdjwt: SdJwt<HeaderSchema, BaseSchema>,
    resolvedMetadata: ResolvedTypeMetadata,
    { validateDisclosures }: { validateDisclosures: boolean }
  ): Promise<TypeMetadataVerificationResult> {
    const hasher = this.userConfig.hasher
    if (!hasher) {
      throw new SdJwtError('Hasher not found', { code: 'invalid_argument', context: { argument: 'hasher' } })
    }
    if (!sdjwt.jwt?.payload) {
      throw new SdJwtError('Invalid SD JWT: missing payload', {
        code: 'missing_value',
        context: { expected: 'an issuer-signed JWT' },
      })
    }

    const { _sd_alg, payload } = getSdAlgAndPayload(sdjwt.jwt.payload as Record<string, unknown>, {
      allowedHashAlgorithms: this.allowedHashAlgorithms,
    })
    const disclosures = await createHashMapping(sdjwt.disclosures ?? [], { hasher, alg: _sd_alg })
    if (validateDisclosures) assertDisclosuresReferenced(payload, disclosures)

    return verifyClaimsAgainstTypeMetadata(resolvedMetadata.mergedTypeMetadata, payload, disclosures)
  }

  private async toResolvedTypeMetadata(
    typeMetadata: ResolvedTypeMetadata | TypeMetadataFormat
  ): Promise<ResolvedTypeMetadata> {
    if (isResolvedTypeMetadata(typeMetadata)) return typeMetadata
    if (typeMetadata.extends) return this.resolveVctExtendsChain(typeMetadata)
    return { mergedTypeMetadata: typeMetadata, typeMetadataChain: [typeMetadata], vctValues: [typeMetadata.vct] }
  }

  /**
   * Gets VCT Metadata of the raw SD-JWT-VC. Returns the type metadata format. If the signature or the `typ` header of
   * the SD-JWT-VC is invalid or it does not contain a vct claim, an error is thrown. Its other claims, such as `exp`,
   * are not validated.
   *
   * It may return `undefined` if the fetcher returned an undefined value (instead of throwing an error).
   *
   * @param encodedSdJwt
   * @param options - Verification options for the signature check, e.g. `allowedIssuerAlgorithms`
   * @returns
   */
  async getVct(encodedSdJwt: string, options?: VerifierOptions): Promise<ResolvedTypeMetadata | undefined> {
    const sdjwt = await this.decodeForTypeMetadata(encodedSdJwt)
    // The vct is fetched, so it has to be the issuer's (RFC 9901 Section 7.1 step 2): otherwise anyone could make the
    // verifier send requests to a URL of their choice.
    await this.verifyIssuerSignedJwt(sdjwt, options)

    return this.resolveTypeMetadata(sdjwt.jwt?.payload as SdJwtVcDecodedPayload)
  }

  /**
   * Validates the integrity of the response body if the integrity is passed. If the integrity does not match, an error is thrown.
   * @param body
   * @param integrity
   */
  private async validateIntegrity(body: Uint8Array<ArrayBuffer>, url: string, integrity?: string) {
    if (!integrity) return

    // validate the integrity of the response according to https://www.w3.org/TR/SRI/
    // only the strongest algorithm in the metadata is checked, any of its values may match
    const entries = integrity
      .split(/\s+/)
      .map((entry) => {
        const [alg, value] = entry.split('?')[0].split(/-(.*)/s)
        return { alg, value }
      })
      .filter((entry) => SRI_ALGORITHMS.includes(entry.alg) && entry.value)
    if (entries.length === 0) {
      throw new SdJwtError(`Integrity check for ${url} failed: no supported algorithm in ${integrity}`, {
        code: 'unsupported',
        path: ['typeMetadata'],
        context: { supported: SRI_ALGORITHMS },
      })
    }
    const alg = entries.reduce((strongest, entry) =>
      SRI_ALGORITHMS.indexOf(entry.alg) > SRI_ALGORITHMS.indexOf(strongest.alg) ? entry : strongest
    ).alg
    const expected = entries.filter((entry) => entry.alg === alg).map((entry) => entry.value)

    if (!this.userConfig.hasher) {
      throw new SdJwtError('Hasher not found', {
        code: 'invalid_argument',
        path: ['typeMetadata'],
        context: { argument: 'hasher' },
      })
    }
    // SD-JWT VC draft 28 Section 6: the base64 decoded digest is compared octet for octet. CSP, which defines the
    // base64 of SRI, allows base64url too.
    const digest = await this.userConfig.hasher(body.buffer, SRI_HASH_ALGORITHMS[alg])
    const matches = expected.some((value) => {
      try {
        return compareBytes(base64.decode(value.replace(/-/g, '+').replace(/_/g, '/')), digest)
      } catch {
        // A value that is not base64 matches no digest
        return false
      }
    })
    if (!matches) {
      throw new SdJwtError(`Integrity check for ${url} failed: the content does not match '${integrity}'`, {
        code: 'integrity_mismatch',
        path: ['typeMetadata'],
        context: { uri: url, integrity },
      })
    }
  }

  /**
   * Fetches the content from the url with a timeout of `timeout`, 10 seconds by default, and a response within the
   * `fetchLimits` of the configuration.
   * @param url
   * @returns
   */
  private async fetchWithIntegrity(url: string, integrity?: string): Promise<unknown> {
    const request = { type: 'typeMetadata', url } as const
    const response = await fetchWithLimits(this.fetchOptions(this.userConfig.timeout ?? DEFAULT_FETCH_TIMEOUT_MS), {
      ...request,
      defaultMaxResponseBytes: DEFAULT_MAX_TYPE_METADATA_RESPONSE_BYTES,
    }).catch((error: unknown) => {
      // A failed request is the cause of the fetch_failed error of fetchWithLimits
      const requestError = error instanceof IdentityCommonError ? error.cause : error
      const issue =
        requestError instanceof Error && requestError.name === 'TimeoutError'
          ? fetchFailedIssue(request, 'request', 'The request timed out')
          : error instanceof IdentityCommonError
            ? error.findIssue(VALIDATION_CODES.FETCH_FAILED)
            : undefined
      throw typeMetadataFetchFailed(issue ?? fetchFailedIssue(request, 'request', errorMessageWithCause(error)), error)
    })
    // Not with the body of the response, as in statusListFetcher. Neither is the SyntaxError of JSON.parse the
    // cause, as it quotes the start of the body.
    if (!response.ok) {
      const message = `Error fetching the type metadata: ${response.status} ${response.statusText}`
      throw typeMetadataFetchFailed(fetchFailedIssue(request, 'status', message, response.status))
    }
    const body = new Uint8Array(await response.arrayBuffer())
    await this.validateIntegrity(body, url, integrity)

    try {
      return JSON.parse(bytesToString(body, { stripByteOrderMark: true }))
    } catch {
      throw new SdJwtError(`The type metadata fetched from ${url} is not valid JSON`, {
        code: 'invalid_format',
        path: ['typeMetadata'],
        context: { format: 'json' },
      })
    }
  }

  /**
   * Fetches the type metadata of a `vct` and its `extends` chain, and checks it against `vct#integrity` when passed.
   * The caller must trust where the `vct` comes from. For the `vct` of an SD-JWT VC, use `getVct`, which verifies the
   * SD-JWT VC first.
   *
   * It returns `undefined` if the fetcher returned an undefined value (instead of throwing an error).
   */
  async resolveTypeMetadata(input: {
    vct: string
    'vct#integrity'?: string
  }): Promise<ResolvedTypeMetadata | undefined> {
    const typeMetadataFormat = await this.fetchSingleVct(input.vct, input['vct#integrity'])

    if (!typeMetadataFormat) return undefined

    // If there's no extends
    if (!typeMetadataFormat.extends) {
      return {
        mergedTypeMetadata: typeMetadataFormat,
        typeMetadataChain: [typeMetadataFormat],
        vctValues: [typeMetadataFormat.vct],
      }
    }

    // Resolve the full VCT chain if extends is present
    return this.resolveVctExtendsChain(typeMetadataFormat)
  }

  /**
   * Validates that extending claim metadata respects the constraints from spec section 9.5.1.
   * @param baseClaim The base claim metadata
   * @param extendingClaim The extending claim metadata
   * @throws SdJwtError if validation fails
   */
  private validateClaimExtension(baseClaim: Claim, extendingClaim: Claim): void {
    // Validate 'sd' property constraints (section 9.5.1)
    if (baseClaim.sd && extendingClaim.sd) {
      // Cannot change from 'always' or 'never' to a different value
      if ((baseClaim.sd === 'always' || baseClaim.sd === 'never') && baseClaim.sd !== extendingClaim.sd) {
        const pathStr = JSON.stringify(extendingClaim.path)
        throw new SdJwtError(
          `Cannot change 'sd' property from '${baseClaim.sd}' to '${extendingClaim.sd}' for claim at path ${pathStr}`,
          { code: 'invalid_value', path: ['typeMetadata', 'claims'], context: { allowed: [baseClaim.sd] } }
        )
      }
    }
  }

  /**
   * Merges two type metadata formats, with the extending metadata overriding the base metadata.
   * According to spec section 9.5:
   * - All claim metadata from the extended type are inherited
   * - The child type can add new claims or properties
   * - If the child type defines claim metadata with the same path as the extended type,
   *   the child type's object will override the corresponding object from the extended type
   * According to spec section 9.5.1:
   * - sd property can only be changed from 'allowed' (or omitted) to 'always' or 'never'
   * - sd property cannot be changed from 'always' or 'never' to a different value
   * According to spec section 8.2:
   * - If the extending type defines its own display property, the original display metadata is ignored
   * Note: The spec also mentions 'mandatory' property constraints, but this is not currently
   * defined in the Claim type and will be validated when that property is added to the type.
   * @param base The base type metadata format
   * @param extending The extending type metadata format
   * @returns The merged type metadata format
   */
  private mergeTypeMetadata(base: TypeMetadataFormat, extending: TypeMetadataFormat): TypeMetadataFormat {
    // Start with a shallow copy of the extending metadata
    // All properties that don't have explicit processing logic for merging
    // will only be shallow copied, and the extending metadata will take precedence.
    const merged: TypeMetadataFormat = { ...extending }

    // Merge claims arrays if both exist
    if (base.claims || extending.claims) {
      const baseClaims = base.claims ?? []
      const extendingClaims = extending.claims ?? []

      // Validate extending claims that override base claims
      for (const extendingClaim of extendingClaims) {
        const matchingBaseClaim = baseClaims.find((baseClaim) => claimPathsEqual(baseClaim.path, extendingClaim.path))

        if (matchingBaseClaim) {
          this.validateClaimExtension(matchingBaseClaim, extendingClaim)
        }
      }

      // Build final claims array preserving order
      // Start with base claims, replacing any that are overridden
      const mergedClaims: typeof baseClaims = []
      const extendedClaimsWithoutBase = [...extendingClaims]

      // Add base claims, replacing with extending version if path matches
      for (const baseClaim of baseClaims) {
        const extendingClaimIndex = extendedClaimsWithoutBase.findIndex((extendingClaim) =>
          claimPathsEqual(baseClaim.path, extendingClaim.path)
        )
        const extendingClaim = extendingClaimIndex !== -1 ? extendedClaimsWithoutBase[extendingClaimIndex] : undefined

        // Remove item from the array
        if (extendingClaim) {
          extendedClaimsWithoutBase.splice(extendingClaimIndex, 1)
        }

        // Prefer extending claim, otherwise use base claim
        mergedClaims.push(extendingClaim ?? baseClaim)
      }

      // Add all remaining claims at the end
      mergedClaims.push(...extendedClaimsWithoutBase)

      merged.claims = mergedClaims
    }

    // Handle display metadata (section 8.2)
    // If extending type doesn't define display, inherit from base
    if (!extending.display && base.display) {
      merged.display = base.display
    }

    return merged
  }

  /**
   * Resolves the full VCT chain by recursively fetching extended type metadata.
   * Implements security considerations from spec section 10.3 for circular dependencies.
   * @param vct The VCT URI to resolve
   * @param integrity Optional integrity metadata for the VCT
   * @param depth Current depth in the chain
   * @param visitedVcts Set of already visited VCT URIs to detect circular dependencies
   * @returns The fully resolved and merged type metadata format
   */
  private async resolveVctExtendsChain(
    parentTypeMetadata: TypeMetadataFormat,
    // We start at one, as the base is already fetched when this method is first called
    depth: number = 1,
    // By default include the parent vct, in case of the first call
    visitedVcts: Set<string> = new Set([parentTypeMetadata.vct])
  ): Promise<ResolvedTypeMetadata> {
    const maxDepth = this.userConfig.maxVctExtendsDepth ?? 5

    // Check max depth (security consideration from spec section 10.3)
    if (maxDepth !== -1 && depth > maxDepth) {
      throw new SdJwtError(`Maximum VCT extends depth of ${maxDepth} exceeded`, {
        code: 'too_big',
        path: ['typeMetadata', 'extends'],
        context: { maximum: maxDepth, inclusive: true, origin: 'extends' },
      })
    }

    if (!parentTypeMetadata.extends) {
      throw new SdJwtError(
        `Type metadata for vct '${parentTypeMetadata.vct}' has no 'extends' field. Unable to resolve extended type metadata document.`,
        { code: 'missing_value', path: ['typeMetadata', 'extends'], context: { expected: 'string' } }
      )
    }

    // Check for circular dependencies (security consideration from spec section 10.3)
    if (visitedVcts.has(parentTypeMetadata.extends)) {
      throw new SdJwtError(`Circular dependency detected in VCT extends chain: ${parentTypeMetadata.extends}`, {
        code: 'not_allowed',
        path: ['typeMetadata', 'extends'],
      })
    }

    // Mark this VCT as visited
    visitedVcts.add(parentTypeMetadata.extends)

    const extendedTypeMetadata = await this.fetchSingleVct(
      parentTypeMetadata.extends,
      parentTypeMetadata['extends#integrity']
    )

    // While top-level vct MAY return null (meaning there's no vct type metadata)
    // The extends value ALWAYS must resolve to a value. A custom user provided resolver
    // can return a minimal on-demand type metadata document if it wants to support this use case
    if (!extendedTypeMetadata) {
      throw typeMetadataUnavailable(
        parentTypeMetadata.extends,
        `Resolving VCT extends value '${parentTypeMetadata.extends}' resulted in an undefined result.`
      )
    }

    let resolvedTypeMetadata: ResolvedTypeMetadata

    // If this type extends another, recursively resolve the chain
    //  We MUST first process the lower level document before processing
    // the higher level document
    if (extendedTypeMetadata.extends) {
      resolvedTypeMetadata = await this.resolveVctExtendsChain(extendedTypeMetadata, depth + 1, visitedVcts)
    } else {
      resolvedTypeMetadata = {
        mergedTypeMetadata: extendedTypeMetadata,
        typeMetadataChain: [extendedTypeMetadata],
        vctValues: [extendedTypeMetadata.vct],
      }
    }

    const mergedTypeMetadata = this.mergeTypeMetadata(resolvedTypeMetadata.mergedTypeMetadata, parentTypeMetadata)

    return {
      mergedTypeMetadata: mergedTypeMetadata,
      typeMetadataChain: [parentTypeMetadata, ...resolvedTypeMetadata.typeMetadataChain],
      vctValues: [parentTypeMetadata.vct, ...resolvedTypeMetadata.vctValues],
    }
  }

  /**
   * Fetches and verifies the VCT Metadata for a VCT value.
   * @param result
   * @returns
   */
  private async fetchSingleVct(vct: string, integrity?: string): Promise<TypeMetadataFormat | undefined> {
    const fetcher = this.userConfig.vctFetcher ?? ((uri, integrity) => this.fetchWithIntegrity(uri, integrity))

    // Data may be undefined
    const data = await fetcher(vct, integrity)
    if (!data) return undefined

    const parsed = parseWithSchema(zTypeMetadataFormat, data)
    if (!parsed.success) {
      throw new SdJwtError(`Invalid VCT type metadata for vct '${vct}'`, {
        issues: prefixIssuePaths('typeMetadata', parsed.issues),
      })
    }
    const validated = parsed.data

    // The vct values of a resolved chain are read from the documents, so a document describing
    // another type would let whoever hosts it choose the types a credential matches.
    if (validated.vct !== vct) {
      throw new SdJwtError(
        `Type metadata fetched for vct '${vct}' describes vct '${validated.vct}'. The vct of the type metadata must match.`,
        {
          code: 'claim_value_mismatch',
          path: ['typeMetadata', 'vct'],
          context: { expected: [vct], actual: validated.vct },
        }
      )
    }

    return validated
  }

  /**
   * Verifies the status of the SD-JWT-VC.
   * @param claims the claims of the SD-JWT VC, with its `status`
   * @param options
   */
  private async verifyStatus(
    claims: Pick<SdJwtVcDecodedPayload, 'status'>,
    options?: SdJwtVcVerifierOptions
  ): Promise<void> {
    const { disableValidation, ...statusListJwtVerification } = options?.status ?? {}
    if (disableValidation) {
      return
    }

    if (claims.status) {
      //checks if a status field is present in the payload based on https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-02.html
      if (claims.status.status_list) {
        const { uri, idx } = claims.status.status_list
        const {
          verifyJws = this.userConfig.verifyJws,
          fetchStatusList: fetchStatusListJwt = this.statusListFetcher.bind(this),
          checkStatusValue,
          maxDecompressedBytes,
          ...instanceStatusListJwtVerification
        } = this.userConfig.status ?? {}
        // Also for a custom fetcher, so a verifier can tell an unknown status from an invalid one
        const encodedStatusListJwt = await fetchStatusListJwt(uri).catch((error: unknown) => {
          // The default fetcher reports how the fetch failed. An error of a custom fetcher is taken as a failed request.
          const fetchFailedIssues =
            error instanceof IdentityError
              ? error.issues.filter((issue): issue is FetchFailedIssue => issue.code === VALIDATION_CODES.FETCH_FAILED)
              : []
          const issues = fetchFailedIssues.length
            ? fetchFailedIssues
            : [fetchFailedIssue({ type: 'statusList', url: uri }, 'request', errorMessageWithCause(error))]
          const details: StatusListFetchFailedErrorDetails = { uri, issues }
          const message = `The status list could not be fetched: ${issues.map((issue) => issue.message).join(', ')}`
          throw new SdJwtError(message, {
            verificationErrorCode: 'STATUS_LIST_FETCH_FAILED',
            issues,
            details,
            cause: error,
          })
        })

        if (!verifyJws) {
          throw new SdJwtError('No verifyJws or status.verifyJws callback provided', {
            code: 'invalid_argument',
            context: { argument: 'status.verifyJws' },
          })
        }

        // Only the time options of the verification apply to the token: the others are about the credential
        const timeOptions = getJwtTimeValidationOptions(options)
        // `verifyStatusListJwt` checks that the token is a Status List Token, by its `typ`, before its
        // signature is verified, and only decompresses the status list once the token verified. Without
        // `status.checkStatusValue`, it verifies that the status at `idx` is Valid.
        const { statusList, header, payload } = await verifyStatusListJwt({
          maxDecompressedBytes,
          ...instanceStatusListJwtVerification,
          // An option the verification leaves undefined does not remove the one of the instance
          ...omitUndefined(statusListJwtVerification),
          jwt: encodedStatusListJwt,
          uri,
          idx: checkStatusValue ? undefined : idx,
          verifyJwsCallback: verifyJws,
          ...timeOptions,
        })
        if (checkStatusValue) {
          // Reads the status at `idx` from the decompressed bytes, without decoding the whole list
          const status = statusList.getStatus(idx)
          await checkStatusValue(status, { uri, idx, statusListJwt: { compact: encodedStatusListJwt, header, payload } })
        }
      }
    }
  }

  public config(newConfig: SdJwtVcConfig) {
    const config: SdJwtVcConfig = { ...newConfig, status: { ...this.userConfig.status, ...newConfig.status } }
    super.config(config)
  }
}

function isResolvedTypeMetadata(
  typeMetadata: ResolvedTypeMetadata | TypeMetadataFormat
): typeMetadata is ResolvedTypeMetadata {
  const candidate = typeMetadata as Partial<ResolvedTypeMetadata>
  return (
    Array.isArray(candidate.typeMetadataChain) &&
    Array.isArray(candidate.vctValues) &&
    typeof candidate.mergedTypeMetadata === 'object' &&
    candidate.mergedTypeMetadata !== null
  )
}

function assertDisclosuresReferenced(payload: Record<string, unknown>, disclosures: Record<string, Disclosure>) {
  unpackObj(payload, disclosures)
}
