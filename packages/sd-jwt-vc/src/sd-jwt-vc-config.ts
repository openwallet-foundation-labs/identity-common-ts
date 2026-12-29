import type { BaseSchema, FetchCallback, FetchFailedIssue, FetchLimits } from '@owf/identity-common'
import type { VerifyJwsCallback } from '@owf/jose'
import type {
  StatusListJwtHeaderParameters,
  StatusListJwtPayload,
  VerifyStatusListJwtOptions,
} from '@owf/token-status-list'
import type { SdJwtConfig, SdJwtInstanceOptions, VerifierOptions } from '@sd-jwt/core'
import type { VctFetcher } from './sd-jwt-vc-vct'

export type StatusListFetcher = (uri: string) => Promise<string>

/** What the default `status.fetchStatusList` and `vctFetcher` fetch. */
export type SdJwtVcFetchType = 'statusList' | 'typeMetadata'

/** Where the status passed to a {@link StatusValueChecker} was read from. */
export type StatusValueCheckContext = {
  /** URI of the status list. */
  uri: string
  /** Index of the credential in the status list. */
  idx: number
  /** The status list token the status was read from. Its signature and claims are verified. */
  statusListJwt: {
    compact: string
    header: StatusListJwtHeaderParameters
    payload: StatusListJwtPayload
  }
}

export type StatusValueChecker = (status: number, context: StatusValueCheckContext) => Promise<void>

/** `details` of the error with code `STATUS_INVALID` that the default status value check throws. */
export type StatusInvalidErrorDetails = Pick<StatusValueCheckContext, 'uri' | 'idx'> & {
  /** The status of the credential, e.g. `1` for invalid (revoked) or `2` for suspended. */
  status: number
}

/** `details` of the `StatusListError` thrown when the status list token fails verification. */
export type StatusListVerificationErrorDetails = {
  /** URI of the status list. */
  uri: string
}

/** `details` of the `SdJwtError` with the code `STATUS_LIST_FETCH_FAILED`. */
export type StatusListFetchFailedErrorDetails = {
  /** URI of the status list. */
  uri: string
  /** How the fetch failed, e.g. a `request` that failed or an error `status` */
  issues: FetchFailedIssue[]
}

/**
 * How the signer of a Status List Token is established, and the algorithms it may use: the options of
 * `verifyStatusListJwt` of `@owf/token-status-list`.
 */
export type StatusListJwtVerificationOptions = Pick<
  VerifyStatusListJwtOptions,
  'signer' | 'allowedSignerMethods' | 'allowMultipleSignerMethods' | 'allowedAlgorithms'
>

/**
 * Configuration for SD-JWT-VC
 */
export type SdJwtVcConfig = SdJwtConfig & {
  /**
   * How the status of a credential is verified against its Status List Token. The signer of the token is established
   * from its header unless `signer` is given, and `allowedSignerMethods` narrows the methods accepted, e.g. `['x5c']`.
   */
  status?: StatusListJwtVerificationOptions & {
    /**
     * Verifies the signature of the Status List Token, and decides whether its signer is trusted. Defaults to the
     * `verifyJws` of the instance.
     */
    verifyJws?: VerifyJwsCallback
    // fetches the status list from the uri. If not provided, the library will assume that the response is a compact JWT.
    fetchStatusList?: StatusListFetcher
    // checks the status value at `idx` and decides if it is valid. If not provided, only 0 (valid) is accepted.
    // To have safeVerify report an invalid status as STATUS_INVALID, throw an SdJwtError with the code 'STATUS_INVALID'.
    checkStatusValue?: StatusValueChecker
    // maximum size in bytes the status list may inflate to. If not provided, it will default to 16 MiB, 2^27 statuses at 1 bit per status.
    maxDecompressedBytes?: number
  }
  // a function that fetches the type metadata format from the uri. If not provided, the library will assume that the response is a TypeMetadataFormat. Caching has to be implemented in this function. If the integrity value is passed, it to be validated according to https://www.w3.org/TR/SRI/
  vctFetcher?: VctFetcher
  // if set to true, it will load the metadata format based on the vct value. If not provided, it will default to false.
  loadTypeMetadataFormat?: boolean
  // timeout value in milliseconds when to abort the fetch request. If not provided, it will default to 10000.
  timeout?: number
  // the fetch of the default status list fetcher and vctFetcher, which gets { type: 'statusList' } or { type: 'typeMetadata' } as its third argument. If not provided, the global fetch is used.
  fetch?: FetchCallback<SdJwtVcFetchType>
  // maximum sizes of the responses of the default status list fetcher and vctFetcher (see FetchLimits of @owf/identity-common). If not provided, 16 MiB for a status list and 1 MiB for type metadata.
  fetchLimits?: FetchLimits<SdJwtVcFetchType>
  // maximum depth of extends chain to resolve. If not provided, it will default to 5. Set to -1 to not limit the vct extends depth.
  maxVctExtendsDepth?: number
}

/** The options `verify` and `safeVerify` of an `SdJwtVcInstance` take. */
export type SdJwtVcVerifierOptions = VerifierOptions & {
  /** The options of this verification for the status of the credential, over the `status` of the instance. */
  status?: StatusListJwtVerificationOptions & {
    /**
     * Don't fetch and verify the Status List Token, and don't check the status of the credential with
     * `status.checkStatusValue`, e.g. when the status is checked separately.
     *
     * @default false
     */
    disableValidation?: boolean
  }
}

/** The options of an `SdJwtVcInstance`: its configuration, and the schemas of the issuer-signed JWT. */
export type SdJwtVcInstanceOptions<
  HeaderSchema extends BaseSchema,
  DecodedPayloadSchema extends BaseSchema,
> = SdJwtVcConfig &
  Pick<SdJwtInstanceOptions<HeaderSchema, DecodedPayloadSchema>, 'headerSchema' | 'decodedPayloadSchema'>
