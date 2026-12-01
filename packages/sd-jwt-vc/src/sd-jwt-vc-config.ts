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

/** What the default `statusListFetcher` and `vctFetcher` fetch. */
export type SdJwtVcFetchType = 'statusList' | 'typeMetadata'

/** Where the status passed to a {@link StatusValidator} was read from. */
export type StatusValidatorContext = {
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

export type StatusValidator = (status: number, context: StatusValidatorContext) => Promise<void>

/** `details` of the error with code `STATUS_INVALID` that the default status validator throws. */
export type StatusInvalidErrorDetails = Pick<StatusValidatorContext, 'uri' | 'idx'> & {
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
 * How the signer of a Status List Token is established, and the algorithms it may use. These are the
 * options of `verifyStatusListJwt` of `@owf/token-status-list`, see there.
 */
export type StatusListJwtVerificationOptions = Pick<
  VerifyStatusListJwtOptions,
  'signer' | 'allowedSignerMethods' | 'allowMultipleSignerMethods' | 'allowDidKidIssuerMismatch' | 'allowedAlgorithms'
>

/**
 * Configuration for SD-JWT-VC
 */
export type SdJwtVcConfig = SdJwtConfig & {
  // A function that fetches the status list from the uri. If not provided, the library will assume that the response is a compact JWT.
  statusListFetcher?: StatusListFetcher
  // validate the status and decide if the status is valid or not. If not provided, the code will continue if it is 0, otherwise it will throw an error.
  // To have safeVerify report an invalid status as STATUS_INVALID, throw an SdJwtError with the code 'STATUS_INVALID'.
  statusValidator?: StatusValidator
  // a function that fetches the type metadata format from the uri. If not provided, the library will assume that the response is a TypeMetadataFormat. Caching has to be implemented in this function. If the integrity value is passed, it to be validated according to https://www.w3.org/TR/SRI/
  vctFetcher?: VctFetcher
  /**
   * Verifies the signature of the Status List Token, and decides whether its issuer is trusted. It is
   * called with the signer `@owf/jose` establishes from the header of the token, see
   * {@link statusListJwtVerification}.
   *
   * @default verifyJws
   */
  verifyStatusJws?: VerifyJwsCallback
  /**
   * How the signer of the Status List Token is established before {@link verifyStatusJws} is called,
   * and the algorithms it may use. They apply to every Status List Token this instance verifies, and
   * not to the credential, whose signer is narrowed with `allowedIssuerSignerMethods` when verifying.
   * The `statusListJwtVerification` of the verification options applies over them, see
   * {@link SdJwtVcVerifierOptions}.
   *
   * By default the signer is established from the header of the token: its `x5c`, `trust_chain`, a
   * DID in `kid` or `iss`, or `jwk`, else a `custom` signer with its `kid`. A header that identifies
   * the signer in more than one way is rejected, as is a DID `kid` whose DID is not the `iss` of the
   * token. Set `allowedSignerMethods` to accept only the methods `verifyStatusJws` can establish trust
   * in — e.g. `['x5c']`, so that a token signed with a key in its own `jwk` header is rejected — or
   * `signer` to verify every token against that signer, whatever its header says.
   */
  statusListJwtVerification?: StatusListJwtVerificationOptions
  // maximum size in bytes the status list may inflate to. If not provided, it will default to 16 MiB, 2^27 statuses at 1 bit per status.
  maxStatusListDecompressedBytes?: number
  // if set to true, it will load the metadata format based on the vct value. If not provided, it will default to false.
  loadTypeMetadataFormat?: boolean
  // timeout value in milliseconds when to abort the fetch request. If not provided, it will default to 10000.
  timeout?: number
  // the fetch of the default statusListFetcher and vctFetcher, which gets { type: 'statusList' } or { type: 'typeMetadata' } as its third argument. If not provided, the global fetch is used.
  fetch?: FetchCallback<SdJwtVcFetchType>
  // maximum sizes of the responses of the default statusListFetcher and vctFetcher (see FetchLimits of @owf/identity-common). If not provided, 16 MiB for a status list and 1 MiB for type metadata.
  fetchLimits?: FetchLimits<SdJwtVcFetchType>
  // maximum depth of extends chain to resolve. If not provided, it will default to 5. Set to -1 to not limit the vct extends depth.
  maxVctExtendsDepth?: number
}

/** The options `verify` and `safeVerify` of an `SdJwtVcInstance` take. */
export type SdJwtVcVerifierOptions = VerifierOptions & {
  /**
   * How the signer of the Status List Token is established for this verification, and the algorithms
   * it may use, over the `statusListJwtVerification` of the instance. For what is only known when
   * verifying, e.g. the `signer` of the status list issuer, to verify the token with its key.
   */
  statusListJwtVerification?: StatusListJwtVerificationOptions
}

/** The options of an `SdJwtVcInstance`: its configuration, and the schemas of the issuer-signed JWT. */
export type SdJwtVcInstanceOptions<
  HeaderSchema extends BaseSchema,
  DecodedPayloadSchema extends BaseSchema,
> = SdJwtVcConfig &
  Pick<SdJwtInstanceOptions<HeaderSchema, DecodedPayloadSchema>, 'headerSchema' | 'decodedPayloadSchema'>
