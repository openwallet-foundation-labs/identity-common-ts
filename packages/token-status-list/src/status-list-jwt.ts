import { base64url, type MarkOptional, omitUndefined } from '@owf/identity-common'
import {
  type DecodeJwtResult,
  decodeJwt,
  JoseError,
  jwsHeaderFromSigner,
  type SignJwtOptions,
  type SignJwtResult,
  signJwt,
  type VerifyJwtClaimsOptions,
  type VerifyJwtOptions,
  type VerifyJwtResult,
  verifyJwt,
  verifyJwtClaims,
} from '@owf/jose'
import z from 'zod'
import {
  JWT_STATUS_LIST_TYPE,
  type StatusListJwtHeaderParameters,
  type StatusListJwtPayload,
  zStatusListJwtHeader,
  zStatusListJwtPayload,
} from './jwt-types'
import { type DecompressStatusListOptions, StatusList, verifyStatusValid } from './status-list'
import { StatusListError } from './status-list-error'

type StatusListJwtHeaderSchema = typeof zStatusListJwtHeader
type StatusListJwtPayloadSchema = typeof zStatusListJwtPayload

// Not `typeof zStatusListJwtHeader`, which the schemas `.required(...)` and `.extend(...)` create do not satisfy
type CustomStatusListJwtHeaderSchema = z.ZodType<StatusListJwtHeaderParameters, StatusListJwtHeaderParameters>

// An error of `@owf/jose` as one of this package, with its issues, so that it says the status list failed
const asStatusListError = (error: unknown, message: string) =>
  error instanceof JoseError ? new StatusListError(message, { issues: error.issues, cause: error }) : error

// Only `statuslist+jwt` is signed, while decoding also accepts other forms of it, such as `application/statuslist+jwt`
const zStatusListJwtHeaderToSign = zStatusListJwtHeader.extend({ typ: z.literal(JWT_STATUS_LIST_TYPE) })

/** The header of a Status List Token to sign. `typ` defaults to `statuslist+jwt`. */
export type CreateStatusListJwtHeader = MarkOptional<z.input<StatusListJwtHeaderSchema>, 'typ'>

/** The claims of a Status List Token to sign. `status_list` is created from the list. */
export type CreateStatusListJwtPayload = MarkOptional<z.input<StatusListJwtPayloadSchema>, 'status_list'>

export type SignStatusListJwtOptions = Omit<
  SignJwtOptions<StatusListJwtHeaderSchema, StatusListJwtPayloadSchema>,
  'header' | 'payload' | 'headerSchema' | 'payloadSchema'
> & {
  statusList: StatusList
  payload: CreateStatusListJwtPayload

  /** Extra header parameters. `alg` and the parameters that identify the signer come from the signer. */
  header?: MarkOptional<CreateStatusListJwtHeader, 'alg'>
}

/**
 * Signs a Status List Token in JWT format carrying `statusList`.
 *
 * @throws StatusListError if the header or payload is not valid for a Status List Token.
 * @throws StatusListError if the header identifies another signer than `signer`, see `signCompactJws`.
 */
export async function signStatusListJwt({
  statusList,
  payload,
  header = {},
  ...options
}: SignStatusListJwtOptions): Promise<SignJwtResult<typeof zStatusListJwtHeaderToSign, StatusListJwtPayloadSchema>> {
  return signJwt({
    ...options,
    // A parameter the header leaves undefined does not remove the one the signer gives
    header: { ...jwsHeaderFromSigner(options.signer), typ: JWT_STATUS_LIST_TYPE, ...omitUndefined(header) },
    payload: {
      ...payload,
      status_list: {
        bits: statusList.getBitsPerStatus(),
        lst: base64url.encode(statusList.compressStatusListToBytes()),
        ...(statusList.aggregationUri !== undefined && { aggregation_uri: statusList.aggregationUri }),
      },
    },
    headerSchema: zStatusListJwtHeaderToSign,
    payloadSchema: zStatusListJwtPayload,
  }).catch((error: unknown) => {
    throw asStatusListError(error, 'Unable to sign the Status List Token')
  })
}

export type DecodeStatusListJwtOptions<
  HeaderSchema extends CustomStatusListJwtHeaderSchema = StatusListJwtHeaderSchema,
> = DecompressStatusListOptions & {
  /** Schema to validate the header with, on top of {@link zStatusListJwtHeader}, which is always applied. */
  headerSchema?: HeaderSchema
}

export type DecodeStatusListJwtResult<
  HeaderSchema extends CustomStatusListJwtHeaderSchema = StatusListJwtHeaderSchema,
> = DecodeJwtResult<HeaderSchema, StatusListJwtPayloadSchema> & {
  /**
   * Decompressed on first read, so read it only once the token verified. Throws a `StatusListError`
   * when `lst` is not a compressed status list.
   */
  readonly statusList: StatusList
}

/**
 * Decodes a Status List Token in JWT format without verifying the signature, see {@link verifyStatusListJwt}.
 *
 * @param options.maxDecompressedBytes - The maximum size the status list may inflate to when it is read, 16 MiB by
 *   default.
 * @throws StatusListError if the token is not well-formed, or not a Status List Token.
 */
export function decodeStatusListJwt<HeaderSchema extends CustomStatusListJwtHeaderSchema = StatusListJwtHeaderSchema>(
  jwt: string,
  { headerSchema, ...options }: DecodeStatusListJwtOptions<HeaderSchema> = {}
): DecodeStatusListJwtResult<HeaderSchema> {
  let decoded: DecodeJwtResult<HeaderSchema, StatusListJwtPayloadSchema>
  try {
    decoded = decodeJwt({
      jwt,
      // The pipe outputs what the given schema does, which TypeScript cannot follow for a generic schema
      headerSchema: (headerSchema
        ? zStatusListJwtHeader.pipe(headerSchema)
        : zStatusListJwtHeader) as unknown as HeaderSchema,
      payloadSchema: zStatusListJwtPayload,
    })
  } catch (error) {
    throw asStatusListError(error, 'Invalid Status List Token')
  }
  const { bits, lst, aggregation_uri } = decoded.payload.status_list

  let statusList: StatusList | undefined
  return {
    ...decoded,
    get statusList() {
      if (statusList) return statusList
      statusList = StatusList.decompressStatusListFromBytes(base64url.decode(lst), bits, aggregation_uri, options)
      return statusList
    },
  }
}

export type VerifyStatusListJwtClaimsOptions = Omit<VerifyJwtClaimsOptions, 'expectedSubject'> & {
  /** The `uri` of the status list reference, which `sub` must equal. */
  uri: string
}

/**
 * Verifies the claims of a Status List Token in JWT format, with `sub` expected to be `uri`.
 *
 * @throws StatusListError with an issue for each claim that does not verify.
 * @see https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-16.html#section-8.3
 */
export function verifyStatusListJwtClaims(
  payload: StatusListJwtPayload,
  {
    uri,
    errorMessage = 'Error during verification of the Status List Token claims.',
    ...options
  }: VerifyStatusListJwtClaimsOptions
): void {
  try {
    verifyJwtClaims(payload, { ...options, expectedSubject: uri, errorMessage })
  } catch (error) {
    throw asStatusListError(error, errorMessage)
  }
}

export type VerifyStatusListJwtOptions<
  HeaderSchema extends CustomStatusListJwtHeaderSchema = StatusListJwtHeaderSchema,
> = Omit<
  VerifyJwtOptions<HeaderSchema, StatusListJwtPayloadSchema>,
  'jwt' | 'headerSchema' | 'payloadSchema' | 'expectedSubject' | 'understoodCriticalParameters'
> &
  DecodeStatusListJwtOptions<HeaderSchema> & {
    /** The compact token, or a decoded one, of which only `compact` is used. */
    jwt: string | DecodeStatusListJwtResult<HeaderSchema>

    /** The `uri` of the status list reference, which `sub` must equal. */
    uri: string

    /** When given, the status at this index must be `Valid`. */
    idx?: number
  }

export type VerifyStatusListJwtResult<
  HeaderSchema extends CustomStatusListJwtHeaderSchema = StatusListJwtHeaderSchema,
> = VerifyJwtResult<HeaderSchema, StatusListJwtPayloadSchema> & {
  statusList: StatusList
}

/**
 * Verifies a Status List Token in JWT format: the signature, the claims with `sub` expected to be
 * `uri`, and the status at `idx` when given. The list is decompressed only once the token verified.
 *
 * @throws StatusListError if the token is not well-formed or its signature does not verify, with the error of
 *   `@owf/jose` as `cause`.
 * @throws StatusListError if the token is not a Status List Token, its claims do not verify, the
 *   status list cannot be decompressed or inflates to more than `maxDecompressedBytes`, 16 MiB by default
 *   (`invalid_status_list`), or `idx` is not in it (`index_out_of_range`) or its status is not `Valid`
 *   (`status_not_valid`).
 */
export async function verifyStatusListJwt<
  HeaderSchema extends CustomStatusListJwtHeaderSchema = StatusListJwtHeaderSchema,
>({
  jwt,
  uri,
  idx,
  maxDecompressedBytes,
  headerSchema,
  errorMessage = 'Error during verification of the Status List Token.',
  ...options
}: VerifyStatusListJwtOptions<HeaderSchema>): Promise<VerifyStatusListJwtResult<HeaderSchema>> {
  const decoded = decodeStatusListJwt(typeof jwt === 'string' ? jwt : jwt.compact, {
    maxDecompressedBytes,
    headerSchema,
  })

  const verified = await verifyJwt<HeaderSchema, StatusListJwtPayloadSchema>({
    ...options,
    jwt: decoded,
    expectedSubject: uri,
    errorMessage,
  }).catch((error: unknown) => {
    throw asStatusListError(error, errorMessage)
  })

  const statusList = decoded.statusList
  if (idx !== undefined) verifyStatusValid(statusList, idx)

  return { ...verified, statusList }
}
