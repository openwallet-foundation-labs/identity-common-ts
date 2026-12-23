import {
  type AnyCwt,
  CoseError,
  Cwt,
  type CwtOptions,
  type CwtStaticThis,
  type CwtStructures,
  type CwtVerifyContext,
  type CwtVerifyOptions,
  ProtectedHeaders,
  RegisteredCwtHeaderClaimKey,
  TypedMap,
  type UnprotectedHeaderOptions,
  type UnprotectedHeaders,
} from '@owf/cose'
import { type DecompressStatusListOptions, StatusList } from '../status-list'
import { StatusListError } from '../status-list-error'
import { type BitsPerStatus, StatusListMediaTypes } from '../types'
import { StatusListCbor } from './status-list-cbor'
import { StatusListCwtProtectedHeaders } from './status-list-cwt-headers'
import { type CreateStatusListCwtPayloadOptions, StatusListCwtPayload } from './status-list-cwt-payload'

export type StatusListCwtOptions = Omit<
  CwtOptions<StatusListCwtPayload, StatusListCwtProtectedHeaders>,
  'payload' | 'protectedHeaders'
> & {
  payload: StatusListCwtPayload | CreateStatusListCwtPayloadOptions

  /**
   * The protected headers. `typ` (16) is set to the status list media type when absent, so only the
   * one value it is allowed to have has to be supplied.
   */
  protectedHeaders?: StatusListCwtProtectedHeaders | ProtectedHeaders | Map<number, unknown>

  unprotectedHeaders?: UnprotectedHeaders | UnprotectedHeaderOptions['unprotectedHeaders']
}

/**
 * Builds the protected headers of a status list CWT, defaulting `typ` (16) to the status list media
 * type. Validated against {@link StatusListCwtProtectedHeaders}, so a `typ` that is present but says
 * the token is something else is rejected here rather than silently overwritten.
 */
function statusListProtectedHeaders(
  protectedHeaders: StatusListCwtOptions['protectedHeaders']
): StatusListCwtProtectedHeaders {
  if (protectedHeaders instanceof StatusListCwtProtectedHeaders) return protectedHeaders

  const headers = new Map<number, unknown>(
    protectedHeaders instanceof ProtectedHeaders ? protectedHeaders.decodedStructure : protectedHeaders
  )
  if (headers.get(RegisteredCwtHeaderClaimKey.Typ) === undefined) {
    headers.set(RegisteredCwtHeaderClaimKey.Typ, StatusListMediaTypes.StatusListCwt)
  }

  return StatusListCwtProtectedHeaders.fromDecodedStructure(TypedMap.fromMap(headers))
}

/**
 * A status list token in CWT format: a CWT whose claims set carries a status list.
 *
 * @see https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-13.html#name-status-list-token-in-cwt-fo
 */
export class StatusListCwt extends Cwt<StatusListCwtPayload, StatusListCwtProtectedHeaders> {
  public constructor(options: StatusListCwtOptions) {
    super({
      ...options,
      protectedHeaders: statusListProtectedHeaders(options.protectedHeaders),
      payload:
        options.payload instanceof StatusListCwtPayload
          ? options.payload
          : StatusListCwtPayload.create(options.payload),
    })
  }

  public setStatusList(statusList: StatusList | StatusListCbor) {
    this.payload.setStatusList(statusList)
    this.markPayloadModified()
  }

  public updateStatusList(index: number, value: number) {
    this.payload.statusList.setStatus(index, value)
    this.markPayloadModified()
  }

  /**
   *
   * Create a minimal status list cwt. If you want to configure more options, like additional claims, use the constructor method
   *
   */
  public static createFromStatusListAndSubject(
    statusList:
      | StatusList
      | StatusListCbor
      | { statusList: readonly number[]; bitsPerStatus: BitsPerStatus; aggregationUri?: string },
    subject: string
  ) {
    const cborStatusList =
      statusList instanceof StatusListCbor
        ? statusList
        : statusList instanceof StatusList
          ? StatusListCbor.create({ statusList })
          : StatusListCbor.create({
              bits: statusList.bitsPerStatus,
              list: statusList.statusList,
              aggregationUri: statusList.aggregationUri,
            })

    return new StatusListCwt({ payload: StatusListCwtPayload.create({ statusList: cborStatusList, subject }) })
  }

  /**
   * Decodes a status list CWT from a tagged COSE_Sign1 (tag 18) or COSE_Mac0 (tag 17) token.
   *
   * @throws StatusListError with the issues of the `CoseError` that is its `cause`: `invalid_format` if the
   *   token is not a COSE token, `unsupported` at `payload` for a detached payload, the issues of the
   *   payload below `payload`, and the issues of a header.
   */
  public static override fromToken<T extends AnyCwt>(this: CwtStaticThis<T>, token: Uint8Array): T {
    try {
      // NOTE: `super.fromToken`, not `Cwt.fromToken`: the base implementation constructs `this`, so
      // a further subclass of StatusListCwt is what comes back. The casts are because TypeScript
      // resolves `super.fromToken` against the base class, and cannot see that `T` is a status list
      // CWT and is therefore made of these structures.
      // biome-ignore lint/complexity/noThisInStatic: dispatching to the subclass is intentional
      return super.fromToken(token, {
        payload: StatusListCwtPayload,
        protectedHeaders: StatusListCwtProtectedHeaders,
      } as unknown as CwtStructures<T>) as T
    } catch (error) {
      if (error instanceof CoseError) {
        throw new StatusListError('Invalid Status List Token', { issues: error.issues, cause: error })
      }

      throw error
    }
  }

  /**
   * Verify the token completely: its signature or authentication tag, its claims, and — when `idx`
   * is given — that the status at that index is `Valid`. This is what a verifier resolving a status
   * list reference wants, and the only form in which the claims mean anything, since they are only
   * the issuer's if the token verifies.
   *
   * @throws StatusListError if the signature or authentication tag does not verify (`invalid_signature`,
   *   with the `CoseError` as `cause`), the claims do not verify, the status list cannot be decompressed
   *   or inflates to more than `maxDecompressedBytes`, 16 MiB by default, or the status at `idx` is not Valid.
   */
  public override async verify(
    {
      idx,
      maxDecompressedBytes,
      ...options
    }: CwtVerifyOptions<StatusListCwtPayload> & { idx?: number } & DecompressStatusListOptions,
    ctx: CwtVerifyContext
  ): Promise<void> {
    try {
      await super.verify(options, ctx)
    } catch (error) {
      if (error instanceof CoseError) {
        throw new StatusListError('The Status List Token does not verify', { issues: error.issues, cause: error })
      }

      throw error
    }

    if (idx !== undefined) this.payload.verifyStatus(idx, { maxDecompressedBytes })
  }

  /**
   * Verify the token's status at `idx`, without verifying the remaining claims or signature.
   */
  public verifyStatus(idx: number, options?: DecompressStatusListOptions) {
    this.payload.verifyStatus(idx, options)
  }
}
