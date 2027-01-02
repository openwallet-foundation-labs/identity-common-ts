import {
  type CoseHeadersFor,
  extendCoseHeaderClaims,
  ProtectedHeaders,
  protectedHeadersSchema,
  RegisteredCwtHeaderClaimKey,
} from '@owf/cose'
import z from 'zod'
import { StatusListMediaTypes } from '../types'

/** The CoAP Content-Format ID of `application/statuslist+cwt` (RFC 10100 § 14.8) */
const STATUS_LIST_CWT_CONTENT_FORMAT = 279

/**
 * The protected COSE header claims of a status list CWT: the registered ones, with `typ` (16)
 * required and narrowed to the status list media type or its CoAP Content-Format ID.
 *
 * `typ` is required in the protected bucket specifically. RFC 9596 puts it there and forbids it in
 * the unprotected headers, so an unprotected `typ` is not integrity protected, and `Cwt.typ` ignores
 * it. The unprotected headers therefore keep the plain `UnprotectedHeaders` structure.
 *
 * @see https://www.rfc-editor.org/rfc/rfc10100.html#section-5.2
 * @see https://www.rfc-editor.org/rfc/rfc9596.html#section-2
 */
const statusListCwtProtectedHeaderClaims = extendCoseHeaderClaims([
  [RegisteredCwtHeaderClaimKey.Typ, z.literal([StatusListMediaTypes.StatusListCwt, STATUS_LIST_CWT_CONTENT_FORMAT])],
] as const)

export class StatusListCwtProtectedHeaders extends ProtectedHeaders<
  CoseHeadersFor<typeof statusListCwtProtectedHeaderClaims>
> {
  public static override get encodingSchema() {
    return protectedHeadersSchema(statusListCwtProtectedHeaderClaims)
  }
}
