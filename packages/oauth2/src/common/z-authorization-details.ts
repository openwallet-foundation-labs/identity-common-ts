import { zStringToJson } from '@openid4vc/utils'
import { zNonEmptyString } from '@owf/identity-common'
import z from 'zod'

/**
 * An authorization detail of RFC 9396 Section 2. The `type` determines the other fields, so they are kept.
 */
export const zAuthorizationDetail = z
  .object({
    type: zNonEmptyString,

    // RFC 9396 Section 2.2
    locations: z.optional(z.array(zNonEmptyString)),
  })
  .loose()
export type AuthorizationDetail = z.infer<typeof zAuthorizationDetail>

export const zAuthorizationDetails = z.array(zAuthorizationDetail)
export type AuthorizationDetails = z.infer<typeof zAuthorizationDetails>

/**
 * The `authorization_details` request parameter. A form-encoded request carries it as a JSON string
 * (RFC 9396 Section 3), a JSON or JWT request as an array.
 */
export const zAuthorizationDetailsRequestParameter = z
  .union([zStringToJson, z.array(z.unknown())])
  .pipe(zAuthorizationDetails)
