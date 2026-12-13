import { IdentityError, type IdentityErrorOptions } from '@owf/identity-common'

export type Openid4vciErrorOptions = IdentityErrorOptions

/**
 * Base error class for `@openid4vc/openid4vci`.
 *
 * Extends `IdentityError` for the same reason `Oauth2Error` does: one base to catch, and a
 * `cause` chain instead of messages copied from one error into the next.
 */
export class Openid4vciError extends IdentityError {}
