import { IdentityError, type IdentityErrorOptions } from '@owf/identity-common'

export type Oauth2ErrorOptions = IdentityErrorOptions

/**
 * Base error class for `@openid4vc/oauth2`.
 *
 * Extends `IdentityError`, the base every error in these packages shares, so that a caller can
 * catch all of them in one place, and so that an error can be wrapped by passing it as `cause`
 * rather than by copying its message.
 */
export class Oauth2Error extends IdentityError {}
