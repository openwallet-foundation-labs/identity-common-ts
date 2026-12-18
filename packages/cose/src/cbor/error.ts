import { IdentityError } from '@owf/identity-common'

/**
 * Base error class for the CBOR encoding and decoding in this package.
 *
 * Extends `IdentityError` so that a caller can catch every error raised by the identity-common
 * packages in one place.
 */
export class CborError extends IdentityError {}

export class CborDecodeError extends CborError {}
export class CborEncodeError extends CborError {}
