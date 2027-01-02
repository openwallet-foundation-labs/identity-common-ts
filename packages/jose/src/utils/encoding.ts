// The only place this package decodes JOSE parts, strictly, through `@owf/identity-common`. Don't decode
// elsewhere: two encodings of the same header would be two tokens that are treated as one.

import { base64url, base64urlDecodeJson, base64urlEncode, bytesToString, isPrintableAscii } from '@owf/identity-common'
import { JoseError } from '../error'

/**
 * Decodes a base64url encoded JSON object, such as a JWS protected header.
 *
 * @param name - the part in the message, e.g. `JWS protected header`.
 * @param path - the part in the path of the issue, e.g. `['protected']`.
 * @throws JoseError with an `invalid_format` issue for `json` if the input is not valid base64url, not
 *   valid UTF-8, not valid JSON, or is a JSON value other than an object.
 */
export function decodeBase64UrlJsonObject(
  encoded: string,
  name: string,
  path: (string | number)[] = []
): Record<string, unknown> {
  let decoded: unknown
  try {
    decoded = base64urlDecodeJson(encoded)
  } catch (error) {
    throw new JoseError(`Unable to decode the ${name}, it is not valid base64url encoded JSON`, {
      code: 'invalid_format',
      path,
      context: { format: 'json' },
      cause: error,
    })
  }

  if (typeof decoded !== 'object' || decoded === null || Array.isArray(decoded)) {
    throw new JoseError(`Unable to decode the ${name}, it is not a JSON object`, {
      code: 'invalid_format',
      path,
      context: { format: 'json' },
    })
  }

  return decoded as Record<string, unknown>
}

/**
 * Decodes a base64url encoded value into bytes.
 *
 * @param name - the part in the message, e.g. `JWS payload`.
 * @param path - the part in the path of the issue, e.g. `['payload']`.
 * @throws JoseError with an `invalid_format` issue for `base64url` if the input is not valid base64url.
 */
export function decodeBase64UrlBytes(encoded: string, name: string, path: (string | number)[] = []): Uint8Array {
  try {
    return base64url.decode(encoded)
  } catch (error) {
    throw new JoseError(`Unable to decode the ${name}, it is not valid base64url`, {
      code: 'invalid_format',
      path,
      context: { format: 'base64url' },
      cause: error,
    })
  }
}

/**
 * The payload of a JWS with `b64` false (RFC 7797), as it appears in the signing input. That is a
 * string, so a payload that is not valid UTF-8 is not supported.
 *
 * @throws JoseError with a `unsupported` issue at `payload` if the payload is not valid UTF-8.
 */
export function decodeUnencodedPayload(payload: Uint8Array): string {
  try {
    return bytesToString(payload, { fatal: true })
  } catch (error) {
    throw new JoseError(`An unencoded payload ('b64' is false) that is not valid UTF-8 is not supported.`, {
      code: 'unsupported',
      path: ['payload'],
      cause: error,
    })
  }
}

/**
 * Why an unencoded payload (`b64` false) cannot be carried in a compact serialization, or `undefined`
 * when it can: only printable ASCII other than '.' (%x20-2D and %x2F-7E) is allowed.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7797#section-5.2
 */
export function unencodedCompactPayloadIssue(payload: string): string | undefined {
  if (payload.includes('.')) {
    return `The payload is unencoded ('b64' is false) and contains a '.', which RFC 7797 section 5.2 does not allow in a compact serialization, where it separates the parts.`
  }

  if (!isPrintableAscii(payload)) {
    return `The payload is unencoded ('b64' is false) and contains a character outside printable ASCII, which RFC 7797 section 5.2 does not allow in a compact serialization.`
  }

  return undefined
}

/** Encodes a JSON value the way a JOSE part is encoded: compact JSON, base64url, no padding. */
export function encodeBase64UrlJson(value: unknown): string {
  return base64urlEncode(JSON.stringify(value))
}
