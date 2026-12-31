import { type BaseSchema, base64url, parseWithErrorHandling, stringToBytes, zBase64Url } from '@owf/identity-common'
import { JoseError } from '../error'
import {
  decodeBase64UrlBytes,
  decodeBase64UrlJsonObject,
  decodeUnencodedPayload,
  unencodedCompactPayloadIssue,
} from '../utils/encoding'
import { hasOwn } from '../utils/object'
import type { InferSchemaOrDefaultOutput } from '../utils/zod'
import { assertCriticalHeaderParameters, isPayloadBase64UrlEncoded } from './critical-headers'
import {
  type FlattenedJws,
  type GeneralJws,
  type JwsProtectedHeader,
  zFlattenedJws,
  zGeneralJws,
  zJwsProtectedHeader,
  zJwsUnprotectedHeader,
} from './z-jws'

export type JwsSerialization = 'compact' | 'flattened' | 'general'

/** A JWS that is not well-formed, with the issue at the part that is not */
const malformedJws = (message: string, path: (string | number)[] = []) =>
  new JoseError(message, { code: 'invalid_format', path, context: { format: 'jws' } })

export interface ParseJwsOptions<
  ProtectedHeaderSchema extends BaseSchema | undefined,
  UnprotectedHeaderSchema extends BaseSchema | undefined,
> {
  /** The JWS. A string is always read as a compact serialization, a JSON serialization is passed as an object. */
  jws: string | FlattenedJws | GeneralJws

  /** Schema for the protected header. The header is always validated against {@link zJwsProtectedHeader} too. */
  protectedHeaderSchema?: ProtectedHeaderSchema

  /** Schema for the unprotected header of a JSON serialized JWS. */
  unprotectedHeaderSchema?: UnprotectedHeaderSchema

  /** The payload of a JWS that does not carry one. Rejected when the JWS does carry one. */
  detachedPayload?: string | Uint8Array

  /**
   * Which signature to read from a general JSON serialization.
   *
   * @default 0
   */
  signatureIndex?: number

  /**
   * The critical header parameters the caller understands, see {@link assertCriticalHeaderParameters}.
   * Include `b64` to accept an unencoded payload (RFC 7797). `'any'` accepts every parameter `crit` lists, to decode
   * a JWS whose `crit` is checked when it is verified. `crit` itself is still validated.
   */
  understoodCriticalParameters?: ReadonlyArray<string> | 'any'
}

export interface ParsedJws<
  ProtectedHeaderSchema extends BaseSchema | undefined = undefined,
  UnprotectedHeaderSchema extends BaseSchema | undefined = undefined,
> {
  serialization: JwsSerialization

  /** The validated protected header, as the schema that was given returned it. */
  protectedHeader: InferSchemaOrDefaultOutput<ProtectedHeaderSchema, typeof zJwsProtectedHeader>

  /**
   * The protected header validated against {@link zJwsProtectedHeader} alone. The checks use it, as the
   * caller's schema can change the parameters they depend on.
   */
  registeredProtectedHeader: JwsProtectedHeader

  /** The validated unprotected header, when there is one. Not covered by the signature. */
  unprotectedHeader?: InferSchemaOrDefaultOutput<UnprotectedHeaderSchema, typeof zJwsUnprotectedHeader>

  /** The protected header as it was received, base64url encoded. */
  encodedProtectedHeader: string

  /** The payload bytes. */
  payload: Uint8Array

  /**
   * The payload as it appears in the signing input: base64url encoded, or the payload itself when
   * `b64` is false.
   */
  encodedPayload: string

  /** The signature, base64url encoded. */
  signature: string

  /**
   * The bytes covered by the signature, as a string. Taken from the token as received, as re-encoding
   * the parsed header can change them.
   *
   * @see https://www.rfc-editor.org/rfc/rfc7515#section-5.2
   */
  signingInput: string

  /** The compact serialization, when that was parsed and the payload is not detached. */
  compact?: string
}

/** The parts of a JWS, as they are laid out in the serialization it was received in. */
interface JwsParts {
  serialization: JwsSerialization
  encodedProtectedHeader: string | undefined
  unprotectedHeader: Record<string, unknown> | undefined
  /** `undefined` when the payload is detached. */
  serializedPayload: string | undefined
  signature: string
  compact?: string
}

/** Whether a compact JWS header sets `b64` to false, as then a '.' in the payload split it into more parts. */
const isUnencodedPayloadHeader = (encodedProtectedHeader: string): boolean => {
  try {
    return decodeBase64UrlJsonObject(encodedProtectedHeader, 'JWS protected header', ['protected']).b64 === false
  } catch {
    return false
  }
}

function compactJwsParts(jws: string): JwsParts {
  const parts = jws.split('.')
  if (parts.length > 3 && isUnencodedPayloadHeader(parts[0])) {
    // The header and the signature are base64url, so the payload is everything between them
    const issue = unencodedCompactPayloadIssue(parts.slice(1, -1).join('.'))
    throw malformedJws(`Unable to parse the JWS. ${issue}`, ['payload'])
  }
  if (parts.length !== 3) {
    throw malformedJws('Unable to parse the JWS, a compact JWS must consist of exactly three parts')
  }

  // The signature goes to the callback undecoded, so it is checked here. The payload is not: with
  // `b64` false it is not base64url.
  if (!zBase64Url.safeParse(parts[0]).success) {
    throw new JoseError('Unable to parse the JWS, the protected header of a compact JWS must be base64url', {
      code: 'invalid_format',
      path: ['protected'],
      context: { format: 'base64url' },
    })
  }
  if (!zBase64Url.safeParse(parts[2]).success) {
    throw new JoseError('Unable to parse the JWS, the signature of a compact JWS must be base64url', {
      code: 'invalid_format',
      path: ['signature'],
      context: { format: 'base64url' },
    })
  }

  if (parts[2] === '') {
    throw malformedJws('Unable to parse the JWS, it does not have a signature. An unsecured JWS is not supported.', [
      'signature',
    ])
  }

  const isPayloadDetached = parts[1] === ''

  return {
    serialization: 'compact',
    encodedProtectedHeader: parts[0],
    unprotectedHeader: undefined,
    serializedPayload: isPayloadDetached ? undefined : parts[1],
    signature: parts[2],
    compact: isPayloadDetached ? undefined : jws,
  }
}

function jsonJwsParts(jws: FlattenedJws | GeneralJws, signatureIndex: number): JwsParts {
  // Often what `JSON.parse` returned for an untrusted body, which can be any JSON value
  if (typeof jws !== 'object' || jws === null || Array.isArray(jws)) {
    throw new JoseError('Unable to parse the JWS, a JSON serialized JWS must be an object', {
      code: 'invalid_format',
      context: { format: 'json' },
    })
  }

  if ('signatures' in jws) {
    const general = parseWithErrorHandling(
      zGeneralJws,
      jws,
      'Unable to parse the general JSON serialized JWS',
      JoseError
    )
    const signature = general.signatures[signatureIndex]

    if (!signature) {
      throw malformedJws(
        `Unable to parse the JWS, it does not contain a signature at index ${signatureIndex}. It contains ${general.signatures.length} signature(s).`,
        ['signatures', signatureIndex]
      )
    }

    return {
      serialization: 'general',
      encodedProtectedHeader: signature.protected,
      unprotectedHeader: signature.header,
      serializedPayload: general.payload,
      signature: signature.signature,
    }
  }

  const flattened = parseWithErrorHandling(
    zFlattenedJws,
    jws,
    'Unable to parse the flattened JSON serialized JWS',
    JoseError
  )

  return {
    serialization: 'flattened',
    encodedProtectedHeader: flattened.protected,
    unprotectedHeader: flattened.header,
    serializedPayload: flattened.payload,
    signature: flattened.signature,
  }
}

/**
 * Parses and validates a JWS, without verifying the signature. A JWS without a protected header, so
 * without an integrity protected `alg`, is not supported.
 *
 * @throws JoseError with an `invalid_format` issue at the part if the JWS is not well-formed, which
 *   includes a compact JWS that carries an unencoded payload (`b64` is false) with a '.' or a character
 *   outside printable ASCII.
 * @throws JoseError with an issue for each way a header does not validate against its schema.
 * @throws JoseError with an `invalid_crit` or `unsupported_crit` issue if `crit` is invalid
 * or names a parameter that is not understood.
 * @throws JoseError with a `unsupported` issue if the payload is unencoded (`b64` is false) and not
 *   valid UTF-8.
 */
export function parseJws<
  ProtectedHeaderSchema extends BaseSchema | undefined = undefined,
  UnprotectedHeaderSchema extends BaseSchema | undefined = undefined,
>(
  options: ParseJwsOptions<ProtectedHeaderSchema, UnprotectedHeaderSchema>
): ParsedJws<ProtectedHeaderSchema, UnprotectedHeaderSchema> {
  const parts =
    typeof options.jws === 'string'
      ? compactJwsParts(options.jws)
      : jsonJwsParts(options.jws, options.signatureIndex ?? 0)

  if (!parts.encodedProtectedHeader) {
    throw malformedJws(
      'Unable to parse the JWS, it does not have a protected header. A JWS without a protected header does not integrity protect its own algorithm, and is not supported.',
      ['protected']
    )
  }

  const protectedHeaderJson = decodeBase64UrlJsonObject(parts.encodedProtectedHeader, 'JWS protected header', [
    'protected',
  ])

  if (parts.unprotectedHeader) {
    const duplicates = Object.keys(parts.unprotectedHeader).filter((name) => hasOwn(protectedHeaderJson, name))
    if (duplicates.length > 0) {
      throw malformedJws(
        `Unable to parse the JWS, the header parameter(s) ${duplicates.map((name) => `'${name}'`).join(', ')} are present in both the protected and the unprotected header, which must be disjoint`,
        ['header']
      )
    }
  }

  // The checks use the registered header, so the caller's schema cannot leave `alg` or `crit` unchecked
  const registeredHeader = parseWithErrorHandling(
    zJwsProtectedHeader,
    protectedHeaderJson,
    'Invalid JWS protected header',
    JoseError
  )
  const protectedHeader = parseWithErrorHandling(
    options.protectedHeaderSchema ?? zJwsProtectedHeader,
    protectedHeaderJson,
    'Invalid JWS protected header',
    JoseError
  )

  const unprotectedHeader = parts.unprotectedHeader
    ? parseWithErrorHandling(
        options.unprotectedHeaderSchema ?? zJwsUnprotectedHeader,
        parts.unprotectedHeader,
        'Invalid JWS unprotected header',
        JoseError
      )
    : undefined

  assertCriticalHeaderParameters({
    protectedHeader: registeredHeader,
    unprotectedHeader: parts.unprotectedHeader,
    understoodCriticalParameters:
      options.understoodCriticalParameters === 'any' ? registeredHeader.crit : options.understoodCriticalParameters,
  })

  const isBase64UrlEncoded = isPayloadBase64UrlEncoded(registeredHeader)

  // RFC 7797 section 5.2: a compact serialization only carries an unencoded payload of printable ASCII
  // other than '.'. A '.' has already split the JWS into more parts.
  const compactPayloadIssue =
    parts.serialization === 'compact' && !isBase64UrlEncoded && parts.serializedPayload !== undefined
      ? unencodedCompactPayloadIssue(parts.serializedPayload)
      : undefined
  if (compactPayloadIssue) throw malformedJws(`Unable to parse the JWS. ${compactPayloadIssue}`, ['payload'])

  const { payload, encodedPayload } = resolvePayload({
    serializedPayload: parts.serializedPayload,
    detachedPayload: options.detachedPayload,
    isBase64UrlEncoded,
  })

  return {
    serialization: parts.serialization,
    protectedHeader: protectedHeader as ParsedJws<ProtectedHeaderSchema, UnprotectedHeaderSchema>['protectedHeader'],
    registeredProtectedHeader: registeredHeader,
    unprotectedHeader: unprotectedHeader as ParsedJws<
      ProtectedHeaderSchema,
      UnprotectedHeaderSchema
    >['unprotectedHeader'],
    encodedProtectedHeader: parts.encodedProtectedHeader,
    payload,
    encodedPayload,
    signature: parts.signature,
    signingInput: `${parts.encodedProtectedHeader}.${encodedPayload}`,
    compact: parts.compact,
  }
}

function resolvePayload({
  serializedPayload,
  detachedPayload,
  isBase64UrlEncoded,
}: {
  serializedPayload: string | undefined
  detachedPayload: string | Uint8Array | undefined
  isBase64UrlEncoded: boolean
}): { payload: Uint8Array; encodedPayload: string } {
  if (serializedPayload !== undefined && detachedPayload !== undefined) {
    throw malformedJws(
      'A detached payload was provided, but the JWS carries a payload. Only one of the two can be the payload that was signed.',
      ['payload']
    )
  }

  if (serializedPayload === undefined && detachedPayload === undefined) {
    throw malformedJws(
      'The JWS does not carry a payload and no detached payload was provided, so there is nothing to verify. Pass the payload as `detachedPayload`.',
      ['payload']
    )
  }

  if (detachedPayload !== undefined) {
    const payload = typeof detachedPayload === 'string' ? stringToBytes(detachedPayload) : detachedPayload
    return {
      payload,
      encodedPayload: isBase64UrlEncoded ? base64url.encode(payload) : decodeUnencodedPayload(payload),
    }
  }

  const serialized = serializedPayload as string
  return {
    payload: isBase64UrlEncoded
      ? decodeBase64UrlBytes(serialized, 'JWS payload', ['payload'])
      : stringToBytes(serialized),
    encodedPayload: serialized,
  }
}
