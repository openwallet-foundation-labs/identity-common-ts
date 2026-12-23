import { base64url, parseWithErrorHandling, stringToBytes, zBase64Url } from '@owf/identity-common'
import type { SignJwsCallback } from '../callbacks'
import { JoseError } from '../error'
import type { Jwk } from '../jwk/z-jwk'
import { decodeUnencodedPayload, encodeBase64UrlJson, unencodedCompactPayloadIssue } from '../utils/encoding'
import { hasOwn } from '../utils/object'
import { assertCriticalHeaderParameters, isPayloadBase64UrlEncoded } from './critical-headers'
import type { JwsSigner } from './signer'
import { assertHeaderIdentifiesSigner } from './signer-header'
import { type FlattenedJws, type JwsUnprotectedHeader, zJwsProtectedHeader, zJwsUnprotectedHeader } from './z-jws'

/** The payload of a JWS. An object is serialized as JSON, a string is encoded as UTF-8. */
export type JwsPayload = Record<string, unknown> | string | Uint8Array

export interface SignCompactJwsOptions {
  /** The protected header, validated against {@link zJwsProtectedHeader}. Its `alg` must be the signer's. */
  protectedHeader: Record<string, unknown>

  /** The payload. An object is serialized as JSON, a string is encoded as UTF-8. */
  payload: JwsPayload

  /** The signer, which the callback resolves into a key. */
  signer: JwsSigner

  /** Callback that produces the signature. */
  signJwsCallback: SignJwsCallback

  /**
   * Whether to leave the payload out of the serialization, to carry it out of band.
   *
   * @default false
   */
  detachPayload?: boolean

  /**
   * Whether to base64url encode the payload. With `false` the payload is a string that is already base64url encoded,
   * which is signed as is, e.g. the `payload` of a JWS in JSON serialization to add a signature to (RFC 7515
   * section 5.1). An unencoded payload (`b64` false) is never encoded.
   *
   * @default true
   */
  encodePayload?: boolean
}

export interface SignCompactJwsResult {
  /** The compact serialization. Its payload part is empty when `detachPayload` was set. */
  compact: string

  /** The signature, base64url encoded. */
  signature: string

  /** The bytes that were signed, as a string. */
  signingInput: string

  /** The public key the JWS was signed with, as reported by the callback. */
  signerJwk: Jwk
}

export interface SignFlattenedJwsOptions extends SignCompactJwsOptions {
  /** The unprotected header, which is not covered by the signature. Its parameters must not be in the protected header. */
  unprotectedHeader?: JwsUnprotectedHeader
}

export interface SignFlattenedJwsResult extends Omit<SignCompactJwsResult, 'compact'> {
  /** The flattened JSON serialization, with its protected header. Without `payload` when `detachPayload` was set. */
  jws: FlattenedJws & { protected: string }
}

export interface SignGeneralJwsOptions
  extends Pick<SignCompactJwsOptions, 'payload' | 'signJwsCallback' | 'detachPayload' | 'encodePayload'> {
  /** The signatures over the payload, each with its own headers and signer. All must agree on `b64`. */
  signatures: [GeneralJwsSignatureOptions, ...GeneralJwsSignatureOptions[]]
}

export type GeneralJwsSignatureOptions = Pick<
  SignFlattenedJwsOptions,
  'protectedHeader' | 'unprotectedHeader' | 'signer'
>

export interface SignGeneralJwsResult {
  /** The general JSON serialization, with a protected header per signature. Without `payload` when `detachPayload` was set. */
  jws: {
    payload?: string
    signatures: Array<{ protected: string; header?: JwsUnprotectedHeader; signature: string }>
  }

  /** The result of each signature, in the order of `signatures`. */
  signatures: Array<Omit<SignCompactJwsResult, 'compact'>>
}

/**
 * Signs a JWS in compact serialization. The callback signs the exact bytes that end up in the token.
 *
 * @throws JoseError with an issue for each way the protected header is not a valid JWS header.
 * @throws JoseError with an `invalid_crit` issue if `crit` is invalid.
 * @throws JoseError with a `unsupported` issue if the payload is unencoded (`b64` is false) and not
 *   valid UTF-8.
 * @throws JoseError with an `invalid_argument` issue if the signer uses another algorithm than the
 *   header names, the header identifies another signer (a `kid`, `x5c`, `jwk` or `trust_chain` that is
 *   not the signer's, or one of another signer method), the callback does not return a base64url encoded
 *   signature, `encodePayload` is false and the payload is not a base64url string, or the payload is
 *   unencoded, not detached, and contains a character RFC 7797 does not allow in a compact serialization: a
 *   '.', or anything outside printable ASCII.
 */
export async function signCompactJws(options: SignCompactJwsOptions): Promise<SignCompactJwsResult> {
  // A compact serialization has no unprotected header, whatever the options carry
  const {
    encodedProtectedHeader,
    encodedPayload,
    unprotectedHeader: _,
    ...result
  } = await signJwsPart({
    ...options,
    unprotectedHeader: undefined,
    serialization: 'compact',
  })

  return {
    compact: `${encodedProtectedHeader}.${options.detachPayload ? '' : encodedPayload}.${result.signature}`,
    ...result,
  }
}

/**
 * Signs a JWS in flattened JSON serialization, which can carry an unprotected header.
 *
 * @throws See {@link signCompactJws}, except that an unencoded payload is not limited to printable ASCII.
 * @throws JoseError with an issue for each way the unprotected header is not valid, e.g. when it is not an object or
 *   has `crit`.
 * @throws JoseError with an `invalid_argument` issue if a parameter is in both the protected and the unprotected
 *   header, or `b64` is in the unprotected header.
 * @see https://www.rfc-editor.org/rfc/rfc7515#section-7.2.2
 */
export async function signFlattenedJws(options: SignFlattenedJwsOptions): Promise<SignFlattenedJwsResult> {
  const { encodedProtectedHeader, encodedPayload, unprotectedHeader, ...result } = await signJwsPart({
    ...options,
    serialization: 'json',
  })

  return {
    jws: {
      ...(options.detachPayload ? {} : { payload: encodedPayload }),
      protected: encodedProtectedHeader,
      ...(unprotectedHeader ? { header: unprotectedHeader } : {}),
      signature: result.signature,
    },
    ...result,
  }
}

/**
 * Signs a JWS in general JSON serialization: one payload with one or more signatures.
 *
 * @throws See {@link signFlattenedJws}.
 * @throws JoseError with an `invalid_argument` issue if there are no signatures, or they do not agree on `b64`, as
 *   they share the payload.
 * @see https://www.rfc-editor.org/rfc/rfc7515#section-7.2.1
 */
export async function signGeneralJws(options: SignGeneralJwsOptions): Promise<SignGeneralJwsResult> {
  if (options.signatures.length === 0) {
    throw new JoseError('Unable to sign the JWS, a general JSON serialization needs at least one signature.', {
      code: 'invalid_argument',
      path: ['signatures'],
      context: { argument: 'signatures' },
    })
  }
  // RFC 7797 section 3: the signatures share the payload, so they must agree on `b64`
  if (new Set(options.signatures.map(({ protectedHeader }) => protectedHeader.b64 ?? true)).size > 1) {
    throw new JoseError(
      'Unable to sign the JWS, the signatures of a general JSON serialization must all use the same b64 value.',
      { code: 'invalid_argument', path: ['signatures'], context: { argument: 'signatures' } }
    )
  }

  const parts = []
  for (const signature of options.signatures) {
    parts.push(
      await signJwsPart({
        ...signature,
        payload: options.payload,
        encodePayload: options.encodePayload,
        signJwsCallback: options.signJwsCallback,
        serialization: 'json',
      })
    )
  }

  const [{ encodedPayload }] = parts
  return {
    jws: {
      ...(options.detachPayload ? {} : { payload: encodedPayload }),
      signatures: parts.map(({ encodedProtectedHeader, unprotectedHeader, signature }) => ({
        protected: encodedProtectedHeader,
        ...(unprotectedHeader ? { header: unprotectedHeader } : {}),
        signature,
      })),
    },
    signatures: parts.map(({ signature, signingInput, signerJwk }) => ({ signature, signingInput, signerJwk })),
  }
}

/** Validates the headers and signs the payload with them, for any serialization. */
async function signJwsPart(
  options: Omit<SignFlattenedJwsOptions, 'detachPayload'> & {
    serialization: 'compact' | 'json'
    detachPayload?: boolean
  }
) {
  const protectedHeader = parseWithErrorHandling(
    zJwsProtectedHeader,
    options.protectedHeader,
    'Unable to sign the JWS, invalid header',
    JoseError
  )
  // RFC 7515 section 7.2.1: an empty unprotected header is left out
  const unprotectedHeader =
    options.unprotectedHeader && Object.keys(options.unprotectedHeader).length > 0
      ? parseWithErrorHandling(
          zJwsUnprotectedHeader,
          options.unprotectedHeader,
          'Unable to sign the JWS, invalid unprotected header',
          JoseError
        )
      : undefined

  // RFC 7515 section 7.2.1: the protected and the unprotected header are disjoint
  const duplicates = Object.keys(unprotectedHeader ?? {}).filter((name) => hasOwn(protectedHeader, name))
  if (duplicates.length > 0) {
    throw new JoseError(
      `Unable to sign the JWS, the header parameter(s) ${duplicates.map((name) => `'${name}'`).join(', ')} are in both the protected and the unprotected header.`,
      { code: 'invalid_argument', path: [duplicates[0]], context: { argument: 'unprotectedHeader' } }
    )
  }
  // RFC 7797 section 3: `b64` must be integrity protected. `parseJws` ignores it in the unprotected header.
  if (unprotectedHeader && hasOwn(unprotectedHeader, 'b64')) {
    throw new JoseError(
      `Unable to sign the JWS, the header parameter 'b64' has to be in the protected header, as it must be integrity protected.`,
      { code: 'invalid_argument', path: ['b64'], context: { argument: 'unprotectedHeader' } }
    )
  }

  // A producer understands what it marks critical
  assertCriticalHeaderParameters({
    protectedHeader,
    unprotectedHeader,
    understoodCriticalParameters: protectedHeader.crit ?? [],
  })

  if (options.signer.alg !== protectedHeader.alg) {
    throw new JoseError(
      `Unable to sign the JWS, the header says alg '${protectedHeader.alg}' but the signer signs with alg '${options.signer.alg}'.`,
      { code: 'invalid_argument', path: ['alg'], context: { argument: 'signer' } }
    )
  }

  const jwtPayload =
    typeof options.payload === 'object' && !(options.payload instanceof Uint8Array) ? options.payload : undefined
  assertHeaderIdentifiesSigner(
    protectedHeader,
    options.signer,
    typeof jwtPayload?.iss === 'string' ? jwtPayload.iss : undefined
  )

  const isBase64UrlEncoded = isPayloadBase64UrlEncoded(protectedHeader)

  let payload: Uint8Array
  let encodedPayload: string
  if (isBase64UrlEncoded && options.encodePayload === false) {
    if (typeof options.payload !== 'string' || !zBase64Url.safeParse(options.payload).success) {
      throw new JoseError(
        `Unable to sign the JWS, with 'encodePayload' false the payload must be a base64url string.`,
        { code: 'invalid_argument', path: ['payload'], context: { argument: 'payload' } }
      )
    }
    encodedPayload = options.payload
    payload = base64url.decode(encodedPayload)
  } else {
    payload =
      typeof options.payload === 'string'
        ? stringToBytes(options.payload)
        : options.payload instanceof Uint8Array
          ? options.payload
          : stringToBytes(JSON.stringify(options.payload))
    encodedPayload = isBase64UrlEncoded ? base64url.encode(payload) : decodeUnencodedPayload(payload)
  }

  const encodedProtectedHeader = encodeBase64UrlJson(protectedHeader)
  const signingInput = `${encodedProtectedHeader}.${encodedPayload}`

  // RFC 7797 section 5.2
  const compactPayloadIssue =
    options.serialization === 'compact' && !isBase64UrlEncoded && !options.detachPayload
      ? unencodedCompactPayloadIssue(encodedPayload)
      : undefined
  if (compactPayloadIssue) {
    throw new JoseError(
      `Unable to sign the JWS. ${compactPayloadIssue} Detach the payload, or leave out 'b64' so that it is base64url encoded.`,
      { code: 'invalid_argument', path: ['payload'], context: { argument: 'payload' } }
    )
  }

  const { signature, signerJwk } = await options.signJwsCallback(options.signer, {
    signingInput,
    signingInputBytes: stringToBytes(signingInput),
    protectedHeader,
    unprotectedHeader,
    payload,
    jwtPayload,
  })

  // The signature is written into the token as it is, so it has to be what a parser accepts there
  if (!zBase64Url.min(1).safeParse(signature).success) {
    throw new JoseError(
      'Unable to sign the JWS, the signature returned by the signing callback is not a non-empty base64url string.',
      { code: 'invalid_argument', path: ['signature'], context: { argument: 'signJwsCallback' } }
    )
  }

  return { encodedProtectedHeader, encodedPayload, unprotectedHeader, signature, signingInput, signerJwk }
}
