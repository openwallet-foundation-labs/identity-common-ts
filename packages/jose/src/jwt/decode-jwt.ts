import { type BaseSchema, parseWithErrorHandling } from '@owf/identity-common'
import z from 'zod'
import { JoseError } from '../error'
import { isHpkeIntegratedEncryptionAlgorithm } from '../jwa/algorithms'
import { zJweHeader } from '../jwe/z-jwe'
import { parseJws } from '../jws/parse-jws'
import { decodeBase64UrlJsonObject } from '../utils/encoding'
import type { InferSchemaOrDefaultOutput } from '../utils/zod'
import { type JwtHeader, type JwtPayload, zJwtHeader, zJwtPayload } from './z-jwt'

export interface DecodeJwtOptions<
  HeaderSchema extends BaseSchema | undefined,
  PayloadSchema extends BaseSchema | undefined,
> {
  /** The compact encoded JWT. */
  jwt: string

  /**
   * Schema to validate the header with, on top of {@link zJwtHeader}, which is always applied.
   */
  headerSchema?: HeaderSchema

  /**
   * Schema to validate the payload with, on top of {@link zJwtPayload}, which is always applied so
   * that a registered claim always has the shape RFC 7519 gives it.
   */
  payloadSchema?: PayloadSchema

  /** The critical header parameters the caller understands, or `'any'`, see {@link parseJws}. */
  understoodCriticalParameters?: ReadonlyArray<string> | 'any'
}

export interface DecodeJwtResult<
  HeaderSchema extends BaseSchema | undefined = undefined,
  PayloadSchema extends BaseSchema | undefined = undefined,
> {
  /** The header, as `headerSchema` returned it. */
  header: InferSchemaOrDefaultOutput<HeaderSchema, typeof zJwtHeader>

  /** The claims set, as `payloadSchema` returned it. */
  payload: InferSchemaOrDefaultOutput<PayloadSchema, typeof zJwtPayload>

  /**
   * The header as validated against {@link zJwtHeader} alone, whatever `headerSchema` was given.
   *
   * `verifyJwt` makes its checks on this rather than on {@link header}: a schema of the caller's can
   * drop or change the parameters the checks depend on.
   */
  registeredHeader: JwtHeader

  /**
   * The claims set as validated against {@link zJwtPayload} alone, whatever `payloadSchema` was given.
   *
   * `verifyJwt` verifies the claims on this rather than on {@link payload}, so that a schema that
   * drops `exp` or fills in `iat` cannot change the outcome.
   */
  registeredPayload: JwtPayload

  /** The claims set as bytes, exactly as they were carried in the token. */
  payloadBytes: Uint8Array

  /** The signature, base64url encoded. */
  signature: string

  /** The bytes covered by the signature, as an ASCII string. */
  signingInput: string

  /** The compact JWT that was decoded. */
  compact: string
}

/**
 * Decodes a JWT and validates its header and payload, without verifying the signature.
 *
 * Everything is decoded through `@owf/identity-common`, so a token with an invalid base64url
 * alphabet, invalid UTF-8 or invalid JSON is rejected rather than being decoded into something that
 * looks close enough.
 *
 * @throws JoseError with an `invalid_format` issue at the part if the JWT is not well-formed.
 * @throws JoseError with a `unsupported` issue at `b64` if the header sets `b64` to false.
 * @throws JoseError with an issue for each way the header or payload does not validate.
 */
export function decodeJwt<
  HeaderSchema extends BaseSchema | undefined = undefined,
  PayloadSchema extends BaseSchema | undefined = undefined,
>(options: DecodeJwtOptions<HeaderSchema, PayloadSchema>): DecodeJwtResult<HeaderSchema, PayloadSchema> {
  const jws = parseJws({
    jws: options.jwt,
    protectedHeaderSchema: options.headerSchema,
    understoodCriticalParameters: options.understoodCriticalParameters,
  })

  // RFC 7519 defines the claims set as base64url encoded JSON, so RFC 7797's unencoded payload is
  // not a JWT. Allowing it would mean a token whose claims are not where a JWT's claims are.
  if (jws.registeredProtectedHeader.b64 === false) {
    throw new JoseError(
      `Unable to decode the JWT, its header sets 'b64' to false. An unencoded payload is not valid for a JWT.`,
      { code: 'unsupported', path: ['b64'] }
    )
  }

  if (jws.encodedPayload === '') {
    throw new JoseError('Unable to decode the JWT, it does not contain a payload', {
      code: 'invalid_format',
      path: ['payload'],
      context: { format: 'jwt' },
    })
  }

  const payloadJson = decodeBase64UrlJsonObject(jws.encodedPayload, 'JWT payload', ['payload'])

  // Always validated against the registered claims, and only then against the caller's schema: a
  // schema describing a profile's own claims must not be able to leave `exp` unchecked as a number.
  const registeredPayload = parseWithErrorHandling(zJwtPayload, payloadJson, 'Invalid JWT payload', JoseError)
  const payload = parseWithErrorHandling(
    options.payloadSchema ?? zJwtPayload,
    payloadJson,
    'Invalid JWT payload',
    JoseError
  )

  return {
    header: jws.protectedHeader as InferSchemaOrDefaultOutput<HeaderSchema, typeof zJwtHeader>,
    payload: payload as InferSchemaOrDefaultOutput<PayloadSchema, typeof zJwtPayload>,
    registeredHeader: jws.registeredProtectedHeader,
    registeredPayload,
    payloadBytes: jws.payload,
    signature: jws.signature,
    signingInput: jws.signingInput,
    compact: options.jwt,
  }
}

export interface DecodeJwtHeaderOptions<HeaderSchema extends BaseSchema | undefined> {
  /** The compact encoded JWT or JWE. */
  jwt: string

  /**
   * Schema to validate the header with, on top of {@link zJwtHeader} — and {@link zJweHeader} for a
   * JWE, without `enc` for HPKE integrated encryption — which are always applied.
   */
  headerSchema?: HeaderSchema
}

// With integrated encryption the `alg` also encrypts the content, and the JWE Encrypted Key carries the `ek`
// (draft-ietf-jose-hpke-encrypt-22 Section 5)
const zJweIntegratedEncryptionHeader = z
  .object({
    ...zJweHeader.shape,
    enc: z.never({ error: `'enc' is not allowed with HPKE integrated encryption` }).optional(),
    ek: z.never({ error: `'ek' is not allowed with HPKE integrated encryption` }).optional(),
  })
  .loose()

/**
 * Decodes and validates only the header of a compact JWT or JWE.
 *
 * Useful when the header decides what to do next — which key to look up, or how to decrypt — and the
 * rest of the token cannot be read yet. Of the other parts of a JWE it only checks which ones are empty,
 * as that depends on the `alg`.
 *
 * @throws JoseError with an `invalid_format` issue at the part if the token is not well-formed.
 * @throws JoseError with an issue for each way the header does not validate.
 */
export function decodeJwtHeader<HeaderSchema extends BaseSchema | undefined = undefined>(
  options: DecodeJwtHeaderOptions<HeaderSchema>
): { header: InferSchemaOrDefaultOutput<HeaderSchema, typeof zJwtHeader> } {
  const parts = options.jwt.split('.')

  // Three parts for a JWS, five for a JWE.
  if (parts.length !== 3 && parts.length !== 5) {
    throw new JoseError(
      'Unable to decode the header, the token is neither a compact JWS (three parts) nor a compact JWE (five parts)',
      { code: 'invalid_format', context: { format: 'jwt' } }
    )
  }

  const headerJson = decodeBase64UrlJsonObject(parts[0], 'header', ['protected'])

  // Always validated against the registered header parameters, and only then against the caller's
  // schema, the way `decodeJwt` validates a header: a schema of the caller's must not be able to let
  // `alg: none` or a private `jwk` through. A JWE is held to the JWE header parameters as well, which
  // require `enc`, except for integrated encryption, and an `epk` that is a public key.
  const registeredHeader = parseWithErrorHandling(zJwtHeader, headerJson, 'Invalid header', JoseError)
  if (parts.length === 5) {
    const [, encryptedKey, iv, ciphertext, tag] = parts

    if (isHpkeIntegratedEncryptionAlgorithm(registeredHeader.alg)) {
      parseWithErrorHandling(zJweIntegratedEncryptionHeader, headerJson, 'Invalid JWE header', JoseError)

      if (!encryptedKey || iv || !ciphertext || tag) {
        throw new JoseError(
          'Unable to decode the header, a JWE with HPKE integrated encryption must only have an encrypted key and a ciphertext',
          { code: 'invalid_format', context: { format: 'jwt' } }
        )
      }
    } else {
      parseWithErrorHandling(zJweHeader, headerJson, 'Invalid JWE header', JoseError)

      if (!iv || !tag) {
        throw new JoseError('Unable to decode the header, the JWE has no initialization vector or authentication tag', {
          code: 'invalid_format',
          context: { format: 'jwt' },
        })
      }
    }
  }
  const header = options.headerSchema
    ? parseWithErrorHandling(options.headerSchema, headerJson, 'Invalid header', JoseError)
    : registeredHeader

  return { header: header as InferSchemaOrDefaultOutput<HeaderSchema, typeof zJwtHeader> }
}
