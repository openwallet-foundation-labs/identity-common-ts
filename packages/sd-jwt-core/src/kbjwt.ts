import type { BaseSchema } from '@owf/identity-common'
import {
  calculateJwkThumbprint,
  isSameJwk,
  type Jwk,
  type JwsSigner,
  type JwsSignerWithJwk,
  type JwtConfirmation,
  type VerifyJwsCallback,
} from '@owf/jose'
import type z from 'zod'
import { Jwt, type JwtData, type JwtDecodeOptions } from './jwt'
import type { Hasher } from './types'
import { SdJwtError } from './utils'
import { toSdJwtError } from './utils/error-mapping'
import { zKbJwtHeader, zKbJwtPayload } from './z-kb-jwt'

/**
 * The signer of a key binding JWT: the key the SD-JWT is bound to, as named by its `cnf` claim.
 *
 * - `jwk` is the key itself, and the key the callback verified with has to be that key.
 * - `jkt` is the RFC 7638 SHA-256 thumbprint of the key, which the key the callback verified with has
 *   to have. The SD-JWT does not carry the key itself, so the callback resolves it.
 * - `kid` is a key id only the callback can resolve, so it is the `kid` of a `custom` signer, and the
 *   callback binds the key to it.
 *
 * A `cnf` that names the key in none of these ways is rejected: neither this library nor the callback
 * could tell whether the key binding JWT was signed with the key the SD-JWT is bound to.
 */
const keyBindingSignerFromConfirmation = (cnf: JwtConfirmation, alg: string): JwsSigner => {
  if (cnf.jwk) return { method: 'jwk', alg, publicJwk: cnf.jwk }

  if (cnf.jkt === undefined && cnf.kid === undefined) {
    const members = Object.keys(cnf).map((member) => `'${member}'`)
    throw new SdJwtError(
      `Verify Error: the cnf claim names the key with ${members.length > 0 ? members.join(', ') : 'no member'}, which the Key Binding JWT cannot be verified against. The key has to be named by a 'jwk', 'jkt' or 'kid'.`,
      { code: 'key_not_found', path: ['kbJwt', 'cnf'] }
    )
  }

  return { method: 'custom', alg, kid: cnf.kid }
}

/** The RFC 7638 SHA-256 thumbprint of a key, which is what the `jkt` of a `cnf` claim holds. */
const jwkSha256Thumbprint = (jwk: Jwk, hasher: Hasher) =>
  calculateJwkThumbprint({ jwk, hashAlgorithm: 'sha-256', hashCallback: hasher }).catch((error: unknown) => {
    throw toSdJwtError(error, 'kbJwt')
  })

export interface VerifyKbJwtOptions {
  /** Verifies the signature of the key binding JWT. */
  verifyJws: VerifyJwsCallback

  /**
   * The `cnf` claim of the SD-JWT the key binding JWT is for, once its disclosures are processed: the key the key
   * binding JWT must be signed with.
   */
  cnf: JwtConfirmation | undefined

  /** The nonce the verifier issued for the presentation. */
  nonce: string

  /**
   * Computes the thumbprint of the key the key binding JWT was verified with, which is required when
   * the `cnf` claim names the key by its `jkt`.
   */
  hasher?: Hasher

  /** The value(s) `aud` is accepted with. */
  expectedAudience?: string | string[]

  /**
   * The algorithms the key binding JWT may be signed with. `none` and symmetric algorithms are always
   * rejected.
   */
  allowedAlgorithms?: ReadonlyArray<string>

  /** The maximum age of the key binding JWT in seconds, counted from `iat`. */
  maxAgeSeconds?: number

  /** The time the key binding JWT is verified at. Defaults to the current time. */
  now?: Date

  /**
   * Clock tolerance in seconds.
   *
   * @default 0
   */
  skewSeconds?: number
}

export class KbJwt<
  HeaderSchema extends BaseSchema = typeof zKbJwtHeader,
  PayloadSchema extends BaseSchema = typeof zKbJwtPayload,
> extends Jwt<HeaderSchema, PayloadSchema> {
  /** The issues of a Key Binding JWT are below `kbJwt`, which gives a failure the `KEY_BINDING_*` codes of `safeVerify`. */
  protected readonly issuePath: ReadonlyArray<string | number> = ['kbJwt']

  /**
   * A key binding JWT. It is validated with `zKbJwtHeader` and `zKbJwtPayload` unless
   * other schemas are passed.
   */
  constructor(data?: JwtData<HeaderSchema, PayloadSchema>) {
    super({
      ...data,
      headerSchema: data?.headerSchema ?? (zKbJwtHeader as BaseSchema as HeaderSchema),
      payloadSchema: data?.payloadSchema ?? (zKbJwtPayload as BaseSchema as PayloadSchema),
    })
  }

  /**
   * Verifies the key binding JWT: that it is one, that its `nonce`, `aud` and `iat` are the expected
   * ones, and that it is signed by the key the SD-JWT is bound to.
   *
   * The signer is established from the `cnf` claim of the SD-JWT. When `cnf` carries a `jwk` the key
   * the callback verified with must be that key, and when it carries a `jkt` it must be the key with
   * that thumbprint. A `kid` is passed to the callback, which binds the key to it. A `cnf` without any
   * of these is rejected.
   *
   * Only the options of the key binding JWT apply: the expected issuer, subject or vct of the SD-JWT
   * do not.
   *
   * @throws SdJwtError with its issues below `kbJwt`, e.g. `expired` at `['kbJwt', 'iat']` for a Key
   *   Binding JWT older than `maxAgeSeconds`. A `cnf` claim that names no key it can be verified against is
   *   `key_not_found`, and a key that is not the one it names `invalid_signature`.
   */
  public async verifyKb(options: VerifyKbJwtOptions): Promise<{
    header: z.infer<HeaderSchema>
    payload: z.infer<PayloadSchema>
    signer: JwsSignerWithJwk
  }> {
    const alg = (this.header as { alg?: unknown } | undefined)?.alg
    if (typeof alg !== 'string') {
      throw new SdJwtError('Verify Error: Invalid JWT', {
        code: 'missing_value',
        path: ['kbJwt', 'alg'],
        context: { expected: 'string' },
      })
    }

    // The key the Key Binding JWT is verified against is named by the cnf claim of the SD-JWT
    const { cnf } = options
    if (cnf === undefined) {
      throw new SdJwtError(
        'Verify Error: the SD-JWT has no cnf claim, so there is no key the Key Binding JWT can be verified against',
        { code: 'key_not_found', path: ['kbJwt'] }
      )
    }
    const signer = keyBindingSignerFromConfirmation(cnf, alg)
    const { hasher } = options
    if (cnf.jkt !== undefined && !hasher) {
      throw new SdJwtError(
        'Verify Error: the cnf claim names the key by its thumbprint, and a hasher is required to compute the thumbprint of the key the Key Binding JWT is verified with',
        { code: 'invalid_argument', path: ['kbJwt'], context: { argument: 'hasher' } }
      )
    }

    const result = await this.verify(
      { verifyJws: options.verifyJws, signer },
      {
        now: options.now,
        skewSeconds: options.skewSeconds ?? 0,
        expectedNonce: options.nonce,
        expectedAudience: options.expectedAudience,
        allowedAlgorithms: options.allowedAlgorithms,
        maxAgeSeconds: options.maxAgeSeconds,
        errorMessage: 'Verify Error: Invalid Key Binding JWT.',
      }
    )

    // The callback is told which key to verify against, but whether it did is only known from the key
    // it reports. A key binding JWT signed by any other key does not show possession of the bound key.
    if (cnf.jwk && !isSameJwk(result.signer.publicJwk, cnf.jwk)) {
      throw new SdJwtError(
        'Verify Error: the Key Binding JWT was not verified with the key in the cnf claim of the SD-JWT.',
        { code: 'invalid_signature', path: ['kbJwt'], context: { alg } }
      )
    }
    if (cnf.jkt !== undefined && hasher && (await jwkSha256Thumbprint(result.signer.publicJwk, hasher)) !== cnf.jkt) {
      throw new SdJwtError(
        'Verify Error: the Key Binding JWT was not verified with the key whose thumbprint is the jkt in the cnf claim of the SD-JWT.',
        { code: 'invalid_signature', path: ['kbJwt'], context: { alg } }
      )
    }

    return result
  }

  // This function is for creating KbJwt object for verify properly
  public static fromKbEncode<
    HeaderSchema extends BaseSchema = typeof zKbJwtHeader,
    PayloadSchema extends BaseSchema = typeof zKbJwtPayload,
  >(encodedJwt: string, options?: JwtDecodeOptions<HeaderSchema, PayloadSchema>): KbJwt<HeaderSchema, PayloadSchema> {
    return new KbJwt<HeaderSchema, PayloadSchema>(options).decode(encodedJwt)
  }
}
