import { type BaseSchema, secondsToDate } from '@owf/identity-common'
import {
  type JwsSigner,
  type JwsSignerMethod,
  type JwsSignerWithJwk,
  type MarkOptional,
  type SignJwsCallback,
  signJwt,
  type VerifyJwsCallback,
  type VerifyJwtClaimsOptions,
  type VerifyJwtOptions,
  verifyJwt,
  zJwtHeader,
  zJwtPayload,
} from '@owf/jose'
import type z from 'zod'
import { decodeJwt as decodeCompactJwt } from './decode'
import { type JwtRole, toJwtTimeClaimError } from './time-claim-error'
import type { Base64urlString } from './types'
import { SdJwtError } from './utils'

/**
 * The clock skew {@link Jwt.verify} allows unless `skewSeconds` says otherwise, which is the default
 * of `@owf/jose`. It is passed explicitly, so that a failed time check reports the skew it applied.
 */
const DEFAULT_JWT_SKEW_SECONDS = 30

/** Signs a JWT through a `@owf/jose` sign callback. The `alg` of the header is taken from the signer. */
export type JwtSigning = {
  signJws: SignJwsCallback
  signer: JwsSigner
}

/** Verifies a JWT through a `@owf/jose` verify callback. */
export type JwtVerification = {
  verifyJws: VerifyJwsCallback

  /** The signer to verify against. Established from the header when not provided. */
  signer?: JwsSigner

  /** The signer methods accepted when the signer is established from the header. */
  allowedSignerMethods?: ReadonlyArray<JwsSignerMethod>
}

/** The header of a JWT that is still to be signed: `alg` is taken from the signer. */
export type JwtHeaderInput<HeaderSchema extends BaseSchema> = MarkOptional<z.input<HeaderSchema>, 'alg'>

export type JwtData<HeaderSchema extends BaseSchema, PayloadSchema extends BaseSchema> = {
  header?: JwtHeaderInput<HeaderSchema>
  payload?: z.input<PayloadSchema>

  /**
   * Schema the header is validated with — before it is signed, and when it is decoded or verified —
   * on top of `zJwtHeader`. The header is typed from it.
   */
  headerSchema?: HeaderSchema

  /**
   * Schema the payload is validated with — before it is signed, and when it is decoded or verified —
   * on top of `zJwtPayload`. The payload is typed from it.
   */
  payloadSchema?: PayloadSchema
}

export type JwtDecodeOptions<HeaderSchema extends BaseSchema, PayloadSchema extends BaseSchema> = Pick<
  JwtData<HeaderSchema, PayloadSchema>,
  'headerSchema' | 'payloadSchema'
>

/**
 * The options of {@link Jwt.verify}: the `@owf/jose` options for verifying the algorithm, the `crit`
 * header parameters and the claims. Note that `@owf/jose` applies a clock skew of 30 seconds unless
 * `skewSeconds` says otherwise.
 */
export type JwtVerifyOptions = Omit<
  VerifyJwtOptions<undefined, undefined>,
  'jwt' | 'verifyJwsCallback' | 'headerSchema' | 'payloadSchema' | 'signer' | 'allowedSignerMethods'
>

/**
 * Options for the SD-JWT verifier
 */
export type VerifierOptions = {
  /**
   * current time in seconds since epoch
   */
  currentDate?: number

  /**
   * allowed skew for the current time in seconds. Positive value that will lower the iat and nbf checks, and increase the exp check.
   */
  skewSeconds?: number

  /**
   * required claim keys for the payload.
   * If the payload does not contain these keys, the verification will fail. The keys are those of the
   * claims as they were disclosed, not as the decoded payload schema of the instance returns them.
   */
  requiredClaimKeys?: string[]

  /**
   * Expected audience for the processed SD-JWT payload.
   */
  expectedAudience?: string | string[]

  /**
   * Expected issuer for the processed SD-JWT payload.
   */
  expectedIssuer?: string | string[]

  /**
   * Expected subject for the processed SD-JWT payload.
   */
  expectedSubject?: string | string[]

  /**
   * Maximum acceptable age of the issuer-signed JWT in seconds, measured from iat.
   */
  maxAgeSeconds?: number

  /**
   * Expected Verifiable Credential Type (vct) for the processed SD-JWT payload.
   */
  expectedVct?: string | string[]

  /**
   * Allowed JOSE algorithms for issuer-signed JWTs. `none` is always rejected.
   * It does not apply to the Key Binding JWT, use `allowedKeyBindingAlgorithms` for that.
   */
  allowedIssuerAlgorithms?: string[]

  /**
   * Allowed JOSE algorithms for the Key Binding JWT. `none` is always rejected.
   */
  allowedKeyBindingAlgorithms?: string[]

  /**
   * Whether a symmetric algorithm (`HS256`, `HS384`, `HS512`) is accepted for the issuer-signed JWT.
   * With a symmetric algorithm every party that can verify a token can also issue one.
   *
   * @default false
   */
  allowSymmetricAlgorithms?: boolean

  /**
   * The signer methods accepted for the issuer-signed JWT, when its signer is established from its
   * header.
   */
  allowedIssuerSignerMethods?: ReadonlyArray<JwsSignerMethod>

  /**
   * The header parameters the caller understands when the issuer-signed JWT marks them critical. A
   * JWT with a `crit` parameter that is not listed here is rejected.
   */
  understoodCriticalParameters?: ReadonlyArray<string>

  /**
   * nonce used to verify the key binding jwt to prevent replay attacks.
   */
  keyBindingNonce?: string

  /**
   * Expected audience for the Key Binding JWT.
   */
  expectedKeyBindingAudience?: string | string[]

  /**
   * Maximum acceptable age of the Key Binding JWT, in seconds.
   */
  keyBindingMaxAgeSeconds?: number

  /**
   * disable the verification of the status claim in the payload.
   *
   * @default false
   */
  disableStatusVerification?: boolean
}

/**
 * The time options of {@link VerifierOptions}, as `@owf/jose` takes them. They are the only options
 * that apply to the Key Binding JWT and the Status List Token too: the others are about the
 * credential.
 *
 * NOTE: the skew defaults to 0 rather than the 30 seconds `@owf/jose` applies, as the caller of an
 * SD-JWT verification decides the tolerance and this package has never applied one.
 */
export const getJwtTimeValidationOptions = (
  options?: VerifierOptions
): Required<Pick<VerifyJwtClaimsOptions, 'now' | 'skewSeconds'>> => ({
  now: options?.currentDate !== undefined ? secondsToDate(options.currentDate) : new Date(),
  skewSeconds: options?.skewSeconds ?? 0,
})

/**
 * A JWT, whose header and payload are typed from — and validated with — the schemas it is created or
 * decoded with.
 *
 * A JWT is never serialized by this class: it is signed and verified with `@owf/jose`, and encoded
 * exactly as it was signed or received.
 */
export class Jwt<
  HeaderSchema extends BaseSchema = typeof zJwtHeader,
  PayloadSchema extends BaseSchema = typeof zJwtPayload,
> {
  /** The header. `alg` is only known once the JWT is signed or decoded. */
  public header?: z.infer<HeaderSchema>
  public payload?: z.infer<PayloadSchema>
  public signature?: Base64urlString

  protected readonly headerSchema: HeaderSchema
  protected readonly payloadSchema: PayloadSchema
  private encoded?: string

  /** The JWT this is, which selects the error codes of a failed time check. */
  protected readonly role: JwtRole = 'jwt'

  constructor(data?: JwtData<HeaderSchema, PayloadSchema>) {
    this.header = data?.header as z.infer<HeaderSchema> | undefined
    this.payload = data?.payload as z.infer<PayloadSchema> | undefined
    this.headerSchema = data?.headerSchema ?? (zJwtHeader as BaseSchema as HeaderSchema)
    this.payloadSchema = data?.payloadSchema ?? (zJwtPayload as BaseSchema as PayloadSchema)
  }

  public static decodeJwt<
    HeaderSchema extends BaseSchema = typeof zJwtHeader,
    PayloadSchema extends BaseSchema = typeof zJwtPayload,
  >(jwt: string, options?: JwtDecodeOptions<HeaderSchema, PayloadSchema>) {
    return decodeCompactJwt(jwt, options)
  }

  public static fromEncode<
    HeaderSchema extends BaseSchema = typeof zJwtHeader,
    PayloadSchema extends BaseSchema = typeof zJwtPayload,
  >(encodedJwt: string, options?: JwtDecodeOptions<HeaderSchema, PayloadSchema>): Jwt<HeaderSchema, PayloadSchema> {
    return new Jwt<HeaderSchema, PayloadSchema>(options).decode(encodedJwt)
  }

  /** Sets the header, payload and signature from a compact JWT, validated with the schemas of this JWT. */
  protected decode(encodedJwt: string): this {
    const { header, payload, signature } = decodeCompactJwt(encodedJwt, {
      headerSchema: this.headerSchema,
      payloadSchema: this.payloadSchema,
    })

    this.header = header
    this.payload = payload
    this.signature = signature
    this.encoded = encodedJwt
    return this
  }

  /** Replaces the header. The JWT has to be signed again, so the signature is cleared. */
  public setHeader(header: JwtHeaderInput<HeaderSchema>): this {
    this.header = header as z.infer<HeaderSchema>
    this.signature = undefined
    this.encoded = undefined
    return this
  }

  /** Replaces the payload. The JWT has to be signed again, so the signature is cleared. */
  public setPayload(payload: z.input<PayloadSchema>): this {
    this.payload = payload as z.infer<PayloadSchema>
    this.signature = undefined
    this.encoded = undefined
    return this
  }

  /**
   * Signs the JWT with `@owf/jose`. The header and payload are validated against the schemas of the
   * JWT before they are signed, and `alg` is taken from the signer.
   *
   * @returns the compact JWT.
   */
  public async sign({ signJws, signer }: JwtSigning): Promise<string> {
    if (!this.payload) {
      throw new SdJwtError('Sign Error: Invalid JWT')
    }

    const signed = await signJwt({
      // `alg` is taken from the signer, so a JWT without further header parameters has no header yet
      header: this.header ?? {},
      payload: this.payload,
      headerSchema: this.headerSchema as BaseSchema,
      payloadSchema: this.payloadSchema as BaseSchema,
      signer,
      signJwsCallback: signJws,
    })

    this.header = signed.header
    this.payload = signed.payload
    this.encoded = signed.jwt
    this.signature = signed.jwt.split('.')[2]
    return signed.jwt
  }

  /**
   * The compact JWT, exactly as it was signed or decoded.
   *
   * A JWT is never re-serialized from its header and payload: the signature is over the bytes it was
   * created with, and serializing the same header again does not have to produce the same bytes.
   */
  public encodeJwt(): string {
    if (!this.encoded) {
      throw new SdJwtError('Serialize Error: the JWT is not signed. Sign it, or create it with fromEncode.')
    }

    return this.encoded
  }

  /**
   * Verifies the JWT with `@owf/jose`: the signature over the JWT as it was signed or received, the
   * algorithm, the `crit` header parameters, and the claims.
   *
   * A failed `iat`, `nbf`, `exp` or maximum age check is a `JwtTimeClaimError`, which carries the
   * values the check compared.
   */
  public async verify(
    verification: JwtVerification,
    options?: JwtVerifyOptions
  ): Promise<{ header: z.infer<HeaderSchema>; payload: z.infer<PayloadSchema>; signer: JwsSignerWithJwk }> {
    const now = options?.now ?? new Date()
    const skewSeconds = options?.skewSeconds ?? DEFAULT_JWT_SKEW_SECONDS

    try {
      const { header, payload, signer } = await verifyJwt({
        ...options,
        now,
        skewSeconds,
        jwt: this.encodeJwt(),
        headerSchema: this.headerSchema as BaseSchema,
        payloadSchema: this.payloadSchema as BaseSchema,
        verifyJwsCallback: verification.verifyJws,
        signer: verification.signer,
        allowedSignerMethods: verification.allowedSignerMethods,
      })

      return { header, payload, signer }
    } catch (error) {
      throw toJwtTimeClaimError(error, {
        role: this.role,
        payload: this.payload as Record<string, unknown> | undefined,
        now,
        skewSeconds,
        maxAgeSeconds: options?.maxAgeSeconds,
      })
    }
  }
}
