import { addValidationIssue, zNonEmptyString } from '@owf/identity-common'
import z from 'zod'
import { validateKeyParameters } from './key-parameters'
import { zX5c } from './z-x5c'

/**
 * The JWK members that hold private or symmetric key material. `k` is the whole secret of an `oct` key, `priv` the
 * private key of an `AKP` key.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7518#section-6
 */
export const jwkPrivateMembers = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'] as const

/** The members of a JWK with any `kty`. The parameters are not validated against the key type. */
const zJwkMembers = z
  .object({
    kty: zNonEmptyString,

    // Common parameters
    use: zNonEmptyString.optional(),
    key_ops: z.array(zNonEmptyString).optional(),
    alg: zNonEmptyString.optional(),
    kid: zNonEmptyString.optional(),
    x5u: zNonEmptyString.optional(),
    x5c: zX5c.optional(),
    x5t: zNonEmptyString.optional(),
    'x5t#S256': zNonEmptyString.optional(),
    ext: z.boolean().optional(),

    // EC and OKP
    crv: zNonEmptyString.optional(),
    x: zNonEmptyString.optional(),
    y: zNonEmptyString.optional(),

    // RSA
    n: zNonEmptyString.optional(),
    e: zNonEmptyString.optional(),

    // Private and symmetric key material
    d: zNonEmptyString.optional(),
    p: zNonEmptyString.optional(),
    q: zNonEmptyString.optional(),
    dp: zNonEmptyString.optional(),
    dq: zNonEmptyString.optional(),
    qi: zNonEmptyString.optional(),
    oth: z
      .array(
        z
          .object({
            r: zNonEmptyString.optional(),
            d: zNonEmptyString.optional(),
            t: zNonEmptyString.optional(),
          })
          .loose()
      )
      .optional(),
    k: zNonEmptyString.optional(),
    priv: zNonEmptyString.optional(),
  })
  .loose()

/**
 * A JSON Web Key. The parameters of an `EC`, `RSA`, `oct` (RFC 7518 section 6), `OKP` (RFC 8037 section 2)
 * or `AKP` (RFC 9964 section 3) key are validated against its key type. For any other `kty`, only `kty` is
 * required, as in RFC 7517. Loose, so unknown members survive when the JWK is serialized again, e.g. into
 * a `cnf` claim or a `jwk` header.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7517#section-4
 */
export const zJwk = zJwkMembers.superRefine(validateKeyParameters)

export type Jwk = z.infer<typeof zJwk>

const rejectPrivateMembers = (jwk: Jwk, ctx: z.RefinementCtx) => {
  for (const member of jwkPrivateMembers) {
    if (jwk[member] === undefined) continue
    addValidationIssue(ctx, {
      code: 'not_allowed',
      path: [member],
      message: `Expected a public jwk, but the jwk contains the private key member '${member}'`,
    })
  }
}

/**
 * A JWK without private or symmetric key material. Use it for keys from untrusted input, such as a
 * `jwk` header, a `cnf` claim or a fetched JWK Set.
 */
export const zPublicJwk = zJwk.superRefine(rejectPrivateMembers)

export type PublicJwk = z.infer<typeof zPublicJwk>

// RFC 7517 section 5: a key that is missing required members, or has values out of the supported ranges,
// is ignored, so that it does not make the other keys of the set unusable
const withoutInvalidKeys = (keys: Jwk[]) => keys.filter((jwk) => zJwk.safeParse(jwk).success)

/**
 * A JWK Set. A key whose parameters are not valid for its key type, see {@link zJwk}, is left out of `keys`.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7517#section-5
 */
export const zJwkSet = z.object({ keys: z.array(zJwkMembers).transform(withoutInvalidKeys) }).loose()

export type JwkSet = z.infer<typeof zJwkSet>

/**
 * A JWK Set whose keys must all be public, see {@link zPublicJwk}. A key with a private key member is
 * rejected, also when it would be left out as in {@link zJwkSet}.
 */
export const zPublicJwkSet = z
  .object({ keys: z.array(zJwkMembers.superRefine(rejectPrivateMembers)).transform(withoutInvalidKeys) })
  .loose()
