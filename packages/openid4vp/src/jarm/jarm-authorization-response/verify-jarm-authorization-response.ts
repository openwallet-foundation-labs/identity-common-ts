import { type CallbackContext, Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { stringToJsonWithErrorHandling } from '@openid4vc/utils'
import { addValidationIssue, parseWithErrorHandling } from '@owf/identity-common'
import {
  decodeJwt,
  decodeJwtHeader,
  isHpkeIntegratedEncryptionAlgorithm,
  JoseError,
  type Jwk,
  verifyJwt,
  zCompactJwe,
  zCompactJwt,
  zJwtHeader,
} from '@owf/jose'
import type { Openid4vpAuthorizationRequest } from '../../authorization-request/z-authorization-request'
import type { Openid4vpAuthorizationRequestDcApi } from '../../authorization-request/z-authorization-request-dc-api'
import { throwAsInvalidAuthorizationResponse } from '../../authorization-response/invalid-authorization-response'
import { createSessionInfo } from '../../authorization-response/session-info'
import { extractEncryptionJwkFromJwks } from '../jarm-extract-jwks'
import { jarmAuthorizationResponseValidate } from './jarm-validate-authorization-response'
import {
  type JarmAuthorizationResponse,
  type JarmAuthorizationResponseEncryptedOnly,
  zJarmAuthorizationResponse,
  zJarmAuthorizationResponseEncryptedOnly,
} from './z-jarm-authorization-response'

export enum JarmMode {
  Signed = 'Signed',
  Encrypted = 'Encrypted',
  SignedEncrypted = 'SignedEncrypted',
}

/**
 * The header of a signed response has to identify the key that signed it: by the `jwk` or `x5c` it
 * carries, or otherwise by its `kid`, which is resolved together with the `iss` of the response.
 */
const zSignedJarmAuthorizationResponseHeader = zJwtHeader.superRefine(({ kid, jwk, x5c }, ctx) => {
  if (kid !== undefined || jwk !== undefined || x5c !== undefined) return
  addValidationIssue(ctx, {
    code: 'missing_value',
    message: `The header must identify the signing key with a 'kid', 'jwk' or 'x5c' parameter`,
    context: { expected: `'kid', 'jwk' or 'x5c'` },
  })
})

/** Why the signature of a signed response was not accepted, as reported in the error response. */
function signatureVerificationErrorDescription(error: unknown) {
  // The `alg` of the header, or a member of the key that does not fit it
  if (
    error instanceof JoseError &&
    (error.findIssue('invalid_value', ['alg']) ||
      error.issues.some(({ code, path }) => code === 'invalid_value' && path[0] === 'jwk'))
  ) {
    return 'The JARM authorization response is signed with an algorithm that is not allowed.'
  }

  if (
    error instanceof JoseError &&
    (error.findIssue('key_not_found') || error.findIssue('claim_value_mismatch', ['kid']))
  ) {
    return 'The signer of the JARM authorization response could not be established.'
  }

  return 'The signature of the JARM authorization response is not valid.'
}

/**
 * The client decrypts the JWT using the default key for the respective issuer or,
 * if applicable, determined by the kid JWT header parameter.
 * The key might be a private key, where the corresponding public key is registered
 * with the expected issuer of the response ("use":"enc" via the client's metadata jwks or jwks_uri)
 * or a key derived from its client secret (see Section 2.2).
 */
const decryptJarmAuthorizationResponseJwt = async (options: {
  jarmAuthorizationResponseJwt: string
  callbacks: Pick<CallbackContext, 'decryptJwe'>
  authorizationRequestPayload: Openid4vpAuthorizationRequest | Openid4vpAuthorizationRequestDcApi
  origin?: string
}) => {
  const { jarmAuthorizationResponseJwt, callbacks, authorizationRequestPayload, origin } = options

  let encryptionJwk: Jwk | undefined
  const { header } = decodeJwtHeader({
    jwt: jarmAuthorizationResponseJwt,
  })

  const isIntegratedEncryption = isHpkeIntegratedEncryptionAlgorithm(header.alg)

  // NOTE: previously we required `kid` to be present in the JARM header, but not all implementations seem to
  // add this, so we removed the check. Starting from draft 26 it's required again, so we can add the check again when
  // removing support for drafts <26
  if (authorizationRequestPayload.client_metadata?.jwks) {
    //  If there's no kid, we try to extract the JWK from the request, if we are not successful
    // (because e.g. the request used client_metadata_uri) the decryptJwe callback has to handle this edge case
    // See https://github.com/openid/OpenID4VP/issues/441
    encryptionJwk = extractEncryptionJwkFromJwks(authorizationRequestPayload.client_metadata.jwks, {
      // Kid always take precedence
      kid: header.kid,

      // Without a kid, use the key for the alg of the response, as the request can have keys for different algs
      supportedAlgValues: [header.alg],
    })

    // The `alg` and `kid` of the response must be the ones of the key (OpenID4VP 1.0 Section 8.3). Without HPKE, a key
    // without `alg` and a response without `kid` are still accepted, as not all implementations add them.
    const isEncryptedForKey = isIntegratedEncryption
      ? encryptionJwk?.alg === header.alg && encryptionJwk.kid === header.kid
      : encryptionJwk?.alg === undefined || encryptionJwk.alg === header.alg
    if (!isEncryptedForKey) {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: `The 'alg' and 'kid' of the JARM authorization response do not match an encryption key of the authorization request.`,
      })
    }
  }

  const result = await callbacks.decryptJwe(jarmAuthorizationResponseJwt, {
    jwk: encryptionJwk,
    info: isIntegratedEncryption ? createSessionInfo({ authorizationRequestPayload, origin }) : undefined,
  })
  if (!result.decrypted) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: 'Failed to decrypt the JARM authorization response.',
    })
  }

  return {
    decryptionJwk: result.decryptionJwk,
    payload: result.payload,
  }
}

export interface VerifyJarmAuthorizationResponseOptions {
  jarmAuthorizationResponseJwt: string

  authorizationRequestPayload: Openid4vpAuthorizationRequest | Openid4vpAuthorizationRequestDcApi

  /**
   * The client id of the authorization request. This should be the effective client id,
   * meaning that if no client_id was present in the authorization request and DC API is used
   * it should be `web-origin:<origin>` (until draft 24) or `origin:<origin>` (from draft 25)
   */
  expectedClientId: string

  /** The origin of the request, required to decrypt a `dc_api.jwt` response that is encrypted with HPKE. */
  origin?: string

  callbacks: Pick<CallbackContext, 'decryptJwe' | 'verifyJws'>

  /**
   * Date to verify the `exp`, `nbf` and `iat` of a JARM response against. If not provided the current date
   * will be used.
   */
  now?: Date

  /**
   * Allowed clock skew in seconds for the `exp`, `nbf` and `iat` checks of a JARM response.
   *
   * @default 30
   */
  allowedSkewInSeconds?: number
}

export type VerifiedJarmAuthorizationResponse = Awaited<ReturnType<typeof verifyJarmAuthorizationResponse>>

/**
 * Validate a JARM direct_post.jwt compliant authentication response
 * * The decryption key should be resolvable using the the protected header's 'kid' field
 * * The signature verification jwk should be resolvable using the jws protected header's 'jwk' or 'x5c' field, or
 *   otherwise its 'kid' field and the payload's 'iss' field.
 * * A `jwk` or `x5c` in the header only proves that the response was signed with that key: the `verifyJws`
 *   callback decides whether it trusts the signer, and so whether the returned `issuer` can be relied on.
 *
 * @throws Oauth2ServerErrorResponseError with error `invalid_request` when the response cannot be decoded, decrypted
 *   or parsed, its header or claims do not validate, its signature does not verify, or its `aud`, `exp`, `nbf` or
 *   `iat` is not valid, with the error of `@owf/jose`, `@owf/identity-common` or `@openid4vc/utils` as `cause` if
 *   there is one.
 * @throws Oauth2Error when a `dc_api.jwt` response is encrypted with HPKE, and the `origin` is missing or not valid.
 */
export async function verifyJarmAuthorizationResponse(options: VerifyJarmAuthorizationResponseOptions) {
  try {
    const { jarmAuthorizationResponseJwt, callbacks, expectedClientId, authorizationRequestPayload } = options

    const requestDataIsEncrypted = zCompactJwe.safeParse(jarmAuthorizationResponseJwt).success
    const decryptedRequestData = requestDataIsEncrypted
      ? await decryptJarmAuthorizationResponseJwt({
          jarmAuthorizationResponseJwt,
          callbacks,
          authorizationRequestPayload,
          origin: options.origin,
        })
      : { payload: jarmAuthorizationResponseJwt, decryptionJwk: undefined }

    const responseIsSigned = zCompactJwt.safeParse(decryptedRequestData.payload).success
    if (!requestDataIsEncrypted && !responseIsSigned) {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: 'The JARM authorization response must be either encrypted, signed, or signed and encrypted.',
      })
    }

    let jarmAuthorizationResponse: JarmAuthorizationResponse | JarmAuthorizationResponseEncryptedOnly

    if (responseIsSigned) {
      const decodedJwt = decodeJwt({
        jwt: decryptedRequestData.payload,
        headerSchema: zSignedJarmAuthorizationResponseHeader,
        payloadSchema: zJarmAuthorizationResponse,
      })

      try {
        await verifyJwt({
          jwt: decodedJwt,
          verifyJwsCallback: options.callbacks.verifyJws,
          // The time claims are verified below together with the other claims, the same way for a
          // response that is signed as for one that is only encrypted
          checkExpirationTime: false,
          checkNotBefore: false,
          checkIssuedAt: false,
        })
      } catch (error) {
        // The jose error, which says what did not verify, is kept as the cause
        throw new Oauth2ServerErrorResponseError(
          {
            error: Oauth2ErrorCodes.InvalidRequest,
            error_description: signatureVerificationErrorDescription(error),
          },
          { cause: error }
        )
      }

      jarmAuthorizationResponse = decodedJwt.payload
    } else {
      const jsonRequestData = stringToJsonWithErrorHandling(
        decryptedRequestData.payload,
        'Unable to parse decrypted JARM JWE body to JSON'
      )
      jarmAuthorizationResponse = parseWithErrorHandling(
        zJarmAuthorizationResponseEncryptedOnly,
        jsonRequestData,
        'Invalid JARM authorization response'
      )
    }

    jarmAuthorizationResponseValidate({
      expectedClientId,
      authorizationResponse: jarmAuthorizationResponse,
      now: options.now,
      allowedSkewInSeconds: options.allowedSkewInSeconds,
    })
    const type: JarmMode =
      requestDataIsEncrypted && responseIsSigned
        ? JarmMode.SignedEncrypted
        : requestDataIsEncrypted
          ? JarmMode.Encrypted
          : JarmMode.Signed

    const issuer = jarmAuthorizationResponse.iss
    return {
      jarmAuthorizationResponse,
      type,
      issuer,
      decryptionJwk: decryptedRequestData.decryptionJwk,
    }
  } catch (error) {
    throwAsInvalidAuthorizationResponse(error, 'Invalid JARM authorization response.')
  }
}
