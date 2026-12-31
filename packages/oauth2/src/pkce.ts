import { base64url } from '@owf/identity-common'
import type { CallbackContext } from './callbacks'
import { Oauth2Error } from './error/Oauth2Error'

export enum PkceCodeChallengeMethod {
  Plain = 'plain',
  S256 = 'S256',
}

export interface CreatePkceOptions {
  /**
   * Also allows string values so it can be directly passed from the
   * 'code_challenge_methods_supported' metadata parameter
   */
  allowedCodeChallengeMethods?: Array<string | PkceCodeChallengeMethod>

  /**
   * Code verifier to use. If not provided a value will be generated.
   */
  codeVerifier?: string

  callbacks: Pick<CallbackContext, 'hash' | 'generateRandom'>
}

export interface CreatePkceReturn {
  codeVerifier: string
  codeChallenge: string
  codeChallengeMethod: PkceCodeChallengeMethod
}

export async function createPkce(options: CreatePkceOptions): Promise<CreatePkceReturn> {
  const allowedCodeChallengeMethods = options.allowedCodeChallengeMethods ?? [
    PkceCodeChallengeMethod.S256,
    PkceCodeChallengeMethod.Plain,
  ]

  if (allowedCodeChallengeMethods.length === 0) {
    throw new Oauth2Error(`Unable to create PKCE code verifier. 'allowedCodeChallengeMethods' is an empty array.`)
  }

  const codeChallengeMethod = allowedCodeChallengeMethods.includes(PkceCodeChallengeMethod.S256)
    ? PkceCodeChallengeMethod.S256
    : PkceCodeChallengeMethod.Plain

  const codeVerifier = options.codeVerifier ?? base64url.encode(await options.callbacks.generateRandom(64))
  return {
    codeVerifier,
    codeChallenge: await calculateCodeChallenge({
      codeChallengeMethod,
      codeVerifier,
      hashCallback: options.callbacks.hash,
    }),
    codeChallengeMethod,
  }
}

export interface VerifyPkceOptions {
  /**
   * secure random code verifier
   */
  codeVerifier: string

  codeChallenge: string
  codeChallengeMethod: PkceCodeChallengeMethod

  callbacks: Pick<CallbackContext, 'hash'>
}

/**
 * Verify the `code_verifier` of a request against the `code_challenge` of the authorization request (RFC 7636
 * Section 4.6).
 *
 * @throws {Oauth2Error} if the `code_verifier` does not match
 */
export async function verifyPkce(options: VerifyPkceOptions) {
  const calculatedCodeChallenge = await calculateCodeChallenge({
    codeChallengeMethod: options.codeChallengeMethod,
    codeVerifier: options.codeVerifier,
    hashCallback: options.callbacks.hash,
  })

  if (options.codeChallenge !== calculatedCodeChallenge) {
    throw new Oauth2Error(
      `The code_verifier does not match the code_challenge, using code challenge method '${options.codeChallengeMethod}'.`,
      { sensitive: { codeVerifier: options.codeVerifier, calculatedCodeChallenge } }
    )
  }
}

async function calculateCodeChallenge(options: {
  codeVerifier: string
  codeChallengeMethod: PkceCodeChallengeMethod
  hashCallback: CallbackContext['hash']
}) {
  if (options.codeChallengeMethod === PkceCodeChallengeMethod.Plain) {
    return options.codeVerifier
  }

  if (options.codeChallengeMethod === PkceCodeChallengeMethod.S256) {
    return base64url.encode(await options.hashCallback(options.codeVerifier, 'sha-256'))
  }

  throw new Oauth2Error(`Unsupported code challenge method ${options.codeChallengeMethod}`)
}
