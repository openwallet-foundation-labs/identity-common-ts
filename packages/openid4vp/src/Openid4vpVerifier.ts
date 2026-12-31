import type { CallbackContext } from '@openid4vc/oauth2'
import {
  type CreateOpenid4vpAuthorizationRequestOptions,
  createOpenid4vpAuthorizationRequest,
} from './authorization-request/create-authorization-request'
import {
  type CreateOpenid4vpMultiSignedAuthorizationRequestOptions,
  createOpenid4vpMultiSignedAuthorizationRequest,
} from './authorization-request/create-multi-signed-authorization-request'
import {
  type ParseOpenid4vpAuthorizationRequestOptions,
  parseOpenid4vpAuthorizationRequest,
} from './authorization-request/parse-authorization-request-params'
import {
  type ParseOpenid4vpAuthorizationResponseOptions,
  parseOpenid4vpAuthorizationResponse,
} from './authorization-response/parse-authorization-response'
import {
  type ValidateOpenid4vpAuthorizationResponseOptions,
  validateOpenid4vpAuthorizationResponsePayload,
} from './authorization-response/validate-authorization-response'
import type { ParseTransactionDataOptions } from './transaction-data/parse-transaction-data'
import { parseTransactionData } from './transaction-data/parse-transaction-data'
import { type VerifyTransactionDataOptions, verifyTransactionData } from './transaction-data/verify-transaction-data'
import { parseDcqlVpToken, parsePexVpToken } from './vp-token/parse-vp-token'

export interface Openid4vpVerifierOptions {
  /**
   * Callbacks required for the openid4vp verifier
   */
  callbacks: Omit<CallbackContext, 'generateRandom' | 'clientAuthentication'>

  /**
   * Default allowed clock skew in seconds for the `exp`, `nbf` and `iat` checks of JARM responses. A per-call
   * `allowedSkewInSeconds` takes precedence, including `0`.
   *
   * @default 30
   */
  allowedSkewInSeconds?: number
}

export class Openid4vpVerifier {
  public constructor(private options: Openid4vpVerifierOptions) {}

  public async createOpenid4vpAuthorizationRequest(
    options: Omit<CreateOpenid4vpAuthorizationRequestOptions, 'callbacks'>
  ) {
    return createOpenid4vpAuthorizationRequest({ ...options, callbacks: this.options.callbacks })
  }

  public async createOpenid4vpMultiSignedAuthorizationRequest(
    options: Omit<CreateOpenid4vpMultiSignedAuthorizationRequestOptions, 'callbacks'>
  ) {
    return createOpenid4vpMultiSignedAuthorizationRequest({ ...options, callbacks: this.options.callbacks })
  }

  public parseOpenid4vpAuthorizationRequestPayload(options: ParseOpenid4vpAuthorizationRequestOptions) {
    return parseOpenid4vpAuthorizationRequest(options)
  }

  public parseOpenid4vpAuthorizationResponse(options: ParseOpenid4vpAuthorizationResponseOptions) {
    return parseOpenid4vpAuthorizationResponse({
      ...options,
      allowedSkewInSeconds: options.allowedSkewInSeconds ?? this.options.allowedSkewInSeconds,
    })
  }

  public validateOpenid4vpAuthorizationResponsePayload(options: ValidateOpenid4vpAuthorizationResponseOptions) {
    return validateOpenid4vpAuthorizationResponsePayload(options)
  }

  public parsePexVpToken(vpToken: unknown) {
    return parsePexVpToken(vpToken)
  }

  public parseDcqlVpToken(vpToken: unknown) {
    return parseDcqlVpToken(vpToken)
  }

  public parseTransactionData(options: ParseTransactionDataOptions) {
    return parseTransactionData(options)
  }

  /**
   * Verify transaction data against submitted credentials.
   *
   * NOTE: this expects transaction data based authorization based on hashes. This is the method defined
   * for SD-JWT VC, but for mDOCs it's much more generic. If you're using transaction data with mDOCs based
   * on hashes, you can extract the values from the DeviceResponse, otherwise you must verify the transaction data
   * manually.
   */
  public verifyTransactionData(options: Omit<VerifyTransactionDataOptions, 'callbacks'>) {
    return verifyTransactionData({
      ...options,
      callbacks: this.options.callbacks,
    })
  }
}
