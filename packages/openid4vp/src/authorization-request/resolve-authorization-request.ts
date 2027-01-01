import { type CallbackContext, Oauth2Error, Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { zHttpsUrl } from '@openid4vc/utils'
import { parseWithErrorHandling } from '@owf/identity-common'
import z from 'zod'
import {
  getOpenid4vpClientId,
  type ParsedClientIdentifier,
  validateOpenid4vpClientId,
} from '../client-identifier-prefix/parse-client-identifier-prefix'
import { fetchClientMetadata } from '../fetch-client-metadata'
import { type VerifiedJarRequest, verifyJarRequest } from '../jar/handle-jar-request/verify-jar-request'
import { verifyMultiSignedRequest } from '../jar/handle-jar-request/verify-multi-signed-request'
import {
  isJarAuthorizationRequest,
  type Openid4vpJarAuthorizationRequest,
  zOpenid4vpJarAuthorizationRequest,
} from '../jar/z-jar-authorization-request'
import type { PexPresentationDefinition } from '../models/z-pex'
import { type ParsedTransactionDataEntry, parseTransactionData } from '../transaction-data/parse-transaction-data'
import { type Openid4vpVersionNumber, parseAuthorizationRequestVersion } from '../version'
import { Openid4vpAuthorizationRequestError } from './Openid4vpAuthorizationRequestError'
import {
  validateOpenid4vpAuthorizationRequestPayload,
  type WalletVerificationOptions,
} from './validate-authorization-request'
import { validateOpenid4vpAuthorizationRequestDcApiPayload } from './validate-authorization-request-dc-api'
import { validateOpenid4vpAuthorizationRequestIaePayload } from './validate-authorization-request-iae'
import { isOpenid4vpAuthorizationRequestDcApi } from './z-authorization-request-dc-api'
import { isOpenid4vpAuthorizationRequestIae } from './z-authorization-request-iae'
import {
  isOpenid4vpMultiSignedAuthorizationRequest,
  type Openid4vpMultiSignedAuthorizationRequest,
  zOpenid4vpMultiSignedAuthorizationRequest,
} from './z-authorization-request-multi-signed'
import {
  type Openid4vpAuthorizationRequestPayload,
  zOpenid4vpAuthorizationRequestPayload,
} from './z-authorization-request-payload'

export interface ResolveOpenid4vpAuthorizationRequestOptions {
  authorizationRequestPayload:
    | Openid4vpAuthorizationRequestPayload
    | Openid4vpJarAuthorizationRequest
    | Openid4vpMultiSignedAuthorizationRequest
  wallet?: WalletVerificationOptions

  /**
   * The response mode that is expected for the resolved presentation request.
   */
  responseMode: ExpectedResponseMode

  callbacks: Pick<
    CallbackContext,
    'verifyJws' | 'decryptJwe' | 'getX509CertificateMetadata' | 'fetch' | 'fetchLimits' | 'hash'
  >

  /**
   * Date to verify the `exp`, `nbf` and `iat` of a signed request object against. If not provided the
   * current date will be used.
   */
  now?: Date

  /**
   * Allowed clock skew in seconds for the `exp`, `nbf` and `iat` checks of a signed request object.
   *
   * @default 30
   */
  allowedSkewInSeconds?: number
}

export type ResolvedOpenid4vpAuthorizationRequest = {
  transactionData?: ParsedTransactionDataEntry[]
  authorizationRequestPayload: Openid4vpAuthorizationRequestPayload
  jar: VerifiedJarRequest | undefined
  client: ParsedClientIdentifier
  pex?: {
    presentation_definition?: PexPresentationDefinition
    presentation_definition_uri?: string
  }
  dcql?: { query: unknown } | undefined

  /**
   * The highest possible version number based on (draft)-version checks done on the request.
   *
   * 100 means 1.0 final, all other numbers are draft versions.
   */
  version: Openid4vpVersionNumber
}

export async function resolveOpenid4vpAuthorizationRequest(
  options: ResolveOpenid4vpAuthorizationRequestOptions
): Promise<ResolvedOpenid4vpAuthorizationRequest> {
  const { callbacks, wallet } = options
  let expectedWalletNonce = wallet?.nonce

  const parsed = parseWithErrorHandling(
    z.union([
      zOpenid4vpAuthorizationRequestPayload,
      zOpenid4vpJarAuthorizationRequest,
      zOpenid4vpMultiSignedAuthorizationRequest,
    ]),
    options.authorizationRequestPayload,
    'Invalid authorization request. Could not parse openid4vp authorization request as openid4vp, jar or multi-signed auth request.'
  )

  let jar: VerifiedJarRequest | undefined
  let authorizationRequestPayload: Openid4vpAuthorizationRequestPayload
  if (isOpenid4vpMultiSignedAuthorizationRequest(parsed)) {
    if (options.responseMode.type !== 'dc_api') {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: 'A multi-signed authorization request is only allowed over the Digital Credentials API.',
      })
    }

    jar = await verifyMultiSignedRequest({
      request: parsed,
      callbacks,
      wallet,
      now: options.now,
      allowedSkewInSeconds: options.allowedSkewInSeconds,
    })
    authorizationRequestPayload = parseWithErrorHandling(
      zOpenid4vpAuthorizationRequestPayload,
      jar.authorizationRequestPayload,
      'Invalid authorization request. Could not parse multi-signed request payload as openid4vp auth request.'
    )
  } else if (isJarAuthorizationRequest(parsed)) {
    jar = await verifyJarRequest({
      jarRequestParams: parsed,
      callbacks,
      wallet,
      // For IAE/DC API only request is allowed
      allowRequestUri: options.responseMode.type === 'direct_post',
      now: options.now,
      allowedSkewInSeconds: options.allowedSkewInSeconds,
    })

    // The verifier only receives the wallet_nonce in a POST request (OpenID4VP 1.0 Section 5.10), so the request object
    // is not expected to contain it otherwise
    if (parsed.request_uri && parsed.request_uri_method !== 'post') {
      expectedWalletNonce = undefined
    }

    authorizationRequestPayload = parseWithErrorHandling(
      zOpenid4vpAuthorizationRequestPayload,
      jar.authorizationRequestPayload,
      'Invalid authorization request. Could not parse jar request payload as openid4vp auth request.'
    )
  } else if (isOpenid4vpAuthorizationRequestDcApi(parsed)) {
    // The wallet MUST ignore the client_id of an unsigned DC API request
    const { client_id: _clientId, ...payloadWithoutClientId } = parsed
    authorizationRequestPayload = payloadWithoutClientId
  } else {
    authorizationRequestPayload = parsed
  }

  const validateClient = async () => {
    const version = parseAuthorizationRequestVersion(authorizationRequestPayload)
    let clientMetadata = authorizationRequestPayload.client_metadata
    if (
      !isOpenid4vpAuthorizationRequestDcApi(authorizationRequestPayload) &&
      !isOpenid4vpAuthorizationRequestIae(authorizationRequestPayload) &&
      !clientMetadata &&
      authorizationRequestPayload.client_metadata_uri
    ) {
      // With the fetch of the wallet, which can restrict the URLs it requests: the URL is chosen by whoever crafted
      // the request, which is not authenticated yet
      clientMetadata = await fetchClientMetadata({
        clientMetadataUri: authorizationRequestPayload.client_metadata_uri,
        fetch: callbacks.fetch,
        fetchLimits: callbacks.fetchLimits,
      })
    }

    const client = await validateOpenid4vpClientId({
      authorizationRequestPayload: {
        ...authorizationRequestPayload,
        client_metadata: clientMetadata,
      },
      jar,

      callbacks,
      origin: options.responseMode.type === 'dc_api' ? options.responseMode.expectedOrigin : undefined,
      version,
    })

    return { version, client }
  }

  let payloadValidationError: Oauth2ServerErrorResponseError | undefined
  try {
    authorizationRequestPayload = withResponseUriFromClientId(authorizationRequestPayload)
    validateAuthorizationRequestPayloadForResponseMode({
      authorizationRequestPayload,
      wallet: { ...wallet, nonce: expectedWalletNonce },
      jar: jar !== undefined,
      responseMode: options.responseMode,
    })
  } catch (error) {
    if (!(error instanceof Oauth2ServerErrorResponseError)) throw error
    payloadValidationError = error
  }

  const { version, client } = await validateClient().catch((error) => {
    // The payload validation error takes precedence, as the payload is validated first
    const requestError = payloadValidationError ?? error
    if (!(requestError instanceof Oauth2ServerErrorResponseError)) throw requestError

    // Without `client`, as the client is not authenticated
    throw new Openid4vpAuthorizationRequestError(requestError, { authorizationRequestPayload, jar })
  })

  if (payloadValidationError) {
    throw new Openid4vpAuthorizationRequestError(payloadValidationError, { authorizationRequestPayload, client, jar })
  }

  try {
    let pex: ResolvedOpenid4vpAuthorizationRequest['pex'] | undefined
    let dcql: ResolvedOpenid4vpAuthorizationRequest['dcql'] | undefined

    if (
      'presentation_definition_uri' in authorizationRequestPayload &&
      authorizationRequestPayload.presentation_definition_uri
    ) {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: 'Cannot fetch presentation definition from URI. Not supported.',
      })
    }

    if (
      'presentation_definition' in authorizationRequestPayload &&
      authorizationRequestPayload.presentation_definition
    ) {
      pex = { presentation_definition: authorizationRequestPayload.presentation_definition }
    }

    if (authorizationRequestPayload.dcql_query) {
      dcql = { query: authorizationRequestPayload.dcql_query }
    }

    const transactionData = authorizationRequestPayload.transaction_data
      ? parseTransactionData({ transactionData: authorizationRequestPayload.transaction_data })
      : undefined

    return {
      transactionData,
      authorizationRequestPayload,
      jar,
      client,
      pex,
      dcql,
      version,
    }
  } catch (error) {
    if (error instanceof Oauth2ServerErrorResponseError) {
      throw new Openid4vpAuthorizationRequestError(error, { authorizationRequestPayload, client, jar })
    }
    throw error
  }
}

/**
 * With the client identifier prefix `redirect_uri`, the client identifier is the Response URI of a `direct_post` request,
 * and the verifier may omit the `response_uri` (OpenID4VP 1.0 Section 5.9.3).
 */
function withResponseUriFromClientId(payload: Openid4vpAuthorizationRequestPayload) {
  if (isOpenid4vpAuthorizationRequestDcApi(payload) || isOpenid4vpAuthorizationRequestIae(payload)) return payload
  if (payload.response_uri || payload.redirect_uri || !payload.response_mode) return payload

  const { clientIdPrefix, clientIdIdentifier } = getOpenid4vpClientId({
    clientId: payload.client_id,
    legacyClientIdScheme: payload.client_id_scheme,
    responseMode: payload.response_mode,
  })
  const responseUri = zHttpsUrl.safeParse(clientIdIdentifier)
  if (clientIdPrefix !== 'redirect_uri' || !responseUri.success) return payload

  return { ...payload, response_uri: responseUri.data }
}

type ExpectedResponseMode =
  | {
      /**
       * Enforces the response is `iae` or `iae_post`, meaning the presentation
       * is created as part of an issuance session.
       */
      type: 'iae'

      /**
       * The expectedUrl for the IAE session. Must always be provided, but will
       * only be verified if the OpenID4VP request is signed (and thus MUST contain `expected_url`)
       */
      expectedUrl: string
    }
  | {
      /**
       * Enforces the response is `dc_api` or `dc_api.jwt` (including legacy support for `w3c_dc_api` and `w3c_dc_api.jwt`),
       * meaning the presentation will be shared using the Digital Credentials API.
       */
      type: 'dc_api'

      /**
       * The expected origin for the DC API session. Must always be provided, but will
       * only be verified if the OpenID4VP request is signed (and thus MUST contain `expected_origins`)
       */
      expectedOrigin: string
    }
  | {
      /**
       * Enforces the response is `direct_post` or `direct_post.jwt`
       */
      type: 'direct_post'
    }

function validateAuthorizationRequestPayloadForResponseMode(options: {
  authorizationRequestPayload: Openid4vpAuthorizationRequestPayload
  wallet?: WalletVerificationOptions
  jar: boolean

  responseMode: ExpectedResponseMode
}) {
  const { authorizationRequestPayload, wallet, jar, responseMode } = options

  if (isOpenid4vpAuthorizationRequestDcApi(authorizationRequestPayload)) {
    if (responseMode.type !== 'dc_api') {
      throw new Oauth2Error(
        `Authorization request uses response mode ${authorizationRequestPayload.response_mode}, but expected to use a response mode in the ${responseMode.type} category.`
      )
    }

    validateOpenid4vpAuthorizationRequestDcApiPayload({
      params: authorizationRequestPayload,
      isJarRequest: jar,
      origin: responseMode.expectedOrigin,
    })

    return
  }

  if (isOpenid4vpAuthorizationRequestIae(authorizationRequestPayload)) {
    if (responseMode.type !== 'iae') {
      throw new Oauth2Error(
        `Authorization request uses response mode ${authorizationRequestPayload.response_mode}, but expected to use a response mode in the ${responseMode.type} category.`
      )
    }

    validateOpenid4vpAuthorizationRequestIaePayload({
      params: authorizationRequestPayload,
      isJarRequest: jar,
      expectedUrl: responseMode.expectedUrl,
    })

    return
  }

  if (responseMode.type !== 'direct_post') {
    throw new Oauth2Error(
      `Authorization request uses response mode ${authorizationRequestPayload.response_mode}, but expected to use a response mode in the ${responseMode.type} category.`
    )
  }

  validateOpenid4vpAuthorizationRequestPayload({
    params: authorizationRequestPayload,
    walletVerificationOptions: wallet,
  })
}
