import { Oauth2Error, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { hex } from '@owf/identity-common'
import { describe, expect, test } from 'vitest'
import { type CreateSessionInfoOptions, createSessionInfo } from '../../authorization-response/session-info.js'

const nonce = 'exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA'

const directPostRequest = {
  client_id: 'x509_san_dns:example.com',
  response_type: 'vp_token',
  response_mode: 'direct_post.jwt',
  response_uri: 'https://example.com/response',
  nonce,
}
const dcApiRequest = { response_type: 'vp_token', response_mode: 'dc_api.jwt', nonce }

const sessionInfo = (request: Record<string, unknown>, origin?: string) =>
  createSessionInfo({
    authorizationRequestPayload: request as CreateSessionInfoOptions['authorizationRequestPayload'],
    origin,
  })

const errorOf = (request: Record<string, unknown>, origin?: string) => {
  try {
    sessionInfo(request, origin)
  } catch (error) {
    return error
  }
}

const invalidRequest = (description: string) =>
  expect.objectContaining({
    name: Oauth2ServerErrorResponseError.name,
    errorResponse: { error: 'invalid_request', error_description: description },
  })

describe('createSessionInfo', () => {
  test('creates the example of OpenID4VP 1.1 Section 8.3.1 for direct_post.jwt', () => {
    expect(hex.encode(sessionInfo(directPostRequest))).toBe(
      '4f70656e49443456502d7369ff783530395f73616e5f646e733a6578616d706c652e636f6dff6578633767426b786a7831726463397564527276654b7653734a4971383061766c58654c48684777717441ff68747470733a2f2f6578616d706c652e636f6d2f726573706f6e7365'
    )
  })

  test('creates the example of OpenID4VP 1.1 Section 8.3.1 for dc_api.jwt', () => {
    expect(hex.encode(sessionInfo(dcApiRequest, 'https://example.com'))).toBe(
      '4f70656e494434565044434150492d7369ff68747470733a2f2f6578616d706c652e636f6dff6578633767426b786a7831726463397564527276654b7653734a4971383061766c58654c48684777717441'
    )
  })

  test.each([
    ['client_id', undefined],
    ['nonce', 'n\u00f6nce'],
    ['response_uri', undefined],
  ])("throws invalid_request for a %s of '%s'", (field, value) => {
    expect(errorOf({ ...directPostRequest, [field]: value })).toEqual(
      invalidRequest(`The '${field}' must be present and only contain printable ASCII characters to use HPKE.`)
    )
  })

  // The origin is not part of the request, so this is a mistake of the caller
  test.each([undefined, 'https://ex\u00e4mple.com'])("throws for an origin of '%s'", (origin) => {
    const error = errorOf(dcApiRequest, origin)

    expect(error).toBeInstanceOf(Oauth2Error)
    expect(error).not.toBeInstanceOf(Oauth2ServerErrorResponseError)
  })
})
