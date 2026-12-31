import { test } from '@fast-check/vitest'
import * as fc from 'fast-check'
import { describe, expect } from 'vitest'
import { parseAuthorizationEndpointRequest } from '../../authorization-request/parse-authorization-endpoint-request'
import { Oauth2ServerErrorResponseError } from '../../error/Oauth2ServerErrorResponseError'

const name = fc.oneof(
  fc.constantFrom('client_id', 'response_type', 'redirect_uri', 'request', 'request_uri', 'resource', '__proto__'),
  fc.string()
)

describe('parseAuthorizationEndpointRequest fuzzing', () => {
  test.prop([fc.array(fc.tuple(name, fc.oneof(fc.string(), fc.webUrl())))])(
    'only throws an Oauth2ServerErrorResponseError for any query',
    (query) => {
      try {
        const { type } = parseAuthorizationEndpointRequest({
          url: `https://server.example.com/authorize?${new URLSearchParams(query)}`,
        })
        expect(['parameters', 'request_object', 'pushed']).toContain(type)
      } catch (error) {
        expect(error).toBeInstanceOf(Oauth2ServerErrorResponseError)
      }
    }
  )
})
