import { describe, expect, test } from 'vitest'
import { parseAuthorizationResponseRedirectUrl } from '../../authorization-response/parse-authorization-response'

describe('Parse Authorization Response', () => {
  describe(`parseAuthorizationResponseRedirectUrl`, () => {
    test('parses successful response', () => {
      expect(
        parseAuthorizationResponseRedirectUrl({
          url: 'https://example.com/redirect?code=auth-code-123&state=xyz',
        })
      ).toMatchObject({
        code: 'auth-code-123',
        state: 'xyz',
      })
    })

    test('parses error response', () => {
      expect(
        parseAuthorizationResponseRedirectUrl({
          url: 'https://example.com/redirect?state=xyz&error=access_denied',
        })
      ).toMatchObject({
        state: 'xyz',
        error: 'access_denied',
      })
    })

    // OpenID4VCI 1.1 "Redirect to Web": the redirect has an auth_session if the authorization is not complete
    test('parses auth session response', () => {
      expect(
        parseAuthorizationResponseRedirectUrl({
          url: 'https://example.com/redirect?state=xyz&auth_session=session-123',
        })
      ).toEqual({
        state: 'xyz',
        auth_session: 'session-123',
      })
    })

    test.each(['auth_session=', 'auth_session=session-123&code='])('throws on %s', (query) => {
      expect(() =>
        parseAuthorizationResponseRedirectUrl({ url: `https://example.com/redirect?state=xyz&${query}` })
      ).toThrow('Error occurred during validation of authorization response redirect URL')
    })

    test('throws on invalid response', () => {
      expect(() =>
        parseAuthorizationResponseRedirectUrl({
          url: 'https://example.com/redirect?state=xyz',
        })
      ).toThrow('Error occurred during validation of authorization response redirect URL')
    })
  })
})
