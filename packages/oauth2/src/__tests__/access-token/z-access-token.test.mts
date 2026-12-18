import { expect, test } from 'vitest'
import { zAccessTokenResponse } from '../../access-token/z-access-token'

const accessTokenResponse = {
  access_token: 'access-token',
  token_type: 'Bearer',
}

test('accepts an empty authorization details array', () => {
  expect(zAccessTokenResponse.safeParse({ ...accessTokenResponse, authorization_details: [] }).success).toBe(true)
})

test('requires a type for every authorization detail', () => {
  expect(
    zAccessTokenResponse.safeParse({
      ...accessTokenResponse,
      authorization_details: [{}],
    }).success
  ).toBe(false)
})
