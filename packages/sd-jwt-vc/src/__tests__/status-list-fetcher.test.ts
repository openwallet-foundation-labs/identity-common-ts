import { hasher as digest, generateSalt } from '@owf/crypto'
import { StatusList, StatusType } from '@owf/token-status-list'
import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest'
import { SdJwtVcInstance } from '..'
import { sdJwtIssue, statusListIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'
import { signStatusList, statusListUri } from './helpers/status-list'

const vct = 'https://credentials.example.com/identity_credential'
const issuer = createTestKey()
const statusListIssuer = createTestKey()

// Index 0 is valid, index 1 is revoked
const statusListJwt = await signStatusList(statusListIssuer, new StatusList([0, 1], 1))

const server = setupServer()
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }))
afterEach(() => server.resetHandlers())
afterAll(() => server.close())

/** Serves the Status List Token at its uri with `contentType`, and records the Accept header of the request. */
const serveStatusList = (contentType: string) => {
  const requested: { accept: string | null } = { accept: null }
  server.use(
    http.get(statusListUri, ({ request }) => {
      requested.accept = request.headers.get('accept')
      return new HttpResponse(statusListJwt, { headers: { 'Content-Type': contentType } })
    })
  )
  return requested
}

/** No `status.fetchStatusList` is configured, so the status list is fetched with `fetch`. */
const instance = new SdJwtVcInstance({
  hasher: digest,
  saltGenerator: generateSalt,
  signJws: issuer.signJws,
  signAlg: 'EdDSA',
  verifyJws: issuer.verifyJws,
  status: { verifyJws: statusListIssuer.verifyJws },
})

const issueWithStatus = (idx: number) => instance.issue({ vct, status: { status_list: { uri: statusListUri, idx } } })

describe('the built-in status list fetcher', () => {
  test('asks for a Status List Token in JWT format', async () => {
    const requested = serveStatusList('application/statuslist+jwt')

    await instance.verify(await issueWithStatus(0))

    expect(requested.accept).toBe('application/statuslist+jwt')
  })

  test('the status of the fetched list is checked', async () => {
    serveStatusList('application/statuslist+jwt')

    await expect(instance.verify(await issueWithStatus(1))).rejects.toEqual(
      statusListIssue([], 'status_not_valid', { idx: 1, status: StatusType.Invalid })
    )
  })

  test('accepts a content type with parameters', async () => {
    serveStatusList('application/statuslist+jwt; charset=utf-8')

    await expect(instance.verify(await issueWithStatus(0))).resolves.toMatchObject({ payload: { vct } })
  })

  test('safeVerify reports a status list that cannot be fetched as STATUS_LIST_FETCH_FAILED', async () => {
    server.use(http.get(statusListUri, () => new HttpResponse('Not Found', { status: 404 })))

    const result = await instance.safeVerify(await issueWithStatus(0))

    expect(result.errors).toEqual([
      expect.objectContaining({
        code: 'STATUS_LIST_FETCH_FAILED',
        details: sdJwtIssue([], 'fetch_failed', { url: statusListUri, failure: 'status', status: 404 }),
      }),
    ])
  })
})
