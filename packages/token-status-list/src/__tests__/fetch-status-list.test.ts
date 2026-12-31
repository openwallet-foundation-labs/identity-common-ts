import { describe, expect, it } from 'vitest'
import { fetchStatusList } from '../fetch-status-list'
import { StatusListError } from '../status-list-error'
import { StatusListMediaTypes } from '../types'

const fetcherWithContentType = (contentType: string, body: BodyInit = 'a.b.c'): typeof fetch =>
  (async () => new Response(body, { status: 200, headers: { 'Content-Type': contentType } })) as unknown as typeof fetch

describe('fetchStatusList', () => {
  it('should accept a jwt content type with parameters and different casing', async () => {
    const statusList = await fetchStatusList({
      uri: 'https://example.org/statuslists/1',
      customFetcher: fetcherWithContentType('Application/StatusList+JWT; charset=UTF-8'),
    })

    expect(statusList).toStrictEqual('a.b.c')
  })

  it('should accept a cwt content type with parameters', async () => {
    const statusList = await fetchStatusList({
      uri: 'https://example.org/statuslists/1',
      customFetcher: fetcherWithContentType(
        `${StatusListMediaTypes.StatusListCwt}; charset=binary`,
        new Uint8Array([1, 2, 3])
      ),
    })

    expect(statusList).toStrictEqual(new Uint8Array([1, 2, 3]))
  })

  it.each([
    {
      acceptedFormats: undefined,
      accept: `${StatusListMediaTypes.StatusListJwt}, ${StatusListMediaTypes.StatusListCwt};q=0.9`,
    },
    {
      acceptedFormats: ['cwt', 'jwt'] as const,
      accept: `${StatusListMediaTypes.StatusListCwt}, ${StatusListMediaTypes.StatusListJwt};q=0.9`,
    },
    { acceptedFormats: ['cwt'] as const, accept: StatusListMediaTypes.StatusListCwt },
    {
      acceptedFormats: ['cwt', 'cwt', 'jwt'] as const,
      accept: `${StatusListMediaTypes.StatusListCwt}, ${StatusListMediaTypes.StatusListJwt};q=0.9`,
    },
  ])('should prefer the first of $acceptedFormats in the Accept header', async ({ acceptedFormats, accept }) => {
    let sentAccept: string | null = null
    const customFetcher = (async (_uri: string, init?: RequestInit) => {
      sentAccept = new Headers(init?.headers).get('Accept')
      return new Response('a.b.c', { status: 200, headers: { 'Content-Type': StatusListMediaTypes.StatusListJwt } })
    }) as unknown as typeof fetch

    await fetchStatusList({
      uri: 'https://example.org/statuslists/1',
      customFetcher,
      acceptedFormats: acceptedFormats ? [...acceptedFormats] : undefined,
    })

    expect(sentAccept).toBe(accept)
  })

  describe('with a response larger than its limit', () => {
    const uri = 'https://example.org/statuslists/1'
    const cwtHeaders = { 'Content-Type': StatusListMediaTypes.StatusListCwt }

    /** A body that streams `chunkCount` chunks of `chunkSize` bytes, counting the chunks it was asked for. */
    const streamedBody = (chunkSize: number, chunkCount = Number.POSITIVE_INFINITY) => {
      const stream = { pulled: 0, cancelled: false }
      const body = new ReadableStream<Uint8Array>(
        {
          pull: (controller) => {
            if (stream.pulled === chunkCount) return controller.close()
            stream.pulled++
            controller.enqueue(new Uint8Array(chunkSize))
          },
          cancel: () => {
            stream.cancelled = true
          },
        },
        { highWaterMark: 0 }
      )
      return { stream, body }
    }

    const fetchWith = (response: Response, maxResponseBytes?: number) =>
      fetchStatusList({
        uri,
        customFetcher: async () => response,
        fetchLimits:
          maxResponseBytes === undefined ? undefined : { maxResponseBytesByType: { statusList: maxResponseBytes } },
      })

    it('rejects the response by its Content-Length, before reading the body', async () => {
      const { stream, body } = streamedBody(1024)
      const response = new Response(body, { headers: { ...cwtHeaders, 'Content-Length': '4097' } })

      await expect(fetchWith(response, 4096)).rejects.toThrow('The response is larger than the maximum of 4096 bytes')
      expect(stream.pulled).toBe(0)
      expect(stream.cancelled).toBe(true)
    })

    it('stops reading a body larger than 16 MiB by default', async () => {
      const { stream, body } = streamedBody(1024 * 1024)

      await expect(fetchWith(new Response(body, { headers: cwtHeaders }))).rejects.toThrow(
        'The response is larger than the maximum of 16777216 bytes'
      )
      expect(stream.pulled).toBe(17)
    })

    it('reads a body of the limit', async () => {
      const { body } = streamedBody(1024, 4)

      await expect(fetchWith(new Response(body, { headers: cwtHeaders }), 4096)).resolves.toEqual(new Uint8Array(4096))
    })
  })

  it('tells the fetch callback that it fetches a status list', async () => {
    let context: unknown
    await fetchStatusList({
      uri: 'https://example.org/statuslists/1',
      customFetcher: async (_uri, _init, fetchContext) => {
        context = fetchContext
        return new Response('a.b.c', { headers: { 'Content-Type': StatusListMediaTypes.StatusListJwt } })
      },
    })

    expect(context).toEqual({ type: 'statusList' })
  })

  describe('with a status list that cannot be fetched', () => {
    const uri = 'https://example.org/statuslists/1'
    const fetchFailed = (message: string, context: { failure: string; status?: number }) => ({
      issues: [{ code: 'fetch_failed', message, context: { type: 'statusList', url: uri, ...context } }],
    })

    it('has a fetch_failed issue with the reason when the request fails', async () => {
      // How Node.js fetch fails when the host does not resolve
      const fetchError = Object.assign(new TypeError('fetch failed'), {
        cause: new Error('getaddrinfo ENOTFOUND example.org'),
      })

      const error = await fetchStatusList({
        uri,
        customFetcher: async () => {
          throw fetchError
        },
      }).catch((error: unknown) => error)

      expect(error).toBeInstanceOf(StatusListError)
      expect(error).toMatchObject({
        ...fetchFailed('fetch failed (getaddrinfo ENOTFOUND example.org)', { failure: 'request' }),
        cause: { cause: fetchError },
      })
      expect((error as Error).message.split('\n')[0]).toBe('Could not fetch either a JWT or CWT as status list')
    })

    it('has a fetch_failed issue with the status for an error status', async () => {
      await expect(
        fetchStatusList({ uri, customFetcher: async () => new Response(null, { status: 404 }) })
      ).rejects.toMatchObject(
        fetchFailed("Could not fetch status list, response status '404'", { failure: 'status', status: 404 })
      )
    })

    // RFC 10100 § 8.2: a response with a Status List Token has a 2xx status
    it.each([302, 304])('has a fetch_failed issue with the status for a %s that was not followed', async (status) => {
      const headers = { 'Content-Type': StatusListMediaTypes.StatusListJwt }

      await expect(
        fetchStatusList({ uri, customFetcher: async () => new Response(null, { status, headers }) })
      ).rejects.toMatchObject(
        fetchFailed(`Could not fetch status list, response status '${status}'`, { failure: 'status', status })
      )
    })

    it('has a fetch_failed issue when the response is larger than its limit', async () => {
      await expect(
        fetchStatusList({
          uri,
          customFetcher: fetcherWithContentType(StatusListMediaTypes.StatusListJwt, 'a.b.c.d'),
          fetchLimits: { maxResponseBytes: 2 },
        })
      ).rejects.toMatchObject(
        fetchFailed('The response is larger than the maximum of 2 bytes', { failure: 'too_large' })
      )
    })

    it('has a fetch_failed issue when the content type is not a status list media type', async () => {
      await expect(
        fetchStatusList({ uri, customFetcher: fetcherWithContentType('application/json') })
      ).rejects.toMatchObject(
        fetchFailed('Content type was either not provided in the response or invalid.', { failure: 'content_type' })
      )
    })
  })

  it('should reject an empty list of accepted formats', async () => {
    await expect(fetchStatusList({ uri: 'https://example.org/statuslists/1', acceptedFormats: [] })).rejects.toThrow(
      expect.objectContaining({
        name: StatusListError.name,
        issues: [expect.objectContaining({ code: 'invalid_argument', context: { argument: 'acceptedFormats' } })],
      })
    )
  })
})
