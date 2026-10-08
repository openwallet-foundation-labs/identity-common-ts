import { zJwtHeader, zJwtPayload } from '@owf/jose'
import { describe, expect, test } from 'vitest'
import z from 'zod'
import { Jwt, SdJwt } from '../index'
import { validationIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'

/** A compact SD-JWT without disclosures, whose issuer-signed JWT is signed without the SD-JWT schemas. */
const signSdJwt = async (header: Record<string, unknown>, payload: Record<string, unknown>) => {
  const key = createTestKey()
  const jwt = await new Jwt({ header, payload }).sign({ signJws: key.signJws, signer: key.signer })
  return `${jwt}~`
}

describe('SdJwt.extractJwt', () => {
  test('returns the issuer-signed JWT, as the schemas passed return it', async () => {
    const sdJwt = await signSdJwt({ typ: 'example+sd-jwt' }, { level: 'high' })
    const zHeader = z.object({ ...zJwtHeader.shape, typ: z.literal('example+sd-jwt') }).loose()
    const zPayload = z.object({ ...zJwtPayload.shape, level: z.enum(['low', 'high']) }).loose()

    const jwt = await SdJwt.extractJwt(sdJwt, { headerSchema: zHeader, payloadSchema: zPayload })
    expect(jwt.header?.typ).toBe('example+sd-jwt')
    expect(jwt.payload?.level).toBe('high')
  })

  test('rejects an issuer-signed JWT with typ kb+jwt, even when the header schema passed accepts it', async () => {
    const sdJwt = await signSdJwt({ typ: 'kb+jwt' }, { name: 'Ada' })
    const zLaxHeader = z.object({ ...zJwtHeader.shape }).loose()

    await expect(SdJwt.extractJwt(sdJwt, { headerSchema: zLaxHeader })).rejects.toEqual(
      validationIssue(['typ'], 'invalid_value')
    )
  })

  test('rejects an _sd that is not an array of digests, even when the payload schema passed accepts it', async () => {
    const sdJwt = await signSdJwt({}, { _sd: [42] })
    const zLaxPayload = z.object({ ...zJwtPayload.shape }).loose()

    await expect(SdJwt.extractJwt(sdJwt, { payloadSchema: zLaxPayload })).rejects.toEqual(
      validationIssue(['_sd', 0], 'invalid_type')
    )
  })
})
