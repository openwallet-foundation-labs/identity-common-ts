import { hasher as digest, generateSalt } from '@owf/crypto'
import type { BaseSchema } from '@owf/identity-common'
import { zJwtHeader, zJwtPayload } from '@owf/jose'
import { describe, expect, expectTypeOf, test } from 'vitest'
import z from 'zod'
import { Jwt, KbJwt, SdJwt, SdJwtInstance, zSdJwtDecodedPayload, zSdJwtPayload } from '../index'
import { validationIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'

const zCustomHeader = z.object({ ...zJwtHeader.shape, typ: z.literal('custom+jwt') }).loose()
const zCustomPayload = z.object({ ...zJwtPayload.shape, given_name: z.string() }).loose()
const zCustomSdJwtPayload = z.object({ ...zSdJwtPayload.shape, level: z.enum(['low', 'high']) }).loose()
const zEmployeeClaims = z
  .object({ ...zSdJwtDecodedPayload.shape, level: z.enum(['low', 'high']), name: z.string() })
  .loose()

describe('types inferred from schemas', () => {
  test('Jwt', async () => {
    const key = createTestKey()
    const jwt = new Jwt({
      header: { typ: 'custom+jwt' },
      payload: { given_name: 'Ada' },
      headerSchema: zCustomHeader,
      payloadSchema: zCustomPayload,
    })
    expectTypeOf(jwt.header?.typ).toEqualTypeOf<'custom+jwt' | undefined>()
    expectTypeOf(jwt.payload?.given_name).toEqualTypeOf<string | undefined>()

    const decoded = Jwt.fromEncode(await jwt.sign(key), { headerSchema: zCustomHeader, payloadSchema: zCustomPayload })
    expectTypeOf(decoded).toEqualTypeOf<Jwt<typeof zCustomHeader, typeof zCustomPayload>>()

    const { header, payload } = await decoded.verify(key)
    expectTypeOf(header.typ).toEqualTypeOf<'custom+jwt'>()
    expectTypeOf(header.alg).toEqualTypeOf<string>()
    expectTypeOf(payload.given_name).toEqualTypeOf<string>()

    // Without schemas, the registered header parameters and claims
    const decodeWithoutSchemas = () => Jwt.fromEncode('')
    expectTypeOf<ReturnType<typeof decodeWithoutSchemas>['payload']>().toEqualTypeOf<
      z.infer<typeof zJwtPayload> | undefined
    >()
  })

  test('KbJwt', () => {
    const decode = () => KbJwt.fromKbEncode('')
    expectTypeOf<NonNullable<ReturnType<typeof decode>['payload']>['sd_hash']>().toEqualTypeOf<string>()
  })

  test('SdJwt', async () => {
    const decode = () => SdJwt.fromEncode('', { hasher: digest, payloadSchema: zCustomSdJwtPayload })
    type Decoded = Awaited<ReturnType<typeof decode>>
    expectTypeOf<NonNullable<NonNullable<Decoded['jwt']>['payload']>['level']>().toEqualTypeOf<'low' | 'high'>()
    const getClaims = (decoded: Decoded) => decoded.getClaims({ hasher: digest })
    expectTypeOf<Awaited<ReturnType<typeof getClaims>>['level']>().toEqualTypeOf<'low' | 'high'>()
  })

  test('SdJwtInstance is typed from, and validates with, the decoded payload schema', async () => {
    const key = createTestKey()
    const instance = new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: key.signJws,
      verifyJws: key.verifyJws,
      decodedPayloadSchema: zEmployeeClaims,
    })

    // @ts-expect-error `level` is required by the decoded payload schema
    await expect(instance.issue({ name: 'Ada' }, undefined, { signer: key.signer })).rejects.toEqual(
      validationIssue(['level'], 'missing_value')
    )
    await expect(
      // @ts-expect-error `level` must be `low` or `high`
      instance.issue({ name: 'Ada', level: 'medium' }, undefined, { signer: key.signer })
    ).rejects.toEqual(validationIssue(['level'], 'invalid_value'))

    // A required claim can be selectively disclosable: it is validated before it is packed and once it
    // is disclosed, not in the payload as it is signed
    const credential = await instance.issue(
      { level: 'high', name: 'Ada' },
      { _sd: ['name', 'level'] },
      { signer: key.signer }
    )

    const { payload, header } = await instance.verify(credential)
    expectTypeOf(payload.level).toEqualTypeOf<'low' | 'high'>()
    expectTypeOf(payload.exp).toEqualTypeOf<number | undefined>()
    expectTypeOf(header.alg).toEqualTypeOf<string>()
    expect(payload).toMatchObject({ level: 'high', name: 'Ada' })

    // ...so a holder that does not disclose it does not present a valid credential
    const withoutLevel = await instance.present(credential, { name: true })
    await expect(instance.verify(withoutLevel)).rejects.toEqual(validationIssue(['level'], 'missing_value'))
    const result = await instance.safeVerify(withoutLevel)
    expect(result.errors?.[0].code).toBe('INVALID_SD_JWT')
  })

  test('the payload as signed is validated with the standard SD-JWT payload schema', async () => {
    const key = createTestKey()
    const instance = new SdJwtInstance({ hasher: digest, saltGenerator: generateSalt, verifyJws: key.verifyJws })

    const jwt = new Jwt({ header: {}, payload: { _sd: [42] } })
    const credential = `${await jwt.sign(key)}~`

    await expect(instance.verify(credential)).rejects.toEqual(validationIssue(['_sd', 0], 'invalid_type'))
  })
})

describe('types for any schema', () => {
  test('an instance typed with BaseSchema accepts any claims', async () => {
    const key = createTestKey()
    const instance: SdJwtInstance<BaseSchema, BaseSchema> = new SdJwtInstance({
      hasher: digest,
      saltGenerator: generateSalt,
      signJws: key.signJws,
      signAlg: 'EdDSA',
    })

    await expect(instance.issue({ name: 'Ada' }, { _sd: ['name'] })).resolves.toBeTypeOf('string')
  })
})
