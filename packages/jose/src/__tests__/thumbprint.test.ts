import { base64url, type HashAlgorithm, type Hasher, stringToBytes } from '@owf/identity-common'
import * as referenceJose from 'jose'
import { describe, expect, it } from 'vitest'
import { JoseValidationError } from '../error'
import { isJwkInSet } from '../jwk/jwks'
import { calculateJwkThumbprint, calculateJwkThumbprintUri } from '../jwk/thumbprint'
import type { Jwk } from '../jwk/z-jwk'

/** Matches a thrown error by its class and a part of its message. */
const joseError = (type: { name: string }, message: string) =>
  expect.objectContaining({ name: type.name, message: expect.stringContaining(message) })

const hashCallback: Hasher = async (data, alg) =>
  new Uint8Array(
    await globalThis.crypto.subtle.digest(alg.toUpperCase(), typeof data === 'string' ? stringToBytes(data) : data)
  )

/**
 * The thumbprint of the JSON object written out in `canonicalJson`, computed without this package:
 * what the thumbprint of a key has to be when `canonicalJson` is the canonical form RFC 7638 gives it.
 */
const thumbprintOf = async (canonicalJson: string, hashAlgorithm: HashAlgorithm = 'sha-256') =>
  base64url.encode(await hashCallback(canonicalJson, hashAlgorithm))

const thumbprint = (jwk: Jwk, hashAlgorithm: HashAlgorithm = 'sha-256') =>
  calculateJwkThumbprint({ jwk, hashAlgorithm, hashCallback })

// The key of RFC 7638 section 3.1
const rsaModulus =
  '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw'
const rsaThumbprint = 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs'

// The keys of RFC 8037 Appendix A.1 and A.2, and their thumbprint from A.3
const ed25519PublicJwk = { kty: 'OKP', crv: 'Ed25519', x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo' }
const ed25519PrivateJwk = { ...ed25519PublicJwk, d: 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A' }
const ed25519Thumbprint = 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k'

// The EC public key of RFC 7517 Appendix A.1
const ecX = 'MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4'
const ecY = '4Etl6SRW2YilurN5ZTeEO8-AP1kZDMH3eI5_y5yWEyM'
const ecJwk = { kty: 'EC', crv: 'P-256', x: ecX, y: ecY, use: 'enc', kid: '1' }

// A symmetric key of RFC 7517 Appendix A.3
const octJwk = { kty: 'oct', alg: 'A128KW', k: 'GawgguFyGrWKav7AX4VKUg' }

// The ML-DSA-44 key of RFC 9964 Appendix A.1, whose kid is its thumbprint (RFC 9964 Section 6)
const akpJwk = {
  kid: 'T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o',
  kty: 'AKP',
  alg: 'ML-DSA-44',
  pub: 'unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ',
}

// A key type that no specification names thumbprint members for
const unknownJwk = { kty: 'example', x: 'eA' }

describe('calculateJwkThumbprint', () => {
  it('matches the RFC 7638 example for the members of the RSA key in another order', async () => {
    expect(await thumbprint({ n: rsaModulus, kid: '2011-04-29', e: 'AQAB', alg: 'RS256', kty: 'RSA' })).toBe(
      rsaThumbprint
    )
  })

  it('gives an RSA private key the thumbprint of its public key', async () => {
    const privateMembers = { d: 'ZA', p: 'cA', q: 'cQ', dp: 'ZHA', dq: 'ZHE', qi: 'cWk' }

    expect(await thumbprint({ kty: 'RSA', n: rsaModulus, e: 'AQAB', ...privateMembers })).toBe(rsaThumbprint)
  })

  it('matches the RFC 8037 example for an Ed25519 public key', async () => {
    expect(await thumbprint(ed25519PublicJwk)).toBe(ed25519Thumbprint)
  })

  it('gives the Ed25519 private key of RFC 8037 the thumbprint of its public key', async () => {
    expect(await thumbprint(ed25519PrivateJwk)).toBe(ed25519Thumbprint)
  })

  it('hashes exactly crv, kty, x and y of an EC key, in that order', async () => {
    const reordered = { y: ecY, use: 'enc', x: ecX, key_ops: ['verify'], kty: 'EC', ext: true, crv: 'P-256', kid: '1' }

    expect(await thumbprint(reordered)).toBe(await thumbprintOf(`{"crv":"P-256","kty":"EC","x":"${ecX}","y":"${ecY}"}`))
  })

  it('matches the RFC 9964 example for an ML-DSA-44 key, with or without its priv', async () => {
    expect(await thumbprint(akpJwk)).toBe(akpJwk.kid)
    expect(await thumbprint({ ...akpJwk, priv: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' })).toBe(akpJwk.kid)
  })

  it('hashes exactly k and kty of a symmetric key', async () => {
    expect(await thumbprint(octJwk)).toBe(await thumbprintOf('{"k":"GawgguFyGrWKav7AX4VKUg","kty":"oct"}'))
  })

  it.each(['sha-384', 'sha-512'] as const)('computes the thumbprint with %s when asked to', async (hash) => {
    expect(await thumbprint(ecJwk, hash)).toBe(
      await thumbprintOf(`{"crv":"P-256","kty":"EC","x":"${ecX}","y":"${ecY}"}`, hash)
    )
  })

  it.each([
    ['EC', ecJwk],
    ['OKP', ed25519PublicJwk],
    ['RSA', { kty: 'RSA', n: rsaModulus, e: 'AQAB' }],
    ['oct', octJwk],
    ['AKP', akpJwk],
  ])('agrees with an independent JOSE implementation for an %s key', async (_kty, jwk) => {
    expect(await thumbprint(jwk)).toBe(await referenceJose.calculateJwkThumbprint(jwk as referenceJose.JWK, 'sha256'))
  })

  it('rejects a key type for which no thumbprint members are defined', async () => {
    await expect(thumbprint(unknownJwk)).rejects.toThrow(
      joseError(JoseValidationError, 'Unable to calculate the thumbprint of the jwk')
    )
  })

  it('rejects an AKP key without alg', async () => {
    await expect(thumbprint({ kty: 'AKP', pub: akpJwk.pub })).rejects.toThrow(
      joseError(JoseValidationError, 'Unable to calculate the thumbprint of the jwk')
    )
  })

  it('rejects an OKP key without x', async () => {
    await expect(thumbprint({ kty: 'OKP', crv: 'Ed25519' })).rejects.toThrow(
      joseError(JoseValidationError, 'Unable to calculate the thumbprint of the jwk')
    )
  })

  it('rejects an EC key whose x is not a string', async () => {
    const jwk = { kty: 'EC', crv: 'P-256', x: 1, y: ecY } as unknown as Jwk

    await expect(thumbprint(jwk)).rejects.toThrow(
      joseError(JoseValidationError, 'Unable to calculate the thumbprint of the jwk')
    )
  })
})

describe('calculateJwkThumbprintUri', () => {
  it('names the hash algorithm in the URI', async () => {
    const uri = await calculateJwkThumbprintUri({ jwk: ecJwk, hashAlgorithm: 'sha-512', hashCallback })

    expect(uri).toBe(
      `urn:ietf:params:oauth:jwk-thumbprint:sha-512:${await thumbprintOf(`{"crv":"P-256","kty":"EC","x":"${ecX}","y":"${ecY}"}`, 'sha-512')}`
    )
  })
})

describe('isJwkInSet', () => {
  it('finds a key in a set of keys of different types', async () => {
    const jwks = [ecJwk, ed25519PublicJwk, { kty: 'RSA', n: rsaModulus, e: 'AQAB', kid: '2011-04-29' }]

    expect(await isJwkInSet({ jwk: { kty: 'RSA', n: rsaModulus, e: 'AQAB' }, jwks, hashCallback })).toBe(true)
  })

  it('finds an AKP key in a set without its kid', async () => {
    const { kid: _kid, ...withoutKid } = akpJwk

    expect(await isJwkInSet({ jwk: akpJwk, jwks: [ecJwk, withoutKid], hashCallback })).toBe(true)
  })

  it('finds a public key in a set holding its private key', async () => {
    expect(await isJwkInSet({ jwk: ed25519PublicJwk, jwks: [ed25519PrivateJwk], hashCallback })).toBe(true)
  })

  it('does not find a key that only shares its x with a key in the set', async () => {
    expect(await isJwkInSet({ jwk: { ...ecJwk, y: ecX }, jwks: [ecJwk], hashCallback })).toBe(false)
  })

  it('does not find a key on another curve with the same coordinates', async () => {
    expect(await isJwkInSet({ jwk: { ...ecJwk, crv: 'P-384' }, jwks: [ecJwk], hashCallback })).toBe(false)
  })

  it('does not find a key in an empty set', async () => {
    expect(await isJwkInSet({ jwk: ecJwk, jwks: [], hashCallback })).toBe(false)
  })
})

/**
 * A key in the set whose thumbprint cannot be computed cannot be the key looked for, whose thumbprint
 * can. Whether the key is found must not depend on whether such a key comes before or after it.
 */
describe('isJwkInSet with a set that holds a key without a thumbprint', () => {
  it('finds a key that comes after a key type without thumbprint members', async () => {
    expect(await isJwkInSet({ jwk: ecJwk, jwks: [unknownJwk, ecJwk], hashCallback })).toBe(true)
  })

  it('finds a key that comes before a key type without thumbprint members', async () => {
    expect(await isJwkInSet({ jwk: ecJwk, jwks: [ecJwk, unknownJwk], hashCallback })).toBe(true)
  })

  it('does not find a key in a set that only holds a key type without thumbprint members', async () => {
    expect(await isJwkInSet({ jwk: ecJwk, jwks: [unknownJwk], hashCallback })).toBe(false)
  })

  it('finds a key that comes after a key missing a member the thumbprint is computed over', async () => {
    const { y: _y, ...withoutY } = ecJwk

    expect(await isJwkInSet({ jwk: ecJwk, jwks: [withoutY, ecJwk], hashCallback })).toBe(true)
  })

  it('rejects a key to look for whose key type has no thumbprint members, whatever the set holds', async () => {
    await expect(isJwkInSet({ jwk: unknownJwk, jwks: [unknownJwk], hashCallback })).rejects.toThrow(
      joseError(JoseValidationError, 'Unable to calculate the thumbprint of the jwk')
    )
  })
})
