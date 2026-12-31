import { describe, expect, it } from 'vitest'
import { jwsSignerFromHeader } from '../jws/signer'
import { verifyJwt } from '../jwt/verify-jwt'
import { unsignedCompactJws, validationIssue } from './context'

const mismatch = `kid in header starts with a did that is different from the did value in 'iss'`

/**
 * A DID in `kid` is only bound to the issuer when it is the DID in `iss`: a DID that merely starts
 * with the issuer's DID is a different DID, controlled by somebody else.
 */
describe('binding a did kid to the iss', () => {
  it('rejects a kid whose did extends the host of the iss did', () => {
    expect(() =>
      jwsSignerFromHeader({
        header: { alg: 'ES256', kid: 'did:web:example.com.evil.org#key-1' },
        issuer: 'did:web:example.com',
      })
    ).toThrow(mismatch)
  })

  it('rejects a kid whose did adds a path segment to the iss did', () => {
    expect(() =>
      jwsSignerFromHeader({
        header: { alg: 'ES256', kid: 'did:web:example.com:evil#key-1' },
        issuer: 'did:web:example.com',
      })
    ).toThrow(mismatch)
  })

  it('rejects a kid whose did extends the last segment of the iss did', () => {
    expect(() =>
      jwsSignerFromHeader({
        header: { alg: 'ES256', kid: 'did:web:host:tenant2#key-1' },
        issuer: 'did:web:host:tenant',
      })
    ).toThrow(mismatch)
  })

  it('rejects a did kid when iss is not a did', () => {
    expect(() =>
      jwsSignerFromHeader({ header: { alg: 'ES256', kid: 'did:web:example.com#key-1' }, issuer: 'https://example.com' })
    ).toThrow(mismatch)
  })

  // An iss that only looks like a DID must not leave the DID in kid unbound
  it.each(['did:web', 'did:Web:example.com', 'did:web:example.com/keys', 'did:web:example.com#key-1'])(
    'rejects a did kid of another did when iss is %s, which is not a valid did',
    (issuer) => {
      expect(() =>
        jwsSignerFromHeader({ header: { alg: 'ES256', kid: 'did:web:evil.example/keys/1' }, issuer })
      ).toThrow(mismatch)
    }
  )

  it('accepts a kid that is the iss did followed by a fragment', () => {
    expect(
      jwsSignerFromHeader({ header: { alg: 'ES256', kid: 'did:web:example.com#key-1' }, issuer: 'did:web:example.com' })
    ).toEqual({ method: 'did', alg: 'ES256', didUrl: 'did:web:example.com#key-1' })
  })

  it('accepts a kid that is the iss did followed by a path and a query', () => {
    expect(
      jwsSignerFromHeader({
        header: { alg: 'ES256', kid: 'did:example:123/keys?versionId=1#key-1' },
        issuer: 'did:example:123',
      })
    ).toEqual({ method: 'did', alg: 'ES256', didUrl: 'did:example:123/keys?versionId=1#key-1' })
  })

  it.each(['#key-1', '/keys/1', '?versionId=1#key-1'])('resolves the relative kid %s against the iss did', (kid) => {
    expect(jwsSignerFromHeader({ header: { alg: 'ES256', kid }, issuer: 'did:example:123' })).toEqual({
      method: 'did',
      alg: 'ES256',
      didUrl: `did:example:123${kid}`,
    })
  })

  it('resolves a relative kid against an iss did with colons and percent-encoding in its method-specific id', () => {
    expect(
      jwsSignerFromHeader({ header: { alg: 'ES256', kid: '#key-1' }, issuer: 'did:web:example.com%3A8443:tenant' })
    ).toEqual({ method: 'did', alg: 'ES256', didUrl: 'did:web:example.com%3A8443:tenant#key-1' })
  })

  // A relative kid only resolves against a DID, not a DID URL or a value that is not a DID
  it.each(['did:example', 'did:example:', 'did:Example:123', 'did:example:123/path', 'did:example:123#key-1'])(
    'rejects a relative kid against the iss %s',
    (issuer) => {
      expect(() => jwsSignerFromHeader({ header: { alg: 'ES256', kid: '/keys/1' }, issuer })).toThrow(
        `'iss' value must be a valid did to resolve the relative kid in header against`
      )
    }
  )

  // `//` resolves to another DID (RFC 3986 Section 5.2.2), and a path without `/` reads as a plain key id
  it.each(['//evil.example/keys/1', 'keys/1'])(
    'rejects the kid %s that is not a DID URL or a path, query or fragment',
    (kid) => {
      expect(() => jwsSignerFromHeader({ header: { alg: 'ES256', kid }, issuer: 'did:example:123' })).toThrow(
        `kid in header must start with 'did:', '/', '?' or '#' when the 'iss' value is a did`
      )
    }
  )

  it('accepts a kid that is exactly the iss did', () => {
    expect(
      jwsSignerFromHeader({ header: { alg: 'ES256', kid: 'did:example:123' }, issuer: 'did:example:123' })
    ).toEqual({
      method: 'did',
      alg: 'ES256',
      didUrl: 'did:example:123',
    })
  })

  it('accepts a kid whose did extends the iss did when the caller allows a mismatch', () => {
    expect(
      jwsSignerFromHeader({
        header: { alg: 'ES256', kid: 'did:web:example.com.evil.org#key-1' },
        issuer: 'did:web:example.com',
        allowDidKidIssuerMismatch: true,
      })
    ).toEqual({ method: 'did', alg: 'ES256', didUrl: 'did:web:example.com.evil.org#key-1' })
  })

  it('rejects a JWT signed by a did that extends its iss before the verification callback is called', async () => {
    const jwt = unsignedCompactJws(
      { alg: 'ES256', kid: 'did:web:example.com.evil.org#key-1' },
      { iss: 'did:web:example.com' }
    )
    let calls = 0

    await expect(
      verifyJwt({
        jwt,
        verifyJwsCallback: () => {
          calls++
          return { verified: true, signerJwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' } }
        },
      })
    ).rejects.toThrow(validationIssue(['kid'], 'claim_value_mismatch'))
    expect(calls).toBe(0)
  })
})
