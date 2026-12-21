import { isSameJwk, type VerifyJwsCallback } from '@owf/jose'
import type { DisclosureFrame } from '@sd-jwt/core'
import { SdJwtInstance } from '@sd-jwt/core'
import { createSignerVerifier, digest, ES256, generateSalt } from './utils'

;(async () => {
  const { signJws, verifyJws, publicJwk } = await createSignerVerifier()
  const untrustedIssuer = await createSignerVerifier()

  // 1. The keys of the issuers you trust
  const trustedKeys = [publicJwk]

  // 2. Create a verify callback that decides whether the issuer is trusted, before verifying the signature.
  // The signer is established from the header of the JWT, so it carries the `jwk` the issuer signed with.
  const trustListVerifyJws: VerifyJwsCallback = async (signer, options) => {
    if (signer.method !== 'jwk' || !trustedKeys.some((trustedKey) => isSameJwk(trustedKey, signer.publicJwk))) {
      return { verified: false }
    }
    return verifyJws(signer, options)
  }

  const sdjwt = new SdJwtInstance({
    signJws,
    verifyJws: trustListVerifyJws, // use the trust list verify callback
    signAlg: ES256.alg,
    hasher: digest,
    hashAlg: 'sha-256',
    saltGenerator: generateSalt,
  })

  // Issuer Define the claims object with the user's information
  const claims = {
    firstname: 'John',
    lastname: 'Doe',
    ssn: '123-45-6789',
    id: '1234',
  }

  // Issuer Define the disclosure frame to specify which claims can be disclosed
  const disclosureFrame: DisclosureFrame<typeof claims> = {
    _sd: ['firstname', 'lastname', 'ssn'],
  }

  // Issue a signed JWT credential with the specified claims and disclosures
  // The `jwk` signer adds the key of the issuer to the header
  // Return a Encoded SD JWT. Issuer send the credential to the holder
  const credential = await sdjwt.issue(
    {
      iss: 'Issuer',
      iat: Math.floor(Date.now() / 1000),
      ...claims,
    },
    disclosureFrame,
    { signer: { method: 'jwk', publicJwk, alg: ES256.alg } }
  )

  // Holder Receive the credential from the issuer and validate it
  // Return a result of header and payload
  const _valid = await sdjwt.validate(credential)

  // Holder Define the presentation frame to specify which claims should be presented
  // The list of presented claims must be a subset of the disclosed claims
  // the presentation frame is determined by the verifier or the protocol that was agreed upon between the holder and the verifier
  const presentationFrame = { firstname: true, id: true, ssn: true }

  // Create a presentation using the issued credential and the presentation frame
  // return a Encoded SD JWT. Holder send the presentation to the verifier
  const presentation = await sdjwt.present<typeof claims>(credential, presentationFrame)

  // Verifier Define the required claims that need to be verified in the presentation
  const requiredClaims = ['firstname', 'ssn', 'id']

  // Verify the presentation, which only succeeds when the issuer is in the trust list
  const verified = await sdjwt.verify(presentation, {
    requiredClaimKeys: requiredClaims,
  })
  console.log(verified)

  // A credential from an issuer that is not in the trust list is rejected
  const untrustedSdJwt = new SdJwtInstance({
    signJws: untrustedIssuer.signJws,
    hasher: digest,
    saltGenerator: generateSalt,
  })
  const untrusted = await untrustedSdJwt.issue(claims, disclosureFrame, {
    signer: { method: 'jwk', publicJwk: untrustedIssuer.publicJwk, alg: ES256.alg },
  })
  await sdjwt.verify(untrusted).catch((error) => console.log('untrusted issuer rejected:', error.message))
})()
