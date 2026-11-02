import type { VerifyJwsCallback } from '@owf/jose'
import type { DisclosureFrame } from '@sd-jwt/core'
import { SdJwtInstance } from '@sd-jwt/core'
import { createSignerVerifier, digest, ES256, generateSalt } from './utils'

;(async () => {
  const { signJws, verifyJws } = await createSignerVerifier()

  // 1. The keys of the issuers you trust, identified by their key id
  const trustAnchors = ['trusted-issuer']

  // 2. Create a verify callback that decides whether the issuer is trusted, before verifying the signature.
  // The signer is established from the header of the JWT, so it carries the `kid` the issuer signed with.
  const trustListVerifyJws: VerifyJwsCallback = async (signer, options) => {
    if (!signer.kid || !trustAnchors.includes(signer.kid)) {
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
  // The `kid` in the header identifies the key of the issuer
  // Return a Encoded SD JWT. Issuer send the credential to the holder
  const credential = await sdjwt.issue(
    {
      iss: 'Issuer',
      iat: Math.floor(Date.now() / 1000),
      ...claims,
    },
    disclosureFrame,
    { header: { kid: 'trusted-issuer' } }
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
  const untrusted = await sdjwt.issue(claims, disclosureFrame, { header: { kid: 'unknown-issuer' } })
  await sdjwt.verify(untrusted).catch((error) => console.log('untrusted issuer rejected:', error.message))
})()
