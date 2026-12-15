import { Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { errorMessageValue } from '@owf/identity-common'
import type { JwsSigner, JwsSignerJwk } from '@owf/jose'
import type { CredentialConfigurationSupported } from '../../metadata/credential-issuer/z-credential-issuer-metadata'

export type CredentialRequestProofConfiguration = Pick<
  CredentialConfigurationSupported,
  'proof_types_supported' | 'cryptographic_binding_methods_supported'
>

function invalidProof(errorDescription: string) {
  return new Oauth2ServerErrorResponseError({
    error: Oauth2ErrorCodes.InvalidProof,
    error_description: errorDescription,
  })
}

/**
 * The entry of `proofType` in `proof_types_supported` of the credential configuration. Returns `undefined` when
 * `proof_types_supported` is absent, and throws `invalid_proof` when it does not contain `proofType`.
 */
export function getSupportedProofType(
  credentialConfiguration: CredentialRequestProofConfiguration,
  proofType: 'jwt' | 'attestation'
) {
  const proofTypesSupported = credentialConfiguration.proof_types_supported
  if (!proofTypesSupported) return undefined

  const supportedProofType = proofTypesSupported[proofType]
  if (!supportedProofType) {
    throw invalidProof(`Proof type '${proofType}' is not supported for the credential configuration`)
  }

  return supportedProofType
}

/**
 * Throws `invalid_proof` when `alg` is not in `proof_signing_alg_values_supported` of the supported proof type.
 * Does nothing when there is no supported proof type.
 */
export function verifyProofSigningAlgSupported(
  supportedProofType: ReturnType<typeof getSupportedProofType>,
  proofType: 'jwt' | 'attestation',
  alg: string
) {
  if (supportedProofType && !supportedProofType.proof_signing_alg_values_supported.includes(alg)) {
    throw invalidProof(
      `Proof signing alg value '${errorMessageValue(alg)}' is not supported for proof type '${proofType}' in the credential configuration`
    )
  }
}

function isBindingMethodSupported(bindingMethods: string[], signer: JwsSigner | Pick<JwsSignerJwk, 'method'>) {
  switch (signer.method) {
    case 'jwk':
      return {
        bindingMethod: 'jwk',
        isSupported: bindingMethods.includes('jwk') || bindingMethods.includes('cose_key'),
      }
    case 'did': {
      const bindingMethod = `did:${signer.didUrl.split(':')[1]}`
      return { bindingMethod, isSupported: bindingMethods.includes(bindingMethod) }
    }
    default:
      return { bindingMethod: signer.method, isSupported: false }
  }
}

/**
 * Throws `invalid_proof` when the binding method of the proof key is not in `cryptographic_binding_methods_supported`:
 * a `jwk` key matches `jwk` or `cose_key`, a DID matches `did:<method>`, and any other key is rejected.
 * Does nothing when `cryptographic_binding_methods_supported` is absent.
 */
export function verifyBindingMethodSupported(
  credentialConfiguration: CredentialRequestProofConfiguration,
  signer: JwsSigner | Pick<JwsSignerJwk, 'method'>
) {
  const bindingMethods = credentialConfiguration.cryptographic_binding_methods_supported
  if (!bindingMethods) return

  const { bindingMethod, isSupported } = isBindingMethodSupported(bindingMethods, signer)
  if (!isSupported) {
    throw invalidProof(
      `Proof key binding method '${errorMessageValue(bindingMethod)}' is not supported for the credential configuration. Supported binding methods are ${bindingMethods.join(', ')}`
    )
  }
}
