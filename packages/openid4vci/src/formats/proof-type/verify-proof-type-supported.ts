import { Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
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

export function verifyProofSigningAlgSupported(
  supportedProofType: ReturnType<typeof getSupportedProofType>,
  proofType: 'jwt' | 'attestation',
  alg: string
) {
  if (supportedProofType && !supportedProofType.proof_signing_alg_values_supported.includes(alg)) {
    throw invalidProof(
      `Proof signing alg value '${alg}' is not supported for proof type '${proofType}' in the credential configuration`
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
      return { bindingMethod, isSupported: bindingMethods.includes('did') || bindingMethods.includes(bindingMethod) }
    }
    default:
      return { bindingMethod: signer.method, isSupported: false }
  }
}

export function verifyBindingMethodSupported(
  credentialConfiguration: CredentialRequestProofConfiguration,
  signer: JwsSigner | Pick<JwsSignerJwk, 'method'>
) {
  const bindingMethods = credentialConfiguration.cryptographic_binding_methods_supported
  if (!bindingMethods) return

  const { bindingMethod, isSupported } = isBindingMethodSupported(bindingMethods, signer)
  if (!isSupported) {
    throw invalidProof(
      `Proof key binding method '${bindingMethod}' is not supported for the credential configuration. Supported binding methods are ${bindingMethods.join(', ')}`
    )
  }
}
