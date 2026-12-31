import { Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { parseWithSchema } from '@owf/identity-common'
import z from 'zod'
import { attestationProofTypeIdentifier } from '../formats/proof-type/attestation/z-attestation-proof-type'
import { diVpProofTypeIdentifier } from '../formats/proof-type/di-vp/z-di-vp-proof-type'
import { jwtProofTypeIdentifier } from '../formats/proof-type/jwt/z-jwt-proof-type'
import { getKnownCredentialConfigurationSupportedById } from '../metadata/credential-issuer/credential-issuer-metadata'
import type { CredentialConfigurationSupportedWithFormats } from '../metadata/credential-issuer/z-credential-issuer-metadata'
import type { IssuerMetadataResult } from '../metadata/fetch-issuer-metadata'
import { verifyCredentialResponseEncryption } from './verify-credential-response-encryption'
import {
  allCredentialRequestFormatIdentifiers,
  allCredentialRequestFormats,
  type CredentialRequest,
  type CredentialRequestFormatSpecific,
  zCredentialRequest,
} from './z-credential-request'
import {
  allCredentialRequestProofs,
  type CredentialRequestProofsFormatSpecific,
  type CredentialResponseEncryption,
  zCredentialRequestProofs,
} from './z-credential-request-common'

export interface ParseCredentialRequestPayloadOptions {
  issuerMetadata: IssuerMetadataResult
  credentialRequest: unknown
}

export interface ParseCredentialRequestReturn {
  /**
   * If the request was for a `format` that is known to this library it will have the
   * format specific data defined here. Will not be defined if the request is for an unknown format,
   * or if `credential_identifier` is used.
   */
  format?: CredentialRequestFormatSpecific

  /**
   * If the request contains `proof` or `proofs` with a `proof_type` that is known to this
   * library it will have the proof type specific data defined here. Will not be defined
   * if the `proof_type` is not known or no `proof` or `proofs` were included.
   *
   * The `proof` property is parsed to the new proofs structure and the entries will
   * always only have a single entry in this case.
   *
   * NOTE: this value being `undefined` does NOT mean there were no proofs.
   * It means that either there were no proofs, or that the proof format is not
   * known to this library
   */
  proofs?: CredentialRequestProofsFormatSpecific

  /**
   * If authorization details were used a `credential_identifier` will be included
   * in the request. Will not be defined if `format` is defined.
   */
  credentialIdentifier?: string

  /**
   * Starting from OID4VCI draft 15 the credential request can include a `credential_configuration_id`.
   * This will only be defined if the request included the credential configuration id.
   *
   * An error will be thrown if a credential configuration id was included in the request that is not
   * present in the credential configurations supported of the issuer metadata
   */
  credentialConfigurationId?: string

  /**
   * If the request included a `credential_configuration_id` with a known format, it will
   * be included here. It's still possible `credential_configuration_id` was defined, but
   * it's not a known format.
   */
  credentialConfiguration?: CredentialConfigurationSupportedWithFormats

  /**
   * The validated credential request. If both `format` and `credentialIdentifier` are
   * undefined you can still handle the request by using this object directly.
   */
  credentialRequest: CredentialRequest

  /**
   * If the request includes `credential_response_encryption`, this contains the
   * encryption parameters the client expects the issuer to use for encrypting the response.
   *
   * The parameters are checked against the `credential_response_encryption` of the issuer metadata.
   *
   * When defined, the issuer should encrypt the credential response using the provided
   * JWK, algorithm, and content encryption algorithm, and return it with
   * `Content-Type: application/jwt`.
   */
  credentialResponseEncryption?: CredentialResponseEncryption
}

// `zCredentialRequest` parses the format specific parameters in a transform, so their keys are only in the format schemas
const zCredentialRequestKeys = z.union([zCredentialRequest, ...allCredentialRequestFormats])

export function parseCredentialRequestPayload(
  options: ParseCredentialRequestPayloadOptions
): ParseCredentialRequestReturn {
  const parsedCredentialRequest = parseWithSchema(zCredentialRequest, options.credentialRequest)
  if (!parsedCredentialRequest.success) {
    throw Oauth2ServerErrorResponseError.fromValidationIssues(
      {
        error: Oauth2ErrorCodes.InvalidCredentialRequest,
        error_description: 'Error validating credential request',
      },
      parsedCredentialRequest.issues,
      { schema: zCredentialRequestKeys }
    )
  }
  const credentialRequest = parsedCredentialRequest.data

  // OpenID4VCI 1.0 Section 12.2.4: `batch_size` is the maximum array size of the `proofs` parameter, and without
  // `batch_credential_issuance` the credential issuer accepts only one key proof
  if (credentialRequest.proofs) {
    const maxProofs = options.issuerMetadata.credentialIssuer.batch_credential_issuance?.batch_size ?? 1
    const proofCount = Object.values(credentialRequest.proofs)[0].length
    if (proofCount > maxProofs) {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidCredentialRequest,
        error_description: `The 'proofs' parameter contains ${proofCount} key proofs, but the credential issuer accepts at most ${maxProofs}.`,
      })
    }
  }

  let proofs: CredentialRequestProofsFormatSpecific | undefined

  // Try to parse the known proofs from the `proofs` object
  const knownProofs = zCredentialRequestProofs.strict().safeParse(credentialRequest.proofs)
  if (knownProofs.success) {
    proofs = knownProofs.data
  }

  // Try to parse the known proof from the `proof`
  const knownProof = z.union(allCredentialRequestProofs).safeParse(credentialRequest.proof)
  if (knownProof.success && knownProof.data.proof_type === jwtProofTypeIdentifier) {
    proofs = { [jwtProofTypeIdentifier]: [knownProof.data.jwt] }
  } else if (knownProof.success && knownProof.data.proof_type === attestationProofTypeIdentifier) {
    proofs = { [attestationProofTypeIdentifier]: [knownProof.data.attestation] }
  } else if (knownProof.success && knownProof.data.proof_type === diVpProofTypeIdentifier) {
    proofs = { [diVpProofTypeIdentifier]: [knownProof.data.di_vp] }
  }

  const credentialResponseEncryption = credentialRequest.credential_response_encryption
  verifyCredentialResponseEncryption(credentialResponseEncryption, options.issuerMetadata.credentialIssuer)

  if (credentialRequest.credential_configuration_id) {
    if (
      !options.issuerMetadata.credentialIssuer.credential_configurations_supported[
        credentialRequest.credential_configuration_id
      ]
    ) {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.UnknownCredentialConfiguration,
        // RFC 6749 Section 5.2 limits the characters of error_description, so the id of the request is left out
        error_description:
          'Credential configuration with the requested id not found in credential configurations supported.',
      })
    }

    // This will throw an error if the credential configuration is not valid
    getKnownCredentialConfigurationSupportedById(options.issuerMetadata, credentialRequest.credential_configuration_id)

    const credentialConfigurations = options.issuerMetadata.knownCredentialConfigurations

    return {
      credentialConfiguration: credentialConfigurations[credentialRequest.credential_configuration_id],
      credentialConfigurationId: credentialRequest.credential_configuration_id,
      credentialRequest,
      proofs,
      credentialResponseEncryption,
    }
  }

  if (credentialRequest.credential_identifier) {
    return {
      credentialIdentifier: credentialRequest.credential_identifier,
      credentialRequest,
      proofs,
      credentialResponseEncryption,
    }
  }

  if (
    credentialRequest.format &&
    allCredentialRequestFormatIdentifiers.includes(
      credentialRequest.format as (typeof allCredentialRequestFormatIdentifiers)[number]
    )
  ) {
    // Removes all claims that are not specific to this format
    const format = parseWithSchema(z.union(allCredentialRequestFormats), credentialRequest)
    if (!format.success) {
      throw Oauth2ServerErrorResponseError.fromValidationIssues(
        {
          error: Oauth2ErrorCodes.InvalidCredentialRequest,
          error_description: 'Unable to validate format specific properties from credential request',
        },
        format.issues,
        { schema: zCredentialRequestKeys }
      )
    }

    return {
      format: format.data,
      credentialRequest,
      proofs,
      credentialResponseEncryption,
    }
  }

  return {
    credentialRequest,
    proofs,
    credentialResponseEncryption,
  }
}
