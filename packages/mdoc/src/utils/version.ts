import { errorMessageValue } from '@owf/identity-common'
import type { MdocVerificationIssues } from '../mdoc/verification-result'

/**
 * ISO/IEC 18013-5 8.1: a version is `major.minor`, and an unknown minor version of a known major
 * version must not cause an error. Every structure this library supports has major version 1.
 */
export const supportedVersionRegex = /^1\.\d+$/

export const isSupportedVersion = (version: string) => supportedVersionRegex.test(version)

/**
 * Add an issue when the version of a structure does not have a major version this library supports.
 */
export const verifyVersion = (
  options: { structure: string; version: string | undefined },
  issues: MdocVerificationIssues
) => {
  const { structure, version } = options
  if (version !== undefined && isSupportedVersion(version)) return

  issues.add({
    code: 'unsupported',
    path: ['version'],
    message: `${structure} has version '${errorMessageValue(String(version))}', but only major version 1 is supported`,
  })
}
