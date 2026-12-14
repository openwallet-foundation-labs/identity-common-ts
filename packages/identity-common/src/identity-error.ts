import { getIdentityCommonConfig } from './config'
import { type ValidationIssue, validationErrorMessage } from './validation'

export interface IdentityErrorOptions<Issue extends ValidationIssue = ValidationIssue> {
  /** Structured detail about the failure, e.g. the zod issues of a schema that did not match */
  details?: unknown
  sensitive?: Record<string, unknown>
  /** The issues of the failure. The message lists the errors among them, see {@link validationErrorMessage}. */
  issues?: Issue[]
  /** The error this one was thrown for, e.g. the `TypeError` of a failed `fetch` */
  cause?: unknown
}

/**
 * IdentityError is the base error class for all identity-common-ts packages.
 *
 * Package-specific error classes should extend this class.
 */
export class IdentityError<Issue extends ValidationIssue = ValidationIssue> extends Error {
  public details?: unknown
  declare public readonly sensitive?: Record<string, unknown>
  /** The issues of the failure, to branch on by their `code`, e.g. `fetch_failed`. Empty when it has none. */
  public readonly issues: Issue[]
  // NOTE: declared here rather than passed to `super`, as the project targets ES2020 and `Error.cause` is ES2022.
  public readonly cause?: unknown

  constructor(message: string = new.target.name, options?: IdentityErrorOptions<Issue>) {
    super(
      validationErrorMessage(
        options?.sensitive && getIdentityCommonConfig().includeSensitiveErrorDetails
          ? `${message} ${JSON.stringify(options.sensitive)}`
          : message,
        options?.issues ?? []
      )
    )

    // NOTE: `new.target` is the class that was constructed, so `instanceof` holds for every
    // subclass, however deep, without any of them having to repeat this. Setting
    // `IdentityError.prototype` here instead would overwrite the prototype that `super()`
    // installed, and break `instanceof` for every subclass that does not set it again itself.
    //
    // The call is only needed when this compiles down to ES5, where `super()` becomes
    // `Error.call(this)` and returns a new object rather than initializing `this`.
    Object.setPrototypeOf(this, new.target.prototype)

    // Named after the class that was constructed for the same reason, so a subclass that does not
    // set a name is not reported as an `IdentityError`. One that does set it overrides this.
    this.name = new.target.name
    this.details = options?.details
    this.issues = options?.issues ?? []
    this.cause = options?.cause
    if (options?.sensitive) {
      Object.defineProperty(this, 'sensitive', { value: options.sensitive, enumerable: false })
    }
  }

  /**
   * The first issue with `code`, typed by its code, or `undefined` when there is none
   *
   * @example
   * ```typescript
   * const expired = error.findIssue('expired')
   * if (expired) console.log(expired.context.expiredAt)
   * ```
   */
  findIssue<Code extends this['issues'][number]['code']>(
    code: Code
  ): (this['issues'][number] & { code: Code }) | undefined {
    return this.issues.find((issue): issue is this['issues'][number] & { code: Code } => issue.code === code)
  }

  getFullMessage(): string {
    return `${this.name}: ${this.message} ${this.details ? `- ${JSON.stringify(this.details)}` : ''}`
  }
}

const ESCAPED_CONTROL_CHARACTERS: Record<string, string> = { '\n': '\\n', '\r': '\\r', '\t': '\\t' }

function isControlCharacter(code: number) {
  // C0 and C1 controls, DEL, and the line and paragraph separators
  return code < 0x20 || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029
}

/**
 * A value as it can be put in an error message, which may be logged. Control characters are escaped, e.g. a line
 * break as `\n`, so a value of the input can't start a log line of its own, and a value longer than `maxLength`
 * characters is cut off.
 */
export function errorMessageValue(value: string | number, maxLength = 200): string {
  const text = String(value)
  const cut = text.length > maxLength ? `${text.slice(0, maxLength)}...` : text

  let escaped = ''
  for (const character of cut) {
    const code = character.charCodeAt(0)
    escaped += isControlCharacter(code)
      ? (ESCAPED_CONTROL_CHARACTERS[character] ?? `\\u${code.toString(16).padStart(4, '0')}`)
      : character
  }
  return escaped
}

/**
 * Thrown when a value does not validate, with the `issues` of the validation. The message
 * lists the errors among them, see {@link validationErrorMessage}.
 */
export class ValidationError<Issue extends ValidationIssue = ValidationIssue> extends IdentityError<Issue> {
  constructor(message: string, options: IdentityErrorOptions<Issue> & { issues: Issue[] }) {
    super(message, options)
  }
}

/**
 * The message of `error` with the message of its `cause`, e.g. `fetch failed (getaddrinfo ENOTFOUND example.com)`.
 * Node.js's `fetch` fails with only `fetch failed`, and puts the reason in `cause`.
 */
export function errorMessageWithCause(error: unknown): string {
  if (!(error instanceof Error)) return String(error)

  const cause = (error as { cause?: unknown }).cause
  return cause instanceof Error && cause.message !== error.message
    ? `${error.message} (${cause.message})`
    : error.message
}
