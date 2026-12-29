import { getIdentityCommonConfig } from './config'
import type { ValidationIssue } from './validation'
import { validationErrorMessage } from './validation-message'

/**
 * One issue of `Issue`, for each of its codes, with the context of that code. Without `message`
 * it has the message of the error, without `path` an empty one, and without `severity` it is an error.
 */
export type IdentityErrorIssueInput<Issue extends ValidationIssue> = Issue extends unknown
  ? Omit<Issue, 'severity' | 'path' | 'message'> & Partial<Pick<Issue, 'severity' | 'path' | 'message'>>
  : never

/**
 * The options of an error: its `issues`, or the fields of its one issue, such as
 * `{ code: 'invalid_signature', path: ['signature'] }`
 */
export type IdentityErrorOptions<Issue extends ValidationIssue = ValidationIssue> = {
  /** Additional information about the failure, e.g. the values a failed check compared */
  details?: unknown

  /** The error that caused this one */
  cause?: unknown

  /**
   * Values that may be sensitive, such as what a request contained. They are left out of the message and of the
   * serialization unless `includeSensitiveErrorDetails` is set.
   */
  sensitive?: Record<string, unknown>
} & (
  | {
      /** What went wrong, each with a code, which the message lists. Without them or a `code`, the error has none. */
      issues?: Issue[]
      code?: undefined
    }
  | (IdentityErrorIssueInput<Issue> & { issues?: undefined })
)

/**
 * IdentityError is the base error class for all identity-common-ts packages.
 *
 * Package-specific error classes should extend this class.
 */
export class IdentityError<Issue extends ValidationIssue = ValidationIssue> extends Error {
  public details?: unknown
  declare public readonly sensitive?: Record<string, unknown>
  // NOTE: declared explicitly, as `Error.cause` is ES2022 and the project targets ES2020.
  public readonly cause?: unknown

  /** The issues of the failure, to branch on by their `code`, e.g. `fetch_failed`. Empty when it has none. */
  public readonly issues: Issue[]

  constructor(message: string = new.target.name, options: IdentityErrorOptions<Issue> = {}) {
    const { issues, details, cause, sensitive } = options
    // `{ code, ... }` is short for `{ issues: [{ code, ... }] }`. Only issue fields are copied, as a subclass may add options, e.g. `status`
    const fields = options as Partial<ValidationIssue>
    const issue: ValidationIssue | undefined =
      fields.code === undefined
        ? undefined
        : {
            severity: fields.severity ?? 'error',
            code: fields.code,
            path: fields.path ?? [],
            message: fields.message ?? message,
            ...(fields.pathLabels && { pathLabels: fields.pathLabels }),
            ...(fields.requirement && { requirement: fields.requirement }),
            ...(fields.context !== undefined && { context: fields.context }),
          }
    // An issue without a message of its own would only repeat the error message, so the message doesn't list it
    const fullMessage = validationErrorMessage(
      message,
      issues ?? (issue && fields.message !== undefined ? [issue] : [])
    )
    super(
      sensitive && getIdentityCommonConfig().includeSensitiveErrorDetails
        ? `${fullMessage} ${JSON.stringify(sensitive)}`
        : fullMessage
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
    this.details = details
    this.cause = cause
    this.issues = issues ?? (issue ? [issue as Issue] : [])
    if (sensitive) {
      Object.defineProperty(this, 'sensitive', { value: sensitive, enumerable: false })
    }
  }

  /**
   * The first issue with `code`, or with one of the codes of a list, and with a `path` at exactly that path, typed by
   * its code, or `undefined` when there is none. Without a code, it is the first issue at `path`.
   *
   * @example
   * ```typescript
   * const expired = error.findIssue('expired')
   * if (expired) console.log(expired.context.expiredAt)
   * const signature = error.findIssue(['invalid_signature', 'key_not_found'])
   * const kid = error.findIssue('claim_value_mismatch', ['kid'])
   * const atKid = error.findIssue(undefined, ['kid'])
   * ```
   */
  findIssue<Code extends Issue['code'] = Issue['code']>(
    code: Code | ReadonlyArray<Code> | undefined,
    path?: ReadonlyArray<string | number>
  ): (Issue & { code: Code }) | undefined {
    return this.issues.find(
      (issue): issue is Issue & { code: Code } =>
        (code === undefined ||
          (typeof code === 'string' ? issue.code === code : (code as ReadonlyArray<string>).includes(issue.code))) &&
        (!path || (issue.path.length === path.length && path.every((segment, index) => issue.path[index] === segment)))
    )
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
