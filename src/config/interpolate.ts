/** Where the values of `${VAR}` references come from. `process.env` satisfies it. */
export type Environment = Readonly<Record<string, string | undefined>>;

export type InterpolationResult =
  | { readonly ok: true; readonly value: string }
  /** `variable` is set when the problem is a variable that has no value and no default. */
  | { readonly ok: false; readonly message: string; readonly variable?: string };

const REFERENCE_START = "${";
const VARIABLE_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const DEFAULT_SEPARATOR = ":-";

/**
 * Replaces `${VAR}` and `${VAR:-default}` in `text` with values from `env`.
 *
 * - `${VAR}` needs a variable that is set; an unset one is an error.
 * - `${VAR:-default}` uses the default when the variable is unset or empty.
 *   The default is literal text up to the next `}`.
 * - The result is never scanned again: a value or a default that itself
 *   contains `${X}` stays as it is.
 * - Nothing else is special. `$VAR`, `$(command)` and backticks are plain
 *   text, and nothing is ever executed.
 * - A `${` that does not start a well-formed reference is an error rather
 *   than text, so that a typo cannot silently become a literal value.
 *
 * Error messages name the variable and never contain a value.
 */
export function interpolate(text: string, env: Environment): InterpolationResult {
  let value = "";
  let position = 0;
  for (;;) {
    const start = text.indexOf(REFERENCE_START, position);
    if (start === -1) {
      return { ok: true, value: value + text.slice(position) };
    }
    const end = text.indexOf("}", start);
    if (end === -1) {
      return { ok: false, message: "unterminated variable reference: expected a closing brace" };
    }
    const body = text.slice(start + REFERENCE_START.length, end);
    const separator = body.indexOf(DEFAULT_SEPARATOR);
    const name = separator === -1 ? body : body.slice(0, separator);
    if (!VARIABLE_NAME.test(name)) {
      return {
        ok: false,
        message:
          "invalid variable reference: expected ${NAME} or ${NAME:-default}, " +
          "with a name made of letters, digits and underscores",
      };
    }
    const found = Object.hasOwn(env, name) ? env[name] : undefined;
    let replacement: string;
    if (separator === -1) {
      if (found === undefined) {
        return {
          ok: false,
          message: `environment variable ${name} is not set and the reference has no default`,
          variable: name,
        };
      }
      replacement = found;
    } else {
      replacement =
        found === undefined || found === ""
          ? body.slice(separator + DEFAULT_SEPARATOR.length)
          : found;
    }
    value += text.slice(position, start) + replacement;
    position = end + 1;
  }
}
