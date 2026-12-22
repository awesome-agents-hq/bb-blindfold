// Input validation for everything that reaches the KeePassXC session or a
// child process. The KeePassXC session is a line-oriented shell, so any
// untrusted text interpolated into a command must be restricted first.

/** A vault entry name: letters, digits, `_`, `.`, `-`; at most 63 chars. */
export const SECRET_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/;
/** An environment variable name for `run --env NAME=secret://handle`. */
export const ENV_NAME_PATTERN = /^[A-Z_][A-Z0-9_]*$/;
/** One hostname label sequence, e.g. `api.github.com`. Lowercase only. */
const HOST_PATTERN = /^(?=.{1,253}$)([a-z0-9-]+\.)*[a-z0-9-]+$/;

export const HANDLE_PREFIX = "secret://";
/** Secrets shorter than this cannot be scrubbed from output without mangling it. */
export const MIN_SECRET_LENGTH = 8;
export const MAX_SECRET_LENGTH = 16 * 1024;
/** Prefix of the Notes field that carries the intended hosts. */
export const HOSTS_NOTE_PREFIX = "bb-hosts=";

export class InvalidInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidInputError";
  }
}

export function assertSecretName(name: string): string {
  if (!SECRET_NAME_PATTERN.test(name)) {
    throw new InvalidInputError(
      `Invalid secret name "${name}". Use letters, digits, "_", "." or "-" (1-63 characters, starting with a letter or digit).`,
    );
  }
  return name;
}

/** Turn `secret://github` into `github`; reject anything else. */
export function parseHandle(handle: string): string {
  if (!handle.startsWith(HANDLE_PREFIX)) {
    throw new InvalidInputError(
      `Invalid handle "${handle}". A handle looks like ${HANDLE_PREFIX}<name>.`,
    );
  }
  return assertSecretName(handle.slice(HANDLE_PREFIX.length));
}

export function toHandle(name: string): string {
  return `${HANDLE_PREFIX}${name}`;
}

/** Parse `NAME=secret://handle` pairs from repeated `--env` options. */
export function parseEnvBinding(binding: string): { envName: string; name: string } {
  const eq = binding.indexOf("=");
  if (eq <= 0) {
    throw new InvalidInputError(
      `Invalid --env value "${binding}". Use NAME=${HANDLE_PREFIX}<name>.`,
    );
  }
  const envName = binding.slice(0, eq);
  if (!ENV_NAME_PATTERN.test(envName)) {
    throw new InvalidInputError(
      `Invalid environment variable name "${envName}". Use uppercase letters, digits and "_".`,
    );
  }
  return { envName, name: parseHandle(binding.slice(eq + 1)) };
}

/** Normalise a comma-separated host list. Returns [] for undefined or empty. */
export function parseHosts(input: string | readonly string[] | undefined): string[] {
  if (input === undefined) return [];
  const parts = (typeof input === "string" ? input.split(",") : [...input])
    .map((part) => part.trim().toLowerCase())
    .filter((part) => part !== "");
  const unique: string[] = [];
  for (const host of parts) {
    if (!HOST_PATTERN.test(host)) {
      throw new InvalidInputError(
        `Invalid host "${host}". Use a bare hostname such as api.github.com.`,
      );
    }
    if (!unique.includes(host)) unique.push(host);
  }
  if (unique.length > 16) throw new InvalidInputError("At most 16 hosts per secret.");
  return unique;
}

export function hostsToNote(hosts: readonly string[]): string {
  return `${HOSTS_NOTE_PREFIX}${hosts.join(",")}`;
}

export function hostsFromNote(note: string): string[] {
  const line = note.split("\n").find((l) => l.startsWith(HOSTS_NOTE_PREFIX));
  if (line === undefined) return [];
  try {
    return parseHosts(line.slice(HOSTS_NOTE_PREFIX.length));
  } catch {
    return [];
  }
}

/** A secret value must be one line: the session reads it from a single stdin line. */
export function assertSecretValue(value: string): string {
  if (value.length < MIN_SECRET_LENGTH) {
    throw new InvalidInputError(
      `The secret is shorter than ${MIN_SECRET_LENGTH} characters. Shorter values cannot be scrubbed from output safely.`,
    );
  }
  if (value.length > MAX_SECRET_LENGTH) {
    throw new InvalidInputError(`The secret is longer than ${MAX_SECRET_LENGTH} characters.`);
  }
  if (/[\r\n\0]/.test(value)) {
    throw new InvalidInputError(
      "The secret must be a single line without NUL characters. Multi-line secrets such as SSH keys are not supported yet.",
    );
  }
  return value;
}

export function assertMasterPassword(password: string): string {
  if (password === "") throw new InvalidInputError("The master password is empty.");
  if (/[\r\n\0]/.test(password)) {
    throw new InvalidInputError("The master password must be a single line without NUL characters.");
  }
  return password;
}
