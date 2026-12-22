// A long-lived `keepassxc-cli open <db>` session.
//
// The spike (keepassxc-cli 2.8.0, macOS) established the protocol this relies on:
//   - the password prompt ("Enter password to unlock <path>: ") is on stderr;
//   - after unlock, stdout ends with the prompt "<basename(db)>> ";
//   - each command is echoed to stdout as its first line ONLY in some environments
//     (a terminal type enables it), so echo mode is detected at unlock;
//   - results go to stdout, errors go to stderr;
//   - `add -p` asks for the entry password on stdout ("Enter password for new entry: ").
// The master password and secret values are only ever written to the child's
// stdin. They never appear in argv, logs or thrown error messages.

import { spawn as nodeSpawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { accessSync, constants, mkdirSync } from "node:fs";
import { basename, dirname } from "node:path";
import {
  assertMasterPassword,
  assertSecretName,
  assertSecretValue,
  hostsFromNote,
  hostsToNote,
} from "./validate.ts";

export type VaultErrorCode =
  | "locked"
  | "cli-missing"
  | "unlock-failed"
  | "not-found"
  | "exists"
  | "protocol"
  | "timeout"
  | "command-failed";

export class VaultError extends Error {
  readonly code: VaultErrorCode;
  constructor(code: VaultErrorCode, message: string) {
    super(message);
    this.name = "VaultError";
    this.code = code;
  }
}

export type SpawnFn = (
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv,
) => ChildProcessWithoutNullStreams;

const defaultSpawn: SpawnFn = (command, args, env) =>
  nodeSpawn(command, args, { env, stdio: ["pipe", "pipe", "pipe"] });

/** Environment for the keepassxc-cli child: no inherited tokens. */
export function childEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of ["PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR"]) {
    const value = process.env[key];
    if (value !== undefined) env[key] = value;
  }
  return env;
}

const CLI_CANDIDATES = [
  "/opt/homebrew/bin/keepassxc-cli",
  "/usr/local/bin/keepassxc-cli",
  "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli",
  "/usr/bin/keepassxc-cli",
];

/** Find keepassxc-cli: the configured path, then common install locations, then PATH. */
export function resolveCli(configured: string | undefined): string {
  const candidates = [...(configured ? [configured] : []), ...CLI_CANDIDATES];
  for (const candidate of candidates) {
    try {
      accessSync(candidate, constants.X_OK);
      return candidate;
    } catch {
      // try the next one
    }
  }
  return configured && configured !== "" ? configured : "keepassxc-cli";
}

/** Streams and exit state of one child, with promise-style waiting. */
class Channel {
  out = "";
  err = "";
  exited = false;
  exitCode: number | null = null;
  spawnError: Error | null = null;
  private waiters = new Set<() => void>();

  constructor(child: ChildProcessWithoutNullStreams) {
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      this.out += chunk;
      this.wake();
    });
    child.stderr.on("data", (chunk: string) => {
      this.err += chunk;
      this.wake();
    });
    child.on("exit", (code) => {
      this.exited = true;
      this.exitCode = code;
      this.wake();
    });
    child.on("error", (error) => {
      this.exited = true;
      this.spawnError = error;
      this.wake();
    });
    // A write to a dead child must not crash the plugin.
    child.stdin.on("error", () => {});
  }

  private wake(): void {
    for (const waiter of [...this.waiters]) waiter();
  }

  /** Resolve when `predicate` holds, the child exits, or `ms` elapse. */
  wait(predicate: (channel: Channel) => boolean, ms: number): Promise<"ok" | "exit" | "timeout"> {
    return new Promise((resolve) => {
      let timer: NodeJS.Timeout | undefined;
      const finish = (result: "ok" | "exit" | "timeout") => {
        this.waiters.delete(check);
        if (timer !== undefined) clearTimeout(timer);
        resolve(result);
      };
      const check = () => {
        if (predicate(this)) finish("ok");
        else if (this.exited) finish("exit");
      };
      timer = setTimeout(() => finish("timeout"), ms);
      this.waiters.add(check);
      check();
    });
  }
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** First non-empty line of stderr, without the password prompt. */
function firstErrorLine(stderr: string): string {
  const line = stderr
    .split("\n")
    .map((l) => l.trim())
    .find((l) => l !== "" && !l.startsWith("Enter password to unlock"));
  return line ?? "no error text";
}

export interface OpenOptions {
  cli: string;
  dbPath: string;
  password: string;
  /** Lock after this many idle milliseconds. 0 disables. */
  idleLockMs?: number;
  commandTimeoutMs?: number;
  unlockTimeoutMs?: number;
  spawn?: SpawnFn;
  onLock?: (reason: "idle" | "manual" | "died") => void;
}

export class KeepassSession {
  private readonly child: ChildProcessWithoutNullStreams;
  private readonly channel: Channel;
  private readonly prompt: string;
  private readonly idleLockMs: number;
  private readonly commandTimeoutMs: number;
  private readonly onLock: ((reason: "idle" | "manual" | "died") => void) | undefined;
  private idleTimer: NodeJS.Timeout | undefined;
  private tail: Promise<unknown> = Promise.resolve();
  private closed = false;
  /** Whether this keepassxc-cli echoes each command; detected once at unlock. */
  private readonly echoes: boolean;

  private constructor(
    child: ChildProcessWithoutNullStreams,
    channel: Channel,
    options: OpenOptions,
    echoes: boolean,
  ) {
    this.child = child;
    this.channel = channel;
    this.echoes = echoes;
    this.prompt = `${basename(options.dbPath)}> `;
    this.idleLockMs = options.idleLockMs ?? 15 * 60_000;
    this.commandTimeoutMs = options.commandTimeoutMs ?? 20_000;
    this.onLock = options.onLock;
    child.on("exit", () => {
      if (!this.closed) {
        this.closed = true;
        this.clearIdle();
        this.onLock?.("died");
      }
    });
    this.touch();
  }

  /** Unlock `dbPath` with `password` and keep the session open. */
  static async open(options: OpenOptions): Promise<KeepassSession> {
    assertMasterPassword(options.password);
    const spawnFn = options.spawn ?? defaultSpawn;
    const child = spawnFn(options.cli, ["open", options.dbPath], childEnv());
    const channel = new Channel(child);
    const fail = (error: VaultError): never => {
      child.kill("SIGKILL");
      throw error;
    };

    const asked = await channel.wait(
      (c) => c.err.includes("Enter password to unlock") || c.out.includes("Enter password to unlock"),
      options.unlockTimeoutMs ?? 15_000,
    );
    if (channel.spawnError !== null) {
      return fail(
        new VaultError(
          "cli-missing",
          `Could not run keepassxc-cli (${options.cli}). Install KeePassXC ("brew install --cask keepassxc") or set the keepassxcCli setting.`,
        ),
      );
    }
    if (asked !== "ok") {
      return fail(
        new VaultError(
          asked === "exit" ? "unlock-failed" : "timeout",
          asked === "exit"
            ? `keepassxc-cli exited before asking for the password: ${firstErrorLine(channel.err)}`
            : "keepassxc-cli did not ask for the master password in time.",
        ),
      );
    }

    child.stdin.write(`${options.password}\n`);
    const prompt = `${basename(options.dbPath)}> `;
    const result = await channel.wait((c) => c.out.endsWith(prompt), options.unlockTimeoutMs ?? 20_000);
    if (result !== "ok") {
      await sleep(30); // let stderr drain before reading the reason
      const reason = firstErrorLine(channel.err);
      return fail(
        new VaultError(
          result === "timeout" ? "timeout" : "unlock-failed",
          /Invalid credentials/i.test(channel.err)
            ? "Wrong master password."
            : `Could not unlock the vault: ${reason}`,
        ),
      );
    }

    // Whether the CLI echoes commands depends on its environment (a terminal
    // type enables it), so detect it with a harmless probe instead of assuming.
    const probe = "show -q -a Title bb-probe-no-such-entry";
    channel.out = "";
    channel.err = "";
    child.stdin.write(`${probe}\n`);
    const probed = await channel.wait((c) => c.out.endsWith(prompt), 10_000);
    if (probed !== "ok") {
      return fail(new VaultError("protocol", "keepassxc-cli did not answer the startup probe."));
    }
    // The probe's error text is on stderr, a separate pipe that can lag behind
    // stdout. Let it drain so it cannot be mistaken for the next command's error.
    await sleep(50);
    const echoes = channel.out.startsWith(`${probe}\n`);
    channel.out = "";
    channel.err = "";
    return new KeepassSession(child, channel, options, echoes);
  }

  get alive(): boolean {
    return !this.closed;
  }

  /** Lock now: end the session and drop the unlocked database. */
  async lock(reason: "manual" | "idle" = "manual"): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.clearIdle();
    try {
      this.child.stdin.write("exit\n");
      const result = await this.channel.wait(() => false, 1500);
      void result;
    } finally {
      if (!this.channel.exited) this.child.kill("SIGKILL");
    }
    this.onLock?.(reason);
  }

  /** Whether an entry with this name exists. */
  async has(name: string): Promise<boolean> {
    assertSecretName(name);
    const { stderr } = await this.exec(`show -q -a Title ${name}`);
    if (stderr === "") return true;
    if (/Could not find entry/i.test(stderr)) return false;
    throw new VaultError("command-failed", `keepassxc-cli: ${stderr}`);
  }

  /** The password attribute of an entry. Never log or return this to an agent. */
  async getSecret(name: string): Promise<string> {
    assertSecretName(name);
    const { stdout, stderr } = await this.exec(`show -q -a Password ${name}`);
    if (stderr !== "") {
      if (/Could not find entry/i.test(stderr)) {
        throw new VaultError("not-found", `No secret named "${name}" in the vault.`);
      }
      throw new VaultError("command-failed", `keepassxc-cli: ${stderr}`);
    }
    return stdout;
  }

  /** The intended hosts recorded for an entry. */
  async getHosts(name: string): Promise<string[]> {
    assertSecretName(name);
    const { stdout, stderr } = await this.exec(`show -q -a Notes ${name}`);
    if (stderr !== "") return [];
    return hostsFromNote(stdout);
  }

  /** Store a new secret. Fails with `exists` rather than overwriting. */
  async addSecret(name: string, value: string, hosts: readonly string[]): Promise<void> {
    assertSecretName(name);
    assertSecretValue(value);
    if (await this.has(name)) {
      throw new VaultError("exists", `A secret named "${name}" already exists.`);
    }
    const notes = hosts.length > 0 ? ` --notes ${hostsToNote(hosts)}` : "";
    const { stdout, stderr } = await this.exec(`add -p${notes} ${name}`, {
      prompt: "Enter password for new entry: ",
      value,
    });
    if (stderr !== "" || !stdout.includes("Successfully added entry")) {
      throw new VaultError("command-failed", `Could not store "${name}": ${stderr || "unexpected output"}`);
    }
  }

  /** Entry names at the vault root. Groups are skipped. */
  async listNames(): Promise<string[]> {
    const { stdout, stderr } = await this.exec("ls");
    if (stderr !== "") throw new VaultError("command-failed", `keepassxc-cli: ${stderr}`);
    return stdout
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line !== "" && !line.endsWith("/") && line !== "[empty]");
  }

  private touch(): void {
    this.clearIdle();
    if (this.idleLockMs > 0 && !this.closed) {
      this.idleTimer = setTimeout(() => {
        void this.lock("idle");
      }, this.idleLockMs);
      this.idleTimer.unref?.();
    }
  }

  private clearIdle(): void {
    if (this.idleTimer !== undefined) clearTimeout(this.idleTimer);
    this.idleTimer = undefined;
  }

  /** Serialise commands: the session handles one at a time. */
  private exec(
    command: string,
    answer?: { prompt: string; value: string },
  ): Promise<{ stdout: string; stderr: string }> {
    const run = () => this.execNow(command, answer);
    const next = this.tail.then(run, run);
    this.tail = next.catch(() => {});
    return next;
  }

  private async execNow(
    command: string,
    answer?: { prompt: string; value: string },
  ): Promise<{ stdout: string; stderr: string }> {
    if (this.closed) throw new VaultError("locked", "The vault is locked.");
    this.touch();
    const channel = this.channel;
    channel.out = "";
    channel.err = "";
    this.child.stdin.write(`${command}\n`);

    const atPrompt = (c: Channel) => c.out.endsWith(`\n${this.prompt}`) || c.out === this.prompt;
    const breakSession = async (error: VaultError): Promise<never> => {
      // Session state is unknown after a failure. Lock rather than guess.
      await this.lock("manual");
      throw error;
    };

    let status = await channel.wait(
      (c) => atPrompt(c) || (answer !== undefined && c.out.endsWith(answer.prompt)),
      this.commandTimeoutMs,
    );
    if (status !== "ok") {
      return breakSession(
        new VaultError(
          status === "timeout" ? "timeout" : "locked",
          status === "timeout"
            ? "keepassxc-cli did not answer in time; the vault was locked."
            : "The keepassxc-cli session ended unexpectedly; the vault is locked.",
        ),
      );
    }

    if (answer !== undefined && !atPrompt(channel) && channel.out.endsWith(answer.prompt)) {
      channel.out = "";
      this.child.stdin.write(`${answer.value}\n`);
      status = await channel.wait(atPrompt, this.commandTimeoutMs);
      if (status !== "ok") {
        return breakSession(new VaultError("timeout", "keepassxc-cli did not finish storing the secret; the vault was locked."));
      }
      await sleep(25); // stderr is a separate pipe; let it drain
      return { stdout: channel.out.slice(0, channel.out.length - this.prompt.length).trim(), stderr: channel.err.trim() };
    }

    await sleep(25); // stderr is a separate pipe; let it drain
    const raw = channel.out;
    const stderr = channel.err.trim();
    const echo = `${command}\n`;
    if (raw.startsWith(echo) !== this.echoes) {
      // The mode changed since unlock. Never guess where the value starts.
      return breakSession(
        new VaultError(
          "protocol",
          "Unexpected keepassxc-cli session output (echo mode changed); the vault was locked.",
        ),
      );
    }
    let body = this.echoes ? raw.slice(echo.length) : raw;
    body = body.slice(0, body.length - this.prompt.length);
    if (body.endsWith("\n")) body = body.slice(0, -1);
    return { stdout: body, stderr };
  }
}

/** Create a new, empty vault protected by `password`. */
export async function createVault(options: {
  cli: string;
  dbPath: string;
  password: string;
  spawn?: SpawnFn;
  timeoutMs?: number;
}): Promise<void> {
  assertMasterPassword(options.password);
  mkdirSync(dirname(options.dbPath), { recursive: true, mode: 0o700 });
  const spawnFn = options.spawn ?? defaultSpawn;
  const child = spawnFn(options.cli, ["db-create", "-p", options.dbPath], childEnv());
  const channel = new Channel(child);
  child.stdin.write(`${options.password}\n${options.password}\n`);
  child.stdin.end();
  const result = await channel.wait((c) => c.exited, options.timeoutMs ?? 30_000);
  if (channel.spawnError !== null) {
    throw new VaultError("cli-missing", `Could not run keepassxc-cli (${options.cli}).`);
  }
  if (result !== "ok" || channel.exitCode !== 0) {
    child.kill("SIGKILL");
    throw new VaultError("command-failed", `Could not create the vault: ${firstErrorLine(channel.err)}`);
  }
}

