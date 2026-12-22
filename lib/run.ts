// Run a command with secrets injected into its environment, and scrub those
// secrets from whatever it prints before the caller (an agent) sees it.

import { spawn } from "node:child_process";
import { buildScrubber, type ScrubSecret } from "./scrub.ts";

export interface RunOptions {
  /** `argv[0]` is the program; no shell is involved. */
  argv: readonly string[];
  cwd?: string;
  /** Extra environment variables that carry secret values. */
  secretEnv: Record<string, string>;
  /** Names for scrubbing, one per injected value. */
  secrets: readonly ScrubSecret[];
  timeoutMs?: number;
  /** Combined stdout+stderr bytes kept before truncating. */
  maxOutputBytes?: number;
  signal?: AbortSignal;
}

export interface RunResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  truncated: boolean;
  timedOut: boolean;
}

const DEFAULT_TIMEOUT_MS = 120_000;
const DEFAULT_MAX_OUTPUT = 4 * 1024 * 1024;

export function runWithSecrets(options: RunOptions): Promise<RunResult> {
  const [program, ...args] = options.argv;
  if (program === undefined || program === "") {
    return Promise.reject(new Error("No command given. Put the command after `--`."));
  }
  const scrub = buildScrubber(options.secrets);
  const maxBytes = options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT;

  return new Promise<RunResult>((resolve, reject) => {
    const child = spawn(program, args, {
      cwd: options.cwd,
      env: { ...process.env, ...options.secretEnv },
      stdio: ["ignore", "pipe", "pipe"],
    });
    const chunks: { stream: "out" | "err"; data: Buffer }[] = [];
    let kept = 0;
    let truncated = false;
    let timedOut = false;

    const collect = (stream: "out" | "err") => (data: Buffer) => {
      if (kept >= maxBytes) {
        truncated = true;
        return;
      }
      const room = maxBytes - kept;
      const piece = data.length > room ? data.subarray(0, room) : data;
      if (piece.length < data.length) truncated = true;
      kept += piece.length;
      chunks.push({ stream, data: Buffer.from(piece) });
    };
    child.stdout.on("data", collect("out"));
    child.stderr.on("data", collect("err"));

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
    const onAbort = () => child.kill("SIGKILL");
    options.signal?.addEventListener("abort", onAbort, { once: true });

    const cleanup = () => {
      clearTimeout(timer);
      options.signal?.removeEventListener("abort", onAbort);
    };
    child.on("error", (error) => {
      cleanup();
      reject(new Error(`Could not start "${program}": ${error.message}`));
    });
    child.on("close", (code) => {
      cleanup();
      const join = (stream: "out" | "err") =>
        Buffer.concat(chunks.filter((c) => c.stream === stream).map((c) => c.data)).toString("utf8");
      resolve({
        exitCode: code ?? 1,
        stdout: scrub(join("out")),
        stderr: scrub(join("err")),
        truncated,
        timedOut,
      });
    });
  });
}
