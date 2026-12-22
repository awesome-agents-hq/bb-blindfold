// bb-plugin-secret-broker — backend entry.
//
// Agents never see secret values. They hold handles (`secret://github`):
//   - the `vault_request_secret` tool opens a secure form; the user types the
//     value, and it goes straight into a KeePassXC vault;
//   - `bb secret-broker run --env NAME=secret://github -- <cmd>` runs a command
//     with the value in its environment and scrubs it from the output.
// There is deliberately no command that prints a value.
//
// Threat model: this keeps secrets out of model context, transcripts and
// provider logs. It is not a sandbox. An agent that runs as the same OS user
// can still attack the unlocked session. See README.md.

import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  PluginCliError,
  cliCommand,
  defineCli,
  type BbPluginApi,
} from "@get-bb/plugin-sdk";
import { z } from "zod";
import { AuditLog } from "./lib/audit.ts";
import {
  KeepassSession,
  VaultError,
  createVault,
  resolveCli,
} from "./lib/keepassxc-session.ts";
import { runWithSecrets } from "./lib/run.ts";
import {
  InvalidInputError,
  assertMasterPassword,
  assertSecretName,
  assertSecretValue,
  parseEnvBinding,
  parseHosts,
  toHandle,
} from "./lib/validate.ts";

/** Renderer id the frontend registers (app.tsx). */
const FORM_RENDERER = "vault-form";

const unlockAnswer = z.object({ masterPassword: z.string() });
const captureAnswer = z.object({
  value: z.string(),
  masterPassword: z.string().optional(),
});
const approveAnswer = z.object({
  decision: z.enum(["allow-once", "allow-thread", "deny"]),
});

/** Text safe to show a user or an agent: our own typed errors only. */
function safeMessage(error: unknown): string {
  if (error instanceof VaultError || error instanceof InvalidInputError) return error.message;
  if (error instanceof PluginCliError) return error.message;
  return "Unexpected error. Details are in the plugin log (bb plugin logs secret-broker).";
}

export default async function plugin(bb: BbPluginApi) {
  const settings = bb.settings.define({
    vaultPath: {
      type: "string",
      label: "Vault file",
      description:
        "Path of the KeePassXC database. Empty uses ~/.bb/secret-broker/vault.kdbx, which survives uninstalling the plugin.",
      default: "",
    },
    keepassxcCli: {
      type: "string",
      label: "keepassxc-cli path",
      description: "Empty searches the usual install locations, then PATH.",
      default: "",
    },
    idleLockMinutes: {
      type: "number",
      label: "Lock the vault after idle minutes",
      description: "0 keeps it unlocked until you lock it or bb restarts.",
      default: 15,
    },
    allowRunOutsideThread: {
      type: "boolean",
      label: "Allow `run` outside a bb thread",
      description:
        "Off by default. A command without a thread cannot show an approval form, and an agent can strip its thread id.",
      default: false,
    },
  });
  const config = await settings.get();

  const audit = new AuditLog(bb.storage.kv);
  const cli = resolveCli(config.keepassxcCli === "" ? undefined : config.keepassxcCli);
  // The default is outside the plugin's own directory: bb deletes that directory
  // (`files/`) when the plugin is uninstalled, and the vault must survive that.
  const vaultPath =
    config.vaultPath === "" ? join(homedir(), ".bb", "secret-broker", "vault.kdbx") : config.vaultPath;

  let session: KeepassSession | null = null;
  /** `${threadId}\0${secretName}` pairs the user approved for a whole thread. */
  const approvals = new Set<string>();

  const unlocked = (): KeepassSession | null => (session?.alive ? session : null);

  async function openSession(password: string, creating: boolean, threadId?: string): Promise<KeepassSession> {
    assertMasterPassword(password);
    if (creating) {
      await createVault({ cli, dbPath: vaultPath, password });
      await audit.record({ action: "create-vault", threadId });
    }
    let ref: KeepassSession | null = null;
    try {
      ref = await KeepassSession.open({
        cli,
        dbPath: vaultPath,
        password,
        idleLockMs: Math.max(0, config.idleLockMinutes) * 60_000,
        onLock: (reason) => {
          if (session === ref) session = null;
          void audit.record({ action: "lock", detail: reason });
        },
      });
    } catch (error) {
      await audit.record({ action: "unlock-failed", threadId });
      throw error;
    }
    session = ref;
    await audit.record({ action: "unlock", threadId });
    return ref;
  }

  type FormOutcome<T> = { ok: true; value: T } | { ok: false; reason: string };

  async function askForm<T>(
    threadId: string,
    title: string,
    payload: Record<string, string | boolean | string[] | null>,
    schema: z.ZodType<T>,
    submitted: string,
    signal: AbortSignal | undefined,
  ): Promise<FormOutcome<T>> {
    const result = await bb.ui.requestInput(
      {
        threadId,
        rendererId: FORM_RENDERER,
        title,
        payload,
        // Only this description is kept in the transcript. Never the value.
        describeSubmission: () => ({ title: submitted }),
      },
      { signal },
    );
    if (result.outcome === "cancelled") return { ok: false, reason: `cancelled (${result.reason})` };
    const parsed = schema.safeParse(result.value);
    return parsed.success ? { ok: true, value: parsed.data } : { ok: false, reason: "malformed form answer" };
  }

  /** Unlock (or create) the vault through the secure form, with up to three tries. */
  async function unlockViaForm(threadId: string, signal: AbortSignal | undefined): Promise<KeepassSession> {
    const open = unlocked();
    if (open !== null) return open;
    const creating = !existsSync(vaultPath);
    let lastError: string | null = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      const answer = await askForm(
        threadId,
        creating ? "Create the secret vault" : "Unlock the secret vault",
        { kind: "unlock", creating, error: lastError },
        unlockAnswer,
        creating ? "Vault master password submitted (hidden)" : "Vault unlock submitted (hidden)",
        signal,
      );
      if (!answer.ok) throw new PluginCliError(`The vault was not unlocked: ${answer.reason}.`, { code: "not_unlocked" });
      try {
        return await openSession(answer.value.masterPassword, creating, threadId);
      } catch (error) {
        if (error instanceof VaultError && error.code === "unlock-failed") {
          lastError = error.message;
          continue;
        }
        if (error instanceof InvalidInputError) {
          lastError = error.message;
          continue;
        }
        throw error;
      }
    }
    throw new PluginCliError(`The vault was not unlocked: ${lastError ?? "too many attempts"}.`, {
      code: "not_unlocked",
    });
  }

  /** Ask the user for a secret value and store it. Returns the handle. */
  async function requestAndStore(
    threadId: string,
    input: { name: string; purpose: string; hosts: string[] },
    signal: AbortSignal | undefined,
  ): Promise<string> {
    assertSecretName(input.name);
    let lastError: string | null = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      const needsUnlock = unlocked() === null;
      const creating = needsUnlock && !existsSync(vaultPath);
      const answer = await askForm(
        threadId,
        `Provide the secret "${input.name}"`,
        {
          kind: "capture",
          name: input.name,
          purpose: input.purpose,
          hosts: input.hosts,
          needsUnlock,
          creating,
          error: lastError,
        },
        captureAnswer,
        `Secret for ${toHandle(input.name)} submitted (hidden)`,
        signal,
      );
      if (!answer.ok) throw new PluginCliError(`No secret was stored: ${answer.reason}.`, { code: "cancelled" });
      try {
        assertSecretValue(answer.value.value);
        let live = unlocked();
        if (live === null) {
          if (answer.value.masterPassword === undefined) throw new InvalidInputError("The master password is required.");
          live = await openSession(answer.value.masterPassword, creating, threadId);
        }
        await live.addSecret(input.name, answer.value.value, input.hosts);
        await audit.record({ action: "store", threadId, handles: [toHandle(input.name)] });
        return toHandle(input.name);
      } catch (error) {
        const retryable =
          error instanceof InvalidInputError || (error instanceof VaultError && error.code === "unlock-failed");
        if (!retryable) throw error;
        lastError = error.message;
      }
    }
    throw new PluginCliError(`No secret was stored: ${lastError ?? "too many attempts"}.`, { code: "invalid_input" });
  }

  /** Show the approval form unless the user already approved these handles for the thread. */
  async function approveUse(
    threadId: string,
    names: string[],
    commandLine: string,
    hostsByName: Record<string, string[]>,
    signal: AbortSignal | undefined,
  ): Promise<void> {
    const pending = names.filter((name) => !approvals.has(`${threadId}\0${name}`));
    if (pending.length === 0) return;
    const answer = await askForm(
      threadId,
      "Allow a command to use secrets",
      {
        kind: "approve",
        handles: pending.map(toHandle),
        command: commandLine.slice(0, 600),
        hosts: pending.map((name) => `${toHandle(name)}: ${(hostsByName[name] ?? []).join(", ") || "none recorded"}`),
      },
      approveAnswer,
      "Secret use decision submitted",
      signal,
    );
    const decision = answer.ok ? answer.value.decision : "deny";
    if (decision === "deny") {
      await audit.record({ action: "deny", threadId, handles: pending.map(toHandle) });
      throw new PluginCliError("The user did not approve this command's use of secrets.", { code: "denied" });
    }
    await audit.record({ action: "approve", threadId, handles: pending.map(toHandle), detail: decision });
    if (decision === "allow-thread") for (const name of pending) approvals.add(`${threadId}\0${name}`);
  }

  // ---- Agent tool -------------------------------------------------------

  bb.agents.registerTool({
    name: "vault_request_secret",
    description:
      "Ask the user for a secret (API key, token, password) through a private form. " +
      "The value goes into an encrypted vault and is never shown to you. Returns a handle such as secret://github.",
    instructions:
      "Never ask the user to paste a secret into chat. Call vault_request_secret, then use the handle with " +
      "`bb secret-broker run --env NAME=secret://name -- <command>`. Run `bb secret-broker list` to see existing handles.",
    presentation: {
      label: { pending: "Requesting a secret", completed: "Requested a secret" },
    },
    parameters: z.object({
      name: z.string().describe("Handle name: letters, digits, _ . - (for example github or openai-prod)."),
      purpose: z.string().min(1).max(200).describe("One line telling the user what the secret is for."),
      hosts: z
        .array(z.string())
        .max(16)
        .optional()
        .describe("Hostnames the secret is meant for, such as api.github.com. Shown to the user; not enforced yet."),
    }),
    async execute({ name, purpose, hosts }, { threadId, signal }) {
      try {
        const handle = await requestAndStore(threadId, { name, purpose, hosts: parseHosts(hosts) }, signal);
        return `Stored as ${handle}. Use it with: bb secret-broker run --env NAME=${handle} -- <command>`;
      } catch (error) {
        bb.log.warn(`vault_request_secret failed: ${error instanceof Error ? error.message : String(error)}`);
        return { content: [{ type: "text", text: safeMessage(error) }], isError: true };
      }
    },
  });

  // ---- CLI ----------------------------------------------------------------

  const jsonOption = { type: "boolean", description: "Print JSON." } as const;

  bb.cli.register(
    defineCli({
      name: "secret-broker",
      summary: "Use secrets without seeing them",
      description:
        "Secrets live in a KeePassXC vault. You hold handles like secret://github; commands run with the value injected and scrubbed from output. There is no command that prints a value.",
      commands: {
        status: cliCommand({
          summary: "Show whether the vault exists and is unlocked",
          options: { json: jsonOption },
          run({ options }) {
            const state = {
              vaultPath,
              vaultExists: existsSync(vaultPath),
              unlocked: unlocked() !== null,
              keepassxcCli: cli,
            };
            return {
              exitCode: 0,
              stdout: options.json
                ? JSON.stringify(state)
                : `Vault: ${state.vaultPath} (${state.vaultExists ? "exists" : "not created yet"})\nState: ${state.unlocked ? "unlocked" : "locked"}\nkeepassxc-cli: ${state.keepassxcCli}`,
            };
          },
        }),
        list: cliCommand({
          summary: "List secret handles and their intended hosts (never values)",
          options: { json: jsonOption },
          async run({ options }) {
            const live = unlocked();
            if (live === null) {
              throw new PluginCliError("The vault is locked.", {
                code: "locked",
                hint: "Call vault_request_secret from a thread (it opens the unlock form), or run: bb secret-broker unlock --password-stdin",
              });
            }
            const names = await live.listNames();
            const rows = await Promise.all(
              names.map(async (name) => ({ handle: toHandle(name), hosts: await live.getHosts(name).catch(() => []) })),
            );
            return {
              exitCode: 0,
              stdout: options.json
                ? JSON.stringify(rows)
                : rows.length === 0
                  ? "No secrets yet."
                  : rows.map((r) => `${r.handle}  ${r.hosts.join(",") || "-"}`).join("\n"),
            };
          },
        }),
        init: cliCommand({
          summary: "Create the vault. Pipe the new master password on stdin.",
          options: {
            password: {
              type: "string",
              required: true,
              stdin: true,
              description: "New master password. Use --password-stdin so it stays out of process arguments.",
            },
          },
          async run({ options }) {
            if (existsSync(vaultPath)) throw new PluginCliError("A vault already exists.", { code: "exists" });
            await openSession(options.password, true);
            return { exitCode: 0, stdout: `Created and unlocked ${vaultPath}` };
          },
        }),
        unlock: cliCommand({
          summary: "Unlock the vault. Pipe the master password on stdin.",
          options: {
            password: {
              type: "string",
              required: true,
              stdin: true,
              description: "Master password. Use --password-stdin so it stays out of process arguments.",
            },
          },
          async run({ options }) {
            if (!existsSync(vaultPath)) {
              throw new PluginCliError("There is no vault yet.", {
                code: "no_vault",
                hint: "Run: bb secret-broker init --password-stdin",
              });
            }
            if (unlocked() !== null) return { exitCode: 0, stdout: "Already unlocked." };
            await openSession(options.password, false);
            return { exitCode: 0, stdout: "Unlocked." };
          },
        }),
        lock: cliCommand({
          summary: "Lock the vault now",
          async run() {
            const live = unlocked();
            if (live === null) return { exitCode: 0, stdout: "Already locked." };
            await live.lock("manual");
            return { exitCode: 0, stdout: "Locked." };
          },
        }),
        run: cliCommand({
          summary: "Run a command with secrets injected as environment variables",
          description:
            "Example: bb secret-broker run --env GH_TOKEN=secret://github -- gh api user\n" +
            "The value is scrubbed from stdout and stderr. The command line is shown to the user for approval.",
          options: {
            env: {
              type: "string",
              required: true,
              repeatable: true,
              description: "NAME=secret://handle. Repeat for several secrets.",
            },
            timeout: {
              type: "integer",
              min: 1,
              max: 3600,
              default: 120,
              description: "Seconds before the command is killed.",
            },
          },
          passthrough: true,
          async run({ options, passthrough }, ctx) {
            if (passthrough.length === 0) {
              throw new PluginCliError("No command given.", { hint: "Put the command after `--`." });
            }
            const bindings = options.env.map(parseEnvBinding);
            const names = [...new Set(bindings.map((b) => b.name))];
            if (new Set(bindings.map((b) => b.envName)).size !== bindings.length) {
              throw new PluginCliError("An environment variable name is bound twice.");
            }
            const threadId = ctx.threadId;
            if (threadId === undefined && !config.allowRunOutsideThread) {
              throw new PluginCliError("This command must run inside a bb thread so the user can approve it.", {
                code: "no_thread",
                hint: "Enable the allowRunOutsideThread setting only for your own terminal use.",
              });
            }
            const live = threadId !== undefined ? await unlockViaForm(threadId, ctx.signal) : unlocked();
            if (live === null) throw new PluginCliError("The vault is locked.", { code: "locked" });

            const hostsByName: Record<string, string[]> = {};
            for (const name of names) {
              if (!(await live.has(name))) {
                throw new PluginCliError(`No secret named ${toHandle(name)}.`, {
                  code: "not_found",
                  hint: "Run `bb secret-broker list`, or call vault_request_secret to create it.",
                });
              }
              hostsByName[name] = await live.getHosts(name);
            }
            if (threadId !== undefined) {
              await approveUse(threadId, names, passthrough.join(" "), hostsByName, ctx.signal);
            }

            const values = new Map<string, string>();
            for (const name of names) values.set(name, await live.getSecret(name));
            const result = await runWithSecrets({
              argv: passthrough,
              cwd: ctx.cwd,
              secretEnv: Object.fromEntries(bindings.map((b) => [b.envName, values.get(b.name) ?? ""])),
              secrets: names.map((name) => ({ name: toHandle(name).slice("secret://".length), value: values.get(name) ?? "" })),
              timeoutMs: options.timeout * 1000,
              signal: ctx.signal,
            });
            await audit.record({
              action: "use",
              threadId,
              handles: names.map(toHandle),
              detail: `${passthrough[0]} exit=${result.exitCode}`,
            });
            const notes = [
              result.timedOut ? `[secret-broker] killed after ${options.timeout}s` : "",
              result.truncated ? "[secret-broker] output truncated" : "",
            ].filter((line) => line !== "");
            return {
              exitCode: result.exitCode,
              stdout: result.stdout,
              stderr: [result.stderr, ...notes].filter((part) => part !== "").join("\n"),
            };
          },
        }),
        audit: cliCommand({
          summary: "Show recent vault activity (handles and actions, never values)",
          options: {
            limit: { type: "integer", min: 1, max: 500, default: 30, description: "Entries to show." },
            json: jsonOption,
          },
          async run({ options }) {
            const entries = await audit.recent(options.limit);
            return {
              exitCode: 0,
              stdout: options.json
                ? JSON.stringify(entries)
                : entries.length === 0
                  ? "No activity yet."
                  : entries
                      .map((e) => `${e.at}  ${e.action}${e.handles ? "  " + e.handles.join(",") : ""}${e.detail ? "  " + e.detail : ""}`)
                      .join("\n"),
            };
          },
        }),
      },
    }),
  );

  bb.onDispose(async () => {
    await session?.lock("manual");
    session = null;
  });

  bb.log.info(`loaded (vault: ${vaultPath})`);
}
