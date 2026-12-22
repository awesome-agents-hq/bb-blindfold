// Integration tests against the real keepassxc-cli with a throwaway database.
// Skipped when keepassxc-cli is not installed.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import { spawn } from "node:child_process";
import { KeepassSession, VaultError, childEnv, createVault, resolveCli } from "../lib/keepassxc-session.ts";
import { InvalidInputError } from "../lib/validate.ts";

const cli = resolveCli(undefined);
let installed = false;
try {
  const { accessSync, constants } = await import("node:fs");
  accessSync(cli, constants.X_OK);
  installed = true;
} catch {
  installed = false;
}

const PASSWORD = "dummy-master-pw-for-tests";

describe("KeePassXC session", { skip: installed ? false : "keepassxc-cli not installed" }, () => {
  let dir: string;
  let dbPath: string;

  before(async () => {
    dir = mkdtempSync(join(tmpdir(), "sb-session-"));
    dbPath = join(dir, "vault.kdbx");
    await createVault({ cli, dbPath, password: PASSWORD });
  });
  after(() => rmSync(dir, { recursive: true, force: true }));

  const open = (extra: Partial<Parameters<typeof KeepassSession.open>[0]> = {}) =>
    KeepassSession.open({ cli, dbPath, password: PASSWORD, idleLockMs: 0, ...extra });

  test("the vault file is created owner-only", () => {
    assert.equal(statSync(dbPath).mode & 0o077, 0);
  });

  test("a wrong master password is reported without leaking either password", async () => {
    await assert.rejects(
      KeepassSession.open({ cli, dbPath, password: "not-the-password" }),
      (error: unknown) =>
        error instanceof VaultError &&
        error.code === "unlock-failed" &&
        error.message === "Wrong master password." &&
        !error.message.includes("not-the-password"),
    );
  });

  test("a missing keepassxc-cli is a clear error", async () => {
    await assert.rejects(
      KeepassSession.open({ cli: "/nonexistent/keepassxc-cli", dbPath, password: PASSWORD }),
      (error: unknown) => error instanceof VaultError && error.code === "cli-missing",
    );
  });

  test("store, check, read back, list and hosts round-trip", async () => {
    const session = await open();
    try {
      const value = "ghp_round_trip_0123456789";
      assert.equal(await session.has("github"), false);
      await session.addSecret("github", value, ["api.github.com", "github.com"]);
      assert.equal(await session.has("github"), true);
      assert.equal(await session.getSecret("github"), value);
      assert.deepEqual(await session.getHosts("github"), ["api.github.com", "github.com"]);
      assert.ok((await session.listNames()).includes("github"));
    } finally {
      await session.lock();
    }
  });

  test("a value with spaces, quotes and shell characters survives intact", async () => {
    const session = await open();
    try {
      const value = `p@ss "quoted" 'single' $HOME ; rm -rf / \\ back> ok`;
      await session.addSecret("weird", value, []);
      assert.equal(await session.getSecret("weird"), value);
    } finally {
      await session.lock();
    }
  });

  test("duplicates and missing entries fail with typed errors", async () => {
    const session = await open();
    try {
      await assert.rejects(session.addSecret("github", "another-value-123", []), (e: unknown) => e instanceof VaultError && e.code === "exists");
      await assert.rejects(session.getSecret("nope"), (e: unknown) => e instanceof VaultError && e.code === "not-found");
      // The session is still usable after an error.
      assert.equal(await session.has("github"), true);
    } finally {
      await session.lock();
    }
  });

  test("unsafe names and values never reach the session", async () => {
    const session = await open();
    try {
      for (const bad of ["a b", "x;ls", "a\nexit", '"q"']) {
        await assert.rejects(session.getSecret(bad), InvalidInputError, JSON.stringify(bad));
        await assert.rejects(session.addSecret(bad, "long-enough-value", []), InvalidInputError);
      }
      await assert.rejects(session.addSecret("multi", "line1-long-enough\nexit", []), InvalidInputError);
      assert.equal(await session.has("github"), true, "session still alive and in sync");
    } finally {
      await session.lock();
    }
  });

  test("concurrent commands are serialised and do not interleave", async () => {
    const session = await open();
    try {
      const results = await Promise.all(Array.from({ length: 8 }, () => session.getSecret("github")));
      assert.deepEqual(new Set(results), new Set(["ghp_round_trip_0123456789"]));
    } finally {
      await session.lock();
    }
  });

  test("lock makes further reads fail with `locked`", async () => {
    const session = await open();
    await session.lock();
    assert.equal(session.alive, false);
    await assert.rejects(session.getSecret("github"), (e: unknown) => e instanceof VaultError && e.code === "locked");
  });

  test("the idle timer locks the vault", async () => {
    let reason: string | undefined;
    const session = await open({ idleLockMs: 400, onLock: (r) => { reason = r; } });
    await new Promise((resolve) => setTimeout(resolve, 1500));
    assert.equal(session.alive, false);
    assert.equal(reason, "idle");
  });

  test("a killed child is detected and reported as locked", async () => {
    let reason: string | undefined;
    const session = await open({ onLock: (r) => { reason = r; } });
    // @ts-expect-error reaching into private state to simulate a crash
    session.child.kill("SIGKILL");
    await new Promise((resolve) => setTimeout(resolve, 300));
    assert.equal(session.alive, false);
    assert.equal(reason, "died");
    await assert.rejects(session.getSecret("github"), (e: unknown) => e instanceof VaultError && e.code === "locked");
  });

  test("works in both echo modes: stdin as a socket (Node default) and as a pipe", async () => {
    // keepassxc-cli echoes commands when its stdin is an anonymous pipe, but not
    // when it is a socket (what Node gives a child). Routing through `cat`
    // forces the pipe case so both parsing paths run.
    const viaPipe = (command: string, args: string[]) =>
      spawn("/bin/sh", ["-c", 'cat | exec "$0" "$@"', command, ...args], {
        env: childEnv(),
        stdio: ["pipe", "pipe", "pipe"],
      });
    const seen: boolean[] = [];
    for (const spawnFn of [undefined, viaPipe]) {
      const session = await open(spawnFn === undefined ? {} : { spawn: spawnFn });
      try {
        // @ts-expect-error reading private state to report which mode ran
        seen.push(session.echoes as boolean);
        assert.equal(await session.getSecret("github"), "ghp_round_trip_0123456789");
        assert.equal(await session.has("nope-nope"), false);
        await session.addSecret(`mode-${seen.length}`, "value-for-each-mode-1", []);
        assert.equal(await session.getSecret(`mode-${seen.length}`), "value-for-each-mode-1");
      } finally {
        await session.lock();
        // @ts-expect-error private: close our end so `cat` exits
        session.child.stdin.end();
      }
    }
    console.log(`  echo modes exercised: socket=${seen[0]}, pipe=${seen[1]}`);
    assert.deepEqual(seen, [false, true], "both echo modes must be covered");
  });
});
