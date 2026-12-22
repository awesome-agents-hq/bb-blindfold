import assert from "node:assert/strict";
import { test } from "node:test";
import { runWithSecrets } from "../lib/run.ts";
import { buildScrubber } from "../lib/scrub.ts";

const SECRET = "tok_live_abc123/+XYZ=value";

test("scrubber replaces raw, JSON, URL and base64 forms", () => {
  const scrub = buildScrubber([{ name: "gh", value: SECRET }]);
  const b64 = Buffer.from(SECRET).toString("base64");
  const text = [SECRET, JSON.stringify(SECRET), encodeURIComponent(SECRET), b64].join(" | ");
  const out = scrub(text);
  assert.ok(!out.includes(SECRET) && !out.includes(b64) && !out.includes(encodeURIComponent(SECRET)), out);
  assert.equal(out.split("[secret:gh]").length - 1, 4);
});

test("scrubber leaves unrelated text alone and handles several secrets", () => {
  const scrub = buildScrubber([
    { name: "a", value: "value-number-one" },
    { name: "b", value: "value-number-one-and-more" },
  ]);
  assert.equal(scrub("nothing here"), "nothing here");
  assert.equal(scrub("x value-number-one-and-more y"), "x [secret:b] y");
});

test("run injects the secret, scrubs stdout and stderr, and reports the exit code", async () => {
  const result = await runWithSecrets({
    argv: [process.execPath, "-e", "console.log('t=' + process.env.TOK); console.error('e=' + process.env.TOK); process.exit(3)"],
    secretEnv: { TOK: SECRET },
    secrets: [{ name: "gh", value: SECRET }],
  });
  assert.equal(result.exitCode, 3);
  assert.equal(result.stdout.trim(), "t=[secret:gh]");
  assert.equal(result.stderr.trim(), "e=[secret:gh]");
});

test("run does not use a shell and rejects an empty command", async () => {
  const result = await runWithSecrets({
    argv: [process.execPath, "-e", "console.log(process.argv.slice(1).join('|'))", "a;b", "$(id)"],
    secretEnv: {},
    secrets: [],
  });
  assert.equal(result.stdout.trim(), "a;b|$(id)");
  await assert.rejects(runWithSecrets({ argv: [], secretEnv: {}, secrets: [] }), /No command/);
  await assert.rejects(runWithSecrets({ argv: ["definitely-not-a-program-xyz"], secretEnv: {}, secrets: [] }), /Could not start/);
});

test("run kills a command that exceeds the timeout", async () => {
  const result = await runWithSecrets({
    argv: [process.execPath, "-e", "setTimeout(()=>{}, 60000)"],
    secretEnv: {},
    secrets: [],
    timeoutMs: 300,
  });
  assert.equal(result.timedOut, true);
});

test("run truncates output beyond the cap and still scrubs what it kept", async () => {
  const result = await runWithSecrets({
    argv: [process.execPath, "-e", `process.stdout.write(process.env.TOK + 'x'.repeat(5000))`],
    secretEnv: { TOK: SECRET },
    secrets: [{ name: "gh", value: SECRET }],
    maxOutputBytes: 1000,
  });
  assert.equal(result.truncated, true);
  assert.ok(result.stdout.startsWith("[secret:gh]"));
});
