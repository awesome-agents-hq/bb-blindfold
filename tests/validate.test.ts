import assert from "node:assert/strict";
import { test } from "node:test";
import {
  InvalidInputError,
  assertSecretName,
  assertSecretValue,
  hostsFromNote,
  hostsToNote,
  parseEnvBinding,
  parseHandle,
  parseHosts,
} from "../lib/validate.ts";

test("secret names reject anything the session shell could misread", () => {
  for (const bad of ["", "a b", "a;b", "a\nb", 'a"b', "-flag", ".hidden", "a/b", "x".repeat(64)]) {
    assert.throws(() => assertSecretName(bad), InvalidInputError, JSON.stringify(bad));
  }
  for (const good of ["github", "gh_token-2", "a.b.c", "A1"]) assert.equal(assertSecretName(good), good);
});

test("handles and env bindings parse strictly", () => {
  assert.equal(parseHandle("secret://github"), "github");
  assert.throws(() => parseHandle("github"), InvalidInputError);
  assert.throws(() => parseHandle("secret://a b"), InvalidInputError);
  assert.deepEqual(parseEnvBinding("GH_TOKEN=secret://github"), { envName: "GH_TOKEN", name: "github" });
  assert.throws(() => parseEnvBinding("gh_token=secret://github"), InvalidInputError);
  assert.throws(() => parseEnvBinding("GH_TOKEN"), InvalidInputError);
  assert.throws(() => parseEnvBinding("=secret://x"), InvalidInputError);
});

test("hosts normalise, dedupe and reject junk", () => {
  assert.deepEqual(parseHosts("API.GitHub.com, api.github.com,github.com"), ["api.github.com", "github.com"]);
  assert.deepEqual(parseHosts(undefined), []);
  for (const bad of ["http://x.com", "a b.com", "x.com/path", "*.x.com", "x.com:443"]) {
    assert.throws(() => parseHosts(bad), InvalidInputError, bad);
  }
  assert.deepEqual(hostsFromNote(hostsToNote(["a.com", "b.com"])), ["a.com", "b.com"]);
  assert.deepEqual(hostsFromNote("some other note"), []);
});

test("secret values must be one line and long enough to scrub", () => {
  assert.throws(() => assertSecretValue("short"), InvalidInputError);
  assert.throws(() => assertSecretValue("line one\nline two long"), InvalidInputError);
  assert.throws(() => assertSecretValue("carriage\rreturn-value"), InvalidInputError);
  assert.equal(assertSecretValue("long-enough-value"), "long-enough-value");
});
