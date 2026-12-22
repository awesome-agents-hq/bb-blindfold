---
name: secret-broker
description: Use secrets such as API keys and tokens without seeing their values. Use when a task needs a credential, when the user mentions a token, API key or password, or before asking anyone to paste a secret.
---

# Use secrets without seeing them

Secrets live in an encrypted vault. You hold **handles** such as `secret://github`. You never receive a value.

## Rules

- Never ask the user to paste a secret into chat, and never write one into a file, a commit or a command line.
- To get a new secret, call the `vault_request_secret` tool. It opens a private form for the user. It returns only a handle.
- To use a secret, run the command through `bb secret-broker run`. Do not look for another way to read the value.

## Get a secret

Call `vault_request_secret` with:

- `name`: letters, digits, `_`, `.` or `-` (for example `github`).
- `purpose`: one line the user reads in the form.
- `hosts`: optional hostnames the secret is for, such as `api.github.com`.

The tool waits while the user types the value. If the vault is locked, the same form asks for the master password.

## Use a secret

```sh
bb secret-broker run --env GH_TOKEN=secret://github -- gh api user
```

- Put the command after `--`. There is no shell, so use `sh -c '...'` if you need pipes or `&&`.
- Repeat `--env NAME=secret://handle` to inject several secrets.
- The user sees the full command and approves it the first time. Expect a wait.
- The value is scrubbed from stdout and stderr and replaced with `[secret:name]`. Do not try to print, transform or save it: that is what the approval step is meant to stop.

## Other commands

- `bb secret-broker list`: show handles and their intended hosts. It never shows values.
- `bb secret-broker status`: show whether the vault is unlocked.
- `bb secret-broker audit`: show recent vault activity.

## When something fails

- `The vault is locked`: call `vault_request_secret` for any name, or ask the user to unlock. The form opens in the thread.
- `No secret named secret://x`: run `bb secret-broker list`, then request it.
- `The user did not approve`: do not retry the same command. Ask what to change.
- `This command must run inside a bb thread`: run it from the thread's shell, not from a detached process.
