# Blindfold

Blindfold lets agents use API keys and tokens without seeing them. You store each secret once in a local KeePassXC vault. An agent refers to the secret by a handle such as `secret://github`. Blindfold injects the value into one command and removes it from that command's output.

The plugin is named Blindfold in bb. Its plugin ID is `secret-broker`, so its commands use `bb secret-broker`.

## Requirements

- bb 0.50 or later. Tested with bb 0.51.0.
- KeePassXC 2.7 or later, installed separately. Blindfold uses its `keepassxc-cli` tool. Tested with KeePassXC 2.8.0 on macOS.

## Install

1. Install KeePassXC:

   ```sh
   brew install --cask keepassxc
   ```

   Expected result: `keepassxc-cli --version` prints `KeePassXC 2.8.0` or later. If the command is not found, see [Troubleshooting](#troubleshooting).

2. Install the plugin from this repository:

   ```sh
   bb plugin install git:https://github.com/awesome-agents-hq/bb-blindfold@semver:^0.1.0
   ```

   Expected result: `bb plugin list` shows `secret-broker@0.1.0  running`.

3. Create the vault. Ask an agent in a bb thread to call `vault_request_secret`. The private form in the thread asks for a secret and a master password. Enter a master password and keep a copy of it somewhere safe.

   Expected result: `bb secret-broker status` reports `Vault: ... (exists)` and `State: unlocked`.

## Use a secret

1. The agent calls `vault_request_secret` with a handle name and a purpose. The private form in the thread receives the value. The agent receives only the handle, such as `secret://github`.
2. The agent runs a command with the secret injected:

   ```sh
   bb secret-broker run --env GITHUB_TOKEN=secret://github -- <command>
   ```

3. Approve the command in the approval form that appears in the thread. The form shows the full command before any secret is used.

   Expected result: the command runs with the value in its environment. The value does not appear in the command's output.

4. Review what happened:

   ```sh
   bb secret-broker audit
   ```

   The audit log lists actions and handles. It never lists values.

## Commands

| Command | Purpose |
| --- | --- |
| `bb secret-broker status` | Show whether the vault exists and is unlocked. |
| `bb secret-broker list` | List secret handles and their hosts. Values never appear. |
| `bb secret-broker run --env NAME=secret://handle -- <command>` | Run a command with secrets injected and scrubbed from output. |
| `bb secret-broker audit` | Show recent vault activity. |
| `bb secret-broker lock` | Lock the vault now. |

## Settings

Open the plugin settings in bb to change these values:

| Setting | Default | Effect |
| --- | --- | --- |
| Vault file | `~/.bb/secret-broker/vault.kdbx` | Path of the KeePassXC database. |
| keepassxc-cli path | Empty | Path to `keepassxc-cli`. Empty searches the usual install locations, then `PATH`. |
| Lock the vault after idle minutes | 15 | Locks the vault after this many idle minutes. `0` keeps it unlocked until you lock it or bb restarts. |
| Allow `run` outside a bb thread | Off | Leave off. A command without a thread cannot show an approval form. |

## Limits

- Blindfold is not a sandbox. An agent that runs as your OS user can still reach an unlocked vault.
- Output scrubbing catches a value as printed, JSON-escaped, URL-encoded, or base64-encoded. A command that transforms the value can get past it, so review each command before you approve it.
- The vault and `run` execute on the machine that runs bb.
- Secret values must fit on one line. Multi-line secrets, such as SSH private keys, are not supported.
- Hosts are recorded as metadata. Blindfold does not enforce them yet.
- The plugin has no command to delete a secret. Delete the entry in the KeePassXC app.
- Back up `vault.kdbx`. Without the file and its master password, the stored secrets cannot be recovered.

## Troubleshooting

- **`Could not run keepassxc-cli`**: Install KeePassXC, or set the keepassxc-cli path in the plugin settings. If the Homebrew cask is listed as installed but the app is missing from `/Applications`, run `brew reinstall --cask keepassxc`.
- **`The vault is locked`**: Ask an agent to call `vault_request_secret`, which opens the unlock form, or run `bb secret-broker unlock --password-stdin` in a terminal.

## Develop

```sh
npm install
npm run typecheck
npm test        # needs keepassxc-cli installed
bb plugin build
```

## License

MIT. See [LICENSE](LICENSE).
