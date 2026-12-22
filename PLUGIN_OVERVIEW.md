## What you get

- A private form in the thread where you enter a secret. The value goes into an encrypted KeePassXC vault. It never reaches the chat, the transcript, or the model's context.
- Handles such as `secret://github` that agents use in place of the value.
- `bb secret-broker run`, which runs one command with the secret in its environment and removes the value from the command's output.
- An approval form that shows the full command before any secret is used, and an audit log of each use. The log records actions and handles, never values.

## Requirements

- KeePassXC 2.7 or later, installed separately with `brew install --cask keepassxc`. Blindfold uses its `keepassxc-cli` tool.
- macOS. The plugin is tested with KeePassXC 2.8.0 on macOS only.

## What it does not do

- It is not a sandbox. An agent that runs as your OS user can still reach an unlocked vault. The vault locks after 15 idle minutes by default.
- Output scrubbing catches a value as printed, JSON-escaped, URL-encoded, or base64-encoded. A command that transforms the value can get past it, so review each command before you approve it.
- The vault and `run` execute on the machine that runs bb. Multi-line secrets, such as SSH keys, are not supported.
- The vault is a file at `~/.bb/secret-broker/vault.kdbx`. Back it up. Without the file and its master password, the stored secrets cannot be recovered.
