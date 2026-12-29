# Shellbrake

Your agent needs a free port. `pkill node` would take down every Node app you’re running.

Shellbrake catches commands like that before Codex or Claude Code runs them.

| Allowed | Blocked |
| --- | --- |
| `fuser 3000/tcp` | `fuser -k 3000/tcp` |
| `pgrep node` | `pkill node` |
| `pkill -0 -x worker` | `pkill -s 0 worker` |
| `kill -0 1234` | `kill 0` |
| `kill "$pid"` | `pgrep node \| xargs kill` |

Shellbrake reads Bash commands. It can’t see inside scripts or verify ownership from a port, parent or group. If you lose the task handle, check the command, working directory and start time. Stop only a PID you know you started.

Put signal zero first. In `pkill`, `-s 0` selects a session. Use `pgrep` when options are dynamic.

Shell code is limited to 128 KiB. A leading `cat <<'EOF' >out` can carry literal data up to 1 MiB total, including any commands after `EOF`.

## Install

```sh
cargo install --locked --git https://github.com/frangkli/shellbrake
command -v shellbrake
```

Add this entry to `hooks.PreToolUse` in [Codex](https://developers.openai.com/codex/hooks) (`~/.codex/hooks.json`) or [Claude Code](https://code.claude.com/docs/en/hooks) (`~/.claude/settings.json`). Use the path printed above.

```json
{
  "matcher": "^Bash$",
  "hooks": [
    { "type": "command", "command": "/path/to/shellbrake hook", "onFailure": "block" }
  ]
}
```

In Codex, trust the hook with `/hooks`. Start a fresh session. If the binary goes missing, `onFailure` blocks Bash until you fix the path.

## Try it

`check` never runs the command.

```sh
shellbrake check 'fuser 3000/tcp'     # pass
shellbrake check 'fuser -k 3000/tcp'  # deny
```

[NixOS](nix/README.md) · [Contributing](AGENTS.md) · [MIT](LICENSE)
