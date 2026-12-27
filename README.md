# pi-guard

A default-deny guard and sandbox kit for running the [Pi coding agent](https://pi.dev) headless, as a
delegate that an orchestrator (a person, a script or another agent) hands a brief to. It has four parts:

| Part | File | What it does |
|---|---|---|
| Tool and command guard | `index.js`, `shell.js` | A Pi extension that blocks any tool call outside a small allow-list, and checks every `bash` command with a small POSIX/bash parser before it runs. |
| Turn and cost caps | `caps.js`, `prices.json` | A Pi extension that stops the run after N turns or once it has spent N USD, and writes usage totals to Pi's JSON output. |
| Seatbelt profile | `sandbox/pi-sandbox.sb` | A macOS `sandbox-exec` profile: deny by default, read and write only the workspace and the run's private dirs, and network only to one localhost port. |
| Launcher and proxy | `bin/pi-sandboxed`, `proxy/pi-proxy.py` | Starts a localhost reverse proxy that injects your model credential, then runs Pi with the guard and the caps inside the sandbox with a scrubbed environment. |

`tools/usage-ledger.py` appends one CSV row per run (month, run, cost, tokens).

## Security model

The layers, from the outside in:

1. **Proxy (outside the sandbox).** `pi-proxy.py` listens on `127.0.0.1:<random port>`. It forwards only
   allow-listed paths (by default the OpenAI-style `/chat/completions`, `/completions`, `/responses`,
   `/embeddings` and `/models`) to the **one** upstream named in your config. It adds the real credential
   itself, which it gets from a token command you configure. Pi inside the sandbox only holds a random
   per-run nonce, so the real key or token never enters the sandbox, and the nonce is useless anywhere else.
2. **Seatbelt sandbox.** File reads are limited to system paths, toolchains, the guard, the workspace and the
   run's private dirs. Writes are limited to the workspace and those private dirs. Common credential file
   names (`.env`, `*.pem`, `~/.ssh`, `~/.aws`, `.netrc` and others) are denied even inside allowed roots.
   Hook and agent-config paths (`.git/hooks`, `.git/config`, `.husky`, `.claude`, `.vscode`) cannot be
   written. Outbound network is TCP to the proxy port only, with no DNS.
3. **Scrubbed environment.** `env -i` with a private `HOME` and `TMPDIR`, offline flags for npm, pip and uv,
   and no inherited secrets.
4. **Guard extension.** Pi may use only `read`, `write`, `edit`, `bash`, `grep`, `find` and `ls`. Paths must
   resolve, with symlinks followed, inside the workspace or configured roots. Bash commands are parsed, and the
   guard refuses network tools, cloud and forge CLIs, other agents, package installs, inline interpreter code
   (`python -c`, `node -e`), `eval`, piping code into a shell, git pushes and history rewrites, hook skipping,
   environment dumps, secret-looking variables and more. Every refusal gives the model a readable reason.
5. **Caps.** A runaway loop stops at the turn or cost cap, and further tool calls are blocked.

The guard states intent and explains refusals. **The sandbox is the boundary.** Treat the guard as a
seatbelt for honest mistakes and an early warning, not as a security boundary on its own.

### Limitations (read these)

- **The guard cannot see inside scripts.** `python3 scripts/x.py`, `npm test`, `make` and test suites run code
  that the guard never parses. Only the sandbox constrains what that code does. If you run the guard without
  the sandbox, a model can write a script and run it.
- **`sandbox-exec` is deprecated.** Apple marks `sandbox-exec` and the Seatbelt profile language as deprecated
  and undocumented. They still work on current macOS and are used by several developer tools, but they can
  change or disappear without notice. Test the profile after every macOS update, for example with
  `bin/pi-sandboxed --ws <dir> --run <dir> --exec -- /usr/bin/curl https://example.com` (it should fail).
- **Seatbelt cannot filter by host name.** `(remote tcp "host:port")` accepts only `*` or `localhost`. That is
  why the only network is a localhost proxy, and the proxy, not the sandbox, decides which upstream host is
  reached. A bug in the proxy is a bug in your network boundary.
- **macOS only.** The guard and the caps work anywhere Pi runs, but the launcher and the profile need macOS.
  On Linux, put the guard inside a container or a bubblewrap/landlock sandbox with equivalent rules.
- **The parser is not bash.** It models common syntax and treats anything it cannot model as dynamic or
  refuses it. Unusual but legitimate commands may be refused. Report them with the exact command.
- **The secret file list is a heuristic.** Credentials stored under an unusual name are not caught by name.
  Keep them out of the workspace and out of any allowed read root.
- **Prompt injection is out of scope.** Content in the workspace can still steer the model. The layers above
  limit what a steered model can do. They do not stop it from trying.

## Install

Requirements: macOS for the launcher; Node.js 22 or later; Python 3.10 or later; Pi on `PATH`.

```sh
git clone <this repo> ~/opt/pi-guard
mkdir -p ~/.config/pi-guard && chmod 700 ~/.config/pi-guard
cp ~/opt/pi-guard/config.example.json ~/.config/pi-guard/config.json && chmod 600 ~/.config/pi-guard/config.json
```

Edit `config.json`:

- `upstream`: the https base URL of your OpenAI-compatible model gateway.
- `token_command`: an argv list (no shell) that prints the credential on its first line of stdout. For
  example, a small script that reads your OS keychain or password manager. The command runs outside the
  sandbox with only `PATH` and `HOME` set. **Do not put the key itself in this file.**
- `token_ttl_seconds`, `auth_header`, `auth_scheme`: how long to cache the credential and how to send it
  (default `Authorization: Bearer <token>`). `allowed_paths` is an optional regex that replaces the default
  path allow-list.
- `provider`: a Pi `models.json` provider entry. Only `name`, `api`, `compat` and `models` are copied into the
  sandbox. `baseUrl`, `apiKey`, `headers` and `oauth` are dropped, and the launcher points the provider at the
  proxy.

For the cost cap, add your models' prices to `prices.json` (USD per million tokens) from your provider's
published price list:

```json
{ "models": { "<model id>": { "input": 0.0, "output": 0.0, "cacheRead": 0.0, "cacheWrite": 0.0 } } }
```

A model without a price leaves the cost cap inactive, and the turn cap still applies. The file ships empty on
purpose.

## Use

```sh
bin/pi-sandboxed --ws ~/src/project --run /tmp/run-1 --model <model id> \
  --rules rules.md --brief brief.md --max-turns 60 --max-cost 2 \
  --ledger ~/.local/share/pi-guard/ledger.csv > /tmp/run-1/out.jsonl 2> /tmp/run-1/err.log
```

- `--ws` is the workspace (a git checkout or worktree). `--run` is a fresh directory for this run's private
  agent dir, `HOME`, `TMPDIR`, session, sandbox profile and proxy log.
- `--ro <path>` adds read-only roots, such as a shared virtualenv. A worktree's git common dir is added
  automatically.
- `--exec -- <cmd>` runs a command in the same sandbox instead of Pi, which is useful for probing the profile.
- Set `PI_GUARD_DENY_COMMANDS=cli-a:cli-b` to refuse more command names, such as internal deploy CLIs.

The guard and the caps can also be loaded on their own, without the launcher:

```sh
PI_GUARD_WORKSPACE="$PWD" pi -e /path/to/pi-guard -e /path/to/pi-guard/caps.js
```

### Guard settings (environment)

| Variable | Meaning |
|---|---|
| `PI_GUARD_WORKSPACE` | The workspace (default: cwd). |
| `PI_GUARD_READ_ROOTS`, `PI_GUARD_WRITE_ROOTS`, `PI_GUARD_TOOL_ROOTS` | Extra roots, `:`-separated. |
| `PI_GUARD_DENY_ROOTS` | Roots that are never readable or writable (the run's agent dir, the launcher config). |
| `PI_GUARD_REAL_HOME` | The real home when Pi runs with a private `HOME`. |
| `PI_GUARD_DENY_COMMANDS` | Extra command names to refuse. |
| `PI_GUARD_ALLOW_ATTRIBUTION` | `1` stops the guard refusing AI co-author trailers in commits and files (refused by default). |
| `PI_CAPS_MAX_TURNS`, `PI_CAPS_MAX_COST`, `PI_CAPS_MODEL`, `PI_CAPS_PRICES` | Caps settings. |

## Tests

```sh
npm test
```

This runs the guard's deny and allow corpora and the caps unit tests (`node --test`), plus the proxy, ledger
and layout tests (`python3 -m unittest`). The proxy tests use a fake upstream on `127.0.0.1` and need no
network. Fixture "secrets" are dummy files in a temp dir.

## License

MIT. See `LICENSE`.
