# Setting up a project with windevvm (for coding agents)

This guide is for a coding agent running on the user's **Windows host** that has been asked to set a project up to run in a windevvm VM. It assumes `windevvm.exe` is on `PATH`. The README explains every command in more detail.

The result is a `.windevvm.toml` in the project root, the secrets the project needs stored and in use, a running VM where the project installs and its tests run, and a short report for the user.

## Ground rules

- **Never handle secret values.** Don't read them from `.env` files, don't ask the user to paste them to you, and don't pipe them into `windevvm secret set`. The user runs those commands themselves. In Claude Code they can type `! windevvm secret set NAME --preset github`, which prompts for the value with hidden input.
- **Leave the things that need the user to the user:** `windevvm setup` (asks for administrator rights), `windevvm agent login`, `windevvm secret set`, and widening access with `windevvm network internet` or `--global` rules. Propose these, explain why, and wait.
- **Keep the network allowlist narrow.** Add a host only when something in the project needs it, prefer a preset (`@ruby`) to listing its hosts, and never switch the tier to `internet` unless the user asks for it.
- **Don't delete VMs.** `windevvm rm` destroys everything in the VM, including uncommitted work. Ask first, and have the user run `windevvm pull` before it.

## 1. Check the host is ready

```powershell
Get-VMSwitch windevvm   # exists once windevvm setup has run
windevvm image ls       # needs a current base image
windevvm ls             # existing VMs and the host budget
windevvm agent          # whether Claude Code and Codex are logged in for VMs
```

- If the switch is missing, ask the user to run `windevvm setup`. It asks for administrator rights once.
- If there's no base image, `windevvm image build` takes about 10 minutes and needs no interaction. Run it in the background if the user agrees.
- If the user wants a coding agent in the VM and it isn't logged in, suggest `windevvm agent login claude` (or `codex`). The user runs it, since it involves a token.

## 2. Look at the project

Run these from the project root, which is the folder with `.git`. windevvm uses the nearest folder above the current directory that has `.windevvm.toml` or `.git`.

- **Git state.** The VM gets a clone of every local branch and tag, with the current branch checked out. Uncommitted changes are left behind. If there are any, tell the user, and let them commit or stash before the first `up`. A folder that isn't a git repo is copied once and can't be pulled back, so suggest `git init` first.
- **Remote.** `origin` is rewritten to its `https://` form in the VM, because SSH can't leave the VM. Pushing from the VM needs a token secret for that host (step 4).
- **Toolchains.** These are detected from `package.json`/`.nvmrc` (node), `pyproject.toml`/`requirements.txt`/`.python-version` (python), `go.mod` (go) and `Cargo.toml`/`rust-toolchain` (rust), then installed with mise. If versions matter and the project doesn't pin them, suggest a `mise.toml` (it is installed exactly as written).
- **Network needs.** Read the dependency manifests, Dockerfiles, CI config, `.env.example` and the code's HTTP clients for hosts the project talks to at install, build, test and run time. Package registries for apt, npm, PyPI, Go, crates, mise and GitHub are allowed by default. `windevvm network presets` lists the presets and their hosts. `@ruby`, `@maven` and `@gradle` exist but are off by default. Docker is set up with `[features]` (below), not by allowing `@docker` yourself.
- **Non-HTTP services.** Only HTTP(S) can leave the VM. A project that needs Postgres, MySQL, Redis, MongoDB, SMTP or similar has to run them inside the VM, through Docker or as apt packages. List anything that can only work against a remote non-HTTP service as a limitation.
- **Docker.** If the project has a `compose.yaml`, `docker-compose.yml` or `Dockerfile`, or its docs start services with Docker, set `docker = true` under `[features]`. windevvm then installs Docker, connects its daemon to the proxy and allows Docker Hub. Add rules for any other registry the images come from. Containers don't get the proxy settings, so a `docker build` or container that downloads things needs `HTTPS_PROXY` passed in. Count the containers' memory limits when choosing `memory_max`.
- **Windows-only scripts.** Commands that call `.cmd`, `.ps1` or `powershell` don't work in the Linux VM. Use the underlying commands directly (for example `pnpm dev:server` in place of an mprocs file that runs `pnpm.cmd`), and mention it to the user.
- **Secrets.** List the credentials the project needs (from `.env.example`, config and docs) and sort them:
  - **Sent in HTTP headers to known HTTPS hosts** (API keys, bearer tokens, git tokens): these can be windevvm secrets. The VM sees a placeholder, and the proxy swaps in the real value only for the bound hosts.
  - **Sent in a URL query or request body:** these work too, but need `--in url` or `--in body` when the user sets them.
  - **Used another way** (database passwords, local signing or encryption keys, session secrets): a placeholder can't work. Use local development values inside the VM, kept out of git.
- **Resources.** The defaults are 4 vCPUs at a 50% ceiling, memory growing to 4 GB, and a 64 GB disk. Raise `memory_max` for heavy builds (large TypeScript, Rust or JVM projects) and keep within the budget that `windevvm ls` shows.

## 3. Write `.windevvm.toml`

Put it in the project root. It holds no secret values, so it is fine to commit. Only include what differs from the defaults. Top-level keys go before the first `[table]`, and unknown keys are an error.

```toml
# idle_timeout = "2h"   # default 30m; "off" never stops the VM
# ports = "manual"      # default "auto" forwards every listening port >= 1024 to localhost

[features]
docker = true            # Docker Engine + Compose in the VM, Docker Hub allowed

[resources]
memory_max = "8GB"

[network]
# tier = "allowlist"     # none | allowlist (default) | internet
allow = [
  "@ruby",               # a preset
  "*.supabase.co",       # a wildcard
  "api.stripe.com",
  # "host:8443" limits a rule to one port; "!host" denies (denies win)
]

[secrets]
use = ["GITHUB_TOKEN", "STRIPE_SECRET_KEY"]
```

Add a comment next to each non-obvious `allow` entry saying what needs it.

## 4. Have the user store the secrets

Every name in `[secrets] use` has to exist before `up`, or `up` fails. `windevvm secret ls` shows what is already stored. For each missing one, give the user the exact command to run:

```powershell
windevvm secret set GITHUB_TOKEN --preset github                 # also lets git push from the VM
windevvm secret set STRIPE_SECRET_KEY --hosts api.stripe.com
windevvm secret set SOME_KEY --hosts api.example.com --in header,url   # only if it travels in the URL
```

The presets are `github`, `anthropic`, `openai` and `npm`. Bound hosts are allowed on every tier, so they don't need an `allow` entry too.

## 5. Bring it up and make it work

```powershell
windevvm up                                         # create and start the VM, no shell
windevvm shell -- bash -lc "npm ci && npm test"     # run commands in the project folder in the VM
windevvm network log --blocked                      # what the proxy blocked, with the rule that would allow it
windevvm doctor                                     # check the lockdown from inside the VM
```

- Use `bash -lc` so mise's toolchains are on `PATH`.
- Repeat until install, build and tests pass. For each block, decide whether the project really needs that host. If it does, add it to `[network] allow` and say why in a comment. windevvm doesn't watch `.windevvm.toml`, so run `windevvm up` again after any edit to it. That is safe while the VM is running, and network changes apply without a restart. A new vCPU or memory setting on a running VM applies only after `windevvm stop` and another `up`.
- For a dev server, start it in the VM and check `windevvm ports`. It should show the port forwarded to `localhost`.
- Don't change files under `/etc/windevvm` or the proxy settings in the VM. They are rewritten on every start.

Inside the VM, coding agents get their own guide automatically: Claude Code as `/etc/claude-code/CLAUDE.md`, and Codex as a marked block in `~/.codex/AGENTS.md`. It is the file `internal/agents/guide.md` in this repo.

## 6. Report to the user

Keep the report short:

- What `.windevvm.toml` sets, and why for each allowed host.
- Secrets they stored, or still need to store, with the commands.
- What works in the VM (install, tests, dev server on `http://localhost:<port>`) and what doesn't (remote non-HTTP services, anything left blocked on purpose).
- How to work day to day: `windevvm` for a shell, `windevvm code` for VS Code, commit in the VM, and `windevvm pull` (or `git push` from the VM) to get work out.
