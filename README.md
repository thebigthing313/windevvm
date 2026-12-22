# windevvm

windevvm gives each dev project its own isolated Hyper-V Linux VM on Windows 11 Pro, similar to [devvm](https://github.com/devvmhq/devvm) on macOS and Linux. The design is in [DESIGN.md](DESIGN.md).

## Status

| Milestone | State |
|---|---|
| 1. Egress proxy: policy, local CA, secret injection | done |
| 2. Hyper-V lifecycle: base image, per-project VMs, resource caps, host budget | done |
| 3. Lockdown: proxy wired to VMs, port ACLs, `doctor` | done |
| 4. Workflow: clone mode, toolchain detection, ports, VS Code, idle stop | done |
| 5. Polish: more presets, `windevvm-why`, image prune, troubleshooting docs | done |

VMs have no route to the internet and no DNS. Their only way out is the proxy the windevvm daemon runs for each VM on the host, which enforces the network policy and injects secrets.

## Install

Download `windevvm.exe` from the [latest release](https://github.com/thebigthing313/windevvm/releases/latest), put it in a folder on your `PATH` (for example `%LOCALAPPDATA%\Programs\windevvm`), and check it with `windevvm version`. The exe is self-contained. The machine needs Windows 11 Pro (or Enterprise/Education) with Hyper-V enabled, plus Git and the Windows OpenSSH client. Then run the first-time setup below.

## Build

```powershell
go build -o bin\windevvm.exe .\cmd\windevvm
```

## Releasing

Push a version tag; the `release` GitHub Actions workflow tests, builds `windevvm.exe` for windows/amd64 with the version stamped in, and attaches it (plus a zip and `SHA256SUMS.txt`) to a GitHub release:

```powershell
git tag v0.1.0
git push origin v0.1.0
```

## First-time setup

```powershell
windevvm setup          # asks for administrator rights once: switch, host IP, firewall
windevvm image build    # about 10 minutes: Ubuntu 24.04 + toolchains + Claude Code and Codex
```

## Everyday use

```powershell
cd F:\code\myapp
windevvm                # create or start this project's VM and open a shell
windevvm ls             # VMs, their caps, and the host budget
windevvm stop           # shut down this project's VM
windevvm rm             # delete it
```

## Project files and toolchains

The first `windevvm up` copies the project into the VM at `/home/dev/<folder>`, and `windevvm shell` starts there:

- **Git repos (clone mode):** every local branch and tag is pushed into a clone of its own inside the VM, with the host's current branch checked out. Uncommitted changes stay on the host. `origin` is set to the https form of the host's origin, so `git push` from the VM goes through the proxy with your placeholder credentials.
- **Other folders:** a one-time copy, skipping `node_modules`, `.venv`, `target` and similar.
- **Toolchains:** a `mise.toml` or `.tool-versions` is installed exactly as written. Otherwise windevvm detects node (`package.json`, `.nvmrc`), python (`pyproject.toml`, `requirements.txt`, `.python-version`), go (`go.mod`) and rust (`Cargo.toml`, `rust-toolchain`), then runs `mise install`.

```powershell
windevvm pull           # VM branches -> windevvm/<branch> on the host; nothing is checked out or merged
windevvm ports          # forwards, what is listening in the VM, and why a port isn't forwarded
windevvm ports add 8080:80 # a manual forward: http://localhost:8080 reaches port 80 in the VM
windevvm ports manual   # stop auto forwarding for this VM (ports auto turns it back on, ports reset inherits)
windevvm code           # VS Code Remote-SSH into the project folder (asks to add an Include to ~/.ssh/config)
windevvm top            # live CPU, memory, disk and network per VM against caps and budget
```

**Port forwarding:** by default every TCP port of 1024 or above that listens in the VM is forwarded to the same port on localhost, within about two seconds, including servers that listen only on the VM's loopback. The forward closes when the port has been gone for two samples or the VM stops. Manual forwards (`ports add`) always win and can map a different host port or a guest port below 1024. A port already in use on Windows (on localhost or any address), or already forwarded from another VM, is skipped, and `windevvm ports` says why; the first VM to claim a port keeps it. A host program started later on the same port can't take it while the forward is open, so pick `ports manual` if that matters. Set `ports = "manual"` in `config.toml` or at the top of `.windevvm.toml` to forward only what you add; `windevvm ports auto|manual` overrides both for one VM. Browsers share cookies across all localhost ports, so a dev server in one VM can read cookies set by another VM's server on a different port.

Servers listening on all interfaces in the VM are also reachable from the host at `http://<VM IP>:<port>`. For VS Code's server and extensions, the `@vscode` preset must be allowed (it is in new global policies; otherwise `windevvm network allow @vscode --global`).

**Idle stop:** the daemon stops a VM after `idle_timeout` (default `30m`, `"off"` to disable) with no TCP connection between it and the host (shells, VS Code, active port forwards, browsing its IP, and its own requests through the proxy all count), no proxy requests since the last check, and CPU under 5%. Set it in `config.toml`, or per project at the top of `.windevvm.toml`: `idle_timeout = "2h"`.

## Docker

A project that needs Docker asks for it in `.windevvm.toml`:

```toml
[features]
docker = true
```

On every `windevvm up` for that project, windevvm then:

- installs Docker Engine and the Compose plugin from Ubuntu's archive, the first time only
- points the Docker daemon at the VM's proxy, so image pulls work (the daemon doesn't read the proxy settings in `/etc/environment`)
- adds `dev` to the `docker` group, so `docker` works without `sudo`
- allows the `@docker` preset (Docker Hub) for this VM

Projects that don't ask for Docker don't get it installed or Docker Hub allowed. If a project has a `compose.yaml`, `docker-compose.yml` or `Dockerfile` but no `docker` setting, `up` prints a note saying how to turn it on; `docker = false` hides the note.

Containers run inside the VM, so they share its CPU, memory and disk caps. Ports they publish are forwarded to `localhost` on Windows like any other port. `windevvm network` lists Docker Hub under `.windevvm.toml [features]`, and a tier of `none` or a deny rule still blocks it. Images from other registries need their hosts allowed (`ghcr.io` is in `@github`).

Containers don't get the proxy settings, because they would also send HTTP between containers (`http://electric:3000`) to the proxy, which can't resolve Compose service names. A `docker build` step or container that needs the internet needs the proxy passed in, for example `docker build --build-arg HTTPS_PROXY=$HTTPS_PROXY .`, or `HTTPS_PROXY` and `NO_PROXY` set in the Compose file.

## Resource caps

Defaults are in `%LOCALAPPDATA%\windevvm\config.toml`. Override them per project in `.windevvm.toml`:

```toml
[resources]
cpus = 4                 # vCPUs
cpu_max_percent = 50     # ceiling, as a % of those vCPUs
cpu_weight = 100         # priority when the CPU is contended (host processes win)
memory_startup = "1GB"
memory_min = "512MB"
memory_max = "4GB"       # dynamic memory never grows past this
disk = "64GB"
disk_iops = 2000         # 0 = unlimited
net_mbps = 200           # 0 = unlimited
```

The host budget lives in `config.toml` and is checked before any VM starts:

```toml
[budget]
memory = "10GB"   # sum of running VMs' memory_max (default: RAM minus 6GB)
cpus = 6          # sum of cpus x cpu_max_percent (default: half the logical CPUs)
max_running = 3
disk = "200GB"
```

## Network

Every VM gets its own proxy at `10.77.0.1:<18000 + last octet of its IP>`, run by a background daemon that `windevvm up` starts on demand (`windevvm daemon status|stop|restart`). On each `up`, windevvm pushes into the VM over SSH: the local CA certificate, `HTTP(S)_PROXY`/`NO_PROXY`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, apt, git and npm proxy settings, `DISABLE_AUTOUPDATER=1`, and one placeholder env var per secret in use. A Hyper-V port ACL lets each VM send only from its own address.

```powershell
windevvm network                     # tier, rules by source, always-allowed hosts, secrets in use
windevvm network internet            # tiers: none | allowlist (default) | internet; "reset" clears the override
windevvm network allow api.stripe.com    # this VM; add --global for every VM
windevvm network deny '*.example.com'
windevvm network rm api.stripe.com
windevvm network allow @ruby         # a preset; windevvm network presets lists them with their hosts
windevvm network log -f --blocked    # recent proxy decisions; blocks print the rule that would allow them
windevvm doctor                      # checks the lockdown from inside the VM
```

Rules come from three places, and denies always win:

- the global policy `%LOCALAPPDATA%\windevvm\policy`, created with the presets `@apt @npm @pypi @github @mise @go @crates @vscode`. `@ruby`, `@maven`, `@gradle` and `@docker` exist too but are off until you allow them (`[features] docker = true` allows `@docker` for its project).
- `[network] allow` in `.windevvm.toml`
- the VM's own policy file, edited by `windevvm network allow|deny|rm`

The coding agents' hosts (Anthropic, OpenAI) and the hosts of the secrets in use are allowed on every tier. Policy changes apply immediately, without restarting the VM.

Inside the VM, `windevvm-why` lists the VM's recent blocked requests, newest first, with the command that would allow each one. Run it when an install fails with a vague network error. For HTTPS the 403 goes to the CONNECT request, so most tools only report "tunnel failed" and never show the proxy's explanation. The list is kept in the daemon's memory and starts empty when the daemon restarts. `windevvm network log --blocked` on the host reads the longer history from disk.

## Secrets

```powershell
windevvm secret set GITHUB_TOKEN --preset github   # stored DPAPI-encrypted on the host
windevvm secret use GITHUB_TOKEN                    # this project's VM sees $GITHUB_TOKEN=wdvm_ph_...
windevvm secret unuse GITHUB_TOKEN
```

Built-in `--preset` bindings: `github` (github.com, api.github.com, uploads.github.com, codeload.github.com, raw.githubusercontent.com), `anthropic` (api.anthropic.com), `openai` (api.openai.com) and `npm` (registry.npmjs.org). Otherwise give the hosts with `--hosts`. The secret goes into request headers only, unless `--in header,url,body` says otherwise.

`windevvm secret use NAME --global` gives a secret to every VM (`unuse NAME --global` takes it back). The list is kept in `%LOCALAPPDATA%\windevvm\global-secrets.json`, and a VM's secrets are its own `secret use` list, its project's `[secrets] use` and the global list together. `secret ls` marks the global ones. `secret rm` refuses to delete a secret in global use unless you pass `-f`, which also drops it from the list.

`[secrets] use = ["GITHUB_TOKEN"]` in `.windevvm.toml` does the same as `secret use`. Inside the VM the variable holds a placeholder unique to that VM. The proxy swaps in the real value only in HTTPS requests to the secret's hosts, and blocks the request if the placeholder is headed anywhere else it can see (an intercepted host, or plain HTTP). For GitHub, GitLab, Bitbucket and Codeberg, git is set up to send the placeholder as its HTTPS password. Shells that were open before `secret use` keep their old environment.

## Coding agents

Claude Code and Codex are installed in the base image. windevvm can log them in and give them your settings without the real credentials ever entering a VM.

```powershell
windevvm agent login claude     # runs claude setup-token on the host if it is installed, then asks you to paste the token
windevvm agent login codex      # asks for an OpenAI API key
windevvm agent                  # login state and imported settings per agent
windevvm agent logout claude    # takes the token away from every VM and deletes it (-y skips the question)
```

`agent login claude` stores the token as the secret `CLAUDE_CODE_OAUTH_TOKEN`, bound to `api.anthropic.com` (headers only), and puts it in global use, so every VM gets a placeholder for it. A `claude setup-token` token is tied to your Claude subscription and lasts about a year; run `agent login claude` again when it expires. Without Claude Code on the host, run `claude setup-token` on any machine that has it and paste the result. `agent login codex` does the same with `OPENAI_API_KEY`, bound to `api.openai.com`, and on every `windevvm up` logs Codex in with the placeholder (`codex login --with-api-key`) unless it already is. A failed Codex login is a warning, not a failed `up`.

Every `up` also installs a short guide for the agents, [internal/agents/guide.md](internal/agents/guide.md). It tells them they are in a windevvm VM and covers the clone, the proxy and `windevvm-why`, placeholder secrets, HTTPS-only git and port forwarding. Claude Code gets it as its managed `/etc/claude-code/CLAUDE.md`, which loads alongside your own `~/.claude/CLAUDE.md`. Codex gets it as a block between `<!-- BEGIN windevvm -->` and `<!-- END windevvm -->` at the end of `~/.codex/AGENTS.md`, which `agent save` leaves out. Codex ignores the block if the VM has a `~/.codex/AGENTS.override.md`.

To have an agent on the host set up a project for windevvm, point it at [docs/agents/project-setup.md](docs/agents/project-setup.md).

On every `up`, windevvm also sets `hasCompletedOnboarding` in the VM's `~/.claude.json` (keeping its other keys), so `claude` starts without the theme and login screens, and sets `DISABLE_AUTOUPDATER=1` so Claude Code doesn't update itself in the background.

Signing in with a ChatGPT plan for Codex, or with Claude's own `/login` subscription flow, isn't supported yet. Both use short-lived tokens that are refreshed as they run, and the proxy would have to handle that refresh to keep the real tokens out of the VM.

### Settings

```powershell
windevvm agent import claude    # copies settings from %USERPROFILE%\.claude into windevvm's store
windevvm agent import codex     # copies config.toml and AGENTS.md from %USERPROFILE%\.codex
windevvm agent save claude      # copies the files back from this project's VM, after showing a diff
```

`agent import claude` copies `settings.json`, `CLAUDE.md`, and the `commands`, `agents` and `skills` folders into `%LOCALAPPDATA%\windevvm\agents\claude`. Nothing else is copied: no credentials, history, projects, plugins or caches. It drops `hooks`, `statusLine` and `apiKeyHelper` from `settings.json`, because they run host programs (often PowerShell or `C:\` paths) that don't exist in the VM, and prints what it dropped. `--keep-hooks` keeps `hooks` and `statusLine`. `agent import codex` copies `config.toml` and `AGENTS.md`, never `auth.json`. Importing again replaces the store, after asking.

Every `windevvm up` copies the store into the VM's `~/.claude` or `~/.codex`, overwriting those files and leaving every other file alone. Edits you make to those files inside a VM are overwritten on the next `up`, so keep them with `windevvm agent save claude|codex [--vm NAME]`. It reads the same set of files from the VM, shows how they differ from the store, and asks before writing. Links, and anything outside that set of files, are skipped.

## Base images

```powershell
windevvm image build     # a new base-<date>.vhdx becomes current; new VMs use it
windevvm image ls        # base images, which one is current, and the VMs on each
windevvm image prune     # lists what it would delete and the space freed, then asks (-y skips the question)
```

Every VM disk is a differencing disk on the base image it was created from, so an existing VM stays on its old image after a rebuild. To move a VM onto the new image you have to recreate it, which throws away everything inside it. Get the work out first (`windevvm pull` in clone mode), then `windevvm rm` and `windevvm up`. windevvm doesn't do this for you, because whatever lives only in the VM, such as uncommitted changes, stashes and installed packages, would be lost silently.

`image prune` deletes base images that are neither current nor used by any VM, their build logs, leftovers from interrupted builds and the cached Ubuntu download (about 600 MB, fetched again on the next build). It asks Hyper-V which disks every `wdvm-*` VM depends on as well as reading windevvm's own records, so a VM with a lost record still keeps its image. Files changed in the last hour are left alone in case a build is running.

## Troubleshooting

- **Something in the VM can't download.** Run `windevvm-why` in the VM, or `windevvm network log --blocked` on the host. Each block names the host and the `windevvm network allow ...` command that would let it through. A tool that ignores `HTTP_PROXY` fails to resolve names (the VM has no DNS) and never reaches the proxy, so it isn't listed. Point the tool at the proxy (`$HTTPS_PROXY`) instead.
- **"possible secret leak" in the block list.** A placeholder was headed for a host its secret isn't bound to, or over plain HTTP. If the host should get the secret, set the secret again with that host in `--hosts`.
- **Lockdown doubts.** `windevvm doctor` runs checks from inside the VM: no direct route out, no DNS, the port ACL drops spoofed addresses, the CA is trusted, blocks reach `windevvm-why`, and bound hosts are intercepted.
- **The proxy misbehaves or a VM has no proxy.** `windevvm daemon status` shows each VM's listener and any error. `windevvm daemon restart` starts it fresh. Its log is `%LOCALAPPDATA%\windevvm\daemon\daemon.log`. Rebuilding `windevvm.exe` replaces a running daemon on the next command.
- **"UNPROTECTED PRIVATE KEY FILE" or "Bad permissions" from ssh, git or VS Code.** Another account can read windevvm's SSH key, usually through an entry it inherited from `%LOCALAPPDATA%` (the Codex app, for example, grants its `CodexSandboxUsers` group read access there). Windows OpenSSH refuses such a key. windevvm resets the key, `known_hosts` and its ssh config to you and SYSTEM only whenever it loads them, so running any `windevvm` command that connects to a VM, or `windevvm doctor`, fixes it. If doctor says the reset failed, run the `icacls` command it prints.
- **Low disk space.** `windevvm image prune`, then `windevvm rm` for VMs you no longer need.
