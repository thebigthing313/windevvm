# windevvm: design

windevvm is a devvm-style sandbox for Windows 11 Pro. Each project folder gets its own Hyper-V Linux VM. Network access goes through a proxy on the host, which enforces the policy and injects secrets. Resource caps keep the host from being starved.

```
cd F:\code\myapp
windevvm            # creates the VM if needed, starts it and opens a shell; the prompt shows (windevvm)
```

## Goals

1. **Isolation.** Untrusted code and coding agents run in a real VM, never on the host.
2. **Secrets never enter the VM.** The VM sees only placeholders. The host proxy swaps in real values on the way out, and only for hosts each secret is bound to.
3. **The host never starves.** Each VM has caps, and a global budget is checked before any VM starts.
4. **Reusable.** One `windevvm.exe` works for every project, and each project only needs an optional `.windevvm.toml`.

## Components

| Component | Responsibility |
|---|---|
| `windevvm.exe` (Go, one binary) | The CLI. It also runs as a background **daemon** (`windevvm daemon`), which the CLI starts automatically. |
| daemon: proxy | One listener per VM on `10.77.0.1:<18000+n>`. It enforces the network policy, intercepts TLS for hosts that have secrets bound, injects secrets and logs requests. |
| daemon: supervisor | Stops idle VMs and forwards localhost ports into VMs (over SSH, so loopback-only servers work too). `windevvm top` reads Hyper-V and its performance counters directly. |
| daemon: port watcher | For each running VM in auto mode, one long-lived SSH session runs `ss -Hltn` every two seconds. The supervisor forwards each listening port of 1024 or above to the same localhost port and closes the forward after two samples without it. |
| `internal/hyperv` | The only package that touches Hyper-V. It shells out to `powershell.exe` with the Hyper-V module, and every command it builds is in this one place. |
| `internal/seed` | Builds the cloud-init NoCloud seed ISO (label `cidata`) in pure Go, so no ADK or oscdimg is needed. |

## VM lifecycle

- **Base image:** the Ubuntu 24.04 Azure cloud VHD, which already has Hyper-V drivers and cloud-init, converted to VHDX and run as a Gen 2 VM with Secure Boot set to the `MicrosoftUEFICertificateAuthority` template. `windevvm image build` boots it once and installs git, build-essential, mise with common Node, Python, Go and Rust versions, Claude Code and Codex. It then shuts the VM down, and the VHDX becomes read-only. Rebuilds are versioned (`base-<date>.vhdx`). A rebuild never touches existing VMs: their differencing disks keep pointing at the image they were created from, and moving one means recreating it (`pull` first). `windevvm image prune` deletes images that are neither current nor a parent of any VM disk. It takes the parents from the VM records and from Hyper-V (`Get-VHD` along each `wdvm-*` disk chain), so a VM whose record was lost still protects its image. It also removes interrupted-build leftovers and the cloud-image download cache, and skips anything changed in the last hour.
- **Per-project VM:** a differencing VHDX on top of the base, which makes creation take seconds, plus a seed ISO with hostname, static IP and SSH keys. The proxy environment, CA cert and secret placeholders are pushed over SSH on every `up`, so existing VMs pick up changes without being recreated. The VM name is `wdvm-<project>-<hash(path)[:6]>`.
- **Access:** SSH from the host to the VM's IP on the internal switch, using an ed25519 key per install. An `~/.ssh/config` include is generated, so VS Code Remote-SSH works with `windevvm code`. Windows OpenSSH checks ACLs, not mode bits, and refuses a key any other account can read, so the key is created with a protected DACL (the user and SYSTEM only). Each load of the key, and each rewrite of `known_hosts` and the config, resets the ACL if it grants anyone else access, because entries inherited from AppData can open it up later. `doctor` reports what it reset.
- **Project files:** clone mode is the default. The VM gets its own clone, pushed in over SSH, and `windevvm pull` brings branches back as `windevvm/<branch>`. Nothing in the VM can touch the host's working tree or `.git`. A live-sync mode using Mutagen is planned as an option.
- **Toolchain detection:** `package.json` maps to node, `pyproject.toml`/`requirements.txt` to python, `go.mod` to go, `Cargo.toml` to rust and `.tool-versions`/`mise.toml` to exactly what they list. `mise install` runs on first entry.
- **Features:** `[features]` in `.windevvm.toml` lists what a project needs set up beyond its toolchains. Each feature is off unless asked for, so projects that don't need one keep a smaller VM and a narrower allowlist. `docker = true` runs a root script on every `up`, after the network push: it installs `docker.io` and `docker-compose-v2` from Ubuntu's archive if `docker compose` is missing, writes a systemd drop-in that gives dockerd `HTTP(S)_PROXY` (restarting it only when that changed), and adds `dev` to the `docker` group. The `@docker` preset goes into the VM's policy as a source of its own, so tiers and denies apply to it. Containers don't get proxy settings, so traffic between Compose services stays direct. Failures are warnings, and the next `up` retries. A project with compose files and no `docker` key gets a note on `up`.

## Network isolation

- **Internal vSwitch `windevvm`** with **no NAT**. The host vNIC is `10.77.0.1/24`, and each VM gets a static IP from `10.77.0.10` to `.250` (there's no DHCP). Windows doesn't route between interfaces, so a VM can reach only the host.
- **Windows Firewall:** the vNIC is set to the Public profile. Inbound traffic from `10.77.0.0/24` is allowed only to TCP `18000-18250` (the proxy ports). Everything else from that subnet is blocked, so host services such as SMB, RDP and local dev servers can't be reached.
- **Anti-spoofing:** a Hyper-V port ACL on each VM's NIC (`Add-VMNetworkAdapterAcl`: outbound allow from its /32, deny `0.0.0.0/0` and `::/0`; the most specific rule wins) allows only its assigned IP, and DHCP guard, router guard and MAC spoofing protection are on. `windevvm doctor` checks this by adding a spare address inside the VM and confirming its packets never arrive. The proxy also checks that the source IP matches the VM that owns the port it was reached on. One VM can't pose as another to get its secrets or policy.
- **No DNS in the VM.** Names are resolved by the proxy. `HTTP(S)_PROXY`, apt, git, npm and pip are configured to use it. A tool that ignores the proxy simply fails, which is the safe failure.
- **Tiers:** `none` allows only bound secret hosts plus agent hosts, `allowlist` is the default, and `internet` allows any public host but never private or loopback ranges. There's no `open` tier in v1. Rules use devvm's format: `example.com`, `*.example.com`, `host:port`, and `!host` to deny (denies win). They live in a global policy, a per-project policy and named presets written `@name` (`apt`, `npm`, `pypi`, `github`, `mise`, `go`, `crates` and `vscode` are in the default global policy; `ruby`, `maven`, `gradle` and `docker` are opt-in). `windevvm network presets` lists their hosts.
- A blocked request gets a `403` naming the host and the rule that would allow it. Most HTTPS clients hide that body, because the 403 answers the CONNECT. So each per-VM proxy also keeps its last 200 blocks in memory and serves them as a text page, both at `http://windevvm.internal/why` (through the proxy) and at `/why` on the proxy port. The guest script installs `/usr/local/bin/windevvm-why`, which fetches it. The page passes the same source-IP check as every other request, so a VM only ever sees its own blocks. The proxy answers it itself, without a policy decision or an event. Each entry merges repeats and says whether the current policy now allows it. `windevvm network log` reads the longer history from the daemon's event log on disk.

## Secret injection

1. **Storage (host):** each secret is DPAPI-encrypted (CurrentUser scope) under `%LOCALAPPDATA%\windevvm\secrets\`. Secrets are never written to a VM disk, seed ISO or log.
2. **Definition:** `name`, `hosts` (the secret is injected only there), and `in`, the parts of a request it may go into. `header` is the default and covers every header, including the user:password inside a decoded Basic-auth header, as git over HTTPS uses. `url` and `body` are opt-in per secret (`--in header,url,body`).
   ```
   windevvm secret set GITHUB_TOKEN --preset github          # github.com, api.github.com, uploads., codeload., raw.githubusercontent.com
   windevvm secret set ANTHROPIC_API_KEY --preset anthropic  # host: api.anthropic.com
   windevvm secret use GITHUB_TOKEN                           # expose it to this project's VM
   ```
3. **Placeholders:** each (VM, secret) pair gets a unique random placeholder, `wdvm_ph_<name>_<128-bit hex>`. It's exported as an env var in the VM, and git credentials are configured with it. A placeholder that leaks is useless anywhere else and can be traced to the VM it came from.
4. **Interception:**
   - The daemon owns a local CA (ECDSA P-256, key DPAPI-protected). Each VM trusts it through `update-ca-certificates`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE`.
   - TLS is intercepted **only** for hosts that have a secret bound for this VM. All other allowed traffic passes through as a blind CONNECT tunnel, which avoids certificate pinning problems and limits the attack surface.
   - The proxy talks HTTP/1.1 to the VM. Upstream it uses Go's `http.Transport`, which can negotiate HTTP/2.
5. **Rules:**
   - Substitution happens only over TLS, only when the host matches one of the secret's bound hosts, and only in the configured places.
   - If a placeholder shows up in a request to any other host, the request is **blocked and logged** as a possible exfiltration attempt. The proxy can only see this in requests it decrypts (hosts with a secret bound) and in plain HTTP; blind CONNECT tunnels are opaque to it.
   - Responses are scanned, and any real secret value is replaced by its placeholder, so an echoed token doesn't leak back into the VM.
6. **Global use:** `secret use NAME --global` adds a name to `global-secrets.json` in the data dir, a small file only windevvm writes. It isn't a key in `config.toml`, because that file is edited by hand and rewriting it would lose the user's comments. A VM's secrets in use are the union of its record, its project's `[secrets] use` and the global list. `secret rm -f` on a global secret also drops it from the list, since a dangling global name would cut every VM off the network.
7. **Known limits:** tools that pin certificates or ignore proxy settings. SSH-based git push isn't supported (HTTPS is used instead). OAuth refresh flows: for Claude Code, use the long-lived token from `claude setup-token` with `CLAUDE_CODE_OAUTH_TOKEN`. Codex's ChatGPT-plan login and Claude's `/login` subscription login aren't supported, because the proxy would have to refresh their short-lived tokens itself.

## Coding agents

- **Login:** `windevvm agent login claude` runs `claude setup-token` on the host when it is installed (attached to the terminal), then asks for the token with hidden input. The token is stored as `CLAUDE_CODE_OAUTH_TOKEN` with the `anthropic` preset's hosts, headers only, and added to global use. It lasts about a year. `agent login codex` stores an OpenAI API key as `OPENAI_API_KEY` the same way. The VM only sees placeholders; the proxy swaps in the real values on the way to `api.anthropic.com` and `api.openai.com`. `agent logout` removes the name from global use and deletes the secret, unless a VM or project still uses it on its own.
- **Install location:** the image installs Claude Code and Codex (the image's `npm_global` list) with `npm install -g --prefix /usr/local`, outside mise. Inside mise's Node they would run only while that exact Node version is active, so a project pinning another version would lose them, and mise prunes a version once no config names it. On every `up`, before the agent steps, a root script moves these packages out of any mise Node they are still in (VMs from older images) to `/usr/local/lib/node_modules`, links their commands into `/usr/local/bin`, and removes mise's shims for those commands, since the shims come first on `PATH`.
- **On every `up`**, after the network push and over the same SSH key: the imported settings are copied in, `hasCompletedOnboarding: true` is merged into `~/.claude.json` with a short python3 script (other keys are kept; a file that isn't a JSON object is left alone), and if the VM has an `OPENAI_API_KEY` placeholder, `codex login --with-api-key` is fed the placeholder unless `~/.codex/auth.json` already holds it. Each step only warns on failure. The guest environment also sets `DISABLE_AUTOUPDATER=1` for Claude Code. Codex has no documented environment variable for its update check, only the `check_for_update_on_startup` key in `config.toml`, which windevvm leaves to the user's imported config.
- **Guide:** after the store push, every `up` writes `internal/agents/guide.md` (embedded in the binary) to Claude Code's managed-policy `/etc/claude-code/CLAUDE.md` and replaces a marked block at the end of `~/.codex/AGENTS.md`, keeping the rest of that file. `agent save` strips the block, so it never reaches the store.
- **Settings store:** `agent import` copies a fixed allowlist from the host into `%LOCALAPPDATA%\windevvm\agents\<agent>`: for Claude `settings.json`, `CLAUDE.md`, `commands/`, `agents/` and `skills/`; for Codex `config.toml` and `AGENTS.md`. Credentials, history, projects, plugins and caches are never on the list. `hooks`, `statusLine` and `apiKeyHelper` are dropped from Claude's `settings.json` (`--keep-hooks` keeps the first two). Symlinks are skipped, and files over 4 MB or stores over 64 MB are refused. Re-importing replaces the store as a whole.
- **Push and save:** the store goes into the VM as a tar extracted over `~/.claude` or `~/.codex`, which overwrites those files and never deletes anything. `agent save` runs `tar -c` over the same allowlist in the VM, reads the stream on the host, fails on absolute or `..` paths, skips links and anything outside the allowlist, shows a line diff against the store and asks before replacing it.

## Resource caps

Each VM has caps, with defaults from global config that `.windevvm.toml` can override:

| Cap | Hyper-V mechanism | Default |
|---|---|---|
| vCPUs | `Set-VMProcessor -Count` | 4 |
| CPU ceiling | `Set-VMProcessor -Maximum` (% of its vCPUs) | 50% |
| CPU weight | `Set-VMProcessor -RelativeWeight` | 100 (the host has priority) |
| Memory | dynamic memory with startup, minimum and **maximum** | 1 GB / 512 MB / 4 GB |
| Disk size | VHDX max size | 64 GB |
| Disk I/O | `Set-VMHardDiskDrive -MaximumIOPS` | 2000 |
| Network bandwidth | `Set-VMNetworkAdapter -MaximumBandwidth` | 200 Mbps |

The global **host budget** is checked before every start and resize:

- **Memory:** the sum of max memory across running VMs must stay ≤ `memory_budget`. The default is total RAM minus 6 GB, which is 10 GB on this PC.
- **CPU:** the sum of vCPUs × ceiling across running VMs must stay ≤ `cpu_budget` thread-equivalents. The default is 50% of logical CPUs, which is 6 of 12.
- **Running VMs:** `max_running`, default 3.
- **Disk:** total VM storage must stay ≤ `disk_budget`.
- **Over budget:** `windevvm up` refuses and names the running VMs it could stop, or stops the least recently used idle VM if `--evict` is passed.
- **Idle auto-stop:** the daemon stops a VM after `idle_timeout` (default 30 minutes, overridable per project) with no TCP connection between it and the host, no proxy requests since the last check, and CPU under 5%. Connections are counted on the host (`Get-NetTCPConnection` on 10.77.0.1), which covers shells, VS Code, port forwards, browsing the VM's IP and long-lived requests through the proxy. Port forwards share one SSH connection per VM, closed 15 seconds after the last forwarded stream ends, so an unused forward doesn't keep a VM awake. The port watcher's own SSH session is left out: the daemon knows its local port and skips that connection when counting.
- **Auto port forwards:** the mode is `auto` (the default) or `manual`, taken from the VM's record (`windevvm ports auto|manual`), then `ports` in `.windevvm.toml`, then `ports` in `config.toml`. Manual forwards always win. For auto ones, a host port already taken by another VM stays with that VM, a port in use on Windows is skipped (the daemon first dials 127.0.0.1 and [::1], because Windows lets 127.0.0.1:P bind next to a host listener on 0.0.0.0:P, and it also gives up when [::1]:P is taken), and each VM gets at most 256. The skipped ports and their reasons show in `windevvm ports` and `windevvm daemon status`. The session reconnects with backoff (1 to 30 seconds) and is dropped if it sends nothing for 15 seconds. All forwards share the browser's localhost cookie jar, since cookies aren't scoped by port.
- **`windevvm top`:** live CPU, memory, disk and network per VM compared with its caps and the budget.

```toml
# .windevvm.toml (per project, optional)
[resources]
cpus = 6
cpu_max_percent = 75
memory_max = "8GB"
disk = "100GB"

[network]
tier = "allowlist"
allow = ["*.supabase.co", "registry.npmjs.org"]

[secrets]
use = ["GITHUB_TOKEN", "ANTHROPIC_API_KEY"]
```

## Privileges

- **One-time `windevvm setup`, elevated:** enables the Hyper-V feature if it's missing, adds the user to *Hyper-V Administrators*, creates the vSwitch and host IP, and writes the firewall rules for the whole port range. After that, no command needs elevation.
- **Everyday commands** run unelevated as a Hyper-V Administrators member.

## Milestones

1. **Proxy core** (pure Go, unit-testable without Hyper-V): policy engine, CA, intercept-only-bound-hosts, placeholder substitution including Basic auth, blocking on exfiltration, DPAPI secret store.
2. **Hyper-V lifecycle:** base image build, differencing VMs, seed ISO, SSH, `up`, `stop`, `rm`, `ls`, applied resource caps, budget checks.
3. **Lockdown:** vSwitch, firewall, port ACLs, proxy wired per VM, `doctor` verifies a direct connection from the VM fails.
4. **Workflow:** clone mode and `pull`, toolchain detection, `ports`, `code`, `top`, idle auto-stop.
5. **Polish:** presets, `network log`, `windevvm-why`, image rebuild and garbage collection, docs.
