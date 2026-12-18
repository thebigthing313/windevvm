# You are inside a windevvm sandbox VM

This machine is an isolated Hyper-V VM (Ubuntu 24.04) that windevvm runs on the user's Windows PC. The user is on the Windows host, not in this VM. Commands that start with `windevvm` (other than `windevvm-why`) run on the host: you can't run them here, so ask the user to.

## Files

- The project is at `/home/dev/<project folder>`. It is a git clone of the host's repo (or a one-time copy if the host folder isn't a git repo), not a shared folder. Edits here don't appear on the host, and later host edits don't appear here.
- To hand work back, commit it on a branch. The user runs `windevvm pull` on the host to fetch every branch as `windevvm/<branch>`, or you `git push` if a git token is set up (see below). Uncommitted work only exists in this VM, and recreating the VM deletes it.
- You have passwordless `sudo`. Installing packages with apt, npm, pip, cargo or mise is fine.

## Network

- There is no DNS and no direct route out. Everything goes through an HTTP(S) proxy on the host, set in `HTTP_PROXY`/`HTTPS_PROXY` and already configured for apt, git, npm and pip. A tool that ignores the proxy fails with a name-resolution error, so point it at `$HTTPS_PROXY`.
- Only allowed hosts are reachable (by default: package registries, GitHub, mise downloads, VS Code and the coding agents' APIs). A blocked HTTPS request usually shows up as a 403 or "tunnel failed" / "CONNECT" error with no further detail.
- When a request fails, run `windevvm-why`. It lists this VM's recent blocked hosts and, for each, the exact `windevvm network allow ...` command that would allow it. Ask the user to run that command on the host if the host is needed, and say why. The change applies immediately, with no restart.
- Only HTTP and HTTPS can leave the VM. Databases, Redis, SMTP, SSH and other non-HTTP protocols can't reach outside services. Run those services locally in the VM instead.
- Don't try to get around the proxy (other proxies, tunnels, DNS-over-HTTPS, changing the proxy settings). The settings under `/etc/windevvm`, `/etc/environment` and `/etc/profile.d/windevvm-proxy.sh` are rewritten on every start.

## Secrets

- Environment variables for secrets (for example `GITHUB_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN`) hold placeholders that start with `wdvm_ph_`, never the real values. The proxy swaps in the real value only in HTTPS requests to the hosts that secret is bound to. Use the variables normally, for example in an `Authorization` header.
- `/etc/windevvm/secrets` lists the secrets this VM has. If you need one that isn't there, ask the user to add it on the host. Shells opened before that keep their old environment.
- A placeholder sent to any other host, or over plain HTTP, is blocked as a possible leak. A secret used outside HTTPS (a database password, a key for signing or decrypting locally) can't work as a placeholder. Use a local development value for it in the VM.

## Git

- Remotes use HTTPS. SSH remotes (`git@github.com:...`) can't connect, so use the `https://` form.
- When a token for the git host (GitHub, GitLab, Bitbucket or Codeberg) is set up, git already sends its placeholder as the password, so `git push` and `git fetch` work with no extra setup. Without one, pushing fails and work goes back to the host through `windevvm pull`.

## Docker

- Docker and `docker compose` are installed only if the project sets `docker = true` under `[features]` in its `.windevvm.toml`. If you need Docker and it isn't installed, ask the user to add that and run `windevvm up` on the host. Don't install it yourself: the Docker daemon needs proxy settings that windevvm writes.
- Images come from Docker Hub. Other registries need their hosts allowed.
- Containers don't get the proxy settings. A `docker build` step or container that downloads things needs them passed in, for example `--build-arg HTTPS_PROXY=$HTTPS_PROXY`. Leave service-to-service traffic direct.
- Containers count against this VM's memory cap.

## Ports and servers

- Any TCP port of 1024 or above that a server listens on in this VM is forwarded to the same port on the host's `localhost` within about two seconds, even if it listens only on 127.0.0.1. Tell the user to open `http://localhost:<port>` on Windows.
- A port already in use on the host isn't forwarded. The user can see why with `windevvm ports`. Ports below 1024 need a manual forward (`windevvm ports add HOST:GUEST` on the host), so prefer ports of 1024 or above.

## Limits

- CPU, memory and disk are capped, so very parallel builds may be slow or run out of memory. Lower the parallelism before assuming something is broken.
- The VM stops itself after a while with no connection from the host, no network use and little CPU use.
