<p align="center">
  <img src="icon.png" alt="dropjak" width="160">
</p>

# dropjak

Fail-closed captive-portal firewall for Linux. Every client is blocked by
default: after signing in, the client picks one or more access rules and a TTL
(up to 30 days), and only those ports and services open for that IP. Logout,
expiry or revocation closes access immediately. nftables under the hood, Docker
host networking, portal in Hungarian, English and German.

## Features

- **Fail-closed forwarding** — no grant, no traffic; revocation closes established flows.
- **Two-phase login** — password plus optional TOTP, then explicit rule and TTL selection.
- **Forward and host (input) rules**, plus collection rules (up to 64 members).
- **Multi-rule grants** — up to 16 assigned rules at once, with *Select all* and *Max*.
- **Gated host SSH** — TCP 22 opens only for an authorized session from the same IP.
- **MAC binding** — every grant is tied to the client's IP and ARP-resolved MAC.
- **Fail2ban** — failed logins, drop/port metrics and proxy 401 signals, persistent bans.
- **Drop log and audit log** — NFLOG-captured drops plus a filterable event history.
- **TOTP 2FA** — QR enrollment, single-use recovery codes, admin reset.
- **Subdomain proxy** (optional Caddy) — automatic HTTPS, captcha challenges, uploaded certificates.
- **Port proxy** — nftables DNAT for TCP/UDP, no userland proxy process.
- **Tunnel agents** — expose NATed home containers over WireGuard; port- and domain-mode services.
- **Domain rules** — grant proxy hostnames without opening any firewall port.
- **Admin UI and CLI helpers** for users, rules, sessions and fail2ban.
- **Integration API** — optional Bearer-token server-to-server API for managing one configured tunnel agent's services and service rules (used by gshost); managed in the admin UI with token rotation and revocation.

## Installation

Docker only. You need a Linux host with nftables and NFLOG, Docker Engine plus
Compose v2, one LAN-facing and one WAN-facing interface, and
`net.ipv4.ip_forward=1`.

1. **Clone the repository.**

   ```bash
   git clone https://github.com/moodpatcher/dropjak.git
   cd dropjak
   ```

2. **Configure first — this is the last step that does not touch the
   firewall.** Create the network settings and the first admin. Without an
   admin account the portal is unusable, and once the firewall loads there
   is no way back in over SSH.

   ```bash
   ./configure.sh
   ```

   It lists the interfaces, asks which one is the LAN and which one is the
   WAN, then the networks, the portal port and the admin account (leave the
   password empty to generate one), and writes `.env` with mode 0600.
   Re-running it keeps the current values as defaults. The portal is
   **public by default** (`HV_PORTAL_NET=0.0.0.0/0`); give a management CIDR
   if it should not be reachable from the internet.

   ```ini
   HV_LAN_IF=eth1            # clients
   HV_WAN_IF=eth0            # internet
   HV_LAN_NET=192.168.10.0/24
   HV_PORTAL_NET=0.0.0.0/0   # source networks allowed to reach the portal
   HV_ADMIN_ENABLED=1
   HV_ADMIN_USER=admin
   HV_ADMIN_PASSWORD=<long-random-password>
   ```

3. **Prepare the host.** Blocks forwarding before Docker starts, persists
   `ip_forward`, and activates the early boot protection, which closes host
   SSH (TCP 22) for every source except the SSH session that started the
   script. That session stays reachable until the container loads its rules.

   ```bash
   sudo ./docker/setup-host.sh
   ```

4. **Build the image, then start the stack.** The build must run on the host
   network: the fail-closed forward chain blocks the build container's egress,
   so apt-get cannot reach the Debian mirrors from Compose's bridge.

   ```bash
   DOCKER_BUILDKIT=0 docker build --network host \
     --build-arg DROPJAK_COMMIT="$(git rev-parse HEAD)" -t dropjak:2 .
   docker compose up -d
   ```

   Open `http://<lan-ip>:8100/`, sign in with the admin account from `.env`,
   change the password, then create and assign a **Host SSH** input rule
   (TCP 22) if you need SSH.

> **Lockout warning.** The first container start closes host SSH: TCP 22 is
> reachable only from an IP with an authorized portal session and an explicit
> TCP 22 input rule. Keep the provider console available.

Optional HTTPS proxy: set `HV_PROXY=1` and `COMPOSE_PROFILES=proxy`, then run
`docker compose up -d` and add the domain under **Admin → Domains**.

## Updating

In the checkout, in one step (Docker Compose):

```bash
sudo ./update.sh --deploy --yes   # backup, pull, careful rebuild
```

Or in two steps, if you prefer to review the pull first:

```bash
sudo ./update.sh --yes      # backup, then git pull --ff-only
sudo ./deploy/hv rebuild    # preflight, build, health wait, rollback
```

`update.sh` backs up the configuration and state and pulls the code;
`--deploy` additionally runs `deploy/hv rebuild`. Without `--deploy` it only
prints the deployment command. `deploy/hv rebuild` runs the same careful
start as `start.sh` (preflight, host-network build, health wait,
`--rollback-on-fail`), instead of a bare `docker compose up`.

> **SSH updates.** The recreate flushes the dynamic nftables sets,
> `allowed_input_tcp` included, so host SSH closes when the new rules load.
> `deploy/hv rebuild` runs detached by default (under `setsid`/`nohup`) and
> writes its output to `/root/dropjak-rebuild-<timestamp>-<pid>.log`; neither
> a dropped SSH session nor a closed terminal interrupts the build or the
> recreate. This does not depend on `SSH_CONNECTION`, which `sudo` may strip.
> After the rules load, sign in on the portal and re-authorize SSH (an
> explicit TCP 22 host rule is still required). `--foreground` keeps the
> rebuild attached for debugging. If the deployment fails, the pre-update
> image is restored automatically; for the full state rollback use
> `restore.sh`. Keeping the provider console available is still recommended
> for a first upgrade.

### Web updates (Admin → Rendszerfrissítés)

The admin UI can check for and install updates. It needs the root-side update
agent, installed automatically by `deploy/hv rebuild`, or explicitly:

```bash
sudo ./deploy/hv update-agent
```

The agent runs from a systemd timer (about every 5 seconds) and checks the
remote `main` every 15 minutes. The panel shows the running and available
versions and commits, the last check, the update steps and the log tail.
**Check now** requests a fresh check.

An update requires an admin session and the password plus the 2FA code when
enrolled. The agent then runs the fixed
`update.sh --yes` and `start.sh --build --rollback-on-fail --yes` commands;
the portal restarts, so the browser session ends and host SSH may close.
The panel warns about this; have the provider console ready for a first
upgrade. The update creates an automatic backup, and a failed new image is
rolled back to the previous one.

The agent only accepts the two fixed actions from the request file in the
state volume; it never evaluates request content as shell code. It is
available for Docker Compose deployments, not native installations.

The agent runs as root from systemd, so the checkout needs non-interactive
access to `origin` (for example a deploy key); the portal cannot supply git
credentials. The agent's checks and updates use the same `git fetch`/`git
pull --ff-only` path as a manual update.

To go back, `./restore.sh` lists the backups (`.manifest` files in
`/root/dropjak-backups`) and returns the checkout, the state and the previous
image to the chosen point.

### Integration API (optional)

For a server-to-server integration such as gshost, open **Admin → Settings →
Integration**, generate a token and select the tunnel agent(s) the token may
manage. The plaintext token is shown **once** after generation (copy it then);
only its SHA-256 hash is stored. The same section can rotate or revoke the
token and enable/disable the integration. If no tunnel agent exists yet,
create one under **Proxy and tunnels** first.

The token is a Bearer secret: call the API over HTTPS (through Caddy), or
from loopback/LAN; with `HV_WAN_HTTPS_ONLY=1` the plain-HTTP WAN port refuses
`/api/integration/*`. The token can only manage the selected agent IDs and
their services/rules; other agents, arbitrary agent deletion and other rules
remain unavailable.

The integration provisions its own tunnel agent: selecting agents in the
Integration card is optional. Generating a token (**Generate new token**)
also enables the integration immediately and, when no agent is selected (or
the settings payload omits/empties `agents`), uses the default `gshost` agent
ID and creates it like **New agent** would (free `10.77.0.x` address, server
WireGuard keys, pending enrollment). The generated token is usable at once.
Explicitly disabling the integration is respected; rotating the token again
switches it back on. Existing agents can still be selected explicitly and
are left untouched. The Bearer endpoints are:

- `GET /api/integration/health` → `{ok, version, agents}` with the effective
  allowed agent IDs.
- `POST /api/integration/agent/ensure` — body
  `{"agent_id": "gshost", "label": "gshost", "reenroll": false}`; `agent_id`
  may be omitted when exactly one agent is allowed (for example the default
  `gshost`), and the scope still applies. Creates a
  missing agent, issues a fresh 30-minute enrollment token for an unenrolled
  (pending/expired/legacy) agent, returns `{ok, agent_id, enrolled: false,
  config, config_sha256}`; an enrolled agent with `reenroll: false` returns
  `{ok, agent_id, enrolled: true}` without config, and `reenroll: true`
  resets its peer state and issues a new config/token. The plaintext
  enrollment token is only in the returned agent config; only its hash is
  stored. `config_sha256` is the SHA-256 of the canonical JSON
  (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`).
- `GET /api/integration/agent/source` → `{ok, files: {"Dockerfile": "...",
  "agent.py": "..."}, sha256}` with the bundled tunnel-agent source and the
  canonical-JSON SHA-256 of the files map (503 `agent_source_unavailable` if
  missing).
- `PUT`/`DELETE /api/integration/tunnel-service` and
  `PUT`/`DELETE /api/integration/rule` as before.

Every change is audited with an `integration_*` (or `admin_integration_*`)
event, without the token.

Backward compatibility: while the integration has never been saved in the
admin UI, environment variables still act as a fallback:

```ini
HV_INTEGRATION_TOKEN=<openssl rand -hex 32>
HV_INTEGRATION_AGENT=gshost
```

With the environment fallback, an agent listed in `HV_INTEGRATION_AGENT` that
does not exist yet is created by `POST /api/integration/agent/ensure`. Once
saved in the UI, the UI settings are authoritative; removing a token disables
the integration instead of falling back to `.env`.

Configuration reference, operations, security notes and the changelog live in
[DOKUMENTACIO.md](DOKUMENTACIO.md).
