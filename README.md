# GhostTTY

An SSH honeypot that impersonates an Ubuntu 22.04 server.

GhostTTY gives whoever logs in a convincing shell - the OpenSSH banner, a login
MOTD, a colored prompt, a browsable filesystem and around 160 emulated commands -
but nothing they type is ever executed. Every command is answered from an
in-memory model of a fake machine. Connections, credentials, commands and
download URLs are written to a JSON log and shown in a web dashboard, and the
fake filesystem is thrown away the moment the attacker disconnects.

It runs as two containers: the honeypot (Python + asyncssh) and a read-only
dashboard (Flask). The honeypot code lives in `honeypot/ghosttty/` (`server.py`,
`session.py`, `shell.py`, `interp.py`, `fsdata.py`, and `commands/`); the
dashboard is `dashboard/app.py`.

![GhostTTY dashboard overview with a world map of attack origins](images/dashboard.png)

## Quick start

```bash
git clone <this repo> && cd GhostTTY
cp .env.example .env          # optional; the defaults are fine
docker compose up -d --build
```

- Honeypot: `ssh root@localhost -p 2222` (any password works by default)
- Dashboard: http://127.0.0.1:8080

```
$ ssh root@localhost -p 2222
root@ubuntu-2204:~# uname -a
Linux ubuntu-2204 5.15.0-113-generic #123-Ubuntu SMP ... x86_64 GNU/Linux
root@ubuntu-2204:~# wget http://example.com/x.sh   # logged, nothing downloaded
root@ubuntu-2204:~# exit                            # session discarded, box resets
```

![The emulated GhostTTY shell reporting a fake GPU compute node](images/shell.png)

*What an ssh client sees: `nproc`, `nvidia-smi` and `lspci` all agree, and none of the hardware exists.*

To pose as real SSH, map the honeypot to host port 22 (`"22:2222"` in
`docker-compose.yml`). Only do that on a machine whose real SSH already listens
somewhere else, or you'll lock yourself out.

## Containment

There's no real shell to escape from - the shell is emulated, so attacker input
never reaches a real process:

- Commands are parsed and answered in Python. There is no `subprocess`, `eval`,
  `os.system`, or host-filesystem access driven by input.
- `wget`, `curl`, `apt` and `git` are faked. They log the URL, print realistic
  output and save a placeholder; nothing is fetched, and the honeypot opens no
  outbound connections of its own.
- Each session gets its own copy of the fake filesystem. Writes stay in that copy
  and are discarded at logout, so nothing carries over between sessions.

The container is hardened as well: unprivileged user with no shell, read-only
root filesystem, all capabilities dropped, `no-new-privileges`, no Docker socket,
and CPU/memory/PID/session limits. A hypothetical break out of the emulator still
lands in a locked-down, shell-less Python process.

Containment was checked by reading the code and by attacking a running instance.
Path traversal stays inside the fake tree. SSH port forwarding, remote forwarding
and SFTP are refused and logged - a pivot attempt is useful signal. Dropped
binaries and `sh -c` never run. The dashboard escapes all attacker-supplied text,
so a hostile username or command can't execute in your browser. The interpreter
caps steps, recursion, loop iterations, output and wall-clock time, so fork
bombs, `while true` and runaway recursion abort the current line instead of
starving the host.

## Configuration

Everything is set through environment variables (see `.env.example`). The ones
you're most likely to change:

| Variable | Default | Purpose |
|---|---|---|
| `GHOSTTTY_HOSTNAME` | `ubuntu-2204` | Hostname in the prompt, `uname`, `/etc/hostname` |
| `GHOSTTTY_AUTH_MODE` | `accept_all` | `accept_all` logs and accepts any password; `userdb` accepts only listed pairs |
| `GHOSTTTY_USERDB` | `root:root,…` | Accepted `user:pass` pairs when `auth_mode=userdb` |
| `GHOSTTTY_SESSION_TIMEOUT` | `600` | Idle seconds before auto-logout |
| `DASHBOARD_USER` / `DASHBOARD_PASS` | empty | Require HTTP basic auth on the dashboard when both are set |

The emulated kernel version, architecture, OS release and `eth0` address are
configurable too - see `config.py`.

## Dashboard

The dashboard reads the log volume and nothing else. It shows an overview with a
world map of attack origins, connection/credential/command/download counts and
activity charts; a session list with replayable transcripts; a credentials view;
captured download URLs; and a page per source IP. It's read-only and bound to
`127.0.0.1`. Because it renders raw attacker-supplied text, keep it off the
public internet - reach it over an SSH tunnel or a reverse proxy, and set
`DASHBOARD_USER`/`DASHBOARD_PASS`.

![A captured session with credentials, command timeline and transcript replay](images/session.png)
![The credentials view ranking attempted usernames and passwords](images/credentials.png)


## Logs

`logs/events.jsonl` holds one JSON object per line. Types include `connect`,
`auth_attempt`, `command`, `download_attempt`, `tunnel_attempt`, `sudo_attempt`,
`session_end` and others.

```json
{"ts":"...","type":"auth_attempt","src_ip":"185.x.x.x","username":"root","password":"123456","success":true}
{"ts":"...","type":"download_attempt","tool":"wget","url":"http://185.x.x.x/mirai.sh"}
```

`logs/sessions/<id>.log` is a plain-text transcript of each session.

## Realism, and where it stops

The box looks like a stock Ubuntu 22.04 cloud image: OpenSSH version banner,
dynamic MOTD, a populated `/etc`, `/proc`, `/var/log` and `/home`, a realistic
`/etc/passwd` and `/proc/cpuinfo`, and root-only files like `/etc/shadow`. The
shell is a small interpreter, not a lookup table - it handles pipes, redirection,
`&&`/`||`, quoting and variable expansion, globbing, aliases,
`if`/`for`/`while`/`case`, functions, `sh -c`, command substitution, arithmetic
and multi-line input, so real attack scripts run instead of erroring line by
line.

By default it presents itself as a high-end GPU compute node: an AMD EPYC
9654 (96 cores), ~1 TB of RAM and 8x NVIDIA H100 80GB, reflected consistently
across `nvidia-smi`, `lscpu`, `/proc/cpuinfo`, `/proc/meminfo`, `lspci`, `free`,
`top`, `df` and friends. Load average, memory use and uptime are generated per
session so they aren't byte-for-byte identical on every instance, and every tool
that reports them agrees. The hardware profile is configurable in `config.py`.

It isn't perfect and doesn't pretend to be:

- The SSH transport is asyncssh, but its key-exchange, cipher, MAC and
  compression offers are reordered to match a stock OpenSSH 8.9p1. Two
  algorithms real OpenSSH offers (`sntrup761x25519`, the `umac-*` MACs) aren't
  implemented in asyncssh, so a fingerprinter comparing the full list can still
  spot the difference; automated scanners can't.
- `vi`/`vim` is a real full-screen modal editor (hjkl/word motions, insert,
  `dd`/`x`/`yy`/`p`, undo, `/`-search, `:w`/`:q`/`:wq`, `:s///`); `nano`/`emacs`
  are a simpler line editor.
- `python3 -c`, `perl -e` and similar log the payload but don't run it.
- With `accept_all`, any username is accepted and treated as UID 1000 (root aside).

Adding a command means dropping an `@command("name")` handler into a module under
`commands/`.

## Source IPs and egress

On a Linux Docker host the honeypot logs the attacker's real IP. On Docker
Desktop the userland proxy rewrites it to the bridge gateway, so everything looks
like it comes from one address; set `userland-proxy: false` or deploy on Linux to
keep real IPs.

Attackers can't download anything regardless of networking, because the shell
fakes every fetch. If you also want to stop the container itself from reaching the
internet - defense in depth against a bug in the honeypot process - add a host
firewall rule on Linux:

```bash
SUBNET=$(docker network inspect ghosttty_edge -f '{{(index .IPAM.Config 0).Subnet}}')
iptables -I DOCKER-USER -s "$SUBNET" ! -d "$SUBNET" -j DROP
```

Published ports keep working. Docker's `internal: true` network hard-blocks
egress but also breaks published ports and hides the client IP, so it isn't an
option for an internet-facing honeypot.

## Running without Docker

```bash
cd honeypot
python -m venv .venv && .venv/bin/pip install -r requirements.txt
GHOSTTTY_LOG_DIR=./logs GHOSTTTY_HOST_KEY=./keys/hostkey \
  GHOSTTTY_LISTEN_PORT=2222 .venv/bin/python -m ghosttty
```

The dashboard runs the same way from `dashboard/` with `python app.py`.

## Attribution

IP geolocation uses the [DB-IP Lite](https://db-ip.com) database (CC BY 4.0),
fetched when the dashboard image is built. The world map outline is from
[world.geo.json](https://github.com/johan/world.geo.json) (public domain), and
country coordinates come from a public-domain dataset.

## Legal

Run GhostTTY only on systems you own or are authorized to operate. It records
data - credentials, commands, IP addresses - sent by third parties. Handle those
logs in line with the laws and disclosure rules that apply to you.

## License

GPL-3.0. See [`LICENSE`](LICENSE).
