"""Package management and service control (all simulated)."""
from __future__ import annotations

import asyncio

from ..config import config
from ..filesystem import file_node
from ..logging_utils import event_log
from .base import CommandResult, command, err, ok

_INSTALLED = [
    ("base-files", "12ubuntu4.6"), ("bash", "5.1-6ubuntu1.1"), ("coreutils", "8.32-4.1ubuntu1"),
    ("curl", "7.81.0-1ubuntu1.16"), ("dpkg", "1.21.1ubuntu2.3"), ("grep", "3.7-1build1"),
    ("gzip", "1.10-4ubuntu4.1"), ("libc6", "2.35-0ubuntu3.7"), ("openssh-server", "1:8.9p1-3ubuntu0.10"),
    ("openssl", "3.0.2-0ubuntu1.15"), ("python3", "3.10.6-1~22.04"), ("sudo", "1.9.9-1ubuntu2.4"),
    ("tar", "1.34+dfsg-1ubuntu0.1.22.04.2"), ("vim-common", "2:8.2.3995-1ubuntu2.15"),
    ("wget", "1.21.2-2ubuntu1.1"),
]


def _need_root(ctx, tool):
    return err(f"E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n"
               f"E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n", 100) \
        if not ctx.is_root else None


@command("apt", "apt-get")
async def apt(ctx, args, stdin):
    sub = next((a for a in args if not a.startswith("-")), None)
    rest = [a for a in args if not a.startswith("-") and a != sub]
    if sub in ("update",):
        guard = _need_root(ctx, "apt")
        if guard:
            return guard
        ctx.term_write(
            f"Hit:1 http://archive.ubuntu.com/ubuntu {config.os_codename} InRelease\r\n"
            f"Hit:2 http://archive.ubuntu.com/ubuntu {config.os_codename}-updates InRelease\r\n"
            f"Hit:3 http://security.ubuntu.com/ubuntu {config.os_codename}-security InRelease\r\n")
        await asyncio.sleep(0.4)
        ctx.term_write("Reading package lists... Done\r\n")
        return ok("Building dependency tree... Done\nReading state information... Done\n"
                  "All packages are up to date.\n")
    if sub in ("upgrade", "dist-upgrade", "full-upgrade"):
        guard = _need_root(ctx, "apt")
        if guard:
            return guard
        return ok("Reading package lists... Done\nBuilding dependency tree... Done\n"
                  "Reading state information... Done\n"
                  "Calculating upgrade... Done\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
    if sub in ("install",):
        guard = _need_root(ctx, "apt")
        if guard:
            return guard
        pkgs = [p for p in rest if p != "install"]
        event_log.event("package_install", session_id=ctx.session_id, src_ip=ctx.src_ip,
                        packages=pkgs, username=ctx.username)
        if not pkgs:
            return err("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
        ctx.term_write("Reading package lists... Done\r\nBuilding dependency tree... Done\r\n"
                       "Reading state information... Done\r\n")
        await asyncio.sleep(0.3)
        lines = []
        for p in pkgs:
            # Register the name so `which`/`ls /usr/bin` look consistent.
            ctx.fs.root["children"]["usr"]["children"]["bin"]["children"].setdefault(
                p, file_node("", mode=0o755, mtime=ctx.now(), size=24000))
            lines.append(f"Setting up {p} (1.0-1ubuntu1) ...")
        ctx.term_write(f"The following NEW packages will be installed:\r\n  {' '.join(pkgs)}\r\n"
                       f"0 upgraded, {len(pkgs)} newly installed, 0 to remove and 0 not upgraded.\r\n"
                       f"Need to get 0 B/{len(pkgs)*212} kB of archives.\r\n"
                       f"After this operation, {len(pkgs)*1024} kB of additional disk space will be used.\r\n")
        await asyncio.sleep(0.4)
        return ok("Selecting previously unselected packages.\n" + "\n".join(lines) + "\n"
                  "Processing triggers for man-db (2.10.2-1) ...\n")
    if sub in ("remove", "purge", "autoremove"):
        guard = _need_root(ctx, "apt")
        if guard:
            return guard
        return ok("Reading package lists... Done\nBuilding dependency tree... Done\n"
                  "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
    if sub in ("list",):
        installed = "--installed" in args
        out = [f"{n}/now {v} amd64 [installed{',local' if False else ''}]" for n, v in _INSTALLED] if installed else \
              [f"{n}/{config.os_codename},now {v} amd64 [installed]" for n, v in _INSTALLED]
        return ok("Listing... Done\n" + "\n".join(out) + "\n")
    if sub in ("show", "policy"):
        pkg = rest[0] if rest else ""
        return ok(f"Package: {pkg}\nVersion: 1.0-1ubuntu1\nPriority: optional\n"
                  f"Section: universe/utils\nMaintainer: Ubuntu Developers\n"
                  f"Description: {pkg}\n")
    if sub in ("search",):
        return ok("Sorting... Done\nFull Text Search... Done\n")
    return err("E: Invalid operation " + (sub or "") + "\n", 100)


@command("apt-cache")
async def apt_cache(ctx, args, stdin):
    sub = next((a for a in args if not a.startswith("-")), None)
    rest = [a for a in args if a != sub and not a.startswith("-")]
    pkg = rest[0] if rest else ""
    if sub == "policy":
        return ok(f"{pkg}:\n  Installed: (none)\n  Candidate: 1.0-1ubuntu1\n  Version table:\n")
    if sub == "search":
        return ok("")
    if sub == "show":
        return ok(f"Package: {pkg}\nVersion: 1.0-1ubuntu1\nDescription: {pkg}\n")
    return ok("")


@command("dpkg")
async def dpkg(ctx, args, stdin):
    if "-l" in args or "--list" in args:
        header = ("Desired=Unknown/Install/Remove/Purge/Hold\n"
                  "| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n"
                  "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n"
                  "||/ Name                     Version                  Architecture Description\n"
                  "+++-========================-========================-============-=================================\n")
        rows = "\n".join(
            f"ii  {n:<24} {v:<24} amd64        {n} package" for n, v in _INSTALLED)
        return ok(header + rows + "\n")
    if "-L" in args:
        return ok("/.\n/usr\n/usr/bin\n")
    if "-s" in args or "--status" in args:
        pkg = next((a for a in args if not a.startswith("-")), "")
        return ok(f"Package: {pkg}\nStatus: install ok installed\nVersion: 1.0-1ubuntu1\n")
    if "-i" in args or "--install" in args:
        guard = _need_root(ctx, "dpkg")
        if guard:
            return err("dpkg: error: requested operation requires superuser privilege\n")
        f = next((a for a in args if a.endswith(".deb")), "package.deb")
        return ok(f"Selecting previously unselected package.\n(Reading database ...)\nUnpacking from {f} ...\n")
    return ok("")


@command("snap")
async def snap(ctx, args, stdin):
    if args and args[0] == "list":
        return ok(
            "Name              Version        Rev    Tracking       Publisher   Notes\n"
            "amazon-ssm-agent  3.2.2086.0     7628   latest/stable  aws✓        classic\n"
            "core18            20231027       2812   latest/stable  canonical✓  base\n"
            "core20            20231123       2015   latest/stable  canonical✓  base\n"
            "lxd               5.0.2-838e1b2  24322  5.0/stable/…   canonical✓  -\n"
            "snapd             2.61.1         20671  latest/stable  canonical✓  snapd\n")
    return ok("")


@command("systemctl")
async def systemctl(ctx, args, stdin):
    sub = args[0] if args else "status"
    unit = args[1] if len(args) > 1 else None
    active_units = {"ssh": "OpenBSD Secure Shell server", "cron": "Regular background program processing daemon",
                    "systemd-journald": "Journal Service", "systemd-resolved": "Network Name Resolution"}
    if sub == "status" and unit:
        name = unit.replace(".service", "")
        if name in active_units:
            return ok(
                f"● {name}.service - {active_units[name]}\n"
                f"     Loaded: loaded (/lib/systemd/system/{name}.service; enabled; vendor preset: enabled)\n"
                f"     Active: active (running) since Mon 2024-06-10 06:38:59 UTC; 2 days ago\n"
                f"   Main PID: 712 ({name})\n"
                f"      Tasks: 1 (limit: 2274)\n"
                f"     Memory: 5.2M\n"
                f"        CPU: 1.204s\n"
                f"     CGroup: /system.slice/{name}.service\n"
                f"             └─712 /usr/sbin/{name}\n")
        return CommandResult(out=f"Unit {name}.service could not be found.\n", code=4)
    if sub in ("start", "stop", "restart", "reload", "enable", "disable"):
        if not ctx.is_root:
            return err(f"Failed to {sub} {unit}.service: Interactive authentication required.\n", 1)
        return ok("")
    if sub == "is-active":
        name = (unit or "").replace(".service", "")
        return ok("active\n") if name in active_units else CommandResult(out="inactive\n", code=3)
    if sub in ("list-units", "list-unit-files") or not unit:
        return ok(
            "  UNIT                       LOAD   ACTIVE SUB     DESCRIPTION\n"
            "  cron.service               loaded active running Regular background program processing daemon\n"
            "  ssh.service                loaded active running OpenBSD Secure Shell server\n"
            "  systemd-journald.service   loaded active running Journal Service\n"
            "  systemd-resolved.service   loaded active running Network Name Resolution\n\n"
            "4 loaded units listed.\n")
    return ok("")


@command("service")
async def service(ctx, args, stdin):
    if args and args[0] == "--status-all":
        return ok(
            " [ + ]  cron\n [ - ]  dbus\n [ + ]  ssh\n [ + ]  systemd-journald\n [ + ]  systemd-resolved\n")
    if len(args) >= 2:
        name, action = args[0], args[1]
        if action == "status":
            return ok(f"● {name}.service - {name}\n     Active: active (running)\n")
        if not ctx.is_root:
            return err(f"Failed to {action} {name}.service: Interactive authentication required.\n", 1)
        return ok(f" * {action.capitalize()}ing {name}\n")
    return ok("")


@command("journalctl")
async def journalctl(ctx, args, stdin):
    if not ctx.is_root and ctx.username != "ubuntu":
        return err("Hint: You are currently not seeing messages from other users and the system.\n"
                   "      Users in groups 'adm', 'systemd-journal' can see all messages.\n"
                   "-- No entries --\n")
    return ok(
        "-- Logs begin at Mon 2024-06-10 06:38:57 UTC. --\n"
        f"Jun 10 06:38:59 {config.hostname} systemd[1]: Started OpenBSD Secure Shell server.\n"
        f"Jun 10 06:39:12 {config.hostname} sshd[1201]: Accepted password for ubuntu from 10.0.0.9 port 51244 ssh2\n")
