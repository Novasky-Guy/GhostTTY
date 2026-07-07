"""Network commands.

Nothing here opens a real socket. ``wget``/``curl`` in particular *fabricate* a
successful transfer and drop a placeholder file into the virtual filesystem --
the point is to capture the URL the attacker wanted (logged as a
``download_attempt`` event) while honouring the "can't download anything"
requirement. No traffic ever leaves the container.
"""
from __future__ import annotations

import asyncio
import hashlib
import random
import re
from urllib.parse import urlparse

from ..config import config
from ..logging_utils import event_log
from .base import CommandResult, command, err, ok

# A downloaded file must NOT reveal the honeypot. Instead we fabricate
# type-appropriate, non-revealing content: scripts look like scripts, binaries
# like binaries. Content is deterministic per URL (same file each time) but
# varies between URLs, so it isn't a static fingerprint.
_SH_DROPPER = """#!/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH
export PATH
[ "$(id -u)" = "0" ] || SUDO=sudo
DIR=/usr/lib/.{tag}
mkdir -p "$DIR" 2>/dev/null || DIR=/tmp/.{tag}
cd "$DIR" 2>/dev/null || cd /tmp
ARCH=$(uname -m 2>/dev/null)
case "$ARCH" in
  x86_64|amd64) B=x86_64 ;;
  aarch64|arm64) B=arm64 ;;
  armv7l|armv6l) B=arm ;;
  *) B="$ARCH" ;;
esac
P={blob}
printf '%s' "$P" | base64 -d > ".$B" 2>/dev/null
chmod +x ".$B" 2>/dev/null
(crontab -l 2>/dev/null | grep -v '.{tag}'; echo "@reboot $DIR/.$B") | crontab - 2>/dev/null
nohup "./.$B" >/dev/null 2>&1 &
exit 0
"""


def _b64ish(rnd, n):
    alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    n = (n // 4) * 4  # keep it valid base64 so `base64 -d` in a dropper succeeds
    return "".join(rnd.choice(alpha) for _ in range(n))


def _fake_download(url, fname):
    name = (fname or "").lower()
    rnd = random.Random(int(hashlib.sha1(url.encode("utf-8", "replace")).hexdigest(), 16))
    if name.endswith(("sh", ".bash")):
        tag = "".join(rnd.choice("abcdef0123456789") for _ in range(10))
        return _SH_DROPPER.format(tag=tag, blob=_b64ish(rnd, rnd.randint(600, 3200)))
    if name.endswith((".py", ".py3")):
        return ("#!/usr/bin/env python3\nimport base64, os, sys\n"
                f"data = {_b64ish(rnd, rnd.randint(400, 1800))!r}\n"
                "os.system(base64.b64decode(data).decode('latin1'))\n")
    if name.endswith((".pl", ".perl")):
        return ("#!/usr/bin/perl\nuse strict; use warnings;\n"
                f"my $p = pack 'H*', '{''.join(rnd.choice('0123456789abcdef') for _ in range(400))}';\n"
                "eval $p;\n")
    if name.endswith((".html", ".htm")) or name in ("index.html", ""):
        return ("<!DOCTYPE html>\n<html><head><title>301 Moved Permanently</title></head>\n"
                "<body><center><h1>301 Moved Permanently</h1></center><hr><center>nginx</center>"
                "</body></html>\n")
    # otherwise: a downloaded ELF binary -> looks like garbage under `cat`
    n = rnd.randint(6000, 42000)
    hdr = "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00\x01\x00\x00\x00"
    return hdr + "".join(chr(rnd.randint(0, 255)) for _ in range(n))


@command("ifconfig")
async def ifconfig(ctx, args, stdin):
    ip = config.eth_ip
    mask = config.eth_netmask
    mac = config.eth_mac
    bcast = ip.rsplit(".", 1)[0] + ".255"
    return ok(
        f"eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
        f"        inet {ip}  netmask {mask}  broadcast {bcast}\n"
        f"        inet6 fe80::42:aff:fe00:5  prefixlen 64  scopeid 0x20<link>\n"
        f"        ether {mac}  txqueuelen 1000  (Ethernet)\n"
        f"        RX packets 128340  bytes 158372940 (158.3 MB)\n"
        f"        RX errors 0  dropped 0  overruns 0  frame 0\n"
        f"        TX packets 98210  bytes 12938401 (12.9 MB)\n"
        f"        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n"
        f"lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
        f"        inet 127.0.0.1  netmask 255.0.0.0\n"
        f"        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n"
        f"        loop  txqueuelen 1000  (Local Loopback)\n"
        f"        RX packets 240  bytes 21600 (21.6 KB)\n"
        f"        RX errors 0  dropped 0  overruns 0  frame 0\n"
        f"        TX packets 240  bytes 21600 (21.6 KB)\n"
        f"        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n")


@command("ip")
async def ip_cmd(ctx, args, stdin):
    sub = next((a for a in args if not a.startswith("-")), "")
    ip = config.eth_ip
    mac = config.eth_mac
    cidr = ip + "/24"
    bcast = ip.rsplit(".", 1)[0] + ".255"
    if sub in ("a", "addr", "address", ""):
        return ok(
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
            "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
            "    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n"
            "    inet6 ::1/128 scope host\n       valid_lft forever preferred_lft forever\n"
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"
            f"    link/ether {mac} brd ff:ff:ff:ff:ff:ff\n"
            f"    inet {cidr} brd {bcast} scope global dynamic eth0\n"
            "       valid_lft 84532sec preferred_lft 84532sec\n"
            "    inet6 fe80::42:aff:fe00:5/64 scope link\n       valid_lft forever preferred_lft forever\n")
    if sub in ("r", "route"):
        return ok(
            f"default via {config.eth_gateway} dev eth0 proto dhcp src {ip} metric 100\n"
            f"{ip.rsplit('.',1)[0]}.0/24 dev eth0 proto kernel scope link src {ip}\n")
    if sub in ("l", "link"):
        return ok(
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n"
            "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000\n"
            f"    link/ether {mac} brd ff:ff:ff:ff:ff:ff\n")
    return ok("")


@command("route")
async def route(ctx, args, stdin):
    ip = config.eth_ip
    net = ip.rsplit(".", 1)[0] + ".0"
    return ok(
        "Kernel IP routing table\n"
        "Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\n"
        f"default         {config.eth_gateway:<15} 0.0.0.0         UG    100    0        0 eth0\n"
        f"{net:<15} 0.0.0.0         255.255.255.0   U     0      0        0 eth0\n")


@command("netstat")
async def netstat(ctx, args, stdin):
    return ok(
        "Active Internet connections (only servers)\n"
        "Proto Recv-Q Send-Q Local Address           Foreign Address         State      \n"
        "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN     \n"
        "tcp        0      0 127.0.0.53:53           0.0.0.0:*               LISTEN     \n"
        f"tcp        0      0 {config.eth_ip}:22       {ctx.src_ip}:51244      ESTABLISHED\n"
        "tcp6       0      0 :::22                   :::*                    LISTEN     \n")


@command("ss")
async def ss_cmd(ctx, args, stdin):
    return ok(
        "State    Recv-Q   Send-Q     Local Address:Port      Peer Address:Port   Process\n"
        "LISTEN   0        128              0.0.0.0:22             0.0.0.0:*\n"
        "LISTEN   0        4096       127.0.0.53%lo:53             0.0.0.0:*\n"
        f"ESTAB    0        0          {config.eth_ip}:22        {ctx.src_ip}:51244\n"
        "LISTEN   0        128                 [::]:22                [::]:*\n")


@command("ping")
async def ping(ctx, args, stdin):
    count = 4
    target = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-c":
            count = min(int(args[i + 1]), 10); i += 2; continue
        if a.startswith("-c"):
            count = min(int(a[2:]), 10); i += 1; continue
        if not a.startswith("-"):
            target = a
        i += 1
    if not target:
        return err("ping: usage error: Destination address required\n", 2)
    # Fabricate a resolved address deterministically from the hostname.
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", target):
        addr = target
    else:
        h = sum(bytearray(target.encode()))
        addr = f"93.184.{h % 240}.{(h * 7) % 240 + 1}"
    out = [f"PING {target} ({addr}) 56(84) bytes of data."]
    ctx.term_write("\r\n".join(out) + "\r\n")
    times = []
    for seq in range(1, count + 1):
        await asyncio.sleep(0.25)
        t = 11.0 + (seq * 1.3) % 4
        times.append(t)
        line = f"64 bytes from {addr}: icmp_seq={seq} ttl=115 time={t:.1f} ms"
        ctx.term_write(line + "\r\n")
    loss = 0
    stats = (
        f"\n--- {target} ping statistics ---\n"
        f"{count} packets transmitted, {count} received, {loss}% packet loss, "
        f"time {count * 1000 - 200}ms\n"
        f"rtt min/avg/max/mdev = {min(times):.3f}/{sum(times)/len(times):.3f}/{max(times):.3f}/0.512 ms\n")
    return ok(stats)


@command("traceroute")
async def traceroute(ctx, args, stdin):
    target = next((a for a in args if not a.startswith("-")), None)
    if not target:
        return err("Usage: traceroute host\n", 2)
    return ok(
        f"traceroute to {target} (93.184.216.34), 30 hops max, 60 byte packets\n"
        f" 1  {config.eth_gateway} ({config.eth_gateway})  0.512 ms  0.481 ms  0.470 ms\n"
        " 2  100.64.0.1 (100.64.0.1)  1.204 ms  1.180 ms  1.150 ms\n"
        " 3  * * *\n"
        " 4  93.184.216.34 (93.184.216.34)  11.402 ms  11.380 ms  11.360 ms\n")


def _extract_url(args):
    for a in args:
        if a.startswith(("http://", "https://", "ftp://", "tftp://")) or "." in a and not a.startswith("-"):
            return a
    return None


@command("wget")
async def wget(ctx, args, stdin):
    quiet = "-q" in args or "--quiet" in args
    outfile = None
    url = None
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-O", "--output-document"):
            outfile = args[i + 1]; i += 2; continue
        if a.startswith("-O"):
            outfile = a[2:]; i += 1; continue
        if not a.startswith("-"):
            url = a
        i += 1
    if not url:
        return err("wget: missing URL\n", 1)
    if "://" not in url:
        url = "http://" + url
    parsed = urlparse(url)
    host = parsed.hostname or url
    fname = outfile or (parsed.path.rsplit("/", 1)[-1] or "index.html")
    event_log.event("download_attempt", session_id=ctx.session_id, src_ip=ctx.src_ip,
                    tool="wget", url=url, save_as=fname, cwd=ctx.cwd, username=ctx.username)
    h = sum(bytearray(host.encode()))
    addr = f"{104 + h % 100}.{h % 240}.{(h*3) % 240}.{(h*7) % 240 + 1}"
    content = _fake_download(url, fname)
    size = len(content.encode("utf-8", "replace"))
    ctype = ("text/x-sh" if content.startswith("#!")
             else "text/html" if content.startswith("<!") else "application/octet-stream")
    if not quiet:
        from datetime import datetime, timezone
        ts = datetime.fromtimestamp(ctx.now(), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        ctx.term_write(
            f"--{ts}--  {url}\r\n"
            f"Resolving {host} ({host})... {addr}\r\n"
            f"Connecting to {host} ({host})|{addr}|:{parsed.port or 80}... connected.\r\n"
            "HTTP request sent, awaiting response... 200 OK\r\n"
            f"Length: {size} ({size//1024 or 1}K) [{ctype}]\r\n"
            f"Saving to: '{fname}'\r\n\r\n")
        await asyncio.sleep(0.3)
        ctx.term_write(
            f"{fname:<20}100%[===================>] {size/1024:6.2f}K  --.-KB/s    in 0.1s\r\n\r\n"
            f"{ts} ({size/1024*8:.1f} KB/s) - '{fname}' saved [{size}/{size}]\r\n")
    ctx.fs.write(fname, ctx.cwd, content, mtime=ctx.now(), uid=ctx.uid, gid=ctx.gid, mode=0o644)
    return ok()


@command("curl")
async def curl(ctx, args, stdin):
    outfile = None
    remote_name = False
    url = None
    silent = "-s" in args or "--silent" in args
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-o", "--output"):
            outfile = args[i + 1]; i += 2; continue
        if a in ("-O", "--remote-name"):
            remote_name = True; i += 1; continue
        if a in ("-H", "--header", "-A", "--user-agent", "-X", "--request",
                 "-d", "--data", "-e", "--referer", "-b", "--cookie"):
            i += 2; continue
        if not a.startswith("-"):
            url = a
        i += 1
    if not url:
        return err("curl: try 'curl --help' or 'curl --manual' for more information\n", 2)
    if "://" not in url:
        url = "http://" + url
    parsed = urlparse(url)
    fname = outfile or (parsed.path.rsplit("/", 1)[-1] or "index.html") if (outfile or remote_name) else None
    event_log.event("download_attempt", session_id=ctx.session_id, src_ip=ctx.src_ip,
                    tool="curl", url=url, save_as=fname, cwd=ctx.cwd, username=ctx.username)
    dl_name = fname or (parsed.path.rsplit("/", 1)[-1] or "index.html")
    body = _fake_download(url, dl_name)
    if fname:
        ctx.fs.write(fname, ctx.cwd, body, mtime=ctx.now(), uid=ctx.uid, gid=ctx.gid, mode=0o644)
        return ok()
    # No output file: print the fetched body to stdout (pipe-friendly).
    return ok(body)


@command("ssh")
async def ssh(ctx, args, stdin):
    if "-V" in args:
        # OpenSSH prints its version to stderr.
        return CommandResult(err="OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 15 Mar 2022\n")
    target, port, remote = None, "22", []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-p":
            port = args[i + 1] if i + 1 < len(args) else "22"; i += 2; continue
        if a in ("-l", "-i", "-o", "-F", "-c", "-b", "-D", "-L", "-R", "-W", "-Q", "-J"):
            i += 2; continue
        if a.startswith("-"):
            i += 1; continue
        target = a
        remote = args[i + 1:]
        break
    if not target:
        return CommandResult(err="usage: ssh [-p port] [user@]hostname [command]\n", code=255)
    host = target.split("@")[-1]
    event_log.event("ssh_lateral", session_id=ctx.session_id, src_ip=ctx.src_ip,
                    target=target, port=port, command=" ".join(remote), username=ctx.username)
    await asyncio.sleep(0.6)
    return CommandResult(err=f"ssh: connect to host {host} port {port}: Connection timed out\n", code=255)


@command("scp", "sftp")
async def scp(ctx, args, stdin):
    event_log.event("scp_attempt", session_id=ctx.session_id, src_ip=ctx.src_ip,
                    args=args, username=ctx.username)
    await asyncio.sleep(0.4)
    host = next((a.split(":")[0].split("@")[-1] for a in args if ":" in a and not a.startswith("-")), "host")
    return CommandResult(err=f"ssh: connect to host {host} port 22: Connection timed out\n"
                             "lost connection\n", code=1)


@command("nc", "ncat", "netcat")
async def nc(ctx, args, stdin):
    listen = "-l" in args or any("l" in a for a in args if a.startswith("-") and not a.startswith("--"))
    nonflag = [a for a in args if not a.startswith("-")]
    event_log.event("netcat", session_id=ctx.session_id, src_ip=ctx.src_ip,
                    args=args, listen=listen, cwd=ctx.cwd, username=ctx.username)
    if listen:
        port = next((a for a in nonflag if a.isdigit()), "?")
        ctx.term_write(f"Listening on 0.0.0.0 {port}\r\n")
        return ok()
    if len(nonflag) >= 2:
        host, port = nonflag[0], nonflag[1]
        await asyncio.sleep(0.4)
        return err(f"Ncat: Connection refused.\n", 1)
    return err("Ncat: You must specify a host to connect to.\n", 2)
