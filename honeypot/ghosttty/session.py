"""Per-connection session state and the interactive shell loop.

A :class:`Session` owns a fresh :class:`VirtualFS` (so logout == reset), the
emulated environment, and the terminal I/O helpers the commands use. It is the
``ctx`` passed to every command.
"""
from __future__ import annotations

import asyncio
import hashlib
import itertools
import re
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import asyncssh

from . import interp, lineedit, sysmetrics
from .config import config
from .filesystem import VirtualFS, dir_node
from .fsdata import build_root
from .logging_utils import event_log

_pid_counter = itertools.count(1420)
_UPTIME_OFFSET = 15 * 86400 + 3 * 3600  # ~15 days

# IOC patterns pulled out of an uploaded payload (never the payload itself).
_URL_RE = re.compile(r'(?:https?|ftp|tftp)://[^\s"\'|;)&`<>\\]{3,400}')
_IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b')
# Monero address: starts 4 (standard) or 8 (sub/integrated), base58 body. The
# base58 alphabet excludes 0/O/I/l/+/=, so this won't match base64 blobs.
_XMR_RE = re.compile(r'\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{92,104}\b')


def _is_scp_sink(cmd: str) -> bool:
    """True for an inbound `scp -t <path>` (a file being pushed to us)."""
    try:
        toks = cmd.split()
    except Exception:
        return False
    if not toks:
        return False
    base = toks[0].rsplit("/", 1)[-1]
    if base != "scp":
        return False
    return any(t.startswith("-") and "t" in t for t in toks[1:])


def _default_groups(username):
    if username == "root":
        return [(0, "root")]
    return [(1000, username), (4, "adm"), (24, "cdrom"), (27, "sudo"),
            (30, "dip"), (46, "plugdev"), (100, "users")]


class Session:
    def __init__(self, process, info):
        self.process = process
        self.channel = process.channel
        self.info = info
        self.session_id = info.get("session_id", "unknown")
        self.src_ip = info.get("src_ip", "?")
        self.src_port = info.get("src_port", 0)
        self.username = info.get("username") or "root"

        # terminal
        try:
            size = process.get_terminal_size()
            self.term_width = size[0] or 80
            self.term_height = size[1] or 24
        except Exception:
            self.term_width, self.term_height = 80, 24
        self.term_type = (process.get_terminal_type() or "xterm-256color")
        self.has_pty = bool(self.term_type) and process.command is None and process.subsystem is None

        # runtime state
        self.fs = VirtualFS(build_root())
        self.hostname = config.hostname
        self.history = []
        self.aliases = {
            "ls": "ls --color=auto", "ll": "ls -alF", "la": "ls -A", "l": "ls -CF",
            "grep": "grep --color=auto", "egrep": "egrep --color=auto",
            "fgrep": "fgrep --color=auto",
        }
        self.last_code = 0
        self.shell_pid = next(_pid_counter)
        self._keys = None          # lineedit.KeyReader (interactive PTY only)
        self._key_queue = None     # asyncio.Queue fed by the key pump
        self._running = None       # currently executing command task (Ctrl-C target)
        self._trap_interrupt = False  # full-screen program (vi) wants Ctrl-C itself
        self.login_time = time.time()
        self.boot_time = time.time() - _UPTIME_OFFSET
        # Per-session system metrics: stable within a session, varied between
        # sessions, and consistent across every tool that reports them.
        self._metric_seed = int(self.boot_time)
        self.load_avg = sysmetrics.load_average(self._metric_seed)
        self.mem = sysmetrics.mem_usage(config.mem_total_kb, self._metric_seed)
        self._patch_proc_metrics()
        self.sudo_authenticated = False
        self.crontab_data = ""
        self.identity_stack = []
        self.output_is_terminal = self.has_pty
        # shell-interpreter state
        self.functions = {}        # user-defined shell functions (name -> AST)
        self.positional = []       # $1, $2, ... for functions / sh -c
        self._locals = {}          # current function's `local` var backups
        self._capture = None       # stdout-capture buffer for $(...)/pipes
        self._capture_err = None   # stderr-capture buffer (compound redirects only)

        # identity + environment
        self.env = {}
        self.set_identity(self.username)
        self.cwd = self.home
        self._init_env()
        self._ensure_home()

    # -- identity ---------------------------------------------------------
    def set_identity(self, username):
        self.username = username
        if username == "root":
            self.uid, self.gid, self.home, self.is_root = 0, 0, "/root", True
        else:
            self.uid, self.gid = 1000, 1000
            self.home, self.is_root = f"/home/{username}", False
        self.groups = _default_groups(username)
        self.env["HOME"] = self.home
        self.env["USER"] = username
        self.env["LOGNAME"] = username

    def snapshot_identity(self):
        return {"username": self.username, "uid": self.uid, "gid": self.gid,
                "home": self.home, "groups": list(self.groups), "is_root": self.is_root,
                "cwd": self.cwd, "sudo": self.sudo_authenticated}

    def restore_identity(self, s):
        self.username, self.uid, self.gid = s["username"], s["uid"], s["gid"]
        self.home, self.groups, self.is_root = s["home"], s["groups"], s["is_root"]
        self.cwd, self.sudo_authenticated = s["cwd"], s["sudo"]
        self.env["HOME"] = self.home
        self.env["USER"] = self.username
        self.env["LOGNAME"] = self.username

    def push_identity(self, target):
        self.identity_stack.append(self.snapshot_identity())
        self.set_identity(target)
        self._ensure_home()

    def pop_identity(self):
        if not self.identity_stack:
            return False
        self.restore_identity(self.identity_stack.pop())
        return True

    def _init_env(self):
        self.env.update({
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/snap/bin",
            "SHELL": "/bin/bash",
            "TERM": self.term_type,
            "LANG": "C.UTF-8",
            "PWD": self.home,
            "HOSTNAME": self.hostname,
            "MAIL": f"/var/mail/{self.username}",
            "SHLVL": "1",
            "LS_COLORS": "rs=0:di=01;34:ln=01;36:ex=01;32:*.tar=01;31:",
            "XDG_RUNTIME_DIR": f"/run/user/{self.uid}",
            "XDG_SESSION_TYPE": "tty",
            "SSH_CLIENT": f"{self.src_ip} {self.src_port} 22",
            "SSH_CONNECTION": f"{self.src_ip} {self.src_port} {config.eth_ip} 22",
            "SSH_TTY": "/dev/pts/0",
            "_": "/usr/bin/env",
        })

    def _ensure_home(self):
        """Create the user's home directory from /etc/skel if missing."""
        if self.fs.exists(self.home, "/"):
            return
        skel = self.fs.stat("/etc/skel", "/")
        parent = "/home"
        if not self.fs.exists(parent, "/"):
            self.fs.mkdir(parent, "/", mtime=self.now())
        import copy
        node = copy.deepcopy(skel.node) if skel else dir_node()
        node["uid"] = self.uid
        node["gid"] = self.gid
        node["mode"] = 0o755
        for child in node.get("children", {}).values():  # dotfiles owned by user
            child["uid"] = self.uid
            child["gid"] = self.gid
        # A real account that's used over SSH has a ~/.ssh, so give the home one
        # too -- this lets the common `chattr -ia .ssh` persistence prelude
        # succeed instead of erroring, so the bot's key-implant chain runs clean.
        node["children"].setdefault(
            ".ssh", dir_node(mode=0o700, uid=self.uid, gid=self.gid, mtime=self.now()))
        home_parent = self.fs.stat(parent, "/").node
        home_parent["children"][self.username] = node

    def _patch_proc_metrics(self):
        """Rewrite /proc/uptime and /proc/loadavg to match this session's
        boot time and load average, so `cat /proc/uptime` agrees with the
        `uptime` command and figures aren't identical on every instance."""
        secs = _UPTIME_OFFSET
        # Idle time is summed across all logical CPUs, so on a big, mostly-idle
        # box it's far larger than wall-clock uptime.
        idle = secs * max(1, config.cpu_cores) * 0.985
        try:
            up = self.fs.stat("/proc/uptime", "/")
            if up is not None:
                up.node["content"] = f"{secs:.2f} {idle:.2f}\n"
                up.node["size"] = None
            la = self.fs.stat("/proc/loadavg", "/")
            if la is not None:
                l1, l5, l15 = self.load_avg
                la.node["content"] = (
                    f"{l1:.2f} {l5:.2f} {l15:.2f} 1/1843 {self.shell_pid + 61}\n")
                la.node["size"] = None
            mi = self.fs.stat("/proc/meminfo", "/")
            if mi is not None:
                mi.node["content"] = sysmetrics.meminfo_text(self.mem)
                mi.node["size"] = None
        except Exception:
            pass

    # -- terminal I/O -----------------------------------------------------
    def now(self):
        return time.time()

    def term_write(self, text, record=True):
        if not text:
            return
        # During command substitution $(...) stdout is captured, not shown.
        if self._capture is not None:
            self._capture.append(text)
            return
        data = text.replace("\r\n", "\n").replace("\n", "\r\n")
        try:
            self.process.stdout.write(data)
        except (BrokenPipeError, ConnectionError, OSError):
            pass
        if record:
            event_log.transcript(self.session_id, text.replace("\r\n", "\n"))

    @contextmanager
    def capturing(self, buf):
        """Redirect stdout (term_write) into ``buf`` for the duration.

        stderr (write_err) is intentionally left going to the terminal, matching
        how ``$(...)`` captures stdout only.
        """
        prev = self._capture
        self._capture = buf
        try:
            yield
        finally:
            self._capture = prev

    @contextmanager
    def capture_streams(self, out_buf, err_buf):
        """Capture both stdout and stderr (for redirecting a compound command)."""
        p1, p2 = self._capture, self._capture_err
        self._capture, self._capture_err = out_buf, err_buf
        try:
            yield
        finally:
            self._capture, self._capture_err = p1, p2

    def write_err(self, text, record=True):
        # stderr is NOT captured by $(...) or a pipe (only stdout is). It IS
        # captured for a redirected compound (`{ ...; } 2>file`), which sets
        # _capture_err. Otherwise it reaches the real terminal.
        if not text:
            return
        if self._capture_err is not None:
            self._capture_err.append(text)
            return
        data = text.replace("\r\n", "\n").replace("\n", "\r\n")
        stream = self.process.stdout if self.has_pty else self.process.stderr
        try:
            stream.write(data)
        except (BrokenPipeError, ConnectionError, OSError):
            pass
        if record:
            event_log.transcript(self.session_id, text.replace("\r\n", "\n"))

    async def read_line(self, prompt=None, echo=True):
        # Interactive PTY: use our raw line editor (asyncssh's is disabled), so
        # this works for `read`, sudo/passwd prompts, etc. mid-session.
        if self.has_pty:
            res = await lineedit.edit_line(self, self._get_key, prompt or "",
                                           echo=echo, history=None, complete=False)
            if res is lineedit.EOF:
                return None
            if res is lineedit.INTERRUPT:
                return ""
            return res
        # Non-PTY (piped stdin / exec): read a line the simple way.
        if prompt is not None:
            self.term_write(prompt, record=False)
        try:
            while True:
                try:
                    line = await self.process.stdin.readline()
                    break
                except asyncssh.TerminalSizeChanged:
                    self._update_size()
                    continue
        except (asyncssh.BreakReceived, asyncssh.SignalReceived):
            return ""
        except (asyncssh.ProtocolError, EOFError, ConnectionError, OSError):
            return None
        if line == "":
            return None
        return line.rstrip("\n").rstrip("\r")

    async def read_secret(self, prompt):
        return await self.read_line(prompt=prompt, echo=False) or ""

    def _update_size(self):
        try:
            size = self.process.get_terminal_size()
            self.term_width = size[0] or self.term_width
            self.term_height = size[1] or self.term_height
        except Exception:
            pass

    # -- prompt / motd ----------------------------------------------------
    def _cwd_display(self):
        if self.cwd == self.home:
            return "~"
        if self.cwd.startswith(self.home + "/"):
            return "~" + self.cwd[len(self.home):]
        return self.cwd

    def prompt(self):
        disp = self._cwd_display()
        title = f"\x1b]0;{self.username}@{self.hostname}: {disp}\x07"
        if self.is_root:
            return f"{title}{self.username}@{self.hostname}:{disp}# "
        return (f"{title}\x1b[01;32m{self.username}@{self.hostname}\x1b[00m:"
                f"\x1b[01;34m{disp}\x1b[00m$ ")

    def prompt_plain(self):
        disp = self._cwd_display()
        sym = "#" if self.is_root else "$"
        return f"{self.username}@{self.hostname}:{disp}{sym} "

    def motd(self):
        now = datetime.fromtimestamp(self.now(), tz=timezone.utc)
        last = now - timedelta(days=1, hours=2, minutes=13)
        load = f"{self.load_avg[0]:.2f}"
        mem_pct = round(self.mem["used"] * 100 / self.mem["total"]) if self.mem["total"] else 0
        return (
            f"Welcome to {config.os_pretty} (GNU/Linux {config.kernel} {config.arch})\r\n\r\n"
            " * Documentation:  https://help.ubuntu.com\r\n"
            " * Management:     https://landscape.canonical.com\r\n"
            " * Support:        https://ubuntu.com/advantage\r\n\r\n"
            f"  System information as of {now.strftime('%a %b %e %H:%M:%S UTC %Y')}\r\n\r\n"
            f"  System load:  {load}              Processes:             431\r\n"
            f"  Usage of /:   12.7% of 1.75TB   Users logged in:       1\r\n"
            f"  Memory usage: {mem_pct}%                IPv4 address for eth0: {config.eth_ip}\r\n"
            "  Swap usage:   0%\r\n\r\n"
            "0 updates can be applied immediately.\r\n\r\n"
            f"Last login: {last.strftime('%a %b %e %H:%M:%S %Y')} from 10.0.0.9\r\n"
        )

    # -- main loop --------------------------------------------------------
    async def run(self):
        event_log.event("session_shell", session_id=self.session_id, src_ip=self.src_ip,
                        username=self.username, term=self.term_type,
                        cols=self.term_width, rows=self.term_height,
                        pty=self.has_pty, command=self.process.command)
        try:
            if self.process.command is not None:
                # Non-interactive: `ssh host "cmd"` (how most bots run recon).
                # Log the command exactly like an interactive one so it shows up
                # in the dashboard timeline and transcript, not just the output.
                cmd = self.process.command
                self.history.append(cmd)
                event_log.transcript(self.session_id, self.prompt_plain() + cmd + "\n")
                event_log.event("command", session_id=self.session_id, src_ip=self.src_ip,
                                username=self.username, cwd=self.cwd, command=cmd, exec=True)
                # An inbound `scp -t <path>` is a file being pushed to us (this is
                # how droppers like Diicot deliver their payload). Read the upload
                # stream to pull out embedded links/IOCs, then DISCARD it -- the
                # bytes are never written to the vfs or disk.
                if _is_scp_sink(cmd):
                    try:
                        await self._scp_sink(cmd)
                    except Exception as exc:
                        event_log.event("shell_error", session_id=self.session_id,
                                        command=cmd, error=repr(exc))
                    return
                try:
                    await interp.execute(self, cmd)
                except Exception as exc:
                    event_log.event("shell_error", session_id=self.session_id,
                                    command=cmd, error=repr(exc))
                return
            self.term_write(self.motd())
            if self.has_pty:
                await self._loop_interactive()
            else:
                await self._loop_readline()
        finally:
            event_log.event("session_end", session_id=self.session_id, src_ip=self.src_ip,
                            username=self.username, commands=len(self.history))

    async def _run_source(self, source) -> bool:
        """Log and execute one complete command line. Returns True to log out."""
        source = source.replace("\x00", "")
        if not source.strip():
            return False
        event_log.transcript(self.session_id, self.prompt_plain() + source + "\n")
        self.history.append(source)
        event_log.event("command", session_id=self.session_id, src_ip=self.src_ip,
                        username=self.username, cwd=self.cwd, command=source)
        try:
            if self.has_pty:
                # Run as a task so the key pump can cancel it on Ctrl-C.
                task = asyncio.ensure_future(interp.execute(self, source))
                self._running = task
                try:
                    exit_shell = await task
                except asyncio.CancelledError:
                    self.term_write("^C\r\n", record=False)
                    event_log.event("command_interrupt", session_id=self.session_id,
                                    src_ip=self.src_ip, command=source)
                    exit_shell = False
                finally:
                    self._running = None
            else:
                exit_shell = await interp.execute(self, source)
        except Exception as exc:  # keep the session alive on any bug
            event_log.event("shell_error", session_id=self.session_id,
                            command=source, error=repr(exc))
            exit_shell = False
        if exit_shell and not self.pop_identity():
            return True
        return False

    async def _key_pump(self):
        """Single owner of the raw input stream. Routes Ctrl-C to cancel the
        running command (if any); everything else goes to the key queue that the
        line editor consumes. This is what makes Ctrl-C interrupt a command."""
        try:
            while True:
                key = await self._keys.read_key()
                if key[0] == lineedit.K_EOF:
                    await self._key_queue.put(key)
                    break
                if key[0] == lineedit.K_CC and self._running is not None \
                        and not self._running.done() and not self._trap_interrupt:
                    self._running.cancel()
                    continue
                await self._key_queue.put(key)
        except asyncio.CancelledError:
            raise
        except Exception:
            await self._key_queue.put((lineedit.K_EOF, ""))

    async def _get_key(self):
        return await self._key_queue.get()

    async def _scp_sink(self, cmd):
        """Speak just enough of the SCP protocol to receive a pushed file, pull
        any URLs / IPs / wallet strings out of it, log those, and throw the
        bytes away. Nothing is written to the vfs or disk -- the goal is to see
        the links a dropper carries, not to keep the malware."""
        out, inp = self.process.stdout, self.process.stdin
        toks = cmd.split()
        target = toks[-1].strip('"\'') if toks else ""
        urls, ips, wallets = set(), set(), set()
        hasher = hashlib.sha256()
        total_chars = total_bytes = size = 0
        fname = ""
        MAX = 12 * 1024 * 1024

        def scan(chunk):
            for u in _URL_RE.findall(chunk):
                urls.add(u.rstrip('.,);'))
            for ip in _IP_RE.findall(chunk):
                ips.add(ip)
            for w in _XMR_RE.findall(chunk):
                wallets.add(w)

        async def ack():
            try:
                out.write("\x00")
                await out.drain()
            except Exception:
                pass

        async def readline(timeout):
            chars = []
            while len(chars) < 1024:
                try:
                    c = await asyncio.wait_for(inp.read(1), timeout=timeout)
                except Exception:
                    return None
                if not c or c == "\n":
                    return "".join(chars)
                chars.append(c)
            return "".join(chars)

        try:
            await ack()                     # tell the client we're ready
            ctrl = await readline(8)        # C<mode> <size> <name>
            if ctrl and ctrl[0] in "CD":
                parts = ctrl[1:].split(" ", 2)
                if ctrl[0] == "C" and len(parts) == 3:
                    try:
                        size = int(parts[1])
                    except ValueError:
                        size = 0
                    fname = parts[2].strip()
                await ack()                 # ack the control line
                reads = 0
                while total_chars < MAX and reads < 600:
                    try:
                        chunk = await asyncio.wait_for(inp.read(65536), timeout=1.5)
                    except asyncio.TimeoutError:
                        break
                    except Exception:
                        break
                    if not chunk:
                        break
                    reads += 1
                    total_chars += len(chunk)
                    enc = chunk.encode("utf-8", "replace")
                    total_bytes += len(enc)
                    hasher.update(enc)
                    scan(chunk)
                    if size and total_chars >= size:   # whole ASCII file in
                        break
                await ack()                 # ack the file
        except Exception:
            pass
        finally:
            event_log.event("scp_upload", session_id=self.session_id, src_ip=self.src_ip,
                            username=self.username, target=target, filename=fname,
                            declared_size=size, bytes=total_bytes,
                            sha256=(hasher.hexdigest() if total_bytes else None),
                            urls=sorted(urls)[:50], ips=sorted(ips)[:50],
                            wallets=sorted(wallets)[:10], command=cmd)
            # Surface every link the dropper carries in the dashboard's existing
            # Downloads view so they're easy to spot and fetch later.
            for u in sorted(urls)[:50]:
                event_log.event("download_attempt", session_id=self.session_id,
                                src_ip=self.src_ip, username=self.username,
                                tool="scp-payload", url=u, save_as=fname, cwd=target)

    async def _loop_readline(self):
        """Line-at-a-time loop for non-PTY input (piped stdin from bots)."""
        buffer = ""
        while True:
            try:
                line = await asyncio.wait_for(self.read_line(), timeout=config.session_timeout)
            except asyncio.TimeoutError:
                break
            if line is None:
                break
            buffer = buffer + ("\n" if buffer else "") + line.replace("\x00", "")
            if len(buffer.encode("utf-8", "replace")) > config.max_input_bytes:
                buffer = ""
                continue
            try:
                if interp.needs_more(buffer):
                    continue
            except Exception:
                pass
            source, buffer = buffer, ""
            if await self._run_source(source):
                break

    async def _loop_interactive(self):
        """Raw line-editing loop for interactive PTY sessions: real Ctrl-C,
        history, cursor keys and full-screen program support."""
        self._keys = lineedit.KeyReader(self)
        self._key_queue = asyncio.Queue()
        self._running = None
        pump = asyncio.ensure_future(self._key_pump())
        try:
            await self._interactive_lines()
        finally:
            pump.cancel()
            try:
                await pump
            except (asyncio.CancelledError, Exception):
                pass

    async def _interactive_lines(self):
        buffer = ""
        while True:
            prompt = self.prompt() if not buffer else "> "
            try:
                result = await asyncio.wait_for(
                    lineedit.edit_line(self, self._get_key, prompt,
                                       history=self.history if not buffer else None),
                    timeout=config.session_timeout)
            except asyncio.TimeoutError:
                self.term_write("\r\ntimed out waiting for input: auto-logout\r\n", record=False)
                break
            if result is lineedit.EOF:
                if buffer:            # Ctrl-D mid-compound: abandon it
                    buffer = ""
                    continue
                self.term_write("logout\r\n", record=False)
                break
            if result is lineedit.INTERRUPT:   # Ctrl-C: drop the whole buffer
                buffer = ""
                continue
            buffer = buffer + ("\n" if buffer else "") + result
            if len(buffer.encode("utf-8", "replace")) > config.max_input_bytes:
                buffer = ""
                continue
            try:
                if interp.needs_more(buffer):
                    continue
            except Exception:
                pass
            source, buffer = buffer, ""
            if await self._run_source(source):
                break


async def handle_client(process):
    """asyncssh process_factory: build a Session and run it."""
    from .server import SESSIONS
    peer = process.get_extra_info("peername")
    key = tuple(peer) if peer else None
    info = SESSIONS.get(key, {})
    # Prefer the authenticated username if asyncssh exposes it.
    try:
        auth_user = process.get_extra_info("username")
        if auth_user:
            info = {**info, "username": auth_user}
    except Exception:
        pass
    session = Session(process, info)
    try:
        await session.run()
    except Exception as exc:
        event_log.event("session_crash", session_id=session.session_id, error=repr(exc))
    finally:
        try:
            process.exit(session.last_code)
        except Exception:
            pass
