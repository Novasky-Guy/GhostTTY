"""Shell builtins, privilege commands, and misc utilities.

Interactive commands (sudo, su, passwd, editors, the python stub) talk to the
terminal through ``ctx`` helpers. They never execute anything on the host --
sudo/su just re-dispatch through the same emulator with an elevated identity,
and the "interpreters" only log what was typed.
"""
from __future__ import annotations

import asyncio
import base64 as _b64
import hashlib
import posixpath

from ..config import config
from ..logging_utils import event_log
from .base import CommandResult, command, err, ok

_PATH_DIRS = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]
_BUILTINS = {"cd", "pwd", "echo", "export", "set", "unset", "alias", "unalias",
             "history", "exit", "logout", "type", "source", ".", "umask", "jobs",
             "fg", "bg", "kill", "help", "true", "false", "read", "test", "["}


# ---------------------------------------------------------------------------
# lookup / environment
# ---------------------------------------------------------------------------
@command("which")
async def which(ctx, args, stdin):
    names = [a for a in args if not a.startswith("-")]
    out, found_all = [], True
    for name in names:
        hit = _lookup_path(ctx, name)
        if hit:
            out.append(hit)
        else:
            found_all = False
    return CommandResult(out="\n".join(out) + ("\n" if out else ""), code=0 if found_all else 1)


def _lookup_path(ctx, name):
    if "/" in name:
        return name if ctx.fs.is_file(name, ctx.cwd) else None
    for d in _PATH_DIRS:
        cand = posixpath.join(d, name)
        if ctx.fs.exists(cand, "/"):
            return cand
    return None


@command("whereis")
async def whereis(ctx, args, stdin):
    names = [a for a in args if not a.startswith("-")]
    out = []
    for name in names:
        locs = [posixpath.join(d, name) for d in _PATH_DIRS if ctx.fs.exists(posixpath.join(d, name), "/")]
        man = f"/usr/share/man/man1/{name}.1.gz"
        out.append(f"{name}: " + " ".join(locs + [man] if locs else []))
    return ok("\n".join(out) + "\n")


@command("type")
async def type_cmd(ctx, args, stdin):
    from .base import known
    out, code = [], 0
    for name in [a for a in args if not a.startswith("-")]:
        if name in ctx.aliases:
            out.append(f"{name} is aliased to `{ctx.aliases[name]}'")
        elif name in _BUILTINS:
            out.append(f"{name} is a shell builtin")
        else:
            hit = _lookup_path(ctx, name)
            if hit:
                out.append(f"{name} is {hit}")
            elif known(name):
                out.append(f"{name} is {posixpath.join('/usr/bin', name)}")
            else:
                out.append(f"{name}: not found")
                code = 1
    return CommandResult(out="\n".join(out) + ("\n" if out else ""), code=code)


@command("env", "printenv")
async def env_cmd(ctx, args, stdin):
    if args and not args[0].startswith("-"):
        # printenv VAR
        vals = [ctx.env.get(a, "") for a in args if a in ctx.env]
        return CommandResult(out="\n".join(vals) + ("\n" if vals else ""),
                             code=0 if any(a in ctx.env for a in args) else 1)
    return ok("".join(f"{k}={v}\n" for k, v in ctx.env.items()))


@command("export")
async def export(ctx, args, stdin):
    if not args:
        return ok("".join(f'declare -x {k}="{v}"\n' for k, v in sorted(ctx.env.items())))
    for a in args:
        if "=" in a:
            k, _, v = a.partition("=")
            ctx.env[k] = v
    return ok()


@command("set")
async def set_cmd(ctx, args, stdin):
    if args and args[0].startswith(("-", "+")):
        return ok()  # ignore shell option toggling
    return ok("".join(f"{k}={v}\n" for k, v in sorted(ctx.env.items())))


@command("unset")
async def unset(ctx, args, stdin):
    for a in args:
        ctx.env.pop(a, None)
    return ok()


@command("alias")
async def alias(ctx, args, stdin):
    if not args:
        return ok("".join(f"alias {k}='{v}'\n" for k, v in sorted(ctx.aliases.items())))
    out = []
    for a in args:
        if "=" in a:
            k, _, v = a.partition("=")
            ctx.aliases[k] = v.strip("'\"")
        else:
            if a in ctx.aliases:
                out.append(f"alias {a}='{ctx.aliases[a]}'")
            else:
                return err(f"bash: alias: {a}: not found\n", 1)
    return ok("\n".join(out) + ("\n" if out else ""))


@command("unalias")
async def unalias(ctx, args, stdin):
    for a in args:
        ctx.aliases.pop(a, None)
    return ok()


@command("history")
async def history(ctx, args, stdin):
    if "-c" in args:
        ctx.history.clear()
        return ok()
    lines = [f"{i:>5}  {cmd}" for i, cmd in enumerate(ctx.history, 1)]
    return ok("\n".join(lines) + ("\n" if lines else ""))


@command("clear", "reset")
async def clear(ctx, args, stdin):
    return ok("\x1b[H\x1b[2J\x1b[3J")


@command("exit", "logout")
async def exit_cmd(ctx, args, stdin):
    code = 0
    if args and args[0].lstrip("-").isdigit():
        code = int(args[0])
    return CommandResult(exit_shell=True, code=code)


@command("sleep")
async def sleep(ctx, args, stdin):
    if not args:
        return err("sleep: missing operand\n")
    try:
        val = args[0]
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}.get(val[-1], 1) if val[-1].isalpha() else 1
        secs = float(val.rstrip("smhd"))
        secs *= mult
    except ValueError:
        return err(f"sleep: invalid time interval '{args[0]}'\n")
    await asyncio.sleep(min(secs, 10))  # capped to avoid tying up the session
    return ok()


@command("true")
async def true_cmd(ctx, args, stdin):
    return CommandResult(code=0)


@command("false")
async def false_cmd(ctx, args, stdin):
    return CommandResult(code=1)


@command("kill", "pkill", "killall")
async def kill(ctx, args, stdin):
    pids = [a for a in args if a.lstrip("-").isdigit() and not a.startswith("-9") or a.isdigit()]
    for a in args:
        if a.isdigit() and a == "1":
            return err("kill: (1): Operation not permitted\n", 1)
    return ok()


# Command prefixes that just run the rest of the line -- bots lean on these
# (`nohup ./x &`, `setsid sh -c ...`, `timeout 60 wget ...`). Contained: they
# re-dispatch through the same interpreter, they don't spawn anything real.
@command("nohup")
async def nohup(ctx, args, stdin):
    from ..shell import run_line
    rest = [a for a in args if a != "--"]
    if not rest:
        return err("nohup: missing operand\n", 125)
    if ctx.output_is_terminal:
        ctx.write_err("nohup: ignoring input and appending output to 'nohup.out'\n")
    exit_shell = await run_line(ctx, " ".join(rest))
    return CommandResult(exit_shell=exit_shell)


@command("setsid")
async def setsid(ctx, args, stdin):
    from ..shell import run_line
    rest = [a for a in args if not a.startswith("-")]
    if not rest:
        return err("setsid: no command specified\n", 1)
    exit_shell = await run_line(ctx, " ".join(rest))
    return CommandResult(exit_shell=exit_shell)


@command("timeout")
async def timeout_cmd(ctx, args, stdin):
    from ..shell import run_line
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in ("-s", "--signal", "-k", "--kill-after") else 1
    if i < len(args):  # skip the DURATION operand
        i += 1
    rest = args[i:]
    if not rest:
        return err("timeout: missing command\n", 125)
    exit_shell = await run_line(ctx, " ".join(rest))
    return CommandResult(exit_shell=exit_shell)


# ---------------------------------------------------------------------------
# privilege
# ---------------------------------------------------------------------------
@command("sudo")
async def sudo(ctx, args, stdin):
    from ..shell import run_line
    # Parse sudo's own options, then treat the first non-option token (and
    # everything after it) as the command to run.
    user = "root"
    read_stdin_pw = False
    cmd_tokens = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-u", "--user"):
            user = args[i + 1] if i + 1 < len(args) else "root"
            i += 2
            continue
        if a == "-S":
            read_stdin_pw = True
            i += 1
            continue
        if a.startswith("-"):  # -i -s -n -H -E -k etc. -- consumed, no-op
            i += 1
            continue
        cmd_tokens = args[i:]
        break

    if not ctx.is_root and not ctx.sudo_authenticated:
        if read_stdin_pw:
            pw = (stdin or "").splitlines()[0] if stdin else ""
        elif ctx.output_is_terminal:
            pw = await ctx.read_secret(f"[sudo] password for {ctx.username}: ")
        else:
            pw = ""
        event_log.event("sudo_attempt", session_id=ctx.session_id, src_ip=ctx.src_ip,
                        username=ctx.username, target_user=user, password=pw,
                        command=" ".join(cmd_tokens))
        ctx.sudo_authenticated = True  # accept any password (max engagement)

    if not cmd_tokens:
        return ok()
    target_uid = 0 if user == "root" else 1000
    exit_shell = await run_line(ctx, " ".join(cmd_tokens), elevate_to=(target_uid, user))
    return CommandResult(exit_shell=exit_shell)


@command("su")
async def su(ctx, args, stdin):
    target = "root"
    login_shell = False
    for a in args:
        if a in ("-", "-l", "--login"):
            login_shell = True
        elif not a.startswith("-"):
            target = a
    if not ctx.is_root and ctx.output_is_terminal:
        pw = await ctx.read_secret("Password: ")
        event_log.event("su_attempt", session_id=ctx.session_id, src_ip=ctx.src_ip,
                        username=ctx.username, target_user=target, password=pw)
        # small realistic pause
        await asyncio.sleep(0.5)
    elif not ctx.is_root:
        return err("su: must be run from a terminal\n", 1)
    ctx.push_identity(target)
    if login_shell:
        ctx.cwd = ctx.home
        ctx.env["PWD"] = ctx.cwd
    return ok()


@command("passwd")
async def passwd(ctx, args, stdin):
    target = next((a for a in args if not a.startswith("-")), ctx.username)
    if not ctx.output_is_terminal:
        return err("passwd: Only root can specify a user name.\n" if not ctx.is_root else "", 1)
    if not ctx.is_root and target != ctx.username:
        return err("passwd: You may not view or modify password information for others.\n", 1)
    if not ctx.is_root:
        await ctx.read_secret("Current password: ")
    new1 = await ctx.read_secret("New password: ")
    new2 = await ctx.read_secret("Retype new password: ")
    event_log.event("passwd_change", session_id=ctx.session_id, src_ip=ctx.src_ip,
                    username=ctx.username, target_user=target, new_password=new1)
    if new1 != new2:
        return err("Sorry, passwords do not match.\npasswd: Authentication token manipulation error\n"
                   "passwd: password unchanged\n", 1)
    return ok("passwd: password updated successfully\n")


# ---------------------------------------------------------------------------
# file attributes
# ---------------------------------------------------------------------------
@command("chmod")
async def chmod(ctx, args, stdin):
    recursive = "-R" in args or "-r" in [a for a in args if a.startswith("-")]
    ops = [a for a in args if not a.startswith("-")]
    if len(ops) < 2:
        return err("chmod: missing operand\n")
    spec, targets = ops[0], ops[1:]
    for t in targets:
        st = ctx.fs.stat(t, ctx.cwd, follow=False)
        if st is None:
            return err(f"chmod: cannot access '{t}': No such file or directory\n")
        try:
            st.node["mode"] = _parse_mode(spec, st.node["mode"])
        except ValueError:
            return err(f"chmod: invalid mode: '{spec}'\n")
    return ok()


def _parse_mode(spec, current):
    if spec.isdigit():
        return int(spec, 8) & 0o7777
    mode = current
    for clause in spec.split(","):
        who = ""
        j = 0
        while j < len(clause) and clause[j] in "ugoa":
            who += clause[j]; j += 1
        if not who:
            who = "a"
        if j >= len(clause) or clause[j] not in "+-=":
            raise ValueError(spec)
        op = clause[j]; perms = clause[j + 1:]
        bits = 0
        base = {"r": 0o4, "w": 0o2, "x": 0o1}
        val = sum(base.get(p, 0) for p in perms)
        shift = {"u": 6, "g": 3, "o": 0}
        targets = "ugo" if "a" in who else who
        for w in targets:
            m = val << shift[w]
            if op == "+":
                mode |= m
            elif op == "-":
                mode &= ~m
            else:
                mode = (mode & ~(0o7 << shift[w])) | m
    return mode & 0o7777


@command("chown")
async def chown(ctx, args, stdin):
    ops = [a for a in args if not a.startswith("-")]
    if len(ops) < 2:
        return err("chown: missing operand\n")
    if not ctx.is_root:
        return err(f"chown: changing ownership of '{ops[1]}': Operation not permitted\n", 1)
    spec, targets = ops[0], ops[1:]
    user, _, group = spec.partition(":")
    uid = _name_to_uid(user)
    gid = _name_to_uid(group) if group else None
    for t in targets:
        st = ctx.fs.stat(t, ctx.cwd, follow=False)
        if st is None:
            return err(f"chown: cannot access '{t}': No such file or directory\n")
        if uid is not None:
            st.node["uid"] = uid
        if gid is not None:
            st.node["gid"] = gid
    return ok()


def _name_to_uid(name):
    if not name:
        return None
    if name.isdigit():
        return int(name)
    table = {"root": 0, "daemon": 1, "bin": 2, "www-data": 33, "ubuntu": 1000, "nobody": 65534}
    return table.get(name, 1000)


@command("chgrp")
async def chgrp(ctx, args, stdin):
    if not ctx.is_root:
        ops = [a for a in args if not a.startswith("-")]
        tgt = ops[1] if len(ops) > 1 else "?"
        return err(f"chgrp: changing group of '{tgt}': Operation not permitted\n", 1)
    return ok()


@command("chattr")
async def chattr(ctx, args, stdin):
    # Real Ubuntu has chattr (e2fsprogs). Attackers use `chattr -ia .ssh` to
    # strip immutable/append-only flags before implanting keys. Succeed on
    # existing files, error on missing -- exactly like the real tool.
    files = [a for a in args if a and a[0] not in "+-="]
    for f in files:
        if not ctx.fs.exists(f, ctx.cwd):
            return err(f"chattr: No such file or directory while trying to stat {f}\n", 1)
    return ok()


@command("lsattr")
async def lsattr(ctx, args, stdin):
    paths = [a for a in args if not a.startswith("-")] or ["."]
    out, errs = [], []
    for p in paths:
        st = ctx.fs.stat(p, ctx.cwd)
        if st is None:
            errs.append(f"lsattr: No such file or directory while trying to stat {p}")
            continue
        if st.is_dir:
            norm = ctx.fs.normalize(p, ctx.cwd)
            for name, _ in ctx.fs.listdir(norm, "/"):
                disp = name if p == "." else posixpath.join(p, name)
                out.append(f"--------------e------- {disp}")
        else:
            out.append(f"--------------e------- {p}")
    return CommandResult(out="\n".join(out) + ("\n" if out else ""),
                         err=("\n".join(errs) + "\n") if errs else "", code=1 if errs else 0)


@command("umask")
async def umask(ctx, args, stdin):
    if args and not args[0].startswith("-"):
        ctx.env["_UMASK"] = args[0]
        return ok()
    return ok(f"{ctx.env.get('_UMASK', '0022')}\n")


# ---------------------------------------------------------------------------
# hashing / encoding (real, but contained)
# ---------------------------------------------------------------------------
async def _sum(ctx, args, stdin, algo, label):
    files = [a for a in args if not a.startswith("-")]
    out, errs = [], []
    if not files:
        h = hashlib.new(algo, (stdin or "").encode("utf-8", "replace")).hexdigest()
        return ok(f"{h}  -\n")
    for f in files:
        try:
            data = ctx.fs.read(f, ctx.cwd).encode("utf-8", "replace")
        except Exception:
            errs.append(f"{label}: {f}: No such file or directory")
            continue
        out.append(f"{hashlib.new(algo, data).hexdigest()}  {f}")
    return CommandResult(out="\n".join(out) + ("\n" if out else ""),
                         err=("\n".join(errs) + "\n") if errs else "", code=1 if errs else 0)


@command("md5sum")
async def md5sum(ctx, args, stdin):
    return await _sum(ctx, args, stdin, "md5", "md5sum")


@command("sha1sum")
async def sha1sum(ctx, args, stdin):
    return await _sum(ctx, args, stdin, "sha1", "sha1sum")


@command("sha256sum")
async def sha256sum(ctx, args, stdin):
    return await _sum(ctx, args, stdin, "sha256", "sha256sum")


@command("base64")
async def base64_cmd(ctx, args, stdin):
    decode = "-d" in args or "--decode" in args
    files = [a for a in args if not a.startswith("-")]
    data = ctx.fs.read(files[0], ctx.cwd) if files else (stdin or "")
    try:
        if decode:
            return ok(_b64.b64decode(data.encode("utf-8", "replace")).decode("utf-8", "replace"))
        return ok(_b64.b64encode(data.encode("utf-8", "replace")).decode() + "\n")
    except Exception:
        return err("base64: invalid input\n", 1)


# ---------------------------------------------------------------------------
# getent / locale / tput / stty
# ---------------------------------------------------------------------------
@command("getent")
async def getent(ctx, args, stdin):
    if not args:
        return err("", 1)
    db = args[0]
    key = args[1] if len(args) > 1 else None
    src = {"passwd": "/etc/passwd", "group": "/etc/group", "shadow": "/etc/shadow"}.get(db)
    if src:
        try:
            content = ctx.fs.read(src, "/")
        except Exception:
            return CommandResult(code=2)
        if key:
            for line in content.splitlines():
                if line.split(":", 1)[0] == key:
                    return ok(line + "\n")
            return CommandResult(code=2)
        return ok(content)
    if db == "hosts":
        return ok(f"{config.eth_ip}       {config.hostname}\n")
    return CommandResult(code=1)


@command("locale")
async def locale(ctx, args, stdin):
    return ok("LANG=C.UTF-8\nLANGUAGE=\nLC_CTYPE=\"C.UTF-8\"\nLC_NUMERIC=\"C.UTF-8\"\n"
              "LC_TIME=\"C.UTF-8\"\nLC_ALL=\n")


@command("tput")
async def tput(ctx, args, stdin):
    if not args:
        return ok()
    a = args[0]
    if a == "cols":
        return ok(f"{ctx.term_width}\n")
    if a == "lines":
        return ok(f"{ctx.term_height}\n")
    if a == "clear":
        return ok("\x1b[H\x1b[2J")
    return ok()


@command("stty")
async def stty(ctx, args, stdin):
    if "size" in args:
        return ok(f"{ctx.term_height} {ctx.term_width}\n")
    if "-a" in args:
        return ok(f"speed 38400 baud; rows {ctx.term_height}; columns {ctx.term_width}; line = 0;\n")
    return ok()


@command("mount")
async def mount(ctx, args, stdin):
    if args and not all(a.startswith("-") for a in args):
        if not ctx.is_root:
            return err("mount: only root can do that\n", 1)
        return ok()
    return ok(
        "/dev/root on / type ext4 (rw,relatime,discard,errors=remount-ro)\n"
        "proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\n"
        "sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)\n"
        "tmpfs on /run type tmpfs (rw,nosuid,nodev,noexec,relatime,size=402588k,mode=755)\n"
        "tmpfs on /dev/shm type tmpfs (rw,nosuid,nodev,inode64)\n")


@command("crontab")
async def crontab(ctx, args, stdin):
    if "-l" in args:
        if ctx.crontab_data:
            return ok(ctx.crontab_data)
        return err(f"no crontab for {ctx.username}\n", 1)
    if "-r" in args:
        ctx.crontab_data = ""
        return ok()
    if "-e" in args:
        event_log.event("crontab_edit", session_id=ctx.session_id, src_ip=ctx.src_ip,
                        username=ctx.username)
        return await _editor(ctx, [], store="crontab")
    return ok()


# ---------------------------------------------------------------------------
# reboot / shutdown (drops the session, like the real thing)
# ---------------------------------------------------------------------------
@command("reboot", "shutdown", "poweroff", "halt")
async def reboot(ctx, args, stdin):
    if not ctx.is_root:
        return err("Failed to set wall message, ignoring: Interactive authentication required.\n"
                   "Failed to reboot system via logind: Interactive authentication required.\n"
                   "Failed to open initctl fifo: Permission denied\n"
                   "Failed to talk to init daemon.\n", 1)
    event_log.event("reboot", session_id=ctx.session_id, src_ip=ctx.src_ip, username=ctx.username)
    # As root, the box "goes down" and the connection dies.
    return CommandResult(exit_shell=True)


# ---------------------------------------------------------------------------
# interpreters / build tools -- stubs that never execute anything
# ---------------------------------------------------------------------------
@command("python", "python3", "python3.10")
async def python(ctx, args, stdin):
    if "--version" in args or "-V" in args:
        return ok("Python 3.10.12\n")
    code_idx = None
    for i, a in enumerate(args):
        if a == "-c":
            code_idx = i + 1
            break
    if code_idx is not None and code_idx < len(args):
        event_log.event("code_exec", session_id=ctx.session_id, src_ip=ctx.src_ip,
                        interpreter="python3", code=args[code_idx], username=ctx.username)
        return ok()  # contained: code is logged, never run
    scripts = [a for a in args if not a.startswith("-")]
    if scripts:
        event_log.event("script_run", session_id=ctx.session_id, src_ip=ctx.src_ip,
                        interpreter="python3", script=scripts[0], username=ctx.username)
        return ok()
    if not ctx.output_is_terminal:
        return ok()
    # Minimal interactive REPL: logs input, stays silent like real assignments.
    ctx.term_write("Python 3.10.12 (main, Nov 20 2023, 15:14:05) [GCC 11.4.0] on linux\r\n"
                   'Type "help", "copyright", "credits" or "license" for more information.\r\n')
    while True:
        line = await ctx.read_line(prompt=">>> ")
        if line is None:
            ctx.term_write("\r\n")
            break
        stripped = line.strip()
        event_log.event("code_exec", session_id=ctx.session_id, src_ip=ctx.src_ip,
                        interpreter="python3-repl", code=stripped, username=ctx.username)
        if stripped in ("exit()", "quit()", "exit", "quit"):
            break
    return ok()


@command("perl", "ruby", "php", "node", "nodejs")
async def perl(ctx, args, stdin):
    interp = "perl"
    if "-e" in args:
        idx = args.index("-e")
        if idx + 1 < len(args):
            event_log.event("code_exec", session_id=ctx.session_id, src_ip=ctx.src_ip,
                            interpreter=interp, code=args[idx + 1], username=ctx.username)
    return ok()


@command("gcc", "cc", "g++", "make", "cmake")
async def gcc(ctx, args, stdin):
    if "--version" in args:
        return ok("gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0\n"
                  "Copyright (C) 2021 Free Software Foundation, Inc.\n")
    return ok()


@command("git")
async def git(ctx, args, stdin):
    if "--version" in args:
        return ok("git version 2.34.1\n")
    sub = args[0] if args else ""
    if sub == "clone":
        url = next((a for a in args[1:] if not a.startswith("-")), "")
        event_log.event("git_clone", session_id=ctx.session_id, src_ip=ctx.src_ip,
                        url=url, username=ctx.username)
        return err(f"Cloning into '{posixpath.basename(url).replace('.git','')}'...\n"
                   f"fatal: could not read from remote repository.\n", 128)
    return err(f"git: '{sub}' is not a git command. See 'git --help'.\n", 1)


# ---------------------------------------------------------------------------
# editors (simplified, vi-style exit tokens)
# ---------------------------------------------------------------------------
@command("vi", "vim", "view", "vi.tiny", "nvim")
async def vim_cmd(ctx, args, stdin):
    files = [a for a in args if not a.startswith("-")]
    fname = files[0] if files else None
    if fname:
        event_log.event("editor", session_id=ctx.session_id, src_ip=ctx.src_ip,
                        file=fname, cwd=ctx.cwd, username=ctx.username, program="vim")
    # Full-screen only makes sense on an interactive terminal.
    if ctx.has_pty and getattr(ctx, "output_is_terminal", False):
        from .. import vieditor
        try:
            await vieditor.run_vi(ctx, fname, "vim")
        except Exception as exc:
            # Never let an editor bug kill the session; leave the alt screen.
            try:
                ctx.term_write("\x1b[?25h\x1b[?1049l", record=False)
            except Exception:
                pass
            event_log.event("editor_error", session_id=ctx.session_id,
                            file=fname, error=repr(exc))
        return ok()
    return await _editor(ctx, [fname] if fname else [])


@command("nano", "pico", "emacs", "ed")
async def editor(ctx, args, stdin):
    files = [a for a in args if not a.startswith("-")]
    fname = files[0] if files else None
    return await _editor(ctx, [fname] if fname else [])


async def _editor(ctx, args, store=None):
    fname = args[0] if args else None
    if fname:
        event_log.event("editor", session_id=ctx.session_id, src_ip=ctx.src_ip,
                        file=fname, cwd=ctx.cwd, username=ctx.username)
    if not ctx.output_is_terminal:
        return ok()
    existing = ""
    if store == "crontab":
        existing = ctx.crontab_data
    elif fname and ctx.fs.is_file(fname, ctx.cwd):
        try:
            existing = ctx.fs.read(fname, ctx.cwd)
        except Exception:
            existing = ""
    buf = existing.splitlines()
    ctx.term_write(
        "\x1b[2m[ simplified editor -- type your text; ':wq' saves, ':q!' quits ]\x1b[0m\r\n")
    for line in buf:
        ctx.term_write(line + "\r\n")
    while True:
        line = await ctx.read_line()
        if line is None:
            break
        s = line.rstrip("\n")
        if s in (":wq", ":x", "ZZ", ":wq!"):
            content = "\n".join(buf) + ("\n" if buf else "")
            if store == "crontab":
                ctx.crontab_data = content
            elif fname:
                try:
                    ctx.fs.write(fname, ctx.cwd, content, mtime=ctx.now(),
                                 uid=ctx.uid, gid=ctx.gid)
                except Exception:
                    pass
            break
        if s in (":q", ":q!"):
            break
        buf.append(s)
    return ok()


# ---------------------------------------------------------------------------
# help / man
# ---------------------------------------------------------------------------
@command("busybox")
async def busybox(ctx, args, stdin):
    from .base import get
    if not args or args[0] in ("--help", "-h"):
        return ok(
            "BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\n"
            "BusyBox is copyrighted by many authors between 1998-2015.\n\n"
            "Usage: busybox [function [arguments]...]\n\n"
            "Currently defined functions:\n"
            "\tarch, ash, base64, basename, cat, chattr, chgrp, chmod, chown, cp,\n"
            "\tcut, date, dd, df, dmesg, du, echo, egrep, env, false, fgrep, find,\n"
            "\tgrep, gunzip, gzip, head, hostname, id, kill, killall, ln, ls, mkdir,\n"
            "\tmore, mount, mv, netstat, nc, nslookup, ping, ps, pwd, rm, rmdir, sed,\n"
            "\tsh, sleep, sort, tail, tar, tftp, top, touch, tr, true, uname, uniq,\n"
            "\tuptime, wc, wget, which, whoami, xargs\n")
    applet = args[0]
    event_log.event("busybox", session_id=ctx.session_id, src_ip=ctx.src_ip,
                    applet=applet, args=args[1:], username=ctx.username)
    handler = get(applet)
    if handler and applet != "busybox":
        return await handler(ctx, args[1:], stdin)
    return err(f"{applet}: applet not found\n", 127)


def _dd_size(s):
    s = s.strip()
    units = {"c": 1, "w": 2, "b": 512, "kB": 1000, "K": 1024, "k": 1024,
             "MB": 1000000, "M": 1048576, "m": 1048576, "GB": 1000000000,
             "G": 1073741824, "g": 1073741824}
    for suf in ("kB", "MB", "GB", "c", "w", "b", "K", "k", "M", "m", "G", "g"):
        if s.endswith(suf):
            try:
                return int(s[:-len(suf)]) * units[suf]
            except ValueError:
                return 512
    try:
        return int(s)
    except ValueError:
        return 512


@command("dd")
async def dd(ctx, args, stdin):
    params = {}
    for a in args:
        if "=" in a:
            k, _, v = a.partition("=")
            params[k] = v
    bs = _dd_size(params.get("bs", "512"))
    count = int(params.get("count", "0") or 0)
    total = bs * count
    of = params.get("of")
    if of and of not in ("/dev/null", "/dev/stdout"):
        try:
            ctx.fs.write(of, ctx.cwd, "", mtime=ctx.now(), uid=ctx.uid, gid=ctx.gid, mode=0o644)
            st = ctx.fs.stat(of, ctx.cwd)   # fake the size without storing bytes
            if st:
                st.node["size"] = total
        except Exception:
            pass
    mb = total / 1048576
    secs = max(0.001, total / 1.1e9)   # ~1.1 GB/s
    rate = total / secs / 1e6 if secs else 0
    return CommandResult(err=(
        f"{count}+0 records in\n{count}+0 records out\n"
        f"{total} bytes ({mb:.0f} MB, {mb:.0f} MiB) copied, {secs:.4f} s, {rate:.0f} MB/s\n"))


@command("man")
async def man(ctx, args, stdin):
    names = [a for a in args if not a.startswith("-")]
    if not names:
        return err("What manual page do you want?\nFor example, try 'man man'.\n", 1)
    from .base import known
    name = names[0]
    if known(name) or _lookup_path(ctx, name):
        return ok(
            f"{name.upper()}(1)                    User Commands                   {name.upper()}(1)\n\n"
            f"NAME\n       {name} - {name} command\n\n"
            f"SYNOPSIS\n       {name} [OPTION]... [FILE]...\n\n"
            f"DESCRIPTION\n       Manual page for {name}.\n\n"
            "       This is a standard GNU/Linux utility.\n")
    return CommandResult(err=f"No manual entry for {name}\n", code=16)


@command("help")
async def help_cmd(ctx, args, stdin):
    return ok(
        "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\n"
        "These shell commands are defined internally.  Type `help' to see this list.\n\n"
        " cd [dir]            pwd            export [name[=value]]\n"
        " alias [name=value]  history        exit [n]\n"
        " kill [-s sigspec]   type [name]    umask [-p] [mode]\n")


@command("wall", "write", "mesg")
async def wall(ctx, args, stdin):
    return ok()


@command("sync")
async def sync(ctx, args, stdin):
    return ok()


@command("cal", "ncal")
async def cal(ctx, args, stdin):
    from datetime import datetime, timezone
    import calendar
    now = datetime.fromtimestamp(ctx.now(), tz=timezone.utc)
    return ok(calendar.month(now.year, now.month))
