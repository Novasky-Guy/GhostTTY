"""File, navigation and text-processing commands (coreutils-ish)."""
from __future__ import annotations

import posixpath
import re
from datetime import datetime, timezone

from ..filesystem import DIR, FILE, LINK, FSError, mode_string
from .base import CommandResult, command, err, ok

_UID_NAMES = {0: "root", 1: "daemon", 2: "bin", 33: "www-data", 34: "backup",
              104: "syslog", 1000: "ubuntu", 65534: "nobody"}
_GID_NAMES = {0: "root", 1: "daemon", 2: "bin", 4: "adm", 33: "www-data",
              34: "backup", 42: "shadow", 43: "utmp", 1000: "ubuntu", 65534: "nogroup"}

_C_RESET = "\x1b[0m"
_C_DIR = "\x1b[01;34m"
_C_LINK = "\x1b[01;36m"
_C_EXEC = "\x1b[01;32m"


def _uname(uid):
    return _UID_NAMES.get(uid, str(uid))


def _gname(gid):
    return _GID_NAMES.get(gid, str(gid))


def _fmt_time(mtime: float, now: float) -> str:
    dt = datetime.fromtimestamp(mtime, tz=timezone.utc)
    # Within ~6 months -> show time, else show year (GNU ls behaviour).
    if abs(now - mtime) < 15552000:
        return dt.strftime("%b %e %H:%M")
    return dt.strftime("%b %e  %Y")


def _colorize(name: str, node: dict) -> str:
    t = node["type"]
    if t == DIR:
        return f"{_C_DIR}{name}{_C_RESET}"
    if t == LINK:
        return f"{_C_LINK}{name}{_C_RESET}"
    if node["mode"] & 0o111:
        return f"{_C_EXEC}{name}{_C_RESET}"
    return name


@command("ls", "dir", "vdir")
async def ls(ctx, args, stdin):
    show_all = show_almost = long = human = one = classify = reverse = recursive = False
    color = "auto"
    paths = []
    for a in args:
        if a.startswith("--color"):
            color = a.split("=", 1)[1] if "=" in a else "always"
        elif a == "--all":
            show_all = True
        elif a.startswith("-") and len(a) > 1 and not a.startswith("--"):
            for c in a[1:]:
                if c == "a":
                    show_all = True
                elif c == "A":
                    show_almost = True
                elif c == "l":
                    long = True
                elif c == "h":
                    human = True
                elif c == "1":
                    one = True
                elif c == "F":
                    classify = True
                elif c == "r":
                    reverse = True
                elif c == "R":
                    recursive = True
        elif a.startswith("--"):
            continue
        else:
            paths.append(a)
    if not paths:
        paths = ["."]

    use_color = color == "always" or (color == "auto" and ctx.output_is_terminal)

    if recursive:
        expanded = []

        def collect(p):
            expanded.append(p)
            if ctx.fs.is_dir(p, ctx.cwd):
                for name, node in ctx.fs.listdir(ctx.fs.normalize(p, ctx.cwd), "/"):
                    if node["type"] == DIR and (show_all or show_almost or not name.startswith(".")):
                        collect(posixpath.join(p, name))

        for p in paths:
            if ctx.fs.is_dir(p, ctx.cwd):
                collect(p)
            else:
                expanded.append(p)
        paths = expanded

    blocks = []
    errors = []
    header_all = recursive or len(paths) > 1
    for p in paths:
        try:
            if not ctx.fs.exists(p, ctx.cwd):
                errors.append(f"ls: cannot access '{p}': No such file or directory")
                continue
            block = _ls_one(ctx, p, show_all, show_almost, long, human, one,
                            classify, reverse, use_color, header=header_all)
            blocks.append(block)
        except FSError as e:
            errors.append(f"ls: {e}")
    out = "\n".join(b for b in blocks if b) + ("\n" if blocks else "")
    return CommandResult(out=out, err=("\n".join(errors) + "\n") if errors else "",
                         code=1 if errors else 0)


def _ls_one(ctx, path, show_all, show_almost, long, human, one, classify,
            reverse, use_color, header):
    entries = ctx.fs.listdir(path, ctx.cwd)
    is_dir = ctx.fs.is_dir(path, ctx.cwd)
    lines = []
    prefix = f"{path}:\n" if header and is_dir else ""
    items = list(entries)
    if is_dir and (show_all or show_almost):
        norm = ctx.fs.normalize(path, ctx.cwd)
        self_node = ctx.fs.stat(norm, "/").node
        parent_node = ctx.fs.stat(posixpath.dirname(norm) or "/", "/").node
        dots = [(".", self_node), ("..", parent_node)]
        if show_all:
            items = dots + items
    if not (show_all or show_almost):
        items = [(n, nd) for n, nd in items if not n.startswith(".")]
    if reverse:
        items = list(reversed(items))

    # Resolve owner/group names, preferring the live session identity so a
    # user sees their own login name on files they own (uid/gid 1000).
    def un(uid):
        return ctx.username if uid == ctx.uid and not ctx.is_root else _uname(uid)

    def gn(gid):
        return ctx.username if ctx.groups and gid == ctx.groups[0][0] and not ctx.is_root else _gname(gid)

    if long:
        total = sum((nd.get("size") or (4096 if nd["type"] == DIR else
                    len((nd.get("content") or "").encode("utf-8", "replace")))) for _, nd in items) // 1024
        lines.append(f"total {max(total, 0)}")
        for name, nd in items:
            lines.append(_long_line(name, nd, ctx.now(), human, use_color, classify, un, gn))
        return prefix + "\n".join(lines)
    names = []
    for name, nd in items:
        disp = _colorize(name, nd) if use_color else name
        if classify:
            if nd["type"] == DIR:
                disp += "/"
            elif nd["type"] == LINK:
                disp += "@"
            elif nd["mode"] & 0o111:
                disp += "*"
        names.append(disp)
    if one or ctx.output_is_terminal is False:
        return prefix + "\n".join(names)
    return prefix + _columnate(names, ctx.term_width)


def _long_line(name, nd, now, human, use_color, classify, un=_uname, gn=_gname):
    size = nd.get("size")
    if size is None:
        if nd["type"] == DIR:
            size = 4096
        elif nd["type"] == LINK:
            size = len(nd["target"])
        else:
            content = nd.get("content", "")
            size = len(content.encode("utf-8", "replace")) if isinstance(content, str) else len(content)
    size_s = _human(size) if human else str(size)
    nlink = 2 if nd["type"] == DIR else 1
    disp = _colorize(name, nd) if use_color else name
    if nd["type"] == LINK:
        disp = f"{disp} -> {nd['target']}"
    elif classify:
        if nd["type"] == DIR:
            disp += "/"
        elif nd["mode"] & 0o111:
            disp += "*"
    return (f"{mode_string(nd)} {nlink:>2} {un(nd['uid']):<8} {gn(nd['gid']):<8} "
            f"{size_s:>6} {_fmt_time(nd['mtime'], now)} {disp}")


def _human(n: int) -> str:
    for unit in ("", "K", "M", "G", "T"):
        if n < 1024:
            return f"{n}{unit}" if unit == "" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}P"


def _columnate(names, width):
    if not names:
        return ""
    # Strip ANSI when measuring width.
    def vlen(s):
        return len(re.sub(r"\x1b\[[0-9;]*m", "", s))
    maxw = max(vlen(n) for n in names) + 2
    cols = max(1, width // maxw)
    rows = (len(names) + cols - 1) // cols
    out_lines = []
    for r in range(rows):
        row = []
        for c in range(cols):
            idx = c * rows + r
            if idx < len(names):
                cell = names[idx]
                pad = maxw - vlen(cell)
                row.append(cell + " " * pad)
        out_lines.append("".join(row).rstrip())
    return "\n".join(out_lines)


@command("cd")
async def cd(ctx, args, stdin):
    target = args[0] if args else ctx.home
    if target == "-":
        target = ctx.env.get("OLDPWD", ctx.cwd)
    norm = ctx.fs.normalize(target, ctx.cwd)
    if not ctx.fs.exists(norm, "/"):
        return err(f"-bash: cd: {target}: No such file or directory\n")
    if not ctx.fs.is_dir(norm, "/"):
        return err(f"-bash: cd: {target}: Not a directory\n")
    ctx.env["OLDPWD"] = ctx.cwd
    ctx.cwd = norm
    ctx.env["PWD"] = norm
    return ok()


@command("pwd")
async def pwd(ctx, args, stdin):
    return ok(ctx.cwd + "\n")


@command("echo")
async def echo(ctx, args, stdin):
    newline = True
    interpret = False
    while args and args[0] in ("-n", "-e", "-E", "-ne", "-en"):
        flag = args.pop(0)
        if "n" in flag:
            newline = False
        if "e" in flag:
            interpret = True
    text = " ".join(args)
    if interpret:
        text = (text.replace("\\n", "\n").replace("\\t", "\t")
                .replace("\\r", "\r").replace("\\\\", "\\"))
    return ok(text + ("\n" if newline else ""))


@command("cat")
async def cat(ctx, args, stdin):
    args = [a for a in args if not a.startswith("-") or a == "-"]
    if not args:
        return ok(stdin or "")
    out, errs, code = [], [], 0
    for p in args:
        if p == "-":
            out.append(stdin or "")
            continue
        # Enforce read permission on protected files (e.g. /etc/shadow).
        st = ctx.fs.stat(p, ctx.cwd)
        if st is None:
            errs.append(f"cat: {p}: No such file or directory")
            code = 1
            continue
        if st.is_dir:
            errs.append(f"cat: {p}: Is a directory")
            code = 1
            continue
        if not _can_read(ctx, st.node):
            errs.append(f"cat: {p}: Permission denied")
            code = 1
            continue
        try:
            out.append(ctx.fs.read(p, ctx.cwd))
        except FSError as e:
            errs.append(f"cat: {e}")
            code = 1
    return CommandResult(out="".join(out), err=("\n".join(errs) + "\n") if errs else "", code=code)


def _can_read(ctx, node) -> bool:
    if ctx.is_root:
        return True
    mode = node["mode"]
    if node["uid"] == ctx.uid:
        return bool(mode & 0o400)
    return bool(mode & 0o004)


@command("head")
async def head(ctx, args, stdin):
    n = 10
    files = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-n":
            n = int(args[i + 1]); i += 2; continue
        if a.startswith("-n"):
            n = int(a[2:]); i += 1; continue
        if a.startswith("-") and a[1:].isdigit():
            n = int(a[1:]); i += 1; continue
        files.append(a); i += 1
    return _head_tail(ctx, files, stdin, n, tail=False)


@command("tail")
async def tail(ctx, args, stdin):
    n = 10
    files = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-f", "-F"):
            i += 1; continue  # ignore follow; we have no live stream
        if a == "-n":
            spec = args[i + 1]; n = int(spec.lstrip("+")); i += 2; continue
        if a.startswith("-n"):
            n = int(a[2:].lstrip("+")); i += 1; continue
        if a.startswith("-") and a[1:].lstrip("+").isdigit():
            n = int(a[1:].lstrip("+")); i += 1; continue
        files.append(a); i += 1
    return _head_tail(ctx, files, stdin, n, tail=True)


def _head_tail(ctx, files, stdin, n, tail):
    def slice_text(text):
        lines = text.splitlines(keepends=True)
        return "".join(lines[-n:] if tail else lines[:n])
    if not files:
        return ok(slice_text(stdin or ""))
    out, errs = [], []
    multi = len(files) > 1
    for f in files:
        try:
            text = ctx.fs.read(f, ctx.cwd)
        except FSError as e:
            errs.append(f"{'tail' if tail else 'head'}: {e}")
            continue
        if multi:
            out.append(f"==> {f} <==\n{slice_text(text)}")
        else:
            out.append(slice_text(text))
    return CommandResult(out="\n".join(out) if multi else "".join(out),
                         err=("\n".join(errs) + "\n") if errs else "",
                         code=1 if errs else 0)


@command("touch")
async def touch(ctx, args, stdin):
    files = [a for a in args if not a.startswith("-")]
    for f in files:
        try:
            if not ctx.fs.exists(f, ctx.cwd):
                ctx.fs.write(f, ctx.cwd, "", mtime=ctx.now(), uid=ctx.uid, gid=ctx.gid)
        except FSError as e:
            return err(f"touch: {e}\n")
    return ok()


@command("mkdir")
async def mkdir(ctx, args, stdin):
    parents = "-p" in args or "--parents" in args
    dirs = [a for a in args if not a.startswith("-")]
    if not dirs:
        return err("mkdir: missing operand\n")
    for d in dirs:
        try:
            ctx.fs.mkdir(d, ctx.cwd, parents=parents, mtime=ctx.now(), uid=ctx.uid, gid=ctx.gid)
        except FSError as e:
            return err(f"mkdir: {e}\n")
    return ok()


@command("rmdir")
async def rmdir(ctx, args, stdin):
    dirs = [a for a in args if not a.startswith("-")]
    for d in dirs:
        try:
            ctx.fs.remove(d, ctx.cwd, recursive=False)
        except FSError as e:
            return err(f"rmdir: failed to remove '{d}': {str(e).split(': ', 1)[-1]}\n")
    return ok()


@command("rm")
async def rm(ctx, args, stdin):
    recursive = force = False
    targets = []
    for a in args:
        if a.startswith("--"):
            if a == "--recursive":
                recursive = True
            elif a == "--force":
                force = True
        elif a.startswith("-"):
            if "r" in a or "R" in a:
                recursive = True
            if "f" in a:
                force = True
        else:
            targets.append(a)
    errs = []
    for t in targets:
        try:
            ctx.fs.remove(t, ctx.cwd, recursive=recursive)
        except FSError as e:
            if not force:
                errs.append(f"rm: {e}")
    return CommandResult(err=("\n".join(errs) + "\n") if errs else "", code=1 if errs else 0)


@command("mv")
async def mv(ctx, args, stdin):
    ops = [a for a in args if not a.startswith("-")]
    if len(ops) < 2:
        return err("mv: missing destination file operand\n")
    *srcs, dst = ops
    try:
        for s in srcs:
            ctx.fs.move(s, dst, ctx.cwd)
    except FSError as e:
        return err(f"mv: {e}\n")
    return ok()


@command("cp")
async def cp(ctx, args, stdin):
    recursive = any(a in ("-r", "-R", "-a", "--recursive") or
                    (a.startswith("-") and not a.startswith("--") and ("r" in a or "R" in a or "a" in a))
                    for a in args)
    ops = [a for a in args if not a.startswith("-")]
    if len(ops) < 2:
        return err("cp: missing destination file operand\n")
    *srcs, dst = ops
    try:
        for s in srcs:
            ctx.fs.copy(s, dst, ctx.cwd, recursive=recursive)
    except FSError as e:
        return err(f"cp: {e}\n")
    return ok()


@command("ln")
async def ln(ctx, args, stdin):
    ops = [a for a in args if not a.startswith("-")]
    if len(ops) < 2:
        return err("ln: missing file operand\n")
    from ..filesystem import link_node
    target, linkname = ops[0], ops[1]
    norm = ctx.fs.normalize(linkname, ctx.cwd)
    parent, _ = ctx.fs._parent(norm)
    if parent is None:
        return err(f"ln: failed to create symbolic link '{linkname}': No such file or directory\n")
    parent["children"][posixpath.basename(norm)] = link_node(target, mtime=ctx.now())
    return ok()


@command("wc")
async def wc(ctx, args, stdin):
    show_l = show_w = show_c = False
    files = []
    for a in args:
        if a.startswith("-") and a != "-":
            if "l" in a:
                show_l = True
            if "w" in a:
                show_w = True
            if "c" in a or "m" in a:
                show_c = True
        else:
            files.append(a)
    if not (show_l or show_w or show_c):
        show_l = show_w = show_c = True

    def counts(text):
        return (text.count("\n"), len(text.split()), len(text.encode("utf-8", "replace")))

    def fmt(l, w, c, name=""):
        parts = []
        if show_l:
            parts.append(f"{l:>7}")
        if show_w:
            parts.append(f"{w:>7}")
        if show_c:
            parts.append(f"{c:>7}")
        return " ".join(parts) + (f" {name}" if name else "")

    if not files:
        l, w, c = counts(stdin or "")
        return ok(fmt(l, w, c) + "\n")
    out, errs = [], []
    tl = tw = tc = 0
    for f in files:
        try:
            text = ctx.fs.read(f, ctx.cwd)
        except FSError as e:
            errs.append(f"wc: {e}")
            continue
        l, w, c = counts(text)
        tl += l; tw += w; tc += c
        out.append(fmt(l, w, c, f))
    if len(files) > 1:
        out.append(fmt(tl, tw, tc, "total"))
    return CommandResult(out="\n".join(out) + ("\n" if out else ""),
                         err=("\n".join(errs) + "\n") if errs else "", code=1 if errs else 0)


@command("grep", "egrep", "fgrep")
async def grep(ctx, args, stdin):
    ignore = invert = count = line_no = recursive = fixed = only = word = False
    pattern = None
    files = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-e":
            pattern = args[i + 1]; i += 2; continue
        if a.startswith("--"):
            i += 1; continue  # ignore long options like --color=auto
        if a.startswith("-") and a != "-" and not a.startswith("--"):
            for c in a[1:]:
                if c == "i":
                    ignore = True
                elif c == "v":
                    invert = True
                elif c == "c":
                    count = True
                elif c == "n":
                    line_no = True
                elif c in ("r", "R"):
                    recursive = True
                elif c == "F":
                    fixed = True
                elif c == "o":
                    only = True
                elif c == "w":
                    word = True
                elif c == "E":
                    pass
        elif pattern is None:
            pattern = a
        else:
            files.append(a)
        i += 1
    if pattern is None:
        return err("Usage: grep [OPTION]... PATTERN [FILE]...\n", 2)
    flags = re.IGNORECASE if ignore else 0
    pat = re.escape(pattern) if fixed else pattern
    if word:
        pat = rf"\b(?:{pat})\b"
    try:
        rx = re.compile(pat, flags)
    except re.error as e:
        return err(f"grep: {e}\n", 2)

    def scan(text, name=None):
        res = []
        n = 0
        for i2, line in enumerate(text.splitlines(), 1):
            found = rx.search(line)
            hit = bool(found) != invert
            if hit:
                n += 1
                if only and found:
                    body = found.group(0)
                else:
                    body = line
                prefix = ""
                if name:
                    prefix += f"{name}:"
                if line_no:
                    prefix += f"{i2}:"
                res.append(prefix + body)
        return res, n

    matched_any = False
    if not files:
        res, n = scan(stdin or "")
        if count:
            return CommandResult(out=f"{n}\n", code=0 if n else 1)
        return CommandResult(out="\n".join(res) + ("\n" if res else ""), code=0 if n else 1)
    out, errs = [], []
    targets = []
    if recursive:
        for f in files:
            targets.extend(_walk_files(ctx, f))
    else:
        targets = [(f, None) for f in files]
    multi = len(targets) > 1 or recursive
    for f, _ in targets:
        try:
            text = ctx.fs.read(f, ctx.cwd)
        except FSError as e:
            errs.append(f"grep: {e}")
            continue
        res, n = scan(text, name=f if multi else None)
        if n:
            matched_any = True
        if count:
            out.append(f"{f}:{n}" if multi else str(n))
        else:
            out.extend(res)
    return CommandResult(out="\n".join(out) + ("\n" if out else ""),
                         err=("\n".join(errs) + "\n") if errs else "",
                         code=0 if matched_any else 1)


def _walk_files(ctx, path):
    norm = ctx.fs.normalize(path, ctx.cwd)
    st = ctx.fs.stat(norm, "/")
    if st is None:
        return []
    if not st.is_dir:
        return [(norm, st.node)]
    out = []
    for name, node in ctx.fs.listdir(norm, "/"):
        child = posixpath.join(norm, name)
        if node["type"] == DIR:
            out.extend(_walk_files(ctx, child))
        elif node["type"] == FILE:
            out.append((child, node))
    return out


@command("sort")
async def sort(ctx, args, stdin):
    reverse = numeric = unique = False
    files = []
    for a in args:
        if a.startswith("-") and a != "-":
            if "r" in a:
                reverse = True
            if "n" in a:
                numeric = True
            if "u" in a:
                unique = True
        else:
            files.append(a)
    text = stdin or ""
    if files:
        parts = []
        for f in files:
            try:
                parts.append(ctx.fs.read(f, ctx.cwd))
            except FSError as e:
                return err(f"sort: {e}\n")
        text = "".join(parts)
    lines = text.splitlines()
    if numeric:
        def key(s):
            m = re.match(r"\s*(-?\d+)", s)
            return int(m.group(1)) if m else 0
        lines.sort(key=key, reverse=reverse)
    else:
        lines.sort(reverse=reverse)
    if unique:
        seen = set()
        lines = [x for x in lines if not (x in seen or seen.add(x))]
    return ok("\n".join(lines) + ("\n" if lines else ""))


@command("uniq")
async def uniq(ctx, args, stdin):
    count = "-c" in args
    files = [a for a in args if not a.startswith("-")]
    text = stdin or ""
    if files:
        try:
            text = ctx.fs.read(files[0], ctx.cwd)
        except FSError as e:
            return err(f"uniq: {e}\n")
    out = []
    prev = object()
    run = 0
    for line in text.splitlines():
        if line == prev:
            run += 1
        else:
            if run:
                out.append(f"{run:>7} {prev}" if count else prev)
            prev = line
            run = 1
    if run:
        out.append(f"{run:>7} {prev}" if count else prev)
    return ok("\n".join(out) + ("\n" if out else ""))


@command("tr")
async def tr(ctx, args, stdin):
    delete = "-d" in args
    pos = [a for a in args if not a.startswith("-")]
    text = stdin or ""
    if delete and pos:
        return ok(re.sub("[" + re.escape(pos[0]) + "]", "", text))
    if len(pos) >= 2 and len(pos[0]) == len(pos[1]):
        table = str.maketrans(pos[0], pos[1])
        return ok(text.translate(table))
    return ok(text)


@command("cut")
async def cut(ctx, args, stdin):
    delim = "\t"
    fields = None
    chars = None
    files = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-d":
            delim = args[i + 1]; i += 2; continue
        if a.startswith("-d"):
            delim = a[2:]; i += 1; continue
        if a == "-f":
            fields = args[i + 1]; i += 2; continue
        if a.startswith("-f"):
            fields = a[2:]; i += 1; continue
        if a.startswith("-c"):
            chars = a[2:] if len(a) > 2 else args[i + 1]
            i += 1 if len(a) > 2 else 2
            continue
        files.append(a); i += 1
    text = stdin or ""
    if files:
        try:
            text = ctx.fs.read(files[0], ctx.cwd)
        except FSError as e:
            return err(f"cut: {e}\n")

    def idxs(spec):
        result = []
        for part in spec.split(","):
            if "-" in part:
                lo, _, hi = part.partition("-")
                lo = int(lo) if lo else 1
                hi = int(hi) if hi else 9999
                result.extend(range(lo, hi + 1))
            else:
                result.append(int(part))
        return result

    out = []
    for line in text.splitlines():
        if fields:
            cols = line.split(delim)
            picks = [cols[i - 1] for i in idxs(fields) if 0 < i <= len(cols)]
            out.append(delim.join(picks))
        elif chars:
            picks = "".join(line[i - 1] for i in idxs(chars) if 0 < i <= len(line))
            out.append(picks)
    return ok("\n".join(out) + ("\n" if out else ""))


@command("tee")
async def tee(ctx, args, stdin):
    append = "-a" in args
    files = [a for a in args if not a.startswith("-")]
    text = stdin or ""
    from ..interp import log_key_write
    for f in files:
        try:
            ctx.fs.write(f, ctx.cwd, text, append=append, mtime=ctx.now(), uid=ctx.uid, gid=ctx.gid)
            log_key_write(ctx, ctx.fs.normalize(f, ctx.cwd), text)
        except FSError as e:
            return err(f"tee: {e}\n")
    return ok(text)


@command("basename")
async def basename(ctx, args, stdin):
    if not args:
        return err("basename: missing operand\n")
    name = posixpath.basename(args[0].rstrip("/"))
    if len(args) > 1 and name.endswith(args[1]):
        name = name[: -len(args[1])]
    return ok(name + "\n")


@command("dirname")
async def dirname(ctx, args, stdin):
    if not args:
        return err("dirname: missing operand\n")
    return ok((posixpath.dirname(args[0].rstrip("/")) or ".") + "\n")


@command("readlink")
async def readlink(ctx, args, stdin):
    files = [a for a in args if not a.startswith("-")]
    canon = "-f" in args or "-e" in args
    out = []
    for f in files:
        st = ctx.fs.stat(f, ctx.cwd, follow=False)
        if st is None:
            return CommandResult(code=1)
        if canon:
            out.append(ctx.fs.normalize(f, ctx.cwd))
        elif st.is_link:
            out.append(st.node["target"])
        else:
            return CommandResult(code=1)
    return ok("\n".join(out) + ("\n" if out else ""))


@command("stat")
async def stat_cmd(ctx, args, stdin):
    files = [a for a in args if not a.startswith("-")]
    out, errs = [], []
    for f in files:
        st = ctx.fs.stat(f, ctx.cwd)
        if st is None:
            errs.append(f"stat: cannot statx '{f}': No such file or directory")
            continue
        nd = st.node
        typ = {DIR: "directory", FILE: "regular file", LINK: "symbolic link"}[nd["type"]]
        dt = datetime.fromtimestamp(nd["mtime"], tz=timezone.utc)
        out.append(
            f"  File: {f}\n"
            f"  Size: {st.size:<15} Blocks: {(st.size + 511)//512:<10} IO Block: 4096   {typ}\n"
            f"Access: ({nd['mode'] & 0o7777:04o}/{mode_string(nd)})  "
            f"Uid: ({nd['uid']:>5}/{_uname(nd['uid']):>8})   Gid: ({nd['gid']:>5}/{_gname(nd['gid']):>8})\n"
            f"Modify: {dt.strftime('%Y-%m-%d %H:%M:%S.000000000 +0000')}\n")
    return CommandResult(out="\n".join(out) + ("\n" if out else ""),
                         err=("\n".join(errs) + "\n") if errs else "", code=1 if errs else 0)


@command("file")
async def file_cmd(ctx, args, stdin):
    files = [a for a in args if not a.startswith("-")]
    out = []
    for f in files:
        st = ctx.fs.stat(f, ctx.cwd)
        if st is None:
            out.append(f"{f}: cannot open `{f}' (No such file or directory)")
        elif st.is_dir:
            out.append(f"{f}: directory")
        elif st.is_link:
            out.append(f"{f}: symbolic link to {st.node['target']}")
        elif st.node["mode"] & 0o111:
            out.append(f"{f}: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked")
        else:
            content = st.node.get("content", "")
            out.append(f"{f}: ASCII text" if content else f"{f}: empty")
    return ok("\n".join(out) + ("\n" if out else ""))


@command("find")
async def find(ctx, args, stdin):
    start = "."
    name_pat = None
    type_filter = None
    positional = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-name":
            name_pat = args[i + 1]; i += 2; continue
        if a == "-type":
            type_filter = args[i + 1]; i += 2; continue
        if a in ("-maxdepth", "-mindepth", "-iname"):
            if a == "-iname":
                name_pat = args[i + 1]
            i += 2
            continue
        if not a.startswith("-"):
            positional.append(a)
        i += 1
    if positional:
        start = positional[0]
    import fnmatch as _fn
    results = []

    def walk(path):
        st = ctx.fs.stat(path, ctx.cwd)
        if st is None:
            return
        name = posixpath.basename(path) or path
        matched = True
        if name_pat and not _fn.fnmatch(name, name_pat):
            matched = False
        if type_filter == "d" and not st.is_dir:
            matched = False
        if type_filter == "f" and st.node["type"] != FILE:
            matched = False
        if matched:
            results.append(path)
        if st.is_dir:
            for child, _ in ctx.fs.listdir(ctx.fs.normalize(path, ctx.cwd), "/"):
                walk(posixpath.join(path, child))

    if not ctx.fs.exists(start, ctx.cwd):
        return err(f"find: '{start}': No such file or directory\n")
    walk(start)
    return ok("\n".join(results) + ("\n" if results else ""))
