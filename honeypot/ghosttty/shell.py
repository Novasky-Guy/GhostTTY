"""Command-line parsing and execution for the emulated shell.

This module is deliberately host-agnostic: it operates only on a ``ctx``
(a :class:`~ghosttty.session.Session`) and the command registry. It never
imports asyncssh and never touches the real OS. It supports enough of bash to
fool automated tooling and casual interactive use:

* pipelines ``a | b | c``
* sequencing / short-circuit ``;`` ``&&`` ``||``
* redirection ``>`` ``>>`` ``<`` ``2>`` (to the virtual filesystem)
* single/double quoting and backslash escapes
* ``$VAR`` / ``${VAR}`` / ``$?`` / ``$$`` expansion, ``~`` and ``*?[`` globbing
* alias expansion (one level)
"""
from __future__ import annotations

import fnmatch
import posixpath
import re
from dataclasses import dataclass, field

from . import commands
from .commands.base import CommandResult
from .filesystem import DIR, FSError
from .logging_utils import event_log

SHELL_NAME = "-bash"
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_VAR_RE = re.compile(r"\$(\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*|\?|\$|!|#|[0-9])")


@dataclass
class Command:
    words: list = field(default_factory=list)          # list of "word" segment-lists
    redirects: dict = field(default_factory=dict)       # op -> target word


# ---------------------------------------------------------------------------
# tokenizing
# ---------------------------------------------------------------------------
def _coalesce(word):
    """Merge adjacent segments with the same expand flag.

    The scanner emits one segment per unquoted character, which would split a
    ``$FOO`` reference across segments and defeat variable expansion. Merging
    runs of same-flag segments reassembles words before expansion sees them.
    """
    merged = []
    for text, expand in word:
        if merged and merged[-1][1] == expand:
            merged[-1] = (merged[-1][0] + text, expand)
        else:
            merged.append((text, expand))
    return merged


def tokenize(line: str):
    """Return a list of ('op', str) and ('word', [(text, expand), ...])."""
    tokens = []
    i, n = 0, len(line)
    word = None

    def start():
        nonlocal word
        if word is None:
            word = []

    def flush():
        nonlocal word
        if word is not None:
            tokens.append(("word", _coalesce(word)))
            word = None

    while i < n:
        c = line[i]
        if c in " \t":
            flush(); i += 1; continue
        if line[i:i + 3] == "2>>":
            flush(); tokens.append(("op", "2>>")); i += 3; continue
        if line[i:i + 2] == "2>":
            flush(); tokens.append(("op", "2>")); i += 2; continue
        if line[i:i + 2] in ("&&", "||", ">>"):
            flush(); tokens.append(("op", line[i:i + 2])); i += 2; continue
        if c in "|;<>":
            flush(); tokens.append(("op", c)); i += 1; continue
        if c == "&":
            flush(); tokens.append(("op", "&")); i += 1; continue
        if c == "#" and (word is None):
            break  # comment to end of line
        if c == "'":
            start()
            j = line.find("'", i + 1)
            if j == -1:
                j = n
            word.append((line[i + 1:j], False)); i = j + 1; continue
        if c == '"':
            start()
            j = i + 1; buf = []
            while j < n and line[j] != '"':
                if line[j] == "\\" and j + 1 < n and line[j + 1] in '"\\$`':
                    buf.append(line[j + 1]); j += 2; continue
                buf.append(line[j]); j += 1
            word.append(("".join(buf), True)); i = j + 1; continue
        if c == "\\":
            start()
            if i + 1 < n:
                word.append((line[i + 1], False)); i += 2; continue
            i += 1; continue
        start()
        word.append((c, True)); i += 1
    flush()
    return tokens


# ---------------------------------------------------------------------------
# parsing into segments -> pipelines -> commands
# ---------------------------------------------------------------------------
def parse(line: str):
    """Return [(sep_before, [Command, ...]), ...]."""
    tokens = tokenize(line)
    segments = []
    cur_pipeline = [Command()]
    cur_sep = None
    pending_redirect = None

    def push_segment(sep_after):
        nonlocal cur_pipeline, cur_sep
        # drop trailing empty command
        pl = [c for c in cur_pipeline if c.words or c.redirects]
        if pl:
            segments.append((cur_sep, pl))
        cur_pipeline = [Command()]
        cur_sep = sep_after

    for kind, val in tokens:
        if kind == "op":
            if val == "|":
                cur_pipeline.append(Command())
            elif val in (";", "&&", "||", "&"):
                push_segment(val if val != "&" else ";")
            elif val in (">", ">>", "<", "2>", "2>>"):
                pending_redirect = val
            continue
        # word
        if pending_redirect is not None:
            cur_pipeline[-1].redirects[pending_redirect] = val
            pending_redirect = None
        else:
            cur_pipeline[-1].words.append(val)
    push_segment(None)
    return segments


# ---------------------------------------------------------------------------
# expansion
# ---------------------------------------------------------------------------
def _resolve_var(name, ctx):
    if name.startswith("{"):
        name = name[1:-1]
    if name == "?":
        return str(ctx.last_code)
    if name == "$":
        return str(ctx.shell_pid)
    if name in ("!", "#"):
        return "" if name == "!" else "0"
    if name == "0":
        return "bash"
    if name.isdigit():
        return ""
    return ctx.env.get(name, "")


def _expand_word(word, ctx):
    parts, quoted = [], False
    for text, expand in word:
        if expand:
            parts.append(_VAR_RE.sub(lambda m: _resolve_var(m.group(1), ctx), text))
        else:
            parts.append(text); quoted = True
    return "".join(parts), quoted


def _glob(arg, ctx):
    dirpart = posixpath.dirname(arg)
    namepat = posixpath.basename(arg)
    if not any(c in namepat for c in "*?["):
        return None
    search = dirpart if dirpart else ctx.cwd
    node = ctx.fs.stat(search, ctx.cwd)
    if node is None or not node.is_dir:
        return None
    matches = []
    for name, _ in ctx.fs.listdir(ctx.fs.normalize(search, ctx.cwd), "/"):
        if name.startswith(".") and not namepat.startswith("."):
            continue
        if fnmatch.fnmatch(name, namepat):
            matches.append(posixpath.join(dirpart, name) if dirpart else name)
    return sorted(matches) or None


def _expand_command(cmd, ctx):
    args = []
    for word in cmd.words:
        val, quoted = _expand_word(word, ctx)
        if not quoted and val.startswith("~"):
            if val == "~" or val.startswith("~/"):
                val = ctx.home + val[1:]
        if not quoted:
            g = _glob(val, ctx)
            if g:
                args.extend(g)
                continue
        args.append(val)
    redirects = {}
    for op, word in cmd.redirects.items():
        rval, _ = _expand_word(word, ctx)
        redirects[op] = rval
    return args, redirects


# ---------------------------------------------------------------------------
# execution
# ---------------------------------------------------------------------------
async def _dispatch(ctx, cmd, stdin):
    args, redirects = _expand_command(cmd, ctx)
    # leading VAR=VALUE assignments
    assigns = []
    while args and _ASSIGN_RE.match(args[0]):
        assigns.append(args.pop(0))
    if not args:
        for a in assigns:
            k, _, v = a.partition("=")
            ctx.env[k] = v
        return CommandResult(), redirects
    for a in assigns:
        k, _, v = a.partition("=")
        ctx.env[k] = v

    name, rest = args[0], args[1:]
    # one-level alias expansion
    if name in ctx.aliases:
        atoks = ctx.aliases[name].split()
        if atoks:
            name, rest = atoks[0], atoks[1:] + rest

    handler = commands.get(name)
    if handler is not None:
        try:
            result = await handler(ctx, rest, stdin)
        except FSError as e:
            result = CommandResult(err=f"{name}: {e}\n", code=1)
        except Exception as e:  # never leak a traceback to the attacker
            event_log.event("command_error", session_id=ctx.session_id,
                            command=name, error=repr(e))
            result = CommandResult(err=f"{name}: {e}\n", code=1)
        return result, redirects

    if "/" in name:
        st = ctx.fs.stat(name, ctx.cwd)
        if st is None:
            return CommandResult(err=f"{SHELL_NAME}: {name}: No such file or directory\n", code=127), redirects
        if st.is_dir:
            return CommandResult(err=f"{SHELL_NAME}: {name}: Is a directory\n", code=126), redirects
        if not (st.node["mode"] & 0o111):
            return CommandResult(err=f"{SHELL_NAME}: {name}: Permission denied\n", code=126), redirects
        event_log.event("exec_attempt", session_id=ctx.session_id, src_ip=ctx.src_ip,
                        path=name, args=rest, username=ctx.username, cwd=ctx.cwd)
        return CommandResult(), redirects

    event_log.event("unknown_command", session_id=ctx.session_id, src_ip=ctx.src_ip,
                    command=name, args=rest, username=ctx.username)
    return CommandResult(err=f"{SHELL_NAME}: {name}: command not found\n", code=127), redirects


async def _run_pipeline(ctx, pipeline):
    stdin = None
    result = CommandResult()
    n = len(pipeline)
    for idx, cmd in enumerate(pipeline):
        is_last = idx == n - 1
        # peek redirects for output_is_terminal
        _, redirects_preview = None, cmd.redirects
        has_out_redirect = ">" in cmd.redirects or ">>" in cmd.redirects
        ctx.output_is_terminal = is_last and not has_out_redirect and ctx.has_pty

        # input redirect
        if "<" in cmd.redirects:
            infile, _ = _expand_word(cmd.redirects["<"], ctx)
            try:
                stdin = "" if infile == "/dev/null" else ctx.fs.read(infile, ctx.cwd)
            except FSError as e:
                result = CommandResult(err=f"{SHELL_NAME}: {infile}: {e}\n", code=1)
                return result

        result, redirects = await _dispatch(ctx, cmd, stdin)

        # output redirect
        out_target = redirects.get(">") or redirects.get(">>")
        if out_target is not None:
            append = ">>" in redirects
            if out_target != "/dev/null":
                try:
                    ctx.fs.write(out_target, ctx.cwd, result.out, append=append,
                                 mtime=ctx.now(), uid=ctx.uid, gid=ctx.gid)
                except FSError as e:
                    result = CommandResult(err=f"{SHELL_NAME}: {out_target}: {e}\n", code=1)
            result = CommandResult(out="", err=result.err, code=result.code,
                                   exit_shell=result.exit_shell)
            stdin = ""
        else:
            stdin = result.out

        # stderr redirect
        err_target = redirects.get("2>") or redirects.get("2>>")
        if err_target is not None:
            if err_target != "/dev/null":
                try:
                    ctx.fs.write(err_target, ctx.cwd, result.err, append="2>>" in redirects,
                                 mtime=ctx.now(), uid=ctx.uid, gid=ctx.gid)
                except FSError:
                    pass
            result = CommandResult(out=result.out, err="", code=result.code,
                                   exit_shell=result.exit_shell)

        if result.exit_shell:
            break
    return result


async def run_line(ctx, line: str, elevate_to=None) -> bool:
    """Run a complete shell input through the contained interpreter.

    Kept as a thin compatibility shim (sudo/su import this). All parsing and
    execution now lives in :mod:`ghosttty.interp`, which speaks the full shell
    language (control flow, functions, sub-shells) while staying contained.
    """
    from . import interp
    return await interp.execute(ctx, line, elevate_to=elevate_to)
