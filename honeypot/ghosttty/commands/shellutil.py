"""Small builtins the shell language leans on: test / [ / [[ , : , seq, let."""
from __future__ import annotations

import re

from ..filesystem import DIR, FILE, LINK
from .base import CommandResult, command


@command(":")
async def colon(ctx, args, stdin):
    return CommandResult(code=0)


def _file_test(ctx, op, path):
    st = ctx.fs.stat(path, ctx.cwd, follow=(op != "-L" and op != "-h"))
    if op in ("-e", "-a"):
        return st is not None
    if st is None:
        return False
    if op == "-f":
        return st.node["type"] == FILE
    if op == "-d":
        return st.is_dir
    if op in ("-L", "-h"):
        return st.is_link
    if op == "-s":
        return st.size > 0
    if op == "-r":
        return True
    if op == "-w":
        return ctx.is_root or bool(st.node["mode"] & 0o200)
    if op == "-x":
        return bool(st.node["mode"] & 0o111)
    if op in ("-b", "-c", "-p", "-S", "-g", "-u", "-k"):
        return False
    return False


_UNARY = {"-e", "-a", "-f", "-d", "-L", "-h", "-s", "-r", "-w", "-x",
          "-b", "-c", "-p", "-S", "-g", "-u", "-k"}


def _num(s):
    try:
        return int(s)
    except (ValueError, TypeError):
        return None


def _eval_test(ctx, a):
    """Evaluate a POSIX test argument list -> bool. Handles !, -a, -o (flat)."""
    # split on -o (lowest precedence), then -a, then primaries
    if not a:
        return False
    if "-o" in a:
        i = a.index("-o")
        return _eval_test(ctx, a[:i]) or _eval_test(ctx, a[i + 1:])
    if "-a" in a:
        i = a.index("-a")
        return _eval_test(ctx, a[:i]) and _eval_test(ctx, a[i + 1:])
    if a[0] == "!":
        return not _eval_test(ctx, a[1:])
    if len(a) == 1:
        return a[0] != ""
    if len(a) == 2:
        if a[0] in _UNARY:
            return _file_test(ctx, a[0], a[1])
        if a[0] == "-n":
            return a[1] != ""
        if a[0] == "-z":
            return a[1] == ""
        return a[0] != ""  # fallback
    if len(a) == 3:
        l, op, r = a
        if op == "=" or op == "==":
            return l == r
        if op == "!=":
            return l != r
        if op == "<":
            return l < r
        if op == ">":
            return l > r
        if op in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge"):
            ln, rn = _num(l), _num(r)
            if ln is None or rn is None:
                return False
            return {"-eq": ln == rn, "-ne": ln != rn, "-lt": ln < rn,
                    "-le": ln <= rn, "-gt": ln > rn, "-ge": ln >= rn}[op]
        return False
    # longer: fall back to first primary
    return _eval_test(ctx, a[:3])


@command("test", "[")
async def test_cmd(ctx, args, stdin):
    if args and args[-1] == "]":
        args = args[:-1]
    try:
        ok = _eval_test(ctx, args)
    except Exception:
        return CommandResult(code=2)
    return CommandResult(code=0 if ok else 1)


@command("[[")
async def dtest(ctx, args, stdin):
    if args and args[-1] == "]]":
        args = args[:-1]
    # support ==, !=, =~ plus the plain test set
    if len(args) == 3 and args[1] in ("==", "=", "!=", "=~"):
        l, op, r = args
        if op == "=~":
            try:
                ok = re.search(r, l) is not None
            except re.error:
                return CommandResult(code=2)
        elif op == "!=":
            ok = not _glob_eq(l, r)
        else:
            ok = _glob_eq(l, r)
        return CommandResult(code=0 if ok else 1)
    try:
        ok = _eval_test(ctx, args)
    except Exception:
        return CommandResult(code=2)
    return CommandResult(code=0 if ok else 1)


def _glob_eq(s, pattern):
    import fnmatch
    return fnmatch.fnmatchcase(s, pattern)


_PRINTF_SPEC = re.compile(r"%[-+ 0#]*\d*(?:\.\d+)?[sdioxXeEfgGcbu%]")


def _unescape(s):
    out, i, n = [], 0, len(s)
    while i < n:
        if s[i] == "\\" and i + 1 < n:
            c = s[i + 1]
            out.append({"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b",
                        "f": "\f", "v": "\v", "\\": "\\", "0": "\0", "e": "\x1b"}.get(c, "\\" + c))
            i += 2
        else:
            out.append(s[i]); i += 1
    return "".join(out)


def _toint(s):
    try:
        return int(s, 0) if s else 0
    except ValueError:
        m = re.match(r"\s*[-+]?\d+", s or "")
        return int(m.group(0)) if m else 0


@command("printf")
async def printf(ctx, args, stdin):
    if not args:
        return CommandResult(err="printf: usage: printf format [arguments]\n", code=2)
    fmt, rest = args[0], args[1:]
    consuming = bool(_PRINTF_SPEC.search(fmt)) and any(
        m.group(0)[-1] != "%" for m in _PRINTF_SPEC.finditer(fmt))
    out, ai = [], 0

    def one_pass():
        nonlocal ai
        i = 0
        buf = []
        while i < len(fmt):
            m = _PRINTF_SPEC.match(fmt, i)
            if m:
                d = m.group(0); conv = d[-1]
                if conv == "%":
                    buf.append("%"); i = m.end(); continue
                arg = rest[ai] if ai < len(rest) else ""
                ai += 1
                try:
                    if conv == "i":
                        buf.append((d[:-1] + "d") % _toint(arg))
                    elif conv == "u":
                        buf.append((d[:-1] + "d") % abs(_toint(arg)))
                    elif conv in "dxXo":
                        buf.append(d % _toint(arg))
                    elif conv in "eEfgG":
                        buf.append(d % float(arg or 0))
                    elif conv == "c":
                        buf.append((d[:-1] + "s") % (arg[:1]))
                    elif conv == "b":
                        buf.append((d[:-1] + "s") % _unescape(arg))
                    else:  # s
                        buf.append(d % arg)
                except (ValueError, TypeError):
                    buf.append("")
                i = m.end()
            else:
                if fmt[i] == "\\":
                    buf.append(_unescape(fmt[i:i + 2])); i += 2
                else:
                    buf.append(fmt[i]); i += 1
        return "".join(buf)

    out.append(one_pass())
    while consuming and ai < len(rest):
        out.append(one_pass())
    return CommandResult(out="".join(out))


@command("seq")
async def seq(ctx, args, stdin):
    nums = [a for a in args if not a.startswith("-") or _num(a) is not None]
    sep = "\n"
    vals = [_num(x) for x in nums]
    if any(v is None for v in vals) or not vals:
        return CommandResult(err="seq: invalid argument\n", code=1)
    if len(vals) == 1:
        first, step, last = 1, 1, vals[0]
    elif len(vals) == 2:
        first, step, last = vals[0], 1, vals[1]
    else:
        first, step, last = vals[0], vals[1], vals[2]
    if step == 0:
        return CommandResult(err="seq: step must not be zero\n", code=1)
    out = []
    i = first
    count = 0
    while (step > 0 and i <= last) or (step < 0 and i >= last):
        out.append(str(i))
        i += step
        count += 1
        if count > 100000:  # MAX_SEQ guard
            break
    return CommandResult(out=(sep.join(out) + "\n") if out else "")


@command("let")
async def let(ctx, args, stdin):
    # `let "x = 1 + 2"` etc. -- evaluate via the interpreter's arithmetic.
    from ..interp import _arith_lex
    last = 0
    for expr in args:
        name, eq, rhs = expr.partition("=")
        name = name.strip()
        if eq and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
            val = _eval_arith(ctx, rhs)
            ctx.env[name] = str(val)
            last = val
        else:
            last = _eval_arith(ctx, expr)
    return CommandResult(code=0 if last != 0 else 1)


def _eval_arith(ctx, expr):
    # Reuse the interpreter's safe arithmetic (no eval).
    from ..interp import Interp
    tmp = Interp.__new__(Interp)
    tmp.ctx = ctx
    tmp.start = __import__("time").time()
    tmp.steps = 0
    try:
        return tmp.arith(expr)
    except Exception:
        return 0
