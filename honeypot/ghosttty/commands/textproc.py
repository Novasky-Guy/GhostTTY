"""sed and awk -- contained, pragmatic implementations of the two text tools
attacker scripts lean on most (parsing /etc/passwd, editing ~/.bashrc, etc.).

They operate only on the piped text or the session's VirtualFS. No real files,
no code execution.
"""
from __future__ import annotations

import re

from ..filesystem import FSError
from .base import CommandResult, command

_MAXLINES = 200000  # anti-abuse cap on lines processed


# ===========================================================================
# sed
# ===========================================================================
def _bre_to_python(pat, extended):
    if extended:
        return pat
    out, i, n = [], 0, len(pat)
    while i < n:
        c = pat[i]
        if c == "\\" and i + 1 < n:
            nx = pat[i + 1]
            if nx in "(){}+?|":
                out.append(nx)
            else:
                out.append(c + nx)
            i += 2
            continue
        if c in "+?|":       # literal in BRE
            out.append("\\" + c)
        elif c == "(" or c == ")" or c == "{" or c == "}":
            out.append("\\" + c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _read_until(s, i, delim):
    out = []
    n = len(s)
    while i < n and s[i] != delim:
        if s[i] == "\\" and i + 1 < n:
            if s[i + 1] == delim:
                out.append(delim); i += 2; continue
            out.append(s[i]); out.append(s[i + 1]); i += 2; continue
        out.append(s[i]); i += 1
    return "".join(out), (i + 1 if i < n else i)


def _read_regex_addr(s, i):
    # s[i] == '/'
    body, i = _read_until(s, i + 1, "/")
    return ("re", body), i


def _parse_sed_script(s):
    cmds = []
    i, n = 0, len(s)
    while i < n:
        while i < n and s[i] in " \t\n;":
            i += 1
        if i >= n:
            break
        addr1 = addr2 = None
        neg = False
        if s[i] == "/":
            addr1, i = _read_regex_addr(s, i)
        elif s[i] == "$":
            addr1 = "$"; i += 1
        elif s[i].isdigit():
            j = i
            while j < n and s[j].isdigit():
                j += 1
            addr1 = int(s[i:j]); i = j
        if addr1 is not None and i < n and s[i] == ",":
            i += 1
            if i < n and s[i] == "/":
                addr2, i = _read_regex_addr(s, i)
            elif i < n and s[i] == "$":
                addr2 = "$"; i += 1
            elif i < n and s[i].isdigit():
                j = i
                while j < n and s[j].isdigit():
                    j += 1
                addr2 = int(s[i:j]); i = j
        while i < n and s[i] in " \t":
            i += 1
        if i < n and s[i] == "!":
            neg = True; i += 1
        if i >= n:
            break
        op = s[i]; i += 1
        cmd = {"op": op, "addr1": addr1, "addr2": addr2, "neg": neg}
        if op == "s":
            delim = s[i]; i += 1
            cmd["re"], i = _read_until(s, i, delim)
            cmd["repl"], i = _read_until(s, i, delim)
            flags = []
            while i < n and s[i] not in " \t\n;":
                flags.append(s[i]); i += 1
            cmd["flags"] = "".join(flags)
        elif op == "y":
            delim = s[i]; i += 1
            src, i = _read_until(s, i, delim)
            dst, i = _read_until(s, i, delim)
            cmd["table"] = str.maketrans(src, dst)
        cmds.append(cmd)
    return cmds


def _make_repl(template):
    def f(m):
        out, i, n = [], 0, len(template)
        while i < n:
            c = template[i]
            if c == "\\" and i + 1 < n:
                nx = template[i + 1]
                if nx.isdigit():
                    out.append(m.group(int(nx)) or "")
                elif nx == "n":
                    out.append("\n")
                elif nx == "t":
                    out.append("\t")
                else:
                    out.append(nx)
                i += 2
                continue
            if c == "&":
                out.append(m.group(0)); i += 1; continue
            out.append(c); i += 1
        return "".join(out)
    return f


def _addr_match(cmd, idx, line, total, extended):
    def one(a):
        if a is None:
            return None
        if a == "$":
            return idx == total
        if isinstance(a, int):
            return idx == a
        if isinstance(a, tuple) and a[0] == "re":
            try:
                return re.search(_bre_to_python(a[1], extended), line) is not None
            except re.error:
                return False
        return False

    a1, a2 = cmd["addr1"], cmd["addr2"]
    if a1 is None:
        res = True
    elif a2 is None:
        res = bool(one(a1))
    else:
        lo = a1 if isinstance(a1, int) else (1 if a1 != "$" else total)
        hi = a2 if isinstance(a2, int) else total
        res = lo <= idx <= hi
    return (not res) if cmd["neg"] else res


def _do_sub(cmd, line, extended):
    flags = cmd["flags"]
    reflags = re.IGNORECASE if ("i" in flags or "I" in flags) else 0
    count = 0 if "g" in flags else 1
    try:
        rx = re.compile(_bre_to_python(cmd["re"], extended), reflags)
    except re.error:
        return line, False
    new = rx.sub(_make_repl(cmd["repl"]), line, count=count)
    changed = new != line
    return new, changed


@command("sed")
async def sed(ctx, args, stdin):
    scripts, files = [], []
    suppress = inplace = extended = False
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-n" or a == "--quiet" or a == "--silent":
            suppress = True; i += 1; continue
        if a == "-e" or a == "--expression":
            scripts.append(args[i + 1]); i += 2; continue
        if a.startswith("-e"):
            scripts.append(a[2:]); i += 1; continue
        if a in ("-r", "-E", "--regexp-extended"):
            extended = True; i += 1; continue
        if a == "-i" or a.startswith("-i") or a.startswith("--in-place"):
            inplace = True; i += 1; continue
        if a == "--":
            i += 1; break
        if a.startswith("-") and len(a) > 1:
            i += 1; continue
        break
    rest = args[i:]
    if not scripts:
        if not rest:
            return CommandResult(err="usage: sed [OPTION]... {script} [input-file]...\n", code=1)
        scripts.append(rest[0]); rest = rest[1:]
    files = rest
    cmds = []
    for s in scripts:
        cmds.extend(_parse_sed_script(s))

    def process(text):
        lines = text.split("\n")
        trailing = text.endswith("\n")
        if trailing and lines and lines[-1] == "":
            lines = lines[:-1]
        total = len(lines)
        if total > _MAXLINES:
            lines = lines[:_MAXLINES]
            total = _MAXLINES
        out = []
        for idx, ln in enumerate(lines, 1):
            cur = ln
            deleted = False
            for cmd in cmds:
                if not _addr_match(cmd, idx, cur, total, extended):
                    continue
                op = cmd["op"]
                if op == "s":
                    cur, _ = _do_sub(cmd, cur, extended)
                    if "p" in cmd["flags"]:
                        out.append(cur)
                elif op == "d":
                    deleted = True
                    break
                elif op == "p":
                    out.append(cur)
                elif op == "y":
                    cur = cur.translate(cmd["table"])
                elif op == "q":
                    if not suppress:
                        out.append(cur)
                    return "".join(x + "\n" for x in out)
            if deleted:
                continue
            if not suppress:
                out.append(cur)
        return "".join(x + "\n" for x in out)

    if inplace and files:
        errs = []
        for f in files:
            try:
                text = ctx.fs.read(f, ctx.cwd)
            except FSError:
                errs.append(f"sed: can't read {f}: No such file or directory")
                continue
            try:
                ctx.fs.write(f, ctx.cwd, process(text), mtime=ctx.now(),
                             uid=ctx.uid, gid=ctx.gid)
            except FSError as e:
                errs.append(f"sed: {e}")
        return CommandResult(err=("\n".join(errs) + "\n") if errs else "",
                             code=1 if errs else 0)

    if files:
        parts, errs = [], []
        for f in files:
            try:
                parts.append(ctx.fs.read(f, ctx.cwd))
            except FSError:
                errs.append(f"sed: can't read {f}: No such file or directory")
        return CommandResult(out=process("".join(parts)),
                             err=("\n".join(errs) + "\n") if errs else "",
                             code=1 if errs else 0)
    return CommandResult(out=process(stdin or ""))


# ===========================================================================
# awk (pragmatic subset)
# ===========================================================================
class _AwkCtx:
    def __init__(self, fs_sep):
        self.vars = {}
        self.fs = fs_sep
        self.ofs = " "
        self.ors = "\n"
        self.nr = 0
        self.nf = 0
        self.fields = []
        self.record = ""
        self.out = []


def _awk_split_program(prog):
    """Split into (begin_actions, rules, end_actions). rules: list of (pattern, action)."""
    begin, end, rules = [], [], []
    i, n = 0, len(prog)

    def read_block(j):
        # j at '{'
        depth, k = 0, j
        instr = None
        while k < n:
            c = prog[k]
            if instr:
                if c == "\\":
                    k += 2; continue
                if c == instr:
                    instr = None
            elif c in "\"'":
                instr = c
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return prog[j + 1:k], k + 1
            k += 1
        return prog[j + 1:], n

    while i < n:
        while i < n and prog[i] in " \t\n;":
            i += 1
        if i >= n:
            break
        # read a pattern up to '{' or rule separator
        pat_start = i
        instr = None
        while i < n:
            c = prog[i]
            if instr:
                if c == "\\":
                    i += 2; continue
                if c == instr:
                    instr = None
                i += 1
                continue
            if c in "\"'":
                instr = c; i += 1; continue
            if c == "/":  # regex literal
                i += 1
                while i < n and prog[i] != "/":
                    if prog[i] == "\\":
                        i += 1
                    i += 1
                i += 1
                continue
            if c == "{" or c in "\n;":
                break
            i += 1
        pattern = prog[pat_start:i].strip()
        action = None
        if i < n and prog[i] == "{":
            action, i = read_block(i)
        if pattern == "BEGIN":
            begin.append(action or "")
        elif pattern == "END":
            end.append(action or "")
        else:
            rules.append((pattern, action))
    return begin, end, rules


def _awk_fields(record, fs):
    if fs == " ":
        return record.split()
    if fs == "":
        return list(record)
    if len(fs) == 1:
        return record.split(fs)
    try:
        return re.split(fs, record)
    except re.error:
        return record.split(fs)


class _AwkEval:
    def __init__(self, actx):
        self.a = actx

    def field(self, idx):
        if idx == 0:
            return self.a.record
        if 1 <= idx <= len(self.a.fields):
            return self.a.fields[idx - 1]
        return ""

    # -- expression evaluation (small precedence climber) ----------------
    def eval(self, toks, pos=0):
        return self._or(toks, pos)

    def _or(self, t, p):
        v, p = self._and(t, p)
        while p < len(t) and t[p] == "||":
            r, p = self._and(t, p + 1)
            v = 1 if (_truthy(v) or _truthy(r)) else 0
        return v, p

    def _and(self, t, p):
        v, p = self._cmp(t, p)
        while p < len(t) and t[p] == "&&":
            r, p = self._cmp(t, p + 1)
            v = 1 if (_truthy(v) and _truthy(r)) else 0
        return v, p

    def _cmp(self, t, p):
        v, p = self._concat(t, p)
        while p < len(t) and t[p] in ("==", "!=", "<", ">", "<=", ">=", "~", "!~"):
            op = t[p]
            r, p = self._concat(t, p + 1)
            if op == "~":
                v = 1 if re.search(str(r), str(v)) else 0
            elif op == "!~":
                v = 0 if re.search(str(r), str(v)) else 1
            else:
                v = 1 if _compare(op, v, r) else 0
        return v, p

    def _concat(self, t, p):
        v, p = self._add(t, p)
        # string concatenation: adjacent primaries
        while p < len(t) and t[p] not in (")", ",", "]") and not _is_binop(t[p]):
            r, p = self._add(t, p)
            v = _tostr(v) + _tostr(r)
        return v, p

    def _add(self, t, p):
        v, p = self._mul(t, p)
        while p < len(t) and t[p] in ("+", "-"):
            op = t[p]
            r, p = self._mul(t, p + 1)
            v = _tonum(v) + _tonum(r) if op == "+" else _tonum(v) - _tonum(r)
        return v, p

    def _mul(self, t, p):
        v, p = self._unary(t, p)
        while p < len(t) and t[p] in ("*", "/", "%"):
            op = t[p]
            r, p = self._unary(t, p + 1)
            rn = _tonum(r)
            if op == "*":
                v = _tonum(v) * rn
            elif op == "/":
                v = _tonum(v) / rn if rn else 0
            else:
                v = _tonum(v) % rn if rn else 0
        return v, p

    def _unary(self, t, p):
        if p < len(t) and t[p] == "!":
            v, p = self._unary(t, p + 1)
            return (0 if _truthy(v) else 1), p
        if p < len(t) and t[p] == "-":
            v, p = self._unary(t, p + 1)
            return -_tonum(v), p
        return self._primary(t, p)

    def _primary(self, t, p):
        if p >= len(t):
            return "", p
        tok = t[p]
        if tok == "(":
            v, p = self.eval(t, p + 1)
            if p < len(t) and t[p] == ")":
                p += 1
            return v, p
        if tok == "$":
            idx, p = self._primary(t, p + 1)
            return self.field(int(_tonum(idx))), p
        if isinstance(tok, tuple):        # ('str', value) or ('re', value)
            if tok[0] == "str":
                return tok[1], p + 1
            if tok[0] == "re":
                return (1 if re.search(tok[1], self.a.record) else 0), p + 1
            if tok[0] == "num":
                return tok[1], p + 1
        if tok == "NR":
            return self.a.nr, p + 1
        if tok == "NF":
            return self.a.nf, p + 1
        if tok == "FS":
            return self.a.fs, p + 1
        if tok == "OFS":
            return self.a.ofs, p + 1
        if re.match(r"^[A-Za-z_]\w*$", str(tok)):
            return self.a.vars.get(tok, ""), p + 1
        return tok, p + 1


def _awk_lex(expr):
    toks = []
    i, n = 0, len(expr)
    while i < n:
        c = expr[i]
        if c in " \t\n":
            i += 1; continue
        if c == '"':
            j = i + 1; buf = []
            while j < n and expr[j] != '"':
                if expr[j] == "\\" and j + 1 < n:
                    buf.append({"n": "\n", "t": "\t", "\\": "\\", '"': '"'}.get(expr[j + 1], expr[j + 1]))
                    j += 2; continue
                buf.append(expr[j]); j += 1
            toks.append(("str", "".join(buf))); i = j + 1; continue
        if c == "/" and (not toks or (isinstance(toks[-1], str) and toks[-1] in "(,~!&|=<>")):
            j = i + 1; buf = []
            while j < n and expr[j] != "/":
                if expr[j] == "\\":
                    buf.append(expr[j]); buf.append(expr[j + 1] if j + 1 < n else ""); j += 2; continue
                buf.append(expr[j]); j += 1
            toks.append(("re", "".join(buf))); i = j + 1; continue
        two = expr[i:i + 2]
        if two in ("==", "!=", "<=", ">=", "&&", "||", "!~", "+=", "-=", "++", "--"):
            toks.append(two); i += 2; continue
        if c in "()$+-*/%<>!~,=":
            toks.append(c); i += 1; continue
        if c.isdigit() or (c == "." and i + 1 < n and expr[i + 1].isdigit()):
            j = i
            while j < n and (expr[j].isdigit() or expr[j] == "."):
                j += 1
            num = expr[i:j]
            toks.append(("num", float(num) if "." in num else int(num))); i = j; continue
        if c.isalpha() or c == "_":
            j = i
            while j < n and (expr[j].isalnum() or expr[j] == "_"):
                j += 1
            toks.append(expr[i:j]); i = j; continue
        i += 1
    return toks


def _truthy(v):
    if isinstance(v, (int, float)):
        return v != 0
    return bool(v) and v != "0"


def _tonum(v):
    if isinstance(v, (int, float)):
        return v
    m = re.match(r"\s*[-+]?[0-9]*\.?[0-9]+", str(v))
    if not m:
        return 0
    s = m.group(0)
    return float(s) if "." in s else int(s)


def _tostr(v):
    if isinstance(v, float):
        return str(int(v)) if v.is_integer() else str(v)
    return str(v)


def _compare(op, a, b):
    an, bn = _isnum(a), _isnum(b)
    if an is not None and bn is not None:
        a, b = an, bn
    else:
        a, b = _tostr(a), _tostr(b)
    return {"==": a == b, "!=": a != b, "<": a < b, ">": a > b,
            "<=": a <= b, ">=": a >= b}[op]


def _isnum(v):
    if isinstance(v, (int, float)):
        return v
    try:
        return float(v) if "." in str(v) else int(v)
    except (ValueError, TypeError):
        return None


def _is_binop(tok):
    return isinstance(tok, str) and tok in (
        "+", "-", "*", "/", "%", "==", "!=", "<", ">", "<=", ">=",
        "&&", "||", "~", "!~", "=", "+=", "-=")


def _run_action(action, actx):
    """Execute an awk action block (statements separated by ; or newline)."""
    ev = _AwkEval(actx)
    for stmt in _awk_statements(action):
        stmt = stmt.strip()
        if not stmt:
            continue
        if stmt.startswith("print"):
            rest = stmt[5:].strip()
            _awk_print(rest, actx, ev)
        elif stmt.startswith("printf"):
            _awk_printf(stmt[6:].strip(), actx, ev)
        elif stmt in ("next", "next;"):
            return "next"
        else:
            m = re.match(r"^([A-Za-z_]\w*)\s*(\+=|-=|=)\s*(.*)$", stmt)
            if m:
                name, op, rhs = m.group(1), m.group(2), m.group(3)
                val, _ = ev.eval(_awk_lex(rhs))
                if op == "=":
                    actx.vars[name] = val
                elif op == "+=":
                    actx.vars[name] = _tonum(actx.vars.get(name, 0)) + _tonum(val)
                else:
                    actx.vars[name] = _tonum(actx.vars.get(name, 0)) - _tonum(val)
            else:
                m2 = re.match(r"^([A-Za-z_]\w*)\+\+$", stmt)
                if m2:
                    actx.vars[m2.group(1)] = _tonum(actx.vars.get(m2.group(1), 0)) + 1
    return None


def _awk_statements(action):
    parts, depth, cur, instr = [], 0, [], None
    for c in action:
        if instr:
            cur.append(c)
            if c == instr:
                instr = None
            continue
        if c in "\"'":
            instr = c; cur.append(c); continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        if c in ";\n" and depth == 0:
            parts.append("".join(cur)); cur = []
        else:
            cur.append(c)
    if cur:
        parts.append("".join(cur))
    return parts


def _split_commas(expr):
    parts, depth, cur, instr = [], 0, [], None
    for c in expr:
        if instr:
            cur.append(c)
            if c == instr:
                instr = None
            continue
        if c in "\"'":
            instr = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        if c == "," and depth == 0:
            parts.append("".join(cur)); cur = []
            continue
        cur.append(c)
    if cur:
        parts.append("".join(cur))
    return parts


def _awk_print(rest, actx, ev):
    if not rest:
        actx.out.append(actx.record + actx.ors)
        return
    vals = []
    for part in _split_commas(rest):
        v, _ = ev.eval(_awk_lex(part))
        vals.append(_tostr(v))
    actx.out.append(actx.ofs.join(vals) + actx.ors)


def _awk_printf(rest, actx, ev):
    parts = _split_commas(rest)
    if not parts:
        return
    fmt, _ = ev.eval(_awk_lex(parts[0]))
    argvals = []
    for p in parts[1:]:
        v, _ = ev.eval(_awk_lex(p))
        argvals.append(v)
    try:
        # reuse a simple %-substitution
        out, ai = [], 0
        spec = re.compile(r"%[-+ 0#]*\d*(?:\.\d+)?[sdioxXeEfgGc%]")
        i = 0
        f = _tostr(fmt).replace("\\n", "\n").replace("\\t", "\t")
        while i < len(f):
            m = spec.match(f, i)
            if m:
                d = m.group(0); conv = d[-1]
                if conv == "%":
                    out.append("%")
                else:
                    a = argvals[ai] if ai < len(argvals) else ""
                    ai += 1
                    try:
                        if conv in "dioxX":
                            out.append(d % int(_tonum(a)))
                        elif conv in "eEfgG":
                            out.append(d % _tonum(a))
                        else:
                            out.append(d % _tostr(a))
                    except (ValueError, TypeError):
                        out.append("")
                i = m.end()
            else:
                out.append(f[i]); i += 1
        actx.out.append("".join(out))
    except Exception:
        pass


def _pattern_matches(pattern, actx):
    if not pattern:
        return True
    ev = _AwkEval(actx)
    toks = _awk_lex(pattern)
    if len(toks) == 1 and isinstance(toks[0], tuple) and toks[0][0] == "re":
        return re.search(toks[0][1], actx.record) is not None
    try:
        v, _ = ev.eval(toks)
        return _truthy(v)
    except Exception:
        return False


@command("awk", "gawk", "mawk")
async def awk(ctx, args, stdin):
    fs = " "
    program = None
    files = []
    preset = {}
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-F":
            fs = args[i + 1]; i += 2; continue
        if a.startswith("-F"):
            fs = a[2:]; i += 1; continue
        if a == "-v":
            kv = args[i + 1]; i += 2
            if "=" in kv:
                k, _, v = kv.partition("=")
                preset[k] = v
            continue
        if a == "-f":
            try:
                program = ctx.fs.read(args[i + 1], ctx.cwd)
            except FSError:
                return CommandResult(err=f"awk: can't open file {args[i+1]}\n", code=2)
            i += 2; continue
        if a == "--":
            i += 1; break
        if a.startswith("-") and len(a) > 1:
            i += 1; continue
        break
    rest = args[i:]
    if program is None:
        if not rest:
            return CommandResult(err="usage: awk [-F fs] 'program' [file ...]\n", code=2)
        program = rest[0]; rest = rest[1:]
    files = rest
    fs_unescaped = fs.replace("\\t", "\t").replace("\\n", "\n")

    try:
        begin, end, rules = _awk_split_program(program)
    except Exception:
        return CommandResult(err="awk: syntax error in program\n", code=2)

    actx = _AwkCtx(fs_unescaped)
    actx.vars.update(preset)

    for b in begin:
        _run_action(b, actx)

    if files:
        parts, errs = [], []
        for f in files:
            try:
                parts.append(ctx.fs.read(f, ctx.cwd))
            except FSError:
                errs.append(f"awk: can't open file {f}")
        text = "".join(parts)
    else:
        text = stdin or ""
        errs = []

    lines = text.split("\n")
    if lines and lines[-1] == "" and text.endswith("\n"):
        lines = lines[:-1]
    for ln in lines[:_MAXLINES]:
        actx.nr += 1
        actx.record = ln
        actx.fields = _awk_fields(ln, fs_unescaped)
        actx.nf = len(actx.fields)
        for pattern, action in rules:
            if _pattern_matches(pattern, actx):
                if action is None:
                    actx.out.append(ln + actx.ors)
                else:
                    _run_action(action, actx)

    for e in end:
        _run_action(e, actx)

    return CommandResult(out="".join(actx.out),
                         err=("\n".join(errs) + "\n") if errs else "",
                         code=1 if errs else 0)
