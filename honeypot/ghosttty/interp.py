"""A small, fully-contained shell interpreter.

This turns the honeypot from a per-command emulator into something that speaks
enough of the bash *language* to be convincing: sub-shells (``sh -c``),
``if``/``for``/``while``/``until``/``case``, ``{ }`` groups, ``( )`` subshells,
functions, command substitution ``$(...)`` / backticks, arithmetic ``$((...))``,
parameter expansion, word splitting, globbing, and multi-line input.

Containment is the whole point, so two invariants are enforced by construction:

1.  **Nothing is ever really executed.** Every leaf command is run through the
    existing command registry (the emulator). There is no ``eval`` of attacker
    text as Python, no ``subprocess``, no real filesystem outside the per-session
    ``VirtualFS``. ``$(...)``, backticks and the ``eval`` builtin all re-enter
    *this* interpreter. Arithmetic uses a hand-written evaluator, never Python.

2.  **A single connection cannot exhaust the host.** Loops, recursion and output
    are hard-capped (see the ``MAX_*`` constants). Fork bombs, ``while true``,
    infinite recursion and exponential string growth all hit a limit and abort
    the current input with an error; the session survives.
"""
from __future__ import annotations

import fnmatch
import posixpath
import re
import sys
import time

from . import commands
from .commands.base import CommandResult
from .filesystem import DIR, FSError
from .logging_utils import event_log

# Each interpreter depth level costs many Python stack frames, so lift Python's
# limit well above MAX_DEPTH * frames-per-level. RecursionError is still caught
# as a backstop so a session can never crash the process.
sys.setrecursionlimit(8000)

SHELL_NAME = "-bash"

# Standard executable directories. A command invoked by its full path from one
# of these (e.g. `/bin/uname`, `/usr/bin/curl`) resolves to the emulated command
# of the same basename.
_SYSTEM_BIN_DIRS = {"/bin", "/sbin", "/usr/bin", "/usr/sbin",
                    "/usr/local/bin", "/usr/local/sbin", "/usr/games"}

# --- resource limits (anti-abuse) ------------------------------------------
MAX_STEPS = 20000          # simple-command executions per top-level input
MAX_DEPTH = 150            # nesting / function-recursion depth
MAX_LOOP_ITERS = 100000    # iterations of a single loop
MAX_OUTPUT = 4_000_000     # bytes of output per top-level input
MAX_VAR = 1_000_000        # bytes a single variable / expansion may hold
MAX_TIME = 12.0            # wall-clock seconds per top-level input
MAX_SEQ = 100000           # cap for seq / brace ranges

RESERVED = {"if", "then", "elif", "else", "fi", "for", "while", "until", "do",
            "done", "case", "esac", "in", "function", "{", "}", "!", "select"}
_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_KEY_PREFIXES = ("ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-")


def log_key_write(ctx, path, data):
    """If a write lands in authorized_keys, surface each implanted public key.

    The attacker's own key is the goal of the common SSH-persistence attack and
    is high-value intel, so it gets its own event instead of only appearing
    inside the raw command log.
    """
    if not path.rsplit("/", 1)[-1] == "authorized_keys":
        return
    for line in data.splitlines():
        line = line.strip()
        if line.startswith(_KEY_PREFIXES):
            event_log.event("ssh_key_implant", session_id=ctx.session_id,
                            src_ip=ctx.src_ip, username=ctx.username,
                            key=line[:600], path=path)


# ---------------------------------------------------------------------------
# exceptions / control-flow signals
# ---------------------------------------------------------------------------
class ShellSyntaxError(Exception):
    pass


class IncompleteInput(Exception):
    """Raised when more input lines are needed (unclosed quote/compound)."""


class ResourceExceeded(Exception):
    pass


class _Break(Exception):
    def __init__(self, n=1):
        self.n = n


class _Continue(Exception):
    def __init__(self, n=1):
        self.n = n


class _Return(Exception):
    def __init__(self, code=0):
        self.code = code


class _ExitShell(Exception):
    def __init__(self, code=0):
        self.code = code


# ---------------------------------------------------------------------------
# lexer
# ---------------------------------------------------------------------------
# A word is a list of (text, mode) segments. mode: 'raw' (expand+split+glob),
# 'dq' (expand only), 'sq' (literal).
def lex(src: str):
    tokens = []          # ('WORD', word) | ('OP', str) | ('NL',)
    i, n = 0, len(src)
    word = None

    def flush():
        nonlocal word
        if word is not None:
            tokens.append(("WORD", word))
            word = None

    def start():
        nonlocal word
        if word is None:
            word = []

    while i < n:
        c = src[i]
        if c in " \t":
            flush(); i += 1; continue
        if c == "\n":
            flush(); tokens.append(("NL",)); i += 1; continue
        if c == "\\" and i + 1 < n and src[i + 1] == "\n":
            i += 2; continue  # line continuation
        if c == "#" and word is None:
            while i < n and src[i] != "\n":
                i += 1
            continue
        # redirections, incl. fd-duplication: 2>&1, 1>&2, >&2, &>file, 2>>, ...
        rd = _redir_match(src, i, word is None)
        if rd:
            flush(); tokens.append(("OP", rd[0])); i = rd[1]; continue
        # other operators (longest first)
        two = src[i:i + 2]
        if two in ("&&", "||", ";;", "<<"):
            flush(); tokens.append(("OP", two)); i += 2; continue
        if c in ";&|()":
            flush(); tokens.append(("OP", c)); i += 1; continue
        # word
        start()
        if c == "'":
            j = src.find("'", i + 1)
            if j == -1:
                raise IncompleteInput("unclosed '")
            word.append((src[i + 1:j], "sq")); i = j + 1; continue
        if c == '"':
            j, buf = i + 1, []
            while j < n and src[j] != '"':
                if src[j] == "\\" and j + 1 < n and src[j + 1] in '"\\$`\n':
                    if src[j + 1] == "\n":
                        j += 2; continue
                    buf.append(src[j + 1]); j += 2; continue
                buf.append(src[j]); j += 1
            if j >= n:
                raise IncompleteInput("unclosed \"")
            word.append(("".join(buf), "dq")); i = j + 1; continue
        # unquoted run: read until whitespace/operator/quote, keeping $() ${} `` intact
        seg, j = [], i
        while j < n and src[j] not in " \t\n;&|()<>'\"":
            if src[j] == "\\" and j + 1 < n:
                seg.append(src[j + 1]); j += 2; continue
            if src[j] == "$" and j + 1 < n and src[j + 1] == "(":
                k = _match(src, j + 1, "(", ")")
                seg.append(src[j:k]); j = k; continue
            if src[j] == "$" and j + 1 < n and src[j + 1] == "{":
                k = _match(src, j + 1, "{", "}")
                seg.append(src[j:k]); j = k; continue
            if src[j] == "`":
                k = src.find("`", j + 1)
                if k == -1:
                    raise IncompleteInput("unclosed `")
                seg.append(src[j:k + 1]); j = k + 1; continue
            seg.append(src[j]); j += 1
        word.append(("".join(seg), "raw")); i = j
    flush()
    return tokens


def _match(src, start, op, cl):
    """Return index just past the matching close of op/cl starting at src[start]."""
    depth, i, n = 0, start, len(src)
    while i < n:
        if src[i] == op:
            depth += 1
        elif src[i] == cl:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise IncompleteInput(f"unclosed {op}")


def _redir_match(src, i, at_boundary):
    """Match a redirection operator at src[i]. Returns (op_str, new_i) or None.

    Handles ``>`` ``>>`` ``<`` ``>&`` ``<&`` ``&>`` ``&>>`` with an optional
    leading single-digit fd (only when at a word boundary), so ``2>``,
    ``2>&1``, ``1>&2``, ``>&2``, ``&>file`` all tokenize correctly.
    """
    n = len(src)
    j = i
    if src[j] == "&" and j + 1 < n and src[j + 1] == ">":
        return ("&>>", i + 3) if src[i:i + 3] == "&>>" else ("&>", i + 2)
    fd = ""
    if at_boundary and src[j].isdigit() and j + 1 < n and src[j + 1] in "<>":
        fd = src[j]; j += 1
    if j < n and src[j] == ">":
        if src[j:j + 2] == ">>":
            return (fd + ">>", j + 2)
        if src[j:j + 2] == ">&":
            return (fd + ">&", j + 2)
        return (fd + ">", j + 1)
    if j < n and src[j] == "<":
        if src[j:j + 2] == "<<":
            return None  # heredoc: leave to the two-char handler
        if src[j:j + 2] == "<&":
            return (fd + "<&", j + 2)
        return (fd + "<", j + 1)
    return None


_REDIR_RE = re.compile(r"^(&>>|&>|[0-9]?(?:>>|>&|<&|>|<))$")


def is_redir_op(op):
    return bool(_REDIR_RE.match(op))


def word_text(word):
    return "".join(t for t, _ in word)


def is_unquoted(word):
    return all(m == "raw" for _, m in word)


# ---------------------------------------------------------------------------
# AST
# ---------------------------------------------------------------------------
class Node:
    pass


class Simple(Node):
    def __init__(self, assigns, words, redirects):
        self.assigns = assigns          # list of (name, valueword)
        self.words = words              # list of word
        self.redirects = redirects      # list of (op, targetword)


class Pipeline(Node):
    def __init__(self, cmds, negate=False, timed=False):
        self.cmds = cmds
        self.negate = negate
        self.timed = timed


class AndOr(Node):
    def __init__(self, first):
        self.parts = [(None, first)]    # list of (op, pipeline); op in None/'&&'/'||'


class ListNode(Node):
    def __init__(self):
        self.items = []                 # list of (andor, sep)  sep in ';' '&' '\n'


class If(Node):
    def __init__(self, clauses, els):
        self.clauses = clauses          # list of (cond_list, body_list)
        self.els = els                  # list or None


class For(Node):
    def __init__(self, var, words, body):
        self.var, self.words, self.body = var, words, body


class While(Node):
    def __init__(self, cond, body, until=False):
        self.cond, self.body, self.until = cond, body, until


class Case(Node):
    def __init__(self, word, items):
        self.word, self.items = word, items  # items: list of (patterns, body)


class Group(Node):
    def __init__(self, body, subshell=False):
        self.body, self.subshell = body, subshell


class FuncDef(Node):
    def __init__(self, name, body):
        self.name, self.body = name, body


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------
class Parser:
    def __init__(self, tokens):
        self.toks = tokens
        self.i = 0

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def at_end(self):
        return self.i >= len(self.toks)

    def next(self):
        t = self.toks[self.i]
        self.i += 1
        return t

    def skip_nl(self):
        while self.peek() and self.peek()[0] == "NL":
            self.i += 1

    def _kw(self, tok):
        return tok and tok[0] == "WORD" and is_unquoted(tok[1]) and word_text(tok[1])

    def parse_program(self):
        node = self.parse_list(top=True)
        if not self.at_end():
            t = self.peek()
            raise ShellSyntaxError(f"unexpected token near `{self._describe(t)}'")
        return node

    _TERMINATORS = {"then", "elif", "else", "fi", "do", "done", "esac", "}", ";;"}

    def parse_list(self, top=False):
        lst = ListNode()
        self.skip_nl()
        while not self.at_end():
            t = self.peek()
            if t[0] == "OP" and t[1] in (")", ";;"):
                break
            if self._kw(t) in self._TERMINATORS:
                break
            andor = self.parse_and_or()
            sep = ";"
            t = self.peek()
            if t and t[0] == "OP" and t[1] in (";", "&"):
                sep = t[1]; self.i += 1
            elif t and t[0] == "NL":
                sep = "\n"; self.i += 1
            lst.items.append((andor, sep))
            self.skip_nl()
            t = self.peek()
            if t and ((t[0] == "OP" and t[1] in (")", ";;")) or self._kw(t) in self._TERMINATORS):
                break
        return lst

    def parse_and_or(self):
        ao = AndOr(self.parse_pipeline())
        while True:
            t = self.peek()
            if t and t[0] == "OP" and t[1] in ("&&", "||"):
                self.i += 1
                self.skip_nl()
                ao.parts.append((t[1], self.parse_pipeline()))
            else:
                break
        return ao

    def parse_pipeline(self):
        negate = False
        timed = False
        while True:
            kw = self._kw(self.peek())
            if kw == "!":
                negate = not negate; self.i += 1; self.skip_nl(); continue
            if kw == "time":
                timed = True; self.i += 1
                if self._kw(self.peek()) == "-p":
                    self.i += 1
                self.skip_nl(); continue
            break
        cmds = [self.parse_command()]
        while True:
            t = self.peek()
            if t and t[0] == "OP" and t[1] == "|":
                self.i += 1; self.skip_nl()
                cmds.append(self.parse_command())
            else:
                break
        return Pipeline(cmds, negate, timed)

    def parse_command(self):
        t = self.peek()
        kw = self._kw(t)
        if kw == "if":
            node = self.parse_if()
        elif kw == "for":
            node = self.parse_for()
        elif kw in ("while", "until"):
            node = self.parse_while(until=(kw == "until"))
        elif kw == "case":
            node = self.parse_case()
        elif kw == "{":
            node = self.parse_group()
        elif kw == "function":
            return self.parse_function_kw()
        elif t and t[0] == "OP" and t[1] == "(":
            node = self.parse_subshell()
        # function def:  NAME ( )
        elif (t and t[0] == "WORD" and _NAME_RE.match(word_text(t[1]))
                and self.i + 1 < len(self.toks)
                and self.toks[self.i + 1] == ("OP", "(")):
            return self.parse_function_paren()
        else:
            return self.parse_simple()  # collects its own redirects
        # A compound may be followed by redirects: `{ ...; } > log 2>&1`
        node.redirects = self._collect_redirects()
        return node

    def _collect_redirects(self):
        reds = []
        while True:
            t = self.peek()
            if t and t[0] == "OP" and is_redir_op(t[1]):
                self.i += 1
                tgt = self.peek()
                if not tgt or tgt[0] != "WORD":
                    raise IncompleteInput("redirect") if self.at_end() else ShellSyntaxError("redirect target")
                reds.append((t[1], tgt[1])); self.i += 1
            else:
                break
        return reds

    def _expect_kw(self, kw):
        self.skip_nl()
        t = self.peek()
        if self._kw(t) != kw:
            if self.at_end():
                raise IncompleteInput(f"expected `{kw}'")
            raise ShellSyntaxError(f"expected `{kw}' near `{self._describe(t)}'")
        self.i += 1

    def parse_if(self):
        self._expect_kw("if")
        clauses = []
        cond = self.parse_list()
        self._expect_kw("then")
        body = self.parse_list()
        clauses.append((cond, body))
        els = None
        while self._kw(self.peek()) == "elif":
            self.i += 1
            c = self.parse_list(); self._expect_kw("then"); b = self.parse_list()
            clauses.append((c, b))
        if self._kw(self.peek()) == "else":
            self.i += 1
            els = self.parse_list()
        self._expect_kw("fi")
        return If(clauses, els)

    def parse_for(self):
        self._expect_kw("for")
        self.skip_nl()
        t = self.peek()
        if not (t and t[0] == "WORD"):
            if self.at_end():
                raise IncompleteInput("for")
            raise ShellSyntaxError("for: bad variable name")
        var = word_text(t[1]); self.i += 1
        words = None
        self.skip_nl_inline()
        if self._kw(self.peek()) == "in":
            self.i += 1
            words = []
            while True:
                t = self.peek()
                if t and t[0] == "WORD" and self._kw(t) not in ("do",):
                    words.append(t[1]); self.i += 1
                else:
                    break
            self._consume_seps()
        else:
            self._consume_seps()
        self._expect_kw("do")
        body = self.parse_list()
        self._expect_kw("done")
        return For(var, words, body)

    def skip_nl_inline(self):
        # for/case allow the same-line ';' before in/do
        pass

    def _consume_seps(self):
        while True:
            t = self.peek()
            if t and (t[0] == "NL" or (t[0] == "OP" and t[1] == ";")):
                self.i += 1
            else:
                break

    def parse_while(self, until=False):
        self._expect_kw("until" if until else "while")
        cond = self.parse_list()
        self._expect_kw("do")
        body = self.parse_list()
        self._expect_kw("done")
        return While(cond, body, until)

    def parse_case(self):
        self._expect_kw("case")
        self.skip_nl()
        t = self.peek()
        if not (t and t[0] == "WORD"):
            raise IncompleteInput("case") if self.at_end() else ShellSyntaxError("case")
        word = t[1]; self.i += 1
        self._expect_kw("in")
        items = []
        self.skip_nl()
        while self._kw(self.peek()) != "esac":
            if self.at_end():
                raise IncompleteInput("esac")
            # optional leading (
            if self.peek() == ("OP", "("):
                self.i += 1
            patterns = []
            while True:
                t = self.peek()
                if t and t[0] == "WORD":
                    patterns.append(word_text(t[1])); self.i += 1
                if self.peek() == ("OP", "|"):
                    self.i += 1; continue
                break
            if self.peek() != ("OP", ")"):
                raise IncompleteInput("case )") if self.at_end() else ShellSyntaxError("case: expected )")
            self.i += 1
            body = self.parse_list()
            items.append((patterns, body))
            if self.peek() == ("OP", ";;"):
                self.i += 1
            self.skip_nl()
        self._expect_kw("esac")
        return Case(word, items)

    def parse_group(self):
        self._expect_kw("{")
        body = self.parse_list()
        self._expect_kw("}")
        return Group(body, subshell=False)

    def parse_subshell(self):
        self.i += 1  # (
        body = self.parse_list()
        if self.peek() != ("OP", ")"):
            raise IncompleteInput(")") if self.at_end() else ShellSyntaxError("expected )")
        self.i += 1
        return Group(body, subshell=True)

    def parse_function_kw(self):
        self.i += 1  # function
        self.skip_nl()
        t = self.peek()
        name = word_text(t[1]); self.i += 1
        if self.peek() == ("OP", "("):
            self.i += 1
            if self.peek() == ("OP", ")"):
                self.i += 1
        self.skip_nl()
        body = self.parse_command()
        return FuncDef(name, body)

    def parse_function_paren(self):
        name = word_text(self.next()[1])
        self.i += 1  # (
        if self.peek() != ("OP", ")"):
            raise ShellSyntaxError("expected )")
        self.i += 1
        self.skip_nl()
        body = self.parse_command()
        return FuncDef(name, body)

    def parse_simple(self):
        assigns, words, redirects = [], [], []
        while True:
            t = self.peek()
            if t is None:
                break
            if t[0] == "NL":
                break
            if t[0] == "OP":
                if is_redir_op(t[1]):
                    self.i += 1
                    tgt = self.peek()
                    if not tgt or tgt[0] != "WORD":
                        raise IncompleteInput("redirect") if self.at_end() else ShellSyntaxError("redirect target")
                    redirects.append((t[1], tgt[1])); self.i += 1
                    continue
                break  # ; & | ( ) && || etc end the simple command
            # Reserved words (done, fi, then, ...) only terminate a command in
            # command position (the first word). As arguments -- e.g. `echo done`
            # -- they are ordinary literals.
            if not words and self._kw(t) in self._TERMINATORS:
                break
            # assignment?
            if not words and t[0] == "WORD" and is_unquoted(t[1]):
                m = _ASSIGN_RE.match(word_text(t[1]))
                if m and _NAME_RE.match(m.group(1)):
                    # keep as assignment (value may need expansion) -> re-lex value
                    assigns.append((m.group(1), _relex_value(m.group(2))))
                    self.i += 1
                    continue
            words.append(t[1]); self.i += 1
        if not assigns and not words and not redirects:
            raise ShellSyntaxError("empty command")
        return Simple(assigns, words, redirects)

    def _describe(self, t):
        if t is None:
            return "EOF"
        if t[0] == "WORD":
            return word_text(t[1])
        return t[1] if t[0] == "OP" else "newline"


def _relex_value(text):
    """Turn an assignment RHS string back into a single word (segment list)."""
    toks = lex(text) if text else []
    if not toks:
        return [("", "raw")]
    # everything collapses to one word's segments
    segs = []
    for kind, val in toks:
        if kind == "WORD":
            segs.extend(val)
    return segs or [("", "raw")]


def parse(src: str):
    return Parser(lex(src)).parse_program()


def needs_more(src: str) -> bool:
    try:
        parse(src)
        return False
    except IncompleteInput:
        return True
    except ShellSyntaxError:
        return False
    except Exception:
        return False


# ---------------------------------------------------------------------------
# interpreter
# ---------------------------------------------------------------------------
class Interp:
    def __init__(self, ctx):
        self.ctx = ctx
        self.steps = 0
        self.out_bytes = 0
        self.depth = 0
        self.start = time.time()
        self.funcs = ctx.functions  # persist across a session
        self.exit_shell = False
        self._read_lines = None  # remaining piped lines for the `read` builtin

    # -- guards -----------------------------------------------------------
    def _tick(self):
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise ResourceExceeded("too many operations")
        if time.time() - self.start > MAX_TIME:
            raise ResourceExceeded("execution time limit")

    def _emit(self, text, err=False):
        if not text:
            return
        self.out_bytes += len(text)
        if self.out_bytes > MAX_OUTPUT:
            raise ResourceExceeded("output limit")
        if err:
            self.ctx.write_err(text)
        else:
            self.ctx.term_write(text)

    # -- top level --------------------------------------------------------
    async def run(self, node):
        try:
            await self.exec_list(node)
        except _ExitShell as e:
            self.exit_shell = True
            self.ctx.last_code = e.code
        except (_Break, _Continue):
            pass
        except _Return as e:
            self.ctx.last_code = e.code
        except ResourceExceeded as e:
            self._safe_err(f"{SHELL_NAME}: {e}: aborted\n")
        except RecursionError:
            self._safe_err(f"{SHELL_NAME}: recursion limit: aborted\n")
        return self.exit_shell

    def _safe_err(self, text):
        try:
            self.ctx.write_err(text)
        except Exception:
            pass

    async def exec_list(self, lst):
        code = self.ctx.last_code
        for andor, _sep in lst.items:
            code = await self.exec_and_or(andor)
        return code

    async def exec_and_or(self, ao):
        code = self.ctx.last_code
        first = True
        for op, pipe in ao.parts:
            if not first:
                if op == "&&" and code != 0:
                    continue
                if op == "||" and code == 0:
                    continue
            code = await self.exec_pipeline(pipe)
            self.ctx.last_code = code
            first = False
        return code

    async def exec_pipeline(self, pipe):
        t0 = time.time() if pipe.timed else 0.0
        if len(pipe.cmds) == 1:
            code = await self.exec_command(pipe.cmds[0], None, terminal=True)
        else:
            data = None
            code = 0
            for idx, cmd in enumerate(pipe.cmds):
                is_last = idx == len(pipe.cmds) - 1
                if is_last:
                    prev = self._read_lines
                    self._read_lines = (data or "").splitlines()
                    try:
                        code = await self.exec_command(cmd, data, terminal=True)
                    finally:
                        self._read_lines = prev
                else:
                    data, code = await self.capture_command(cmd, data)
        if pipe.negate:
            code = 0 if code != 0 else 1
        if pipe.timed:
            dt = time.time() - t0
            self.ctx.write_err(f"\nreal\t0m{dt:.3f}s\nuser\t0m{dt * 0.4:.3f}s\nsys\t0m{dt * 0.2:.3f}s\n")
        self.ctx.last_code = code
        return code

    async def capture_command(self, cmd, stdin):
        """Run a command with stdout captured to a string (for pipelines)."""
        buf = []
        with self.ctx.capturing(buf):
            code = await self.exec_command(cmd, stdin, terminal=False)
        out = "".join(buf)
        if len(out) > MAX_VAR:
            out = out[:MAX_VAR]
        return out, code

    # -- command dispatch -------------------------------------------------
    async def exec_command(self, node, stdin, terminal):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            self.depth -= 1
            raise ResourceExceeded("nesting/recursion limit")
        try:
            reds = getattr(node, "redirects", None)
            if reds and isinstance(node, (If, For, While, Case, Group)):
                # Redirect a whole compound: capture both streams, then route.
                out_buf, err_buf = [], []
                with self.ctx.capture_streams(out_buf, err_buf):
                    code = await self._dispatch_node(node, stdin, terminal)
                res = CommandResult(out="".join(out_buf), err="".join(err_buf), code=code)
                return await self._deliver(res, reds, terminal)
            return await self._dispatch_node(node, stdin, terminal)
        finally:
            self.depth -= 1

    async def _dispatch_node(self, node, stdin, terminal):
        if isinstance(node, Simple):
            return await self.exec_simple(node, stdin, terminal)
        if isinstance(node, If):
            return await self.exec_if(node)
        if isinstance(node, For):
            return await self.exec_for(node)
        if isinstance(node, While):
            return await self.exec_while(node)
        if isinstance(node, Case):
            return await self.exec_case(node)
        if isinstance(node, Group):
            return await self.exec_list(node.body)
        if isinstance(node, FuncDef):
            self.funcs[node.name] = node.body
            return 0
        if isinstance(node, Pipeline):
            return await self.exec_pipeline(node)
        return 0

    async def exec_if(self, node):
        for cond, body in node.clauses:
            if await self.exec_list(cond) == 0:
                return await self.exec_list(body)
        if node.els is not None:
            return await self.exec_list(node.els)
        return 0

    async def exec_for(self, node):
        if node.words is None:
            items = self.positional()
        else:
            items = []
            for w in node.words:
                items.extend(await self.expand_word(w))
        code = 0
        it = 0
        for val in items:
            it += 1
            if it > MAX_LOOP_ITERS:
                raise ResourceExceeded("loop iteration limit")
            self.setvar(node.var, val)
            try:
                code = await self.exec_list(node.body)
            except _Continue as e:
                if e.n > 1:
                    raise _Continue(e.n - 1)
                continue
            except _Break as e:
                if e.n > 1:
                    raise _Break(e.n - 1)
                break
        return code

    async def exec_while(self, node):
        code = 0
        it = 0
        while True:
            it += 1
            if it > MAX_LOOP_ITERS:
                raise ResourceExceeded("loop iteration limit")
            self._tick()
            cond = await self.exec_list(node.cond)
            ok = (cond == 0) if not node.until else (cond != 0)
            if not ok:
                break
            try:
                code = await self.exec_list(node.body)
            except _Continue as e:
                if e.n > 1:
                    raise _Continue(e.n - 1)
                continue
            except _Break as e:
                if e.n > 1:
                    raise _Break(e.n - 1)
                break
        return code

    async def exec_case(self, node):
        subject = (await self.expand_word(node.word) or [""])[0]
        for patterns, body in node.items:
            for pat in patterns:
                pat_expanded = (await self.expand_word_noglob(pat_word(pat)) or [""])[0]
                if fnmatch.fnmatchcase(subject, pat_expanded):
                    return await self.exec_list(body)
        return 0

    # -- simple command ---------------------------------------------------
    async def exec_simple(self, node, stdin, terminal):
        self._tick()
        # assignments
        assign_vals = []
        for name, valword in node.assigns:
            val = "".join(await self.expand_word_dq(valword))
            assign_vals.append((name, val))
        # expand argv
        argv = []
        for w in node.words:
            argv.extend(await self.expand_word(w))
        if not argv:
            for name, val in assign_vals:
                self.setvar(name, val)
            # `> file` with no command still creates/truncates the file.
            for op, tgt in node.redirects:
                if op in (">", ">>", "1>", "1>>", "&>", "&>>"):
                    target = "".join(await self.expand_word_dq(tgt))
                    if target not in ("/dev/null", "/dev/stdout", "/dev/stderr"):
                        try:
                            self.ctx.fs.write(target, self.ctx.cwd, "", append=op.endswith(">>"),
                                              mtime=self.ctx.now(), uid=self.ctx.uid, gid=self.ctx.gid)
                        except FSError as e:
                            self._emit(f"{SHELL_NAME}: {target}: {e}\n", err=True)
            return 0
        # temporary env for this command from prefix assignments
        saved = {}
        for name, val in assign_vals:
            saved[name] = self.ctx.env.get(name)
            self.setvar(name, val)
        try:
            return await self._run_argv(argv, node.redirects, stdin, terminal)
        finally:
            for name, prev in saved.items():
                if prev is None:
                    self.ctx.env.pop(name, None)
                else:
                    self.ctx.env[name] = prev

    async def _run_argv(self, argv, redirects, stdin, terminal):
        name, args = argv[0], argv[1:]

        # interpreter builtins (need interpreter state)
        if name in _INTERP_BUILTINS:
            return await _INTERP_BUILTINS[name](self, args, stdin)

        # user-defined function
        if name in self.funcs:
            return await self.call_function(name, args, stdin)

        # sub-shell interpreters:  sh -c '...' / bash -c '...'
        if name in ("sh", "bash", "dash", "ash", "ksh", "zsh"):
            return await self.exec_subshell_cmd(name, args, stdin, terminal)

        # redirect setup for a registry command
        in_data = stdin
        for op, tgt in redirects:
            if op in ("<", "0<"):
                fn = "".join(await self.expand_word_dq(tgt))
                try:
                    in_data = "" if fn == "/dev/null" else self.ctx.fs.read(fn, self.ctx.cwd)
                except FSError as e:
                    self._emit(f"{SHELL_NAME}: {fn}: {e}\n", err=True)
                    return 1

        result = await self.run_registry(name, args, in_data, terminal, redirects)
        return result

    async def _call_handler(self, handler, name, args, stdin):
        try:
            return await handler(self.ctx, list(args), stdin)
        except FSError as e:
            return CommandResult(err=f"{name}: {e}\n", code=1)
        except (_Break, _Continue, _Return, _ExitShell, ResourceExceeded):
            raise
        except Exception as e:
            event_log.event("command_error", session_id=self.ctx.session_id,
                            command=name, error=repr(e))
            return CommandResult(err=f"{name}: {e}\n", code=1)

    async def run_registry(self, name, args, stdin, terminal, redirects):
        # alias (one level)
        if name in self.ctx.aliases and name not in _INTERP_BUILTINS:
            atoks = self.ctx.aliases[name].split()
            if atoks:
                name, args = atoks[0], atoks[1:] + args
        handler = commands.get(name)
        has_out = any(op in (">", ">>", "1>", "1>>", "&>", "&>>") for op, _ in redirects)
        self.ctx.output_is_terminal = terminal and self.ctx.has_pty and not has_out
        if handler is not None:
            # Some commands (wget/curl/ping/apt) stream via term_write instead of
            # returning res.out. When the command is redirected we must capture
            # that stream too, so `wget ... >/dev/null 2>&1` truly suppresses it.
            if terminal and redirects:
                buf = []
                with self.ctx.capturing(buf):
                    res = await self._call_handler(handler, name, args, stdin)
                res = CommandResult(out="".join(buf) + res.out, err=res.err,
                                    code=res.code, exit_shell=res.exit_shell)
            else:
                res = await self._call_handler(handler, name, args, stdin)
            return await self._deliver(res, redirects, terminal)
        # A binary invoked by its full path from a standard bin directory maps
        # to the emulated command of the same name -- bots very commonly call
        # `/bin/uname`, `/usr/bin/curl`, `/bin/./uname` (a `/./` trick to dodge
        # aliases) etc. Without this they'd hit the "dropped binary" branch below
        # and silently do nothing, which is both broken and a dead giveaway.
        if "/" in name:
            norm = posixpath.normpath(name)
            bindir, base = posixpath.split(norm)
            if bindir in _SYSTEM_BIN_DIRS and base and commands.get(base) is not None:
                res = await self._call_handler(commands.get(base), base, args, stdin)
                return await self._deliver(res, redirects, terminal)
        # path execution attempt (dropped binary). Route errors through
        # _deliver so redirections (e.g. `./x 2>&1`) still apply to them.
        if "/" in name:
            st = self.ctx.fs.stat(name, self.ctx.cwd)
            if st is None:
                return await self._deliver(CommandResult(
                    err=f"{SHELL_NAME}: {name}: No such file or directory\n", code=127), redirects, terminal)
            if st.is_dir:
                return await self._deliver(CommandResult(
                    err=f"{SHELL_NAME}: {name}: Is a directory\n", code=126), redirects, terminal)
            if not (st.node["mode"] & 0o111):
                return await self._deliver(CommandResult(
                    err=f"{SHELL_NAME}: {name}: Permission denied\n", code=126), redirects, terminal)
            event_log.event("exec_attempt", session_id=self.ctx.session_id,
                            src_ip=self.ctx.src_ip, path=name, args=args,
                            username=self.ctx.username, cwd=self.ctx.cwd)
            return 0
        event_log.event("unknown_command", session_id=self.ctx.session_id,
                        src_ip=self.ctx.src_ip, command=name, args=args,
                        username=self.ctx.username)
        return await self._deliver(CommandResult(
            err=f"{SHELL_NAME}: {name}: command not found\n", code=127), redirects, terminal)

    async def _deliver(self, res, redirects, terminal):
        # Resolve fd destinations in order so `>f 2>&1` (both to f) and
        # `2>&1 >f` (stderr to terminal, stdout to f) behave like bash. A dest
        # is ('term','out'|'err') or ('file', path, append) or ('closed',).
        fd = {1: ("term", "out"), 2: ("term", "err")}
        for op, tgt in redirects:
            if op.endswith("<") or op.endswith("<&"):
                continue  # input redirects handled in _run_argv
            target = "".join(await self.expand_word_dq(tgt))
            if op in ("&>", "&>>"):
                dest = ("file", target, op == "&>>")
                fd[1] = fd[2] = dest
                continue
            srcfd = int(op[0]) if op and op[0].isdigit() else 1
            core = op[1:] if op and op[0].isdigit() else op
            if core == ">":
                fd[srcfd] = ("file", target, False)
            elif core == ">>":
                fd[srcfd] = ("file", target, True)
            elif core == ">&":
                if target == "1":
                    fd[srcfd] = fd.get(1, ("term", "out"))
                elif target == "2":
                    fd[srcfd] = fd.get(2, ("term", "err"))
                elif target == "-":
                    fd[srcfd] = ("closed",)
                else:  # bash: N>&file
                    fd[srcfd] = ("file", target, False)
        written = set()
        await self._write_fd(fd.get(1, ("term", "out")), res.out, written)
        await self._write_fd(fd.get(2, ("term", "err")), res.err, written)
        if res.exit_shell:
            raise _ExitShell(res.code)
        return res.code

    async def _write_fd(self, dest, data, written):
        kind = dest[0]
        if kind == "closed":
            return
        if kind == "term":
            if data:
                self._emit(data, err=(dest[1] == "err"))
            return
        # file -- created/truncated even when data is empty (like real `cmd > f`)
        _, path, append = dest
        if path in ("/dev/null",):
            return
        if path == "/dev/stdout":
            if data:
                self._emit(data)
            return
        if path == "/dev/stderr":
            if data:
                self._emit(data, err=True)
            return
        if path in written:  # same file opened once; subsequent writes append
            append = True
        written.add(path)
        try:
            self.ctx.fs.write(path, self.ctx.cwd, data, append=append,
                              mtime=self.ctx.now(), uid=self.ctx.uid, gid=self.ctx.gid)
            log_key_write(self.ctx, path, data)
        except FSError as e:
            self._emit(f"{SHELL_NAME}: {path}: {e}\n", err=True)

    async def exec_subshell_cmd(self, name, args, stdin, terminal):
        # sh -c 'script'   /   sh script.sh   /   sh (interactive - no-op)
        i = 0
        script = None
        posargs = []
        while i < len(args):
            a = args[i]
            if a == "-c" and i + 1 < len(args):
                script = args[i + 1]
                posargs = args[i + 2:]
                break
            if a.startswith("-"):
                i += 1
                continue
            # treat as a script file in the VFS
            try:
                script = self.ctx.fs.read(a, self.ctx.cwd)
                posargs = args[i + 1:]
            except FSError:
                self._emit(f"{name}: {a}: No such file or directory\n", err=True)
                return 127
            break
        if script is None:
            return 0  # bare `sh`/`bash`: pretend a subshell opened and exited
        return await self.run_source_frame(script, posargs, terminal)

    async def run_source_frame(self, script, posargs, terminal):
        try:
            node = parse(script)
        except IncompleteInput:
            self._emit(f"{SHELL_NAME}: syntax error: unexpected end of file\n", err=True)
            return 2
        except ShellSyntaxError as e:
            self._emit(f"{SHELL_NAME}: -c: line 1: syntax error: {e}\n", err=True)
            return 2
        saved_pos = self.ctx.positional
        self.ctx.positional = posargs
        try:
            await self.exec_list(node)
            return self.ctx.last_code
        except _ExitShell as e:
            return e.code
        finally:
            self.ctx.positional = saved_pos

    # -- functions --------------------------------------------------------
    async def call_function(self, name, args, stdin):
        self._tick()
        body = self.funcs[name]
        saved_pos = self.ctx.positional
        saved_locals = self.ctx._locals
        self.ctx.positional = list(args)
        self.ctx._locals = {}
        try:
            return await self.exec_command(body, stdin, terminal=True)
        except _Return as e:
            return e.code
        finally:
            # restore locals
            for k, v in self.ctx._locals.items():
                if v is _UNSET:
                    self.ctx.env.pop(k, None)
                else:
                    self.ctx.env[k] = v
            self.ctx._locals = saved_locals
            self.ctx.positional = saved_pos

    # -- variables --------------------------------------------------------
    def positional(self):
        return list(self.ctx.positional)

    def setvar(self, name, val):
        if len(val) > MAX_VAR:
            val = val[:MAX_VAR]
        self.ctx.env[name] = val

    def getvar(self, name):
        if name == "?":
            return str(self.ctx.last_code)
        if name == "$":
            return str(self.ctx.shell_pid)
        if name == "!":
            return ""
        if name == "#":
            return str(len(self.ctx.positional))
        if name == "@" or name == "*":
            return " ".join(self.ctx.positional)
        if name == "0":
            return "bash"
        if name.isdigit():
            idx = int(name) - 1
            return self.ctx.positional[idx] if 0 <= idx < len(self.ctx.positional) else ""
        return self.ctx.env.get(name, "")

    # -- expansion --------------------------------------------------------
    def _tilde_expand(self, word):
        """Expand a leading unquoted ~ / ~user / ~/path to a home directory."""
        if not word or word[0][1] != "raw":
            return word
        t0 = word[0][0]
        if not t0.startswith("~"):
            return word
        i = t0.find("/")
        name = t0[1:i] if i != -1 else t0[1:]
        rest = t0[i:] if i != -1 else ""
        if name == "":
            home = self.ctx.home
        elif name == "root":
            home = "/root"
        else:
            home = f"/home/{name}"
        return [(home + rest, "raw")] + list(word[1:])

    async def expand_word(self, word):
        """Full expansion -> list of fields (splitting + globbing)."""
        word = self._tilde_expand(word)
        frags = []
        for text, mode in word:
            if mode == "sq":
                frags.append((text, False))
            elif mode == "dq":
                for piece in await self._expand_dollars(text, dq=True):
                    frags.append((piece, False))
            else:
                for piece, splittable in await self._expand_raw(text):
                    frags.append((piece, splittable))
        fields = self._split(frags)
        # globbing on unquoted fields
        out = []
        raw_any = any(m == "raw" for _, m in word)
        for f, from_split in fields:
            if raw_any and from_split and any(c in f for c in "*?["):
                g = self._glob(f)
                if g:
                    out.extend(g)
                    continue
            out.append(f)
        # drop a single empty field that came purely from expansion
        if out == [""] and not any(m == "sq" or m == "dq" for _, m in word) and raw_any:
            has_literal = any(t and m == "raw" and "$" not in t and "`" not in t for t, m in word)
            if not has_literal:
                return []
        return out

    async def expand_word_dq(self, word):
        """Expand as if double-quoted (no split/glob) -> list with one joined str."""
        parts = []
        for text, mode in word:
            if mode == "sq":
                parts.append(text)
            else:
                for piece in await self._expand_dollars(text, dq=True):
                    parts.append(piece)
        return ["".join(parts)]

    async def expand_word_noglob(self, word):
        res = await self.expand_word_dq(word)
        return res

    def _split(self, frags):
        fields = [("", False)]
        for text, splittable in frags:
            if not splittable:
                fields[-1] = (fields[-1][0] + text, fields[-1][1])
            else:
                parts = text.split()
                if text and not parts:  # whitespace-only expansion -> field break
                    if fields[-1][0]:
                        fields.append(("", True))
                    continue
                for k, p in enumerate(parts):
                    if k == 0:
                        fields[-1] = (fields[-1][0] + p, True)
                    else:
                        fields.append((p, True))
        return fields

    def _glob(self, pattern):
        dirpart = posixpath.dirname(pattern)
        namepat = posixpath.basename(pattern)
        search = dirpart if dirpart else self.ctx.cwd
        st = self.ctx.fs.stat(search, self.ctx.cwd)
        if st is None or not st.is_dir:
            return None
        matches = []
        for nm, _ in self.ctx.fs.listdir(self.ctx.fs.normalize(search, self.ctx.cwd), "/"):
            if nm.startswith(".") and not namepat.startswith("."):
                continue
            if fnmatch.fnmatch(nm, namepat):
                matches.append(posixpath.join(dirpart, nm) if dirpart else nm)
        return sorted(matches) or None

    async def _expand_raw(self, text):
        """Expand $ / backticks in unquoted text -> [(piece, splittable)]."""
        return await self._scan_dollars(text, dq=False)

    async def _expand_dollars(self, text, dq):
        pieces = [p for p, _ in await self._scan_dollars(text, dq=True)]
        return pieces

    async def _scan_dollars(self, text, dq):
        out = []
        i, n = 0, len(text)
        lit = []

        def flush_lit():
            if lit:
                out.append(("".join(lit), False))
                lit.clear()

        while i < n:
            c = text[i]
            if c == "`":
                flush_lit()
                j = text.find("`", i + 1)
                if j == -1:
                    j = n
                sub = text[i + 1:j]
                out.append((await self.command_sub(sub), not dq))
                i = j + 1
                continue
            if c == "$" and i + 1 < n:
                nx = text[i + 1]
                if nx == "(" and i + 2 < n and text[i + 2] == "(":
                    end = _match(text, i + 1, "(", ")")
                    # $(( ... ))  -> arithmetic ; end points past first ))? handle
                    expr = text[i + 3:end - 2] if text[end - 2:end] == "))" else text[i + 3:end - 1]
                    flush_lit()
                    out.append((str(self.arith(expr)), False))
                    i = end
                    continue
                if nx == "(":
                    end = _match(text, i + 1, "(", ")")
                    sub = text[i + 2:end - 1]
                    flush_lit()
                    out.append((await self.command_sub(sub), not dq))
                    i = end
                    continue
                if nx == "{":
                    end = _match(text, i + 1, "{", "}")
                    inner = text[i + 2:end - 1]
                    flush_lit()
                    out.append((self.param_expand(inner), not dq))
                    i = end
                    continue
                if nx in "?$!#@*" or nx.isdigit():
                    flush_lit()
                    out.append((self.getvar(nx), not dq))
                    i += 2
                    continue
                if nx.isalpha() or nx == "_":
                    j = i + 1
                    while j < n and (text[j].isalnum() or text[j] == "_"):
                        j += 1
                    flush_lit()
                    out.append((self.getvar(text[i + 1:j]), not dq))
                    i = j
                    continue
            lit.append(c)
            i += 1
        flush_lit()
        return out

    def param_expand(self, inner):
        # ${#var}
        if inner.startswith("#") and len(inner) > 1:
            return str(len(self.getvar(inner[1:])))
        # ${var:-word} ${var:=w} ${var:+w} ${var-w} ${var+w}
        for op in (":-", ":=", ":+", ":?", "-", "+", "#", "##", "%", "%%", "/", "//"):
            idx = inner.find(op)
            if idx > 0 and _NAME_RE.match(inner[:idx].split("[")[0] or ""):
                name, rest = inner[:idx], inner[idx + len(op):]
                cur = self.getvar(name)
                if op in (":-", "-"):
                    return cur if cur else rest
                if op in (":=",):
                    if not cur:
                        self.setvar(name, rest)
                        return rest
                    return cur
                if op in (":+", "+"):
                    return rest if cur else ""
                if op == ":?":
                    return cur
                if op in ("#", "##"):
                    return _strip_prefix(cur, rest, greedy=(op == "##"))
                if op in ("%", "%%"):
                    return _strip_suffix(cur, rest, greedy=(op == "%%"))
                if op in ("/", "//"):
                    pat, _, rep = rest.partition("/")
                    return _replace(cur, pat, rep, glob_all=(op == "//"))
        return self.getvar(inner)

    async def command_sub(self, src):
        if self.depth > MAX_DEPTH:
            raise ResourceExceeded("command-substitution depth")
        try:
            node = parse(src)
        except (IncompleteInput, ShellSyntaxError):
            return ""
        buf = []
        with self.ctx.capturing(buf):
            self.depth += 1
            try:
                await self.exec_list(node)
            except (_Break, _Continue):
                pass
            except _Return:
                pass
            except _ExitShell:
                pass
            finally:
                self.depth -= 1
        out = "".join(buf)
        if len(out) > MAX_VAR:
            out = out[:MAX_VAR]
        return out.rstrip("\n")

    # -- arithmetic (safe, no eval) --------------------------------------
    def arith(self, expr):
        try:
            toks = _arith_lex(expr)
            val, pos = self._arith_expr(toks, 0)
            return val
        except ResourceExceeded:
            raise
        except Exception:
            return 0

    def _arith_expr(self, toks, pos):
        return self._arith_ternary(toks, pos)

    def _arith_ternary(self, toks, pos):
        cond, pos = self._arith_or(toks, pos)
        if pos < len(toks) and toks[pos] == "?":
            a, pos = self._arith_ternary(toks, pos + 1)
            if pos < len(toks) and toks[pos] == ":":
                b, pos = self._arith_ternary(toks, pos + 1)
                return (a if cond else b), pos
        return cond, pos

    def _arith_or(self, toks, pos):
        v, pos = self._arith_and(toks, pos)
        while pos < len(toks) and toks[pos] == "||":
            r, pos = self._arith_and(toks, pos + 1)
            v = 1 if (v or r) else 0
        return v, pos

    def _arith_and(self, toks, pos):
        v, pos = self._arith_cmp(toks, pos)
        while pos < len(toks) and toks[pos] == "&&":
            r, pos = self._arith_cmp(toks, pos + 1)
            v = 1 if (v and r) else 0
        return v, pos

    def _arith_cmp(self, toks, pos):
        v, pos = self._arith_add(toks, pos)
        while pos < len(toks) and toks[pos] in ("==", "!=", "<", ">", "<=", ">="):
            op = toks[pos]
            r, pos = self._arith_add(toks, pos + 1)
            v = int(_cmp(op, v, r))
        return v, pos

    def _arith_add(self, toks, pos):
        v, pos = self._arith_mul(toks, pos)
        while pos < len(toks) and toks[pos] in ("+", "-"):
            op = toks[pos]
            r, pos = self._arith_mul(toks, pos + 1)
            v = v + r if op == "+" else v - r
        return v, pos

    def _arith_mul(self, toks, pos):
        v, pos = self._arith_unary(toks, pos)
        while pos < len(toks) and toks[pos] in ("*", "/", "%"):
            op = toks[pos]
            r, pos = self._arith_unary(toks, pos + 1)
            if op == "*":
                v = v * r
                if abs(v) > 10 ** 18:
                    raise ResourceExceeded("arithmetic overflow")
            elif op == "/":
                v = int(v / r) if r != 0 else 0
            else:
                v = v % r if r != 0 else 0
        return v, pos

    def _arith_unary(self, toks, pos):
        if pos < len(toks) and toks[pos] in ("-", "+", "!", "~"):
            op = toks[pos]
            v, pos = self._arith_unary(toks, pos + 1)
            if op == "-":
                return -v, pos
            if op == "+":
                return v, pos
            if op == "!":
                return (0 if v else 1), pos
            return ~v, pos
        return self._arith_power(toks, pos)

    def _arith_power(self, toks, pos):
        base, pos = self._arith_atom(toks, pos)
        if pos < len(toks) and toks[pos] == "**":
            exp, pos = self._arith_unary(toks, pos + 1)  # right associative
            if exp < 0:
                return 0, pos
            if exp > 1024 or (abs(base) > 1 and exp * max(1, len(str(abs(base)))) > 400):
                raise ResourceExceeded("arithmetic overflow")
            return base ** exp, pos
        return base, pos

    def _arith_atom(self, toks, pos):
        t = toks[pos]
        if t == "(":
            v, pos = self._arith_expr(toks, pos + 1)
            if pos < len(toks) and toks[pos] == ")":
                pos += 1
            return v, pos
        if isinstance(t, int):
            return t, pos + 1
        # variable name
        val = self.getvar(t)
        try:
            return int(val), pos + 1
        except (ValueError, TypeError):
            return 0, pos + 1

    # -- interpreter builtins --------------------------------------------
    async def _bi_source(self, args, stdin):
        if not args:
            return 0
        try:
            script = self.ctx.fs.read(args[0], self.ctx.cwd)
        except FSError:
            self._emit(f"{SHELL_NAME}: {args[0]}: No such file or directory\n", err=True)
            return 1
        try:
            node = parse(script)
        except Exception:
            return 2
        await self.exec_list(node)
        return self.ctx.last_code


_UNSET = object()


# module-level builtin wrappers (need the Interp instance)
async def _b_break(self, args, stdin):
    raise _Break(int(args[0]) if args and args[0].isdigit() else 1)


async def _b_continue(self, args, stdin):
    raise _Continue(int(args[0]) if args and args[0].isdigit() else 1)


async def _b_return(self, args, stdin):
    raise _Return(int(args[0]) if args and args[0].lstrip("-").isdigit() else self.ctx.last_code)


async def _b_exit(self, args, stdin):
    raise _ExitShell(int(args[0]) if args and args[0].lstrip("-").isdigit() else self.ctx.last_code)


async def _b_shift(self, args, stdin):
    n = int(args[0]) if args and args[0].isdigit() else 1
    self.ctx.positional = self.ctx.positional[n:]
    return 0


async def _b_noop_job(self, args, stdin):
    # Job-control / misc bash builtins we don't model but that real bash has, so
    # their absence isn't a tell. `disown` in particular terminates malware
    # launch lines (`./x & disown`); without it the line errored and stood out.
    return 0


async def _b_local(self, args, stdin):
    for a in args:
        name, eq, val = a.partition("=")
        if not _NAME_RE.match(name):
            continue
        if name not in self.ctx._locals:
            self.ctx._locals[name] = self.ctx.env.get(name, _UNSET)
        if eq:
            self.setvar(name, await self.command_sub_str(val))
        else:
            self.ctx.env.pop(name, None)
    return 0


async def _b_eval(self, args, stdin):
    src = " ".join(args)
    if not src.strip():
        return 0
    try:
        node = parse(src)
    except IncompleteInput:
        self._emit(f"{SHELL_NAME}: eval: syntax error: unexpected end of file\n", err=True)
        return 2
    except ShellSyntaxError as e:
        self._emit(f"{SHELL_NAME}: eval: {e}\n", err=True)
        return 2
    await self.exec_list(node)
    return self.ctx.last_code


async def _b_read(self, args, stdin):
    names = [a for a in args if not a.startswith("-")]
    raw = "-r" in args
    if self._read_lines is not None:
        if not self._read_lines:
            return 1  # pipe exhausted -> ends a `while read` loop
        line = self._read_lines.pop(0)
    elif stdin:
        line = stdin.split("\n", 1)[0]
    elif self.ctx.output_is_terminal:
        line = await self.ctx.read_line()
        if line is None:
            return 1
    else:
        line = ""
    if not raw:
        line = line.replace("\\", "")
    if not names:
        self.setvar("REPLY", line)
        return 0
    parts = line.split()
    for k, nm in enumerate(names):
        if k == len(names) - 1:
            self.setvar(nm, " ".join(parts[k:]))
        else:
            self.setvar(nm, parts[k] if k < len(parts) else "")
    return 0


# small helper so _b_local can expand a value
async def _command_sub_str(self, text):
    frags = await self._scan_dollars(text, dq=True)
    return "".join(p for p, _ in frags)


Interp.command_sub_str = _command_sub_str

_INTERP_BUILTINS = {
    "break": _b_break, "continue": _b_continue, "return": _b_return,
    "exit": _b_exit, "logout": _b_exit, "shift": _b_shift, "local": _b_local,
    "eval": _b_eval, "read": _b_read, ".": Interp._bi_source, "source": Interp._bi_source,
    "disown": _b_noop_job, "wait": _b_noop_job, "bg": _b_noop_job,
    "fg": _b_noop_job, "hash": _b_noop_job,
}


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def pat_word(pat):
    return [(pat, "raw")]


def _cmp(op, a, b):
    return {"==": a == b, "!=": a != b, "<": a < b, ">": a > b,
            "<=": a <= b, ">=": a >= b}[op]


def _strip_prefix(s, pat, greedy):
    pat = fnmatch.translate(pat)[:-2]  # drop \Z
    if greedy:
        for k in range(len(s), -1, -1):
            if re.fullmatch(pat, s[:k]):
                return s[k:]
    else:
        for k in range(0, len(s) + 1):
            if re.fullmatch(pat, s[:k]):
                return s[k:]
    return s


def _strip_suffix(s, pat, greedy):
    tpat = fnmatch.translate(pat)[:-2]
    if greedy:
        for k in range(0, len(s) + 1):
            if re.fullmatch(tpat, s[k:]):
                return s[:k]
    else:
        for k in range(len(s), -1, -1):
            if re.fullmatch(tpat, s[k:]):
                return s[:k]
    return s


def _replace(s, pat, rep, glob_all):
    try:
        rpat = fnmatch.translate(pat)[:-2]
        return re.sub(rpat, rep.replace("\\", "\\\\"), s, count=0 if glob_all else 1)
    except re.error:
        return s


def _arith_lex(expr):
    toks = []
    i, n = 0, len(expr)
    while i < n:
        c = expr[i]
        if c in " \t":
            i += 1; continue
        if c.isdigit():
            j = i
            while j < n and (expr[j].isdigit() or expr[j] in "xXaAbBcCdDeEfF"):
                j += 1
            try:
                toks.append(int(expr[i:j], 0))
            except ValueError:
                toks.append(0)
            i = j; continue
        if c.isalpha() or c == "_":
            j = i
            while j < n and (expr[j].isalnum() or expr[j] == "_"):
                j += 1
            toks.append(expr[i:j]); i = j; continue
        two = expr[i:i + 2]
        if two in ("==", "!=", "<=", ">=", "&&", "||", "**", "<<", ">>"):
            toks.append(two); i += 2; continue
        if c in "+-*/%()!~<>?:&|^":
            toks.append(c); i += 1; continue
        i += 1
    return toks


# ---------------------------------------------------------------------------
# public entry points
# ---------------------------------------------------------------------------
async def execute(ctx, source, elevate_to=None):
    """Parse and run a complete shell input. Returns True if the shell exits."""
    restore = None
    if elevate_to is not None:
        restore = ctx.snapshot_identity()
        ctx.set_identity(elevate_to[1])
    try:
        try:
            node = parse(source)
        except IncompleteInput:
            ctx.write_err(f"{SHELL_NAME}: syntax error: unexpected end of file\n")
            ctx.last_code = 2
            return False
        except ShellSyntaxError as e:
            ctx.write_err(f"{SHELL_NAME}: syntax error near `{e}'\n")
            ctx.last_code = 2
            return False
        interp = Interp(ctx)
        return await interp.run(node)
    finally:
        if restore is not None:
            ctx.restore_identity(restore)
