"""Raw-terminal input for interactive PTY sessions.

asyncssh's built-in line editor is disabled server-wide (``line_editor=False``),
so we read raw keystrokes and do our own echo, cursor movement, history and --
crucially -- Ctrl-C handling. That is what lets Ctrl-C actually interrupt the
current line (and a running command), and what lets a full-screen program like
``vi`` take over the terminal.

Nothing here executes attacker input. It only edits an in-memory string and
writes escape sequences back to the terminal.
"""
from __future__ import annotations

import asyncio

import asyncssh

# Sentinels returned by edit_line() alongside a normal string.
INTERRUPT = object()   # Ctrl-C: discard the line, draw a fresh prompt
EOF = object()         # Ctrl-D on an empty line: end of input (logout)

# Symbolic key names produced by KeyReader.read_key().
K_ENTER = "ENTER"; K_BS = "BS"; K_TAB = "TAB"; K_EOF = "EOF"; K_IGN = "IGN"
K_CC = "CC"; K_CD = "CD"; K_CA = "CA"; K_CE = "CE"; K_CU = "CU"; K_CK = "CK"
K_CW = "CW"; K_CL = "CL"; K_ESC = "ESC"; K_CHAR = "CHAR"; K_CTRL = "CTRL"
K_UP = "UP"; K_DOWN = "DOWN"; K_LEFT = "LEFT"; K_RIGHT = "RIGHT"
K_HOME = "HOME"; K_END = "END"; K_DEL = "DEL"; K_INS = "INS"
K_PGUP = "PGUP"; K_PGDN = "PGDN"

_CSI_FINAL = {
    "A": K_UP, "B": K_DOWN, "C": K_RIGHT, "D": K_LEFT,
    "H": K_HOME, "F": K_END,
}
_CSI_TILDE = {
    "1": K_HOME, "7": K_HOME, "4": K_END, "8": K_END,
    "3": K_DEL, "2": K_INS, "5": K_PGUP, "6": K_PGDN,
}


class KeyReader:
    """Decodes the raw SSH input stream into one logical key at a time."""

    def __init__(self, session) -> None:
        self.s = session
        self.buf = ""
        self.closed = False

    async def _fill(self, timeout=None) -> bool:
        while True:
            try:
                coro = self.s.process.stdin.read(1024)
                data = await (asyncio.wait_for(coro, timeout) if timeout else coro)
            except asyncio.TimeoutError:
                raise
            except asyncssh.TerminalSizeChanged:
                self.s._update_size()
                continue
            except (EOFError, ConnectionError, OSError, asyncssh.ProtocolError,
                    asyncssh.BreakReceived, asyncssh.SignalReceived):
                self.closed = True
                return False
            if not data:
                self.closed = True
                return False
            self.buf += data
            return True

    async def _getch(self):
        if not self.buf and not await self._fill():
            return None
        c, self.buf = self.buf[0], self.buf[1:]
        return c

    async def _peek(self):
        """Next char if it arrives within a short window, else None.

        Used to tell a lone ESC (e.g. leaving vi insert mode) from the start of
        an escape sequence like an arrow key, which arrives as one burst.
        """
        if self.buf:
            return self.buf[0]
        try:
            ok = await self._fill(timeout=0.05)
        except asyncio.TimeoutError:
            return None
        return self.buf[0] if (ok and self.buf) else None

    async def read_key(self):
        c = await self._getch()
        if c is None:
            return (K_EOF, "")
        if c in ("\r", "\n"):
            # Swallow the \n of a CRLF pair so Enter isn't seen twice.
            if c == "\r" and self.buf[:1] == "\n":
                self.buf = self.buf[1:]
            return (K_ENTER, "")
        if c in ("\x7f", "\x08"):
            return (K_BS, "")
        simple = {"\x03": K_CC, "\x04": K_CD, "\x01": K_CA, "\x05": K_CE,
                  "\x15": K_CU, "\x0b": K_CK, "\x17": K_CW, "\x0c": K_CL,
                  "\t": K_TAB}
        if c in simple:
            return (simple[c], "")
        if c == "\x1b":
            return await self._read_escape()
        if ord(c) < 0x20:
            # Any other control char: expose it as Ctrl-<letter> (e.g. \x06 ->
            # ('CTRL','F')). The line editor ignores these; vi uses them.
            return (K_CTRL, chr(ord(c) + 0x40))
        return (K_CHAR, c)

    async def _read_escape(self):
        nxt = await self._peek()
        if nxt is None:
            return (K_ESC, "")
        if nxt in ("[", "O"):
            await self._getch()
            params = ""
            while True:
                c = await self._peek()
                if c is None:
                    return (K_ESC, "")
                await self._getch()
                if c.isalpha() or c == "~":
                    if c == "~":
                        return (_CSI_TILDE.get(params, K_IGN), "")
                    return (_CSI_FINAL.get(c, K_IGN), "")
                params += c
                if len(params) > 8:
                    return (K_IGN, "")
        # ESC followed by a normal char = Alt-<key>; ignore the modifier.
        ch = await self._getch()
        return (K_CHAR, ch) if ch and ord(ch) >= 0x20 else (K_ESC, "")


async def edit_line(session, get_key, prompt_str: str, *,
                    echo: bool = True, history=None, complete=True):
    """Read one edited line. Returns a str, or INTERRUPT / EOF sentinels.

    ``get_key`` is an async callable returning ``(kind, text)`` -- normally the
    session's key-pump queue, so a single reader owns the input stream.
    """
    w = lambda s: session.term_write(s, record=False)
    if prompt_str:
        w(prompt_str)
    buf, pos = "", 0
    hist = list(history) if history else []
    hidx = len(hist)
    stash = ""

    def show(ch):
        return ch if echo else ""

    def redraw_tail(from_pos):
        # rewrite buf[from_pos:], then park the cursor back at `pos`.
        if not echo:
            return
        tail = buf[from_pos:]
        w(tail + "\x1b[K")
        back = len(buf) - pos
        if back:
            w(f"\x1b[{back}D")

    def replace(new):
        nonlocal buf, pos
        if echo:
            if pos:
                w(f"\x1b[{pos}D")
            w("\x1b[K")
            w(new)
        buf, pos = new, len(new)

    while True:
        kind, text = await get_key()
        if kind == K_EOF:
            return EOF if not buf else INTERRUPT
        if kind == K_ENTER:
            w("\r\n")
            return buf
        if kind == K_CC:
            w("^C\r\n" if echo else "\r\n")
            return INTERRUPT
        if kind == K_CD:
            if not buf:
                return EOF
            if pos < len(buf):  # delete char under cursor
                buf = buf[:pos] + buf[pos + 1:]
                redraw_tail(pos)
            continue
        if kind == K_CHAR:
            buf = buf[:pos] + text + buf[pos:]
            pos += 1
            if echo:
                w(text)
                if pos < len(buf):     # mid-line insert: rewrite the tail
                    redraw_tail(pos)
            continue
        if kind == K_BS:
            if pos > 0:
                buf = buf[:pos - 1] + buf[pos:]
                pos -= 1
                if echo:
                    w("\b")
                    redraw_tail(pos)
            continue
        if kind == K_DEL:
            if pos < len(buf):
                buf = buf[:pos] + buf[pos + 1:]
                redraw_tail(pos)
            continue
        if kind == K_LEFT:
            if pos > 0:
                pos -= 1
                w("\b")
            continue
        if kind == K_RIGHT:
            if pos < len(buf):
                w(show(buf[pos]))
                pos += 1
            continue
        if kind in (K_HOME, K_CA):
            if pos > 0 and echo:
                w(f"\x1b[{pos}D")
            pos = 0
            continue
        if kind in (K_END, K_CE):
            if pos < len(buf):
                w(show(buf[pos:]))
                pos = len(buf)
            continue
        if kind == K_CU:  # kill from start of line to cursor
            if pos > 0:
                removed = pos
                buf = buf[pos:]
                pos = 0
                if echo:
                    w(f"\x1b[{removed}D")
                    redraw_tail(0)
            continue
        if kind == K_CK:  # kill from cursor to end
            if pos < len(buf):
                buf = buf[:pos]
                if echo:
                    w("\x1b[K")
            continue
        if kind == K_CW:  # delete the word before the cursor
            if pos > 0:
                i = pos
                while i > 0 and buf[i - 1] == " ":
                    i -= 1
                while i > 0 and buf[i - 1] != " ":
                    i -= 1
                removed = pos - i
                buf = buf[:i] + buf[pos:]
                pos = i
                if echo:
                    w(f"\x1b[{removed}D")
                    redraw_tail(pos)
            continue
        if kind == K_CL:  # clear screen, redraw prompt + line
            if echo:
                w("\x1b[H\x1b[2J")
                w(prompt_str + buf)
                back = len(buf) - pos
                if back:
                    w(f"\x1b[{back}D")
            continue
        if kind == K_UP:
            if hidx > 0:
                if hidx == len(hist):
                    stash = buf
                hidx -= 1
                replace(hist[hidx])
            continue
        if kind == K_DOWN:
            if hidx < len(hist):
                hidx += 1
                replace(hist[hidx] if hidx < len(hist) else stash)
            continue
        if kind == K_TAB and complete and echo:
            new_buf, new_pos = _complete(session, buf, pos)
            if new_buf != buf:
                # re-render from scratch: home, clear, rewrite, position
                if pos:
                    w(f"\x1b[{pos}D")
                w("\x1b[K")
                w(new_buf)
                buf, pos = new_buf, len(new_buf)
                back = len(buf) - new_pos
                if back:
                    w(f"\x1b[{back}D")
                    pos = new_pos
            continue
        # K_ESC, K_IGN, K_INS, K_PGUP, K_PGDN: no-op at the prompt
        continue


def _complete(session, buf, pos):
    """Very small tab completion: command names for the first word, path names
    otherwise. Returns (new_buf, new_cursor)."""
    from . import commands
    left = buf[:pos]
    # the token under the cursor
    start = max(left.rfind(" "), left.rfind("|"), left.rfind(";"),
                left.rfind("&"), left.rfind("(")) + 1
    token = left[start:]
    if not token:
        return buf, pos
    first_word = start == 0 or left[:start].strip() in ("", "sudo", "time")
    cands = []
    if first_word and "/" not in token:
        cands = [n for n in commands.all_names() if n.startswith(token)]
    else:
        cands = _path_candidates(session, token)
    if not cands:
        return buf, pos
    if len(cands) == 1:
        comp = cands[0]
        suffix = comp[len(token):]
        add = suffix + (" " if first_word and "/" not in comp else "")
        new = buf[:pos] + add + buf[pos:]
        return new, pos + len(add)
    common = _common_prefix(cands)
    if len(common) > len(token):
        add = common[len(token):]
        return buf[:pos] + add + buf[pos:], pos + len(add)
    return buf, pos


def _path_candidates(session, token):
    import posixpath
    d = posixpath.dirname(token)
    base = posixpath.basename(token)
    listing_dir = d if d else session.cwd
    try:
        entries = session.fs.listdir(listing_dir, session.cwd)
    except Exception:
        return []
    out = []
    for name, node in entries:
        if name.startswith(base):
            full = posixpath.join(d, name) if d else name
            if node.get("type") == "dir":
                full += "/"
            out.append(full)
    return out


def _common_prefix(items):
    if not items:
        return ""
    s1, s2 = min(items), max(items)
    for i, c in enumerate(s1):
        if c != s2[i]:
            return s1[:i]
    return s1
