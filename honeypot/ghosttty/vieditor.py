"""A full-screen vi/vim emulator over the SSH PTY.

Renders to the alternate screen buffer with ANSI escapes and reads raw
keystrokes from the session key pump, so `vi somefile` behaves like the real
thing: modal editing, hjkl / word motions, i/a/o insert, dd/x/yy/p, undo,
`:w`/`:q`/`:wq`, `/`-search and a status line. It edits only the in-memory
virtual filesystem -- nothing is executed and nothing escapes the sandbox.

It is intentionally a *subset* of vim (enough to convince a human poking around
and to let bot `sed -i`-style edits' interactive cousins work), not a complete
reimplementation.
"""
from __future__ import annotations

from . import lineedit as le

# escape helpers
_HIDE, _SHOW = "\x1b[?25l", "\x1b[?25h"
_ALT_ON, _ALT_OFF = "\x1b[?1049h", "\x1b[?1049l"
_CLR = "\x1b[2J"


def _expand_tabs(s, tabstop=8):
    out = []
    col = 0
    for ch in s:
        if ch == "\t":
            n = tabstop - (col % tabstop)
            out.append(" " * n)
            col += n
        else:
            out.append(ch)
            col += 1
    return "".join(out)


class Vi:
    def __init__(self, ctx, filename, program="vim"):
        self.ctx = ctx
        self.fname = filename
        self.program = program
        self.lines = [""]
        self.cy = self.cx = self.top = 0
        self.mode = "normal"          # normal | insert | command | search
        self.cmd = ""                 # ':' / '/' buffer
        self.msg = ""
        self.pending = ""             # pending normal-mode keys (operators/counts)
        self.number = False
        self.quit = False
        self.modified = False
        self.reg = ""                 # yank/delete register
        self.reg_linewise = True
        self.undo = []
        self.redo = []
        self.last_search = ""
        self.search_dir = 1
        self.width = max(20, ctx.term_width or 80)
        self.height = max(4, ctx.term_height or 24)
        self.readonly = False
        self.existed = False

    # -- file ------------------------------------------------------------
    def load(self):
        fs, cwd = self.ctx.fs, self.ctx.cwd
        if self.fname and fs.is_file(self.fname, cwd):
            try:
                data = fs.read(self.fname, cwd)
                self.lines = data.split("\n")
                if self.lines and self.lines[-1] == "":
                    self.lines.pop()
                if not self.lines:
                    self.lines = [""]
                self.existed = True
                self.msg = f'"{self.fname}" {len(self.lines)}L, {len(data)}B'
                return
            except Exception:
                pass
        if self.fname:
            self.msg = f'"{self.fname}" [New File]'
        else:
            self.msg = ""

    def save(self, name=None):
        name = name or self.fname
        if not name:
            self.msg = "E32: No file name"
            return False
        content = "\n".join(self.lines) + "\n"
        try:
            self.ctx.fs.write(name, self.ctx.cwd, content, mtime=self.ctx.now(),
                              uid=self.ctx.uid, gid=self.ctx.gid)
        except Exception as exc:
            self.msg = f"E212: Can't open file for writing ({exc})"
            return False
        self.modified = False
        nb = len(content)
        self.msg = f'"{name}" {len(self.lines)}L, {nb}B written'
        try:
            from .logging_utils import event_log
            event_log.event("file_write", session_id=self.ctx.session_id,
                            src_ip=self.ctx.src_ip, username=self.ctx.username,
                            path=name, cwd=self.ctx.cwd, via=self.program)
        except Exception:
            pass
        return True

    # -- undo ------------------------------------------------------------
    def snapshot(self):
        self.undo.append((list(self.lines), self.cy, self.cx))
        if len(self.undo) > 200:
            self.undo.pop(0)
        self.redo.clear()

    def do_undo(self):
        if not self.undo:
            self.msg = "Already at oldest change"
            return
        self.redo.append((list(self.lines), self.cy, self.cx))
        self.lines, self.cy, self.cx = self.undo.pop()
        self.clamp()
        self.msg = ""

    def do_redo(self):
        if not self.redo:
            self.msg = "Already at newest change"
            return
        self.undo.append((list(self.lines), self.cy, self.cx))
        self.lines, self.cy, self.cx = self.redo.pop()
        self.clamp()

    # -- geometry --------------------------------------------------------
    def gutter(self):
        if not self.number:
            return 0
        return max(4, len(str(len(self.lines))) + 1)

    def text_rows(self):
        return self.height - 1

    def clamp(self):
        self.cy = max(0, min(self.cy, len(self.lines) - 1))
        line = self.lines[self.cy]
        hi = len(line) if self.mode == "insert" else max(0, len(line) - 1)
        self.cx = max(0, min(self.cx, hi))

    def scroll(self):
        tr = self.text_rows()
        if self.cy < self.top:
            self.top = self.cy
        elif self.cy >= self.top + tr:
            self.top = self.cy - tr + 1
        self.top = max(0, min(self.top, max(0, len(self.lines) - 1)))

    # -- rendering -------------------------------------------------------
    def render(self):
        self.clamp()
        self.scroll()
        gw = self.gutter()
        tr = self.text_rows()
        out = [_HIDE]
        for r in range(tr):
            li = self.top + r
            out.append(f"\x1b[{r + 1};1H\x1b[K")
            if li < len(self.lines):
                if self.number:
                    out.append(f"\x1b[38;5;240m{li + 1:>{gw - 1}} \x1b[0m")
                avail = self.width - gw
                out.append(_expand_tabs(self.lines[li])[:avail])
            else:
                out.append("\x1b[38;5;27m~\x1b[0m")
        out.append(f"\x1b[{self.height};1H\x1b[K")
        out.append(self._statusline())
        # place the cursor
        if self.mode in ("command", "search"):
            sr, sc = self.height, len(self.cmd) + 2
        else:
            sr = self.cy - self.top + 1
            sc = gw + len(_expand_tabs(self.lines[self.cy][:self.cx])) + 1
        out.append(f"\x1b[{sr};{sc}H{_SHOW}")
        self.ctx.term_write("".join(out), record=False)

    def _statusline(self):
        if self.mode == "command":
            return (":" + self.cmd)[:self.width - 1]
        if self.mode == "search":
            return (("/" if self.search_dir > 0 else "?") + self.cmd)[:self.width - 1]
        if self.mode == "insert":
            left = "-- INSERT --"
        elif self.msg:
            left = self.msg
        else:
            left = ""
        col = self.cx + 1
        ruler = f"{self.cy + 1},{col}"
        if len(self.lines) <= self.text_rows():
            pos = "All"
        elif self.top == 0:
            pos = "Top"
        elif self.top + self.text_rows() >= len(self.lines):
            pos = "Bot"
        else:
            pos = f"{int(self.top * 100 / max(1, len(self.lines) - self.text_rows()))}%"
        right = f"{ruler:<14}{pos}"
        pad = self.width - len(left) - len(right) - 1
        return (left + " " * max(1, pad) + right)[:self.width - 1]

    # -- main loop -------------------------------------------------------
    async def run(self):
        self.load()
        self.ctx._trap_interrupt = True
        self.ctx.term_write(_ALT_ON + _CLR, record=False)
        try:
            self.render()
            while not self.quit:
                kind, text = await self.ctx._get_key()
                if kind == le.K_EOF:
                    break
                if kind == le.K_CTRL and text == "L":
                    self.ctx.term_write(_CLR, record=False)
                    self.render()
                    continue
                if self.mode == "normal":
                    self.on_normal(kind, text)
                elif self.mode == "insert":
                    self.on_insert(kind, text)
                elif self.mode in ("command", "search"):
                    self.on_cmdline(kind, text)
                if not self.quit:
                    self.render()
        finally:
            self.ctx._trap_interrupt = False
            self.ctx.term_write(_SHOW + _ALT_OFF, record=False)

    # -- normal mode -----------------------------------------------------
    def on_normal(self, kind, text):
        # arrows / editing keys map to motions
        arrow = {le.K_UP: "k", le.K_DOWN: "j", le.K_LEFT: "h", le.K_RIGHT: "l",
                 le.K_HOME: "0", le.K_END: "$"}
        if kind in arrow:
            self.pending = ""
            self._motion(arrow[kind])
            return
        if kind == le.K_ENTER:
            self.pending = ""
            self.cy = min(self.cy + 1, len(self.lines) - 1)
            self.cx = self._first_nonblank(self.cy)
            return
        if kind == le.K_BS:
            self.pending = ""
            self._motion("h")
            return
        if kind == le.K_ESC or kind == le.K_CC:
            self.pending = ""
            self.msg = ""
            return
        if kind == le.K_CD:
            self._scroll_half(1); return
        if kind == le.K_CU:
            self._scroll_half(-1); return
        if kind == le.K_CTRL and text == "F":
            self._scroll_page(1); return
        if kind == le.K_CTRL and text == "B":
            self._scroll_page(-1); return
        if kind == le.K_CTRL and text == "R":
            self.do_redo(); return
        if kind == le.K_CTRL and text == "G":
            self.msg = f'"{self.fname or "[No Name]"}" {len(self.lines)} lines'; return
        if kind != le.K_CHAR:
            return
        self.pending += text
        self._exec_normal()

    def _exec_normal(self):
        p = self.pending
        # split optional count
        i = 0
        while i < len(p) and p[i].isdigit() and not (i == 0 and p[i] == "0"):
            i += 1
        count = int(p[:i]) if i else 1
        rest = p[i:]
        if not rest:
            return  # waiting for a command after the count
        c = rest[0]

        # operators that need a motion / second char
        if c in "dcy":
            if len(rest) < 2:
                return  # wait for motion
            self._operator(c, rest[1:], count)
            self.pending = ""
            return
        if c == "g":
            if len(rest) < 2:
                return
            if rest[1] == "g":
                self.cy = min(count - 1, len(self.lines) - 1) if i else 0
                self.cx = self._first_nonblank(self.cy)
            self.pending = ""
            return
        if c == "r":
            if len(rest) < 2:
                return
            self._replace_char(rest[1], count)
            self.pending = ""
            return
        if c in "ftFT":
            if len(rest) < 2:
                return
            self._find_char(c, rest[1], count)
            self.pending = ""
            return
        if c == "Z":
            if len(rest) < 2:
                return
            if rest[1] == "Z":
                self.save(); self.quit = True
            elif rest[1] == "Q":
                self.quit = True
            self.pending = ""
            return

        self.pending = ""
        self._simple_normal(c, count)

    def _simple_normal(self, c, count):
        if c in "hjkl":
            for _ in range(count):
                self._motion(c)
        elif c in "0^$":
            self._motion(c)
        elif c in "wbe":
            for _ in range(count):
                self._word_motion(c)
        elif c == "G":
            self.cy = len(self.lines) - 1
            self.cx = self._first_nonblank(self.cy)
        elif c == "x":
            self._delete_chars(count)
        elif c == "X":
            if self.cx > 0:
                self.snapshot()
                for _ in range(count):
                    if self.cx > 0:
                        self.cx -= 1
                        ln = self.lines[self.cy]
                        self.lines[self.cy] = ln[:self.cx] + ln[self.cx + 1:]
                        self.modified = True
        elif c == "D":
            self.snapshot()
            self.lines[self.cy] = self.lines[self.cy][:self.cx]
            self.modified = True
        elif c == "C":
            self.snapshot()
            self.lines[self.cy] = self.lines[self.cy][:self.cx]
            self.modified = True
            self.mode = "insert"
        elif c == "s":
            self.snapshot()
            self._delete_chars(count, snapshot=False)
            self.mode = "insert"
        elif c == "S":
            self.snapshot()
            self.lines[self.cy] = ""
            self.cx = 0
            self.modified = True
            self.mode = "insert"
        elif c == "~":
            self.snapshot()
            ln = self.lines[self.cy]
            if self.cx < len(ln):
                ch = ln[self.cx]
                ch = ch.lower() if ch.isupper() else ch.upper()
                self.lines[self.cy] = ln[:self.cx] + ch + ln[self.cx + 1:]
                self.cx = min(self.cx + 1, max(0, len(self.lines[self.cy]) - 1))
                self.modified = True
        elif c == "J":
            self._join(count)
        elif c == "p":
            self._paste(after=True)
        elif c == "P":
            self._paste(after=False)
        elif c == "u":
            self.do_undo()
        elif c == "i":
            self.mode = "insert"
        elif c == "I":
            self.cx = self._first_nonblank(self.cy)
            self.mode = "insert"
        elif c == "a":
            if self.lines[self.cy]:
                self.cx += 1
            self.mode = "insert"
        elif c == "A":
            self.cx = len(self.lines[self.cy])
            self.mode = "insert"
        elif c == "o":
            self.snapshot()
            self.lines.insert(self.cy + 1, "")
            self.cy += 1
            self.cx = 0
            self.modified = True
            self.mode = "insert"
        elif c == "O":
            self.snapshot()
            self.lines.insert(self.cy, "")
            self.cx = 0
            self.modified = True
            self.mode = "insert"
        elif c == ":":
            self.mode = "command"
            self.cmd = ""
            self.msg = ""
        elif c == "/":
            self.mode = "search"
            self.search_dir = 1
            self.cmd = ""
        elif c == "?":
            self.mode = "search"
            self.search_dir = -1
            self.cmd = ""
        elif c == "n":
            self._search_next(self.search_dir)
        elif c == "N":
            self._search_next(-self.search_dir)
        else:
            pass

    # -- motions ---------------------------------------------------------
    def _motion(self, c):
        ln = self.lines[self.cy]
        if c == "h":
            self.cx = max(0, self.cx - 1)
        elif c == "l":
            self.cx = min(self.cx + 1, max(0, len(ln) - 1))
        elif c == "j":
            if self.cy < len(self.lines) - 1:
                self.cy += 1
        elif c == "k":
            if self.cy > 0:
                self.cy -= 1
        elif c == "0":
            self.cx = 0
        elif c == "^":
            self.cx = self._first_nonblank(self.cy)
        elif c == "$":
            self.cx = max(0, len(self.lines[self.cy]) - 1)

    def _word_motion(self, c):
        ln = self.lines[self.cy]
        if c == "w":
            n = self.cx
            while n < len(ln) and not ln[n].isspace():
                n += 1
            while n < len(ln) and ln[n].isspace():
                n += 1
            if n >= len(ln) and self.cy < len(self.lines) - 1:
                self.cy += 1
                self.cx = self._first_nonblank(self.cy)
            else:
                self.cx = min(n, max(0, len(ln) - 1)) if ln else 0
        elif c == "b":
            n = self.cx
            n = max(0, n - 1)
            while n > 0 and ln[n].isspace():
                n -= 1
            while n > 0 and not ln[n - 1].isspace():
                n -= 1
            self.cx = n
        elif c == "e":
            n = self.cx + 1
            while n < len(ln) and ln[n].isspace():
                n += 1
            while n < len(ln) - 1 and not ln[n + 1].isspace():
                n += 1
            self.cx = min(n, max(0, len(ln) - 1))

    def _first_nonblank(self, y):
        ln = self.lines[y]
        for i, ch in enumerate(ln):
            if not ch.isspace():
                return i
        return 0

    def _scroll_half(self, direction):
        n = self.text_rows() // 2
        self.cy = max(0, min(len(self.lines) - 1, self.cy + direction * n))
        self.top = max(0, min(self.top + direction * n, max(0, len(self.lines) - 1)))

    def _scroll_page(self, direction):
        n = self.text_rows() - 2
        self.cy = max(0, min(len(self.lines) - 1, self.cy + direction * n))
        self.top = max(0, min(self.top + direction * n, max(0, len(self.lines) - 1)))

    # -- edits -----------------------------------------------------------
    def _delete_chars(self, count, snapshot=True):
        if snapshot:
            self.snapshot()
        ln = self.lines[self.cy]
        if self.cx < len(ln):
            end = min(len(ln), self.cx + count)
            self.reg = ln[self.cx:end]
            self.reg_linewise = False
            self.lines[self.cy] = ln[:self.cx] + ln[end:]
            self.cx = min(self.cx, max(0, len(self.lines[self.cy]) - 1))
            self.modified = True

    def _replace_char(self, ch, count):
        ln = self.lines[self.cy]
        if self.cx + count <= len(ln):
            self.snapshot()
            self.lines[self.cy] = ln[:self.cx] + ch * count + ln[self.cx + count:]
            self.cx += count - 1
            self.modified = True

    def _find_char(self, op, ch, count):
        ln = self.lines[self.cy]
        pos = self.cx
        if op in "ft":
            idx = ln.find(ch, pos + 1)
            if idx != -1:
                self.cx = idx - 1 if op == "t" else idx
        else:
            idx = ln.rfind(ch, 0, pos)
            if idx != -1:
                self.cx = idx + 1 if op == "T" else idx

    def _join(self, count):
        self.snapshot()
        n = max(1, count - 1) if count > 1 else 1
        for _ in range(n):
            if self.cy < len(self.lines) - 1:
                cur = self.lines[self.cy]
                nxt = self.lines[self.cy + 1].lstrip()
                sep = "" if (not cur or cur.endswith(" ")) else " "
                self.lines[self.cy] = cur + (sep if nxt else "") + nxt
                del self.lines[self.cy + 1]
                self.modified = True

    def _operator(self, op, motion, count):
        self.snapshot()
        m = motion[-1]
        if op == "d" and motion == "d":              # dd
            self._del_lines(count)
            return
        if op == "y" and motion == "y":              # yy
            self._yank_lines(count)
            return
        if op == "c" and motion == "c":              # cc
            self._del_lines(count, into_insert=True)
            return
        if m in "wbe":                               # dw / cw / yw
            ln = self.lines[self.cy]
            start = self.cx
            end = start
            for _ in range(count):
                end = self._word_end_index(end)
            end = min(end, len(ln))
            seg = ln[start:end]
            if op in "dc":
                self.reg = seg
                self.reg_linewise = False
                self.lines[self.cy] = ln[:start] + ln[end:]
                self.cx = min(start, max(0, len(self.lines[self.cy]) - 1))
                self.modified = True
                if op == "c":
                    self.cx = start
                    self.mode = "insert"
            else:
                self.reg = seg
                self.reg_linewise = False
        elif m == "$":                               # d$ / c$
            ln = self.lines[self.cy]
            self.reg = ln[self.cx:]
            self.reg_linewise = False
            self.lines[self.cy] = ln[:self.cx]
            self.modified = True
            if op == "c":
                self.mode = "insert"
        elif m == "0":                               # d0
            ln = self.lines[self.cy]
            self.reg = ln[:self.cx]
            self.lines[self.cy] = ln[self.cx:]
            self.cx = 0
            self.modified = True
            if op == "c":
                self.mode = "insert"
        elif m in "jk":                              # dj / dk (linewise)
            self._del_lines(count + 1, direction=(1 if m == "j" else -1),
                            into_insert=(op == "c"))

    def _word_end_index(self, start):
        ln = self.lines[self.cy]
        n = start
        while n < len(ln) and not ln[n].isspace():
            n += 1
        while n < len(ln) and ln[n].isspace():
            n += 1
        return n

    def _del_lines(self, count, direction=1, into_insert=False):
        if direction < 0:
            top = max(0, self.cy - (count - 1))
            count = self.cy - top + 1
            self.cy = top
        y = self.cy
        end = min(len(self.lines), y + count)
        self.reg = "\n".join(self.lines[y:end])
        self.reg_linewise = True
        del self.lines[y:end]
        if not self.lines:
            self.lines = [""]
        self.cy = min(y, len(self.lines) - 1)
        self.cx = self._first_nonblank(self.cy)
        self.modified = True
        if into_insert:
            self.lines.insert(self.cy, "")
            self.cx = 0
            self.mode = "insert"

    def _yank_lines(self, count):
        y = self.cy
        end = min(len(self.lines), y + count)
        self.reg = "\n".join(self.lines[y:end])
        self.reg_linewise = True
        self.msg = f"{end - y} line{'s' if end - y != 1 else ''} yanked"

    def _paste(self, after=True):
        if not self.reg:
            return
        self.snapshot()
        if self.reg_linewise:
            new = self.reg.split("\n")
            at = self.cy + 1 if after else self.cy
            self.lines[at:at] = new
            self.cy = at
            self.cx = self._first_nonblank(self.cy)
        else:
            ln = self.lines[self.cy]
            at = self.cx + 1 if (after and ln) else self.cx
            self.lines[self.cy] = ln[:at] + self.reg + ln[at:]
            self.cx = at + len(self.reg) - 1
        self.modified = True

    # -- insert mode -----------------------------------------------------
    def on_insert(self, kind, text):
        if kind == le.K_ESC or kind == le.K_CC:
            self.mode = "normal"
            self.cx = max(0, self.cx - 1)
            return
        if kind == le.K_ENTER:
            self.snapshot()
            ln = self.lines[self.cy]
            self.lines[self.cy] = ln[:self.cx]
            self.lines.insert(self.cy + 1, ln[self.cx:])
            self.cy += 1
            self.cx = 0
            self.modified = True
            return
        if kind == le.K_BS:
            if self.cx > 0:
                ln = self.lines[self.cy]
                self.lines[self.cy] = ln[:self.cx - 1] + ln[self.cx:]
                self.cx -= 1
                self.modified = True
            elif self.cy > 0:
                prev = self.lines[self.cy - 1]
                self.cx = len(prev)
                self.lines[self.cy - 1] = prev + self.lines[self.cy]
                del self.lines[self.cy]
                self.cy -= 1
                self.modified = True
            return
        if kind == le.K_DEL:
            ln = self.lines[self.cy]
            if self.cx < len(ln):
                self.lines[self.cy] = ln[:self.cx] + ln[self.cx + 1:]
                self.modified = True
            return
        if kind in (le.K_LEFT, le.K_RIGHT, le.K_UP, le.K_DOWN, le.K_HOME, le.K_END):
            m = {le.K_LEFT: "h", le.K_RIGHT: "l", le.K_UP: "k", le.K_DOWN: "j",
                 le.K_HOME: "0", le.K_END: "$"}[kind]
            if m == "l":
                self.cx = min(self.cx + 1, len(self.lines[self.cy]))
            elif m == "$":
                self.cx = len(self.lines[self.cy])
            else:
                self._motion(m)
            return
        if kind == le.K_CHAR or (kind == le.K_CTRL and text == "I"):
            ch = "\t" if kind == le.K_CTRL else text
            ln = self.lines[self.cy]
            self.lines[self.cy] = ln[:self.cx] + ch + ln[self.cx:]
            self.cx += 1
            self.modified = True
        if kind == le.K_TAB:
            ln = self.lines[self.cy]
            self.lines[self.cy] = ln[:self.cx] + "\t" + ln[self.cx:]
            self.cx += 1
            self.modified = True

    # -- command / search line ------------------------------------------
    def on_cmdline(self, kind, text):
        if kind == le.K_ESC or kind == le.K_CC:
            self.mode = "normal"
            self.cmd = ""
            return
        if kind == le.K_BS:
            if self.cmd:
                self.cmd = self.cmd[:-1]
            else:
                self.mode = "normal"
            return
        if kind == le.K_ENTER:
            buf = self.cmd
            was = self.mode
            self.mode = "normal"
            self.cmd = ""
            if was == "search":
                self._do_search(buf)
            else:
                self._run_ex(buf)
            return
        if kind == le.K_CHAR:
            self.cmd += text

    def _do_search(self, pat):
        if pat:
            self.last_search = pat
        if not self.last_search:
            return
        self._search_next(self.search_dir, first=True)

    def _search_next(self, direction, first=False):
        pat = self.last_search
        if not pat:
            self.msg = "E35: No previous regular expression"
            return
        n = len(self.lines)
        # start just past the cursor in the search direction
        start_y, start_x = self.cy, self.cx + (1 if direction > 0 else -1)
        for step in range(n + 1):
            y = (start_y + direction * step) % n
            line = self.lines[y]
            if step == 0:
                if direction > 0:
                    idx = line.find(pat, max(0, start_x))
                else:
                    idx = line.rfind(pat, 0, max(0, start_x + 1))
            else:
                idx = line.find(pat) if direction > 0 else line.rfind(pat)
            if idx != -1:
                self.cy, self.cx = y, idx
                self.msg = f"/{pat}"
                return
        self.msg = f"E486: Pattern not found: {pat}"

    def _run_ex(self, buf):
        s = buf.strip()
        if not s:
            return
        # line-number-only  ->  goto
        if s.isdigit():
            self.cy = min(int(s) - 1, len(self.lines) - 1)
            self.cx = self._first_nonblank(self.cy)
            return
        if s == "$":
            self.cy = len(self.lines) - 1
            return
        # :set ...
        if s.startswith("set "):
            opt = s[4:].strip()
            if opt in ("nu", "number"):
                self.number = True
            elif opt in ("nonu", "nonumber"):
                self.number = False
            return
        # :%d  / :%s (very small)
        if s in ("%d", "%delete"):
            self.snapshot()
            self.lines = [""]
            self.cy = self.cx = 0
            self.modified = True
            return
        if s.startswith("noh"):
            self.msg = ""
            return
        if s.startswith("%s") or (len(s) > 1 and s[0] == "s" and not s[1].isalnum()):
            self._substitute(s)
            return
        # write / quit family
        force = s.endswith("!")
        core = s[:-1] if force else s
        core = core.strip()
        parts = core.split()
        head = parts[0] if parts else ""
        arg = parts[1] if len(parts) > 1 else None
        if head in ("w", "write", "wa"):
            self.save(arg)
        elif head in ("wq", "x", "xit", "wq!") or core in ("wq", "x"):
            if self.save(arg):
                self.quit = True
        elif head in ("q", "quit", "qa", "qall"):
            if self.modified and not force:
                self.msg = "E37: No write since last change (add ! to override)"
            else:
                self.quit = True
        elif head in ("wqa", "xa", "xall"):
            if self.save():
                self.quit = True
        else:
            self.msg = f"E492: Not an editor command: {buf.strip()}"

    def _substitute(self, s):
        # supports :s/a/b/  :s/a/b/g  :%s/a/b/g  (literal, not regex)
        rng_all = s.startswith("%")
        body = s[2:] if rng_all else s[1:]
        if not body or body[0] != "/":
            return
        delim = "/"
        parts = body.split(delim)
        if len(parts) < 3:
            return
        pat, rep = parts[1], parts[2]
        flags = parts[3] if len(parts) > 3 else ""
        if not pat:
            return
        g = "g" in flags
        rng = range(len(self.lines)) if rng_all else [self.cy]
        self.snapshot()
        changed = 0
        for y in rng:
            if pat in self.lines[y]:
                self.lines[y] = self.lines[y].replace(pat, rep, -1 if g else 1)
                changed += 1
        if changed:
            self.modified = True
        else:
            self.msg = f"E486: Pattern not found: {pat}"


async def run_vi(ctx, filename, program="vim"):
    """Entry point invoked by the vi/vim command."""
    ed = Vi(ctx, filename, program)
    await ed.run()
