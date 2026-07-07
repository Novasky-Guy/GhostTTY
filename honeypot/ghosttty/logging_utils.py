"""Structured, append-only logging for the honeypot.

Two sinks are produced:

* ``events.jsonl`` -- one JSON object per line, machine readable. This is what
  the dashboard consumes.
* ``sessions/<session_id>.log`` -- a human readable transcript of a single
  session (what the attacker typed and saw), handy for eyeballing.

Everything is append-only and lives on a shared volume so the dashboard (a
separate, read-only container) can render it. Nothing here ever executes or
interprets attacker input -- it only records it.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone

from .config import config


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class EventLog:
    def __init__(self, log_dir: str) -> None:
        self.log_dir = log_dir
        self.sessions_dir = os.path.join(log_dir, "sessions")
        self._events_path = os.path.join(log_dir, "events.jsonl")
        os.makedirs(self.sessions_dir, exist_ok=True)
        self._max_bytes = max(0, config.log_max_mb) * 1024 * 1024
        try:
            self._size = os.path.getsize(self._events_path)
        except OSError:
            self._size = 0

    def _rotate_if_needed(self) -> None:
        if not self._max_bytes or self._size < self._max_bytes:
            return
        # events.jsonl -> .1, .1 -> .2, ... dropping the oldest. Rotated files
        # are kept so history is preserved; the dashboard re-reads the new file.
        try:
            keep = max(1, config.log_keep)
            oldest = f"{self._events_path}.{keep}"
            if os.path.exists(oldest):
                os.remove(oldest)
            for i in range(keep - 1, 0, -1):
                src = f"{self._events_path}.{i}"
                if os.path.exists(src):
                    os.replace(src, f"{self._events_path}.{i + 1}")
            if os.path.exists(self._events_path):
                os.replace(self._events_path, f"{self._events_path}.1")
            self._size = 0
        except OSError as exc:
            print(f"[ghosttty] log rotation failed: {exc}", file=sys.stderr)

    # -- structured events -------------------------------------------------
    def event(self, event_type: str, session_id: str | None = None, **fields) -> None:
        record = {"ts": _utcnow(), "type": event_type}
        if session_id is not None:
            record["session_id"] = session_id
        record.update(fields)
        line = json.dumps(record, ensure_ascii=False, default=str)
        try:
            self._rotate_if_needed()
            data = line + "\n"
            with open(self._events_path, "a", encoding="utf-8") as fh:
                fh.write(data)
            self._size += len(data.encode("utf-8", "replace"))
        except OSError as exc:  # never let logging kill a session
            print(f"[ghosttty] event log write failed: {exc}", file=sys.stderr)
        if config.log_to_stdout:
            print(line, flush=True)

    # -- per-session transcripts ------------------------------------------
    def transcript(self, session_id: str, text: str) -> None:
        path = os.path.join(self.sessions_dir, f"{session_id}.log")
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(text)
        except OSError as exc:
            print(f"[ghosttty] transcript write failed: {exc}", file=sys.stderr)


event_log = EventLog(config.log_dir)
