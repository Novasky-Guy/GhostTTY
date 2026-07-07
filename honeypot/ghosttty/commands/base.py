"""Command registry and result type shared by all emulated commands.

A command is an ``async`` callable ``handler(ctx, args, stdin) -> CommandResult``:

* ``ctx``   -- the live :class:`~ghosttty.shell.Session` (fs, cwd, env, IO helpers)
* ``args``  -- token list *after* the command name
* ``stdin`` -- text piped in from a previous command, or ``None``

Handlers must be pure with respect to the host: they may only read/modify the
session's ``VirtualFS`` and return text. They never touch the real OS.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Awaitable, Callable

_REGISTRY: dict[str, "Callable[..., Awaitable[CommandResult]]"] = {}


@dataclass
class CommandResult:
    out: str = ""
    err: str = ""
    code: int = 0
    exit_shell: bool = False


def command(*names: str):
    def deco(fn):
        for name in names:
            _REGISTRY[name] = fn
        return fn
    return deco


def get(name: str):
    return _REGISTRY.get(name)


def known(name: str) -> bool:
    return name in _REGISTRY


def all_names() -> list[str]:
    return sorted(_REGISTRY)


def ok(out: str = "") -> CommandResult:
    return CommandResult(out=out)


def err(message: str, code: int = 1) -> CommandResult:
    return CommandResult(err=message, code=code)
