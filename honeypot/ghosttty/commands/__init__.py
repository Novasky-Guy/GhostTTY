"""Import every command module so the registry is populated on import."""
from . import coreutils, misc, network, packages, shellutil, sysinfo, textproc  # noqa: F401
from .base import CommandResult, all_names, get, known  # noqa: F401

__all__ = ["CommandResult", "all_names", "get", "known"]
