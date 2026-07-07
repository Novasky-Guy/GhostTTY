"""A fully in-memory, per-session virtual filesystem.

This is the heart of the "contained" property: the emulated shell only ever
touches this data structure. There is no bridge to the host filesystem, no
``subprocess``, no ``os`` calls driven by attacker input. Writes made during a
session mutate only this object, which is discarded when the session ends --
that is what gives us the "resets on logout" behaviour for free.

Nodes are plain dicts so the whole tree can be cheaply deep-copied per session.
"""
from __future__ import annotations

import copy
import fnmatch
import posixpath
import stat as statmod
from dataclasses import dataclass

DIR = "dir"
FILE = "file"
LINK = "link"


def dir_node(mode=0o755, uid=0, gid=0, mtime=1700000000.0, children=None) -> dict:
    return {"type": DIR, "mode": mode, "uid": uid, "gid": gid,
            "mtime": mtime, "children": children if children is not None else {}}


def file_node(content="", mode=0o644, uid=0, gid=0, mtime=1700000000.0, size=None) -> dict:
    return {"type": FILE, "mode": mode, "uid": uid, "gid": gid,
            "mtime": mtime, "content": content, "size": size}


def link_node(target, mode=0o777, uid=0, gid=0, mtime=1700000000.0) -> dict:
    return {"type": LINK, "mode": mode, "uid": uid, "gid": gid,
            "mtime": mtime, "target": target}


@dataclass
class StatResult:
    node: dict
    path: str

    @property
    def is_dir(self) -> bool:
        return self.node["type"] == DIR

    @property
    def is_link(self) -> bool:
        return self.node["type"] == LINK

    @property
    def size(self) -> int:
        n = self.node
        if n["type"] == DIR:
            return 4096
        if n["type"] == LINK:
            return len(n["target"])
        if n.get("size") is not None:
            return int(n["size"])
        content = n.get("content", "")
        return len(content.encode("utf-8", "replace")) if isinstance(content, str) else len(content)


class FSError(Exception):
    """Raised with a message already formatted the way a coreutil would."""


class VirtualFS:
    def __init__(self, root: dict) -> None:
        self.root = root

    @classmethod
    def build(cls, factory) -> "VirtualFS":
        """Create a fresh instance from a tree-factory callable."""
        return cls(factory())

    def clone(self) -> "VirtualFS":
        return VirtualFS(copy.deepcopy(self.root))

    # -- path helpers ------------------------------------------------------
    @staticmethod
    def normalize(path: str, cwd: str) -> str:
        if not path:
            return cwd
        if not path.startswith("/"):
            path = posixpath.join(cwd, path)
        # posixpath.normpath collapses '.', '..' and duplicate slashes.
        norm = posixpath.normpath(path)
        return norm or "/"

    def _walk(self, path: str, follow_final_link=True, _depth=0):
        """Return the node at an absolute, normalized path, or None."""
        if _depth > 40:
            return None
        if path == "/":
            return self.root
        parts = [p for p in path.split("/") if p]
        node = self.root
        for i, part in enumerate(parts):
            if node["type"] == LINK:
                target = self.normalize(node["target"], "/")
                node = self._walk(target, True, _depth + 1)
                if node is None:
                    return None
            if node["type"] != DIR:
                return None
            child = node["children"].get(part)
            if child is None:
                return None
            is_final = i == len(parts) - 1
            if child["type"] == LINK and (not is_final or follow_final_link):
                base = "/" + "/".join(parts[:i + 1])
                target = child["target"]
                target = self.normalize(target, posixpath.dirname(base))
                child = self._walk(target, follow_final_link, _depth + 1)
                if child is None:
                    return None
            node = child
        return node

    # -- queries -----------------------------------------------------------
    def exists(self, path: str, cwd: str) -> bool:
        return self._walk(self.normalize(path, cwd)) is not None

    def stat(self, path: str, cwd: str, follow=True) -> StatResult | None:
        norm = self.normalize(path, cwd)
        node = self._walk(norm, follow_final_link=follow)
        if node is None:
            return None
        return StatResult(node=node, path=norm)

    def is_dir(self, path: str, cwd: str) -> bool:
        node = self._walk(self.normalize(path, cwd))
        return node is not None and node["type"] == DIR

    def is_file(self, path: str, cwd: str) -> bool:
        node = self._walk(self.normalize(path, cwd))
        return node is not None and node["type"] == FILE

    def listdir(self, path: str, cwd: str):
        norm = self.normalize(path, cwd)
        node = self._walk(norm)
        if node is None:
            raise FSError(f"cannot access '{path}': No such file or directory")
        if node["type"] != DIR:
            # Listing a file just yields the file itself, like real ls.
            return [(posixpath.basename(norm), node)]
        return sorted(node["children"].items())

    def read(self, path: str, cwd: str) -> str:
        norm = self.normalize(path, cwd)
        node = self._walk(norm)
        if node is None:
            raise FSError(f"{path}: No such file or directory")
        if node["type"] == DIR:
            raise FSError(f"{path}: Is a directory")
        content = node.get("content", "")
        return content if isinstance(content, str) else content.decode("utf-8", "replace")

    # -- mutations (session-local only) -----------------------------------
    def _parent(self, path: str):
        parent_path = posixpath.dirname(path)
        parent = self._walk(parent_path)
        return parent, parent_path

    def write(self, path: str, cwd: str, content: str, append=False, mtime=None,
              uid=0, gid=0, mode=0o644) -> None:
        norm = self.normalize(path, cwd)
        parent, ppath = self._parent(norm)
        if parent is None or parent["type"] != DIR:
            raise FSError(f"cannot create '{path}': No such file or directory")
        name = posixpath.basename(norm)
        existing = parent["children"].get(name)
        if existing is not None and existing["type"] == DIR:
            raise FSError(f"cannot write '{path}': Is a directory")
        if existing is not None and append:
            prev = existing.get("content", "")
            if not isinstance(prev, str):
                prev = prev.decode("utf-8", "replace")
            existing["content"] = prev + content
            existing["size"] = None
            if mtime is not None:
                existing["mtime"] = mtime
        else:
            node = file_node(content=content, mode=mode, uid=uid, gid=gid,
                             mtime=mtime if mtime is not None else 1700000000.0)
            parent["children"][name] = node

    def mkdir(self, path: str, cwd: str, mtime=None, uid=0, gid=0, mode=0o755, parents=False) -> None:
        norm = self.normalize(path, cwd)
        if parents:
            parts = [p for p in norm.split("/") if p]
            node = self.root
            for part in parts:
                child = node["children"].get(part)
                if child is None:
                    child = dir_node(mode=mode, uid=uid, gid=gid,
                                     mtime=mtime if mtime is not None else 1700000000.0)
                    node["children"][part] = child
                elif child["type"] != DIR:
                    raise FSError(f"cannot create directory '{path}': Not a directory")
                node = child
            return
        parent, _ = self._parent(norm)
        if parent is None or parent["type"] != DIR:
            raise FSError(f"cannot create directory '{path}': No such file or directory")
        name = posixpath.basename(norm)
        if name in parent["children"]:
            raise FSError(f"cannot create directory '{path}': File exists")
        parent["children"][name] = dir_node(
            mode=mode, uid=uid, gid=gid,
            mtime=mtime if mtime is not None else 1700000000.0)

    def remove(self, path: str, cwd: str, recursive=False) -> None:
        norm = self.normalize(path, cwd)
        if norm == "/":
            raise FSError("cannot remove '/': Operation not permitted")
        parent, _ = self._parent(norm)
        name = posixpath.basename(norm)
        if parent is None or name not in parent["children"]:
            raise FSError(f"cannot remove '{path}': No such file or directory")
        node = parent["children"][name]
        if node["type"] == DIR and node["children"] and not recursive:
            raise FSError(f"cannot remove '{path}': Is a directory")
        del parent["children"][name]

    def move(self, src: str, dst: str, cwd: str) -> None:
        snorm = self.normalize(src, cwd)
        sparent, _ = self._parent(snorm)
        sname = posixpath.basename(snorm)
        if sparent is None or sname not in sparent["children"]:
            raise FSError(f"cannot stat '{src}': No such file or directory")
        node = sparent["children"][sname]
        dnorm = self.normalize(dst, cwd)
        dnode = self._walk(dnorm)
        if dnode is not None and dnode["type"] == DIR:
            dnode["children"][sname] = node
        else:
            dparent, _ = self._parent(dnorm)
            if dparent is None or dparent["type"] != DIR:
                raise FSError(f"cannot move '{src}' to '{dst}': No such file or directory")
            dparent["children"][posixpath.basename(dnorm)] = node
        del sparent["children"][sname]

    def copy(self, src: str, dst: str, cwd: str, recursive=False) -> None:
        snorm = self.normalize(src, cwd)
        node = self._walk(snorm)
        if node is None:
            raise FSError(f"cannot stat '{src}': No such file or directory")
        if node["type"] == DIR and not recursive:
            raise FSError(f"-r not specified; omitting directory '{src}'")
        clone = copy.deepcopy(node)
        dnorm = self.normalize(dst, cwd)
        dnode = self._walk(dnorm)
        sname = posixpath.basename(snorm)
        if dnode is not None and dnode["type"] == DIR:
            dnode["children"][sname] = clone
        else:
            dparent, _ = self._parent(dnorm)
            if dparent is None or dparent["type"] != DIR:
                raise FSError(f"cannot create '{dst}': No such file or directory")
            dparent["children"][posixpath.basename(dnorm)] = clone

    def glob(self, pattern: str, cwd: str):
        """Very small glob supporting a single '*'/'?' in the final component."""
        norm = self.normalize(pattern, cwd)
        parent_path = posixpath.dirname(norm)
        name_pat = posixpath.basename(norm)
        if not any(c in name_pat for c in "*?["):
            return [norm] if self.exists(norm, "/") else []
        parent = self._walk(parent_path)
        if parent is None or parent["type"] != DIR:
            return []
        matches = [posixpath.join(parent_path, n)
                   for n in sorted(parent["children"])
                   if fnmatch.fnmatch(n, name_pat) and not (n.startswith(".") and not name_pat.startswith("."))]
        return matches


def mode_string(node: dict) -> str:
    """Render a node's mode as the 10-char string ls -l uses."""
    t = node["type"]
    if t == DIR:
        first = "d"
    elif t == LINK:
        first = "l"
    else:
        first = "-"
    perms = statmod.filemode(node["mode"])[1:]
    return first + perms
